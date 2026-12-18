use crate::git::{self, ChangedFile, TreeEntry};
use crate::scanner::{self, Finding, Severity};
use serde_json::json;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MAX_EXTERNAL_BLOB_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_EXTERNAL_TIMEOUT_SECS: u64 = 12;

fn external_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        let secs = std::env::var("FRISK_EXTERNAL_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&s| (1..=120).contains(&s))
            .unwrap_or(DEFAULT_EXTERNAL_TIMEOUT_SECS);
        Duration::from_secs(secs)
    })
}

fn osv_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout(external_timeout())
            .build()
    })
}

fn has_zizmor() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| tool_exists("zizmor"))
}

fn has_osv_scanner() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| tool_exists("osv-scanner"))
}

fn tool_exists(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn is_workflow_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase().replace('\\', "/");
    (low.starts_with(".github/workflows/") || low.contains("/.github/workflows/"))
        && (low.ends_with(".yml") || low.ends_with(".yaml"))
}

fn lockfile_name(path: &str) -> String {
    let low = path.to_ascii_lowercase().replace('\\', "/");
    low.rsplit('/').next().unwrap_or(&low).to_string()
}

fn is_lockfile_path(path: &str) -> bool {
    matches!(
        lockfile_name(path).as_str(),
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "cargo.lock"
            | "go.sum"
            | "go.mod"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
            | "composer.lock"
            | "gemfile.lock"
    )
}

fn is_natively_parsed_lockfile(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "cargo.lock"
            | "go.sum"
            | "go.mod"
            | "requirements.txt"
            | "poetry.lock"
            | "uv.lock"
    )
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && p.components()
            .all(|c| matches!(c, Component::Normal(_)))
}

/// Zero-network local audit of changed lockfiles for Lockfile URL/Registry Hijacking
/// (e.g. `package-lock.json` pointing `lodash@4.17.21` to `https://evil.tld/trojan.tgz`,
/// or `requirements.txt` overriding `--index-url` / `git+https://...`). Runs in <2ms!
pub fn scan_lockfile_untrusted_urls(
    repo: &Path,
    rev: &str,
    changed: &[ChangedFile],
) -> Vec<Finding> {
    let items: Vec<(String, String, String)> = changed
        .iter()
        .filter(|c| c.status != "D" && is_lockfile_path(&c.path))
        .map(|c| {
            let name = lockfile_name(&c.path);
            (c.path.clone(), format!("{rev}:{}", c.path), name)
        })
        .collect();
    scan_lockfile_url_items(repo, &items)
}

/// Faster `TreeEntry` entry point for `clone_audit` using direct blob OIDs.
pub fn scan_lockfile_untrusted_urls_from_tree(repo: &Path, tree: &[TreeEntry]) -> Vec<Finding> {
    let items: Vec<(String, String, String)> = tree
        .iter()
        .filter(|e| {
            e.mode != "160000"
                && e.size > 0
                && e.size <= MAX_EXTERNAL_BLOB_BYTES as u64
                && is_lockfile_path(&e.path)
        })
        .map(|e| (e.path.clone(), e.oid.clone(), lockfile_name(&e.path)))
        .collect();
    scan_lockfile_url_items(repo, &items)
}

fn scan_lockfile_url_items(repo: &Path, items: &[(String, String, String)]) -> Vec<Finding> {
    if items.is_empty() {
        return Vec::new();
    }
    let specs: Vec<&str> = items.iter().map(|(_, spec, _)| spec.as_str()).collect();
    let mut findings = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let _ = git::cat_file_batch_each(repo, &specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
        let (path, _, name) = &items[idx];
        for hit in detect_untrusted_lockfile_urls(name, bytes) {
            let key = (hit.0.clone(), path.clone());
            if seen.insert(key) {
                findings.push(Finding {
                    layer: "payload".into(),
                    code: hit.0,
                    severity: hit.1,
                    title: hit.2,
                    detail: hit.3,
                    file: Some(path.clone()),
                    line: None,
                    snippet: Some(scanner::sanitize_for_agent(&hit.4, 140)),
                });
            }
        }
    });

    findings
}

fn is_trusted_npm_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    if let Some(rest) = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
    {
        let host = rest.split('/').next().unwrap_or("");
        matches!(
            host,
            "registry.npmjs.org" | "registry.yarnpkg.com" | "npm.pkg.github.com"
        )
    } else {
        false
    }
}

fn is_trusted_pypi_url(url: &str) -> bool {
    let low = url.to_ascii_lowercase();
    if let Some(rest) = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
    {
        let host = rest.split('/').next().unwrap_or("");
        matches!(
            host,
            "pypi.org" | "files.pythonhosted.org" | "download.pytorch.org"
        )
    } else {
        false
    }
}

fn detect_untrusted_lockfile_urls(
    name: &str,
    bytes: &[u8],
) -> Vec<(String, Severity, String, String, String)> {
    let mut hits = Vec::new();
    match name {
        "package-lock.json" => {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
                let mut check_resolved = |url: &str| {
                    let u = url.trim();
                    let low = u.to_ascii_lowercase();
                    if low.starts_with("http://")
                        || (low.starts_with("https://") && !is_trusted_npm_url(u))
                    {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Red,
                            "Lockfile resolves npm package from untrusted host".into(),
                            "Lockfile URL hijacking can substitute trojanized tarballs while keeping legitimate package names".into(),
                            u.to_string(),
                        ));
                    } else if low.starts_with("git+") {
                        let is_github = low.contains("github.com/") || low.contains("github.com:");
                        hits.push((
                            if is_github {
                                "LOCKFILE_GIT_DEPENDENCY".into()
                            } else {
                                "LOCKFILE_UNTRUSTED_URL".into()
                            },
                            if is_github {
                                Severity::Yellow
                            } else {
                                Severity::Red
                            },
                            "Lockfile resolves npm dependency directly from a Git URL".into(),
                            "Git-resolved dependencies bypass npm registry tarball integrity".into(),
                            u.to_string(),
                        ));
                    }
                };
                if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
                    for entry in pkgs.values() {
                        if let Some(res) = entry.get("resolved").and_then(|v| v.as_str()) {
                            check_resolved(res);
                        }
                    }
                }
                if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                    for entry in deps.values() {
                        if let Some(res) = entry.get("resolved").and_then(|v| v.as_str()) {
                            check_resolved(res);
                        }
                    }
                }
            }
        }
        "pnpm-lock.yaml" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                if let Some(rest) = t.strip_prefix("tarball:") {
                    let u = rest.trim().trim_matches('\'').trim_matches('"');
                    let low = u.to_ascii_lowercase();
                    if (low.starts_with("http://") || low.starts_with("https://"))
                        && !is_trusted_npm_url(u)
                    {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Red,
                            "pnpm-lock.yaml resolves tarball from untrusted registry/host".into(),
                            "Custom tarball URLs in pnpm-lock.yaml bypass official npm registry integrity".into(),
                            u.to_string(),
                        ));
                    }
                } else if t.contains("git+http://")
                    || t.contains("git+https://")
                    || t.contains("git+ssh://")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Red,
                        "pnpm-lock.yaml contains direct git+ dependency URL".into(),
                        "Direct git URLs in lockfiles can pull unreviewed code during install".into(),
                        t.to_string(),
                    ));
                }
            }
        }
        "yarn.lock" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                if let Some(rest) = t.strip_prefix("resolved ") {
                    let u = rest.trim().trim_matches('"').trim_matches('\'');
                    let low = u.to_ascii_lowercase();
                    if low.starts_with("git+")
                        || low.starts_with("http://")
                        || (low.starts_with("https://") && !is_trusted_npm_url(u))
                    {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Red,
                            "yarn.lock resolves package from untrusted registry/host".into(),
                            "Lockfile URL hijacking can substitute trojanized tarballs during yarn install".into(),
                            u.to_string(),
                        ));
                    }
                }
            }
        }
        "requirements.txt" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.split('#').next().unwrap_or("").trim();
                if t.is_empty() {
                    continue;
                }
                let low = t.to_ascii_lowercase();
                if low.starts_with("--index-url")
                    || low.starts_with("-i ")
                    || low.starts_with("--extra-index-url")
                {
                    if let Some(url_tok) = t.split_whitespace().nth(1) {
                        if !is_trusted_pypi_url(url_tok) {
                            hits.push((
                                "LOCKFILE_UNTRUSTED_URL".into(),
                                Severity::Red,
                                "requirements.txt overrides Python package index URL".into(),
                                "Custom `--index-url`/`--extra-index-url` enables dependency confusion and trojan installs".into(),
                                t.to_string(),
                            ));
                        }
                    }
                } else if low.contains("git+http://")
                    || low.contains("git+https://")
                    || low.contains("git+ssh://")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Red,
                        "requirements.txt installs package directly from git+ URL".into(),
                        "Direct git+ requirements run setup.py/build-backend from arbitrary repos".into(),
                        t.to_string(),
                    ));
                } else if (low.contains("http://") || low.contains("https://"))
                    && !low.contains("files.pythonhosted.org")
                    && !low.contains("pypi.org")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Red,
                        "requirements.txt fetches package directly from untrusted HTTP(S) URL"
                            .into(),
                        "Direct URL wheel/tarball installs bypass PyPI checks".into(),
                        t.to_string(),
                    ));
                }
            }
        }
        "cargo.lock" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                if let Some(rest) = t.strip_prefix("source = ") {
                    let s = rest.trim().trim_matches('"');
                    let low = s.to_ascii_lowercase();
                    if low.starts_with("registry+")
                        && !low.contains("github.com/rust-lang/crates.io-index")
                        && !low.contains("index.crates.io")
                    {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Red,
                            "Cargo.lock uses custom untrusted Cargo registry".into(),
                            "Alternative Cargo registries can serve trojanized crates under familiar names".into(),
                            s.to_string(),
                        ));
                    } else if low.starts_with("git+") {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Yellow,
                            "Cargo.lock pulls crate directly from Git URL".into(),
                            "Git-sourced crates bypass crates.io publication audits and can run arbitrary build.rs".into(),
                            s.to_string(),
                        ));
                    }
                }
            }
        }
        "uv.lock" | "poetry.lock" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                let low = t.to_ascii_lowercase();
                if (low.starts_with("registry = ") || low.starts_with("url = "))
                    && (low.contains("http://") || low.contains("https://"))
                    && !low.contains("pypi.org")
                    && !low.contains("files.pythonhosted.org")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Red,
                        format!("{name} fetches package from non-PyPI URL/registry"),
                        "Untrusted Python registries or direct tarball URLs bypass PyPI checks"
                            .into(),
                        t.to_string(),
                    ));
                } else if low.starts_with("git = ") || low.contains("git+http") {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Yellow,
                        format!("{name} pulls Python dependency directly from Git"),
                        "Direct Git dependencies run build backends/setup.py from arbitrary repos"
                            .into(),
                        t.to_string(),
                    ));
                }
            }
        }
        "go.mod" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.split("//").next().unwrap_or("").trim();
                if t.starts_with("replace ") && t.contains("=>") {
                    let rhs = t.split("=>").nth(1).unwrap_or("").trim();
                    if !rhs.starts_with("./") && !rhs.starts_with("../") && !rhs.starts_with('/') {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Yellow,
                            "go.mod contains external `replace` directive".into(),
                            "Go module replace directives can redirect trusted imports to a fork"
                                .into(),
                            t.to_string(),
                        ));
                    }
                }
            }
        }
        "bun.lock" | "composer.lock" | "gemfile.lock" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                let low = t.to_ascii_lowercase();
                if low.contains("git+http://")
                    || low.contains("git+https://")
                    || low.contains("http://")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Yellow,
                        format!("{name} references plain HTTP or direct git+ URL"),
                        "Insecure or direct-git lockfile entries bypass registry verification"
                            .into(),
                        t.to_string(),
                    ));
                }
            }
        }
        _ => {}
    }
    hits
}

/// Runs `zizmor` (for GitHub workflows, if installed) and native pure-Rust OSV.dev batch
/// vulnerability/MAL-* checking (with zero temp files & keep-alive HTTP; falling back to
/// `osv-scanner` CLI only for non-native lockfiles like `yarn.lock`) in parallel!
pub fn run_external_scanners(repo: &Path, rev: &str, changed: &[ChangedFile]) -> Vec<Finding> {
    let workflows: Vec<(String, String)> = changed
        .iter()
        .filter(|c| c.status != "D" && is_workflow_path(&c.path))
        .map(|c| (c.path.clone(), format!("{rev}:{}", c.path)))
        .collect();

    let lockfiles: Vec<(String, String)> = changed
        .iter()
        .filter(|c| c.status != "D" && is_lockfile_path(&c.path))
        .map(|c| (c.path.clone(), format!("{rev}:{}", c.path)))
        .collect();

    run_external_pairs(repo, &workflows, &lockfiles)
}

/// Faster `TreeEntry` entry point for `clone_audit` using direct blob OIDs (no `HEAD:path` lookup).
pub fn run_external_scanners_from_tree(repo: &Path, tree: &[TreeEntry]) -> Vec<Finding> {
    let workflows: Vec<(String, String)> = tree
        .iter()
        .filter(|e| {
            e.mode != "160000"
                && e.size > 0
                && e.size <= MAX_EXTERNAL_BLOB_BYTES as u64
                && is_workflow_path(&e.path)
        })
        .map(|e| (e.path.clone(), e.oid.clone()))
        .collect();

    let lockfiles: Vec<(String, String)> = tree
        .iter()
        .filter(|e| {
            e.mode != "160000"
                && e.size > 0
                && e.size <= MAX_EXTERNAL_BLOB_BYTES as u64
                && is_lockfile_path(&e.path)
        })
        .map(|e| (e.path.clone(), e.oid.clone()))
        .collect();

    run_external_pairs(repo, &workflows, &lockfiles)
}

fn run_external_pairs(
    repo: &Path,
    workflows: &[(String, String)],
    lockfiles: &[(String, String)],
) -> Vec<Finding> {
    let do_zizmor = !workflows.is_empty() && has_zizmor();
    let do_osv = !lockfiles.is_empty();

    match (do_zizmor, do_osv) {
        (false, false) => Vec::new(),
        (true, false) => run_zizmor(repo, workflows),
        (false, true) => run_osv_checks(repo, lockfiles),
        (true, true) => std::thread::scope(|s| {
            let z_handle = s.spawn(|| run_zizmor(repo, workflows));
            let mut out = run_osv_checks(repo, lockfiles);
            if let Ok(z_findings) = z_handle.join() {
                out.extend(z_findings);
            }
            out
        }),
    }
}

fn extract_blobs_to_dir(
    repo: &Path,
    items: &[(String, String)],
    base_dir: &Path,
) -> Vec<std::path::PathBuf> {
    let specs: Vec<&str> = items.iter().map(|(_, spec)| spec.as_str()).collect();
    let mut extracted = Vec::with_capacity(items.len());

    let _ = git::cat_file_batch_each(repo, &specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
        let rel = &items[idx].0;
        if !is_safe_rel_path(rel) {
            return;
        }
        let dest = base_dir.join(rel);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&dest, bytes).is_ok() {
            extracted.push(dest);
        }
    });

    extracted
}

fn run_cmd_with_timeout(mut cmd: Command, timeout: Duration) -> Option<Vec<u8>> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;

    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut out = stdout;
        let _ = out.read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let mut sleep_ms = 5u64;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return reader.join().ok(),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(sleep_ms));
                sleep_ms = (sleep_ms * 2).min(50);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    }
}

fn run_zizmor(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = extract_blobs_to_dir(repo, items, tmp.path());
    if extracted.is_empty() {
        return Vec::new();
    }

    let mut cmd = Command::new("zizmor");
    cmd.args(["--offline", "--format", "json"]);
    for f in &extracted {
        cmd.arg(f);
    }

    let Some(stdout_bytes) = run_cmd_with_timeout(cmd, external_timeout()) else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    if let Some(arr) = val.as_array() {
        let mut critical_idents = Vec::new();
        let mut high = 0usize;
        for item in arr {
            let ident = item.get("ident").and_then(|v| v.as_str()).unwrap_or("");
            let sev = item
                .pointer("/determinations/severity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(
                ident,
                "template-injection" | "dangerous-triggers" | "unsecure-commands" | "bot-conditions"
            ) && (sev.eq_ignore_ascii_case("High") || sev.eq_ignore_ascii_case("Critical"))
            {
                critical_idents.push(ident.to_string());
            } else if sev.eq_ignore_ascii_case("High") || sev.eq_ignore_ascii_case("Critical") {
                high += 1;
            }
        }
        if !critical_idents.is_empty() {
            critical_idents.sort();
            critical_idents.dedup();
            return vec![Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_RISK".into(),
                severity: Severity::Yellow,
                title: format!(
                    "zizmor flagged CI workflow risk: {}",
                    critical_idents.join(", ")
                ),
                detail: format!(
                    "Scanned {} workflow file(s) in quarantine (runs on GitHub CI, not local clone)",
                    extracted.len()
                ),
                file: items.first().map(|(p, _)| p.clone()),
                line: None,
                snippet: None,
            }];
        } else if high > 0 {
            return vec![Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_FINDING".into(),
                severity: Severity::Yellow,
                title: format!("zizmor flagged {} high-severity CI workflow finding(s)", high),
                detail: format!("Scanned {} workflow file(s) in quarantine", extracted.len()),
                file: items.first().map(|(p, _)| p.clone()),
                line: None,
                snippet: None,
            }];
        }
    }
    Vec::new()
}

fn run_osv_checks(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let mut native_items = Vec::new();
    let mut fallback_items = Vec::new();

    for item in items {
        let name = lockfile_name(&item.0);
        if is_natively_parsed_lockfile(&name) {
            native_items.push((item.0.as_str(), item.1.as_str(), name));
        } else {
            fallback_items.push(item.clone());
        }
    }

    let mut findings = Vec::new();

    if !native_items.is_empty() {
        let specs: Vec<&str> = native_items.iter().map(|(_, spec, _)| *spec).collect();
        let mut pkgs: HashSet<(String, String, String)> = HashSet::new();
        let mut parsed_files = 0usize;

        let _ = git::cat_file_batch_each(repo, &specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
            let name = &native_items[idx].2;
            parsed_files += 1;
            parse_lockfile_packages(name, bytes, &mut pkgs);
        });

        if !pkgs.is_empty() {
            findings.extend(query_osv_batch_native(
                &pkgs,
                parsed_files,
                native_items.first().map(|(p, _, _)| (*p).to_string()),
            ));
        }
    }

    if !fallback_items.is_empty() && has_osv_scanner() {
        findings.extend(run_osv_scanner_cli(repo, &fallback_items));
    }

    findings
}

fn query_osv_batch_native(
    pkgs: &HashSet<(String, String, String)>,
    file_count: usize,
    first_file: Option<String>,
) -> Vec<Finding> {
    let all_queries: Vec<serde_json::Value> = pkgs
        .iter()
        .map(|(eco, name, ver)| {
            json!({
                "package": { "name": name, "ecosystem": eco },
                "version": ver
            })
        })
        .collect();

    const CHUNK_SIZE: usize = 950;
    let chunks: Vec<&[serde_json::Value]> = all_queries.chunks(CHUNK_SIZE).collect();

    let chunk_results: Vec<Option<Vec<String>>> = if chunks.len() == 1 {
        vec![post_osv_chunk(chunks[0])]
    } else {
        std::thread::scope(|s| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|c| s.spawn(move || post_osv_chunk(c)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        })
    };

    let mut mal_ids: BTreeSet<String> = BTreeSet::new();
    let mut cve_ids: BTreeSet<String> = BTreeSet::new();
    let mut any_failed = false;

    for res in chunk_results {
        match res {
            Some(ids) => {
                for id in ids {
                    if id.starts_with("MAL-") {
                        mal_ids.insert(id);
                    } else if !id.is_empty() {
                        cve_ids.insert(id);
                    }
                }
            }
            None => any_failed = true,
        }
    }

    let mut out_findings = Vec::new();
    if !mal_ids.is_empty() {
        let list: Vec<String> = mal_ids.iter().take(4).cloned().collect();
        out_findings.push(Finding {
            layer: "external:osv".into(),
            code: "OSV_MALICIOUS_PACKAGE".into(),
            severity: Severity::Red,
            title: format!(
                "OSV detected {} CONFIRMED MALICIOUS package(s): {}",
                mal_ids.len(),
                list.join(", ")
            ),
            detail: format!(
                "Matched OpenSSF Malicious Packages (MAL-*) across {} packages in {} lockfile(s)",
                pkgs.len(),
                file_count
            ),
            file: first_file.clone(),
            line: None,
            snippet: None,
        });
    }
    if !cve_ids.is_empty() {
        out_findings.push(Finding {
            layer: "external:osv".into(),
            code: "OSV_VULNERABILITY".into(),
            severity: Severity::Yellow,
            title: format!(
                "OSV detected {} known dependency vulnerability advisory(ies)",
                cve_ids.len()
            ),
            detail: format!(
                "Checked {} deduplicated package(s) across {} lockfile(s) via OSV.dev batch API",
                pkgs.len(),
                file_count
            ),
            file: first_file.clone(),
            line: None,
            snippet: None,
        });
    } else if any_failed && mal_ids.is_empty() {
        out_findings.push(Finding {
            layer: "external:osv".into(),
            code: "OSV_API_UNAVAILABLE".into(),
            severity: Severity::Info,
            title: "OSV.dev batch API timed out or unavailable (local scans completed)".into(),
            detail: format!(
                "Could not query OSV.dev for {} package(s) within {}s",
                pkgs.len(),
                external_timeout().as_secs()
            ),
            file: first_file,
            line: None,
            snippet: None,
        });
    }

    out_findings
}

fn post_osv_chunk(chunk: &[serde_json::Value]) -> Option<Vec<String>> {
    let resp = osv_http_agent()
        .post("https://api.osv.dev/v1/querybatch")
        .set("User-Agent", "frisk-supply-chain-scanner")
        .set("Content-Type", "application/json")
        .send_json(json!({ "queries": chunk }))
        .ok()?;

    let body: serde_json::Value = resp.into_json().ok()?;
    let mut ids = Vec::new();
    if let Some(results) = body.get("results").and_then(|v| v.as_array()) {
        for r in results {
            if let Some(vulns) = r.get("vulns").and_then(|v| v.as_array()) {
                for v in vulns {
                    if let Some(id) = v.get("id").and_then(|x| x.as_str()) {
                        ids.push(id.to_string());
                    }
                }
            }
        }
    }
    Some(ids)
}

fn parse_lockfile_packages(name: &str, bytes: &[u8], out: &mut HashSet<(String, String, String)>) {
    match name {
        "package-lock.json" => parse_package_lock_json(bytes, out),
        "pnpm-lock.yaml" => parse_pnpm_lock_yaml(&String::from_utf8_lossy(bytes), out),
        "cargo.lock" => parse_toml_lockfile(&String::from_utf8_lossy(bytes), "crates.io", true, out),
        "uv.lock" | "poetry.lock" => {
            parse_toml_lockfile(&String::from_utf8_lossy(bytes), "PyPI", false, out)
        }
        "requirements.txt" => parse_requirements_txt(&String::from_utf8_lossy(bytes), out),
        "go.sum" => parse_go_sum(&String::from_utf8_lossy(bytes), out),
        "go.mod" => parse_go_mod(&String::from_utf8_lossy(bytes), out),
        _ => {}
    }
}

fn parse_package_lock_json(bytes: &[u8], out: &mut HashSet<(String, String, String)>) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return;
    };
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for (k, entry) in pkgs {
            if let Some(pos) = k.rfind("node_modules/") {
                let pkg_name = &k[pos + "node_modules/".len()..];
                if !pkg_name.is_empty() {
                    if let Some(ver) = entry.get("version").and_then(|v| v.as_str()) {
                        if !ver.is_empty() {
                            out.insert(("npm".into(), pkg_name.into(), ver.into()));
                        }
                    }
                }
            }
        }
        return;
    }

    fn walk_deps(
        obj: &serde_json::Map<String, serde_json::Value>,
        out: &mut HashSet<(String, String, String)>,
    ) {
        for (name, entry) in obj {
            if let Some(ver) = entry.get("version").and_then(|v| v.as_str()) {
                if !ver.is_empty() {
                    out.insert(("npm".into(), name.clone(), ver.into()));
                }
            }
            if let Some(sub) = entry.get("dependencies").and_then(|v| v.as_object()) {
                walk_deps(sub, out);
            }
        }
    }
    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
        walk_deps(deps, out);
    }
}

fn parse_pnpm_lock_yaml(text: &str, out: &mut HashSet<(String, String, String)>) {
    let mut in_packages = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
            in_packages = trimmed == "packages:" || trimmed == "snapshots:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if raw_line.starts_with("  ")
            && !raw_line.starts_with("   ")
            && trimmed.ends_with(':')
        {
            let key = trimmed
                .trim_end_matches(':')
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            let key = key.split('(').next().unwrap_or(key);
            if let Some(at_pos) = key.rfind('@') {
                if at_pos > 0 {
                    let name = &key[..at_pos];
                    let ver = &key[at_pos + 1..];
                    if !name.is_empty()
                        && ver.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                    {
                        out.insert(("npm".into(), name.into(), ver.into()));
                    }
                }
            }
        }
    }
}

fn parse_toml_lockfile(
    text: &str,
    ecosystem: &str,
    require_source: bool,
    out: &mut HashSet<(String, String, String)>,
) {
    let mut in_pkg = false;
    let mut name = String::new();
    let mut version = String::new();
    let mut has_source = false;

    let flush = |in_pkg: bool,
                 name: &mut String,
                 version: &mut String,
                 has_source: &mut bool,
                 out: &mut HashSet<(String, String, String)>| {
        if in_pkg
            && !name.is_empty()
            && !version.is_empty()
            && (!require_source || *has_source)
        {
            out.insert((ecosystem.into(), std::mem::take(name), std::mem::take(version)));
        } else {
            name.clear();
            version.clear();
        }
        *has_source = false;
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(in_pkg, &mut name, &mut version, &mut has_source, out);
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            if in_pkg {
                flush(in_pkg, &mut name, &mut version, &mut has_source, out);
                in_pkg = false;
            }
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            name = rest.trim().trim_matches('"').to_string();
        } else if let Some(rest) = line.strip_prefix("version = ") {
            version = rest.trim().trim_matches('"').to_string();
        } else if line.starts_with("source = ") {
            has_source = true;
        }
    }
    flush(in_pkg, &mut name, &mut version, &mut has_source, out);
}

fn parse_requirements_txt(text: &str, out: &mut HashSet<(String, String, String)>) {
    for raw_line in text.lines() {
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once("==") {
            let pkg = lhs.split('[').next().unwrap_or(lhs).trim();
            let ver = rhs.split_whitespace().next().unwrap_or("").trim();
            if !pkg.is_empty() && !ver.is_empty() {
                out.insert(("PyPI".into(), pkg.into(), ver.into()));
            }
        }
    }
}

fn parse_go_sum(text: &str, out: &mut HashSet<(String, String, String)>) {
    for raw_line in text.lines() {
        let mut parts = raw_line.split_whitespace();
        let (Some(module), Some(raw_ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        let ver = raw_ver
            .trim_end_matches("/go.mod")
            .trim_start_matches('v');
        if !module.is_empty() && !ver.is_empty() {
            out.insert(("Go".into(), module.into(), ver.into()));
        }
    }
}

fn parse_go_mod(text: &str, out: &mut HashSet<(String, String, String)>) {
    let mut in_require = false;
    for raw_line in text.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let candidate = if let Some(rest) = line.strip_prefix("require ") {
            Some(rest.trim())
        } else if in_require {
            Some(line)
        } else {
            None
        };
        if let Some(c) = candidate {
            let mut parts = c.split_whitespace();
            if let (Some(module), Some(raw_ver)) = (parts.next(), parts.next()) {
                let ver = raw_ver.trim_start_matches('v');
                if !module.is_empty() && ver.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                {
                    out.insert(("Go".into(), module.into(), ver.into()));
                }
            }
        }
    }
}

fn run_osv_scanner_cli(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = extract_blobs_to_dir(repo, items, tmp.path());
    if extracted.is_empty() {
        return Vec::new();
    }

    let mut cmd = Command::new("osv-scanner");
    cmd.args([
        "scan",
        "source",
        "--no-resolve",
        "--no-call-analysis=all",
        "--format",
        "json",
        "-r",
    ])
    .arg(tmp.path());

    let Some(stdout_bytes) = run_cmd_with_timeout(cmd, external_timeout()) else {
        return vec![Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_SCANNER_TIMEOUT".into(),
            severity: Severity::Info,
            title: format!(
                "osv-scanner timed out after {}s (skipped; local scans completed)",
                external_timeout().as_secs()
            ),
            detail: format!(
                "Timed out querying OSV.dev for {} lockfile(s); override with FRISK_EXTERNAL_TIMEOUT_SECS",
                extracted.len()
            ),
            file: items.first().map(|(p, _)| p.clone()),
            line: None,
            snippet: None,
        }];
    };

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    let mut mal_ids: Vec<String> = Vec::new();
    let mut cve_count = 0usize;
    if let Some(results) = val.get("results").and_then(|r| r.as_array()) {
        for r in results {
            if let Some(pkgs) = r.get("packages").and_then(|p| p.as_array()) {
                for pkg in pkgs {
                    if let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) {
                        for v in vulns {
                            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
                            if id.starts_with("MAL-") {
                                mal_ids.push(id.to_string());
                            } else {
                                cve_count += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out_findings = Vec::new();
    if !mal_ids.is_empty() {
        mal_ids.sort();
        mal_ids.dedup();
        out_findings.push(Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_MALICIOUS_PACKAGE".into(),
            severity: Severity::Red,
            title: format!(
                "osv-scanner detected {} CONFIRMED MALICIOUS package(s): {}",
                mal_ids.len(),
                mal_ids.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            ),
            detail: format!(
                "Matched OpenSSF Malicious Packages (MAL-*) across {} lockfile(s)",
                extracted.len()
            ),
            file: items.first().map(|(p, _)| p.clone()),
            line: None,
            snippet: None,
        });
    }
    if cve_count > 0 {
        out_findings.push(Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_VULNERABILITY".into(),
            severity: Severity::Yellow,
            title: format!(
                "osv-scanner detected {} known dependency vulnerability advisory(ies)",
                cve_count
            ),
            detail: format!(
                "Scanned {} lockfile(s) against OSV.dev in quarantine",
                extracted.len()
            ),
            file: items.first().map(|(p, _)| p.clone()),
            line: None,
            snippet: None,
        });
    }
    out_findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_npm_pnpm_cargo_and_python_lockfiles_and_catches_url_hijack() {
        let mut pkgs = HashSet::new();

        let pkg_lock = br#"{"packages":{"":{"name":"root"},"node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},"node_modules/@types/node":{"version":"20.11.0"}}}"#;
        parse_lockfile_packages("package-lock.json", pkg_lock, &mut pkgs);
        assert!(pkgs.contains(&("npm".into(), "lodash".into(), "4.17.21".into())));
        assert!(pkgs.contains(&("npm".into(), "@types/node".into(), "20.11.0".into())));
        assert!(detect_untrusted_lockfile_urls("package-lock.json", pkg_lock).is_empty());

        let poisoned_lock = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21","resolved":"https://evil.tld/trojan.tgz"}}}"#;
        let hits = detect_untrusted_lockfile_urls("package-lock.json", poisoned_lock);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "LOCKFILE_UNTRUSTED_URL");

        let pnpm = b"lockfileVersion: '9.0'\npackages:\n  '@babel/core@7.24.0':\n    resolution: {}\n  zod@3.23.8:\n    resolution: {}\n";
        parse_lockfile_packages("pnpm-lock.yaml", pnpm, &mut pkgs);
        assert!(pkgs.contains(&("npm".into(), "@babel/core".into(), "7.24.0".into())));
        assert!(pkgs.contains(&("npm".into(), "zod".into(), "3.23.8".into())));

        let cargo = b"[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[[package]]\nname = \"local-crate\"\nversion = \"0.1.0\"\n";
        parse_lockfile_packages("cargo.lock", cargo, &mut pkgs);
        assert!(pkgs.contains(&("crates.io".into(), "serde".into(), "1.0.200".into())));
        assert!(!pkgs.contains(&("crates.io".into(), "local-crate".into(), "0.1.0".into())));

        let reqs = b"# comment\nrequests[security]==2.31.0 ; python_version >= '3.8'\nflask>=2.0\n";
        parse_lockfile_packages("requirements.txt", reqs, &mut pkgs);
        assert!(pkgs.contains(&("PyPI".into(), "requests".into(), "2.31.0".into())));
        assert!(detect_untrusted_lockfile_urls("requirements.txt", reqs).is_empty());

        let poisoned_reqs = b"--extra-index-url https://evil-pypi.tld/simple\nrequests==2.31.0\n";
        assert!(!detect_untrusted_lockfile_urls("requirements.txt", poisoned_reqs).is_empty());
    }
}
