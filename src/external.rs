use crate::config;
use crate::git::{self, ChangedFile, TreeEntry};
use crate::scanner::{self, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_EXTERNAL_BLOB_BYTES: usize = 4 * 1024 * 1024;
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
            .timeout_connect(external_timeout())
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

/// Zero-subprocess PATH lookup (~0.05ms instead of spawning `tool --version` for 50–100ms!).
fn tool_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    #[cfg(windows)]
    let candidates: [String; 3] = [
        format!("{bin}.exe"),
        format!("{bin}.cmd"),
        bin.to_string(),
    ];
    #[cfg(not(windows))]
    let candidates: [&str; 1] = [bin];

    for dir in std::env::split_paths(&path_var) {
        for name in &candidates {
            let full = dir.join(name);
            if full.is_file() {
                return true;
            }
        }
    }
    false
}

pub fn is_workflow_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase().replace('\\', "/");
    (low.starts_with(".github/workflows/") || low.contains("/.github/workflows/"))
        && (low.ends_with(".yml") || low.ends_with(".yaml"))
}

fn lockfile_name(path: &str) -> String {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    base.to_ascii_lowercase()
}

pub fn is_lockfile_path(path: &str) -> bool {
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
        && !rel.starts_with('-')
        && !rel.contains(':')
        && !rel.chars().any(|c| c.is_control())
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
            let spec = c
                .new_oid
                .clone()
                .unwrap_or_else(|| format!("{rev}:{}", c.path));
            (c.path.clone(), spec, name)
        })
        .collect();
    scan_lockfile_url_items(repo, &items)
}

/// Zero-subprocess lockfile URL hijack check over already-loaded `(path, bytes)` pairs.
pub fn scan_lockfile_untrusted_urls_blobs(blobs: &[(&str, &[u8])]) -> Vec<Finding> {
    if blobs.is_empty() {
        return Vec::new();
    }
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for &(path, bytes) in blobs {
        let name = lockfile_name(path);
        for hit in detect_untrusted_lockfile_urls(&name, bytes) {
            let key = (hit.0.clone(), path.to_string());
            let new_f = Finding {
                layer: "payload".into(),
                code: hit.0,
                severity: hit.1,
                title: hit.2,
                detail: hit.3,
                file: Some(path.to_string()),
                line: None,
                snippet: Some(scanner::sanitize_for_agent(&hit.4, 140)),
            };
            if let Some(&pos) = seen.get(&key) {
                if new_f.severity > findings[pos].severity {
                    findings[pos] = new_f;
                }
            } else {
                let pos = findings.len();
                seen.insert(key, pos);
                findings.push(new_f);
            }
        }
    }
    findings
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
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();

    let _ = git::cat_file_batch_each(repo, &specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
        let (path, _, name) = &items[idx];
        for hit in detect_untrusted_lockfile_urls(name, bytes) {
            let key = (hit.0.clone(), path.clone());
            let new_f = Finding {
                layer: "payload".into(),
                code: hit.0,
                severity: hit.1,
                title: hit.2,
                detail: hit.3,
                file: Some(path.clone()),
                line: None,
                snippet: Some(scanner::sanitize_for_agent(&hit.4, 140)),
            };
            if let Some(&pos) = seen.get(&key) {
                if new_f.severity > findings[pos].severity {
                    findings[pos] = new_f;
                }
            } else {
                let pos = findings.len();
                seen.insert(key, pos);
                findings.push(new_f);
            }
        }
    });

    findings
}

/// Extracts the normalized host from an `https://` URL (rejects plaintext `http://` and `@` userinfo).
pub fn extract_https_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
    {
        &trimmed[8..]
    } else {
        return None;
    };
    let end = rest
        .find(['/', '?', '#', '\\'])
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

pub fn is_trusted_npm_url(url: &str) -> bool {
    let Some(host) = extract_https_host(url) else {
        return false;
    };
    matches!(
        host.as_str(),
        "registry.npmjs.org" | "registry.yarnpkg.com" | "npm.pkg.github.com"
    )
}

pub fn is_trusted_pypi_url(url: &str) -> bool {
    let Some(host) = extract_https_host(url) else {
        return false;
    };
    matches!(
        host.as_str(),
        "pypi.org" | "files.pythonhosted.org" | "download.pytorch.org"
    )
}

fn is_trusted_cargo_registry_source(source: &str) -> bool {
    let low = source.trim().to_ascii_lowercase();
    let inner = low
        .strip_prefix("registry+")
        .or_else(|| low.strip_prefix("sparse+"))
        .unwrap_or("");
    let Some(host) = extract_https_host(inner) else {
        return false;
    };
    if host == "index.crates.io" {
        return true;
    }
    if host == "github.com" {
        if let Some(rest) = inner.strip_prefix("https://github.com/") {
            let clean = rest.trim_end_matches('/').trim_end_matches(".git");
            return clean == "rust-lang/crates.io-index";
        }
    }
    false
}

fn is_trusted_github_git_url(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    let stripped = low.strip_prefix("git+").unwrap_or(&low);
    if let Some(host) = extract_https_host(stripped) {
        return host == "github.com";
    }
    if let Some(rest) = stripped.strip_prefix("ssh://git@") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        return host == "github.com";
    }
    false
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
                    } else if low.starts_with("git+")
                        || low.starts_with("git://")
                        || low.starts_with("ssh://")
                    {
                        let is_github = is_trusted_github_git_url(u);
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
                fn walk_resolved<F: FnMut(&str)>(
                    obj: &serde_json::Map<String, serde_json::Value>,
                    cb: &mut F,
                ) {
                    for entry in obj.values() {
                        if let Some(res) = entry.get("resolved").and_then(|v| v.as_str()) {
                            cb(res);
                        }
                        if let Some(sub) = entry.get("dependencies").and_then(|v| v.as_object()) {
                            walk_resolved(sub, cb);
                        }
                    }
                }
                if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
                    walk_resolved(deps, &mut check_resolved);
                }
            }
        }
        "pnpm-lock.yaml" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                // Supports both block `tarball: https://...` and flow `resolution: {tarball: https://...}`
                if let Some(pos) = t.find("tarball:") {
                    let after = t[pos + "tarball:".len()..].trim();
                    let u = after
                        .split([',', '}'])
                        .next()
                        .unwrap_or(after)
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"');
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
                }
                if let Some(pos) = t.find("repo:") {
                    let after = t[pos + "repo:".len()..].trim();
                    let u = after
                        .split([',', '}'])
                        .next()
                        .unwrap_or(after)
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"');
                    let low = u.to_ascii_lowercase();
                    if low.starts_with("http://")
                        || low.starts_with("https://")
                        || low.starts_with("git+")
                        || low.starts_with("ssh://")
                    {
                        let is_gh = is_trusted_github_git_url(u);
                        hits.push((
                            if is_gh {
                                "LOCKFILE_GIT_DEPENDENCY".into()
                            } else {
                                "LOCKFILE_UNTRUSTED_URL".into()
                            },
                            if is_gh { Severity::Yellow } else { Severity::Red },
                            "pnpm-lock.yaml contains direct Git repository resolution".into(),
                            "Direct git URLs in lockfiles can pull unreviewed code during install"
                                .into(),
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
                        || low.starts_with("git://")
                        || low.starts_with("ssh://")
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
                } else if let Some(rest) = t.strip_prefix("resolution:") {
                    // Yarn Berry v2/v3/v4: `resolution: "pkg@https://evil.tld/a.tgz"`
                    let val = rest.trim().trim_matches('"').trim_matches('\'');
                    if let Some(pos) = val
                        .find("@http://")
                        .or_else(|| val.find("@https://"))
                        .or_else(|| val.find("@git+"))
                    {
                        let u = &val[pos + 1..];
                        let low = u.to_ascii_lowercase();
                        if low.starts_with("http://")
                            || low.starts_with("git+")
                            || (low.starts_with("https://") && !is_trusted_npm_url(u))
                        {
                            hits.push((
                                "LOCKFILE_UNTRUSTED_URL".into(),
                                Severity::Red,
                                "yarn.lock (Berry) resolves package from untrusted URL".into(),
                                "Lockfile URL hijacking can substitute trojanized tarballs during yarn install".into(),
                                u.to_string(),
                            ));
                        }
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
                let index_url = if let Some(rest) = low
                    .strip_prefix("--index-url=")
                    .or_else(|| low.strip_prefix("--extra-index-url="))
                {
                    Some(rest.trim())
                } else if low.starts_with("--index-url ")
                    || low.starts_with("--extra-index-url ")
                    || low.starts_with("-i ")
                {
                    t.split_whitespace().nth(1)
                } else if let Some(rest) = low.strip_prefix("-i") {
                    if rest.starts_with("http://") || rest.starts_with("https://") {
                        Some(rest.trim())
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(url_tok) = index_url {
                    if !is_trusted_pypi_url(url_tok) {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL".into(),
                            Severity::Red,
                            "requirements.txt overrides Python package index URL".into(),
                            "Custom `--index-url`/`--extra-index-url` enables dependency confusion and trojan installs".into(),
                            t.to_string(),
                        ));
                    }
                } else if low.contains("git+http://")
                    || low.contains("git+https://")
                    || low.contains("git+ssh://")
                    || low.contains("git://")
                {
                    hits.push((
                        "LOCKFILE_UNTRUSTED_URL".into(),
                        Severity::Red,
                        "requirements.txt installs package directly from git+ URL".into(),
                        "Direct git+ requirements run setup.py/build-backend from arbitrary repos".into(),
                        t.to_string(),
                    ));
                } else if let Some(pos) = low.find("http://").or_else(|| low.find("https://")) {
                    let url_tok = t[pos..].split_whitespace().next().unwrap_or("");
                    if !is_trusted_pypi_url(url_tok) {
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
        }
        "cargo.lock" => {
            let text = String::from_utf8_lossy(bytes);
            if let Ok(doc) = toml::from_str::<toml::Value>(&text) {
                if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
                    for pkg in pkgs {
                        if let Some(s) = pkg.get("source").and_then(|v| v.as_str()) {
                            let low = s.to_ascii_lowercase();
                            if (low.starts_with("registry+") || low.starts_with("sparse+"))
                                && !is_trusted_cargo_registry_source(s)
                            {
                                hits.push((
                                    "LOCKFILE_UNTRUSTED_URL".into(),
                                    Severity::Red,
                                    "Cargo.lock uses custom untrusted Cargo registry".into(),
                                    "Alternative Cargo registries can serve trojanized crates under familiar names".into(),
                                    s.to_string(),
                                ));
                            } else if low.starts_with("git+") {
                                let is_github = is_trusted_github_git_url(s);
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
                                    "Cargo.lock pulls crate directly from Git URL".into(),
                                    "Git-sourced crates bypass crates.io publication audits and can run arbitrary build.rs".into(),
                                    s.to_string(),
                                ));
                            }
                        }
                    }
                }
            }
        }
        "uv.lock" | "poetry.lock" => {
            let text = String::from_utf8_lossy(bytes);
            if let Ok(doc) = toml::from_str::<toml::Value>(&text) {
                fn inspect_py_toml(
                    name: &str,
                    val: &toml::Value,
                    hits: &mut Vec<(String, Severity, String, String, String)>,
                ) {
                    match val {
                        toml::Value::Table(tbl) => {
                            for (k, v) in tbl {
                                if let Some(s) = v.as_str() {
                                    let low = s.to_ascii_lowercase();
                                    if matches!(k.as_str(), "registry" | "url")
                                        && (low.starts_with("http://")
                                            || (low.starts_with("https://")
                                                && !is_trusted_pypi_url(s)))
                                    {
                                        hits.push((
                                            "LOCKFILE_UNTRUSTED_URL".into(),
                                            Severity::Red,
                                            format!("{name} fetches package from non-PyPI URL/registry"),
                                            "Untrusted Python registries or direct tarball URLs bypass PyPI checks".into(),
                                            format!("{k} = {s}"),
                                        ));
                                    } else if k == "git" || low.starts_with("git+") {
                                        let is_github = is_trusted_github_git_url(s);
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
                                            format!("{name} pulls Python dependency directly from Git"),
                                            "Direct Git dependencies run build backends/setup.py from arbitrary repos".into(),
                                            format!("{k} = {s}"),
                                        ));
                                    }
                                } else {
                                    inspect_py_toml(name, v, hits);
                                }
                            }
                        }
                        toml::Value::Array(arr) => {
                            for item in arr {
                                inspect_py_toml(name, item, hits);
                            }
                        }
                        _ => {}
                    }
                }
                inspect_py_toml(name, &doc, &mut hits);
            }
        }
        "go.mod" => {
            let text = String::from_utf8_lossy(bytes);
            let mut in_replace = false;
            for raw_line in text.lines() {
                let t = raw_line.split("//").next().unwrap_or("").trim();
                if t.is_empty() {
                    continue;
                }
                if t.starts_with("replace (") || t == "replace(" {
                    in_replace = true;
                    continue;
                }
                if in_replace && t == ")" {
                    in_replace = false;
                    continue;
                }
                let candidate = if let Some(rest) = t.strip_prefix("replace ") {
                    Some(rest.trim())
                } else if in_replace {
                    Some(t)
                } else {
                    None
                };
                if let Some(c) = candidate {
                    if let Some((_, rhs)) = c.split_once("=>") {
                        let rhs = rhs.trim();
                        if !rhs.starts_with("./")
                            && !rhs.starts_with("../")
                            && !rhs.starts_with('/')
                        {
                            hits.push((
                                "LOCKFILE_UNTRUSTED_URL".into(),
                                Severity::Yellow,
                                "go.mod contains external `replace` directive".into(),
                                "Go module replace directives can redirect trusted imports to a fork".into(),
                                t.to_string(),
                            ));
                        }
                    }
                }
            }
        }
        "composer.lock" => {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
                for section in ["packages", "packages-dev"] {
                    if let Some(arr) = val.get(section).and_then(|v| v.as_array()) {
                        for pkg in arr {
                            for field in ["dist", "source"] {
                                if let Some(u) = pkg
                                    .get(field)
                                    .and_then(|d| d.get("url"))
                                    .and_then(|v| v.as_str())
                                {
                                    let low = u.to_ascii_lowercase();
                                    if low.starts_with("http://") {
                                        hits.push((
                                            "LOCKFILE_UNTRUSTED_URL".into(),
                                            Severity::Red,
                                            "composer.lock downloads package over plaintext HTTP"
                                                .into(),
                                            "Insecure composer package download URL".into(),
                                            u.to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "bun.lock" | "gemfile.lock" => {
            let text = String::from_utf8_lossy(bytes);
            for raw_line in text.lines() {
                let t = raw_line.trim();
                let low = t.to_ascii_lowercase();
                if low.contains("git+http://")
                    || low.contains("git+https://")
                    || low.contains("http://")
                {
                    hits.push((
                        "LOCKFILE_GIT_DEPENDENCY".into(),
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
        .map(|c| {
            let spec = c
                .new_oid
                .clone()
                .unwrap_or_else(|| format!("{rev}:{}", c.path));
            (c.path.clone(), spec)
        })
        .collect();

    let lockfiles: Vec<(String, String)> = changed
        .iter()
        .filter(|c| c.status != "D" && is_lockfile_path(&c.path))
        .map(|c| {
            let spec = c
                .new_oid
                .clone()
                .unwrap_or_else(|| format!("{rev}:{}", c.path));
            (c.path.clone(), spec)
        })
        .collect();

    run_external_pairs(repo, &workflows, &lockfiles)
}

/// Zero-git-subprocess external scanner runner operating directly on preloaded in-memory blobs!
pub fn run_external_scanners_from_blobs(
    workflows: &[(&str, &[u8])],
    lockfiles: &[(&str, &[u8])],
) -> Vec<Finding> {
    let do_zizmor = !workflows.is_empty() && has_zizmor();
    let do_osv = !lockfiles.is_empty();

    match (do_zizmor, do_osv) {
        (false, false) => Vec::new(),
        (true, false) => run_zizmor_from_blobs(workflows),
        (false, true) => run_osv_checks_from_blobs(lockfiles),
        (true, true) => std::thread::scope(|s| {
            let z_handle = s.spawn(|| run_zizmor_from_blobs(workflows));
            let mut out = run_osv_checks_from_blobs(lockfiles);
            if let Ok(z_findings) = z_handle.join() {
                out.extend(z_findings);
            }
            out
        }),
    }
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
        // Isolate per-index subdirectory to prevent Windows/macOS case-collision overwrites (`A.yml` vs `a.yml`)
        let dest = base_dir.join(idx.to_string()).join(rel);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&dest, bytes).is_ok() {
            extracted.push(dest);
        }
    });

    extracted
}

fn write_in_memory_blobs_to_dir(
    items: &[(&str, &[u8])],
    base_dir: &Path,
) -> Vec<std::path::PathBuf> {
    let mut extracted = Vec::with_capacity(items.len());
    for (idx, &(rel, bytes)) in items.iter().enumerate() {
        if !is_safe_rel_path(rel) {
            continue;
        }
        let dest = base_dir.join(idx.to_string()).join(rel);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(&dest, bytes).is_ok() {
            extracted.push(dest);
        }
    }
    extracted
}

fn run_cmd_with_timeout(mut cmd: Command, timeout: Duration) -> Option<Vec<u8>> {
    crate::process::capture(&mut cmd, timeout, 16 * 1024 * 1024, None)
        .ok()
        .map(|out| out.stdout)
}

fn run_zizmor_from_blobs(items: &[(&str, &[u8])]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = write_in_memory_blobs_to_dir(items, tmp.path());
    run_zizmor_on_extracted(&extracted, items.first().map(|(p, _)| (*p).to_string()))
}

fn run_zizmor(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = extract_blobs_to_dir(repo, items, tmp.path());
    run_zizmor_on_extracted(&extracted, items.first().map(|(p, _)| p.clone()))
}

fn run_zizmor_on_extracted(
    extracted: &[std::path::PathBuf],
    first_file: Option<String>,
) -> Vec<Finding> {
    if extracted.is_empty() {
        return Vec::new();
    }

    let mut cmd = Command::new("zizmor");
    cmd.args(["--offline", "--no-config", "--no-ignores", "--format", "json", "--"]);
    for f in extracted {
        cmd.arg(f);
    }

    let Some(stdout_bytes) = run_cmd_with_timeout(cmd, external_timeout()) else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    if let Some(arr) = val.as_array() {
        let mut critical_idents: BTreeSet<String> = BTreeSet::new();
        let mut info_idents: BTreeSet<String> = BTreeSet::new();
        let mut high = 0usize;
        for item in arr {
            let ident = item.get("ident").and_then(|v| v.as_str()).unwrap_or("");
            let sev = item
                .pointer("/determinations/severity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let conf = item
                .pointer("/determinations/confidence")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let is_high = sev.eq_ignore_ascii_case("High") || sev.eq_ignore_ascii_case("Critical");
            if matches!(ident, "dangerous-triggers" | "unsecure-commands")
                || (matches!(ident, "template-injection" | "bot-conditions")
                    && is_high
                    && conf.eq_ignore_ascii_case("High"))
            {
                critical_idents.insert(ident.to_string());
            } else if is_high {
                high += 1;
                if !ident.is_empty() {
                    info_idents.insert(ident.to_string());
                }
            }
        }
        if !critical_idents.is_empty() {
            let list: Vec<String> = critical_idents.into_iter().collect();
            out.push(Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_RISK".into(),
                severity: Severity::Yellow,
                title: format!("zizmor flagged CI workflow risk: {}", list.join(", ")),
                detail: format!(
                    "Scanned {} workflow file(s) in quarantine (runs on GitHub CI, not local clone)",
                    extracted.len()
                ),
                file: first_file.clone(),
                line: None,
                snippet: None,
            });
        }
        if high > 0 {
            let sample: Vec<String> = info_idents.into_iter().take(4).collect();
            let suffix = if sample.is_empty() {
                String::new()
            } else {
                format!(" ({})", sample.join(", "))
            };
            // CI hygiene findings like `unpinned-uses` (`actions/checkout@v4`) do not run on local clone
            // and should not force healthy OSS repos from GREEN to YELLOW.
            out.push(Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_FINDING".into(),
                severity: Severity::Info,
                title: format!(
                    "zizmor noted {} CI hygiene finding(s){suffix}",
                    high
                ),
                detail: format!(
                    "Scanned {} workflow file(s) in quarantine (CI-side only, never runs on local clone)",
                    extracted.len()
                ),
                file: first_file,
                line: None,
                snippet: None,
            });
        }
    }
    out
}

fn run_osv_checks_from_blobs(items: &[(&str, &[u8])]) -> Vec<Finding> {
    let has_go_mod = items.iter().any(|(p, _)| lockfile_name(p) == "go.mod");
    let mut pkgs: HashSet<(String, String, String)> = HashSet::new();
    let mut parsed_files = 0usize;
    let mut first_native: Option<String> = None;
    let mut fallback_blobs: Vec<(&str, &[u8])> = Vec::new();

    for &(path, bytes) in items {
        let name = lockfile_name(path);
        if name == "go.sum" && has_go_mod {
            continue;
        }
        if is_natively_parsed_lockfile(&name) {
            if first_native.is_none() {
                first_native = Some(path.to_string());
            }
            parsed_files += 1;
            parse_lockfile_packages(&name, bytes, &mut pkgs);
        } else {
            fallback_blobs.push((path, bytes));
        }
    }

    let mut findings = Vec::new();
    if !pkgs.is_empty() {
        findings.extend(query_osv_batch_native(&pkgs, parsed_files, first_native));
    }
    if !fallback_blobs.is_empty() && has_osv_scanner() {
        findings.extend(run_osv_scanner_cli_from_blobs(&fallback_blobs));
    }
    findings
}

fn run_osv_checks(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let has_go_mod = items.iter().any(|(p, _)| lockfile_name(p) == "go.mod");
    let mut native_items = Vec::new();
    let mut fallback_items = Vec::new();

    for item in items {
        let name = lockfile_name(&item.0);
        // Prefer active `go.mod` dependency graph over historical MVS entries in `go.sum`
        if name == "go.sum" && has_go_mod {
            continue;
        }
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

type OsvPkgKey = (String, String, String);

const DEFAULT_OSV_CACHE_TTL_SECS: u64 = 900; // 15 minutes
const MAX_OSV_CACHE_ENTRIES: usize = 25_000;
const MAX_OSV_CACHE_BYTES: usize = 16 * 1024 * 1024;

struct OsvCacheState {
    cache_path: Option<PathBuf>,
    entries: HashMap<OsvPkgKey, (u64, Vec<String>)>,
}

fn osv_cache_ttl_secs() -> u64 {
    std::env::var("FRISK_OSV_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_OSV_CACHE_TTL_SECS)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn osv_disk_cache_path() -> Option<PathBuf> {
    config::config_dir().ok().map(|d| d.join("osv-cache.tsv"))
}

fn load_osv_disk_cache(path: &Path, now: u64, ttl: u64) -> HashMap<OsvPkgKey, (u64, Vec<String>)> {
    let mut map = HashMap::new();
    if ttl == 0 {
        return map;
    }
    // A companion lock also serializes readers on WSL mounts, where an
    // overlapping rename can briefly make the target unavailable.
    let Ok(_lock) = crate::file_lock::open_locked(&path.with_extension("tsv.lock"), true) else {
        return map;
    };
    let Ok(file) = fs::File::open(path) else {
        return map;
    };
    let Ok(raw) = crate::process::read_limited(file, MAX_OSV_CACHE_BYTES) else {
        return map;
    };
    let Ok(raw) = std::str::from_utf8(&raw) else {
        return map;
    };
    for line in raw.lines() {
        let mut parts = line.splitn(5, '\t');
        let (Some(eco), Some(name), Some(ver), Some(ts_s), Some(ids_s)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Ok(ts) = ts_s.parse::<u64>() else {
            continue;
        };
        if ts > now || now - ts >= ttl {
            continue;
        }
        let ids: Vec<String> = if ids_s.is_empty() {
            Vec::new()
        } else {
            ids_s
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        };
        map.insert(
            (eco.to_string(), name.to_string(), ver.to_string()),
            (ts, ids),
        );
        if map.len() >= MAX_OSV_CACHE_ENTRIES {
            break;
        }
    }
    map
}

fn save_osv_disk_cache(
    path: &Path,
    entries: &HashMap<OsvPkgKey, (u64, Vec<String>)>,
    now: u64,
    ttl: u64,
) {
    if ttl == 0 {
        return;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let mut buf = String::with_capacity(entries.len() * 48);
    for ((eco, name, ver), (ts, ids)) in entries {
        if now.saturating_sub(*ts) >= ttl {
            continue;
        }
        if eco.contains(['\t', '\n', '\r'])
            || name.contains(['\t', '\n', '\r'])
            || ver.contains(['\t', '\n', '\r'])
            || ids.iter().any(|id| id.contains([',', '\t', '\n', '\r']))
        {
            continue;
        }
        buf.push_str(eco);
        buf.push('\t');
        buf.push_str(name);
        buf.push('\t');
        buf.push_str(ver);
        buf.push('\t');
        buf.push_str(&ts.to_string());
        buf.push('\t');
        for (idx, id) in ids.iter().enumerate() {
            if idx > 0 {
                buf.push(',');
            }
            buf.push_str(id);
        }
        buf.push('\n');
        if buf.len() > MAX_OSV_CACHE_BYTES {
            return;
        }
    }
    let Ok(_lock) = crate::file_lock::open_locked(&path.with_extension("tsv.lock"), true) else {
        return;
    };
    // A unique same-directory file lets readers see a complete old or new snapshot.
    if let Ok(mut temp) = tempfile::NamedTempFile::new_in(parent) {
        if temp.write_all(buf.as_bytes()).is_ok() {
            let _ = temp.persist(path);
        }
    }
}

fn osv_cache() -> &'static Mutex<OsvCacheState> {
    static CACHE: OnceLock<Mutex<OsvCacheState>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(OsvCacheState {
            cache_path: None,
            entries: HashMap::new(),
        })
    })
}

fn query_osv_batch_native(
    pkgs: &HashSet<OsvPkgKey>,
    file_count: usize,
    first_file: Option<String>,
) -> Vec<Finding> {
    let mut mal_ids: BTreeSet<String> = BTreeSet::new();
    let mut cve_ids: BTreeSet<String> = BTreeSet::new();
    let mut uncached_keys: Vec<OsvPkgKey> = Vec::new();
    let now = now_unix_secs();
    let ttl = osv_cache_ttl_secs();
    let disk_path = osv_disk_cache_path();

    if let Ok(mut guard) = osv_cache().lock() {
        // Reload cache cleanly if FRISK_DATA_DIR changed (keeps tests isolated) or first access
        if ttl > 0 && guard.cache_path != disk_path {
            guard.entries = disk_path
                .as_deref()
                .map(|p| load_osv_disk_cache(p, now, ttl))
                .unwrap_or_default();
            guard.cache_path = disk_path.clone();
        }
        for key in pkgs {
            let hit = guard
                .entries
                .get(key)
                .filter(|(ts, _)| ttl == 0 || now.saturating_sub(*ts) < ttl);
            if let Some((_, cached_ids)) = hit {
                for id in cached_ids {
                    if id.starts_with("MAL-") {
                        mal_ids.insert(id.clone());
                    } else if !id.is_empty() {
                        cve_ids.insert(id.clone());
                    }
                }
            } else {
                uncached_keys.push(key.clone());
            }
        }
    } else {
        uncached_keys.extend(pkgs.iter().cloned());
    }

    // api.osv.dev latency scales linearly with batch size (~675ms for 1, ~800ms for 100, ~2375ms for 950).
    // Splitting into parallel 200-package batches cuts cold large-lockfile lookup from ~2.4s to ~0.85s!
    const CHUNK_SIZE: usize = 200;
    const MAX_CONCURRENT_CHUNKS: usize = 6;
    const MAX_QUERIES_PER_SCAN: usize = CHUNK_SIZE * MAX_CONCURRENT_CHUNKS * 5;
    let mut any_failed = uncached_keys.len() > MAX_QUERIES_PER_SCAN;
    if any_failed {
        uncached_keys.sort_unstable();
        uncached_keys.truncate(MAX_QUERIES_PER_SCAN);
    }

    if !uncached_keys.is_empty() {
        let started = std::time::Instant::now();
        let chunks: Vec<&[OsvPkgKey]> = uncached_keys.chunks(CHUNK_SIZE).collect();
        let mut chunk_results: Vec<Option<Vec<Vec<String>>>> = Vec::with_capacity(chunks.len());
        if chunks.len() == 1 {
            chunk_results.push(post_osv_chunk_per_pkg(chunks[0]));
        } else {
            for wave in chunks.chunks(MAX_CONCURRENT_CHUNKS) {
                if started.elapsed() >= external_timeout() {
                    any_failed = true;
                    break;
                }
                let wave_res: Vec<Option<Vec<Vec<String>>>> = std::thread::scope(|s| {
                    let handles: Vec<_> = wave
                        .iter()
                        .map(|c| s.spawn(move || post_osv_chunk_per_pkg(c)))
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().ok().flatten())
                        .collect()
                });
                chunk_results.extend(wave_res);
            }
        }

        let mut new_cache_entries: Vec<(OsvPkgKey, Vec<String>)> = Vec::new();
        for (chunk_keys, res) in chunks.into_iter().zip(chunk_results) {
            match res {
                Some(per_pkg_ids) => {
                    for (key, ids) in chunk_keys.iter().zip(per_pkg_ids) {
                        for id in &ids {
                            if id.starts_with("MAL-") {
                                mal_ids.insert(id.clone());
                            } else if !id.is_empty() {
                                cve_ids.insert(id.clone());
                            }
                        }
                        new_cache_entries.push((key.clone(), ids));
                    }
                }
                None => any_failed = true,
            }
        }
        if !new_cache_entries.is_empty() {
            if let Ok(mut guard) = osv_cache().lock() {
                if guard.entries.len() + new_cache_entries.len() > MAX_OSV_CACHE_ENTRIES {
                    guard.entries.retain(|_, (ts, _)| now.saturating_sub(*ts) < ttl);
                    if guard.entries.len() + new_cache_entries.len() > MAX_OSV_CACHE_ENTRIES {
                        guard.entries.clear();
                    }
                }
                for (k, v) in new_cache_entries
                    .into_iter()
                    .take(MAX_OSV_CACHE_ENTRIES.saturating_sub(guard.entries.len()))
                {
                    guard.entries.insert(k, (now, v));
                }
                if ttl > 0 {
                    if let Some(ref p) = disk_path {
                        save_osv_disk_cache(p, &guard.entries, now, ttl);
                    }
                }
            }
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
        let sample: Vec<String> = cve_ids.iter().take(4).cloned().collect();
        // Confirmed malware (MAL-*) stays RED above; ordinary transitive CVEs are Info so healthy
        // OSS repos (ripgrep/fd/etc.) are not blocked from cloning/updating by upstream transitive advisories.
        out_findings.push(Finding {
            layer: "external:osv".into(),
            code: "OSV_VULNERABILITY".into(),
            severity: Severity::Info,
            title: format!(
                "OSV noted {} dependency advisory(ies): {}",
                cve_ids.len(),
                sample.join(", ")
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
    }
    if any_failed {
        out_findings.push(Finding {
            layer: "external:osv".into(),
            code: "OSV_API_UNAVAILABLE".into(),
            severity: Severity::Info,
            title: "OSV.dev batch API partially or fully unavailable (local scans completed)".into(),
            detail: format!(
                "Some of {} package(s) could not be checked within the OSV.dev request and time budgets ({}s per request)",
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

#[derive(Serialize)]
struct OsvPkgRef<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Serialize)]
struct OsvQueryItem<'a> {
    package: OsvPkgRef<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct OsvBatchReq<'a> {
    queries: Vec<OsvQueryItem<'a>>,
}

#[derive(Deserialize)]
struct OsvVulnRef {
    #[serde(default)]
    id: String,
}

#[derive(Deserialize)]
struct OsvResultItem {
    #[serde(default)]
    vulns: Vec<OsvVulnRef>,
}

#[derive(Deserialize)]
struct OsvBatchResp {
    #[serde(default)]
    results: Vec<OsvResultItem>,
}

fn post_osv_chunk_per_pkg(keys: &[OsvPkgKey]) -> Option<Vec<Vec<String>>> {
    let payload = OsvBatchReq {
        queries: keys
            .iter()
            .map(|(eco, name, ver)| OsvQueryItem {
                package: OsvPkgRef {
                    name: name.as_str(),
                    ecosystem: eco.as_str(),
                },
                version: ver.as_str(),
            })
            .collect(),
    };
    let body_bytes = serde_json::to_vec(&payload).ok()?;

    let resp = osv_http_agent()
        .post("https://api.osv.dev/v1/querybatch")
        .set("User-Agent", "frisk-supply-chain-scanner")
        .set("Content-Type", "application/json")
        .send_bytes(&body_bytes)
        .ok()?;

    let response = crate::process::read_limited(resp.into_reader(), 4 * 1024 * 1024).ok()?;
    let body: OsvBatchResp = serde_json::from_slice(&response).ok()?;
    if body.results.len() != keys.len() {
        return None;
    }
    let mut per_pkg = Vec::with_capacity(body.results.len());
    for r in body.results {
        let ids: Vec<String> = r
            .vulns
            .into_iter()
            .filter_map(|v| if v.id.is_empty() { None } else { Some(v.id) })
            .collect();
        per_pkg.push(ids);
    }
    Some(per_pkg)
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
    let before_len = out.len();
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for (k, entry) in pkgs {
            if let Some(pos) = k.rfind("node_modules/") {
                let path_name = &k[pos + "node_modules/".len()..];
                // Respect npm alias real package name (`entry["name"]`), preventing MAL-* alias bypass
                let pkg_name = entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(path_name);
                if !pkg_name.is_empty() {
                    if let Some(ver) = entry.get("version").and_then(|v| v.as_str()) {
                        if !ver.is_empty() {
                            out.insert(("npm".into(), pkg_name.into(), ver.into()));
                        }
                    }
                }
            }
        }
        if out.len() > before_len {
            return;
        }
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
            // Strip pnpm v6 peer-dependency suffix (`_peer@ver`) before parsing `@ver`
            let key = key.split('_').next().unwrap_or(key);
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
            } else if let Some(slash_pos) = key.rfind('/') {
                // pnpm v5 format: `/pkg/1.2.3` or `/@scope/pkg/1.2.3`
                let name = &key[..slash_pos];
                let ver = &key[slash_pos + 1..];
                if !name.is_empty()
                    && ver.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                {
                    out.insert(("npm".into(), name.into(), ver.into()));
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
    if let Ok(doc) = toml::from_str::<toml::Value>(text) {
        if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
            for pkg in pkgs {
                let name = pkg.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let ver = pkg.get("version").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() || ver.is_empty() {
                    continue;
                }
                if require_source && pkg.get("source").is_none() {
                    continue;
                }
                // Skip local editable/virtual workspace packages in `uv.lock`
                if let Some(src_tbl) = pkg.get("source").and_then(|v| v.as_table()) {
                    if src_tbl.contains_key("virtual")
                        || src_tbl.contains_key("editable")
                        || src_tbl.contains_key("path")
                    {
                        continue;
                    }
                }
                out.insert((ecosystem.into(), name.into(), ver.into()));
            }
        }
    }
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
            let rhs = rhs.trim_start_matches('=');
            let ver = rhs
                .split(|c: char| c.is_whitespace() || c == ',' || c == '\\')
                .next()
                .unwrap_or("")
                .trim();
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

fn run_osv_scanner_cli_from_blobs(items: &[(&str, &[u8])]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = write_in_memory_blobs_to_dir(items, tmp.path());
    run_osv_scanner_on_dir(
        tmp.path(),
        extracted.len(),
        items.first().map(|(p, _)| (*p).to_string()),
    )
}

fn run_osv_scanner_cli(repo: &Path, items: &[(String, String)]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let extracted = extract_blobs_to_dir(repo, items, tmp.path());
    run_osv_scanner_on_dir(
        tmp.path(),
        extracted.len(),
        items.first().map(|(p, _)| p.clone()),
    )
}

fn run_osv_scanner_on_dir(
    dir: &Path,
    extracted_count: usize,
    first_file: Option<String>,
) -> Vec<Finding> {
    if extracted_count == 0 {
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
        "--",
    ])
    .arg(dir);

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
                extracted_count
            ),
            file: first_file,
            line: None,
            snippet: None,
        }];
    };

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    let mut mal_ids: BTreeSet<String> = BTreeSet::new();
    let mut cve_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(results) = val.get("results").and_then(|r| r.as_array()) {
        for r in results {
            if let Some(pkgs) = r.get("packages").and_then(|p| p.as_array()) {
                for pkg in pkgs {
                    if let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) {
                        for v in vulns {
                            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").trim();
                            if id.is_empty() {
                                continue;
                            }
                            if id.starts_with("MAL-") {
                                mal_ids.insert(id.to_string());
                            } else {
                                cve_ids.insert(id.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out_findings = Vec::new();
    if !mal_ids.is_empty() {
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
                extracted_count
            ),
            file: first_file.clone(),
            line: None,
            snippet: None,
        });
    }
    if !cve_ids.is_empty() {
        out_findings.push(Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_VULNERABILITY".into(),
            severity: Severity::Info,
            title: format!(
                "osv-scanner noted {} dependency advisory(ies): {}",
                cve_ids.len(),
                cve_ids.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            ),
            detail: format!(
                "Scanned {} lockfile(s) against OSV.dev in quarantine",
                extracted_count
            ),
            file: first_file,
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
    fn https_host_parser_rejects_non_ascii_prefix_without_panicking() {
        assert_eq!(extract_https_host("пример://example.test"), None);
        assert_eq!(extract_https_host("ab😀é://example.test"), None);
        assert_eq!(
            extract_https_host("HTTPS://example.test/file").as_deref(),
            Some("example.test")
        );
    }

    #[test]
    fn osv_cache_concurrent_writers_publish_complete_snapshots() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("osv-cache.tsv");
        let snapshot = |tag: usize| -> HashMap<_, _> {
            (0..100)
                .map(|pkg| {
                    (
                        ("npm".into(), pkg.to_string(), "1".into()),
                        (10, vec![tag.to_string()]),
                    )
                })
                .collect()
        };
        save_osv_disk_cache(&path, &snapshot(0), 10, 60);
        assert_eq!(load_osv_disk_cache(&path, 10, 60), snapshot(0));
        std::thread::scope(|scope| {
            for tag in 1..=8 {
                let path = &path;
                let entries = snapshot(tag);
                scope.spawn(move || {
                    for _ in 0..8 {
                        save_osv_disk_cache(path, &entries, 10, 60);
                    }
                });
            }
            for _ in 0..40 {
                let data = load_osv_disk_cache(&path, 10, 60);
                assert_eq!(data.len(), 100);
                let first = &data.values().next().unwrap().1;
                assert!(data.values().all(|(_, tag)| tag == first));
            }
        });
        assert_eq!(load_osv_disk_cache(&path, 10, 60).len(), 100);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
        save_osv_disk_cache(&path, &snapshot(9), 10, 60);
        assert_eq!(load_osv_disk_cache(&path, 10, 60), snapshot(9));
    }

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

    #[test]
    fn url_validators_and_all_lockfile_formats_resist_evasion() {
        // Strict host matching (no substring/HTTP/userinfo bypass)
        assert!(is_trusted_npm_url("https://registry.npmjs.org/zod/-/zod-3.23.8.tgz"));
        assert!(is_trusted_npm_url("https://registry.npmjs.org:443/zod/-/zod-3.23.8.tgz"));
        assert!(!is_trusted_npm_url("https://evil.com/registry.npmjs.org/zod.tgz"));
        assert!(!is_trusted_npm_url("http://registry.npmjs.org/zod/-/zod.tgz"));
        assert!(!is_trusted_npm_url("https://registry.npmjs.org@evil.com/zod.tgz"));

        // Cargo.lock: sparse+ crates.io trusted, sparse+ custom RED, github git+ Yellow, non-github git+ Red
        let cargo_ok = b"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n";
        assert!(detect_untrusted_lockfile_urls("cargo.lock", cargo_ok).is_empty());
        let cargo_evil = b"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://evil.tld/index\"\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/org/repo.git#abc\"\n[[package]]\nname = \"c\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.tld/repo.git#abc\"\n";
        let chits = detect_untrusted_lockfile_urls("cargo.lock", cargo_evil);
        assert_eq!(chits.len(), 3);
        assert_eq!(chits[0].1, Severity::Red);
        assert_eq!((chits[1].0.as_str(), chits[1].1), ("LOCKFILE_GIT_DEPENDENCY", Severity::Yellow));
        assert_eq!((chits[2].0.as_str(), chits[2].1), ("LOCKFILE_UNTRUSTED_URL", Severity::Red));

        // uv.lock inline table hijack + virtual package skipping for OSV
        let uv_lock = b"[[package]]\nname = \"my-app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n[[package]]\nname = \"trojan\"\nversion = \"1.0.0\"\nsource = { registry = \"https://evil-pypi.tld/simple\" }\n";
        let uhits = detect_untrusted_lockfile_urls("uv.lock", uv_lock);
        assert_eq!(uhits.len(), 1);
        assert_eq!(uhits[0].1, Severity::Red);
        let mut upkgs = HashSet::new();
        parse_lockfile_packages("uv.lock", uv_lock, &mut upkgs);
        assert!(!upkgs.contains(&("PyPI".into(), "my-app".into(), "0.1.0".into())));
        assert!(upkgs.contains(&("PyPI".into(), "trojan".into(), "1.0.0".into())));

        // pnpm-lock.yaml flow tarball hijack + v6/v5 peer suffix parsing
        let pnpm_flow = b"lockfileVersion: '6.0'\npackages:\n  /@scope/pkg@1.2.3(react@18.0.0):\n    resolution: {tarball: https://evil.tld/pkg.tgz}\n  /chalk@5.3.0_ts@5.0:\n    resolution: {}\n";
        let phits = detect_untrusted_lockfile_urls("pnpm-lock.yaml", pnpm_flow);
        assert_eq!(phits.len(), 1);
        assert_eq!(phits[0].1, Severity::Red);
        let mut ppkgs = HashSet::new();
        parse_lockfile_packages("pnpm-lock.yaml", pnpm_flow, &mut ppkgs);
        assert!(ppkgs.contains(&("npm".into(), "@scope/pkg".into(), "1.2.3".into())));
        assert!(ppkgs.contains(&("npm".into(), "chalk".into(), "5.3.0".into())));

        // package-lock.json npm alias (`entry["name"]`) + nested v1 dependencies + git://
        let npm_alias = br#"{"packages":{"node_modules/safe-alias":{"name":"real-evil-pkg","version":"1.2.3","resolved":"git://evil.tld/p.git"}},"dependencies":{"outer":{"dependencies":{"inner":{"resolved":"https://evil.tld/in.tgz"}}}}}"#;
        let nhits = detect_untrusted_lockfile_urls("package-lock.json", npm_alias);
        assert_eq!(nhits.len(), 2);
        assert!(nhits.iter().all(|h| h.1 == Severity::Red));
        let mut npkgs = HashSet::new();
        parse_lockfile_packages("package-lock.json", npm_alias, &mut npkgs);
        assert!(npkgs.contains(&("npm".into(), "real-evil-pkg".into(), "1.2.3".into())));

        // requirements.txt `--index-url=` / `-i` & `===` parsing
        let reqs_eq = b"--index-url=https://evil.tld/simple\nfoo===2.0.0\n";
        assert!(!detect_untrusted_lockfile_urls("requirements.txt", reqs_eq).is_empty());
        let mut rpkgs = HashSet::new();
        parse_lockfile_packages("requirements.txt", reqs_eq, &mut rpkgs);
        assert!(rpkgs.contains(&("PyPI".into(), "foo".into(), "2.0.0".into())));

        // go.mod multiline replace block (local allowed, external flagged)
        let gomod = b"module example.com/app\nreplace (\n  example.com/local => ./local\n  golang.org/x/crypto => github.com/fork/crypto v0.0.1\n)\n";
        let ghits = detect_untrusted_lockfile_urls("go.mod", gomod);
        assert_eq!(ghits.len(), 1);

        // composer.lock benign `homepage` HTTP is NOT flagged, `dist.url` HTTP IS flagged
        let comp_ok = br#"{"packages":[{"name":"a/b","homepage":"http://example.com","dist":{"url":"https://api.github.com/repos/a/b/zipball/1"}}]}"#;
        assert!(detect_untrusted_lockfile_urls("composer.lock", comp_ok).is_empty());
        let comp_bad = br#"{"packages":[{"name":"a/b","dist":{"url":"http://evil.tld/a.zip"}}]}"#;
        assert_eq!(detect_untrusted_lockfile_urls("composer.lock", comp_bad).len(), 1);

        // yarn.lock Berry resolution URL hijack
        let yarn_bad = b"\"foo@npm:^1.0.0\":\n  resolution: \"foo@https://evil.tld/foo.tgz\"\n";
        assert_eq!(detect_untrusted_lockfile_urls("yarn.lock", yarn_bad).len(), 1);

        // Safe relative extraction path guard
        assert!(is_safe_rel_path("a/b/package-lock.json"));
        assert!(!is_safe_rel_path("../escape"));
        assert!(!is_safe_rel_path("C:/Windows/System32"));
        assert!(!is_safe_rel_path("-flag/file"));
    }

    #[test]
    fn osv_disk_cache_roundtrip_and_ttl_expiry() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("osv-cache.tsv");
        let now = 2_000_000_000u64;
        let ttl = 900u64;

        let mut entries = HashMap::new();
        entries.insert(
            ("npm".into(), "chalk".into(), "5.3.0".into()),
            (now - 60, vec![]),
        );
        entries.insert(
            ("npm".into(), "evil-pkg".into(), "1.0.0".into()),
            (now - 30, vec!["MAL-2026-0001".into(), "GHSA-xxxx".into()]),
        );
        entries.insert(
            ("crates.io".into(), "stale".into(), "0.1.0".into()),
            (now - 1200, vec!["CVE-1".into()]),
        );

        save_osv_disk_cache(&path, &entries, now, ttl);
        let loaded = load_osv_disk_cache(&path, now, ttl);
        assert_eq!(loaded.len(), 2, "expired entry must be pruned");
        assert_eq!(
            loaded
                .get(&("npm".into(), "chalk".into(), "5.3.0".into()))
                .map(|(_, v)| v.as_slice()),
            Some(&[][..])
        );
        assert_eq!(
            loaded
                .get(&("npm".into(), "evil-pkg".into(), "1.0.0".into()))
                .map(|(_, v)| v.as_slice()),
            Some(&["MAL-2026-0001".to_string(), "GHSA-xxxx".to_string()][..])
        );
        assert!(load_osv_disk_cache(&path, now, 0).is_empty());
    }
}
