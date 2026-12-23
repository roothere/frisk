use crate::config;
use crate::git::{self, ChangedFile, TreeEntry};
use crate::scanner::{self, Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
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
    let candidates: [String; 3] = [format!("{bin}.exe"), format!("{bin}.cmd"), bin.to_string()];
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

/// Files selected by the Git audit for dependency inspection, including path-bearing manifests.
pub fn is_lockfile_path(path: &str) -> bool {
    let name = lockfile_name(path);
    is_natively_parsed_lockfile(&name) || is_dependency_manifest(&name)
}

fn is_dependency_manifest(name: &str) -> bool {
    matches!(name, "package.json" | "cargo.toml" | "pyproject.toml")
}

fn is_natively_parsed_lockfile(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "npm-shrinkwrap.json"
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

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !rel.starts_with('-')
        && !rel.contains(':')
        && !rel.chars().any(|c| c.is_control())
        && p.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Offline dependency source and path checks on changed Git blobs.
pub fn scan_lockfile_untrusted_urls(
    repo: &Path,
    rev: &str,
    changed: &[ChangedFile],
) -> Vec<Finding> {
    let items: Vec<_> = changed
        .iter()
        .filter(|c| c.status != "D" && is_lockfile_path(&c.path))
        .map(|c| {
            let spec = c
                .new_oid
                .clone()
                .unwrap_or_else(|| format!("{rev}:{}", c.path));
            (c.path.as_str(), spec)
        })
        .collect();
    let specs: Vec<_> = items.iter().map(|(_, spec)| spec.as_str()).collect();
    scan_dependency_specs(repo, &specs, |idx| items[idx].0)
}

/// Offline audit over already-loaded dependency files.
pub fn scan_lockfile_untrusted_urls_blobs(blobs: &[(&str, &[u8])]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(path, bytes) in blobs {
        findings.extend(dependency_findings(path, bytes, None));
    }
    findings
}

/// Offline dependency audit using direct blob OIDs.
pub fn scan_lockfile_untrusted_urls_from_tree(repo: &Path, tree: &[TreeEntry]) -> Vec<Finding> {
    let items: Vec<_> = tree
        .iter()
        .filter(|e| {
            e.mode != "160000"
                && e.mode != "120000"
                && e.size > 0
                && e.size <= MAX_EXTERNAL_BLOB_BYTES as u64
                && is_lockfile_path(&e.path)
        })
        .collect();
    let specs: Vec<_> = items.iter().map(|e| e.oid.as_str()).collect();
    scan_dependency_specs(repo, &specs, |idx| items[idx].path.as_str())
}

fn scan_dependency_specs<'a>(
    repo: &Path,
    specs: &[&str],
    path_at: impl Fn(usize) -> &'a str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !specs.is_empty() {
        let _ = git::cat_file_batch_each(repo, specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
            findings.extend(dependency_findings(path_at(idx), bytes, None));
        });
    }
    findings
}

type LockHit = (&'static str, Severity, String, String, String);

fn dependency_findings(
    path: &str,
    bytes: &[u8],
    packages: Option<&mut HashSet<OsvPkgKey>>,
) -> Vec<Finding> {
    let mut hits = Vec::new();
    inspect_dependency_file(path, bytes, Some(&mut hits), packages);
    let path_low = path.replace('\\', "/").to_ascii_lowercase();
    let test_fixture = scanner::is_test_or_fixture_path(&path_low);
    let mut findings: Vec<Finding> = Vec::new();
    for (code, severity, title, detail, evidence) in hits {
        let finding = Finding {
            layer: "payload".into(),
            code: code.into(),
            severity: if test_fixture && severity == Severity::Red {
                Severity::Yellow
            } else {
                severity
            },
            title,
            detail,
            file: Some(path.into()),
            line: None,
            snippet: Some(scanner::sanitize_for_agent(&evidence, 140)),
        };
        if let Some(previous) = findings.iter_mut().find(|f| f.code == code) {
            if finding.severity > previous.severity {
                *previous = finding;
            }
        } else {
            findings.push(finding);
        }
    }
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
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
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
    if let Some(rest) = stripped
        .strip_prefix("ssh://git@")
        .or_else(|| stripped.strip_prefix("git@"))
    {
        return rest.split(['/', ':']).next() == Some("github.com");
    }
    false
}

struct DependencyAudit<'a> {
    path: &'a str,
    hits: Option<&'a mut Vec<LockHit>>,
    packages: Option<&'a mut HashSet<OsvPkgKey>>,
}

impl DependencyAudit<'_> {
    fn package(&mut self, ecosystem: &str, name: &str, version: &str) {
        if let Some(packages) = self.packages.as_mut() {
            if !name.is_empty() && !version.is_empty() {
                packages.insert((ecosystem.into(), name.into(), version.into()));
            }
        }
    }

    fn hit(
        &mut self,
        code: &'static str,
        severity: Severity,
        title: &str,
        detail: &str,
        evidence: &str,
    ) {
        if let Some(hits) = self.hits.as_mut() {
            // Lockfiles under tests/fixtures intentionally exercise hostile registry/URL cases.
            let path_low = self.path.replace('\\', "/").to_ascii_lowercase();
            let severity = if severity == Severity::Red
                && scanner::is_test_or_fixture_path(&path_low)
            {
                Severity::Yellow
            } else {
                severity
            };
            // Keep one example per finding code and retain the strongest severity.
            if let Some(previous) = hits.iter_mut().find(|h| h.0 == code) {
                if previous.1 < severity {
                    *previous = (code, severity, title.into(), detail.into(), evidence.into());
                }
            } else {
                hits.push((code, severity, title.into(), detail.into(), evidence.into()));
            }
        }
    }

    fn local_path(&mut self, path: &str) {
        if self.hits.is_some() && path_escapes(self.path, path) {
            self.hit(
                "DEPENDENCY_PATH_ESCAPE",
                Severity::Red,
                "Dependency path escapes the repository",
                "Installation can read or run dependency code outside the audited Git tree",
                path,
            );
        }
    }

    fn npm_source(&mut self, source: &str, integrity: bool) -> Option<Severity> {
        self.hits.as_ref()?;
        let source = source.trim();
        if let Some(path) = strip_file_reference(source) {
            self.local_path(path);
            return None;
        }
        if is_git_ref(source) {
            let github = is_trusted_github_git_url(source)
                || source
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("github:"));
            let severity = if github {
                Severity::Yellow
            } else {
                Severity::Red
            };
            self.hit(
                if github {
                    "LOCKFILE_GIT_DEPENDENCY"
                } else {
                    "LOCKFILE_UNTRUSTED_URL"
                },
                severity,
                "Dependency resolves directly from Git",
                "Git dependencies bypass registry tarball verification",
                source,
            );
            return Some(severity);
        }
        if is_web_url(source) && extract_https_host(source).as_deref() == Some("codeload.github.com") {
            self.hit(
                "LOCKFILE_GIT_DEPENDENCY",
                Severity::Yellow,
                "Dependency resolves from a GitHub source tarball",
                "GitHub codeload tarballs bypass npm registry verification but are commit-pinned source archives",
                source,
            );
            return Some(Severity::Yellow);
        }
        if is_web_url(source) && !is_trusted_npm_url(source) {
            let sev = if integrity {
                Severity::Yellow
            } else {
                Severity::Red
            };
            self.hit(
                "LOCKFILE_UNTRUSTED_URL",
                sev,
                "Dependency resolves from a non-default tarball host",
                if integrity {
                    "Custom tarball host with an integrity pin — review source"
                } else {
                    "A custom tarball can substitute package contents under the expected package name"
                },
                source,
            );
            if !integrity {
                self.hit(
                    "LOCKFILE_MISSING_INTEGRITY",
                    Severity::Red,
                    "External tarball has no integrity pin",
                    "The lockfile contains no integrity checksum for this external download",
                    source,
                );
            }
            return Some(sev);
        }
        None
    }
}

fn inspect_dependency_file(
    path: &str,
    bytes: &[u8],
    hits: Option<&mut Vec<LockHit>>,
    packages: Option<&mut HashSet<OsvPkgKey>>,
) {
    if bytes.len() > MAX_EXTERNAL_BLOB_BYTES {
        return;
    }
    let name = lockfile_name(path);
    let mut audit = DependencyAudit {
        path,
        hits,
        packages,
    };
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let text = || String::from_utf8_lossy(bytes);
    match name.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" | "package.json" | "composer.lock" => {
            if let Ok(doc) = serde_json::from_slice::<Json>(bytes) {
                match name.as_str() {
                    "package.json" => inspect_npm_manifest(&doc, &mut audit),
                    "composer.lock" => inspect_composer_lock(&doc, &mut audit),
                    _ => inspect_npm_lock(&doc, &mut audit),
                }
            }
        }
        "bun.lock" => {
            if let Some(doc) = parse_jsonc(bytes) {
                inspect_bun_lock(&doc, &mut audit);
            }
        }
        "yarn.lock" => inspect_yarn_lock(&text(), &mut audit),
        "pnpm-lock.yaml" => inspect_pnpm_lock(&text(), &mut audit),
        "gemfile.lock" => inspect_gem_lock(&text(), &mut audit),
        "cargo.toml" | "pyproject.toml" | "cargo.lock" | "uv.lock" | "poetry.lock" => {
            if let Ok(doc) = toml::from_str::<toml::Value>(&text()) {
                match name.as_str() {
                    "cargo.toml" => inspect_cargo_manifest(&doc, &mut audit),
                    "pyproject.toml" => inspect_python_manifest(&doc, &mut audit),
                    _ => {
                        if audit.packages.is_some() {
                            inspect_toml_packages(&doc, &name, &mut audit);
                        }
                        if let Some(hits) = audit.hits {
                            inspect_other_lockfile_urls(&name, bytes, Some(&doc), hits);
                        }
                    }
                }
            }
        }
        _ => {
            if let Some(packages) = audit.packages {
                match name.as_str() {
                    "requirements.txt" => parse_requirements_txt(&text(), packages),
                    "go.mod" => parse_go_mod(&text(), packages),
                    "go.sum" => parse_go_sum(&text(), packages),
                    _ => {}
                }
            }
            if let Some(hits) = audit.hits {
                inspect_other_lockfile_urls(&name, bytes, None, hits);
            }
        }
    }
}

fn is_web_url(source: &str) -> bool {
    source
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || source
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

fn is_git_ref(source: &str) -> bool {
    [
        "git+",
        "git://",
        "ssh://",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
    ]
    .iter()
    .any(|p| {
        source
            .get(..p.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(p))
    }) || (is_web_url(source)
        && source
            .split(['?', '#'])
            .next()
            .is_some_and(|s| s.ends_with(".git")))
}

fn strip_file_reference(path: &str) -> Option<&str> {
    ["file:", "link:", "portal:"]
        .into_iter()
        .find_map(|prefix| {
            path.get(..prefix.len())
                .filter(|s| s.eq_ignore_ascii_case(prefix))
                .map(|_| &path[prefix.len()..])
        })
}

fn percent_decode(text: &str) -> std::borrow::Cow<'_, str> {
    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    if !text.contains('%') {
        return text.into();
    }
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [byte, ..] = rest {
        if let [b'%', hi, lo, tail @ ..] = rest {
            if let (Some(hi), Some(lo)) = (hex(*hi), hex(*lo)) {
                decoded.push(hi * 16 + lo);
                rest = tail;
                continue;
            }
        }
        decoded.push(*byte);
        rest = &rest[1..];
    }
    String::from_utf8(decoded).map_or_else(|_| text.into(), Into::into)
}

fn path_escapes(manifest: &str, path: &str) -> bool {
    let path = percent_decode(path.trim());
    if path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':') {
        return true;
    }
    let mut depth = manifest.split(['/', '\\']).count().saturating_sub(1);
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." if depth == 0 => return true,
            ".." => depth -= 1,
            _ => depth += 1,
        }
    }
    false
}

fn has_sri(integrity: &str) -> bool {
    integrity.split_ascii_whitespace().any(|token| {
        let Some((algorithm, digest)) = token.split_once('-') else {
            return false;
        };
        let expected = match algorithm {
            "sha1" => 27,
            "sha256" | "blake3" => 43,
            "sha384" => 64,
            "sha512" => 86,
            _ => return false,
        };
        let digest = digest.split_once('?').map_or(digest, |(digest, _)| digest);
        let unpadded = digest.trim_end_matches('=');
        unpadded.len() == expected
            && (digest.len() == expected || digest.len() == ((expected + 3) & !3))
            && unpadded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

fn npm_locator(value: &str) -> Option<(&str, &str)> {
    let idx = value.get(1..)?.find('@')? + 1;
    Some((&value[..idx], &value[idx + 1..]))
}

fn npm_version(version: &str) -> bool {
    let core = version
        .strip_prefix('v')
        .unwrap_or(version)
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn npm_alias(spec: &str) -> Option<&str> {
    let target = spec.strip_prefix("npm:")?;
    Some(npm_locator(target).map_or(target, |(name, _)| name))
}

const NPM_DEPENDENCY_FIELDS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

fn inspect_npm_manifest(doc: &Json, audit: &mut DependencyAudit<'_>) {
    fn check(value: &Json, audit: &mut DependencyAudit<'_>) {
        if let Some(spec) = value.as_str() {
            if let Some(path) = strip_file_reference(spec) {
                audit.local_path(path);
            } else if ["../", "..\\", "./", ".\\"]
                .iter()
                .any(|prefix| spec.starts_with(prefix))
            {
                audit.local_path(spec);
            }
        } else if let Some(entries) = value.as_object() {
            for entry in entries.values() {
                check(entry, audit);
            }
        }
    }
    if audit.hits.is_some() {
        for field in NPM_DEPENDENCY_FIELDS
            .into_iter()
            .chain(["overrides", "resolutions"])
        {
            check(&doc[field], audit);
        }
    }
}

fn npm_tarball(url: &str) -> Option<(std::borrow::Cow<'_, str>, &str)> {
    if !matches!(
        extract_https_host(url)?.as_str(),
        "registry.npmjs.org" | "registry.yarnpkg.com"
    ) {
        return None;
    }
    let (_, path) = url.trim().get(8..)?.split_once('/')?;
    let (name, filename) = path.split(['#', '?']).next()?.split_once("/-/")?;
    if !filename.ends_with(".tgz") || filename.contains('/') {
        return None;
    }
    let name = percent_decode(name);
    let bare_name = name.rsplit('/').next()?;
    if bare_name.is_empty() || (!name.starts_with('@') && name.contains('/')) {
        return None;
    }
    Some((name, filename))
}

fn inspect_npm_lock(doc: &Json, audit: &mut DependencyAudit<'_>) {
    fn entry(
        slot: &str,
        expected: &str,
        entry: &Json,
        audit: &mut DependencyAudit<'_>,
        collect_package: bool,
    ) {
        let version = entry["version"].as_str().unwrap_or("");
        let version_alias = version.strip_prefix("npm:").and_then(npm_locator);
        let (expected, version) = version_alias.unwrap_or((expected, version));
        let resolved = entry["resolved"].as_str().unwrap_or(version);
        let tarball = npm_tarball(resolved);
        if collect_package && npm_version(version) && entry["link"].as_bool() != Some(true) {
            let name = if tarball.is_some() {
                expected
            } else {
                entry["name"]
                    .as_str()
                    .filter(|n| !n.is_empty())
                    .unwrap_or(expected)
            };
            audit.package("npm", name, version);
        }
        if audit.hits.is_none() {
            return;
        }
        let integrity = entry["integrity"].as_str().is_some_and(has_sri);
        let source_risk = audit.npm_source(resolved, integrity);
        if entry["link"].as_bool() == Some(true) && strip_file_reference(resolved).is_none() {
            audit.local_path(resolved);
        }
        if let Some(path) = strip_file_reference(version) {
            audit.local_path(path);
        }
        if let Some(severity) =
            source_risk.filter(|_| entry["hasInstallScript"].as_bool() == Some(true))
        {
            audit.hit(
                "LOCKFILE_UNTRUSTED_INSTALL_SCRIPT",
                severity,
                "Package from an external source has an install script",
                "The package manager can execute its lifecycle script during installation",
                resolved,
            );
        }
        if !expected.is_empty()
            && tarball.is_some_and(|(name, filename)| {
                let basename = name.rsplit('/').next().unwrap_or("");
                name != expected
                    || !filename
                        .strip_prefix(basename)
                        .is_some_and(|suffix| suffix.starts_with('-'))
            })
        {
            audit.hit(
                "LOCKFILE_PACKAGE_SUBSTITUTION",
                Severity::Red,
                "Registry tarball identifies a different package",
                &format!(
                "The lockfile slot {} expects {}",
                scanner::sanitize_for_agent(slot, 80),
                scanner::sanitize_for_agent(expected, 80)
            ),
                resolved,
            );
        }
    }

    fn legacy(deps: &Json, audit: &mut DependencyAudit<'_>, collect_packages: bool) {
        if let Some(deps) = deps.as_object() {
            for (name, package) in deps {
                entry(name, name, package, audit, collect_packages);
                legacy(&package["dependencies"], audit, collect_packages);
            }
        }
    }

    let packages = doc["packages"].as_object();
    if let Some(packages) = packages {
        // npm may hoist an alias declared by a workspace or transitive dependency.
        let mut aliases = HashSet::new();
        if audit.hits.is_some() || audit.packages.is_some() {
            for package in packages.values() {
                for field in NPM_DEPENDENCY_FIELDS {
                    if let Some(deps) = package[field].as_object() {
                        aliases.extend(deps.iter().filter_map(|(slot, spec)| {
                            Some((slot.as_str(), npm_alias(spec.as_str()?)?))
                        }));
                    }
                }
            }
        }
        for (location, package) in packages {
            let slot = location
                .rsplit_once("/node_modules/")
                .map(|(_, slot)| slot)
                .or_else(|| location.strip_prefix("node_modules/"));
            if let Some(slot) = slot {
                let declared = package["name"]
                    .as_str()
                    .filter(|name| aliases.contains(&(slot, *name)));
                let registry_name = if declared.is_none() && !aliases.is_empty() {
                    npm_tarball(package["resolved"].as_str().unwrap_or(""))
                        .map(|(name, _)| name)
                        .filter(|name| aliases.contains(&(slot, name.as_ref())))
                } else {
                    None
                };
                entry(
                    slot,
                    declared.or(registry_name.as_deref()).unwrap_or(slot),
                    package,
                    audit,
                    true,
                );
            } else if audit.hits.is_some() {
                let package_path = format!(
                    "{}/{}package.json",
                    audit.path.rsplit_once('/').map_or(".", |(dir, _)| dir),
                    if location.is_empty() {
                        String::new()
                    } else {
                        format!("{location}/")
                    }
                );
                let mut manifest = DependencyAudit {
                    path: package_path.trim_start_matches("./"),
                    hits: audit.hits.as_deref_mut(),
                    packages: None,
                };
                inspect_npm_manifest(package, &mut manifest);
            }
        }
    }
    if audit.hits.is_some() || packages.is_none() {
        legacy(&doc["dependencies"], audit, packages.is_none());
    }
}

fn inspect_composer_lock(doc: &Json, audit: &mut DependencyAudit<'_>) {
    for section in ["packages", "packages-dev"] {
        let Some(packages) = doc[section].as_array() else {
            continue;
        };
        for package in packages {
            if let (Some(name), Some(version)) =
                (package["name"].as_str(), package["version"].as_str())
            {
                let version = version.strip_prefix('v').unwrap_or(version);
                if version.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    audit.package("Packagist", name, version);
                }
            }
            for field in ["dist", "source"] {
                if let Some(url) = package[field]["url"].as_str().filter(|url| {
                    url.get(..7)
                        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
                }) {
                    audit.hit(
                        "LOCKFILE_UNTRUSTED_URL",
                        Severity::Red,
                        "Composer package is downloaded over plaintext HTTP",
                        "An insecure transport can substitute a Composer package download",
                        url,
                    );
                }
            }
        }
    }
}

fn parse_jsonc(bytes: &[u8]) -> Option<Json> {
    let mut clean = bytes.to_vec();
    let mut chars = bytes.iter().copied().enumerate().peekable();
    let mut string = false;
    let mut previous = 0;
    let mut comma = None;
    while let Some((idx, byte)) = chars.next() {
        if string {
            match byte {
                b'\\' => {
                    chars.next();
                }
                b'"' => {
                    string = false;
                    previous = byte;
                }
                _ => {}
            }
            continue;
        }
        if byte == b'/' {
            match chars.peek().map(|&(_, b)| b) {
                Some(b'/') => {
                    clean[idx] = b' ';
                    while let Some(&(i, b)) = chars.peek() {
                        if matches!(b, b'\n' | b'\r') {
                            break;
                        }
                        clean[i] = b' ';
                        chars.next();
                    }
                    continue;
                }
                Some(b'*') => {
                    clean[idx] = b' ';
                    clean[chars.next()?.0] = b' ';
                    loop {
                        let (i, b) = chars.next()?;
                        clean[i] = b' ';
                        if b == b'*' && chars.peek().is_some_and(|&(_, b)| b == b'/') {
                            clean[chars.next()?.0] = b' ';
                            break;
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }
        if byte.is_ascii_whitespace() {
            continue;
        }
        if let Some(pos) = comma.take() {
            if matches!(byte, b']' | b'}') {
                clean[pos] = b' ';
            }
        }
        if byte == b','
            && (matches!(previous, b'"' | b']' | b'}') || previous.is_ascii_alphanumeric())
        {
            comma = Some(idx);
        }
        string = byte == b'"';
        previous = byte;
    }
    serde_json::from_slice(&clean).ok()
}

fn inspect_bun_lock(doc: &Json, audit: &mut DependencyAudit<'_>) {
    let Some(packages) = doc["packages"].as_object() else {
        return;
    };
    for package in packages.values().filter_map(Json::as_array) {
        let Some((name, version)) = package.first().and_then(Json::as_str).and_then(npm_locator)
        else {
            continue;
        };
        let integrity = package.last().and_then(Json::as_str).is_some_and(has_sri);
        let tarball = package.get(1).and_then(Json::as_str).unwrap_or("");
        if npm_version(version) {
            audit.package("npm", name, version);
            audit.npm_source(tarball, integrity);
        } else if version.starts_with(['.', '/', '\\']) || version.as_bytes().get(1) == Some(&b':')
        {
            audit.local_path(version);
        } else {
            audit.npm_source(version, integrity);
        }
    }
}

fn unquote(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| text.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(text)
}

#[derive(Default)]
struct YarnEntry<'a> {
    key: &'a str,
    version: &'a str,
    resolved: &'a str,
    berry: bool,
    integrity: bool,
}

impl YarnEntry<'_> {
    fn inspect(&self, audit: &mut DependencyAudit<'_>) {
        if self.key.is_empty() || self.key == "__metadata" {
            return;
        }
        if self.berry {
            let Some((name, reference)) = npm_locator(self.resolved) else {
                return;
            };
            let (locator, options) = reference.split_once("::").unwrap_or((reference, ""));
            if let Some(version) = locator.strip_prefix("npm:").filter(|v| npm_version(v)) {
                audit.package("npm", name, version);
            } else {
                audit.npm_source(locator, self.integrity);
            }
            for option in options.split('&') {
                if let Some(url) = option.strip_prefix("__archiveUrl=") {
                    audit.npm_source(&percent_decode(url), self.integrity);
                }
            }
        } else {
            // All selectors in a Classic entry share a single resolution.
            let descriptor = unquote(self.key.split(", ").next().unwrap_or(self.key));
            let Some((name, spec)) = npm_locator(descriptor) else {
                return;
            };
            let legacy_hash = self.resolved.rsplit_once('#').is_some_and(|(_, hash)| {
                hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if npm_version(self.version)
                && !is_git_ref(self.resolved)
                && strip_file_reference(spec).is_none()
                && strip_file_reference(self.resolved).is_none()
            {
                audit.package("npm", npm_alias(spec).unwrap_or(name), self.version);
            }
            let source = if self.resolved.is_empty() {
                spec
            } else {
                self.resolved
            };
            audit.npm_source(source, self.integrity || legacy_hash);
            if let Some(path) = strip_file_reference(spec) {
                audit.local_path(path);
            }
        }
    }
}

fn inspect_yarn_lock(text: &str, audit: &mut DependencyAudit<'_>) {
    let mut entry = YarnEntry::default();
    for line in text.lines() {
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            entry.inspect(audit);
            entry = YarnEntry {
                key: value.strip_suffix(':').map(unquote).unwrap_or(""),
                ..YarnEntry::default()
            };
            continue;
        }
        let Some(field) = line.strip_prefix("  ").filter(|s| !s.starts_with(' ')) else {
            continue;
        };
        if let Some(version) = field.strip_prefix("version ") {
            entry.version = unquote(version);
        } else if let Some(resolved) = field.strip_prefix("resolved ") {
            entry.resolved = unquote(resolved);
        } else if let Some(integrity) = field.strip_prefix("integrity ") {
            entry.integrity = has_sri(unquote(integrity));
        } else if let Some(resolution) = field.strip_prefix("resolution:") {
            entry.berry = true;
            entry.resolved = unquote(resolution);
        } else if let Some(checksum) = field.strip_prefix("checksum:") {
            let checksum = unquote(checksum).rsplit('/').next().unwrap_or("");
            entry.integrity =
                checksum.len() == 128 && checksum.bytes().all(|b| b.is_ascii_hexdigit());
        }
    }
    entry.inspect(audit);
}

#[derive(Default)]
struct PnpmPackage<'a> {
    key: &'a str,
    tarball: &'a str,
    repo: &'a str,
    directory: &'a str,
    integrity: bool,
}

impl<'a> PnpmPackage<'a> {
    fn field(&mut self, field: &'a str) {
        if let Some((key, value)) = field.trim().split_once(':') {
            let value = unquote(value);
            match unquote(key) {
                "tarball" => self.tarball = value,
                "repo" => self.repo = value,
                "directory" => self.directory = value,
                "integrity" => self.integrity = has_sri(value),
                _ => {}
            }
        }
    }

    fn inspect(&self, audit: &mut DependencyAudit<'_>, rewrites: &HashSet<&str>) {
        let key = self.key.trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        let scope_len = if key.starts_with('@') {
            key.find('/').map_or(key.len(), |i| i + 1)
        } else {
            0
        };
        let mut name = "";
        let mut locator = "";
        if let Some((idx, _)) = key[scope_len..].match_indices(['@', '/']).next() {
            let (package_name, reference) = key.split_at(scope_len + idx);
            name = package_name;
            locator = &reference[1..];
            let registry_version = locator.split('_').next().unwrap_or(locator);
            if npm_version(registry_version) {
                audit.package("npm", name, registry_version);
            }
        }
        let source: std::borrow::Cow<'_, str> = if !self.repo.is_empty() {
            std::borrow::Cow::Owned(format!("git+{}", self.repo.trim_start_matches("git+")))
        } else if !self.tarball.is_empty() {
            self.tarball.into()
        } else {
            locator.into()
        };
        if let Some(severity) = audit.npm_source(&source, self.integrity) {
            if rewrites.contains(key) || rewrites.contains(name) {
                audit.hit(
                    "LOCKFILE_UNTRUSTED_OVERRIDE",
                    severity,
                    "pnpm patch or override applies to an external source",
                    "The final dependency comes from outside the default registry",
                    &source,
                );
            }
        }
        if !self.directory.is_empty() {
            audit.local_path(self.directory);
        }
    }

}

fn flow_fields(text: &str) -> impl Iterator<Item = &str> {
    let mut quote = None;
    let mut escaped = false;
    text.split(move |c| {
        if escaped {
            escaped = false;
        } else if let Some(end) = quote {
            if end == c {
                quote = None;
            } else if c == '\\' && end == '"' {
                escaped = true;
            }
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
        } else {
            return c == ',';
        }
        false
    })
}

fn inspect_pnpm_lock(text: &str, audit: &mut DependencyAudit<'_>) {
    let mut section = "";
    let mut package = PnpmPackage::default();
    let mut rewrites = HashSet::new();
    let mut in_resolution = false;
    let mut importer = "";
    for line in text.lines() {
        let field = line.trim_start();
        if field.trim().is_empty() || field.starts_with('#') {
            continue;
        }
        let indent = line.len() - field.len();
        let field = field.trim_end();
        if indent == 0 {
            package.inspect(audit, &rewrites);
            package = PnpmPackage::default();
            section = field.strip_suffix(':').unwrap_or("");
            in_resolution = false;
            importer = "";
            continue;
        }
        match section {
            "packages" | "snapshots" => {
                if indent == 2 {
                    package.inspect(audit, &rewrites);
                    package = PnpmPackage {
                        key: field.strip_suffix(':').map(unquote).unwrap_or(""),
                        ..PnpmPackage::default()
                    };
                    in_resolution = false;
                } else if indent == 4 {
                    in_resolution = false;
                    if let Some(resolution) = field.strip_prefix("resolution:") {
                        let resolution = resolution.trim();
                        in_resolution = resolution.is_empty();
                        if let Some(flow) = resolution
                            .strip_prefix('{')
                            .and_then(|r| r.strip_suffix('}'))
                        {
                            for field in flow_fields(flow) {
                                package.field(field);
                            }
                        }
                    }
                } else if in_resolution {
                    package.field(field);
                }
            }
            "patchedDependencies" | "overrides" if audit.hits.is_some() => {
                if indent == 2 {
                    let key = field
                        .split_once(": ")
                        .map(|(key, _)| key)
                        .or_else(|| field.strip_suffix(':'));
                    if let Some(key) = key {
                        rewrites.insert(unquote(key));
                    }
                }
                if let Some((key, value)) = field.split_once(": ") {
                    let source = unquote(value);
                    if section == "patchedDependencies" && (key == "path" || indent == 2) {
                        let path = strip_file_reference(source).unwrap_or(source);
                        if !is_web_url(path) && !is_git_ref(path) {
                            audit.local_path(path);
                            continue;
                        }
                    }
                    if let Some(severity) = audit.npm_source(source, false) {
                        audit.hit(
                            "LOCKFILE_UNTRUSTED_OVERRIDE",
                            severity,
                            "pnpm patch or override selects an external source",
                            "A patch or override can replace the dependency selected by its manifest",
                            source,
                        );
                    }
                }
            }
            "importers" if indent == 2 => {
                importer = field.strip_suffix(':').map(unquote).unwrap_or("");
            }
            "importers" | "dependencies" | "devDependencies" | "optionalDependencies" => {
                if let Some(value) = field.strip_prefix("version:") {
                    if let Some(path) = strip_file_reference(unquote(value)) {
                        let parent = audit.path.rsplit_once('/').map_or("", |(dir, _)| dir);
                        let path_base = [parent, importer, "package.json"]
                            .into_iter()
                            .filter(|s| !s.is_empty() && *s != ".")
                            .collect::<Vec<_>>()
                            .join("/");
                        let mut importer_audit = DependencyAudit {
                            path: &path_base,
                            hits: audit.hits.as_deref_mut(),
                            packages: None,
                        };
                        importer_audit.local_path(path);
                    }
                }
            }
            _ => {}
        }
    }
    package.inspect(audit, &rewrites);
}

fn inspect_gem_lock(text: &str, audit: &mut DependencyAudit<'_>) {
    let platforms: Vec<_> = text
        .lines()
        .skip_while(|line| *line != "PLATFORMS")
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .map(str::trim)
        .collect();
    let mut section = "";
    let mut specs = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            section = line.trim_end();
            specs = false;
        } else if line == "  specs:" {
            specs = section == "GEM";
        } else if let Some(remote) = line.strip_prefix("  remote: ") {
            if remote
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            {
                audit.hit(
                    "LOCKFILE_UNTRUSTED_URL",
                    Severity::Yellow,
                    "Bundler source uses plaintext HTTP",
                    "An insecure transport can substitute gem downloads",
                    remote,
                );
            }
        } else if specs {
            let Some(spec) = line.strip_prefix("    ").filter(|s| !s.starts_with(' ')) else {
                continue;
            };
            if let Some((name, version)) = spec
                .split_once(" (")
                .and_then(|(n, v)| Some((n, v.strip_suffix(')')?)))
            {
                let version = version
                    .split_once('-')
                    .filter(|(_, suffix)| platforms.contains(suffix))
                    .map_or(version, |(version, _)| version);
                audit.package("RubyGems", name, version);
            }
        }
    }
}

fn inspect_cargo_manifest(doc: &toml::Value, audit: &mut DependencyAudit<'_>) {
    fn dependencies(table: &toml::Value, audit: &mut DependencyAudit<'_>) {
        for name in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ] {
            if let Some(deps) = table.get(name).and_then(toml::Value::as_table) {
                paths(deps, audit);
            }
        }
    }
    fn paths(deps: &toml::Table, audit: &mut DependencyAudit<'_>) {
        for dep in deps.values() {
            if let Some(path) = dep.get("path").and_then(toml::Value::as_str) {
                audit.local_path(path);
            }
        }
    }
    dependencies(doc, audit);
    if let Some(workspace) = doc.get("workspace") {
        dependencies(workspace, audit);
    }
    if let Some(targets) = doc.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            dependencies(target, audit);
        }
    }
    if let Some(patches) = doc.get("patch").and_then(toml::Value::as_table) {
        for patch in patches.values().filter_map(toml::Value::as_table) {
            paths(patch, audit);
        }
    }
    if let Some(replacements) = doc.get("replace").and_then(toml::Value::as_table) {
        paths(replacements, audit);
    }
}

fn inspect_python_manifest(doc: &toml::Value, audit: &mut DependencyAudit<'_>) {
    fn paths(table: &toml::Value, audit: &mut DependencyAudit<'_>) {
        match table {
            toml::Value::Table(entries) => {
                if let Some(path) = entries.get("path").and_then(toml::Value::as_str) {
                    audit.local_path(path);
                }
                for value in entries.values() {
                    paths(value, audit);
                }
            }
            toml::Value::Array(entries) => {
                for value in entries {
                    paths(value, audit);
                }
            }
            toml::Value::String(spec) => {
                let value = spec
                    .split_once('@')
                    .map_or(spec.as_str(), |(_, value)| value.trim());
                let value = value.split(';').next().unwrap_or(value).trim();
                if let Some(path) = strip_file_reference(value) {
                    audit.local_path(path);
                }
            }
            _ => {}
        }
    }
    for (parent, field) in [
        (doc.get("project"), "dependencies"),
        (doc.get("project"), "optional-dependencies"),
        (Some(doc), "dependency-groups"),
        (doc.get("build-system"), "requires"),
        (doc.get("tool").and_then(|t| t.get("uv")), "sources"),
        (
            doc.get("tool").and_then(|t| t.get("poetry")),
            "dependencies",
        ),
        (
            doc.get("tool").and_then(|t| t.get("poetry")),
            "dev-dependencies",
        ),
        (doc.get("tool").and_then(|t| t.get("poetry")), "group"),
    ] {
        if let Some(deps) = parent.and_then(|table| table.get(field)) {
            paths(deps, audit);
        }
    }
}

fn inspect_other_lockfile_urls(
    name: &str,
    bytes: &[u8],
    doc: Option<&toml::Value>,
    hits: &mut Vec<LockHit>,
) {
    match name {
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

                let find_links_url = if let Some(rest) = low
                    .strip_prefix("--find-links=")
                    .or_else(|| low.strip_prefix("-f="))
                {
                    Some(rest.trim())
                } else if low.starts_with("--find-links ")
                    || low.starts_with("-f ")
                {
                    t.split_whitespace().nth(1)
                } else {
                    None
                };
                if let Some(url_tok) = find_links_url {
                    if !is_trusted_pypi_url(url_tok) {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL",
                            Severity::Yellow,
                            "requirements.txt adds a custom find-links source".into(),
                            "Extra package find-links indexes are common for nightlies; review the source".into(),
                            t.to_string(),
                        ));
                    }
                    continue;
                }

                if let Some(url_tok) = index_url {
                    if !is_trusted_pypi_url(url_tok) {
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL",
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
                    let is_github = low.contains("github.com/")
                        || low.contains("github.com:")
                        || low.contains("@github.com");
                    hits.push((
                        if is_github {
                            "LOCKFILE_GIT_DEPENDENCY"
                        } else {
                            "LOCKFILE_UNTRUSTED_URL"
                        },
                        if is_github {
                            Severity::Yellow
                        } else {
                            Severity::Red
                        },
                        "requirements.txt installs package directly from git+ URL".into(),
                        "Direct git+ requirements run setup.py/build-backend from arbitrary repos"
                            .into(),
                        t.to_string(),
                    ));
                } else if let Some(pos) = low.find("http://").or_else(|| low.find("https://")) {
                    let url_tok = t[pos..].split_whitespace().next().unwrap_or("");
                    if !is_trusted_pypi_url(url_tok) {
                        let is_github = extract_https_host(url_tok)
                            .is_some_and(|host| host == "github.com" || host.ends_with(".githubusercontent.com"));
                        hits.push((
                            "LOCKFILE_UNTRUSTED_URL",
                            if is_github {
                                Severity::Yellow
                            } else {
                                Severity::Red
                            },
                            "requirements.txt fetches package directly from non-PyPI HTTP(S) URL"
                                .into(),
                            "Direct URL wheel/tarball installs bypass PyPI checks".into(),
                            t.to_string(),
                        ));
                    }
                }
            }
        }
        "cargo.lock" => {
            if let Some(doc) = doc {
                if let Some(pkgs) = doc.get("package").and_then(|v| v.as_array()) {
                    for pkg in pkgs {
                        if let Some(s) = pkg.get("source").and_then(|v| v.as_str()) {
                            let low = s.to_ascii_lowercase();
                            if (low.starts_with("registry+") || low.starts_with("sparse+"))
                                && !is_trusted_cargo_registry_source(s)
                            {
                                hits.push((
                                    "LOCKFILE_UNTRUSTED_URL",
                                    Severity::Red,
                                    "Cargo.lock uses custom untrusted Cargo registry".into(),
                                    "Alternative Cargo registries can serve trojanized crates under familiar names".into(),
                                    s.to_string(),
                                ));
                            } else if low.starts_with("git+") {
                                let is_github = is_trusted_github_git_url(s);
                                hits.push((
                                    if is_github {
                                        "LOCKFILE_GIT_DEPENDENCY"
                                    } else {
                                        "LOCKFILE_UNTRUSTED_URL"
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
            if let Some(doc) = doc {
                fn inspect_py_toml(name: &str, val: &toml::Value, hits: &mut Vec<LockHit>) {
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
                                        let direct_url = k == "url"
                                            && extract_https_host(s).is_some_and(|host| {
                                                host == "github.com"
                                                    || host.ends_with(".githubusercontent.com")
                                            });
                                        hits.push((
                                            "LOCKFILE_UNTRUSTED_URL",
                                            if k == "url" {
                                                Severity::Yellow
                                            } else {
                                                Severity::Red
                                            },
                                            format!("{name} fetches package from non-PyPI URL/registry"),
                                            if direct_url {
                                                "Direct GitHub release/archive URL with lockfile pinning — review source"
                                            } else {
                                                "Untrusted Python registries or direct tarball URLs bypass PyPI checks"
                                            }
                                            .into(),
                                            format!("{k} = {s}"),
                                        ));
                                    } else if k == "git" || low.starts_with("git+") {
                                        let is_github = is_trusted_github_git_url(s);
                                        hits.push((
                                            if is_github {
                                                "LOCKFILE_GIT_DEPENDENCY"
                                            } else {
                                                "LOCKFILE_UNTRUSTED_URL"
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
                inspect_py_toml(name, doc, hits);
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
                                "LOCKFILE_UNTRUSTED_URL",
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
        _ => {}
    }
}

/// Runs workflow and dependency advisory checks without checking out the repository.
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
        .filter(|c| c.status != "D" && is_natively_parsed_lockfile(&lockfile_name(&c.path)))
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

/// External scanners over preloaded Git blobs.
pub fn run_external_scanners_from_blobs(
    workflows: &[(&str, &[u8])],
    lockfiles: &[(&str, &[u8])],
) -> Vec<Finding> {
    scan_dependency_blobs(workflows, lockfiles, false, true)
}

/// Clone audit shares parsed dependency data between offline checks and optional OSV lookups.
pub(crate) fn audit_dependency_blobs(
    workflows: &[(&str, &[u8])],
    lockfiles: &[(&str, &[u8])],
    run_external: bool,
) -> Vec<Finding> {
    scan_dependency_blobs(workflows, lockfiles, true, run_external)
}

fn scan_dependency_blobs(
    workflows: &[(&str, &[u8])],
    lockfiles: &[(&str, &[u8])],
    check_sources: bool,
    run_external: bool,
) -> Vec<Finding> {
    std::thread::scope(|s| {
        let zizmor = (run_external && !workflows.is_empty() && has_zizmor())
            .then(|| s.spawn(|| run_zizmor_from_blobs(workflows)));
        let mut findings = run_osv_checks_from_blobs(lockfiles, check_sources, run_external);
        if let Some(Ok(external)) = zizmor.map(|h| h.join()) {
            findings.extend(external);
        }
        findings
    })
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
                && is_natively_parsed_lockfile(&lockfile_name(&e.path))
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
    cmd.args([
        "--offline",
        "--no-config",
        "--no-ignores",
        "--format",
        "json",
        "--",
    ]);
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

fn run_osv_checks_from_blobs(
    items: &[(&str, &[u8])],
    check_sources: bool,
    check_osv: bool,
) -> Vec<Finding> {
    let has_go_mod = check_osv && items.iter().any(|(p, _)| lockfile_name(p) == "go.mod");
    let mut findings = Vec::new();
    let mut pkgs = HashSet::new();
    let mut parsed_files = 0;
    let mut first_native = None;
    let mut fallback_blobs = Vec::new();

    for &(path, bytes) in items {
        let name = lockfile_name(path);
        let native = is_natively_parsed_lockfile(&name);
        let collect = check_osv && native && !(name == "go.sum" && has_go_mod);
        if collect {
            parsed_files += 1;
            first_native.get_or_insert(path);
        } else if check_osv && !native && !is_dependency_manifest(&name) {
            fallback_blobs.push((path, bytes));
        }
        let packages = collect.then_some(&mut pkgs);
        if check_sources {
            findings.extend(dependency_findings(path, bytes, packages));
        } else if collect {
            inspect_dependency_file(path, bytes, None, packages);
        }
    }

    if !pkgs.is_empty() {
        findings.extend(query_osv_batch_native(
            &pkgs,
            parsed_files,
            first_native.map(str::to_owned),
        ));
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
            native_items.push((item.0.as_str(), item.1.as_str()));
        } else if !is_dependency_manifest(&name) {
            fallback_items.push(item.clone());
        }
    }

    let mut findings = Vec::new();

    if !native_items.is_empty() {
        let specs: Vec<&str> = native_items.iter().map(|(_, spec)| *spec).collect();
        let mut pkgs: HashSet<(String, String, String)> = HashSet::new();
        let mut parsed_files = 0usize;

        let _ = git::cat_file_batch_each(repo, &specs, MAX_EXTERNAL_BLOB_BYTES, |idx, bytes| {
            parsed_files += 1;
            inspect_dependency_file(native_items[idx].0, bytes, None, Some(&mut pkgs));
        });

        if !pkgs.is_empty() {
            findings.extend(query_osv_batch_native(
                &pkgs,
                parsed_files,
                native_items.first().map(|(p, _)| (*p).to_string()),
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

fn inspect_toml_packages(doc: &toml::Value, name: &str, audit: &mut DependencyAudit<'_>) {
    let Some(packages) = doc.get("package").and_then(toml::Value::as_array) else {
        return;
    };
    for pkg in packages {
        let ecosystem = if name == "cargo.lock" {
            if pkg.get("source").is_none() {
                continue;
            }
            "crates.io"
        } else {
            if pkg
                .get("source")
                .and_then(toml::Value::as_table)
                .is_some_and(|source| {
                    ["virtual", "editable", "path"]
                        .iter()
                        .any(|key| source.contains_key(*key))
                })
            {
                continue;
            }
            "PyPI"
        };
        if let (Some(name), Some(version)) = (
            pkg.get("name").and_then(toml::Value::as_str),
            pkg.get("version").and_then(toml::Value::as_str),
        ) {
            audit.package(ecosystem, name, version);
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

    fn parse_lockfile_packages(name: &str, bytes: &[u8], packages: &mut HashSet<OsvPkgKey>) {
        inspect_dependency_file(name, bytes, None, Some(packages));
    }

    fn detect_untrusted_lockfile_urls(name: &str, bytes: &[u8]) -> Vec<LockHit> {
        let mut hits = Vec::new();
        inspect_dependency_file(name, bytes, Some(&mut hits), None);
        hits
    }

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
        assert_eq!(hits.len(), 2);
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
        assert!(is_trusted_npm_url(
            "https://registry.npmjs.org/zod/-/zod-3.23.8.tgz"
        ));
        assert!(is_trusted_npm_url(
            "https://registry.npmjs.org:443/zod/-/zod-3.23.8.tgz"
        ));
        assert!(!is_trusted_npm_url(
            "https://evil.com/registry.npmjs.org/zod.tgz"
        ));
        assert!(!is_trusted_npm_url(
            "http://registry.npmjs.org/zod/-/zod.tgz"
        ));
        assert!(!is_trusted_npm_url(
            "https://registry.npmjs.org@evil.com/zod.tgz"
        ));

        // Cargo.lock: sparse+ crates.io trusted, sparse+ custom RED, github git+ Yellow, non-github git+ Red
        let cargo_ok = b"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n";
        assert!(detect_untrusted_lockfile_urls("cargo.lock", cargo_ok).is_empty());
        let cargo_evil = b"[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"sparse+https://evil.tld/index\"\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/org/repo.git#abc\"\n[[package]]\nname = \"c\"\nversion = \"1.0.0\"\nsource = \"git+https://evil.tld/repo.git#abc\"\n";
        let chits = detect_untrusted_lockfile_urls("cargo.lock", cargo_evil);
        assert_eq!(chits.len(), 3);
        assert_eq!(chits[0].1, Severity::Red);
        assert_eq!(
            (chits[1].0, chits[1].1),
            ("LOCKFILE_GIT_DEPENDENCY", Severity::Yellow)
        );
        assert_eq!(
            (chits[2].0, chits[2].1),
            ("LOCKFILE_UNTRUSTED_URL", Severity::Red)
        );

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
        assert_eq!(phits.len(), 2);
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
        assert_eq!(
            detect_untrusted_lockfile_urls("composer.lock", comp_bad).len(),
            1
        );

        // yarn.lock Berry resolution URL hijack
        let yarn_bad = b"\"foo@npm:^1.0.0\":\n  resolution: \"foo@https://evil.tld/foo.tgz\"\n";
        assert_eq!(
            detect_untrusted_lockfile_urls("yarn.lock", yarn_bad).len(),
            2
        );

        // Safe relative extraction path guard
        assert!(is_safe_rel_path("a/b/package-lock.json"));
        assert!(!is_safe_rel_path("../escape"));
        assert!(!is_safe_rel_path("C:/Windows/System32"));
        assert!(!is_safe_rel_path("-flag/file"));
    }

    #[test]
    fn native_osv_packages_cover_yarn_bun_composer_and_bundler() {
        type Package<'a> = (&'a str, &'a str, &'a str);
        let cases: &[(&str, &[u8], &[Package<'_>])] = &[
            ("yarn.lock", br#"
# yarn lockfile v1
"@scope/pkg@^1.0", "@scope/pkg@~1.2":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz"
alias@npm:original@^2:
  version "2.0.0"
local@file:./local:
  version "1.0.0"
"#, &[("npm", "@scope/pkg", "1.2.3"), ("npm", "original", "2.0.0")]),
            ("yarn.lock", br#"
__metadata:
  version: 8
"alias@npm:real@^1":
  version: 1.2.3
  resolution: "real@npm:1.2.3"
"my-project@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-project@workspace:."
"@scope/dep@npm:1.2.0":
  version: 1.2.0
  resolution: "@scope/dep@npm:1.2.0"
"#, &[("npm", "real", "1.2.3"), ("npm", "@scope/dep", "1.2.0")]),
            ("bun.lock", br#"
{
  // Lockfile generated by Bun.
  "lockfileVersion": 1,
  "packages": {
    "alias": ["@types/node@22.14.0", "", { "bin": "//literal/* \" */" },],
    "alias/real": ["real@2.1.0", "", {} /* trailing comment */,],
    "app": ["app@workspace:packages/app"],
    "local": ["local@file:./local", {}],
  },
}
"#, &[("npm", "@types/node", "22.14.0"), ("npm", "real", "2.1.0")]),
            ("composer.lock", br#"{
  "packages":[{"name":"psr/log","version":"3.0.2"},{"name":"vendor/dev","version":"dev-main"}],
  "packages-dev":[{"name":"phpunit/phpunit","version":"v10.5.0"}]
}"#, &[("Packagist", "psr/log", "3.0.2"), ("Packagist", "phpunit/phpunit", "10.5.0")]),
            ("Gemfile.lock", b"GEM\r\n  remote: https://rubygems.org/\r\n  specs:\r\n    nokogiri (1.18.6-x86_64-linux-gnu)\r\n      racc (~> 1.4)\r\n    rack (3.1.8)\r\n\r\nGIT\r\n  remote: https://github.com/acme/fork\r\n  specs:\r\n    fork (1.0.0)\r\n\r\nPLATFORMS\r\n  x86_64-linux-gnu\r\n\r\nBUNDLED WITH\r\n   2.6.1\r\n",
                &[("RubyGems", "nokogiri", "1.18.6"), ("RubyGems", "rack", "3.1.8")]),
        ];
        for (file, bytes, expected) in cases {
            let mut packages = HashSet::new();
            let findings = dependency_findings(file, bytes, Some(&mut packages));
            let expected: HashSet<_> = expected
                .iter()
                .map(|&(e, n, v)| (e.to_owned(), n.to_owned(), v.to_owned()))
                .collect();
            assert_eq!(packages, expected, "{file}");
            assert!(findings.is_empty(), "{file}: {findings:?}");
        }
        assert!(parse_jsonc(br#"{"x":[,]}"#).is_none());
        assert!(parse_jsonc(br#"{"x":1/* unterminated"#).is_none());
        assert!(parse_jsonc(br#"{"x":1,/* comment */}"#).is_some());
    }

    #[test]
    fn source_checks_bind_npm_tarballs_to_declared_names_and_keep_valid_aliases() {
        let changed = br#"{
          "packages": {
            "": {"dependencies":{"alias":"npm:@scope/real@^1", "lodash":"4.17.21"}},
            "node_modules/alias": {"name":"@scope/real","version":"1.0.0",
              "resolved":"https://registry.npmjs.org/@scope%2freal/-/real-1.0.0.tgz"},
            "node_modules/lodash":{"name":"different","version":"4.17.21",
              "resolved":"https://registry.npmjs.org/different/-/different-4.17.21.tgz"}
          }
        }"#;
        let mut packages = HashSet::new();
        let findings = dependency_findings("package-lock.json", changed, Some(&mut packages));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "LOCKFILE_PACKAGE_SUBSTITUTION");
        assert_eq!(findings[0].severity, Severity::Red);
        assert!(findings[0].detail.contains("lodash"));
        assert!(packages.contains(&("npm".into(), "lodash".into(), "4.17.21".into())));
        assert!(packages.contains(&("npm".into(), "@scope/real".into(), "1.0.0".into())));

        let legacy = br#"{
          "dependencies": {
            "outer": {"version":"1.0.0","dependencies":{
              "alias":{"version":"npm:@scope/real@1.2.3",
                "resolved":"https://registry.npmjs.org/@scope/real/-/real-1.2.3.tgz"},
              "changed":{"version":"2.0.0",
                "resolved":"https://registry.npmjs.org/changed/-/different-2.0.0.tgz"}
            }}
          }
        }"#;
        assert_eq!(
            detect_untrusted_lockfile_urls("package-lock.json", legacy)[0].0,
            "LOCKFILE_PACKAGE_SUBSTITUTION"
        );
    }

    #[test]
    fn source_checks_report_missing_integrity_and_external_lifecycle_overrides() {
        let hash = "2jmj7l5rSw0yVb/vlWAYkK/YBwk=";
        let pinned = format!(
            r#"{{
            "packages": {{"git": ["git@https://example.test/t.tgz", {{}}, "sha1-{hash}"]}},
            "workspaces": {{ "": {{ "name": "http://metadata.invalid" }} }}
        }}"#
        );
        let cases: &[(&str, &[u8], &[&str])] = &[
            ("bun.lock", pinned.as_bytes(), &["LOCKFILE_UNTRUSTED_URL"]),
            ("bun.lock", br#"{"packages":{"pkg":["pkg@1.2.3","https://example.test/p.tgz",{}]}}"#,
                &["LOCKFILE_UNTRUSTED_URL", "LOCKFILE_MISSING_INTEGRITY"]),
            ("yarn.lock", b"pkg@^1:\n  version \"1.2.3\"\n  resolved \"https://example.test/p.tgz#1111111111111111111111111111111111111111\"\n",
                &["LOCKFILE_UNTRUSTED_URL"]),
            ("yarn.lock", b"pkg@npm:^1:\n  version: 1.2.3\n  resolution: 'pkg@npm:1.2.3::__archiveUrl=https%3A%2F%2Fexample.test%2Fp.tgz'\n",
                &["LOCKFILE_UNTRUSTED_URL", "LOCKFILE_MISSING_INTEGRITY"]),
            ("pnpm-lock.yaml", b"lockfileVersion: '9.0'\npatchedDependencies:\n  pkg@1.2.3:\n    path: patches/pkg.patch\noverrides:\n  real: '1.2.0'\n  changed: 'https://example.test/override.tgz'\npackages:\n  'pkg@1.2.3':\n    resolution:\n      tarball: 'https://example.test/pkg.tgz?part=a,b'\n",
                &["LOCKFILE_UNTRUSTED_URL", "LOCKFILE_MISSING_INTEGRITY", "LOCKFILE_UNTRUSTED_OVERRIDE"]),
            ("package-lock.json", br#"{"packages":{"node_modules/pkg":{
                "resolved":"git+https://github.com/org/pkg.git#abc","hasInstallScript":true
            }}}"#,
                &["LOCKFILE_GIT_DEPENDENCY", "LOCKFILE_UNTRUSTED_INSTALL_SCRIPT"]),
        ];
        for &(name, bytes, expected) in cases {
            let hits = detect_untrusted_lockfile_urls(name, bytes);
            let codes: BTreeSet<_> = hits.iter().map(|hit| hit.0).collect();
            assert_eq!(
                codes,
                expected.iter().copied().collect(),
                "{name}: {hits:?}"
            );
        }

        let patched_git = b"patchedDependencies:\n  custom@1.2.3:\n    path: patches/custom.patch\npackages:\n  custom@1.2.3:\n    resolution: {repo: 'git@github.com:org/fork.git', type: git}\n";
        let hits = detect_untrusted_lockfile_urls("pnpm-lock.yaml", patched_git);
        assert!(hits.iter().any(|h| h.0 == "LOCKFILE_UNTRUSTED_OVERRIDE" && h.1 == Severity::Yellow));

        let pnpm = b"lockfileVersion: '9.0'\npackages:\n  pkg@1.2.3:\n    resolution: {tarball: 'https://example.test/pkg.tgz?x=1,2', integrity: sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=}\n";
        assert_eq!(
            detect_untrusted_lockfile_urls("pnpm-lock.yaml", pnpm).len(),
            1
        );
        assert!(has_sri(&format!("sha1-{hash}")));
        assert!(!has_sri("sha512-!"));
        assert_eq!(extract_https_host("0123456€https://example.test"), None);
    }

    #[test]
    fn path_checks_allow_internal_workspace_links_and_flag_repository_escape() {
        let cases: &[(&str, &[u8], bool)] = &[
            ("apps/web/package.json", br#"{"dependencies":{"lib":"file:../../packages/lib"}}"#, false),
            ("apps/web/package.json", br#"{"dependencies":{"lib":"file:../../%2e%2e/lib"}}"#, true),
            ("package.json", br#"{"description":"file:../../note","config":{"path":"../../path"}}"#, false),
            ("Cargo.toml", b"[package.metadata.example]\npath='../../outside'\n", false),
            ("crates/app/Cargo.toml", b"[target.'cfg(unix)'.dev-dependencies]\nlib = { path = '../../crates/lib' }\n", false),
            ("crates/app/Cargo.toml", b"[workspace.dependencies]\nlib = { path = '..\\..\\..\\elsewhere' }\n", true),
            ("apps/site/pyproject.toml", b"[tool.uv.sources]\nlib = { path = '../../lib' }\n", false),
            ("apps/site/pyproject.toml", b"[tool.poetry.group.dev.dependencies]\nlib = { path = '../../..//elsewhere' }\n", true),
            ("pyproject.toml", b"[project]\ndependencies = ['lib @ file:../elsewhere']\n", true),
            ("package-lock.json", br#"{"packages":{"node_modules/lib":{"version":"file:%2e%2e/outside"}}}"#, true),
            ("yarn.lock", b"lib@file:../outside:\n  version \"1.0.0\"\n  resolved \"file:../outside\"\n", true),
            ("pnpm-lock.yaml", b"importers:\n  apps/site:\n    dependencies:\n      lib:\n        specifier: workspace:*\n        version: link:../../packages/lib\n", false),
            ("pnpm-lock.yaml", b"packages:\n  'pkg@file:../../outside':\n    resolution: {directory: '../../outside', type: directory}\n", true),
            ("bun.lock", br#"{"packages":{"lib":["lib@file:C:\\outside",{}]}}"#, true),
        ];
        for &(path, bytes, escapes) in cases {
            let hits = detect_untrusted_lockfile_urls(path, bytes);
            assert_eq!(
                hits.iter().any(|h| h.0 == "DEPENDENCY_PATH_ESCAPE"),
                escapes,
                "{path}: {hits:?}"
            );
        }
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

    #[test]
    fn lockfile_fixture_paths_and_github_codeload_are_downgraded() {
        let codeload = b"lockfileVersion: '9.0'\npackages:\n  pkg@1.2.3:\n    resolution: {tarball: 'https://codeload.github.com/org/repo/tar.gz/abc'}\n";
        let hits = detect_untrusted_lockfile_urls("pnpm-lock.yaml", codeload);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].0, "LOCKFILE_GIT_DEPENDENCY");
        assert_eq!(hits[0].1, Severity::Yellow);

        let fixture = br#"{"packages":{"node_modules/pkg":{"resolved":"https://evil.tld/trojan.tgz"}}}"#;
        let findings = dependency_findings("tests/fixtures/package-lock.json", fixture, None);
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.severity != Severity::Red), "{findings:?}");
    }
}
