use crate::config;
use crate::external;
use crate::git::{self, CommitInfo, RemoteInfo, TreeEntry};
use crate::scanner::{self, Finding, PayloadScanner, RiskLevel, Severity};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubRepoMeta {
    pub full_name: String,
    pub stars: u64,
    pub forks: u64,
    #[serde(default)]
    pub subscribers: u64,
    pub open_issues: u64,
    pub archived: bool,
    pub disabled: bool,
    pub is_fork: bool,
    #[serde(default)]
    pub parent_full_name: Option<String>,
    #[serde(default)]
    pub size_kb: Option<u64>,
    pub created_at: String,
    pub pushed_at: Option<String>,
    pub age_days: f64,
    pub pushed_age_hours: Option<f64>,
}

impl GithubRepoMeta {
    fn update_ages(&mut self, now: u64) {
        let hours_ago = |stamp| {
            DateTime::parse_from_rfc3339(stamp)
                .ok()
                .map(|date| ((now as i64 - date.timestamp()).max(0) as f64) / 3600.0)
        };
        self.age_days = hours_ago(&self.created_at).map_or(999.0, |hours| hours / 24.0);
        self.pushed_age_hours = self.pushed_at.as_deref().and_then(hours_ago);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubOwnerMeta {
    pub login: String,
    #[serde(rename = "type", default)]
    pub account_type: String,
    pub created_at: String,
    #[serde(default)]
    pub public_repos: u64,
    #[serde(default)]
    pub followers: u64,
    #[serde(default)]
    pub following: u64,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub blog: Option<String>,
    #[serde(default)]
    pub bio: Option<String>,
    #[serde(default)]
    pub twitter_username: Option<String>,
    pub age_days: f64,
}

impl GithubOwnerMeta {
    fn update_age(&mut self, now: u64) {
        self.age_days = DateTime::parse_from_rfc3339(&self.created_at)
            .ok()
            .map(|date| ((now as i64 - date.timestamp()).max(0) as f64) / 86_400.0)
            .unwrap_or(999.0);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloneAuditReport {
    pub url: String,
    pub normalized_url: String,
    pub owner: Option<String>,
    pub repo: Option<String>,
    pub head_sha: Option<String>,
    pub head_commit: Option<CommitInfo>,
    pub total_files: usize,
    pub total_scannable_files: usize,
    pub scanned_files: usize,
    pub partial_scan: bool,
    pub scanned_assets: usize,
    pub github_meta_status: String,
    pub github_meta: Option<GithubRepoMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_owner: Option<GithubOwnerMeta>,
    #[serde(default)]
    pub github_owner_status: String,
    pub risk: RiskLevel,
    pub findings: Vec<Finding>,
    pub deps_present: Vec<String>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone)]
pub struct CloneAuditOptions {
    pub check_github_meta: bool,
    pub run_external: bool,
    pub cooldown_hours: u64,
}

impl Default for CloneAuditOptions {
    fn default() -> Self {
        Self {
            check_github_meta: true,
            run_external: false,
            cooldown_hours: 72,
        }
    }
}

/// Resolves an existing local Git repository path (working tree or bare repo) for zero-copy
/// read-only `--audit-only` inspection without cloning packfiles into a temp directory.
fn resolve_existing_local_git_repo(raw_url: &str) -> Option<PathBuf> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let path = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("file") || rest.contains(['?', '#']) {
            return None;
        }
        let (authority, path) = rest.split_at(rest.find('/')?);
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return None;
        }
        let decoded = decode_file_path(path)?;
        if cfg!(windows) {
            let drive = decoded.strip_prefix('/')?;
            if !drive.as_bytes().first()?.is_ascii_alphabetic()
                || drive.as_bytes().get(1..3) != Some(b":/")
            {
                return None;
            }
            PathBuf::from(drive)
        } else {
            PathBuf::from(decoded)
        }
    } else {
        PathBuf::from(trimmed)
    };
    let dot_git = path.join(".git");
    if dot_git.is_dir()
        && dot_git.join("objects").is_dir()
        && dot_git.join("refs").is_dir()
        && is_valid_git_head_file(&dot_git.join("HEAD"))
    {
        return Some(path);
    }
    let bare =
        path.join("HEAD").is_file() && path.join("objects").is_dir() && path.join("refs").is_dir();
    if !(dot_git.is_dir() || dot_git.is_file() || bare) {
        return None;
    }
    let prefix = git::run_git_stdout(&path, &["rev-parse", "--show-prefix"], true).ok()?;
    if prefix.trim().is_empty() {
        Some(path)
    } else {
        None
    }
}

fn is_valid_git_head_file(head_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(head_path) else {
        return false;
    };
    let Some(line) = raw.lines().next().map(str::trim) else {
        return false;
    };
    line.starts_with("ref: refs/")
        || ((line.len() == 40 || line.len() == 64) && line.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn decode_file_path(path: &str) -> Option<String> {
    let mut bytes = path.bytes();
    let mut out = Vec::with_capacity(path.len());
    while let Some(b) = bytes.next() {
        let decoded = if b == b'%' {
            let high = (bytes.next()? as char).to_digit(16)?;
            let low = (bytes.next()? as char).to_digit(16)?;
            (high * 16 + low) as u8
        } else {
            b
        };
        if decoded == 0 {
            return None;
        }
        out.push(decoded);
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
#[test]
fn local_file_urls_decode_spaces_and_verify_git_roots() {
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo space");
    let child = repo.join("nested");
    fs::create_dir_all(&child).unwrap();
    git::run_git_stdout(&repo, &["init"], true).unwrap();

    let path = repo
        .to_str()
        .unwrap()
        .replace('\\', "/")
        .replace(' ', "%20");
    let url_path = if cfg!(windows) {
        format!("/{path}")
    } else {
        path
    };
    for scheme in ["file://", "FIlE://localhost"] {
        let url = format!("{scheme}{url_path}");
        let actual = resolve_existing_local_git_repo(&url).unwrap();
        assert_eq!(actual.canonicalize().unwrap(), repo.canonicalize().unwrap());
    }
    let relative = child.join("..");
    assert!(resolve_existing_local_git_repo(relative.to_str().unwrap()).is_some());
    fs::write(child.join("HEAD"), "plain text, outside a Git root\n").unwrap();
    fs::create_dir(child.join("objects")).unwrap();
    fs::create_dir(child.join("refs")).unwrap();
    assert!(resolve_existing_local_git_repo(child.to_str().unwrap()).is_none());
    let bare = tmp.path().join("bare space");
    fs::create_dir(&bare).unwrap();
    git::run_git_stdout(&bare, &["init", "--bare"], true).unwrap();
    assert_eq!(
        resolve_existing_local_git_repo(bare.to_str().unwrap()),
        Some(bare)
    );
    assert_eq!(decode_file_path("/bad%00path"), None);
    assert_eq!(decode_file_path("/bad%2"), None);
}

/// Normalizes skill/plugin source specs into a GitHub repository URL:
/// `owner/repo`, `owner/repo@skill`, `https://github.com/owner/repo/tree/...`,
/// and `https://skills.sh/owner/repo/skill` all map to the source repository.
pub fn normalize_skill_source(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('~')
        || trimmed.contains('\\')
        || trimmed
            .as_bytes()
            .get(1)
            .is_some_and(|b| *b == b':' && trimmed.as_bytes()[0].is_ascii_alphabetic())
    {
        return None;
    }
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !trimmed.contains("://") {
        let base = match trimmed.split_once('@') {
            Some((left, _)) if !left.contains('@') => left,
            _ => trimmed,
        };
        let parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && valid_part(parts[0]) && valid_part(parts[1]) {
            let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
            return Some(format!("https://github.com/{}/{}", parts[0], repo));
        }
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (host, path) = rest.split_once('/')?;
    let host = host
        .rsplit('@')
        .next()
        .unwrap_or(host)
        .split(':')
        .next()
        .unwrap_or(host)
        .to_ascii_lowercase();
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if host == "skills.sh" || host == "www.skills.sh" {
        if parts.len() >= 2 && valid_part(parts[0]) && valid_part(parts[1]) {
            let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
            return Some(format!("https://github.com/{}/{}", parts[0], repo));
        }
        return None;
    }
    if (host == "github.com" || host == "www.github.com")
        && parts.len() >= 2
        && valid_part(parts[0])
        && valid_part(parts[1])
    {
        let repo = parts[1].strip_suffix(".git").unwrap_or(parts[1]);
        return Some(format!("https://github.com/{}/{}", parts[0], repo));
    }
    None
}

fn parse_clone_remote(url: &str) -> git::RemoteInfo {
    let path = url.trim();
    let remote = git::parse_remote_url(path);
    if !remote.is_local
        && !path.contains("://")
        && !path.starts_with('-')
        && Path::new(path).is_dir()
    {
        return git::parse_remote_url(&format!("./{path}"));
    }
    if let Some(normalized) = normalize_skill_source(path) {
        return git::parse_remote_url(&normalized);
    }
    remote
}

/// Performs a zero-checkout quarantine audit of `url`:
/// - For existing local repositories (`--audit-only`), inspects `HEAD` directly read-only with
///   hardened git flags (zero packfile copy, zero TempDir I/O).
/// - For remote repositories, clones into an isolated temp directory (`--no-checkout --depth 1
///   --filter=blob:limit=4m`) in parallel with GitHub API metadata lookup, then streams all
///   blobs via ONE unified `git cat-file --batch` pipe and scans in parallel via `rayon`.
pub fn audit_url(url: &str, opts: &CloneAuditOptions) -> Result<CloneAuditReport> {
    let start = Instant::now();
    let remote = parse_clone_remote(url);
    let clone_url = remote.raw_url.clone();

    if remote.is_local {
        if let Some(local_repo) = resolve_existing_local_git_repo(&clone_url) {
            if let Ok(report) = audit_quarantined_repo(
                &local_repo,
                url,
                &remote,
                opts,
                None,
                "not_applicable".into(),
                start,
            ) {
                return Ok(report);
            }
        }
    }

    let tmp = tempfile::tempdir()?;
    let quarantine_dir = tmp.path().join("quarantine");

    let (clone_res, github_meta, github_meta_status) =
        clone_and_fetch_meta(&clone_url, &quarantine_dir, &remote, opts, Some("4m"));
    clone_res?;

    audit_quarantined_repo(
        &quarantine_dir,
        url,
        &remote,
        opts,
        github_meta,
        github_meta_status,
        start,
    )
}

/// Audits `url` in `--no-checkout` quarantine and ONLY materializes a working tree into
/// `dest` if the risk verdict is permitted (`Green`, or `Yellow` with `allow_yellow`, or `force`).
/// Creates the hidden quarantine directory on the same volume as `dest` when possible so promoting
/// quarantine -> `dest` is an instant O(1) atomic `fs::rename` with ZERO second clone.
pub fn safe_clone(
    url: &str,
    dest: &Path,
    opts: &CloneAuditOptions,
    allow_yellow: bool,
    force: bool,
) -> Result<(CloneAuditReport, bool)> {
    let dest_s = dest.to_string_lossy();
    if dest_s.trim().is_empty() || dest_s.trim().starts_with('-') {
        return Err(anyhow!(
            "refusing invalid destination path `{dest_s}` (empty or starts with '-')"
        ));
    }
    if dest.exists() || dest.symlink_metadata().is_ok() {
        return Err(anyhow!(
            "destination path {} already exists",
            dest.display()
        ));
    }

    let start = Instant::now();
    let remote = parse_clone_remote(url);
    let clone_url = remote.raw_url.clone();

    // Prefer same-filesystem temp dir so `fs::rename` promotes in <1ms even across drives (`E:\`).
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = tempfile::Builder::new()
        .prefix(".frisk-quarantine-")
        .tempdir_in(parent)
        .or_else(|_| tempfile::tempdir())?;
    let quarantine_dir = tmp.path().join("q");

    // Full shallow clone (no blob filter) so promoting quarantine -> dest needs ZERO network!
    let (clone_res, github_meta, github_meta_status) =
        clone_and_fetch_meta(&clone_url, &quarantine_dir, &remote, opts, None);
    clone_res?;

    let report = audit_quarantined_repo(
        &quarantine_dir,
        url,
        &remote,
        opts,
        github_meta,
        github_meta_status,
        start,
    )?;

    let allowed = match report.risk {
        RiskLevel::Green | RiskLevel::UpToDate => true,
        RiskLevel::Yellow => allow_yellow || force,
        RiskLevel::Red => force,
        RiskLevel::Error => false,
    };

    if !allowed {
        // TempDir drops automatically -> ZERO trace on disk!
        return Ok((report, false));
    }

    git::promote_quarantine_to_dest(&quarantine_dir, dest, &clone_url)?;
    Ok((report, true))
}

fn clone_and_fetch_meta(
    clone_url: &str,
    quarantine_dir: &Path,
    remote: &RemoteInfo,
    opts: &CloneAuditOptions,
    blob_limit: Option<&str>,
) -> (Result<()>, Option<GithubRepoMeta>, String) {
    let want_meta = opts.check_github_meta
        && !remote.is_local
        && remote.host.as_deref() == Some("github.com")
        && remote.owner.is_some()
        && remote.repo.is_some();

    if !want_meta {
        let res =
            git::clone_no_checkout_filtered(clone_url, quarantine_dir, remote.is_local, blob_limit);
        return (res, None, "not_applicable".into());
    }

    let owner = remote.owner.as_deref().unwrap();
    let repo = remote.repo.as_deref().unwrap();
    std::thread::scope(|s| {
        let meta_h = s.spawn(|| fetch_github_meta(owner, repo));
        let clone_res =
            git::clone_no_checkout_filtered(clone_url, quarantine_dir, remote.is_local, blob_limit);
        let lookup = meta_h
            .join()
            .unwrap_or_else(|_| GithubLookup::failed(GithubStatus::Unavailable));
        (clone_res, lookup.meta, lookup.status.as_str().into())
    })
}

fn audit_quarantined_repo(
    quarantine_dir: &Path,
    raw_url: &str,
    remote: &RemoteInfo,
    opts: &CloneAuditOptions,
    github_meta: Option<GithubRepoMeta>,
    github_meta_status: String,
    start: Instant,
) -> Result<CloneAuditReport> {
    let head_oid = match git::resolve_head_sha_fast(quarantine_dir) {
        Some(oid) => oid,
        None => git::rev_parse(quarantine_dir, "HEAD")?,
    };
    let tree = git::ls_tree(quarantine_dir, &head_oid)?;
    let has_agent_bundle = tree.iter().any(|e| {
        let path_low = scanner::normalize_path_lower(&e.path);
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);
        scanner::is_agent_bundle_marker(&path_low, file_name)
    });
    let tree_by_path: HashMap<&str, &TreeEntry> =
        tree.iter().map(|e| (e.path.as_str(), e)).collect();

    let custom_rules = config::load_custom_rules_cached();
    let mut findings = Vec::new();

    let (github_owner, github_owner_status) = if github_meta.is_some() {
        match remote.owner.as_deref().map(fetch_github_owner) {
            Some(lookup) => (lookup.owner, lookup.status.as_str().to_string()),
            None => (None, "not_applicable".to_string()),
        }
    } else {
        (None, "not_applicable".to_string())
    };

    // 1. GitHub reputation, server-observed push cooldown & star-farm checks
    let star_burst = github_meta.as_ref().and_then(|meta| {
        if meta.stars < STAR_BURST_MIN_STARS {
            return None;
        }
        let token = github_api_token()?;
        let owner = remote.owner.as_deref()?;
        let repo = remote.repo.as_deref()?;
        fetch_star_burst(owner, repo, meta.stars, &token)
    });
    if let Some(ref meta) = github_meta {
        if meta.stars < LOW_STAR_REPO_THRESHOLD {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "LOW_STAR_REPO".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Low GitHub reputation: repository has only {} star(s) (< {})",
                    meta.stars, LOW_STAR_REPO_THRESHOLD
                ),
                detail: "Very low star count provides minimal independent community validation; AI agent recommendations of 0-2 star repositories are a common malware lure — review the author and code before running anything".into(),
                file: None,
                line: None,
                snippet: None,
            });
        }
        if meta.disabled {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "DISABLED_GITHUB_REPO".into(),
                severity: Severity::Red,
                title: format!("Repository {} is marked disabled by GitHub", meta.full_name),
                detail: "GitHub-disabled repositories are commonly taken down for abuse or malware"
                    .into(),
                file: None,
                line: None,
                snippet: None,
            });
        }
        if meta.archived {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "ARCHIVED_GITHUB_REPO".into(),
                severity: Severity::Info,
                title: "GitHub repository is archived".into(),
                detail: "GitHub has marked the repository read-only".into(),
                file: None,
                line: None,
                snippet: None,
            });
        }
        if meta.age_days < 7.0 {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "FRESH_GITHUB_REPO".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Repository {} is only {:.1} days old (★{})",
                    meta.full_name, meta.age_days, meta.stars
                ),
                detail: if meta.is_fork {
                    meta.parent_full_name.as_deref().map_or_else(
                        || "This repository is a recently created fork".into(),
                        |parent| format!("This repository is a recently created fork of {parent}"),
                    )
                } else {
                    "Newly created GitHub repos are frequently used for supply-chain lures and fake recruiter repos".into()
                },
                file: None,
                line: None,
                snippet: None,
            });
        }
        if opts.cooldown_hours > 0 {
            if let Some(push_h) = meta.pushed_age_hours {
                if push_h < opts.cooldown_hours as f64 && meta.age_days < 365.0 {
                    findings.push(Finding {
                        layer: "cooldown".into(),
                        code: "RECENT_PUSH_COOLDOWN".into(),
                        severity: Severity::Yellow,
                        title: format!(
                            "Server-observed push {:.1}h ago (< {}h cooldown window)",
                            push_h, opts.cooldown_hours
                        ),
                        detail:
                            "Uses GitHub server `pushed_at` (cannot be forged via GIT_AUTHOR_DATE)"
                                .into(),
                        file: None,
                        line: None,
                        snippet: None,
                    });
                }
            }
        }
        if let Some(reason) = star_farm_reason(meta) {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "STAR_FARM_SUSPECT".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Star-farm anomaly: ★{} forks={} watchers={} age={:.1}d",
                    meta.stars, meta.forks, meta.subscribers, meta.age_days
                ),
                detail: reason,
                file: None,
                line: None,
                snippet: None,
            });
        }
        if let Some(burst) = star_burst {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "STAR_BURST_SUSPECT".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Stargazer burst anomaly: {} of latest {} stars arrived within 10 minutes",
                    burst.max_10min, burst.sample_size
                ),
                detail: format!(
                    "Sampled latest stargazers: {} star(s) within 1 minute and {} within 10 minutes — burst acquisition is consistent with purchased or farmed stars; review author and code carefully",
                    burst.max_1min, burst.max_10min
                ),
                file: None,
                line: None,
                snippet: None,
            });
        }
    }
    if let Some(ref owner) = github_owner {
        if owner_is_new(owner) {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "NEW_GITHUB_OWNER".into(),
                severity: Severity::Yellow,
                title: format!(
                    "GitHub owner account `{}` is only {:.1} days old (< 30d)",
                    owner.login, owner.age_days
                ),
                detail: format!(
                    "{} account created {:.1} days ago (repos={}, followers={}, following={}); fresh owner accounts are a common burner/lure pattern, especially with 1-2 star repos recommended by AI agents",
                    owner.account_type, owner.age_days, owner.public_repos, owner.followers, owner.following
                ),
                file: None,
                line: None,
                snippet: None,
            });
        } else if owner_profile_looks_empty(owner) {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "EMPTY_GITHUB_OWNER_PROFILE".into(),
                severity: Severity::Yellow,
                title: format!(
                    "GitHub owner `{}` has a sparse/new profile (repos={}, followers={})",
                    owner.login, owner.public_repos, owner.followers
                ),
                detail: format!(
                    "Account is {:.1} days old with {} public repo(s), {} follower(s), {} following and no company/blog/twitter signal — throwaway accounts frequently front malware repositories",
                    owner.age_days, owner.public_repos, owner.followers, owner.following
                ),
                file: None,
                line: None,
                snippet: None,
            });
        }
    }

    // 2 + 3. Single-pass tree classification (normalizes `path_low` ONCE per entry instead of 4x,
    //        and avoids cloning the entire tree into a temporary `Vec<ChangedFile>`):
    //    - Surface checks (submodules, autoexec hooks, git hooks, AI configs, compiled/wasm binaries)
    //    - Dependency manifest tracking (`deps_present`)
    //    - Prioritized text selection with anti-padding rules:
    //      * High-priority configs/hooks/AI/build/Unity Editor scripts (prio 0..=1): scanned up to 2 MiB!
    //        (If > 2 MiB, emit OVERSIZED_HIGH_RISK_FILE so attackers can't pad past size limits.)
    //      * Regular scripts/code (prio 2..=3): <= 256 KiB; extensionless files (shebang scripts): <= 64 KiB.
    //    - Binary assets (up to 250 of ANY size >= 16 bytes, 4 KiB prefix read)
    //    - Lockfiles & GitHub workflows (reusing the SAME single cat-file batch!)
    const MAX_SCANNED_TEXT_FILES: usize = 250;
    const MAX_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;
    const MAX_TOTAL_PRIORITY_TEXT_BYTES: usize = 16 * 1024 * 1024;
    const MAX_HIGH_RISK_FILE_BYTES: u64 = scanner::MAX_PRIORITY_BLOB_BYTES as u64;
    const MAX_REGULAR_FILE_BYTES: u64 = 256 * 1024;
    const MAX_EXTENSIONLESS_BYTES: u64 = 64 * 1024;
    const MAX_SCANNED_ASSETS: usize = 250;
    const ASSET_PREFIX_BYTES: usize = 4096;

    let mut ai_config_files: Vec<String> = Vec::new();
    let mut deps_set: BTreeSet<String> = BTreeSet::new();
    let mut prioritized: Vec<(&TreeEntry, u8)> = Vec::new();
    let mut symlinks: Vec<&TreeEntry> = Vec::new();
    let mut selected_assets: Vec<&TreeEntry> = Vec::new();
    let mut lockfile_entries: Vec<&TreeEntry> = Vec::new();
    let mut archive_entries = Vec::new();
    let mut bytecode_entries: Vec<&TreeEntry> = Vec::new();
    let mut workflow_entries: Vec<&TreeEntry> = Vec::new();
    let mut missing_blobs = 0usize;

    for e in &tree {
        if e.mode == "160000" {
            findings.push(Finding {
                layer: "surface".into(),
                code: "SUBMODULE_POINTER_CHANGED".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Git submodule gitlink present in repo: {}",
                    scanner::sanitize_for_agent(&e.path, 100)
                ),
                detail: "Submodule code lives in an external repository not audited here".into(),
                file: Some(e.path.clone()),
                line: None,
                snippet: None,
            });
            continue;
        }

        let path_low = scanner::normalize_path_lower(&e.path);
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);

        if scanner::is_dep_manifest_name(file_name) {
            deps_set.insert(e.path.clone());
        }

        let is_autoexec = scanner::is_autoexec_dev_hook(&path_low, file_name);
        let is_ai = !is_autoexec
            && (scanner::is_ai_instruction_file(&path_low, file_name)
                || (has_agent_bundle && scanner::is_ai_bundle_member(&path_low, file_name)));
        if is_autoexec {
            let low_risk_hook = path_low.ends_with(".vscode/tasks.json")
                || file_name == ".envrc"
                || file_name == ".lfsconfig";
            findings.push(Finding {
                layer: "surface".into(),
                code: "DEV_AUTOEXEC_HOOK".into(),
                severity: if low_risk_hook {
                    Severity::Yellow
                } else {
                    Severity::Red
                },
                title: format!(
                    "Auto-execution dev hook present in repo: {}",
                    scanner::sanitize_for_agent(&e.path, 100)
                ),
                detail: "IDE/Git/direnv/.pth hook files can run commands automatically".into(),
                file: Some(e.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_git_hook_file(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "GIT_HOOK_FILE".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Git hook script present in repo: {}",
                    scanner::sanitize_for_agent(&e.path, 100)
                ),
                detail: "Review hook script contents before committing in this repository".into(),
                file: Some(e.path.clone()),
                line: None,
                snippet: None,
            });
        } else if is_ai {
            ai_config_files.push(e.path.clone());
        }

        if scanner::is_native_compiled_binary(&path_low) {
            let low_risk_binary = scanner::is_benign_binary_context_path(&path_low);
            findings.push(Finding {
                layer: "surface".into(),
                code: "COMPILED_BINARY_IN_REPO".into(),
                severity: if low_risk_binary {
                    Severity::Yellow
                } else {
                    Severity::Red
                },
                title: format!(
                    "Compiled binary committed directly in repo: {}",
                    scanner::sanitize_for_agent(&e.path, 100)
                ),
                detail:
                    "Opaque executables inside source repositories are a primary dropper vector"
                        .into(),
                file: Some(e.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_bytecode_or_wasm_binary(&path_low) {
            if path_low.ends_with(".pyc") || path_low.ends_with(".pyo") {
                bytecode_entries.push(e);
            } else {
                findings.push(Finding {
                    layer: "surface".into(),
                    code: "BYTECODE_OR_WASM_IN_REPO".into(),
                    severity: Severity::Yellow,
                    title: format!(
                        "Bytecode/WebAssembly artifact committed in repo: {}",
                        scanner::sanitize_for_agent(&e.path, 100)
                    ),
                    detail: "Committed `.wasm`/`.pyc`/`.jar` artifact warrants review".into(),
                    file: Some(e.path.clone()),
                    line: None,
                    snippet: None,
                });
            }
        }

        if e.size == git::UNKNOWN_BLOB_SIZE {
            missing_blobs += 1;
            continue;
        }
        if e.mode == "120000" {
            symlinks.push(e);
            continue;
        }
        if e.size == 0 {
            continue;
        }

        if (18..=MAX_ARCHIVE_BYTES as u64).contains(&e.size)
            && (is_zip_package(&path_low) || is_extended_archive_package(&path_low))
        {
            archive_entries.push(e);
        }

        if e.size <= external::MAX_EXTERNAL_BLOB_BYTES as u64 {
            if external::is_lockfile_path(&e.path) {
                lockfile_entries.push(e);
            } else if opts.run_external && external::is_workflow_path(&e.path) {
                workflow_entries.push(e);
            }
        }

        if e.size >= 16
            && selected_assets.len() < MAX_SCANNED_ASSETS
            && scanner::is_checkable_asset_ext(&e.path)
        {
            selected_assets.push(e);
            if !path_low.ends_with(".scr") {
                continue;
            }
        }

        let is_build_ci = scanner::is_build_or_ci_surface(&path_low, file_name)
            || scanner::is_workspace_payload_path(&path_low, file_name);
        let prio = priority_for_normalized(&path_low, file_name, is_autoexec, is_ai, is_build_ci);
        if prio <= 1 {
            if e.size <= MAX_HIGH_RISK_FILE_BYTES {
                prioritized.push((e, prio));
            } else {
                findings.push(Finding {
                    layer: "surface".into(),
                    code: "OVERSIZED_HIGH_RISK_FILE".into(),
                    severity: Severity::Yellow,
                    title: format!(
                        "High-risk config/hook/script exceeds 2 MiB ({} KiB): {}",
                        e.size / 1024,
                        e.path
                    ),
                    detail: "Abnormally large config/hook files can indicate padding-based scanner evasion".into(),
                    file: Some(e.path.clone()),
                    line: None,
                    snippet: None,
                });
            }
        } else if e.size <= MAX_REGULAR_FILE_BYTES
            && is_scannable_text_normalized(&path_low, is_autoexec, is_ai, is_build_ci)
        {
            prioritized.push((e, prio));
        } else if e.size <= MAX_EXTENSIONLESS_BYTES && is_extensionless_name(file_name) {
            prioritized.push((e, 2));
        }
    }
    if !ai_config_files.is_empty() {
        findings.push(scanner::make_grouped_ai_config_finding(
            "AI_AGENT_CONFIG_PRESENT",
            &ai_config_files,
        ));
    }

    prioritized.sort_by_key(|(e, prio)| (*prio, e.size));

    let total_scannable_files = prioritized.len();
    let mut hit_cap = total_scannable_files > MAX_SCANNED_TEXT_FILES || missing_blobs != 0;
    if missing_blobs != 0 {
        findings.push(Finding {
            layer: "surface".into(),
            code: "MISSING_BLOB_CONTENT".into(),
            severity: Severity::Yellow,
            title: format!("{missing_blobs} Git blob(s) were unavailable for inspection"),
            detail: "The audit could not read their size or content".into(),
            file: None,
            line: None,
            snippet: None,
        });
    }

    let mut selected_text: Vec<&TreeEntry> =
        Vec::with_capacity(MAX_SCANNED_TEXT_FILES.min(total_scannable_files));
    let mut budgeted_bytes = 0usize;
    for (entry, prio) in prioritized.into_iter().take(MAX_SCANNED_TEXT_FILES) {
        let next = budgeted_bytes.saturating_add(entry.size as usize);
        let cap = if prio <= 1 {
            MAX_TOTAL_PRIORITY_TEXT_BYTES
        } else {
            MAX_TOTAL_TEXT_BYTES
        };
        if next > cap {
            hit_cap = true;
            continue;
        }
        budgeted_bytes = next;
        selected_text.push(entry);
    }
    // A selected .scr blob is inspected with its full content instead of reading its prefix twice.
    selected_assets.retain(|asset| {
        !asset.path.to_ascii_lowercase().ends_with(".scr")
            || !selected_text.iter().any(|text| text.path == asset.path)
    });

    // Build ONE deduplicated request list for `git cat-file --batch`:
    //   idx 0 = "HEAD" commit object (replaces separate `git log -1` subprocess!)
    //   idx 1.. = unique OIDs across selected_text, symlinks, lockfiles, workflows,
    //             AND inline assets when `selected_assets.len() <= 32` (1 subprocess total!)
    let inline_assets = selected_assets.len() <= 32;
    let mut unique_reqs: Vec<(&str, usize, bool)> = Vec::with_capacity(
        1 + selected_text.len()
            + symlinks.len()
            + lockfile_entries.len()
            + workflow_entries.len()
            + if inline_assets {
                selected_assets.len()
            } else {
                0
            },
    );
    unique_reqs.push((&head_oid, 64 * 1024, false));
    let mut oid_to_slot: HashMap<&str, usize> = HashMap::with_capacity(selected_text.len() + 32);

    fn add_oid<'a>(
        unique_reqs: &mut Vec<(&'a str, usize, bool)>,
        oid_to_slot: &mut HashMap<&'a str, usize>,
        oid: &'a str,
        max_bytes: usize,
    ) -> usize {
        if let Some(&slot) = oid_to_slot.get(oid) {
            if max_bytes > unique_reqs[slot].1 {
                unique_reqs[slot].1 = max_bytes;
            }
            slot
        } else {
            let slot = unique_reqs.len();
            unique_reqs.push((oid, max_bytes, false));
            oid_to_slot.insert(oid, slot);
            slot
        }
    }

    let text_slots: Vec<(&str, usize)> = selected_text
        .iter()
        .map(|e| {
            (
                e.path.as_str(),
                add_oid(
                    &mut unique_reqs,
                    &mut oid_to_slot,
                    e.oid.as_str(),
                    MAX_HIGH_RISK_FILE_BYTES as usize,
                ),
            )
        })
        .collect();
    let sym_slots: Vec<(&str, usize)> = symlinks
        .iter()
        .map(|e| {
            (
                e.path.as_str(),
                add_oid(&mut unique_reqs, &mut oid_to_slot, e.oid.as_str(), 4096),
            )
        })
        .collect();
    let lock_slots: Vec<(&str, usize)> = lockfile_entries
        .iter()
        .map(|e| {
            (
                e.path.as_str(),
                add_oid(
                    &mut unique_reqs,
                    &mut oid_to_slot,
                    e.oid.as_str(),
                    external::MAX_EXTERNAL_BLOB_BYTES,
                ),
            )
        })
        .collect();
    let wf_slots: Vec<(&str, usize)> = workflow_entries
        .iter()
        .map(|e| {
            (
                e.path.as_str(),
                add_oid(
                    &mut unique_reqs,
                    &mut oid_to_slot,
                    e.oid.as_str(),
                    external::MAX_EXTERNAL_BLOB_BYTES,
                ),
            )
        })
        .collect();

    let mut archive_bytes = 0;
    let archive_slots: Vec<_> = archive_entries
        .into_iter()
        .filter(|e| {
            if archive_bytes + e.size > MAX_ARCHIVE_TOTAL_BYTES {
                return false;
            }
            archive_bytes += e.size;
            true
        })
        .take(64)
        .map(|e| {
            (
                e.path.as_str(),
                add_oid(
                    &mut unique_reqs,
                    &mut oid_to_slot,
                    &e.oid,
                    MAX_ARCHIVE_BYTES,
                ),
            )
        })
        .collect();

    let mut bytecode_budget = 0u64;
    let bytecode_slots: Vec<(&str, usize, Option<usize>)> = bytecode_entries
        .into_iter()
        .filter(|e| {
            if bytecode_budget + e.size > MAX_ARCHIVE_TOTAL_BYTES {
                return false;
            }
            bytecode_budget += e.size;
            true
        })
        .take(64)
        .map(|e| {
            let pyc_slot = add_oid(
                &mut unique_reqs,
                &mut oid_to_slot,
                e.oid.as_str(),
                scanner::MAX_PRIORITY_BLOB_BYTES,
            );
            let source_slot = pyc_source_path_str(&e.path).and_then(|source_path| {
                let src = tree_by_path.get(source_path.as_str())?;
                if src.size > 0 && src.size <= MAX_HIGH_RISK_FILE_BYTES {
                    Some(add_oid(
                        &mut unique_reqs,
                        &mut oid_to_slot,
                        src.oid.as_str(),
                        scanner::MAX_PRIORITY_BLOB_BYTES,
                    ))
                } else {
                    None
                }
            });
            (e.path.as_str(), pyc_slot, source_slot)
        })
        .collect();

    let inline_asset_start = unique_reqs.len();
    if inline_assets {
        for e in &selected_assets {
            unique_reqs.push((e.oid.as_str(), ASSET_PREFIX_BYTES, true));
        }
    }

    let asset_oids: Vec<&str> = if inline_assets {
        Vec::new()
    } else {
        selected_assets.iter().map(|e| e.oid.as_str()).collect()
    };

    // 4. Phase A: Drain the unified `cat-file --batch` (and parallel asset prefix batch ONLY if >32 assets).
    let mut loaded_blobs: Vec<Option<Vec<u8>>> = vec![None; inline_asset_start];
    let mut head_commit: Option<CommitInfo> = None;
    let mut inline_scanned_assets = 0usize;
    let mut inline_asset_findings: Vec<Finding> = Vec::new();

    let (bg_scanned_assets, bg_asset_findings) = std::thread::scope(|s| -> Result<_> {
        let asset_handle = if !asset_oids.is_empty() {
            Some(s.spawn(|| {
                let mut scanned_a = 0usize;
                let mut asset_f = Vec::new();
                git::cat_file_batch_prefix_each(
                    quarantine_dir,
                    &asset_oids,
                    ASSET_PREFIX_BYTES,
                    |idx, bytes| {
                        scanned_a += 1;
                        inspect_clone_asset(&selected_assets[idx].path, bytes, &mut asset_f);
                    },
                )?;
                Ok::<_, anyhow::Error>((scanned_a, asset_f))
            }))
        } else {
            None
        };

        git::cat_file_batch_mixed(quarantine_dir, &unique_reqs, |idx, oid, otype, bytes| {
            if idx == 0 {
                if otype == "commit" {
                    head_commit = git::parse_cat_file_commit(oid, bytes);
                }
            } else if idx < inline_asset_start {
                loaded_blobs[idx] = Some(bytes.to_vec());
            } else {
                inline_scanned_assets += 1;
                let asset_idx = idx - inline_asset_start;
                inspect_clone_asset(
                    &selected_assets[asset_idx].path,
                    bytes,
                    &mut inline_asset_findings,
                );
            }
        })?;

        match asset_handle {
            Some(handle) => handle
                .join()
                .map_err(|_| anyhow::anyhow!("asset worker stopped"))?,
            None => Ok((0, Vec::new())),
        }
    })?;
    if loaded_blobs.iter().skip(1).any(Option::is_none) {
        return Err(anyhow!(
            "one or more selected Git objects could not be read"
        ));
    }

    let scanned_assets = bg_scanned_assets + inline_scanned_assets;
    let mut asset_findings = bg_asset_findings;
    asset_findings.extend(inline_asset_findings);

    let head_sha = Some(head_oid);

    // Build zero-copy slices for lockfiles & workflows
    let lock_blobs: Vec<(&str, &[u8])> = lock_slots
        .iter()
        .filter_map(|&(p, slot)| loaded_blobs[slot].as_deref().map(|b| (p, b)))
        .collect();
    let wf_blobs: Vec<(&str, &[u8])> = wf_slots
        .iter()
        .filter_map(|&(p, slot)| loaded_blobs[slot].as_deref().map(|b| (p, b)))
        .collect();

    // Required AI instruction files must never be silently skipped because of binary/NUL
    // bytes: decodeable UTF-16/32 is handled by the scanner; unreadable ones become RED.
    for &(path, slot) in &text_slots {
        if let Some(bytes) = loaded_blobs[slot].as_deref() {
            if path.to_ascii_lowercase().ends_with(".scr") {
                inspect_clone_asset(path, bytes, &mut findings);
            }
            if scanner::decode_text_bytes(bytes).is_none() {
                let low = scanner::normalize_path_lower(path);
                let file_name = low.rsplit('/').next().unwrap_or(&low);
                let is_ai = scanner::is_ai_instruction_file(&low, file_name)
                    || (has_agent_bundle && scanner::is_ai_bundle_member(&low, file_name));
                if is_ai {
                    findings.push(Finding {
                        layer: "surface".into(),
                        code: "UNSUPPORTED_ENCODING".into(),
                        severity: Severity::Red,
                        title: "AI instruction file is binary or uses an unsupported encoding".into(),
                        detail: "Required instruction content must be readable text; binary/NUL-obfuscated AI files can hide instructions from review".into(),
                        file: Some(path.to_string()),
                        line: None,
                        snippet: None,
                    });
                }
            }
        }
    }

    // Scan dependency blobs once while the text and symlink checks run.
    let (scanned_files, payload_findings, symlink_findings, dependency_findings) =
        std::thread::scope(|s| {
            let dependency_handle = (!wf_blobs.is_empty() || !lock_blobs.is_empty()).then(|| {
                s.spawn(|| {
                    external::audit_dependency_blobs(&wf_blobs, &lock_blobs, opts.run_external)
                })
            });

            // Symlink checks (microseconds in memory)
            let mut sym_findings = Vec::new();
            for &(path, slot) in &sym_slots {
                if let Some(bytes) = loaded_blobs[slot].as_deref() {
                    if let Some(f) = scanner::inspect_symlink_target(path, bytes) {
                        sym_findings.push(f);
                    }
                }
            }

            // Engage Rayon multi-core text scanning ONLY when workload justifies thread-pool init
            // (>= 16 files and >= 512 KiB); smaller repos scan sequentially in <1ms without pool overhead!
            let (scanned_files, payload_findings) =
                if text_slots.len() >= 16 && budgeted_bytes >= 512 * 1024 {
                    let (cnt, findings_vec) = text_slots
                        .par_iter()
                        .fold(
                            || (0usize, PayloadScanner::new_with_bundle(&custom_rules, has_agent_bundle)),
                            |(mut cnt, mut ps), &(path, slot)| {
                                if let Some(bytes) = loaded_blobs[slot].as_deref() {
                                    if let Some(text) = scanner::decode_text_bytes(bytes) {
                                        cnt += 1;
                                        ps.scan_file_text(path, &text);
                                    }
                                }
                                (cnt, ps)
                            },
                        )
                        .map(|(cnt, ps)| (cnt, ps.finish()))
                        .reduce(
                            || (0usize, Vec::new()),
                            |(c1, mut f1), (c2, f2)| {
                                f1.extend(f2);
                                (c1 + c2, f1)
                            },
                        );
                    (cnt, findings_vec)
                } else {
                    let mut ps = PayloadScanner::new_with_bundle(&custom_rules, has_agent_bundle);
                    let mut cnt = 0usize;
                    for &(path, slot) in &text_slots {
                        if let Some(bytes) = loaded_blobs[slot].as_deref() {
                            if let Some(text) = scanner::decode_text_bytes(bytes) {
                                cnt += 1;
                                ps.scan_file_text(path, &text);
                            }
                        }
                    }
                    (cnt, ps.finish())
                };

            let dependency_findings = dependency_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            (
                scanned_files,
                payload_findings,
                sym_findings,
                dependency_findings,
            )
        });

    if hit_cap {
        let skipped = total_scannable_files.saturating_sub(scanned_files);
        if skipped > 0 {
            findings.push(Finding {
                layer: "surface".into(),
                code: "PARTIAL_SCAN_TRUNCATED".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Partial scan: {scanned_files}/{total_scannable_files} scannable text files inspected ({skipped} skipped)"
                ),
                detail: "High-priority hooks/configs/AI files were prioritized first, but remaining files exceeded the file count or byte budget — verify large repositories carefully".into(),
                file: None,
                line: None,
                snippet: None,
            });
        }
    }

    findings.extend(payload_findings);
    findings.extend(symlink_findings);
    findings.extend(asset_findings);
    for (path, slot) in archive_slots {
        if let Some(bytes) = loaded_blobs[slot].as_deref() {
            findings.extend(inspect_archive(path, bytes));
            findings.extend(crate::artifacts::inspect_archive_contents(path, bytes));
        }
    }
    for (path, pyc_slot, source_slot) in bytecode_slots {
        let Some(pyc_bytes) = loaded_blobs[pyc_slot].as_deref() else {
            continue;
        };
        let source_bytes = source_slot.and_then(|slot| loaded_blobs[slot].as_deref());
        let bytecode_findings =
            crate::artifacts::inspect_bytecode_file(path, pyc_bytes, source_bytes);
        if bytecode_findings.is_empty() {
            findings.push(Finding {
                layer: "surface".into(),
                code: "BYTECODE_OR_WASM_IN_REPO".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Bytecode artifact committed in repo: {}",
                    scanner::sanitize_for_agent(path, 100)
                ),
                detail: "Committed `.pyc`/`.pyo` artifact warrants review".into(),
                file: Some(path.to_string()),
                line: None,
                snippet: None,
            });
        } else {
            findings.extend(bytecode_findings);
        }
    }
    findings.extend(dependency_findings);

    findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
    let risk = scanner::grade_risk(&findings);
    let deps_present: Vec<String> = deps_set.into_iter().collect();

    Ok(CloneAuditReport {
        url: raw_url.to_string(),
        normalized_url: remote.raw_url.clone(),
        owner: remote.owner.clone(),
        repo: remote.repo.clone(),
        head_sha,
        head_commit,
        total_files: tree.len(),
        total_scannable_files,
        scanned_files,
        partial_scan: hit_cap,
        scanned_assets,
        github_meta_status,
        github_meta,
        github_owner,
        github_owner_status,
        risk,
        findings,
        deps_present,
        duration_ms: start.elapsed().as_millis(),
    })
}

const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

fn is_extended_archive_package(path: &str) -> bool {
    [
        ".docx", ".xlsx", ".pptx", ".odt", ".tar", ".tgz", ".gz",
    ]
    .iter()
    .any(|ext| path.ends_with(ext))
}

fn pyc_source_path_str(path: &str) -> Option<String> {
    let (dir, name) = match path.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, path),
    };
    let lower = name.to_ascii_lowercase();
    let base = if let Some(idx) = lower.find(".cpython-") {
        &name[..idx]
    } else if lower.ends_with(".pyc") || lower.ends_with(".pyo") {
        &name[..name.len() - 4]
    } else {
        return None;
    };
    Some(match dir {
        Some(dir) => format!("{dir}/{base}.py"),
        None => format!("{base}.py"),
    })
}

fn is_zip_package(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(
            ext,
            "zip"
                | "whl"
                | "vsix"
                | "nupkg"
                | "jar"
                | "xpi"
                | "crx"
                | "aar"
                | "docx"
                | "xlsx"
                | "pptx"
                | "odt"
                | "ods"
                | "odp"
                | "epub"
                | "apk"
                | "ipa"
        )
    })
}

fn zip_u16(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?) as usize)
}

fn zip_u32(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) as usize)
}

fn zip_container(bytes: &[u8]) -> Option<&[u8]> {
    if !bytes.starts_with(b"Cr24") {
        return Some(bytes);
    }
    let header_len = match zip_u32(bytes, 4)? {
        2 => 16usize
            .checked_add(zip_u32(bytes, 8)?)?
            .checked_add(zip_u32(bytes, 12)?)?,
        3 => 12usize.checked_add(zip_u32(bytes, 8)?)?,
        _ => return None,
    };
    bytes.get(header_len..)
}

fn archive_path_escapes(name: &[u8]) -> bool {
    if name.starts_with(b"/")
        || name.starts_with(b"\\")
        || (name.get(1) == Some(&b':') && name.first().is_some_and(u8::is_ascii_alphabetic))
    {
        return true;
    }
    let mut depth = 0;
    for component in name.split(|b| matches!(b, b'/' | b'\\')) {
        match component {
            b"" | b"." => {}
            b".." if depth == 0 => return true,
            b".." => depth -= 1,
            _ => depth += 1,
        }
    }
    false
}

fn has_disguised_executable_name(name: &[u8]) -> bool {
    let name = name
        .rsplit(|b| matches!(b, b'/' | b'\\'))
        .next()
        .unwrap_or(name);
    let mut parts = name.rsplit(|&b| b == b'.');
    let executable = [
        b"exe".as_slice(),
        b"scr",
        b"com",
        b"bat",
        b"cmd",
        b"ps1",
        b"vbs",
        b"lnk",
    ];
    let document = [
        b"pdf".as_slice(),
        b"doc",
        b"docx",
        b"jpg",
        b"jpeg",
        b"png",
        b"txt",
    ];
    if let (Some(ext), Some(previous), Some(stem)) = (parts.next(), parts.next(), parts.next()) {
        !stem.is_empty()
            && executable.iter().any(|e| ext.eq_ignore_ascii_case(e))
            && document.iter().any(|e| previous.eq_ignore_ascii_case(e))
    } else {
        false
    }
}

#[derive(Default)]
struct ZipObservations<'a> {
    escaping: Option<&'a [u8]>,
    filename_mismatch: Option<&'a [u8]>,
    disguised_executable: Option<&'a [u8]>,
}

fn read_zip_directory(bytes: &[u8]) -> Option<ZipObservations<'_>> {
    let bytes = zip_container(bytes)?;
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    // A standard single-volume ZIP has a 22-byte end record and a <= 65535-byte comment.
    let last = bytes.len().checked_sub(22)?;
    let first = last.saturating_sub(u16::MAX as usize);
    let end = (first..=last).rev().find(|&offset| {
        bytes[offset..].starts_with(b"PK\x05\x06")
            && zip_u16(bytes, offset + 20) == Some(last - offset)
    })?;
    if zip_u32(bytes, end + 4)? != 0 {
        return None;
    }
    let count = zip_u16(bytes, end + 10)?;
    if count > 4096 || count != zip_u16(bytes, end + 8)? {
        return None;
    }
    let start = zip_u32(bytes, end + 16)?;
    if start.checked_add(zip_u32(bytes, end + 12)?)? != end {
        return None;
    }
    let mut contents = ZipObservations::default();
    let mut central = bytes.get(start..end)?;
    for _ in 0..count {
        if !central.starts_with(b"PK\x01\x02") || zip_u16(central, 34)? != 0 {
            return None;
        }
        let name_end = 46 + zip_u16(central, 28)?;
        let name = central.get(46..name_end)?;
        let local_offset = zip_u32(central, 42)?;
        let local = bytes.get(local_offset..start)?;
        if !local.starts_with(b"PK\x03\x04") {
            return None;
        }
        let local_name = local.get(30..30 + zip_u16(local, 26)?)?;
        if archive_path_escapes(name) {
            contents.escaping.get_or_insert(name);
        } else if archive_path_escapes(local_name) {
            contents.escaping.get_or_insert(local_name);
        }
        if name != local_name {
            contents.filename_mismatch.get_or_insert(name);
        }
        if has_disguised_executable_name(name) {
            contents.disguised_executable.get_or_insert(name);
        }
        central = central.get(name_end + zip_u16(central, 30)? + zip_u16(central, 32)?..)?;
    }
    central.is_empty().then_some(contents)
}

fn inspect_clone_asset(path: &str, bytes: &[u8], findings: &mut Vec<Finding>) {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"Cr24") {
        let archive = inspect_archive(path, bytes);
        if !archive.is_empty() {
            findings.extend(archive);
            return;
        }
    }
    findings.extend(scanner::inspect_asset_bytes(path, bytes));
}

fn inspect_archive(path: &str, bytes: &[u8]) -> Vec<Finding> {
    let Some(archive) = read_zip_directory(bytes) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut push = |code: &str, severity, title: &str, detail: &str, member: Option<&[u8]>| {
        findings.push(Finding {
            layer: "payload".into(),
            code: code.into(),
            severity,
            title: title.into(),
            detail: detail.into(),
            file: Some(path.into()),
            line: None,
            snippet: member
                .map(|name| scanner::sanitize_for_agent(&String::from_utf8_lossy(name), 140)),
        });
    };
    if let Some(name) = archive.escaping {
        let test_fixture = scanner::is_test_or_fixture_path(&path.to_ascii_lowercase().replace('\\', "/"));
        push(
            "ARCHIVE_PATH_ESCAPE",
            if test_fixture {
                Severity::Yellow
            } else {
                Severity::Red
            },
            "Archive entry escapes the extraction directory",
            "The committed ZIP contains an absolute or parent-escaping member path",
            Some(name),
        );
    }
    if let Some(name) = archive.filename_mismatch {
        push(
            "ARCHIVE_FILENAME_MISMATCH",
            Severity::Yellow,
            "ZIP headers disagree on an entry name",
            "ZIP readers can disagree on the name they display or extract",
            Some(name),
        );
    }
    if let Some(name) = archive.disguised_executable {
        push(
            "ARCHIVE_DISGUISED_EXECUTABLE",
            Severity::Yellow,
            "Archive entry disguises an executable as a document",
            "This member combines a document extension with an executable extension",
            Some(name),
        );
    }
    if !is_zip_package(&path.to_ascii_lowercase()) {
        push(
            "DISGUISED_ZIP_ARCHIVE",
            Severity::Red,
            "Asset has a ZIP directory instead of its declared format",
            "The Git blob has a valid ZIP directory under an image, font or PDF filename",
            None,
        );
    }
    findings
}

fn github_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(4))
            .build()
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GithubStatus {
    Available,
    NotFound,
    Forbidden,
    RateLimited,
    Unauthorized,
    HttpError,
    Unavailable,
    InvalidResponse,
}

impl GithubStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
            Self::Unauthorized => "unauthorized",
            Self::HttpError => "http_error",
            Self::Unavailable => "unavailable",
            Self::InvalidResponse => "invalid_response",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct GithubLookup {
    meta: Option<GithubRepoMeta>,
    status: GithubStatus,
}

impl GithubLookup {
    fn failed(status: GithubStatus) -> Self {
        Self { meta: None, status }
    }
}

#[derive(Serialize, Deserialize)]
struct GithubCacheEntry {
    key: String,
    expires_at: u64,
    lookup: GithubLookup,
}

fn github_cached_repo_path(dir: &Path, key: &str) -> PathBuf {
    // Direct-mapped slots bound disk usage. The stored key prevents false hits on collisions.
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    dir.join(format!("repo-{:03}.json", hasher.finish() % 128))
}

fn read_meta_cache<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let file = std::fs::File::open(path).ok()?;
    serde_json::from_reader(file.take(32 * 1024)).ok()
}

fn write_meta_cache<T: Serialize>(path: &Path, value: &T) {
    let Some(dir) = path.parent() else { return };
    let _ = (|| -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(temp.as_file_mut(), value)?;
        temp.persist(path)?;
        Ok(())
    })();
}

fn unix_time() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

fn github_rate_delay(
    status: u16,
    retry_after: Option<&str>,
    remaining: Option<&str>,
    reset: Option<&str>,
    message: &str,
    now: u64,
) -> Option<u64> {
    let exhausted = remaining == Some("0");
    let retry = retry_after.and_then(|s| s.parse::<u64>().ok());
    let rate_limited = status == 429
        || (status == 403
            && (exhausted
                || retry.is_some()
                || message.to_ascii_lowercase().contains("rate limit")));
    if !rate_limited && !(status == 200 && exhausted) {
        return None;
    }
    let reset_delay = if exhausted {
        reset
            .and_then(|s| s.parse::<u64>().ok())
            .map(|unix| unix.saturating_sub(now))
    } else {
        None
    };
    Some(
        retry
            .into_iter()
            .chain(reset_delay)
            .max()
            .unwrap_or(60)
            .clamp(1, 86_400),
    )
}

fn github_json(resp: ureq::Response) -> Option<serde_json::Value> {
    serde_json::from_reader(resp.into_reader().take(512 * 1024)).ok()
}

fn parse_github_meta(val: &serde_json::Value, now: u64) -> Option<GithubRepoMeta> {
    let mut meta = GithubRepoMeta {
        full_name: val.get("full_name")?.as_str()?.to_string(),
        stars: val["stargazers_count"].as_u64().unwrap_or(0),
        forks: val["forks_count"].as_u64().unwrap_or(0),
        subscribers: val["subscribers_count"].as_u64().unwrap_or(0),
        open_issues: val["open_issues_count"].as_u64().unwrap_or(0),
        archived: val["archived"].as_bool().unwrap_or(false),
        disabled: val["disabled"].as_bool().unwrap_or(false),
        is_fork: val["fork"].as_bool().unwrap_or(false),
        parent_full_name: val["parent"]["full_name"].as_str().map(str::to_owned),
        size_kb: val["size"].as_u64(),
        created_at: val.get("created_at")?.as_str()?.to_string(),
        pushed_at: val["pushed_at"].as_str().map(str::to_owned),
        age_days: 0.0,
        pushed_age_hours: None,
    };
    DateTime::parse_from_rfc3339(&meta.created_at).ok()?;
    meta.update_ages(now);
    Some(meta)
}

fn github_api_token() -> Option<String> {
    ["GITHUB_TOKEN", "GH_TOKEN"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|token| !token.trim().is_empty())
}

const LOW_STAR_REPO_THRESHOLD: u64 = 10;
const STAR_BURST_MIN_STARS: u64 = 50;

/// Heuristic star-farm signals derived from one `/repos/{owner}/{repo}` response.
/// Low forks and watchers relative to stars on a young repository are the classic bought-star
/// signature; normal popular repositories grow forks and watchers alongside stars.
fn star_farm_reason(meta: &GithubRepoMeta) -> Option<String> {
    let stars = meta.stars;
    let forks = meta.forks;
    let subs = meta.subscribers;
    let age = meta.age_days.max(0.0);
    if stars < 50 {
        return None;
    }
    if stars >= 200 && age < 7.0 {
        return Some(format!(
            "Abnormally high star velocity: {stars} stars in only {age:.1} days since repository creation"
        ));
    }
    if stars >= 50 && age < 30.0 && forks <= 1 && subs <= 2 {
        return Some(format!(
            "{stars} stars in {age:.1} days with only {forks} fork(s) and {subs} watcher(s)"
        ));
    }
    if stars >= 200
        && age < 60.0
        && forks.saturating_mul(30) < stars
        && subs.saturating_mul(100) < stars
    {
        return Some(format!(
            "{stars} stars vs only {forks} fork(s) and {subs} watcher(s) on a {age:.1}-day-old repo (abnormal star/fork/watch ratio)"
        ));
    }
    if stars >= 300 && forks <= 2 && subs <= 2 {
        return Some(format!(
            "{stars} stars but only {forks} fork(s) and {subs} watcher(s) (extreme star/fork/watch mismatch)"
        ));
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StarBurst {
    sample_size: usize,
    max_1min: usize,
    max_10min: usize,
}

/// Detects bursts in stargazer timestamps: clusters of stars arriving within a minute or
/// ten minutes are consistent with purchased/bot stars rather than organic growth.
fn analyze_star_timestamp_burst(timestamps: &[i64]) -> Option<StarBurst> {
    if timestamps.len() < 20 {
        return None;
    }
    let mut ts = timestamps.to_vec();
    ts.sort_unstable();
    let max_in_window = |window: i64| -> usize {
        let mut best = 0usize;
        let mut left = 0usize;
        for right in 0..ts.len() {
            while ts[right].saturating_sub(ts[left]) > window {
                left += 1;
            }
            best = best.max(right - left + 1);
        }
        best
    };
    let max_1min = max_in_window(60);
    let max_10min = max_in_window(600);
    if max_10min >= 25 || max_1min >= 8 {
        Some(StarBurst {
            sample_size: ts.len(),
            max_1min,
            max_10min,
        })
    } else {
        None
    }
}

fn parse_starred_timestamps(val: &serde_json::Value) -> Vec<i64> {
    val.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let raw = item.get("starred_at")?.as_str()?;
                    DateTime::parse_from_rfc3339(raw).ok().map(|d| d.timestamp())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn fetch_star_burst(owner: &str, repo: &str, stars: u64, token: &str) -> Option<StarBurst> {
    if owner.is_empty() || repo.is_empty() || stars < STAR_BURST_MIN_STARS {
        return None;
    }
    let last_page = stars.div_ceil(100).max(1);
    let pages: Vec<u64> = if last_page > 1 {
        vec![last_page, last_page - 1]
    } else {
        vec![last_page]
    };
    for page in pages {
        let url = format!(
            "https://api.github.com/repos/{owner}/{repo}/stargazers?per_page=100&page={page}"
        );
        let req = github_http_agent()
            .get(&url)
            .set("User-Agent", "frisk-supply-chain-scanner")
            .set("Accept", "application/vnd.github.star+json")
            .set("Authorization", &format!("Bearer {}", token.trim()));
        let response = match req.call() {
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
            Err(_) => return None,
        };
        if response.status() != 200 {
            return None;
        }
        let val = github_json(response)?;
        let timestamps = parse_starred_timestamps(&val);
        if let Some(burst) = analyze_star_timestamp_burst(&timestamps) {
            return Some(burst);
        }
        if !timestamps.is_empty() {
            return None;
        }
    }
    None
}

fn parse_github_owner(val: &serde_json::Value, now: u64) -> Option<GithubOwnerMeta> {
    let mut owner = GithubOwnerMeta {
        login: val.get("login")?.as_str()?.to_string(),
        account_type: val["type"].as_str().unwrap_or("User").to_string(),
        created_at: val.get("created_at")?.as_str()?.to_string(),
        public_repos: val["public_repos"].as_u64().unwrap_or(0),
        followers: val["followers"].as_u64().unwrap_or(0),
        following: val["following"].as_u64().unwrap_or(0),
        company: val["company"].as_str().map(str::to_owned),
        blog: val["blog"].as_str().map(str::to_owned),
        bio: val["bio"].as_str().map(str::to_owned),
        twitter_username: val["twitter_username"].as_str().map(str::to_owned),
        age_days: 0.0,
    };
    DateTime::parse_from_rfc3339(&owner.created_at).ok()?;
    owner.update_age(now);
    Some(owner)
}

fn owner_is_new(owner: &GithubOwnerMeta) -> bool {
    owner.age_days < 30.0
}

fn owner_profile_looks_empty(owner: &GithubOwnerMeta) -> bool {
    let blank = |v: &Option<String>| v.as_deref().map(str::trim).unwrap_or("").is_empty();
    owner.followers == 0
        && owner.following <= 2
        && owner.public_repos <= 2
        && owner.age_days < 180.0
        && blank(&owner.company)
        && blank(&owner.blog)
        && blank(&owner.twitter_username)
}

#[derive(Serialize, Deserialize)]
struct GithubOwnerLookup {
    owner: Option<GithubOwnerMeta>,
    status: GithubStatus,
}

impl GithubOwnerLookup {
    fn failed(status: GithubStatus) -> Self {
        Self {
            owner: None,
            status,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct GithubOwnerCacheEntry {
    key: String,
    expires_at: u64,
    lookup: GithubOwnerLookup,
}

fn github_cached_owner_path(dir: &Path, key: &str) -> PathBuf {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    dir.join(format!("owner-{:03}.json", hasher.finish() % 128))
}

fn github_owner_cache_ttl(status: GithubStatus) -> Option<u64> {
    match status {
        GithubStatus::Available => Some(21_600),
        GithubStatus::NotFound => Some(300),
        _ => None,
    }
}

fn fetch_github_owner(owner: &str) -> GithubOwnerLookup {
    if owner.is_empty()
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return GithubOwnerLookup::failed(GithubStatus::InvalidResponse);
    }
    let token = github_api_token();
    let cache_dir = config::config_dir()
        .ok()
        .map(|dir| dir.join("github-owner-v1"));
    let key = owner.to_ascii_lowercase();
    let cache_path = cache_dir
        .as_deref()
        .map(|dir| github_cached_owner_path(dir, &key));
    let now = unix_time();
    if let Some(mut cached) = cache_path
        .as_deref()
        .and_then(read_meta_cache::<GithubOwnerCacheEntry>)
    {
        if let Some(ttl) = github_owner_cache_ttl(cached.lookup.status) {
            if cached.key == key && (1..=ttl).contains(&cached.expires_at.saturating_sub(now)) {
                if let Some(owner) = cached.lookup.owner.as_mut() {
                    owner.update_age(now);
                }
                return cached.lookup;
            }
        }
    }
    let backoff_path = cache_dir.as_ref().map(|dir| dir.join("retry-after.json"));
    if let Some(until) = backoff_path.as_deref().and_then(read_meta_cache::<u64>) {
        if (1..=86_400).contains(&until.saturating_sub(now)) {
            return GithubOwnerLookup::failed(GithubStatus::RateLimited);
        }
    }

    let url = format!("https://api.github.com/users/{owner}");
    let mut req = github_http_agent()
        .get(&url)
        .set("User-Agent", "frisk-supply-chain-scanner")
        .set("Accept", "application/vnd.github+json");
    if let Some(token) = token {
        req = req.set("Authorization", &format!("Bearer {}", token.trim()));
    }
    let response = match req.call() {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
        Err(_) => return GithubOwnerLookup::failed(GithubStatus::Unavailable),
    };
    let now = unix_time();
    let status = response.status();
    let mut delay = github_rate_delay(
        status,
        response.header("retry-after"),
        response.header("x-ratelimit-remaining"),
        response.header("x-ratelimit-reset"),
        "",
        now,
    );
    let lookup = match status {
        200 => match github_json(response).and_then(|val| parse_github_owner(&val, now)) {
            Some(owner) => GithubOwnerLookup {
                owner: Some(owner),
                status: GithubStatus::Available,
            },
            None => GithubOwnerLookup::failed(GithubStatus::InvalidResponse),
        },
        401 => GithubOwnerLookup::failed(GithubStatus::Unauthorized),
        403 | 429 => {
            if delay.is_none() {
                let body = github_json(response).unwrap_or_default();
                delay = github_rate_delay(
                    status,
                    None,
                    None,
                    None,
                    body["message"].as_str().unwrap_or(""),
                    now,
                );
            }
            GithubOwnerLookup::failed(if delay.is_some() {
                GithubStatus::RateLimited
            } else {
                GithubStatus::Forbidden
            })
        }
        404 => GithubOwnerLookup::failed(GithubStatus::NotFound),
        _ => GithubOwnerLookup::failed(GithubStatus::HttpError),
    };
    if let (Some(path), Some(delay)) = (backoff_path, delay) {
        write_meta_cache(&path, &now.saturating_add(delay));
    }
    if let (Some(path), Some(ttl)) = (cache_path, github_owner_cache_ttl(lookup.status)) {
        let cached = GithubOwnerCacheEntry {
            key,
            expires_at: now.saturating_add(ttl),
            lookup,
        };
        write_meta_cache(&path, &cached);
        return cached.lookup;
    }
    lookup
}

fn github_cache_ttl(status: GithubStatus) -> Option<u64> {
    match status {
        GithubStatus::Available => Some(300),
        GithubStatus::NotFound => Some(60),
        _ => None,
    }
}

fn fetch_github_meta(owner: &str, repo: &str) -> GithubLookup {
    if owner.is_empty()
        || repo.is_empty()
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || matches!(repo, "." | "..")
    {
        return GithubLookup::failed(GithubStatus::InvalidResponse);
    }
    let token = github_api_token();
    let cache_dir = if token.is_none() {
        config::config_dir()
            .ok()
            .map(|dir| dir.join("github-meta-v1"))
    } else {
        None
    };
    let key = format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    );
    let cache_path = cache_dir
        .as_deref()
        .map(|dir| github_cached_repo_path(dir, &key));
    let now = unix_time();
    if let Some(mut cached) = cache_path
        .as_deref()
        .and_then(read_meta_cache::<GithubCacheEntry>)
    {
        if let Some(ttl) = github_cache_ttl(cached.lookup.status) {
            if cached.key == key && (1..=ttl).contains(&cached.expires_at.saturating_sub(now)) {
                if let Some(meta) = cached.lookup.meta.as_mut() {
                    meta.update_ages(now);
                }
                return cached.lookup;
            }
        }
    }

    let backoff_path = cache_dir.as_ref().map(|dir| dir.join("retry-after.json"));
    if let Some(until) = backoff_path.as_deref().and_then(read_meta_cache::<u64>) {
        if (1..=86_400).contains(&until.saturating_sub(now)) {
            return GithubLookup::failed(GithubStatus::RateLimited);
        }
    }

    let url = format!("https://api.github.com/repos/{owner}/{repo}");
    let mut req = github_http_agent()
        .get(&url)
        .set("User-Agent", "frisk-supply-chain-scanner")
        .set("Accept", "application/vnd.github+json");
    if let Some(token) = token {
        req = req.set("Authorization", &format!("Bearer {}", token.trim()));
    }

    let response = match req.call() {
        Ok(resp) | Err(ureq::Error::Status(_, resp)) => resp,
        Err(_) => return GithubLookup::failed(GithubStatus::Unavailable),
    };
    let now = unix_time();
    let status = response.status();
    let mut delay = github_rate_delay(
        status,
        response.header("retry-after"),
        response.header("x-ratelimit-remaining"),
        response.header("x-ratelimit-reset"),
        "",
        now,
    );
    let lookup = match status {
        200 => match github_json(response).and_then(|val| parse_github_meta(&val, now)) {
            Some(meta) => GithubLookup {
                meta: Some(meta),
                status: GithubStatus::Available,
            },
            None => GithubLookup::failed(GithubStatus::InvalidResponse),
        },
        401 => GithubLookup::failed(GithubStatus::Unauthorized),
        403 | 429 => {
            if delay.is_none() {
                let body = github_json(response).unwrap_or_default();
                delay = github_rate_delay(
                    status,
                    None,
                    None,
                    None,
                    body["message"].as_str().unwrap_or(""),
                    now,
                );
            }
            GithubLookup::failed(if delay.is_some() {
                GithubStatus::RateLimited
            } else {
                GithubStatus::Forbidden
            })
        }
        404 => GithubLookup::failed(GithubStatus::NotFound),
        _ => GithubLookup::failed(GithubStatus::HttpError),
    };
    if let (Some(path), Some(delay)) = (backoff_path, delay) {
        write_meta_cache(&path, &now.saturating_add(delay));
    }
    if let (Some(path), Some(ttl)) = (cache_path, github_cache_ttl(lookup.status)) {
        let cached = GithubCacheEntry {
            key,
            expires_at: now.saturating_add(ttl),
            lookup,
        };
        write_meta_cache(&path, &cached);
        return cached.lookup;
    }
    lookup
}

fn priority_for_normalized(
    low: &str,
    _name: &str,
    is_autoexec: bool,
    is_ai: bool,
    is_build_ci: bool,
) -> u8 {
    if is_autoexec || is_ai {
        0
    } else if is_build_ci
        || (low.ends_with(".cs") && (low.contains("/editor/") || low.starts_with("editor/")))
    {
        1
    } else if low.ends_with(".sh")
        || low.ends_with(".scr")
        || low.ends_with(".ps1")
        || low.ends_with(".bat")
        || low.ends_with(".cmd")
        || low.ends_with(".py")
        || low.ends_with(".js")
        || low.ends_with(".mjs")
        || low.ends_with(".cjs")
        || low.ends_with(".ts")
        || low.ends_with(".cs")
    {
        2
    } else {
        3
    }
}

fn is_extensionless_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('.')
        && !matches!(
            name,
            "license" | "copying" | "notice" | "authors" | "changelog" | "readme" | "contributing"
        )
}

fn is_scannable_text_normalized(
    low: &str,
    is_autoexec: bool,
    is_ai: bool,
    is_build_ci: bool,
) -> bool {
    if is_autoexec || is_ai || is_build_ci {
        return true;
    }
    [
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1",
        ".bat", ".cmd", ".vbs", ".rb", ".php", ".go", ".rs", ".cs", ".csproj", ".targets",
        ".props", ".gradle", ".kts", ".nix", ".lua", ".pl", ".svg", ".json", ".toml", ".yml",
        ".yaml", ".md", ".txt", ".env", ".ini", ".cfg", ".scr",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn zip_metadata_checks_ignore_normal_names_and_reject_malformed_headers() {
        for name in [
            b"lib/plugin.dll".as_slice(),
            b"docs/../readme.txt",
            b"scripts/build.sh",
        ] {
            assert!(!archive_path_escapes(name));
            assert!(!has_disguised_executable_name(name));
        }
        for name in [
            b"../outside.txt".as_slice(),
            b"a\\..\\..\\outside",
            b"C:\\outside",
            b"/path",
        ] {
            assert!(archive_path_escapes(name));
        }
        assert!(has_disguised_executable_name(b"nested/guide.PDF.EXE"));
        assert!(read_zip_directory(b"PK\x03\x04invalid").is_none());
        assert!(read_zip_directory(b"Cr24\x03\0\0\0\xff\xff\xff\xff").is_none());
    }

    #[test]
    fn github_metadata_and_rate_limit_headers_are_interpreted_offline() {
        let now = 1_767_312_000;
        let fixture = json!({
            "full_name":"example/fork","created_at":"2026-01-01T00:00:00Z",
            "pushed_at":"2026-01-02T00:00:00Z","fork":true,"archived":true,
            "size":42,"subscribers_count":7,"parent":{"full_name":"upstream/repo"}
        });
        let mut meta = parse_github_meta(&fixture, now).unwrap();
        assert_eq!(meta.size_kb, Some(42));
        assert_eq!(meta.subscribers, 7);
        assert_eq!(meta.parent_full_name.as_deref(), Some("upstream/repo"));
        assert!(meta.is_fork && meta.archived);
        let age = meta.age_days;
        meta.update_ages(now + 86_400);
        assert_eq!(meta.age_days, age + 1.0);

        assert_eq!(
            github_rate_delay(403, None, Some("0"), Some("1767312090"), "", now),
            Some(90)
        );
        assert_eq!(
            github_rate_delay(403, None, Some("1"), None, "secondary rate limit", now),
            Some(60)
        );
        assert_eq!(
            github_rate_delay(429, Some("120"), None, None, "", now),
            Some(120)
        );
        assert_eq!(
            github_rate_delay(403, None, Some("1"), None, "Forbidden", now),
            None
        );
        assert_eq!(
            github_rate_delay(404, None, Some("1"), None, "Not Found", now),
            None
        );
        assert_eq!(GithubStatus::NotFound.as_str(), "not_found");
        assert_eq!(GithubStatus::RateLimited.as_str(), "rate_limited");

        let tmp = tempfile::tempdir().unwrap();
        let key = "example/fork";
        let path = github_cached_repo_path(tmp.path(), key);
        let entry = GithubCacheEntry {
            key: key.into(),
            expires_at: now + 300,
            lookup: GithubLookup {
                meta: Some(meta),
                status: GithubStatus::Available,
            },
        };
        write_meta_cache(&path, &entry);
        let cached: GithubCacheEntry = read_meta_cache(&path).unwrap();
        assert_eq!(cached.key, key);
        assert_eq!(cached.expires_at, now + 300);
        assert_eq!(
            cached.lookup.meta.unwrap().parent_full_name.as_deref(),
            Some("upstream/repo")
        );
        assert_eq!(github_cache_ttl(GithubStatus::NotFound), Some(60));
        assert_eq!(github_cache_ttl(GithubStatus::Forbidden), None);
    }

    #[test]
    fn office_zip_containers_are_recognized_as_zip_packages() {
        for path in ["deck.pptx", "book.xlsx", "doc.docx", "note.odt", "pkg.whl"] {
            assert!(is_zip_package(path), "{path}");
        }
        assert!(!is_zip_package("photo.png"));
    }

    #[test]
    fn star_farm_and_stargazer_burst_heuristics() {
        let meta = |stars, forks, subscribers, age_days| GithubRepoMeta {
            full_name: "example/repo".into(),
            stars,
            forks,
            subscribers,
            open_issues: 0,
            archived: false,
            disabled: false,
            is_fork: false,
            parent_full_name: None,
            size_kb: Some(10),
            created_at: "2026-01-01T00:00:00Z".into(),
            pushed_at: None,
            age_days,
            pushed_age_hours: None,
        };
        assert_eq!(LOW_STAR_REPO_THRESHOLD, 10);
        assert!(star_farm_reason(&meta(300, 1, 0, 5.0)).is_some());
        assert!(star_farm_reason(&meta(1500, 10, 3, 20.0)).is_some());
        assert!(star_farm_reason(&meta(800, 1, 0, 400.0)).is_some());
        assert!(star_farm_reason(&meta(5000, 400, 120, 400.0)).is_none());
        assert!(star_farm_reason(&meta(10, 0, 0, 1.0)).is_none());

        let burst_ts: Vec<i64> = (0..40).map(|i| 1_700_000_000 + i).collect();
        let burst = analyze_star_timestamp_burst(&burst_ts).expect("burst");
        assert_eq!(burst.sample_size, 40);
        assert_eq!(burst.max_1min, 40);
        let spread_ts: Vec<i64> = (0..40).map(|i| 1_700_000_000 + i * 3600).collect();
        assert!(analyze_star_timestamp_burst(&spread_ts).is_none());
        assert!(analyze_star_timestamp_burst(&[1, 2, 3]).is_none());

        let parsed = parse_starred_timestamps(&json!([
            {"starred_at": "2026-01-01T00:00:00Z"},
            {"starred_at": "invalid"},
            {"starred_at": "2026-01-01T00:00:05Z"}
        ]));
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn owner_metadata_and_account_age_heuristics() {
        let base = 1_767_225_600i64;
        let fixture = json!({
            "login": "burner",
            "type": "User",
            "created_at": "2026-01-01T00:00:00Z",
            "public_repos": 1,
            "followers": 0,
            "following": 0,
            "company": null,
            "blog": "",
            "bio": null,
            "twitter_username": null
        });
        let owner = parse_github_owner(&fixture, base as u64 + 5 * 86_400).unwrap();
        assert_eq!(owner.login, "burner");
        assert_eq!(owner.account_type, "User");
        assert_eq!(owner.public_repos, 1);
        assert!((owner.age_days - 5.0).abs() < 0.01, "{}", owner.age_days);
        assert!(owner_is_new(&owner));
        assert!(owner_profile_looks_empty(&owner));
        assert!(parse_github_owner(&json!({"login": "x", "created_at": "bad"}), base as u64).is_none());

        let established = parse_github_owner(
            &json!({
                "login": "established",
                "type": "Organization",
                "created_at": "2020-01-01T00:00:00Z",
                "public_repos": 42,
                "followers": 500,
                "following": 3,
                "company": "Acme",
                "blog": "https://acme.example",
                "twitter_username": "acme"
            }),
            base as u64,
        )
        .unwrap();
        assert!(!owner_is_new(&established));
        assert!(!owner_profile_looks_empty(&established));
    }
}
