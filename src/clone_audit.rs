use crate::config;
use crate::external;
use crate::git::{self, CommitInfo, RemoteInfo, TreeEntry};
use crate::scanner::{self, Finding, PayloadScanner, RiskLevel, Severity};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubRepoMeta {
    pub full_name: String,
    pub stars: u64,
    pub forks: u64,
    pub open_issues: u64,
    pub archived: bool,
    pub disabled: bool,
    pub is_fork: bool,
    pub created_at: String,
    pub pushed_at: Option<String>,
    pub age_days: f64,
    pub pushed_age_hours: Option<f64>,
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
        let res = git::clone_no_checkout_filtered(
            clone_url,
            quarantine_dir,
            remote.is_local,
            blob_limit,
        );
        return (res, None, "not_applicable".into());
    }

    let owner = remote.owner.as_deref().unwrap();
    let repo = remote.repo.as_deref().unwrap();
    std::thread::scope(|s| {
        let meta_h = s.spawn(|| fetch_github_meta(owner, repo));
        let clone_res = git::clone_no_checkout_filtered(
            clone_url,
            quarantine_dir,
            remote.is_local,
            blob_limit,
        );
        let meta = meta_h.join().ok().flatten();
        let status = if meta.is_some() {
            "available"
        } else {
            "unavailable"
        };
        (clone_res, meta, status.into())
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
    let head_oid = git::rev_parse(quarantine_dir, "HEAD")?;
    let tree = git::ls_tree(quarantine_dir, &head_oid)?;

    let custom_rules = config::load_custom_rules_cached();
    let mut findings = Vec::new();

    // 1. GitHub reputation, server-observed push cooldown & star-farm checks
    if let Some(ref meta) = github_meta {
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
        if meta.age_days < 7.0 {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "FRESH_GITHUB_REPO".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Repository {} is only {:.1} days old (★{})",
                    meta.full_name, meta.age_days, meta.stars
                ),
                detail: "Newly created GitHub repos are frequently used for supply-chain lures and fake recruiter repos".into(),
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
                        detail: "Uses GitHub server `pushed_at` (cannot be forged via GIT_AUTHOR_DATE)".into(),
                        file: None,
                        line: None,
                        snippet: None,
                    });
                }
            }
        }
        if meta.stars >= 200 && (meta.age_days < 7.0 || (meta.forks == 0 && meta.age_days < 30.0)) {
            findings.push(Finding {
                layer: "reputation".into(),
                code: "STAR_FARM_SUSPECT".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Star-farm anomaly: ★{} with {} forks in {:.1} days",
                    meta.stars, meta.forks, meta.age_days
                ),
                detail: "Abnormally high star velocity with very low age/forks is a common malware lure indicator".into(),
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
    const MAX_HIGH_RISK_FILE_BYTES: u64 = 2 * 1024 * 1024;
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
        let is_ai = !is_autoexec && scanner::is_ai_instruction_file(&path_low, file_name);
        if is_autoexec {
            findings.push(Finding {
                layer: "surface".into(),
                code: "DEV_AUTOEXEC_HOOK".into(),
                severity: Severity::Red,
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
            findings.push(Finding {
                layer: "surface".into(),
                code: "COMPILED_BINARY_IN_REPO".into(),
                severity: Severity::Red,
                title: format!(
                    "Compiled binary committed directly in repo: {}",
                    scanner::sanitize_for_agent(&e.path, 100)
                ),
                detail: "Opaque executables inside source repositories are a primary dropper vector".into(),
                file: Some(e.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_bytecode_or_wasm_binary(&path_low) {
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
            continue;
        }

        let is_build_ci = scanner::is_build_or_ci_surface(&path_low, file_name);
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
            + if inline_assets { selected_assets.len() } else { 0 },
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
                        if let Some(f) =
                            scanner::inspect_asset_bytes(&selected_assets[idx].path, bytes)
                        {
                            asset_f.push(f);
                        }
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
                if let Some(f) =
                    scanner::inspect_asset_bytes(&selected_assets[asset_idx].path, bytes)
                {
                    inline_asset_findings.push(f);
                }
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

    // 5. Phase B: Run parallel CPU scanning (`rayon` over text blobs), lockfile URL checks,
    //    symlink checks, and external scanners (`zizmor` + OSV.dev) concurrently!
    let (scanned_files, payload_findings, symlink_findings, lock_url_findings, ext_findings) =
        std::thread::scope(|s| {
            let ext_handle = if opts.run_external && (!wf_blobs.is_empty() || !lock_blobs.is_empty())
            {
                Some(s.spawn(|| external::run_external_scanners_from_blobs(&wf_blobs, &lock_blobs)))
            } else {
                None
            };

            let lock_url_handle = if !lock_blobs.is_empty() {
                Some(s.spawn(|| external::scan_lockfile_untrusted_urls_blobs(&lock_blobs)))
            } else {
                None
            };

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
                        || (0usize, PayloadScanner::new(&custom_rules)),
                        |(mut cnt, mut ps), &(path, slot)| {
                            if let Some(bytes) = loaded_blobs[slot].as_deref() {
                                if !bytes.iter().take(512).any(|&b| b == 0) {
                                    cnt += 1;
                                    let text = String::from_utf8_lossy(bytes);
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
                let mut ps = PayloadScanner::new(&custom_rules);
                let mut cnt = 0usize;
                for &(path, slot) in &text_slots {
                    if let Some(bytes) = loaded_blobs[slot].as_deref() {
                        if !bytes.iter().take(512).any(|&b| b == 0) {
                            cnt += 1;
                            let text = String::from_utf8_lossy(bytes);
                            ps.scan_file_text(path, &text);
                        }
                    }
                }
                (cnt, ps.finish())
            };

            let lock_url_findings = lock_url_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let ext_findings = ext_handle.and_then(|h| h.join().ok()).unwrap_or_default();

            (
                scanned_files,
                payload_findings,
                sym_findings,
                lock_url_findings,
                ext_findings,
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
    findings.extend(lock_url_findings);
    findings.extend(ext_findings);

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
        risk,
        findings,
        deps_present,
        duration_ms: start.elapsed().as_millis(),
    })
}

fn github_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(4))
            .build()
    })
}

fn fetch_github_meta(owner: &str, repo: &str) -> Option<GithubRepoMeta> {
    let url = format!("https://api.github.com/repos/{owner}/{repo}");
    let mut req = github_http_agent()
        .get(&url)
        .set("User-Agent", "frisk-supply-chain-scanner")
        .set("Accept", "application/vnd.github+json");

    if let Ok(tok) = std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN")) {
        if !tok.trim().is_empty() {
            req = req.set("Authorization", &format!("Bearer {}", tok.trim()));
        }
    }

    let resp = req.call().ok()?;
    let val: serde_json::Value = resp.into_json().ok()?;
    let created_at = val.get("created_at")?.as_str()?.to_string();
    let now_ts = Utc::now().timestamp();
    let age_days = DateTime::parse_from_rfc3339(&created_at)
        .map(|dt| {
            let secs = (now_ts - dt.timestamp()).max(0);
            ((secs as f64 / 86400.0) * 10.0).round() / 10.0
        })
        .unwrap_or(999.0);
    let pushed_at = val
        .get("pushed_at")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let pushed_age_hours = pushed_at.as_deref().and_then(|ts| {
        DateTime::parse_from_rfc3339(ts).ok().map(|dt| {
            let secs = (now_ts - dt.timestamp()).max(0);
            ((secs as f64 / 3600.0) * 10.0).round() / 10.0
        })
    });

    Some(GithubRepoMeta {
        full_name: val
            .get("full_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        stars: val
            .get("stargazers_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        forks: val.get("forks_count").and_then(|v| v.as_u64()).unwrap_or(0),
        open_issues: val
            .get("open_issues_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        archived: val
            .get("archived")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        disabled: val
            .get("disabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_fork: val.get("fork").and_then(|v| v.as_bool()).unwrap_or(false),
        created_at,
        pushed_at,
        age_days,
        pushed_age_hours,
    })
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
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat",
        ".cmd", ".vbs", ".rb", ".php", ".go", ".rs", ".cs", ".csproj", ".targets", ".props",
        ".gradle", ".kts", ".nix", ".lua", ".pl", ".svg", ".json", ".toml", ".yml", ".yaml", ".md",
        ".txt", ".env", ".ini", ".cfg",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}
