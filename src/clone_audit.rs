use crate::config;
use crate::external;
use crate::git::{self, ChangedFile, CommitInfo, RemoteInfo, TreeEntry};
use crate::scanner::{self, Finding, PayloadScanner, RiskLevel, Severity};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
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

/// Performs a zero-checkout quarantine clone of `url` into an isolated temp directory
/// (using partial-clone `--filter=blob:limit=4m` on remote hosts and fetching GitHub metadata
/// in parallel), then batch-streams blobs via `git cat-file --batch`.
/// ZERO files are ever written to the caller's target directory during audit.
pub fn audit_url(url: &str, opts: &CloneAuditOptions) -> Result<CloneAuditReport> {
    let start = Instant::now();
    let remote = git::parse_remote_url(url);
    let clone_url = remote.raw_url.clone();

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
/// Promotes the already-audited quarantine clone directly to `dest` with ZERO second network clone.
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
    let remote = git::parse_remote_url(url);
    let clone_url = remote.raw_url.clone();

    let tmp = tempfile::tempdir()?;
    let quarantine_dir = tmp.path().join("quarantine");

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
    let (head_commit, tree_res) = std::thread::scope(|s| {
        let head_h = s.spawn(|| git::head_commit_info(quarantine_dir));
        let tree_res = git::ls_tree_head(quarantine_dir);
        (head_h.join().ok().flatten(), tree_res)
    });
    let tree = tree_res?;
    let head_sha = head_commit
        .as_ref()
        .map(|c| c.sha.clone())
        .or_else(|| git::rev_parse(quarantine_dir, "HEAD").ok());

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

    // 2. Surface analysis across ALL tree entries (including gitlink submodules `160000`)
    let all_files: Vec<ChangedFile> = tree
        .iter()
        .map(|e| ChangedFile {
            status: "A".into(),
            path: e.path.clone(),
            old_path: None,
            new_mode: Some(e.mode.clone()),
        })
        .collect();

    let mut ai_config_files: Vec<String> = Vec::new();
    for cf in &all_files {
        if cf.new_mode.as_deref() == Some("160000") {
            findings.push(Finding {
                layer: "surface".into(),
                code: "SUBMODULE_POINTER_CHANGED".into(),
                severity: Severity::Yellow,
                title: format!(
                    "Git submodule gitlink present in repo: {}",
                    scanner::sanitize_for_agent(&cf.path, 100)
                ),
                detail: "Submodule code lives in an external repository not audited here".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
            continue;
        }
        let path_low = cf.path.to_lowercase().replace('\\', "/");
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);
        if scanner::is_autoexec_dev_hook(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "DEV_AUTOEXEC_HOOK".into(),
                severity: Severity::Red,
                title: format!(
                    "Auto-execution dev hook present in repo: {}",
                    scanner::sanitize_for_agent(&cf.path, 100)
                ),
                detail: "IDE/Git/direnv/.pth hook files can run commands automatically".into(),
                file: Some(cf.path.clone()),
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
                    scanner::sanitize_for_agent(&cf.path, 100)
                ),
                detail: "Review hook script contents before committing in this repository".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_ai_instruction_file(&path_low, file_name) {
            ai_config_files.push(cf.path.clone());
        }

        if scanner::is_native_compiled_binary(&path_low) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "COMPILED_BINARY_IN_REPO".into(),
                severity: Severity::Red,
                title: format!(
                    "Compiled binary committed directly in repo: {}",
                    scanner::sanitize_for_agent(&cf.path, 100)
                ),
                detail: "Opaque executables inside source repositories are a primary dropper vector".into(),
                file: Some(cf.path.clone()),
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
                    scanner::sanitize_for_agent(&cf.path, 100)
                ),
                detail: "Committed `.wasm`/`.pyc`/`.jar` artifact warrants review".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        }
    }
    if !ai_config_files.is_empty() {
        findings.push(scanner::make_grouped_ai_config_finding(
            "AI_AGENT_CONFIG_PRESENT",
            &ai_config_files,
        ));
    }

    // 3. Prioritize text files with anti-padding rules:
    //    - High-priority configs/hooks/AI/build/Unity Editor scripts (prio 0..=1): scanned up to 2 MiB!
    //      (If > 2 MiB, emit OVERSIZED_HIGH_RISK_FILE so attackers can't pad past size limits.)
    //    - Regular scripts/code (prio 2..=3): <= 256 KiB; extensionless files (shebang scripts): <= 64 KiB.
    const MAX_SCANNED_TEXT_FILES: usize = 250;
    const MAX_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;
    const MAX_HIGH_RISK_FILE_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_REGULAR_FILE_BYTES: u64 = 256 * 1024;
    const MAX_EXTENSIONLESS_BYTES: u64 = 64 * 1024;
    const MAX_SCANNED_ASSETS: usize = 250;
    const ASSET_PREFIX_BYTES: usize = 4096;

    let mut prioritized: Vec<(&TreeEntry, u8)> = Vec::new();
    let mut symlinks: Vec<&TreeEntry> = Vec::new();

    for e in &tree {
        if e.mode == "160000" {
            continue;
        }
        if e.mode == "120000" {
            symlinks.push(e);
            continue;
        }
        if e.size == 0 {
            continue;
        }

        let prio = priority_for_path(&e.path);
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
        } else if e.size <= MAX_REGULAR_FILE_BYTES && is_scannable_text_path(&e.path) {
            prioritized.push((e, prio));
        } else if e.size <= MAX_EXTENSIONLESS_BYTES && is_extensionless_candidate(&e.path) {
            prioritized.push((e, 2));
        }
    }
    prioritized.sort_by_key(|(e, prio)| (*prio, e.size));

    let total_scannable_files = prioritized.len();
    let mut hit_cap = total_scannable_files > MAX_SCANNED_TEXT_FILES;

    let mut selected_text: Vec<&TreeEntry> =
        Vec::with_capacity(MAX_SCANNED_TEXT_FILES.min(total_scannable_files));
    let mut budgeted_bytes = 0usize;
    for (entry, prio) in prioritized.into_iter().take(MAX_SCANNED_TEXT_FILES) {
        // Always include prio 0/1 files even if earlier files approached the 4 MiB cap
        if budgeted_bytes >= MAX_TOTAL_TEXT_BYTES && prio > 1 {
            hit_cap = true;
            break;
        }
        budgeted_bytes = budgeted_bytes.saturating_add(entry.size as usize);
        selected_text.push(entry);
    }

    // Select up to 250 binary assets of ANY size >= 16 bytes (we only read the first 4 KiB!)
    let selected_assets: Vec<&TreeEntry> = tree
        .iter()
        .filter(|e| {
            e.mode != "160000"
                && e.mode != "120000"
                && e.size >= 16
                && scanner::is_checkable_asset_ext(&e.path)
        })
        .take(MAX_SCANNED_ASSETS)
        .collect();

    let text_count = selected_text.len();
    let mut text_and_sym_oids: Vec<&str> = Vec::with_capacity(text_count + symlinks.len());
    for e in &selected_text {
        text_and_sym_oids.push(e.oid.as_str());
    }
    for e in &symlinks {
        text_and_sym_oids.push(e.oid.as_str());
    }

    let asset_oids: Vec<&str> = selected_assets.iter().map(|e| e.oid.as_str()).collect();

    // 4. Run text+symlink batch, all-size 4 KiB asset prefix batch, zero-network lockfile URL
    //    hijack scan, and optional external scanners (`zizmor` + native OSV.dev) ALL IN PARALLEL!
    let (
        scanned_files,
        scanned_assets,
        payload_findings,
        symlink_findings,
        asset_findings,
        lock_url_findings,
        ext_findings,
    ) = std::thread::scope(|s| {
        let ext_handle = if opts.run_external && !tree.is_empty() {
            Some(s.spawn(|| external::run_external_scanners_from_tree(quarantine_dir, &tree)))
        } else {
            None
        };
        let lock_url_handle =
            s.spawn(|| external::scan_lockfile_untrusted_urls_from_tree(quarantine_dir, &tree));
        let asset_handle = s.spawn(|| {
            let mut scanned_a = 0usize;
            let mut asset_f = Vec::new();
            if !asset_oids.is_empty() {
                let _ = git::cat_file_batch_prefix_each(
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
                );
            }
            (scanned_a, asset_f)
        });

        let mut ps = PayloadScanner::new(&custom_rules);
        let mut scanned_files = 0usize;
        let mut sym_findings = Vec::new();

        if !text_and_sym_oids.is_empty() {
            let _ = git::cat_file_batch_each(
                quarantine_dir,
                &text_and_sym_oids,
                MAX_HIGH_RISK_FILE_BYTES as usize,
                |idx, bytes| {
                    if idx < text_count {
                        if bytes.iter().take(512).any(|&b| b == 0) {
                            return;
                        }
                        scanned_files += 1;
                        let text = String::from_utf8_lossy(bytes);
                        ps.scan_file_text(&selected_text[idx].path, &text);
                    } else {
                        let sym = symlinks[idx - text_count];
                        if let Some(f) = scanner::inspect_symlink_target(&sym.path, bytes) {
                            sym_findings.push(f);
                        }
                    }
                },
            );
        }

        let (scanned_assets, asset_findings) = asset_handle.join().unwrap_or_default();
        let lock_url_findings = lock_url_handle.join().unwrap_or_default();
        let ext_findings = ext_handle.and_then(|h| h.join().ok()).unwrap_or_default();

        (
            scanned_files,
            scanned_assets,
            ps.finish(),
            sym_findings,
            asset_findings,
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
                detail: "High-priority hooks/configs/AI files were prioritized first, but remaining files exceeded the 250-file / 4 MiB cap — verify large repositories carefully".into(),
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
    let deps_present = scanner::detect_dep_manifests(&all_files);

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

fn fetch_github_meta(owner: &str, repo: &str) -> Option<GithubRepoMeta> {
    let url = format!("https://api.github.com/repos/{owner}/{repo}");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(4))
        .build();
    let mut req = agent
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

fn priority_for_path(path: &str) -> u8 {
    let low = path.to_lowercase().replace('\\', "/");
    let name = low.rsplit('/').next().unwrap_or(&low);
    if scanner::is_autoexec_dev_hook(&low, name) || scanner::is_ai_instruction_file(&low, name) {
        0
    } else if scanner::is_build_or_ci_surface(&low, name)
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

fn is_extensionless_candidate(path: &str) -> bool {
    let low = path.to_ascii_lowercase().replace('\\', "/");
    let name = low.rsplit('/').next().unwrap_or(&low);
    !name.is_empty()
        && !name.contains('.')
        && !matches!(
            name,
            "license" | "copying" | "notice" | "authors" | "changelog" | "readme" | "contributing"
        )
}

fn is_scannable_text_path(path: &str) -> bool {
    let low = path.to_lowercase().replace('\\', "/");
    let name = low.rsplit('/').next().unwrap_or(&low);
    if scanner::is_autoexec_dev_hook(&low, name)
        || scanner::is_ai_instruction_file(&low, name)
        || scanner::is_build_or_ci_surface(&low, name)
    {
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
