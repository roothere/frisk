use crate::config;
use crate::external;
use crate::git::{self, AddedLine, ChangedFile, CommitInfo, RemoteInfo, TreeEntry};
use crate::scanner::{self, Finding, RiskLevel, Severity};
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
    pub is_fork: bool,
    pub created_at: String,
    pub age_days: f64,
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
}

impl Default for CloneAuditOptions {
    fn default() -> Self {
        Self {
            check_github_meta: true,
            run_external: false,
        }
    }
}

/// Performs a zero-checkout quarantine clone of `url` into an isolated temp directory,
/// inspects repository metadata (star-farm / fresh repo), scans all attack-surface paths,
/// checks binary asset magic bytes (`.woff2`/`.png` disguises), and scans code/config/AI blobs.
/// ZERO files are ever written to the caller's target directory during audit.
pub fn audit_url(url: &str, opts: &CloneAuditOptions) -> Result<CloneAuditReport> {
    let start = Instant::now();
    let remote = git::parse_remote_url(url);
    let clone_url = remote.raw_url.clone();

    let tmp = tempfile::tempdir()?;
    let quarantine_dir = tmp.path().join("quarantine");
    git::clone_no_checkout(&clone_url, &quarantine_dir, remote.is_local)?;

    let report = audit_quarantined_repo(&quarantine_dir, url, &remote, opts, start)?;
    Ok(report)
}

/// Audits `url` in `--no-checkout` quarantine and ONLY materializes a working tree into
/// `dest` if the risk verdict is permitted (`Green`, or `Yellow` with `allow_yellow`, or `force`).
pub fn safe_clone(
    url: &str,
    dest: &Path,
    opts: &CloneAuditOptions,
    allow_yellow: bool,
    force: bool,
) -> Result<(CloneAuditReport, bool)> {
    if dest.exists() {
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
    git::clone_no_checkout(&clone_url, &quarantine_dir, remote.is_local)?;

    let report = audit_quarantined_repo(&quarantine_dir, url, &remote, opts, start)?;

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

    // Clone cleanly into dest without hooks and check out HEAD
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    git::clone_no_checkout(&clone_url, dest, remote.is_local)?;
    git::checkout_head(dest)?;
    Ok((report, true))
}

fn audit_quarantined_repo(
    quarantine_dir: &Path,
    raw_url: &str,
    remote: &RemoteInfo,
    opts: &CloneAuditOptions,
    start: Instant,
) -> Result<CloneAuditReport> {
    let head_sha = git::rev_parse(quarantine_dir, "HEAD").ok();
    let head_commit = git::head_commit_info(quarantine_dir);
    let tree = git::ls_tree_head(quarantine_dir)?;
    let custom_rules = config::load_custom_rules();

    let mut findings = Vec::new();

    // 1. Optional GitHub reputation & star-farm check
    let github_meta = if opts.check_github_meta && !remote.is_local {
        if remote.host.as_deref() == Some("github.com") {
            if let (Some(owner), Some(repo)) = (&remote.owner, &remote.repo) {
                fetch_github_meta(owner, repo)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some(ref meta) = github_meta {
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

    // 2. Surface analysis across ALL tree entries (treat every file as status "A")
    let all_files: Vec<ChangedFile> = tree
        .iter()
        .map(|e| ChangedFile {
            status: "A".into(),
            path: e.path.clone(),
            old_path: None,
        })
        .collect();

    // For initial clone, build manifests like package.json/Cargo.toml/Dockerfile are normal in
    // almost every repo; only escalate high-risk autoexec hooks, AI configs, workflows, and binaries
    // at surface level, while still scanning ALL manifests/code for actual malicious payloads!
    for cf in &all_files {
        let path_low = cf.path.to_lowercase().replace('\\', "/");
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);
        if scanner::is_autoexec_dev_hook(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "DEV_AUTOEXEC_HOOK".into(),
                severity: Severity::Red,
                title: format!("Auto-execution dev hook present in repo: {}", cf.path),
                detail: "IDE/Git hook files can run commands automatically when the folder is opened".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_git_hook_file(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "GIT_HOOK_FILE".into(),
                severity: Severity::Yellow,
                title: format!("Git hook script present in repo: {}", cf.path),
                detail: "Review hook script contents before committing in this repository".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if scanner::is_ai_instruction_file(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "AI_AGENT_CONFIG_PRESENT".into(),
                severity: Severity::Yellow,
                title: format!("AI agent / skill / MCP config present: {}", cf.path),
                detail: "Agent configs will be read by AI coding assistants — verify for prompt injection or hooks".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        }

        if scanner::is_compiled_binary(&path_low) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "COMPILED_BINARY_IN_REPO".into(),
                severity: Severity::Red,
                title: format!("Compiled binary committed directly in repo: {}", cf.path),
                detail: "Opaque executables inside source repositories are a primary dropper vector".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        }
    }

    // 3. Prioritize & read blobs in memory via `git show HEAD:<path>` (zero disk checkout)
    let mut prioritized: Vec<(&TreeEntry, u8)> = tree
        .iter()
        .filter(|e| e.size > 0 && e.size <= 256 * 1024 && is_scannable_text_path(&e.path))
        .map(|e| (e, priority_for_path(&e.path)))
        .collect();
    prioritized.sort_by_key(|(e, prio)| (*prio, e.size));

    const MAX_SCANNED_TEXT_FILES: usize = 250;
    const MAX_TOTAL_TEXT_BYTES: usize = 4 * 1024 * 1024;
    let total_scannable_files = prioritized.len();
    let mut lines_buf: Vec<AddedLine> = Vec::new();
    let mut scanned_files = 0usize;
    let mut total_bytes = 0usize;
    let mut hit_cap = total_scannable_files > MAX_SCANNED_TEXT_FILES;

    for (entry, _) in prioritized.into_iter().take(MAX_SCANNED_TEXT_FILES) {
        if total_bytes >= MAX_TOTAL_TEXT_BYTES {
            hit_cap = true;
            break;
        }
        let Ok(bytes) = git::git_show_bytes(quarantine_dir, "HEAD", &entry.path) else {
            continue;
        };
        // Skip binary blobs containing NUL bytes
        if bytes.iter().take(512).any(|&b| b == 0) {
            continue;
        }
        total_bytes += bytes.len();
        scanned_files += 1;
        let text = String::from_utf8_lossy(&bytes);
        for (idx, line) in text.lines().enumerate() {
            lines_buf.push(AddedLine {
                file: entry.path.clone(),
                line_no: idx + 1,
                content: line.to_string(),
            });
        }
    }

    findings.extend(scanner::analyze_payload_lines(&lines_buf, &custom_rules));

    // 4. Snare-class fake asset check (`.woff2`, `.png`, `.jpg`, `.ttf`, `.ico`, `.pdf`)
    const MAX_SCANNED_ASSETS: usize = 60;
    let mut scanned_assets = 0usize;
    for entry in tree
        .iter()
        .filter(|e| e.size >= 16 && e.size <= 1024 * 1024 && scanner::is_checkable_asset_ext(&e.path))
        .take(MAX_SCANNED_ASSETS)
    {
        if let Ok(bytes) = git::git_show_bytes(quarantine_dir, "HEAD", &entry.path) {
            scanned_assets += 1;
            if let Some(f) = scanner::inspect_asset_bytes(&entry.path, &bytes) {
                findings.push(f);
            }
        }
    }

    // 5. Optional external scanners (`zizmor` / `osv-scanner`)
    if opts.run_external && !all_files.is_empty() {
        findings.extend(external::run_external_scanners(
            quarantine_dir,
            "HEAD",
            &all_files,
        ));
    }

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
    let age_days = DateTime::parse_from_rfc3339(&created_at)
        .map(|dt| {
            let secs = (Utc::now().timestamp() - dt.timestamp()).max(0);
            ((secs as f64 / 86400.0) * 10.0).round() / 10.0
        })
        .unwrap_or(999.0);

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
        is_fork: val.get("fork").and_then(|v| v.as_bool()).unwrap_or(false),
        created_at,
        age_days,
    })
}

fn priority_for_path(path: &str) -> u8 {
    let low = path.to_lowercase().replace('\\', "/");
    let name = low.rsplit('/').next().unwrap_or(&low);
    if scanner::is_autoexec_dev_hook(&low, name) || scanner::is_ai_instruction_file(&low, name) {
        0
    } else if scanner::is_build_or_ci_surface(&low, name) {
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
    {
        2
    } else {
        3
    }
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
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1",
        ".bat", ".cmd", ".vbs", ".rb", ".php", ".go", ".rs", ".json", ".toml", ".yml", ".yaml",
        ".md", ".txt", ".env", ".ini", ".cfg",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}
