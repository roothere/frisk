use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteInfo {
    pub raw_url: String,
    pub host: Option<String>,
    pub owner: Option<String>,
    pub repo: Option<String>,
    pub is_local: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RepoDisposition {
    Tracked,
    SkippedOwn(String),
    SkippedNoRemote,
    SkippedExcluded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredRepo {
    pub name: String,
    pub path: PathBuf,
    pub remote: Option<RemoteInfo>,
    pub disposition: RepoDisposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ancestry {
    UpToDate,
    FastForward,
    AheadOnly,
    Diverged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitInfo {
    pub sha: String,
    pub author_name: String,
    pub author_email: String,
    pub timestamp: i64,
    pub sig_status: String,
    pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedFile {
    pub status: String,
    pub path: String,
    pub old_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AddedLine {
    pub file: String,
    pub line_no: usize,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub path: String,
    pub size: u64,
}

pub fn empty_hooks_path() -> &'static str {
    if cfg!(windows) {
        "NUL"
    } else {
        "/dev/null"
    }
}

/// Runs a hardened git command inside `repo` with fsmonitor disabled, hooks neutralized,
/// non-interactive prompts disabled, and `protocol.file.allow=never` for non-local remotes.
pub fn run_git(repo: &Path, args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo);
    cmd.args(["-c", "core.fsmonitor=false"]);
    cmd.args(["-c", &format!("core.hooksPath={}", empty_hooks_path())]);
    if !allow_local_protocol {
        cmd.args(["-c", "protocol.file.allow=never"]);
    }
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.output()
        .with_context(|| format!("failed to execute git {:?} in {}", args, repo.display()))
}

pub fn run_git_global(args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.fsmonitor=false"]);
    cmd.args(["-c", &format!("core.hooksPath={}", empty_hooks_path())]);
    if !allow_local_protocol {
        cmd.args(["-c", "protocol.file.allow=never"]);
    }
    cmd.args(args);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.output()
        .with_context(|| format!("failed to execute git {:?}", args))
}

pub fn run_git_stdout(repo: &Path, args: &[&str], allow_local_protocol: bool) -> Result<String> {
    let out = run_git(repo, args, allow_local_protocol)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!(
            "git {} failed (code {:?}): {}",
            args.join(" "),
            out.status.code(),
            stderr
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn parse_remote_url(raw: &str) -> RemoteInfo {
    let trimmed = raw.trim();
    let lower = trimmed.to_lowercase();

    let is_local = lower.starts_with("file://")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[1] == b':'
            && trimmed.as_bytes()[0].is_ascii_alphabetic())
        || trimmed.starts_with("\\\\");

    if is_local {
        let repo = Path::new(trimmed)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string());
        return RemoteInfo {
            raw_url: trimmed.to_string(),
            host: None,
            owner: None,
            repo,
            is_local: true,
        };
    }

    // GitHub shorthand owner/repo (from `gh repo clone owner/repo`)
    if !trimmed.contains("://") && !trimmed.contains('@') && !trimmed.contains(':') {
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 {
            let owner = parts[0].to_lowercase();
            let repo = parts[1].trim_end_matches(".git").to_string();
            return RemoteInfo {
                raw_url: format!("https://github.com/{owner}/{repo}.git"),
                host: Some("github.com".into()),
                owner: Some(owner),
                repo: Some(repo),
                is_local: false,
            };
        }
    }

    // SCP-like SSH: git@github.com:owner/repo.git
    if let Some(at_pos) = trimmed.find('@') {
        if !trimmed.contains("://") {
            let after_at = &trimmed[at_pos + 1..];
            if let Some(colon) = after_at.find(':') {
                let host = after_at[..colon].to_lowercase();
                let path = after_at[colon + 1..].trim_start_matches('/');
                let (owner, repo) = split_owner_repo(path);
                return RemoteInfo {
                    raw_url: trimmed.to_string(),
                    host: Some(host),
                    owner,
                    repo,
                    is_local: false,
                };
            }
        }
    }

    // Standard URL: https://github.com/owner/repo.git
    if let Some(scheme_end) = trimmed.find("://") {
        let rest = &trimmed[scheme_end + 3..];
        let rest = match rest.find('@') {
            Some(at) if !rest[..at].contains('/') => &rest[at + 1..],
            _ => rest,
        };
        if let Some(slash) = rest.find('/') {
            let host_port = &rest[..slash];
            let host = host_port
                .split(':')
                .next()
                .unwrap_or(host_port)
                .to_lowercase();
            let path = rest[slash + 1..].trim_start_matches('/');
            let (owner, repo) = split_owner_repo(path);
            return RemoteInfo {
                raw_url: trimmed.to_string(),
                host: Some(host),
                owner,
                repo,
                is_local: false,
            };
        }
    }

    RemoteInfo {
        raw_url: trimmed.to_string(),
        host: None,
        owner: None,
        repo: None,
        is_local: false,
    }
}

fn split_owner_repo(path: &str) -> (Option<String>, Option<String>) {
    let clean = path.trim_end_matches('/').trim_end_matches(".git");
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        let repo = parts.last().unwrap().to_string();
        let owner = parts[parts.len() - 2].to_lowercase();
        (Some(owner), Some(repo))
    } else if parts.len() == 1 {
        (None, Some(parts[0].to_string()))
    } else {
        (None, None)
    }
}

fn should_skip_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "dist"
            | "build"
            | ".next"
            | "Library"
            | "Temp"
            | ".cache"
    )
}

pub fn discover_repos(roots: &[PathBuf], cfg: &Config, include_all: bool) -> Vec<DiscoveredRepo> {
    let own_set: HashSet<String> = cfg
        .own_owners
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut found: BTreeMap<PathBuf, DiscoveredRepo> = BTreeMap::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        let mut iter = WalkDir::new(root)
            .max_depth(cfg.max_depth)
            .follow_links(false)
            .into_iter();

        while let Some(entry_res) = iter.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            if !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.depth() > 0 {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if should_skip_dir_name(name) {
                        iter.skip_current_dir();
                        continue;
                    }
                }
            }

            if path.join(".git").exists() {
                iter.skip_current_dir();

                let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
                if found.contains_key(&canon) {
                    continue;
                }

                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());

                let remote = get_origin_url(path).map(|u| parse_remote_url(&u));
                let disposition =
                    classify_repo(&name, path, remote.as_ref(), cfg, &own_set, include_all);

                found.insert(
                    canon,
                    DiscoveredRepo {
                        name,
                        path: path.to_path_buf(),
                        remote,
                        disposition,
                    },
                );
            }
        }
    }

    let mut list: Vec<DiscoveredRepo> = found.into_values().collect();
    list.sort_by_key(|a| a.name.to_lowercase());
    list
}

fn matches_pattern(name: &str, path: &Path, patterns: &[String]) -> bool {
    let name_low = name.to_lowercase();
    let path_low = path.to_string_lossy().to_lowercase();
    patterns.iter().any(|pat| {
        let p = pat.trim().to_lowercase();
        !p.is_empty() && (name_low == p || path_low.contains(&p))
    })
}

fn classify_repo(
    name: &str,
    path: &Path,
    remote: Option<&RemoteInfo>,
    cfg: &Config,
    own_set: &HashSet<String>,
    include_all: bool,
) -> RepoDisposition {
    if matches_pattern(name, path, &cfg.exclude) {
        return RepoDisposition::SkippedExcluded;
    }

    let explicitly_included = include_all || matches_pattern(name, path, &cfg.include);

    let Some(rem) = remote else {
        return RepoDisposition::SkippedNoRemote;
    };

    if !explicitly_included {
        if let Some(owner) = &rem.owner {
            if own_set.contains(owner) {
                return RepoDisposition::SkippedOwn(owner.clone());
            }
        }
    }

    RepoDisposition::Tracked
}

pub fn get_origin_url(repo: &Path) -> Option<String> {
    let out = run_git(repo, &["remote", "get-url", "origin"], true).ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

pub fn fetch_origin(repo: &Path, remote_is_local: bool) -> Result<()> {
    run_git_stdout(
        repo,
        &["fetch", "--no-tags", "--prune", "--quiet", "origin"],
        remote_is_local,
    )?;
    Ok(())
}

/// Performs a hardened `--no-checkout` shallow clone into `dest_dir` so ZERO working-tree
/// files, hooks, filters, or submodules are materialized on disk during audit.
pub fn clone_no_checkout(url: &str, dest_dir: &Path, is_local: bool) -> Result<()> {
    let dest_str = dest_dir
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 quarantine path"))?;
    let out = run_git_global(
        &[
            "clone",
            "--no-checkout",
            "--depth",
            "1",
            "--no-tags",
            "--quiet",
            url,
            dest_str,
        ],
        is_local,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!("quarantine clone of {url} failed: {stderr}"));
    }
    Ok(())
}

pub fn checkout_head(repo: &Path) -> Result<()> {
    run_git_stdout(repo, &["checkout", "--quiet", "HEAD"], true)?;
    Ok(())
}

pub fn ls_tree_head(repo: &Path) -> Result<Vec<TreeEntry>> {
    let out = run_git_stdout(repo, &["ls-tree", "-r", "-l", "--full-tree", "HEAD"], true)?;
    let mut entries = Vec::new();
    for line in out.lines() {
        // Format: <mode> <type> <object> <size>\t<path>
        let Some((meta, path)) = line.split_once('\t') else {
            continue;
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 4 || parts[1] != "blob" {
            continue;
        }
        let size = parts[3].parse::<u64>().unwrap_or(0);
        entries.push(TreeEntry {
            path: path.to_string(),
            size,
        });
    }
    Ok(entries)
}

pub fn current_branch(repo: &Path) -> Option<String> {
    let out = run_git(repo, &["symbolic-ref", "--short", "HEAD"], true).ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

pub fn rev_parse(repo: &Path, rev: &str) -> Result<String> {
    let s = run_git_stdout(repo, &["rev-parse", "--verify", rev], true)?;
    Ok(s.trim().to_string())
}

pub fn head_commit_info(repo: &Path) -> Option<CommitInfo> {
    let out = run_git_stdout(
        repo,
        &[
            "log",
            "-1",
            "--format=%H%x1f%an%x1f%ae%x1f%ct%x1f%G?%x1f%s",
            "HEAD",
        ],
        true,
    )
    .ok()?;
    parse_commits_output(&out).into_iter().next()
}

pub fn resolve_upstream(repo: &Path, branch: Option<&str>) -> Result<(String, String)> {
    if let Ok(sym) = run_git_stdout(
        repo,
        &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
        true,
    ) {
        let name = sym.trim().to_string();
        if !name.is_empty() {
            if let Ok(sha) = rev_parse(repo, &name) {
                return Ok((name, sha));
            }
        }
    }

    if let Some(b) = branch {
        let candidate = format!("origin/{b}");
        if let Ok(sha) = rev_parse(repo, &candidate) {
            return Ok((candidate, sha));
        }
    }

    if let Ok(sym) = run_git_stdout(
        repo,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        true,
    ) {
        let name = sym.trim().to_string();
        if !name.is_empty() {
            if let Ok(sha) = rev_parse(repo, &name) {
                return Ok((name, sha));
            }
        }
    }

    for fallback in ["origin/main", "origin/master"] {
        if let Ok(sha) = rev_parse(repo, fallback) {
            return Ok((fallback.to_string(), sha));
        }
    }

    Err(anyhow!(
        "could not resolve upstream ref for {}",
        repo.display()
    ))
}

pub fn check_ancestry(repo: &Path, head: &str, upstream: &str) -> Result<(Ancestry, usize, usize)> {
    if head == upstream {
        return Ok((Ancestry::UpToDate, 0, 0));
    }

    let head_is_anc = run_git(repo, &["merge-base", "--is-ancestor", head, upstream], true)?
        .status
        .success();
    let up_is_anc = run_git(repo, &["merge-base", "--is-ancestor", upstream, head], true)?
        .status
        .success();

    let counts = run_git_stdout(
        repo,
        &[
            "rev-list",
            "--left-right",
            "--count",
            &format!("{head}...{upstream}"),
        ],
        true,
    )?;
    let parts: Vec<&str> = counts.split_whitespace().collect();
    let ahead = parts.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    let behind = parts.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);

    let ancestry = if head_is_anc {
        Ancestry::FastForward
    } else if up_is_anc {
        Ancestry::AheadOnly
    } else {
        Ancestry::Diverged
    };

    Ok((ancestry, ahead, behind))
}

pub fn is_dirty(repo: &Path) -> bool {
    match run_git(repo, &["status", "--porcelain"], true) {
        Ok(out) if out.status.success() => !String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        _ => false,
    }
}

pub fn incoming_commits(repo: &Path, head: &str, upstream: &str) -> Result<Vec<CommitInfo>> {
    let range = format!("{head}..{upstream}");
    let out = run_git_stdout(
        repo,
        &[
            "log",
            "--no-merges",
            "--max-count=200",
            "--format=%H%x1f%an%x1f%ae%x1f%ct%x1f%G?%x1f%s",
            &range,
        ],
        true,
    )?;

    let mut commits = parse_commits_output(&out);
    if commits.is_empty() {
        let out_all = run_git_stdout(
            repo,
            &[
                "log",
                "--max-count=200",
                "--format=%H%x1f%an%x1f%ae%x1f%ct%x1f%G?%x1f%s",
                &range,
            ],
            true,
        )?;
        commits = parse_commits_output(&out_all);
    }
    Ok(commits)
}

fn parse_commits_output(raw: &str) -> Vec<CommitInfo> {
    let mut list = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() < 6 {
            continue;
        }
        list.push(CommitInfo {
            sha: parts[0].to_string(),
            author_name: parts[1].to_string(),
            author_email: parts[2].to_lowercase(),
            timestamp: parts[3].parse::<i64>().unwrap_or(0),
            sig_status: parts[4].to_string(),
            subject: parts[5].to_string(),
        });
    }
    list
}

pub fn historical_author_emails(repo: &Path, head: &str) -> HashSet<String> {
    let Ok(out) = run_git_stdout(repo, &["log", "--max-count=500", "--format=%ae", head], true)
    else {
        return HashSet::new();
    };
    out.lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn recent_signature_stats(repo: &Path, head: &str) -> (usize, usize) {
    let Ok(out) = run_git_stdout(repo, &["log", "--max-count=10", "--format=%G?", head], true)
    else {
        return (0, 0);
    };
    let mut total = 0;
    let mut signed = 0;
    for line in out.lines() {
        let s = line.trim();
        if s.is_empty() {
            continue;
        }
        total += 1;
        if matches!(s, "G" | "U") {
            signed += 1;
        }
    }
    (signed, total)
}

pub fn changed_files(repo: &Path, head: &str, upstream: &str) -> Result<Vec<ChangedFile>> {
    let range = format!("{head}..{upstream}");
    let out = run_git_stdout(
        repo,
        &["diff", "--name-status", "--no-renames", &range],
        true,
    )?;
    let mut files = Vec::new();
    for line in out.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let status = parts.next().unwrap_or("").trim().to_string();
        let path = parts.next().unwrap_or("").trim().to_string();
        let extra = parts.next().map(|s| s.trim().to_string());
        if !path.is_empty() {
            let (final_path, old_path) = if let Some(new_p) = extra {
                (new_p, Some(path))
            } else {
                (path, None)
            };
            files.push(ChangedFile {
                status,
                path: final_path,
                old_path,
            });
        }
    }
    Ok(files)
}

pub fn added_diff_lines(repo: &Path, head: &str, upstream: &str) -> Result<(Vec<AddedLine>, bool)> {
    const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024;
    let range = format!("{head}..{upstream}");
    let out = run_git(
        repo,
        &[
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            &range,
        ],
        true,
    )?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("git diff failed: {}", stderr.trim()));
    }

    let truncated = out.stdout.len() > MAX_DIFF_BYTES;
    let slice = if truncated {
        &out.stdout[..MAX_DIFF_BYTES]
    } else {
        &out.stdout[..]
    };
    let text = String::from_utf8_lossy(slice);
    let mut lines = Vec::new();
    let mut cur_file = String::new();
    let mut cur_line: usize = 0;

    for raw_line in text.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ b/") {
            cur_file = rest.to_string();
            cur_line = 0;
            continue;
        }
        if raw_line.starts_with("+++ /dev/null") {
            cur_file.clear();
            continue;
        }
        if raw_line.starts_with("@@ ") {
            if let Some(plus_idx) = raw_line.find('+') {
                let after_plus = &raw_line[plus_idx + 1..];
                let num_str: String = after_plus
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                cur_line = num_str.parse::<usize>().unwrap_or(1);
            }
            continue;
        }
        if let Some(added) = raw_line.strip_prefix('+') {
            if raw_line.starts_with("+++ ") || cur_file.is_empty() {
                continue;
            }
            lines.push(AddedLine {
                file: cur_file.clone(),
                line_no: cur_line,
                content: added.to_string(),
            });
            cur_line = cur_line.saturating_add(1);
        }
    }

    Ok((lines, truncated))
}

pub fn raw_diff_for_files(
    repo: &Path,
    head: &str,
    upstream: &str,
    files: &[String],
    max_chars: usize,
) -> Result<String> {
    let range = format!("{head}..{upstream}");
    let mut args: Vec<&str> = vec!["diff", "-U3", "--no-color", "--no-ext-diff", &range, "--"];
    for f in files {
        args.push(f.as_str());
    }
    let out = run_git_stdout(repo, &args, true)?;
    if out.len() <= max_chars {
        Ok(out)
    } else {
        let mut end = max_chars;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        Ok(format!("{}\n... [truncated to {} bytes]", &out[..end], end))
    }
}

pub fn git_show_bytes(repo: &Path, rev: &str, file_path: &str) -> Result<Vec<u8>> {
    let spec = format!("{rev}:{file_path}");
    let out = run_git(repo, &["show", &spec], true)?;
    if !out.status.success() {
        return Err(anyhow!("git show {} failed", spec));
    }
    Ok(out.stdout)
}

pub fn safe_ff_merge(repo: &Path, upstream_ref: &str) -> Result<()> {
    if is_dirty(repo) {
        return Err(anyhow!("working tree is dirty; refusing to pull"));
    }
    run_git_stdout(repo, &["merge", "--ff-only", upstream_ref], true)?;
    Ok(())
}

pub fn safe_reset_hard(
    repo: &Path,
    target_sha: &str,
    expected_head: Option<&str>,
    force: bool,
) -> Result<()> {
    if !force {
        if is_dirty(repo) {
            return Err(anyhow!(
                "working tree is dirty; pass --force to undo anyway"
            ));
        }
        if let Some(exp) = expected_head {
            let cur = rev_parse(repo, "HEAD")?;
            if cur != exp {
                return Err(anyhow!(
                    "HEAD ({}) does not match ledger after_sha ({}); pass --force to undo anyway",
                    &cur[..cur.len().min(8)],
                    &exp[..exp.len().min(8)]
                ));
            }
        }
    }
    run_git_stdout(repo, &["reset", "--hard", target_sha], true)?;
    Ok(())
}
