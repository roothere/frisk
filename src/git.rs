use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_oid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AddedLine {
    pub file: String,
    pub line_no: usize,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub mode: String,
    pub oid: String,
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RepoStatusFast {
    pub head_sha: Option<String>,
    pub branch: Option<String>,
    pub upstream_ref: Option<String>,
    pub ahead_behind: Option<(usize, usize)>,
    pub dirty: bool,
}

#[derive(Debug, Clone)]
pub struct FastRepoRefs {
    pub branch: Option<String>,
    pub head_sha: String,
    pub upstream_ref: String,
    pub upstream_sha: String,
}

pub fn empty_hooks_path() -> &'static str {
    if cfg!(windows) {
        "NUL"
    } else {
        "/dev/null"
    }
}

const HOOKS_PATH_CONFIG: &str = if cfg!(windows) {
    "core.hooksPath=NUL"
} else {
    "core.hooksPath=/dev/null"
};

fn hardened_git_cmd(repo: Option<&Path>, allow_local_protocol: bool) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = repo {
        cmd.arg("-C").arg(dir);
    }
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        HOOKS_PATH_CONFIG,
        "-c",
        "core.quotepath=false",
        "-c",
        "color.ui=never",
        "-c",
        "log.showSignature=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
    ]);
    if !allow_local_protocol {
        cmd.args(["-c", "protocol.file.allow=never"]);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GCM_INTERACTIVE", "never");
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd
}

/// Waits for a child process with zero-polling native OS wake on Windows (`WaitForSingleObject`)
/// and low-latency exponential backoff (1ms..15ms) on Unix.
#[cfg(windows)]
pub(crate) fn wait_child_with_timeout(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> io::Result<Option<std::process::ExitStatus>> {
    use std::os::windows::io::AsRawHandle;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    extern "system" {
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, dw_milliseconds: u32) -> u32;
    }
    let ms = timeout.as_millis().min((u32::MAX - 1) as u128) as u32;
    let res = unsafe { WaitForSingleObject(child.as_raw_handle(), ms) };
    match res {
        WAIT_OBJECT_0 => child.wait().map(Some),
        WAIT_TIMEOUT => Ok(None),
        _ => child.try_wait(),
    }
}

#[cfg(not(windows))]
pub(crate) fn wait_child_with_timeout(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> io::Result<Option<std::process::ExitStatus>> {
    let deadline = std::time::Instant::now() + timeout;
    let mut sleep_ms = 1u64;
    loop {
        match child.try_wait()? {
            Some(st) => return Ok(Some(st)),
            None => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Ok(None);
                }
                let rem = deadline.saturating_duration_since(now);
                std::thread::sleep(rem.min(std::time::Duration::from_millis(sleep_ms)));
                sleep_ms = (sleep_ms * 2).min(15);
            }
        }
    }
}

fn run_cmd_with_timeout(mut cmd: Command, timeout: std::time::Duration, label: &str) -> Result<Output> {
    use std::io::Read;
    use std::process::Stdio;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {label}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_t = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let status = match wait_child_with_timeout(&mut child, timeout)? {
        Some(st) => st,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_t.join();
            let _ = err_t.join();
            return Err(anyhow!("{label} timed out after {}s", timeout.as_secs()));
        }
    };
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Runs a hardened git command inside `repo` with fsmonitor disabled, hooks neutralized,
/// non-interactive prompts disabled, lazy-fetch blocked, and bounded timeout.
pub fn run_git(repo: &Path, args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = hardened_git_cmd(Some(repo), allow_local_protocol);
    cmd.args(args);
    run_cmd_with_timeout(
        cmd,
        std::time::Duration::from_secs(45),
        &format!("git {:?} in {}", args, repo.display()),
    )
}

pub fn run_git_global(args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = hardened_git_cmd(None, allow_local_protocol);
    cmd.args(args);
    run_cmd_with_timeout(
        cmd,
        std::time::Duration::from_secs(90),
        &format!("git {:?}", args),
    )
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

pub fn ancestry_from_counts(ahead: usize, behind: usize) -> Ancestry {
    match (ahead, behind) {
        (0, 0) => Ancestry::UpToDate,
        (0, _) => Ancestry::FastForward,
        (_, 0) => Ancestry::AheadOnly,
        (_, _) => Ancestry::Diverged,
    }
}

/// Resolves the actual `.git` directory for a repository (supports standard `.git/` dirs
/// as well as worktree/submodule `.git` pointer files).
fn resolve_git_dir(repo: &Path) -> Option<PathBuf> {
    let dot_git = repo.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let line = raw.lines().next()?.trim();
        let rel = line.strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(rel);
        return Some(if p.is_absolute() { p } else { repo.join(p) });
    }
    None
}

/// Resolves the shared `commondir` for linked Git worktrees (falls back to `git_dir` itself).
fn resolve_common_dir(git_dir: &Path) -> PathBuf {
    let commondir_file = git_dir.join("commondir");
    if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let rel = raw.trim();
        if !rel.is_empty() {
            let p = PathBuf::from(rel);
            return if p.is_absolute() {
                p
            } else {
                git_dir.join(p)
            };
        }
    }
    git_dir.to_path_buf()
}

/// Strips inline `#`/`;` comments outside double quotes and returns the `[section]` header text.
fn parse_git_config_section(line: &str) -> Option<&str> {
    if !line.starts_with('[') {
        return None;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes {
            if ch == ']' {
                return Some(line[1..idx].trim());
            }
            if ch == '#' || ch == ';' {
                return None;
            }
        }
    }
    None
}

fn split_section_header(inner: &str) -> (&str, Option<&str>) {
    if let Some(ws) = inner.find(|c: char| c.is_ascii_whitespace()) {
        let name = inner[..ws].trim();
        let rest = inner[ws..].trim();
        let sub = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
        (name, sub)
    } else {
        (inner.trim(), None)
    }
}

/// Pure-Rust zero-subprocess parser for `[remote "origin"] url = ...` from `.git/config`.
/// Returns `None` if config contains `include`/`includeIf`/`url.*.insteadOf`/`config.worktree`
/// so caller safely falls back to `git remote get-url origin`.
fn read_origin_url_fast(repo: &Path) -> Option<Option<String>> {
    let git_dir = resolve_git_dir(repo)?;
    if git_dir.join("config.worktree").exists() {
        return None;
    }
    let common_dir = resolve_common_dir(&git_dir);
    let cfg_text = fs::read_to_string(common_dir.join("config")).ok()?;

    let mut in_origin = false;
    let mut found_url: Option<String> = None;

    for raw_line in cfg_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = parse_git_config_section(line) {
            let (sec_name, sub_name) = split_section_header(inner);
            if sec_name.eq_ignore_ascii_case("include")
                || sec_name.eq_ignore_ascii_case("includeif")
                || sec_name.eq_ignore_ascii_case("url")
            {
                return None;
            }
            in_origin = sec_name.eq_ignore_ascii_case("remote") && sub_name == Some("origin");
            continue;
        }
        if in_origin && found_url.is_none() {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("url") {
                    let val = unescape_git_config_val(v);
                    if !val.is_empty() {
                        // Bail out to `git` if URL looks like a global `insteadOf` alias (no `://`, `@`, or local path)
                        let looks_resolved = val.contains("://")
                            || val.contains('@')
                            || val.starts_with('/')
                            || val.starts_with("./")
                            || val.starts_with("../")
                            || val.starts_with(".\\")
                            || val.starts_with("..\\")
                            || val.starts_with("\\\\")
                            || (val.len() >= 2
                                && val.as_bytes()[1] == b':'
                                && val.as_bytes()[0].is_ascii_alphabetic());
                        if !looks_resolved {
                            return None;
                        }
                        found_url = Some(val);
                    }
                }
            }
        }
    }

    Some(found_url)
}

fn unescape_git_config_val(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut chars = raw.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' => match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            '#' | ';' if !in_quotes => break,
            _ => out.push(c),
        }
    }
    out.trim().to_string()
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Pure-Rust zero-subprocess lookup for remote/full ref SHAs via loose refs and `packed-refs`.
/// Follows symbolic loose refs safely (bounded depth) and never falls back to stale `packed-refs`
/// when a loose ref file exists.
pub fn resolve_ref_sha_fast(repo: &Path, ref_name: &str) -> Option<String> {
    let git_dir = resolve_git_dir(repo)?;
    let common_dir = resolve_common_dir(&git_dir);
    let mut full_ref = if ref_name.starts_with("refs/") {
        ref_name.to_string()
    } else {
        format!("refs/remotes/{ref_name}")
    };

    for _ in 0..8 {
        let loose_wt = git_dir.join(&full_ref);
        let loose_common = common_dir.join(&full_ref);
        let loose_raw = fs::read_to_string(&loose_wt).or_else(|_| fs::read_to_string(&loose_common));
        if let Ok(raw) = loose_raw {
            let trimmed = raw.trim();
            if is_hex_oid(trimmed) {
                return Some(trimmed.to_string());
            }
            if let Some(target) = trimmed.strip_prefix("ref:") {
                let target = target.trim();
                if target.starts_with("refs/") {
                    full_ref = target.to_string();
                    continue;
                }
            }
            return None;
        }

        if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
            for line in packed.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                    continue;
                }
                if let Some((oid, name)) = trimmed.split_once(' ') {
                    if name.trim() == full_ref && is_hex_oid(oid) {
                        return Some(oid.to_string());
                    }
                }
            }
        }
        return None;
    }

    None
}

/// Pure-Rust zero-subprocess lookup for `origin/HEAD` (or fallback `origin/main` / `origin/master`),
/// returning `(short_ref_name, sha)` such as `("origin/main", "5550d0dc...")`.
fn resolve_origin_head_fast(repo: &Path) -> Option<(String, String)> {
    let git_dir = resolve_git_dir(repo)?;
    let common_dir = resolve_common_dir(&git_dir);

    let sym_raw = fs::read_to_string(git_dir.join("refs/remotes/origin/HEAD"))
        .or_else(|_| fs::read_to_string(common_dir.join("refs/remotes/origin/HEAD")));
    if let Ok(raw) = sym_raw {
        let trimmed = raw.trim();
        if let Some(target) = trimmed.strip_prefix("ref:").map(str::trim) {
            if let Some(short) = target.strip_prefix("refs/remotes/") {
                if let Some(sha) = resolve_ref_sha_fast(repo, target) {
                    return Some((short.to_string(), sha));
                }
            }
        }
    }

    for fallback in ["origin/main", "origin/master"] {
        if let Some(sha) = resolve_ref_sha_fast(repo, fallback) {
            return Some((fallback.to_string(), sha));
        }
    }
    None
}

/// Pure-Rust zero-subprocess resolution of local `HEAD` + configured upstream ref/SHA in <0.1ms.
/// Supports both tracking branches (standard wildcard & single-branch shallow refspecs) AND
/// detached HEAD pinned commits (resolved against `origin/HEAD` / `origin/main` / `origin/master`).
pub fn resolve_fast_repo_refs(repo: &Path) -> Option<FastRepoRefs> {
    let git_dir = resolve_git_dir(repo)?;
    if git_dir.join("config.worktree").exists() {
        return None;
    }
    let common_dir = resolve_common_dir(&git_dir);
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_line = head_raw.lines().next()?.trim();

    // Detached HEAD (e.g. pinned commit SHA): resolve against origin/HEAD without spawning git.exe
    if is_hex_oid(head_line) {
        let (upstream_ref, upstream_sha) = resolve_origin_head_fast(repo)?;
        return Some(FastRepoRefs {
            branch: None,
            head_sha: head_line.to_string(),
            upstream_ref,
            upstream_sha,
        });
    }

    let head_ref = head_line.strip_prefix("ref:")?.trim();
    let branch = head_ref.strip_prefix("refs/heads/")?.to_string();
    let head_sha = resolve_ref_sha_fast(repo, head_ref)?;

    let cfg_text = fs::read_to_string(common_dir.join("config")).ok()?;
    let mut in_branch = false;
    let mut cur_remote: Option<String> = None;
    let mut remote_name: Option<String> = None;
    let mut merge_ref: Option<String> = None;
    let mut remote_fetch_specs: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for raw_line in cfg_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = parse_git_config_section(line) {
            let (sec_name, sub_name) = split_section_header(inner);
            if sec_name.eq_ignore_ascii_case("include")
                || sec_name.eq_ignore_ascii_case("includeif")
            {
                return None;
            }
            in_branch = sec_name.eq_ignore_ascii_case("branch")
                && sub_name.map(|s| s == branch).unwrap_or(false);
            cur_remote = if sec_name.eq_ignore_ascii_case("remote") {
                sub_name.map(|s| s.to_string())
            } else {
                None
            };
            continue;
        }
        if in_branch {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("remote") {
                    remote_name = Some(unescape_git_config_val(v));
                } else if key.eq_ignore_ascii_case("merge") {
                    merge_ref = Some(unescape_git_config_val(v));
                }
            }
        } else if let Some(ref rem) = cur_remote {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("fetch") {
                    remote_fetch_specs
                        .entry(rem.clone())
                        .or_default()
                        .push(unescape_git_config_val(v));
                }
            }
        }
    }

    let remote = remote_name?;
    let merge = merge_ref?;
    let remote_branch = merge.strip_prefix("refs/heads/")?;
    // Allow both wildcard refspecs (`+refs/heads/*:refs/remotes/<rem>/*`) and single-branch
    // shallow-clone refspecs (`+refs/heads/<branch>:refs/remotes/<rem>/<branch>`).
    if let Some(specs) = remote_fetch_specs.get(&remote) {
        let wildcard = format!("refs/heads/*:refs/remotes/{remote}/*");
        let single = format!("refs/heads/{remote_branch}:refs/remotes/{remote}/{remote_branch}");
        let standard = specs.iter().all(|s| {
            let norm = s.strip_prefix('+').unwrap_or(s);
            norm == wildcard || norm == single
        });
        if !standard {
            return None;
        }
    }
    let upstream_ref = format!("{remote}/{remote_branch}");
    let upstream_sha = resolve_ref_sha_fast(repo, &upstream_ref)?;

    Some(FastRepoRefs {
        branch: Some(branch),
        head_sha,
        upstream_ref,
        upstream_sha,
    })
}

/// Zero-subprocess pure-Rust fast-path check for tracking branches where `HEAD == upstream`
/// (note: skips working-tree dirty check for speed when `HEAD == upstream`).
/// Reads `.git/HEAD`, `.git/config` `[branch "<name>"]`, and loose/`packed-refs` in <0.1ms!
pub fn try_fast_uptodate_check(repo: &Path) -> Option<(String, String, String)> {
    let refs = resolve_fast_repo_refs(repo)?;
    if refs.head_sha == refs.upstream_sha {
        Some((refs.branch?, refs.head_sha, refs.upstream_ref))
    } else {
        None
    }
}

/// Single-subprocess status probe returning HEAD SHA, branch name, upstream ref,
/// ahead/behind counts, and tracked dirty state in ONE `git` invocation.
pub fn status_v2_branch(repo: &Path) -> Result<RepoStatusFast> {
    let out = run_git_stdout(
        repo,
        &["status", "--porcelain=v2", "--branch", "--untracked-files=no"],
        true,
    )?;
    let mut st = RepoStatusFast::default();

    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("# ") {
            if let Some(oid) = rest.strip_prefix("branch.oid ") {
                let oid = oid.trim();
                if oid != "(initial)" && !oid.is_empty() {
                    st.head_sha = Some(oid.to_string());
                }
            } else if let Some(head) = rest.strip_prefix("branch.head ") {
                let head = head.trim();
                if head != "(detached)" && head != "(initial)" && !head.is_empty() {
                    st.branch = Some(head.to_string());
                }
            } else if let Some(up) = rest.strip_prefix("branch.upstream ") {
                let up = up.trim();
                if !up.is_empty() {
                    st.upstream_ref = Some(up.to_string());
                }
            } else if let Some(ab) = rest.strip_prefix("branch.ab ") {
                let mut parts = ab.split_whitespace();
                let ahead = parts
                    .next()
                    .and_then(|s| s.strip_prefix('+'))
                    .and_then(|s| s.parse::<usize>().ok());
                let behind = parts
                    .next()
                    .and_then(|s| s.strip_prefix('-'))
                    .and_then(|s| s.parse::<usize>().ok());
                if let (Some(a), Some(b)) = (ahead, behind) {
                    st.ahead_behind = Some((a, b));
                }
            }
        } else if !line.trim().is_empty() {
            st.dirty = true;
        }
    }

    Ok(st)
}

fn strip_single_dot_git(s: &str) -> &str {
    if s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".git") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

fn strip_windows_verbatim_prefix(abs: PathBuf) -> PathBuf {
    // Strip Windows verbatim `\\?\` prefix for cleaner user-facing paths & git compatibility
    #[cfg(windows)]
    if let Some(s) = abs.to_str() {
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if !stripped.starts_with("UNC\\") {
                return PathBuf::from(stripped);
            }
        }
    }
    abs
}

pub fn parse_remote_url(raw: &str) -> RemoteInfo {
    let trimmed = raw.trim();
    let lower = trimmed.to_lowercase();

    let is_local = lower.starts_with("file://")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with(".\\")
        || trimmed.starts_with("..\\")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[1] == b':'
            && trimmed.as_bytes()[0].is_ascii_alphabetic())
        || trimmed.starts_with("\\\\");

    if is_local {
        let stripped = trimmed
            .trim_end_matches(['/', '\\'])
            .split(['?', '#'])
            .next()
            .unwrap_or(trimmed);
        let repo = stripped
            .rsplit(['/', '\\'])
            .find(|s| !s.is_empty())
            .map(|s| strip_single_dot_git(s).to_string())
            .filter(|s| !s.is_empty() && s != "." && s != "..");
        return RemoteInfo {
            raw_url: trimmed.to_string(),
            host: None,
            owner: None,
            repo,
            is_local: true,
        };
    }

    // Reject option-like strings from shorthand normalization
    if trimmed.starts_with('-') {
        return RemoteInfo {
            raw_url: trimmed.to_string(),
            host: None,
            owner: None,
            repo: None,
            is_local: false,
        };
    }

    // GitHub shorthand owner/repo (from `gh repo clone owner/repo`)
    if !trimmed.contains("://")
        && !trimmed.contains('@')
        && !trimmed.contains(':')
        && !trimmed.contains('\\')
    {
        let clean = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 && parts[0] != "." && parts[0] != ".." {
            let owner = parts[0].to_lowercase();
            let repo = strip_single_dot_git(parts[1]).to_string();
            return RemoteInfo {
                raw_url: format!("https://github.com/{owner}/{repo}.git"),
                host: Some("github.com".into()),
                owner: Some(owner),
                repo: Some(repo),
                is_local: false,
            };
        }
    }

    // SCP-like SSH: `git@github.com:owner/repo.git` or user-less `github.com:owner/repo.git`
    if !trimmed.contains("://") {
        let after_user = match trimmed.find('@') {
            Some(at) if !trimmed[..at].contains('/') && !trimmed[..at].contains(':') => {
                &trimmed[at + 1..]
            }
            _ => trimmed,
        };
        if let Some(colon) = after_user.find(':') {
            let host_part = &after_user[..colon];
            // Exclude single-letter Windows drive prefixes
            if host_part.len() >= 2 && !host_part.contains('/') && !host_part.contains('\\') {
                let host = host_part.to_lowercase();
                let path = after_user[colon + 1..].trim_start_matches('/');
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
        let slash = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..slash];
        let host_port = match authority.rfind('@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        let host = if host_port.starts_with('[') {
            host_port
                .find(']')
                .map(|end| &host_port[1..end])
                .unwrap_or(host_port)
                .to_lowercase()
        } else {
            host_port
                .split(':')
                .next()
                .unwrap_or(host_port)
                .to_lowercase()
        };
        if slash < rest.len() {
            let path = rest[slash + 1..].trim_start_matches('/');
            let (owner, repo) = split_owner_repo(path);
            return RemoteInfo {
                raw_url: trimmed.to_string(),
                host: if host.is_empty() { None } else { Some(host) },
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
    let without_qf = path.split(['?', '#']).next().unwrap_or(path);
    let clean = strip_single_dot_git(without_qf.trim_end_matches(['/', '\\']));
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 {
        let repo = strip_single_dot_git(parts.last().unwrap()).to_string();
        // Preserve full subgroup namespace (`group/sub`) so GitLab subgroups cannot spoof `own_owners`
        let owner = parts[..parts.len() - 1].join("/").to_lowercase();
        (Some(owner), Some(repo))
    } else if parts.len() == 1 {
        (None, Some(strip_single_dot_git(parts[0]).to_string()))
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
            if entry.depth() > 0 && path.file_name().and_then(|s| s.to_str()) == Some(".git") {
                iter.skip_current_dir();
                continue;
            }

            if path.join(".git").exists() {
                iter.skip_current_dir();

                let canon = path.canonicalize().unwrap_or_else(|_| {
                    if path.is_absolute() {
                        path.to_path_buf()
                    } else {
                        std::env::current_dir()
                            .map(|cwd| cwd.join(path))
                            .unwrap_or_else(|_| path.to_path_buf())
                    }
                });
                if found.contains_key(&canon) {
                    continue;
                }

                let abs_path = strip_windows_verbatim_prefix(canon.clone());
                let name = abs_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| abs_path.display().to_string());

                let remote = get_origin_url(&abs_path).map(|u| parse_remote_url(&u));
                let disposition =
                    classify_repo(&name, &abs_path, remote.as_ref(), cfg, &own_set, include_all);

                found.insert(
                    canon,
                    DiscoveredRepo {
                        name,
                        path: abs_path,
                        remote,
                        disposition,
                    },
                );
                continue;
            }

            if entry.depth() > 0 {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if should_skip_dir_name(name) {
                        iter.skip_current_dir();
                        continue;
                    }
                }
            }
        }
    }

    let mut list: Vec<DiscoveredRepo> = found.into_values().collect();
    list.sort_by_key(|a| a.name.to_lowercase());
    list
}

fn matches_pattern(name: &str, path: &Path, patterns: &[String]) -> bool {
    let name_low = name.to_lowercase();
    let path_low = path.to_string_lossy().replace('\\', "/").to_lowercase();
    patterns.iter().any(|pat| {
        let p = pat.trim().replace('\\', "/").to_lowercase();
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

    if !explicitly_included && rem.host.as_deref() == Some("github.com") {
        if let Some(owner) = &rem.owner {
            if own_set.contains(owner) {
                return RepoDisposition::SkippedOwn(owner.clone());
            }
        }
    }

    RepoDisposition::Tracked
}

pub fn get_origin_url(repo: &Path) -> Option<String> {
    if let Some(fast) = read_origin_url_fast(repo) {
        return fast;
    }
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
        &[
            "fetch",
            "--no-tags",
            "--prune",
            "--no-recurse-submodules",
            "--quiet",
            "origin",
        ],
        remote_is_local,
    )?;
    Ok(())
}

/// Performs a hardened `--no-checkout` shallow clone into `dest_dir` so ZERO working-tree
/// files, hooks, filters, or submodules are materialized on disk during audit.
pub fn clone_no_checkout(url: &str, dest_dir: &Path, is_local: bool) -> Result<()> {
    clone_no_checkout_filtered(url, dest_dir, is_local, None)
}

/// Hardened `--no-checkout` shallow clone with optional partial-clone `--filter=blob:limit=<limit>`
/// (automatically falls back to standard shallow clone if remote server doesn't support partial clone).
pub fn clone_no_checkout_filtered(
    url: &str,
    dest_dir: &Path,
    is_local: bool,
    blob_limit: Option<&str>,
) -> Result<()> {
    let url = url.trim();
    if url.is_empty() || url.starts_with('-') {
        return Err(anyhow!(
            "refusing invalid clone URL `{url}` (empty or starts with '-')"
        ));
    }
    let dest_str = dest_dir
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 quarantine path"))?;
    if dest_str.starts_with('-') {
        return Err(anyhow!("refusing option-like quarantine path `{dest_str}`"));
    }

    if let (Some(limit), false) = (blob_limit, is_local) {
        let filter_arg = format!("--filter=blob:limit={limit}");
        let out = run_git_global(
            &[
                "clone",
                "--no-checkout",
                "--depth",
                "1",
                "--no-tags",
                "--no-recurse-submodules",
                &filter_arg,
                "--quiet",
                "--",
                url,
                dest_str,
            ],
            false,
        )?;
        if out.status.success() {
            return Ok(());
        }
        // Clean partial directory before fallback clone without --filter
        let _ = fs::remove_dir_all(dest_dir);
    }

    let out = run_git_global(
        &[
            "clone",
            "--no-checkout",
            "--depth",
            "1",
            "--no-tags",
            "--no-recurse-submodules",
            "--quiet",
            "--",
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

/// Promotes an already-audited quarantine clone into `dest` and checks out HEAD
/// with ZERO second network round-trip. Tries atomic `fs::rename` first; on cross-device
/// move (e.g. `C:\Temp` -> `E:\...`), performs an instant local offline clone and restores `origin`.
pub fn promote_quarantine_to_dest(
    quarantine_dir: &Path,
    dest: &Path,
    remote_url: &str,
) -> Result<()> {
    let remote_url = remote_url.trim();
    if remote_url.is_empty() || remote_url.starts_with('-') {
        return Err(anyhow!("refusing invalid remote URL `{remote_url}`"));
    }
    let dest_str_check = dest
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 destination path"))?;
    if dest_str_check.trim().is_empty() || dest_str_check.trim().starts_with('-') {
        return Err(anyhow!(
            "refusing invalid destination path `{dest_str_check}`"
        ));
    }

    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    if fs::rename(quarantine_dir, dest).is_err() {
        let src_str = quarantine_dir
            .to_str()
            .ok_or_else(|| anyhow!("non-UTF-8 quarantine path"))?;
        let out = run_git_global(
            &[
                "clone",
                "--no-checkout",
                "--no-hardlinks",
                "--quiet",
                "--",
                src_str,
                dest_str_check,
            ],
            true,
        )?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow!("local promotion clone failed: {stderr}"));
        }
        run_git_stdout(
            dest,
            &["remote", "set-url", "--", "origin", remote_url],
            true,
        )?;
    }

    checkout_head(dest)?;
    Ok(())
}

pub fn checkout_head(repo: &Path) -> Result<()> {
    run_git_stdout(repo, &["checkout", "--quiet", "HEAD"], true)?;
    Ok(())
}

pub fn ls_tree_head(repo: &Path) -> Result<Vec<TreeEntry>> {
    let out = run_git(repo, &["ls-tree", "-r", "-l", "--full-tree", "-z", "HEAD"], true)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!("git ls-tree failed: {stderr}"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    for rec in text.split('\0') {
        if rec.is_empty() {
            continue;
        }
        // Format: <mode> <type> <object> <size>\t<path>
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        let size_str = parts.next().unwrap_or("0");
        // Include both regular/symlink blobs (`100644`/`100755`/`120000`) and submodule gitlinks (`160000` commit)
        if (obj_type != "blob" && obj_type != "commit") || oid.is_empty() {
            continue;
        }
        let size = size_str.parse::<u64>().unwrap_or(0);
        entries.push(TreeEntry {
            mode: mode.to_string(),
            oid: oid.to_string(),
            path: path.to_string(),
            size,
        });
    }
    Ok(entries)
}

/// Streams any number of Git blobs (by OID or `rev:path` spec) through ONE persistent
/// `git cat-file --batch` subprocess, reusing a single buffer and avoiding pipe deadlocks.
/// Blobs larger than `max_blob_bytes` are drained without invoking `on_blob`.
pub fn cat_file_batch_each<S, F>(
    repo: &Path,
    specs: &[S],
    max_blob_bytes: usize,
    on_blob: F,
) -> Result<()>
where
    S: AsRef<str> + Sync,
    F: FnMut(usize, &[u8]),
{
    cat_file_batch_impl(repo, specs, max_blob_bytes, false, on_blob)
}

/// Streams the first `prefix_bytes` of any number of Git blobs regardless of total blob size
/// (draining the remaining tail directly to `io::sink()`), defeating size-padding evasion on
/// binary asset magic-byte checks (e.g. a 20 MiB padded fake `.woff2` or `.png`).
pub fn cat_file_batch_prefix_each<S, F>(
    repo: &Path,
    specs: &[S],
    prefix_bytes: usize,
    on_blob: F,
) -> Result<()>
where
    S: AsRef<str> + Sync,
    F: FnMut(usize, &[u8]),
{
    cat_file_batch_impl(repo, specs, prefix_bytes, true, on_blob)
}

/// Streams heterogeneous Git objects in ONE single `git cat-file --batch` subprocess.
/// Each request is `(spec, max_bytes, prefix_only)`:
/// - `prefix_only == false`: delivers full object if `size <= max_bytes`, skips otherwise.
/// - `prefix_only == true`: delivers up to `max_bytes` prefix regardless of total object size.
///
/// Callback receives `(orig_idx, oid, obj_type, bytes)`.
pub fn cat_file_batch_mixed<F>(
    repo: &Path,
    reqs: &[(&str, usize, bool)],
    mut on_obj: F,
) -> Result<()>
where
    F: FnMut(usize, &str, &str, &[u8]),
{
    if reqs.is_empty() {
        return Ok(());
    }

    let valid_indices: Vec<usize> = reqs
        .iter()
        .enumerate()
        .filter_map(|(i, (s, _, _))| {
            if s.is_empty() || s.contains(['\n', '\r']) {
                None
            } else {
                Some(i)
            }
        })
        .collect();

    if valid_indices.is_empty() {
        return Ok(());
    }

    let mut cmd = hardened_git_cmd(Some(repo), true);
    cmd.args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git cat-file --batch in {}", repo.display()))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("failed to open cat-file stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to open cat-file stdout"))?;

    let read_res: Result<()> = std::thread::scope(|s| {
        let valid_ref = &valid_indices;
        s.spawn(move || {
            let mut writer = BufWriter::with_capacity(64 * 1024, child_stdin);
            for &idx in valid_ref {
                if writer.write_all(reqs[idx].0.as_bytes()).is_err() {
                    break;
                }
                if writer.write_all(b"\n").is_err() {
                    break;
                }
            }
            let _ = writer.flush();
        });

        let mut reader = BufReader::with_capacity(256 * 1024, child_stdout);
        let mut header = String::with_capacity(128);
        let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut lf = [0u8; 1];

        for &orig_idx in &valid_indices {
            header.clear();
            let n = reader.read_line(&mut header)?;
            if n == 0 {
                break;
            }
            let trimmed = header.trim_end_matches(['\r', '\n']);
            if trimmed.ends_with(" missing")
                || trimmed.ends_with(" ambiguous")
                || trimmed.ends_with(" excluded")
            {
                continue;
            }

            let mut parts = trimmed.split_whitespace();
            let oid = parts.next().unwrap_or("");
            let otype = parts.next().unwrap_or("");
            let Some(size_str) = parts.next() else {
                continue;
            };
            let Ok(size) = size_str.parse::<u64>() else {
                continue;
            };

            let (_, max_bytes, prefix_only) = reqs[orig_idx];
            if size <= max_bytes as u64 {
                let sz = size as usize;
                buf.resize(sz, 0);
                if sz > 0 {
                    reader.read_exact(&mut buf)?;
                }
                let _ = reader.read_exact(&mut lf);
                on_obj(orig_idx, oid, otype, &buf);
            } else if prefix_only && max_bytes > 0 {
                buf.resize(max_bytes, 0);
                reader.read_exact(&mut buf)?;
                let remaining = size.saturating_sub(max_bytes as u64).saturating_add(1);
                drain_exact(&mut reader, remaining)?;
                on_obj(orig_idx, oid, otype, &buf);
            } else {
                drain_exact(&mut reader, size.saturating_add(1))?;
            }
        }
        Ok(())
    });

    let _ = child.wait();
    read_res
}

#[inline]
fn drain_exact<R: BufRead>(reader: &mut R, mut remaining: u64) -> io::Result<()> {
    while remaining > 0 {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let take = (buf.len() as u64).min(remaining) as usize;
        reader.consume(take);
        remaining -= take as u64;
    }
    Ok(())
}

fn cat_file_batch_impl<S, F>(
    repo: &Path,
    specs: &[S],
    max_bytes: usize,
    emit_prefix_on_overflow: bool,
    mut on_blob: F,
) -> Result<()>
where
    S: AsRef<str> + Sync,
    F: FnMut(usize, &[u8]),
{
    let reqs: Vec<(&str, usize, bool)> = specs
        .iter()
        .map(|s| (s.as_ref(), max_bytes, emit_prefix_on_overflow))
        .collect();
    cat_file_batch_mixed(repo, &reqs, |idx, _oid, _otype, bytes| on_blob(idx, bytes))
}

/// Parses a raw Git commit object returned by `git cat-file --batch` (for `HEAD`) into `CommitInfo`,
/// avoiding an extra `git log -1` subprocess!
pub fn parse_cat_file_commit(oid: &str, raw: &[u8]) -> Option<CommitInfo> {
    let text = String::from_utf8_lossy(raw);
    let mut author_name = String::new();
    let mut author_email = String::new();
    let mut timestamp = 0i64;
    let mut sig_status = "N".to_string();
    let mut subject = String::new();
    let mut in_body = false;

    for line in text.lines() {
        if !in_body {
            if line.is_empty() {
                in_body = true;
            } else if let Some(rest) = line.strip_prefix("author ") {
                if let Some((name, email, ts)) = parse_raw_author_line(rest) {
                    author_name = name;
                    author_email = email;
                    timestamp = timestamp.max(ts);
                }
            } else if let Some(rest) = line.strip_prefix("committer ") {
                if let Some((_, _, ts)) = parse_raw_author_line(rest) {
                    timestamp = timestamp.max(ts);
                }
            } else if line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 ") {
                sig_status = "S".to_string();
            }
        } else if subject.is_empty() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                subject = trimmed.to_string();
                break;
            }
        }
    }

    Some(CommitInfo {
        sha: oid.to_string(),
        author_name,
        author_email,
        timestamp,
        sig_status,
        subject,
    })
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
    // `--format=raw` detects `gpgsig` headers directly without ever spawning `gpg.exe`!
    let out = run_git_stdout(repo, &["log", "-1", "--format=raw", "HEAD"], true).ok()?;
    parse_raw_commits(&out).into_iter().next()
}

pub fn resolve_upstream(repo: &Path, branch: Option<&str>) -> Result<(String, String)> {
    // Skip guaranteed-failing `@{u}` subprocess when in detached HEAD state.
    if branch.is_some() {
        if let Ok(sym) = run_git_stdout(
            repo,
            &["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            true,
        ) {
            let name = sym.trim().to_string();
            if !name.is_empty() {
                if let Some(sha) = resolve_ref_sha_fast(repo, &name) {
                    return Ok((name, sha));
                }
                if let Ok(sha) = rev_parse(repo, &name) {
                    return Ok((name, sha));
                }
            }
        }
    }

    if let Some(b) = branch {
        let candidate = format!("origin/{b}");
        if let Some(sha) = resolve_ref_sha_fast(repo, &candidate) {
            return Ok((candidate, sha));
        }
        if let Ok(sha) = rev_parse(repo, &candidate) {
            return Ok((candidate, sha));
        }
    }

    if let Some(fast) = resolve_origin_head_fast(repo) {
        return Ok(fast);
    }

    if let Ok(sym) = run_git_stdout(
        repo,
        &["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        true,
    ) {
        let name = sym.trim().to_string();
        if !name.is_empty() {
            if let Some(sha) = resolve_ref_sha_fast(repo, &name) {
                return Ok((name, sha));
            }
            if let Ok(sha) = rev_parse(repo, &name) {
                return Ok((name, sha));
            }
        }
    }

    for fallback in ["origin/main", "origin/master"] {
        if let Some(sha) = resolve_ref_sha_fast(repo, fallback) {
            return Ok((fallback.to_string(), sha));
        }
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

    // Single `rev-list --left-right --count` determines both counts and ancestry:
    // ahead == 0 <=> head is ancestor of upstream; behind == 0 <=> upstream is ancestor of head.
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
    let mut parts = counts.split_whitespace();
    let ahead = parts
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let behind = parts
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);

    Ok((ancestry_from_counts(ahead, behind), ahead, behind))
}

pub fn is_dirty(repo: &Path) -> bool {
    match run_git(repo, &["status", "--porcelain", "--untracked-files=no"], true) {
        Ok(out) if out.status.success() => !String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        _ => false,
    }
}

pub fn incoming_commits(repo: &Path, head: &str, upstream: &str) -> Result<Vec<CommitInfo>> {
    let range = format!("{head}..{upstream}");
    // Include merge commits so fresh/unsigned/unknown-author merges cannot hide behind older PR commits,
    // and keep signature stats symmetric with `historical_authors_and_sig_stats`.
    let out = run_git_stdout(
        repo,
        &["log", "--max-count=200", "--format=raw", &range],
        true,
    )?;
    Ok(parse_raw_commits(&out))
}

/// Parses `git log --format=raw` output into `CommitInfo` records without ever spawning `gpg`.
/// Detects GPG/SSH/X.509 commit signatures directly from `gpgsig` headers (`"S"` vs `"N"`).
pub fn parse_raw_commits(raw: &str) -> Vec<CommitInfo> {
    let mut list = Vec::new();
    let mut cur: Option<CommitInfo> = None;
    let mut in_body = false;

    for line in raw.lines() {
        if let Some(sha) = line.strip_prefix("commit ") {
            if let Some(prev) = cur.take() {
                list.push(prev);
            }
            cur = Some(CommitInfo {
                sha: sha.trim().to_string(),
                author_name: String::new(),
                author_email: String::new(),
                timestamp: 0,
                sig_status: "N".to_string(),
                subject: String::new(),
            });
            in_body = false;
            continue;
        }

        let Some(ref mut c) = cur else {
            continue;
        };

        if !in_body {
            if line.is_empty() {
                in_body = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("author ") {
                if let Some((name, email, ts)) = parse_raw_author_line(rest) {
                    c.author_name = name;
                    c.author_email = email;
                    c.timestamp = c.timestamp.max(ts);
                }
            } else if let Some(rest) = line.strip_prefix("committer ") {
                if let Some((_name, _email, ts)) = parse_raw_author_line(rest) {
                    // Use max(author_ts, committer_ts) so backdating GIT_AUTHOR_DATE cannot bypass cooldown
                    c.timestamp = c.timestamp.max(ts);
                }
            } else if line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 ") {
                c.sig_status = "S".to_string();
            }
        } else if c.subject.is_empty() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                c.subject = trimmed.to_string();
            }
        }
    }

    if let Some(prev) = cur {
        list.push(prev);
    }
    list
}

fn parse_raw_author_line(rest: &str) -> Option<(String, String, i64)> {
    // Format: `<name> <<email>> <unix_timestamp> <tz>`
    let (before_tz, _tz) = rest.rsplit_once(' ')?;
    let (identity, ts_str) = before_tz.rsplit_once(' ')?;
    let ts = ts_str.trim().parse::<i64>().unwrap_or(0);
    let gt = identity.rfind('>')?;
    let lt = identity[..gt].rfind('<')?;
    let name = identity[..lt].trim().to_string();
    let email = identity[lt + 1..gt].trim().to_lowercase();
    Some((name, email, ts))
}

/// Fetches BOTH up to 500 historical author emails AND signature stats for the 10 most recent
/// commits in ONE single 30ms `git log --format=raw` call (zero `gpg.exe` spawns).
pub fn historical_authors_and_sig_stats(
    repo: &Path,
    head: &str,
) -> (HashSet<String>, (usize, usize)) {
    let Ok(out) = run_git_stdout(
        repo,
        &["log", "--max-count=500", "--format=raw", head],
        true,
    ) else {
        return (HashSet::new(), (0, 0));
    };

    let mut emails = HashSet::new();
    let mut commit_idx = 0usize;
    let mut in_body = false;
    let mut cur_signed = false;
    let mut signed_recent = 0usize;
    let mut total_recent = 0usize;

    for line in out.lines() {
        if line.starts_with("commit ") {
            if commit_idx > 0 && commit_idx <= 10 {
                total_recent += 1;
                if cur_signed {
                    signed_recent += 1;
                }
            }
            commit_idx += 1;
            in_body = false;
            cur_signed = false;
            continue;
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            } else if let Some(rest) = line.strip_prefix("author ") {
                if let Some((_, email, _)) = parse_raw_author_line(rest) {
                    if !email.is_empty() {
                        emails.insert(email);
                    }
                }
            } else if commit_idx <= 10
                && (line.starts_with("gpgsig ") || line.starts_with("gpgsig-sha256 "))
            {
                cur_signed = true;
            }
        }
    }

    if commit_idx > 0 && commit_idx <= 10 {
        total_recent += 1;
        if cur_signed {
            signed_recent += 1;
        }
    }

    // Shallow clones (e.g. `--depth 1` created by `frisk clone`) lack sufficient author history;
    // avoid flagging every subsequent maintainer commit as FIRST_TIME_AUTHOR.
    let is_shallow = resolve_git_dir(repo)
        .map(|gd| resolve_common_dir(&gd).join("shallow").exists())
        .unwrap_or(false);
    if is_shallow && commit_idx < 4 {
        emails.clear();
    }

    (emails, (signed_recent, total_recent))
}

pub fn historical_author_emails(repo: &Path, head: &str) -> HashSet<String> {
    historical_authors_and_sig_stats(repo, head).0
}

pub fn recent_signature_stats(repo: &Path, head: &str) -> (usize, usize) {
    historical_authors_and_sig_stats(repo, head).1
}

pub fn changed_files(repo: &Path, head: &str, upstream: &str) -> Result<Vec<ChangedFile>> {
    let range = format!("{head}..{upstream}");
    // `--raw -z` gives exact file modes (`120000` symlink, `160000` gitlink submodule) and
    // NUL-delimited filenames so spaces/tabs/non-ASCII paths never break parsing.
    let out = run_git(repo, &["diff", "--raw", "--no-renames", "-z", &range], true)?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!("git diff --raw failed: {stderr}"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split('\0');
    let mut files = Vec::new();
    while let Some(meta) = parts.next() {
        if meta.is_empty() {
            continue;
        }
        let Some(path) = parts.next() else {
            break;
        };
        let meta_parts: Vec<&str> = meta.trim_start_matches(':').split_whitespace().collect();
        if meta_parts.len() < 5 {
            continue;
        }
        let new_mode = meta_parts[1];
        let new_oid_raw = meta_parts[3];
        let status = meta_parts[4].to_string();
        let old_path = if status.starts_with('R') || status.starts_with('C') {
            parts.next().map(|new_p| (new_p.to_string(), Some(path.to_string())))
        } else {
            None
        };
        let (final_path, old_p) = old_path.unwrap_or_else(|| (path.to_string(), None));
        let new_oid = if !new_oid_raw.is_empty() && !new_oid_raw.bytes().all(|b| b == b'0') {
            Some(new_oid_raw.to_string())
        } else {
            None
        };
        if !final_path.is_empty() {
            files.push(ChangedFile {
                status,
                path: final_path,
                old_path: old_p,
                new_mode: if new_mode == "000000" {
                    None
                } else {
                    Some(new_mode.to_string())
                },
                new_oid,
            });
        }
    }
    Ok(files)
}

/// Streams added lines from `git diff -U0` directly into `on_line(file, line_no, added_content)`
/// with ZERO per-line heap allocation and kills `git diff` immediately once 4 MiB is read.
/// Excludes giant lockfiles (audited separately by OSV + untrusted-registry check), sourcemaps,
/// and `.min.css`, while KEEPING `.svg` and `.min.js` scannable!
pub fn stream_added_diff_lines<F>(
    repo: &Path,
    head: &str,
    upstream: &str,
    on_line: F,
) -> Result<bool>
where
    F: FnMut(&str, usize, &str),
{
    let (trunc, _) = stream_added_diff_lines_tracked(repo, head, upstream, on_line)?;
    Ok(trunc)
}

/// Same as `stream_added_diff_lines`, additionally returning the set of file paths whose diffs
/// were 100% completely streamed before any 4 MiB truncation hit (so the anti-stuffing pass never
/// redundantly re-diffs files already completely scanned in pass 1!).
pub fn stream_added_diff_lines_tracked<F>(
    repo: &Path,
    head: &str,
    upstream: &str,
    on_line: F,
) -> Result<(bool, HashSet<String>)>
where
    F: FnMut(&str, usize, &str),
{
    let range = format!("{head}..{upstream}");
    let mut cmd = hardened_git_cmd(Some(repo), true);
    cmd.args([
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        "--diff-filter=AMCR",
        &range,
        "--",
        ".",
        ":(exclude,glob)**/package-lock.json",
        ":(exclude,glob)**/pnpm-lock.yaml",
        ":(exclude,glob)**/yarn.lock",
        ":(exclude,glob)**/bun.lock",
        ":(exclude,glob)**/Cargo.lock",
        ":(exclude,glob)**/poetry.lock",
        ":(exclude,glob)**/uv.lock",
        ":(exclude,glob)**/go.sum",
        ":(exclude,glob)**/*.min.css",
        ":(exclude,glob)**/*.map",
    ]);
    let mut completed = HashSet::new();
    let trunc = stream_diff_cmd(cmd, repo, 4 * 1024 * 1024, Some(&mut completed), on_line)?;
    Ok((trunc, completed))
}

/// Targeted anti-stuffing diff pass for specific high-risk files when the primary 4 MiB diff
/// was truncated by an attacker's giant benign padding file (`000_junk.txt` + `zzz_backdoor.js`).
pub fn stream_added_diff_for_files<F>(
    repo: &Path,
    head: &str,
    upstream: &str,
    files: &[&str],
    on_line: F,
) -> Result<bool>
where
    F: FnMut(&str, usize, &str),
{
    if files.is_empty() {
        return Ok(false);
    }
    let range = format!("{head}..{upstream}");
    let mut cmd = hardened_git_cmd(Some(repo), true);
    cmd.args([
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        "--diff-filter=AMCR",
        &range,
        "--",
    ]);
    for f in files.iter().take(120) {
        cmd.arg(f);
    }
    stream_diff_cmd(cmd, repo, 2 * 1024 * 1024, None, on_line)
}

fn stream_diff_cmd<F>(
    mut cmd: Command,
    repo: &Path,
    max_diff_bytes: usize,
    mut completed_files: Option<&mut HashSet<String>>,
    mut on_line: F,
) -> Result<bool>
where
    F: FnMut(&str, usize, &str),
{
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn git diff in {}", repo.display()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to open git diff stdout"))?;

    let mut reader = BufReader::with_capacity(256 * 1024, stdout);
    let mut raw_buf: Vec<u8> = Vec::with_capacity(512);
    let mut bytes_read: usize = 0;
    let mut truncated = false;
    let mut cur_file = String::new();
    let mut cur_line: usize = 0;

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n);
        if bytes_read > max_diff_bytes {
            truncated = true;
            break;
        }

        // Strip trailing \r\n without allocating
        let mut end = raw_buf.len();
        if end > 0 && raw_buf[end - 1] == b'\n' {
            end -= 1;
        }
        if end > 0 && raw_buf[end - 1] == b'\r' {
            end -= 1;
        }
        if end == 0 {
            continue;
        }

        // Single-byte fast dispatch: skip deleted (`-`), header (`diff`, `index`, `---`), and
        // binary metadata lines WITHOUT paying UTF-8 validation!
        let slice = &raw_buf[..end];
        match slice[0] {
            b'+' => {
                if slice.starts_with(b"+++ ") {
                    if let Some(ref mut done) = completed_files {
                        if !cur_file.is_empty() {
                            done.insert(cur_file.clone());
                        }
                    }
                    if let Some(rest) = slice.strip_prefix(b"+++ b/") {
                        cur_file.clear();
                        match std::str::from_utf8(rest) {
                            Ok(s) => cur_file.push_str(s),
                            Err(_) => cur_file.push_str(&String::from_utf8_lossy(rest)),
                        }
                        cur_line = 0;
                    } else if slice.starts_with(b"+++ /dev/null") {
                        cur_file.clear();
                    }
                    continue;
                }
                if cur_file.is_empty() {
                    continue;
                }
                let added_bytes = &slice[1..];
                match std::str::from_utf8(added_bytes) {
                    Ok(added) => on_line(&cur_file, cur_line, added),
                    Err(_) => {
                        let lossy = String::from_utf8_lossy(added_bytes);
                        on_line(&cur_file, cur_line, &lossy);
                    }
                }
                cur_line = cur_line.saturating_add(1);
            }
            b'@' if slice.starts_with(b"@@ ") => {
                if let Some(plus_idx) = slice.iter().position(|&b| b == b'+') {
                    let mut val = 0usize;
                    let mut any_digit = false;
                    for &b in &slice[plus_idx + 1..] {
                        if b.is_ascii_digit() {
                            val = val.saturating_mul(10).saturating_add((b - b'0') as usize);
                            any_digit = true;
                        } else {
                            break;
                        }
                    }
                    cur_line = if any_digit { val } else { 1 };
                }
            }
            _ => {}
        }
    }

    if !truncated {
        if let Some(done) = completed_files {
            if !cur_file.is_empty() {
                done.insert(cur_file);
            }
        }
    }

    drop(reader);
    if truncated {
        let _ = child.kill();
        let _ = child.wait();
    } else {
        let status = child.wait()?;
        if !status.success() {
            return Err(anyhow!("git diff failed (code {:?})", status.code()));
        }
    }

    Ok(truncated)
}

pub fn added_diff_lines(repo: &Path, head: &str, upstream: &str) -> Result<(Vec<AddedLine>, bool)> {
    let mut lines = Vec::new();
    let truncated = stream_added_diff_lines(repo, head, upstream, |file, line_no, content| {
        lines.push(AddedLine {
            file: file.to_string(),
            line_no,
            content: content.to_string(),
        });
    })?;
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

pub fn safe_ff_merge(repo: &Path, target_ref_or_sha: &str) -> Result<()> {
    if target_ref_or_sha.trim().is_empty() || target_ref_or_sha.trim().starts_with('-') {
        return Err(anyhow!("refusing invalid merge target `{target_ref_or_sha}`"));
    }
    if is_dirty(repo) {
        return Err(anyhow!("working tree is dirty; refusing to pull"));
    }
    run_git_stdout(repo, &["merge", "--ff-only", target_ref_or_sha], true)?;
    Ok(())
}

pub fn safe_reset_hard(
    repo: &Path,
    target_sha: &str,
    expected_head: Option<&str>,
    force: bool,
) -> Result<()> {
    if target_sha.trim().is_empty() || target_sha.trim().starts_with('-') {
        return Err(anyhow!("refusing invalid reset SHA `{target_sha}`"));
    }
    if !force {
        if is_dirty(repo) {
            return Err(anyhow!(
                "working tree is dirty; pass --force to undo anyway"
            ));
        }
        if let Some(exp) = expected_head {
            let cur = rev_parse(repo, "HEAD")?;
            if cur != exp {
                let cur_s: String = cur.chars().take(8).collect();
                let exp_s: String = exp.chars().take(8).collect();
                return Err(anyhow!(
                    "HEAD ({cur_s}) does not match ledger after_sha ({exp_s}); pass --force to undo anyway"
                ));
            }
        }
    }
    run_git_stdout(repo, &["reset", "--hard", target_sha], true)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_raw_commits_signed_and_unsigned() {
        let raw = "\
commit 1111111111111111111111111111111111111111
tree aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
author Alice Dev <Alice@Example.com> 1770000000 +0000
committer GitHub <noreply@github.com> 1770000000 +0000
gpgsig -----BEGIN PGP SIGNATURE-----
 
 wsFcBAABCAAQBQJtest
 -----END PGP SIGNATURE-----

    feat: signed release commit

    body line mentioning commit 0000
commit 2222222222222222222222222222222222222222
tree bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
parent 1111111111111111111111111111111111111111
author Bob <bob@oss.org> 1770003600 -0500
committer Bob <bob@oss.org> 1770003600 -0500

    fix: unsigned patch
";
        let commits = parse_raw_commits(raw);
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].sha, "1111111111111111111111111111111111111111");
        assert_eq!(commits[0].author_name, "Alice Dev");
        assert_eq!(commits[0].author_email, "alice@example.com");
        assert_eq!(commits[0].timestamp, 1770000000);
        assert_eq!(commits[0].sig_status, "S");
        assert_eq!(commits[0].subject, "feat: signed release commit");

        assert_eq!(commits[1].sha, "2222222222222222222222222222222222222222");
        assert_eq!(commits[1].sig_status, "N");
        assert_eq!(commits[1].subject, "fix: unsigned patch");
    }

    #[test]
    fn parses_remote_urls_across_os_schemes_ipv6_subgroups_and_rejects_flags() {
        // Windows relative paths & preserving `.js` in repo name
        let win_rel = parse_remote_url(r".\vendor\three.js.git");
        assert!(win_rel.is_local);
        assert_eq!(win_rel.repo.as_deref(), Some("three.js"));

        // Leading `-` rejected
        let flag = parse_remote_url("--upload-pack=evil");
        assert!(!flag.is_local);
        assert!(flag.host.is_none());
        assert!(flag.repo.is_none());

        // User-less SCP `host:owner/repo.git`
        let scp = parse_remote_url("git.example.com:org/tool.git");
        assert_eq!(scp.host.as_deref(), Some("git.example.com"));
        assert_eq!(scp.owner.as_deref(), Some("org"));
        assert_eq!(scp.repo.as_deref(), Some("tool"));

        // IPv6 + port SSH URL
        let ipv6 = parse_remote_url("ssh://git@[::1]:2222/team/pkg.git");
        assert_eq!(ipv6.host.as_deref(), Some("::1"));
        assert_eq!(ipv6.owner.as_deref(), Some("team"));
        assert_eq!(ipv6.repo.as_deref(), Some("pkg"));

        // Multiple `@` in credentials + query/fragment stripping
        let cred = parse_remote_url("https://user:p@ss@github.com/rust-lang/rust.git?ref=main#top");
        assert_eq!(cred.host.as_deref(), Some("github.com"));
        assert_eq!(cred.owner.as_deref(), Some("rust-lang"));
        assert_eq!(cred.repo.as_deref(), Some("rust"));

        // GitLab nested subgroup preserves full namespace
        let gl = parse_remote_url("https://gitlab.com/group/sub/project.git");
        assert_eq!(gl.host.as_deref(), Some("gitlab.com"));
        assert_eq!(gl.owner.as_deref(), Some("group/sub"));
        assert_eq!(gl.repo.as_deref(), Some("project"));
    }

    #[test]
    fn own_owners_auto_skip_only_applies_to_github_host() {
        let cfg = Config {
            own_owners: vec!["alice".into()],
            ..Config::default()
        };
        let own_set: HashSet<String> = ["alice".into()].into_iter().collect();
        let gh = parse_remote_url("https://github.com/alice/my-game.git");
        let gl = parse_remote_url("https://gitlab.com/alice/other-tool.git");
        assert_eq!(
            classify_repo("my-game", Path::new("/w/my-game"), Some(&gh), &cfg, &own_set, false),
            RepoDisposition::SkippedOwn("alice".into())
        );
        assert_eq!(
            classify_repo("other-tool", Path::new("/w/other-tool"), Some(&gl), &cfg, &own_set, false),
            RepoDisposition::Tracked
        );
    }
}
