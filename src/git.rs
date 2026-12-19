use crate::config::Config;
use crate::process::{self, TimedChild};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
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

const GIT_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_GIT_STDOUT: usize = 32 * 1024 * 1024;
const MAX_GIT_STDERR: usize = 1024 * 1024;
pub(crate) const UNKNOWN_BLOB_SIZE: u64 = u64::MAX;

fn run_cmd_with_timeout(mut cmd: Command, timeout: Duration, label: &str) -> Result<Output> {
    process::capture(&mut cmd, timeout, MAX_GIT_STDOUT, Some(MAX_GIT_STDERR))
        .map_err(|e| anyhow!("{label}: {e}"))
}

/// Runs a hardened git command inside `repo` with fsmonitor disabled, hooks neutralized,
/// non-interactive prompts disabled, lazy-fetch blocked, and bounded timeout.
pub fn run_git(repo: &Path, args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = hardened_git_cmd(Some(repo), allow_local_protocol);
    cmd.args(args);
    run_cmd_with_timeout(
        cmd,
        GIT_TIMEOUT,
        &format!("git {:?} in {}", args, repo.display()),
    )
}

pub fn run_git_global(args: &[&str], allow_local_protocol: bool) -> Result<Output> {
    let mut cmd = hardened_git_cmd(None, allow_local_protocol);
    cmd.args(args);
    run_cmd_with_timeout(cmd, Duration::from_secs(90), &format!("git {:?}", args))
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

fn read_git_metadata(path: &Path, max_bytes: usize) -> io::Result<String> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected Git metadata file",
        ));
    }
    String::from_utf8(process::read_limited(File::open(path)?, max_bytes)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

const MAX_REF_BYTES: usize = 64 * 1024;
const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_PACKED_REFS_BYTES: usize = 8 * 1024 * 1024;

/// Resolves the actual `.git` directory for a repository (supports standard `.git/` dirs
/// as well as worktree/submodule `.git` pointer files).
fn resolve_git_dir(repo: &Path) -> Option<PathBuf> {
    let dot_git = repo.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = read_git_metadata(&dot_git, MAX_REF_BYTES).ok()?;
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
    if let Ok(raw) = read_git_metadata(&commondir_file, MAX_REF_BYTES) {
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
fn parse_git_config_section(line: &str) -> Option<(&str, &str)> {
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
                return Some((line[1..idx].trim(), line[idx + 1..].trim_start()));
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
    let cfg_text = read_git_metadata(&common_dir.join("config"), MAX_CONFIG_BYTES).ok()?;

    let mut in_origin = false;
    let mut found_url: Option<String> = None;

    for raw_line in cfg_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.ends_with('\\') || line.contains('\0') {
            return None;
        }
        if line.starts_with('[') {
            let (inner, remainder) = parse_git_config_section(line)?;
            if !(remainder.is_empty() || remainder.starts_with(['#', ';'])) || inner.contains('\\')
            {
                return None;
            }
            let (sec_name, sub_name) = split_section_header(inner);
            if sec_name.contains('.') {
                return None;
            }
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
                    let val = unescape_git_config_val(v)?;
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

fn unescape_git_config_val(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut end = 0;
    let mut chars = raw.trim_start_matches([' ', '\t']).chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                continue;
            }
            '\\' => {
                out.push(match chars.next()? {
                    '\\' => '\\',
                    '"' => '"',
                    'n' => '\n',
                    't' => '\t',
                    'b' => '\u{8}',
                    _ => return None,
                });
            }
            '#' | ';' if !in_quotes => break,
            ' ' | '\t' if !in_quotes => {
                out.push(c);
                continue;
            }
            _ => out.push(c),
        }
        end = out.len();
    }
    out.truncate(end);
    (!in_quotes).then_some(out)
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_full_ref(name: &str) -> bool {
    name.starts_with("refs/")
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && !name
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b"~^:?*[\\".contains(&b))
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// Pure-Rust zero-subprocess lookup for remote/full ref SHAs via loose refs and `packed-refs`.
/// Follows symbolic loose refs safely (bounded depth) and never falls back to stale `packed-refs`
/// when a loose ref file exists.
pub fn resolve_ref_sha_fast(repo: &Path, ref_name: &str) -> Option<String> {
    let git_dir = resolve_git_dir(repo)?;
    resolve_ref_sha_in_git_dir(&git_dir, ref_name)
}

/// Pure-Rust zero-subprocess lookup for `HEAD`'s commit OID (supports `.git/` directories,
/// worktree/submodule `.git` files, and bare repositories). Returns `None` on unborn branches
/// or exotic ref backends so callers can fall back to `git rev-parse HEAD`.
pub fn resolve_head_sha_fast(repo: &Path) -> Option<String> {
    let git_dir = resolve_git_dir(repo).or_else(|| {
        (repo.join("HEAD").is_file()
            && repo.join("objects").is_dir()
            && repo.join("refs").is_dir())
        .then(|| repo.to_path_buf())
    })?;
    let head_raw = read_git_metadata(&git_dir.join("HEAD"), MAX_REF_BYTES).ok()?;
    let head_line = head_raw.lines().next()?.trim();
    if is_hex_oid(head_line) {
        return Some(head_line.to_ascii_lowercase());
    }
    let head_ref = head_line.strip_prefix("ref:")?.trim();
    resolve_ref_sha_in_git_dir(&git_dir, head_ref)
}

fn resolve_ref_sha_in_git_dir(git_dir: &Path, ref_name: &str) -> Option<String> {
    let common_dir = resolve_common_dir(git_dir);
    let mut full_ref = if ref_name.starts_with("refs/") {
        ref_name.to_string()
    } else {
        format!("refs/remotes/{ref_name}")
    };

    for _ in 0..8 {
        if !is_safe_full_ref(&full_ref) {
            return None;
        }
        let loose_raw = read_git_metadata(&git_dir.join(&full_ref), MAX_REF_BYTES).or_else(|e| {
            if e.kind() == io::ErrorKind::NotFound && git_dir != common_dir {
                read_git_metadata(&common_dir.join(&full_ref), MAX_REF_BYTES)
            } else {
                Err(e)
            }
        });
        if let Ok(raw) = loose_raw {
            let trimmed = raw.trim();
            if is_hex_oid(trimmed) {
                return Some(trimmed.to_ascii_lowercase());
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

        if loose_raw.err()?.kind() != io::ErrorKind::NotFound {
            return None;
        }
        if let Ok(packed) =
            read_git_metadata(&common_dir.join("packed-refs"), MAX_PACKED_REFS_BYTES)
        {
            for line in packed.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                    continue;
                }
                if let Some((oid, name)) = trimmed.split_once(' ') {
                    if name.trim() == full_ref && is_hex_oid(oid) {
                        return Some(oid.to_ascii_lowercase());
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

    let sym_raw = read_git_metadata(&common_dir.join("refs/remotes/origin/HEAD"), MAX_REF_BYTES);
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
    let head_raw = read_git_metadata(&git_dir.join("HEAD"), MAX_REF_BYTES).ok()?;
    let head_line = head_raw.lines().next()?.trim();

    // Detached HEAD (e.g. pinned commit SHA): resolve against origin/HEAD without spawning git.exe
    if is_hex_oid(head_line) {
        let (upstream_ref, upstream_sha) = resolve_origin_head_fast(repo)?;
        if head_line.len() != upstream_sha.len() {
            return None;
        }
        return Some(FastRepoRefs {
            branch: None,
            head_sha: head_line.to_ascii_lowercase(),
            upstream_ref,
            upstream_sha,
        });
    }

    let head_ref = head_line.strip_prefix("ref:")?.trim();
    let branch = head_ref.strip_prefix("refs/heads/")?.to_string();
    let head_sha = resolve_ref_sha_fast(repo, head_ref)?;

    let cfg_text = read_git_metadata(&common_dir.join("config"), MAX_CONFIG_BYTES).ok()?;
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
        if line.ends_with('\\') || line.contains('\0') {
            return None;
        }
        if line.starts_with('[') {
            let (inner, remainder) = parse_git_config_section(line)?;
            if !(remainder.is_empty() || remainder.starts_with(['#', ';'])) || inner.contains('\\')
            {
                return None;
            }
            let (sec_name, sub_name) = split_section_header(inner);
            if sec_name.contains('.') {
                return None;
            }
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
                    remote_name = Some(unescape_git_config_val(v)?);
                } else if key.eq_ignore_ascii_case("merge") {
                    if merge_ref.is_some() {
                        return None;
                    }
                    merge_ref = Some(unescape_git_config_val(v)?);
                }
            }
        } else if let Some(ref rem) = cur_remote {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("fetch") {
                    remote_fetch_specs
                        .entry(rem.clone())
                        .or_default()
                        .push(unescape_git_config_val(v)?);
                }
            }
        }
    }

    let remote = remote_name?;
    let merge = merge_ref?;
    let remote_branch = merge.strip_prefix("refs/heads/")?;
    // Allow both wildcard refspecs (`+refs/heads/*:refs/remotes/<rem>/*`) and single-branch
    // shallow-clone refspecs (`+refs/heads/<branch>:refs/remotes/<rem>/<branch>`).
    {
        let specs = remote_fetch_specs.get(&remote)?;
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
    if head_sha.len() != upstream_sha.len() {
        return None;
    }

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
    status_with_counts(repo, "--ahead-behind")
}

pub(crate) fn status_snapshot(repo: &Path) -> Result<RepoStatusFast> {
    status_with_counts(repo, "--no-ahead-behind")
}

fn status_with_counts(repo: &Path, counts: &str) -> Result<RepoStatusFast> {
    let out = run_git_stdout(
        repo,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=no",
            "--ignore-submodules=none",
            counts,
        ],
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
    let suffix = s.len().saturating_sub(4);
    if suffix != 0 && s.as_bytes()[suffix..].eq_ignore_ascii_case(b".git") {
        &s[..suffix]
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
    let mut seen_roots = HashSet::new();
    #[cfg(unix)]
    let mut seen_files = HashSet::new();

    for root in roots {
        let Ok(root) = root.canonicalize() else {
            continue;
        };
        if !seen_roots.insert(root.clone()) {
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
            #[cfg(windows)]
            if entry.depth() > 0 && is_reparse_directory(path) {
                iter.skip_current_dir();
                continue;
            }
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = path.metadata() {
                        if !seen_files.insert((meta.dev(), meta.ino())) {
                            continue;
                        }
                    }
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

#[cfg(windows)]
fn is_reparse_directory(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    path.symlink_metadata()
        .is_ok_and(|meta| meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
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

    if dest.symlink_metadata().is_ok() {
        return Err(anyhow!("destination {} already exists", dest.display()));
    }
    checkout_head(quarantine_dir)?;
    match fs::rename(quarantine_dir, dest) {
        Ok(()) => return Ok(()),
        Err(e) if is_cross_device(&e) => {}
        Err(e) => return Err(e).context("could not publish quarantine clone"),
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stage = tempfile::tempdir_in(parent)?;
    let stage_repo = stage.path().join("repo");
    let src_str = quarantine_dir
        .to_str()
        .context("non-UTF-8 quarantine path")?;
    let stage_str = stage_repo.to_str().context("non-UTF-8 staging path")?;
    let out = run_git_global(
        &[
            "clone",
            "--no-checkout",
            "--no-hardlinks",
            "--quiet",
            "--",
            src_str,
            stage_str,
        ],
        true,
    )?;
    if !out.status.success() {
        return Err(anyhow!(
            "local promotion clone failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    run_git_stdout(
        &stage_repo,
        &["remote", "set-url", "--", "origin", remote_url],
        true,
    )?;
    checkout_head(&stage_repo)?;
    if dest.symlink_metadata().is_ok() {
        return Err(anyhow!("destination {} already exists", dest.display()));
    }
    fs::rename(&stage_repo, dest).context("could not publish staged clone")
}

fn is_cross_device(error: &io::Error) -> bool {
    // ERROR_NOT_SAME_DEVICE on Windows and EXDEV on Linux/macOS.
    error.raw_os_error() == Some(if cfg!(windows) { 17 } else { 18 })
}

pub fn checkout_head(repo: &Path) -> Result<()> {
    run_git_stdout(repo, &["checkout", "--quiet", "HEAD"], true)?;
    Ok(())
}

pub fn ls_tree_head(repo: &Path) -> Result<Vec<TreeEntry>> {
    ls_tree(repo, "HEAD")
}

pub(crate) fn ls_tree(repo: &Path, rev: &str) -> Result<Vec<TreeEntry>> {
    let out = run_git(
        repo,
        &["ls-tree", "-r", "-l", "--full-tree", "-z", rev],
        true,
    )?;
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
        let size = if obj_type == "commit" {
            0
        } else {
            size_str.parse::<u64>().unwrap_or(UNKNOWN_BLOB_SIZE)
        };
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

    let mut requests = Vec::new();
    let mut indices = Vec::new();
    for (idx, (spec, _, _)) in reqs.iter().enumerate() {
        if spec.is_empty() || spec.contains(['\n', '\r', '\0']) {
            continue;
        }
        if spec.len() >= MAX_GIT_STDOUT - requests.len() {
            return Err(anyhow!("git cat-file request budget exceeded"));
        }
        requests.extend_from_slice(spec.as_bytes());
        requests.push(b'\n');
        indices.push(idx);
    }
    if indices.is_empty() {
        return Ok(());
    }

    let mut cmd = hardened_git_cmd(Some(repo), true);
    cmd.args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut process = TimedChild::spawn(&mut cmd, GIT_TIMEOUT)
        .with_context(|| format!("failed to spawn git cat-file --batch in {}", repo.display()))?;
    let mut stdin = process
        .child
        .stdin
        .take()
        .context("missing cat-file stdin")?;
    let mut reader = process.stdout()?;
    std::thread::Builder::new().spawn(move || {
        // A failed request write is reported as a missing response below.
        let _ = stdin.write_all(&requests);
    })?;

    read_batch_objects(&mut reader, reqs, indices, &mut on_obj)?;
    drop(reader);
    let status = process.finish()?;
    if !status.success() {
        return Err(anyhow!(
            "git cat-file --batch failed (code {:?})",
            status.code()
        ));
    }
    Ok(())
}

fn read_batch_objects(
    reader: &mut impl BufRead,
    reqs: &[(&str, usize, bool)],
    indices: Vec<usize>,
    on_obj: &mut impl FnMut(usize, &str, &str, &[u8]),
) -> Result<()> {
    let mut header = String::with_capacity(128);
    let mut buf = Vec::new();
    let mut lf = [0u8; 1];
    let mut remaining_read = 256 * 1024 * 1024u64;
    let mut remaining_delivered = 32 * 1024 * 1024usize;
    for idx in indices {
        let (spec, max_bytes, prefix_only) = reqs[idx];
        header.clear();
        // On a missing object Git echoes the request, so include its length in the cap.
        reader
            .take(spec.len() as u64 + 128)
            .read_line(&mut header)?;
        let line = header
            .strip_suffix('\n')
            .context("incomplete git cat-file header")?;
        if [" missing", " ambiguous", " excluded"]
            .iter()
            .any(|suffix| line.strip_suffix(suffix) == Some(spec))
        {
            if is_hex_oid(spec) {
                return Err(anyhow!("git cat-file could not read requested object {spec}"));
            }
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let oid = parts
            .next()
            .filter(|oid| is_hex_oid(oid))
            .context("invalid cat-file OID")?;
        let kind = parts.next().context("missing cat-file object type")?;
        let size: u64 = parts
            .next()
            .context("missing cat-file object size")?
            .parse()?;
        if parts.next().is_some() {
            return Err(anyhow!("unexpected git cat-file header fields"));
        }
        let deliver = size <= max_bytes as u64 || (prefix_only && max_bytes > 0);
        let count = if deliver {
            size.min(max_bytes as u64) as usize
        } else {
            0
        };
        remaining_read = remaining_read
            .checked_sub(size)
            .context("git cat-file read budget exceeded")?;
        remaining_delivered = remaining_delivered
            .checked_sub(count)
            .context("git cat-file delivery budget exceeded")?;
        buf.resize(count, 0);
        reader.read_exact(&mut buf)?;
        drain_exact(reader, size - count as u64)?;
        reader.read_exact(&mut lf)?;
        if lf != *b"\n" {
            return Err(anyhow!("invalid git cat-file object terminator"));
        }
        if deliver {
            on_obj(idx, oid, kind, &buf);
        }
    }
    Ok(())
}

fn drain_exact(reader: &mut impl BufRead, mut remaining: u64) -> io::Result<()> {
    while remaining > 0 {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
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
    let s = run_git_stdout(
        repo,
        &["rev-parse", "--verify", "--end-of-options", rev],
        true,
    )?;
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
        if let Ok(sym) = run_git_stdout(repo, &["rev-parse", "--symbolic-full-name", "@{u}"], true)
        {
            let name = sym.trim().to_string();
            if !name.is_empty() {
                if let Some(sha) = resolve_ref_sha_fast(repo, &name) {
                    return Ok((short_upstream_name(&name).to_string(), sha));
                }
                if let Ok(sha) = rev_parse(repo, &name) {
                    return Ok((short_upstream_name(&name).to_string(), sha));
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

fn short_upstream_name(name: &str) -> &str {
    name.strip_prefix("refs/remotes/")
        .or_else(|| name.strip_prefix("refs/heads/"))
        .unwrap_or(name)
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
    let ahead: usize = parts.next().context("missing Git ahead count")?.parse()?;
    let behind: usize = parts.next().context("missing Git behind count")?.parse()?;
    if parts.next().is_some() {
        return Err(anyhow!("unexpected Git ancestry output"));
    }

    Ok((ancestry_from_counts(ahead, behind), ahead, behind))
}

fn tracked_dirty(repo: &Path) -> Result<bool> {
    Ok(!run_git_stdout(
        repo,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
            "--ignore-submodules=none",
        ],
        true,
    )?
    .trim()
    .is_empty())
}

pub fn is_dirty(repo: &Path) -> bool {
    tracked_dirty(repo).unwrap_or(true)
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
    let out = run_git(
        repo,
        &["diff", "--raw", "--no-abbrev", "--no-renames", "-z", &range],
        true,
    )?;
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
        "--no-textconv",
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
        "--literal-pathspecs",
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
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
    completed_files: Option<&mut HashSet<String>>,
    on_line: F,
) -> Result<bool>
where
    F: FnMut(&str, usize, &str),
{
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut process = TimedChild::spawn(&mut cmd, GIT_TIMEOUT)
        .with_context(|| format!("failed to spawn git diff in {}", repo.display()))?;
    let mut reader = process.stdout()?;
    let truncated = read_diff(&mut reader, max_diff_bytes, completed_files, on_line)?;
    drop(reader);
    if !truncated {
        let status = process.finish()?;
        if !status.success() {
            return Err(anyhow!("git diff failed (code {:?})", status.code()));
        }
    }
    Ok(truncated)
}

fn read_diff<F>(
    reader: &mut impl BufRead,
    max_diff_bytes: usize,
    mut completed_files: Option<&mut HashSet<String>>,
    mut on_line: F,
) -> io::Result<bool>
where
    F: FnMut(&str, usize, &str),
{
    let mut raw_buf: Vec<u8> = Vec::with_capacity(512);
    let mut remaining = max_diff_bytes;
    let mut cur_file = String::new();
    let mut cur_line: usize = 0;
    let mut in_hunk = false;

    loop {
        raw_buf.clear();
        let n = reader
            .take((remaining as u64).saturating_add(1))
            .read_until(b'\n', &mut raw_buf)?;
        if n == 0 {
            break;
        }
        if n > remaining {
            return Ok(true);
        }
        remaining -= n;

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
            b'd' if slice.starts_with(b"diff --git ") => {
                if let Some(ref mut done) = completed_files {
                    if !cur_file.is_empty() {
                        done.insert(cur_file.clone());
                    }
                }
                cur_file.clear();
                cur_line = 0;
                in_hunk = false;
            }
            b'+' if !in_hunk && slice.starts_with(b"+++ ") => {
                if let Some(path) = diff_new_path(&slice[4..]) {
                    cur_file = path;
                }
            }
            b'+' if in_hunk => {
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
                in_hunk = true;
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
            b' ' if in_hunk => cur_line = cur_line.saturating_add(1),
            _ => {}
        }
    }

    if let Some(done) = completed_files {
        if !cur_file.is_empty() {
            done.insert(cur_file);
        }
    }
    Ok(false)
}

// Git C-quotes paths containing tabs, backslashes, and other special bytes.
fn diff_new_path(path: &[u8]) -> Option<String> {
    if let Some(plain) = path.strip_prefix(b"b/") {
        return Some(
            String::from_utf8_lossy(plain.strip_suffix(b"\t").unwrap_or(plain)).into_owned(),
        );
    }
    let quoted = path.strip_prefix(b"\"b/")?.strip_suffix(b"\"")?;
    let mut decoded = Vec::with_capacity(quoted.len());
    let mut iter = quoted.iter().copied();
    while let Some(b) = iter.next() {
        if b != b'\\' {
            decoded.push(b);
            continue;
        }
        decoded.push(match iter.next()? {
            b'a' => 7,
            b'b' => 8,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 11,
            b'f' => 12,
            b'r' => b'\r',
            b'"' => b'"',
            b'\\' => b'\\',
            first @ b'0'..=b'3' => {
                let b = iter.next()?;
                let c = iter.next()?;
                if !(b'0'..=b'7').contains(&b) || !(b'0'..=b'7').contains(&c) {
                    return None;
                }
                (first - b'0') * 64 + (b - b'0') * 8 + (c - b'0')
            }
            _ => return None,
        });
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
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
    let mut cmd = hardened_git_cmd(Some(repo), true);
    cmd.args([
        "--literal-pathspecs",
        "diff",
        "-U3",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &range,
        "--",
    ])
    .args(files)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut process = TimedChild::spawn(&mut cmd, GIT_TIMEOUT)?;
    let mut bytes = Vec::new();
    process
        .stdout()?
        .take((max_chars as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    let truncated = bytes.len() > max_chars;
    if !truncated && !process.finish()?.success() {
        return Err(anyhow!("git diff failed"));
    }
    let out = String::from_utf8_lossy(&bytes);
    if out.len() <= max_chars {
        return Ok(out.into_owned());
    }
    let mut end = max_chars;
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!("{}\n... [truncated to {} bytes]", &out[..end], end))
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
    if tracked_dirty(repo)? {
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
        if tracked_dirty(repo)? {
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
    fn diff_budget_bounds_reads_before_a_newline() {
        let header = b"diff --git a/test.txt b/test.txt\n+++ b/test.txt\n@@ -0,0 +1 @@\n+";
        let padding = io::repeat(b' ').take(512 * 1024 * 1024);
        let mut reader = io::BufReader::with_capacity(4096, header.as_slice().chain(padding));
        let budget = 32 * 1024;
        let mut done = HashSet::new();
        assert!(read_diff(&mut reader, budget, Some(&mut done), |_, _, _| {
            panic!("a partial line must never reach the callback")
        })
        .unwrap());
        assert!(512 * 1024 * 1024 - reader.get_ref().get_ref().1.limit() <= budget as u64 + 4096);
        assert!(done.is_empty());
    }

    #[test]
    fn diff_retains_quoted_paths_and_plus_prefixed_content_at_exact_budget() {
        let diff = b"diff --git a/a b/a\n+++ \"b/f\\t\\303\\251\"\n@@ -0,0 +5,2 @@\n+++ literal data\n+last line\n";
        let mut found = Vec::new();
        let mut done = HashSet::new();
        assert!(!read_diff(
            &mut diff.as_slice(),
            diff.len(),
            Some(&mut done),
            |file, line, text| {
                found.push((file.to_owned(), line, text.to_owned()));
            }
        )
        .unwrap());
        assert_eq!(
            found,
            vec![
                ("f\té".into(), 5, "++ literal data".into()),
                ("f\té".into(), 6, "last line".into())
            ]
        );
        assert_eq!(done, HashSet::from(["f\té".into()]));
    }

    #[test]
    fn cat_file_requires_complete_framing_and_bounds_the_header() {
        let oid = "a".repeat(40);
        let reqs = [("one", 2, true), ("two", 2, false), ("three", 2, false)];
        let batch = format!("{oid} blob 4\n1234\n{oid} blob 3\nxyz\nthree missing\n");
        let mut seen = Vec::new();
        read_batch_objects(
            &mut batch.as_bytes(),
            &reqs,
            vec![0, 1, 2],
            &mut |idx, _, _, data| {
                seen.push((idx, data.to_vec()));
            },
        )
        .unwrap();
        assert_eq!(seen, vec![(0, b"12".to_vec())]);
        for bad in [format!("{oid} blob 4\n123"), format!("{oid} blob 4\n1234!")] {
            assert!(
                read_batch_objects(&mut bad.as_bytes(), &reqs, vec![0], &mut |_, _, _, _| {
                    panic!("incomplete object reached the callback")
                })
                .is_err()
            );
        }
        let header = vec![b'x'; 2048];
        let mut input = header.as_slice();
        assert!(read_batch_objects(&mut input, &reqs, vec![0], &mut |_, _, _, _| {}).is_err());
        assert_eq!(header.len() - input.len(), "one".len() + 128);
    }

    #[test]
    fn fast_refs_support_relative_gitdirs_and_sha256_and_defer_complex_config() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let worktree = tmp.path().join("private");
        let common = tmp.path().join("shared");
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&worktree).unwrap();
        fs::create_dir_all(common.join("refs/remotes/origin")).unwrap();
        fs::create_dir_all(common.join("refs/heads")).unwrap();
        fs::write(repo.join(".git"), "gitdir: ../private\n").unwrap();
        fs::write(worktree.join("commondir"), "../shared\n").unwrap();
        let oid = "AB".repeat(32);
        fs::write(worktree.join("HEAD"), &oid).unwrap();
        fs::write(common.join("refs/remotes/origin/main"), &oid).unwrap();
        let detached = resolve_fast_repo_refs(&repo).unwrap();
        assert_eq!(detached.branch, None);
        assert_eq!(detached.upstream_ref, "origin/main");
        assert_eq!(detached.upstream_sha, oid.to_ascii_lowercase());
        assert_eq!(detached.head_sha, detached.upstream_sha);

        fs::write(worktree.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(common.join("refs/heads/main"), &oid).unwrap();
        let config = "[remote \"origin\"]\nfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\nremote = \"origin\"\nmerge = \"refs/heads/main\"\n";
        fs::write(common.join("config"), config).unwrap();
        assert_eq!(
            resolve_fast_repo_refs(&repo).unwrap().branch.as_deref(),
            Some("main")
        );
        let multi = config.replace("refs/heads/main", "refs/heads/\\\nmain");
        fs::write(common.join("config"), multi).unwrap();
        assert!(resolve_fast_repo_refs(&repo).is_none());
    }

    #[test]
    fn remote_suffix_handles_multibyte_names() {
        assert_eq!(
            parse_remote_url("https://example.test/team/项目名")
                .repo
                .as_deref(),
            Some("项目名")
        );
        assert_eq!(
            parse_remote_url("https://example.test/team/проект.GIT")
                .repo
                .as_deref(),
            Some("проект")
        );
    }

    #[test]
    fn quoted_config_whitespace_stays_significant() {
        assert_eq!(
            unescape_git_config_val(r#"  " path " # comment"#).as_deref(),
            Some(" path ")
        );
        assert_eq!(
            unescape_git_config_val(r#"foo\t "bar""#).as_deref(),
            Some("foo\t bar")
        );
        assert_eq!(unescape_git_config_val(r#""unterminated"#), None);
    }

    #[test]
    fn discovery_handles_overlapping_roots_and_nested_links() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().join("outer");
        let repo = outer.join("repo");
        fs::create_dir_all(&repo).unwrap();
        run_git_stdout(&repo, &["init"], true).unwrap();
        let loop_path = outer.join("cycle");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outer, &loop_path).unwrap();
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_dir(&outer, &loop_path);
        let roots = [outer, repo.clone(), repo.join("..").join("repo")];
        let found = discover_repos(&roots, &Config::default(), true);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].path.canonicalize().unwrap(),
            repo.canonicalize().unwrap()
        );
    }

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
