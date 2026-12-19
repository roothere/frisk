use crate::{config, file_lock::open_locked, git};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LedgerAction {
    Pull,
    Undo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub timestamp: DateTime<Utc>,
    pub action: LedgerAction,
    pub repo_name: String,
    pub repo_path: String,
    pub branch: Option<String>,
    pub upstream_ref: Option<String>,
    pub before_sha: String,
    pub after_sha: String,
    pub risk: String,
}

pub fn append_entry(entry: &LedgerEntry) -> Result<()> {
    let path = config::ledger_path()?;
    append_entry_to(&path, entry)
}

pub fn append_entry_to(path: &Path, entry: &LedgerEntry) -> Result<()> {
    let mut file = open_for_write(path)?;
    let record = prepare_append(&mut file, entry)?;
    file.write_all(&record)?;
    Ok(())
}

pub fn read_entries() -> Result<Vec<LedgerEntry>> {
    read_entries_from(&config::ledger_path()?)
}

pub fn read_entries_from(path: &Path) -> Result<Vec<LedgerEntry>> {
    match open_locked(path, false) {
        Ok(mut file) => read_locked_entries(&mut file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("failed to open ledger {}", path.display())),
    }
}

/// Apply a pull while holding the same lock used to select and record an undo.
pub fn apply_pull(entry: &LedgerEntry) -> Result<()> {
    let mut file = open_for_write(&config::ledger_path()?)?;
    let record = prepare_append(&mut file, entry)?;
    let repo = Path::new(&entry.repo_path);
    let status = ensure_branch(repo, entry.branch.as_deref())?;
    if status.head_sha.as_deref() != Some(&entry.before_sha) {
        return Err(anyhow!("HEAD changed since the audit; rerun the pull"));
    }
    git::safe_ff_merge(repo, &entry.after_sha)?;
    file.write_all(&record)
        .context("pull applied but could not record it in the ledger")
}

pub fn apply_undo(repo_filter: Option<&str>, force: bool) -> Result<LedgerEntry> {
    let mut file = open_for_write(&config::ledger_path()?)?;
    let entries = read_locked_entries(&mut file)?;
    let target = find_undo_candidate(&entries, repo_filter)
        .context("no eligible pull entry found in ledger to undo")?;
    let repo = Path::new(&target.repo_path);
    if !force {
        ensure_branch(repo, target.branch.as_deref())?;
    }
    let entry = LedgerEntry {
        timestamp: Utc::now(),
        action: LedgerAction::Undo,
        repo_name: target.repo_name.clone(),
        repo_path: target.repo_path.clone(),
        branch: target.branch.clone(),
        upstream_ref: target.upstream_ref.clone(),
        before_sha: target.after_sha.clone(),
        after_sha: target.before_sha.clone(),
        risk: "undo".into(),
    };
    let record = prepare_append(&mut file, &entry)?;
    git::safe_reset_hard(repo, &target.before_sha, Some(&target.after_sha), force)?;
    file.write_all(&record)
        .context("undo applied but could not record it in the ledger")?;
    Ok(target)
}

fn ensure_branch(repo: &Path, expected: Option<&str>) -> Result<git::RepoStatusFast> {
    let st = git::status_snapshot(repo)?;
    if st.branch.as_deref() != expected {
        return Err(anyhow!(
            "branch mismatch at {}: expected {:?}, found {:?}",
            repo.display(),
            expected,
            st.branch
        ));
    }
    Ok(st)
}

fn open_for_write(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    open_locked(path, true).with_context(|| format!("failed to open ledger {}", path.display()))
}

fn prepare_append(file: &mut File, entry: &LedgerEntry) -> Result<Vec<u8>> {
    let mut record = serde_json::to_vec(entry)?;
    record.push(b'\n');
    if record.len() > MAX_RECORD_BYTES {
        return Err(anyhow!("ledger record exceeds {MAX_RECORD_BYTES} bytes"));
    }
    let len = file.seek(SeekFrom::End(0))?;
    if len != 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        file.read_exact(&mut last)?;
        if last != *b"\n" {
            record.insert(0, b'\n');
        }
    }
    if len.saturating_add(record.len() as u64) > MAX_LEDGER_BYTES {
        return Err(anyhow!("ledger exceeds {MAX_LEDGER_BYTES} bytes"));
    }
    Ok(record)
}

fn read_locked_entries(file: &mut File) -> Result<Vec<LedgerEntry>> {
    let len = file.metadata()?.len();
    if len > MAX_LEDGER_BYTES {
        return Err(anyhow!("ledger exceeds {MAX_LEDGER_BYTES} bytes"));
    }
    let mut reader = BufReader::new(file.take(len));
    let mut entries = Vec::new();
    let mut line = Vec::new();
    let mut skipping = false;
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_RECORD_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(entries);
        }
        if !skipping && n <= MAX_RECORD_BYTES {
            if let Ok(entry) = serde_json::from_slice(&line) {
                entries.push(entry);
            }
        }
        skipping = line.last() != Some(&b'\n');
    }
}

pub fn find_undo_candidate(entries: &[LedgerEntry], repo_filter: Option<&str>) -> Option<LedgerEntry> {
    let filter_low = match repo_filter {
        Some(raw) => {
            let t = raw.trim().to_lowercase();
            if t.is_empty() {
                return None;
            }
            Some(t)
        }
        None => None,
    };

    // Pass 1: if filter is specified, prefer exact case-insensitive repo_name match first;
    // Pass 2: fall back to path/name substring match.
    let modes: &[bool] = if filter_low.is_some() {
        &[true, false]
    } else {
        &[false]
    };

    for &exact_only in modes {
        let mut undo_balance = HashMap::new();

        for entry in entries.iter().rev() {
            if let Some(ref f) = filter_low {
                let name_low = entry.repo_name.to_lowercase();
                let matched = if exact_only {
                    name_low == *f
                } else {
                    name_low == *f
                        || name_low.contains(f)
                        || entry.repo_path.to_lowercase().contains(f)
                };
                if !matched {
                    continue;
                }
            }
            let repo = entry.repo_path.as_str();
            let branch = entry.branch.as_deref();
            let before = entry.before_sha.as_str();
            let after = entry.after_sha.as_str();
            match entry.action {
                LedgerAction::Undo => {
                    *undo_balance
                        .entry((repo, branch, after, before))
                        .or_insert(0) += 1;
                }
                LedgerAction::Pull => {
                    if let Some(bal) = undo_balance.get_mut(&(repo, branch, before, after)) {
                        if *bal > 0 {
                            *bal -= 1;
                            continue;
                        }
                    }
                    return Some(entry.clone());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn mk(action: LedgerAction, name: &str, before: &str, after: &str) -> LedgerEntry {
        LedgerEntry {
            timestamp: Utc::now(),
            action,
            repo_name: name.into(),
            repo_path: format!("/repos/{name}"),
            branch: Some("main".into()),
            upstream_ref: Some("origin/main".into()),
            before_sha: before.into(),
            after_sha: after.into(),
            risk: "green".into(),
        }
    }

    #[test]
    fn concurrent_ledger_appends_recover_after_oversized_and_torn_records() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("history.jsonl");
        let first = mk(LedgerAction::Pull, "first", "a", "b");
        append_entry_to(&path, &first).unwrap();
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&vec![0xff; MAX_RECORD_BYTES * 3]).unwrap();
        file.write_all(b"\n{truncated").unwrap();
        drop(file);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|writer| {
                    let path = &path;
                    scope.spawn(move || {
                        for seq in 0..20 {
                            let name = format!("{writer}-{seq}");
                            append_entry_to(path, &mk(LedgerAction::Pull, &name, "a", "b"))
                                .unwrap();
                        }
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
        let entries = read_entries_from(&path).unwrap();
        assert_eq!(entries.first().unwrap().repo_name, "first");
        assert_eq!(entries.len(), 161);
        assert_eq!(
            entries
                .iter()
                .map(|e| &e.repo_name)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            entries.len()
        );
    }

    #[test]
    fn undo_balance_matches_branch_and_exact_transition() {
        let pull = mk(LedgerAction::Pull, "repo", "a", "b");
        let first_undo = mk(LedgerAction::Undo, "repo", "c", "a");
        let mut other_branch = mk(LedgerAction::Undo, "repo", "b", "a");
        other_branch.branch = Some("other".into());
        let entries = [pull, first_undo, other_branch];
        assert_eq!(find_undo_candidate(&entries, None).unwrap().after_sha, "b");
    }

    #[test]
    fn undo_candidate_rejects_empty_prefers_exact_and_tracks_multi_undo_balance() {
        let entries = vec![
            mk(LedgerAction::Pull, "cli", "aaa", "bbb"),
            mk(LedgerAction::Pull, "cli", "bbb", "ccc"),
            mk(LedgerAction::Pull, "awesome-cli", "111", "222"),
        ];

        // Empty/whitespace filter returns None instead of matching everything
        assert!(find_undo_candidate(&entries, Some("")).is_none());
        assert!(find_undo_candidate(&entries, Some("   ")).is_none());

        // Exact repo_name match beats newer substring match (`cli` beats `awesome-cli`)
        let c = find_undo_candidate(&entries, Some("cli")).unwrap();
        assert_eq!(c.repo_name, "cli");
        assert_eq!(c.after_sha, "ccc");

        // Multi-undo balance: 2 pulls on `cli` -> 1st undo unwinds bbb->ccc, 2nd unwinds aaa->bbb, 3rd is None
        let mut log = vec![
            mk(LedgerAction::Pull, "cli", "aaa", "bbb"),
            mk(LedgerAction::Pull, "cli", "bbb", "ccc"),
        ];
        let u1 = find_undo_candidate(&log, Some("cli")).unwrap();
        assert_eq!((u1.before_sha.as_str(), u1.after_sha.as_str()), ("bbb", "ccc"));
        log.push(mk(LedgerAction::Undo, "cli", "ccc", "bbb"));

        let u2 = find_undo_candidate(&log, Some("cli")).unwrap();
        assert_eq!((u2.before_sha.as_str(), u2.after_sha.as_str()), ("aaa", "bbb"));
        log.push(mk(LedgerAction::Undo, "cli", "bbb", "aaa"));

        assert!(find_undo_candidate(&log, Some("cli")).is_none());
    }
}
