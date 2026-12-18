use crate::config;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open ledger {}", path.display()))?;
    let line = serde_json::to_string(entry)?;
    writeln!(file, "{line}")?;
    Ok(())
}

pub fn read_entries() -> Result<Vec<LedgerEntry>> {
    let path = config::ledger_path()?;
    read_entries_from(&path)
}

pub fn read_entries_from(path: &Path) -> Result<Vec<LedgerEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read ledger {}", path.display()))?;
    let mut entries = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(e) = serde_json::from_str::<LedgerEntry>(line) {
            entries.push(e);
        }
    }
    Ok(entries)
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
        let mut undo_balance: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        for entry in entries.iter().rev() {
            let key = entry.repo_path.to_lowercase();
            if let Some(ref f) = filter_low {
                let name_low = entry.repo_name.to_lowercase();
                let matched = if exact_only {
                    name_low == *f
                } else {
                    name_low == *f || name_low.contains(f) || key.contains(f)
                };
                if !matched {
                    continue;
                }
            }
            match entry.action {
                LedgerAction::Undo => {
                    *undo_balance.entry(key).or_insert(0) += 1;
                }
                LedgerAction::Pull => {
                    if let Some(bal) = undo_balance.get_mut(&key) {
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
