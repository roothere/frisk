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
    let filter_low = repo_filter.map(|s| s.trim().to_lowercase());
    let mut undone_repos: std::collections::HashSet<String> = std::collections::HashSet::new();

    for entry in entries.iter().rev() {
        let key = entry.repo_path.to_lowercase();
        if let Some(ref f) = filter_low {
            if entry.repo_name.to_lowercase() != *f && !key.contains(f) {
                continue;
            }
        }
        match entry.action {
            LedgerAction::Undo => {
                undone_repos.insert(key);
            }
            LedgerAction::Pull => {
                if !undone_repos.contains(&key) {
                    return Some(entry.clone());
                }
            }
        }
    }
    None
}
