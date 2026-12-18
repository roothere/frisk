use crate::scanner::Severity;
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AiConfig {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    pub code: String,
    pub severity: String, // "red" | "yellow" | "info"
    pub pattern: String,
    pub title: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub path_glob: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CustomRulesFile {
    #[serde(default)]
    pub rules: Vec<CustomRuleSpec>,
}

#[derive(Debug, Clone)]
pub struct CompiledCustomRule {
    pub code: String,
    pub severity: Severity,
    pub regex: Regex,
    pub title: String,
    pub detail: String,
    pub path_substr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub roots: Vec<PathBuf>,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub own_owners: Vec<String>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_cooldown_hours")]
    pub cooldown_hours: u64,
    #[serde(default = "default_jobs")]
    pub jobs: usize,
    #[serde(default)]
    pub external_scanners: bool,
    #[serde(default = "default_check_github_meta")]
    pub check_github_meta: bool,
    #[serde(default)]
    pub ai: AiConfig,
}

fn default_max_depth() -> usize {
    3
}

fn default_cooldown_hours() -> u64 {
    72
}

fn default_jobs() -> usize {
    12
}

fn default_check_github_meta() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            max_depth: default_max_depth(),
            own_owners: Vec::new(),
            include: Vec::new(),
            exclude: Vec::new(),
            cooldown_hours: default_cooldown_hours(),
            jobs: default_jobs(),
            external_scanners: false,
            check_github_meta: default_check_github_meta(),
            ai: AiConfig::default(),
        }
    }
}

pub fn config_dir() -> Result<PathBuf> {
    if let Ok(override_dir) = std::env::var("FRISK_DATA_DIR") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    let base = dirs::config_dir()
        .or_else(dirs::home_dir)
        .context("could not resolve user config directory")?;
    Ok(base.join("frisk"))
}

pub fn config_path() -> Result<PathBuf> {
    if let Ok(override_cfg) = std::env::var("FRISK_CONFIG") {
        if !override_cfg.trim().is_empty() {
            return Ok(PathBuf::from(override_cfg));
        }
    }
    Ok(config_dir()?.join("config.toml"))
}

pub fn rules_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("rules.toml"))
}

pub fn ledger_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("history.jsonl"))
}

pub fn load_config(path: Option<&Path>) -> Result<(Config, PathBuf, bool)> {
    let p = match path {
        Some(explicit) => explicit.to_path_buf(),
        None => config_path()?,
    };
    if !p.exists() {
        return Ok((Config::default(), p, false));
    }
    let raw = fs::read_to_string(&p)
        .with_context(|| format!("failed to read config {}", p.display()))?;
    let cfg: Config = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML config {}", p.display()))?;
    Ok((cfg, p, true))
}

pub fn save_config(cfg: &Config, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let header = "# frisk configuration\n# Docs: https://github.com/roothere/frisk\n\n";
    let body = toml::to_string_pretty(cfg).context("failed to serialize config")?;
    fs::write(path, format!("{header}{body}"))
        .with_context(|| format!("failed to write config {}", path.display()))?;
    Ok(())
}

type CachedRulesEntry = (PathBuf, Option<SystemTime>, Arc<Vec<CompiledCustomRule>>);

/// Loads optional private local detection rules from `~/.config/frisk/rules.toml`
/// with an mtime- and path-keyed in-memory cache so parallel repo scans compile regexes ONCE.
pub fn load_custom_rules_cached() -> Arc<Vec<CompiledCustomRule>> {
    static CACHE: OnceLock<Mutex<Option<CachedRulesEntry>>> = OnceLock::new();
    let Ok(p) = rules_path() else {
        return Arc::new(Vec::new());
    };
    let mtime = fs::metadata(&p).ok().and_then(|m| m.modified().ok());

    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ref cached_path, cached_mtime, ref rules)) = *guard {
            if *cached_path == p && cached_mtime == mtime {
                return Arc::clone(rules);
            }
        }
    }

    let compiled = Arc::new(compile_custom_rules(&p));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((p, mtime, Arc::clone(&compiled)));
    }
    compiled
}

/// Loads optional private local detection rules from `~/.config/frisk/rules.toml`.
/// Invalid regexes are skipped safely so a typo never crashes an agent hook.
pub fn load_custom_rules() -> Vec<CompiledCustomRule> {
    (*load_custom_rules_cached()).clone()
}

fn compile_custom_rules(p: &Path) -> Vec<CompiledCustomRule> {
    if !p.exists() {
        return Vec::new();
    }
    let raw = match fs::read_to_string(p) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("frisk warning: failed to read {}: {e}", p.display());
            return Vec::new();
        }
    };
    let parsed = match toml::from_str::<CustomRulesFile>(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("frisk warning: failed to parse {}: {e}", p.display());
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for spec in parsed.rules {
        match Regex::new(&spec.pattern) {
            Ok(re) => out.push(CompiledCustomRule {
                code: spec.code,
                severity: if spec.severity.eq_ignore_ascii_case("red") {
                    Severity::Red
                } else if spec.severity.eq_ignore_ascii_case("info") {
                    Severity::Info
                } else {
                    Severity::Yellow
                },
                regex: re,
                title: spec.title,
                detail: if spec.detail.is_empty() {
                    "Matched custom private rule in rules.toml".into()
                } else {
                    spec.detail
                },
                path_substr: spec.path_glob.map(|s| s.to_lowercase()),
            }),
            Err(e) => {
                eprintln!(
                    "frisk warning: invalid regex in {} for rule `{}`: {e}",
                    p.display(),
                    spec.code
                );
            }
        }
    }
    out
}

/// Auto-detects the current user's own GitHub/Git handles so personal/private
/// repositories are skipped by default unless explicitly opted in via `include`.
pub fn detect_own_owners() -> Vec<String> {
    let mut owners = BTreeSet::new();

    if let Ok(out) = Command::new("git")
        .args(["config", "--global", "github.user"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
            if !s.is_empty() {
                owners.insert(s);
            }
        }
    }

    if let Ok(out) = Command::new("gh")
        .args(["api", "user", "--jq", ".login"])
        .env("GH_PROMPT_DISABLED", "1")
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
            if !s.is_empty() && !s.contains(' ') && s.len() <= 64 {
                owners.insert(s);
            }
        }
    }

    owners.into_iter().collect()
}
