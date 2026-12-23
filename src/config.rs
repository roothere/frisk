use crate::scanner::{Finding, Severity};
use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub allow_codes: Vec<String>,
    pub ignore_paths: Vec<String>,
    /// Extra vendor domains whose HTTPS `curl|sh` install lines are treated as YELLOW
    /// warnings instead of RED droppers (built-in vendor domains always apply).
    pub trusted_installer_domains: Vec<String>,
    /// Locally reviewed MCP endpoint hosts (exact or subdomain) whose remote-server
    /// finding is skipped by `frisk mcp audit`.
    pub trusted_mcp_hosts: Vec<String>,
    /// Locally reviewed MCP server names whose remote/unpinned-runner findings are skipped.
    pub trusted_mcp_servers: Vec<String>,
}

impl Policy {
    fn is_empty(&self) -> bool {
        self.allow_codes.is_empty()
            && self.ignore_paths.is_empty()
            && self.trusted_installer_domains.is_empty()
            && self.trusted_mcp_hosts.is_empty()
            && self.trusted_mcp_servers.is_empty()
    }

    /// Reporting-only triage. RED and incomplete scans always remain visible.
    pub fn suppression(&self, finding: &Finding) -> Option<&'static str> {
        if finding.severity == Severity::Red
            || matches!(
                finding.code.as_str(),
                "PARTIAL_SCAN_TRUNCATED" | "DIFF_TRUNCATED"
            )
        {
            return None;
        }
        if self.allow_codes.iter().any(|code| code == &finding.code) {
            return Some("Local policy allow_codes matched the rule ID");
        }
        if let Some(path) = &finding.file {
            let path = path.replace('\\', "/");
            if self.ignore_paths.iter().any(|pattern| {
                !pattern.trim().is_empty() && path.contains(&pattern.replace('\\', "/"))
            }) {
                return Some("Local policy ignore_paths matched the repository-relative path");
            }
        }
        None
    }
}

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
    #[serde(default, skip_serializing_if = "Policy::is_empty")]
    pub policy: Policy,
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
            policy: Policy::default(),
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

pub fn skills_ledger_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("skills-ledger.json"))
}

pub fn config_ledger_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("config-ledger.json"))
}

pub fn mcp_ledger_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("mcp-ledger.json"))
}

pub fn load_config(path: Option<&Path>) -> Result<(Config, PathBuf, bool)> {
    let p = match path {
        Some(explicit) => explicit.to_path_buf(),
        None => config_path()?,
    };
    let raw = match fs::read_to_string(&p) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Config::default(), p, false));
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read config {}", p.display()))
        }
    };
    let cfg: Config = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML config {}", p.display()))?;
    if !cfg.policy.is_empty() {
        let is_in_repo = |path: &Path| {
            path.ancestors().skip(1).any(|dir| {
                dir.join(".git").symlink_metadata().is_ok()
                    || (dir.join("HEAD").is_file() && dir.join("objects").is_dir())
            })
        };
        let resolved = p
            .canonicalize()
            .context("failed to resolve policy config path")?;
        let configured = std::path::absolute(&p)?;
        anyhow::ensure!(
            !is_in_repo(&resolved) && !is_in_repo(&configured),
            "[policy] must be loaded from a config outside Git repositories"
        );
    }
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

/// Loads optional extra trusted installer domains from local `[policy]` config
/// with an mtime-keyed cache so scanner loops never re-read disk.
pub fn trusted_installer_domains_cached() -> Arc<Vec<String>> {
    type DomainCacheEntry = (PathBuf, Option<SystemTime>, Arc<Vec<String>>);
    static CACHE: OnceLock<Mutex<Option<DomainCacheEntry>>> = OnceLock::new();
    let Ok(p) = config_path() else {
        return Arc::new(Vec::new());
    };
    let mtime = fs::metadata(&p).ok().and_then(|m| m.modified().ok());
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ref cached_path, cached_mtime, ref domains)) = *guard {
            if *cached_path == p && cached_mtime == mtime {
                return Arc::clone(domains);
            }
        }
    }
    let domains: Vec<String> = fs::read_to_string(&p)
        .ok()
        .and_then(|raw| {
            toml::from_str::<Config>(raw.trim_start_matches('\u{feff}')).ok()
        })
        .map(|cfg| {
            cfg.policy
                .trusted_installer_domains
                .into_iter()
                .map(|d| {
                    d.trim()
                        .trim_start_matches('.')
                        .trim_end_matches('/')
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .filter(|d| !d.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let domains = Arc::new(domains);
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((p, mtime, Arc::clone(&domains)));
    }
    domains
}

pub fn mcp_trust_policy() -> (Vec<String>, Vec<String>) {
    let Ok(p) = config_path() else {
        return (Vec::new(), Vec::new());
    };
    let Ok(raw) = fs::read_to_string(&p) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(cfg) = toml::from_str::<Config>(raw.trim_start_matches('\u{feff}')) else {
        return (Vec::new(), Vec::new());
    };
    let normalize = |value: &str, strip_www: bool| {
        let mut v = value
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if strip_www {
            if let Some(rest) = v.strip_prefix("www.") {
                v = rest.to_string();
            }
        }
        v
    };
    let hosts = cfg
        .policy
        .trusted_mcp_hosts
        .iter()
        .map(|h| normalize(h, false))
        .filter(|h| !h.is_empty())
        .collect();
    let servers = cfg
        .policy
        .trusted_mcp_servers
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (hosts, servers)
}

/// Loads optional private local detection rules from `~/.config/frisk/rules.toml`.
/// Invalid regexes are skipped safely so a typo never crashes an agent hook.
pub fn load_custom_rules() -> Vec<CompiledCustomRule> {
    (*load_custom_rules_cached()).clone()
}

fn compile_custom_rules(p: &Path) -> Vec<CompiledCustomRule> {
    let parsed = match read_custom_rules(p) {
        Ok(Some(rules)) => rules,
        Ok(None) => return Vec::new(),
        Err(e) => {
            eprintln!("frisk warning: {e:#}");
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

pub fn read_custom_rules(path: &Path) -> Result<Option<CustomRulesFile>> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            Ok(Some(toml::from_str(&raw).with_context(|| {
                format!("failed to parse {}", path.display())
            })?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
    }
}

#[derive(Serialize)]
pub struct DoctorReport {
    pub version: &'static str,
    pub ready: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: &'static str,
    #[serde(flatten)]
    pub details: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<&'static str>,
}

impl DoctorCheck {
    fn new(name: &'static str, status: &'static str, details: Value) -> Self {
        Self {
            name,
            status,
            details,
            hint: None,
        }
    }

    fn hint(mut self, hint: &'static str) -> Self {
        self.hint = Some(hint);
        self
    }
}

pub fn doctor(
    config_override: Option<&Path>,
    roots_override: &[PathBuf],
    online: bool,
) -> DoctorReport {
    let git_path = find_binary("git");
    let git_version = git_path.as_ref().and_then(|path| {
        let out = Command::new(path).arg("--version").output().ok()?;
        let version = String::from_utf8_lossy(&out.stdout);
        (out.status.success() && version.starts_with("git version "))
            .then(|| crate::scanner::sanitize_for_agent(&version, 120))
    });
    let mut git = DoctorCheck::new(
        "git",
        if git_version.is_some() {
            "ok"
        } else {
            "unavailable"
        },
        json!({"path": git_path.as_deref().map(display_path), "version": git_version}),
    );
    if git.status != "ok" {
        git = git.hint("Install Git and put its bin directory on PATH.");
    }

    let config_path = config_override
        .map(Path::to_path_buf)
        .map_or_else(config_path, Ok);
    let config = match config_path
        .as_ref()
        .ok()
        .and_then(|path| load_config(Some(path)).ok())
    {
        Some((cfg, path, exists)) => {
            let roots = if roots_override.is_empty() {
                &cfg.roots
            } else {
                roots_override
            };
            let missing: Vec<_> = roots
                .iter()
                .filter(|path| !path.is_dir())
                .map(|p| display_path(p))
                .collect();
            let status = if !exists {
                "missing"
            } else if missing.is_empty() {
                "ok"
            } else {
                "warning"
            };
            let mut check = DoctorCheck::new(
                "config",
                status,
                json!({
                    "path": display_path(&path), "valid": true,
                    "roots": roots.iter().map(|p| display_path(p)).collect::<Vec<_>>(),
                    "missing_roots": missing,
                    "own_owners": cfg.own_owners.iter().map(|s| crate::scanner::sanitize_for_agent(s, 100)).collect::<Vec<_>>(),
                    "cooldown_hours": cfg.cooldown_hours, "external_scanners": cfg.external_scanners,
                }),
            );
            if !exists {
                check = check.hint("Run frisk init --root <workspace> to save your defaults.");
            } else if !missing.is_empty() {
                check = check.hint("Update roots to point to existing workspace directories.");
            }
            check
        }
        None => DoctorCheck::new(
            "config",
            "invalid",
            json!({
                "path": config_path.as_deref().ok().map(display_path), "valid": false,
            }),
        )
        .hint("Fix the TOML or select a readable, local config with --config."),
    };

    let rules_path = rules_path();
    let rule_count = rules_path
        .as_ref()
        .ok()
        .and_then(|path| match read_custom_rules(path) {
            Ok(Some(file)) => {
                let valid = file
                    .rules
                    .iter()
                    .filter(|rule| Regex::new(&rule.pattern).is_ok())
                    .count();
                Some((true, valid, file.rules.len() - valid))
            }
            Ok(None) => Some((false, 0, 0)),
            Err(_) => None,
        });
    let (found, valid, invalid) = rule_count.unwrap_or_default();
    let rules_status = match rule_count {
        None | Some((_, _, 1..)) => "invalid",
        Some((true, _, _)) => "ok",
        Some((false, _, _)) => "missing",
    };
    let mut rules = DoctorCheck::new(
        "rules",
        rules_status,
        json!({
            "path": rules_path.as_deref().ok().map(display_path),
            "present": found || rules_path.as_ref().is_ok_and(|p| p.exists()),
            "custom_rule_count": valid, "invalid_rule_count": invalid,
        }),
    );
    if rules_status == "invalid" {
        rules = rules.hint("Check rules.toml syntax and regular expressions.");
    }

    let ready = git.status == "ok" && config.status != "invalid" && rules.status != "invalid";
    let mut checks = vec![git, config, rules];
    for (name, hint) in [
        (
            "zizmor",
            "Install zizmor and add it to PATH to enable workflow audits.",
        ),
        (
            "osv-scanner",
            "Install osv-scanner and add it to PATH for CLI-based dependency scans.",
        ),
    ] {
        let path = find_binary(name);
        // External scanners can also be installed as Windows command shims.
        #[cfg(windows)]
        let path = path.or_else(|| find_on_path(&format!("{name}.cmd")));
        let mut check = DoctorCheck::new(
            name,
            if path.is_some() { "ok" } else { "missing" },
            json!({"path": path.as_deref().map(display_path)}),
        );
        if path.is_none() {
            check = check.hint(hint);
        }
        checks.push(check);
    }
    let home = dirs::home_dir();
    let frisk_on_path = find_binary("frisk").is_some();
    for hook in HOOKS {
        checks.push(check_hook(home.as_deref(), &hook, frisk_on_path));
    }
    let skill_summary = crate::skills::installed_summary();
    let skills_status = if skill_summary.tampered > 0 {
        "warning"
    } else {
        "ok"
    };
    let mut skills_check = DoctorCheck::new(
        "skills",
        skills_status,
        json!({
            "installed": skill_summary.installed,
            "tampered": skill_summary.tampered,
            "unverified": skill_summary.unverified,
        }),
    );
    if skill_summary.tampered > 0 {
        skills_check = skills_check.hint(
            "Run `frisk skills verify` and remove or restore modified/missing skills.",
        );
    } else if skill_summary.unverified > 0 {
        skills_check = skills_check.hint(
            "Audit (`frisk skills audit --installed`) and lock approved skills (`frisk skills lock --installed`).",
        );
    }
    checks.push(skills_check);
    if online {
        checks.extend(online_checks());
    }

    DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        ready,
        checks,
    }
}

fn display_path(path: &Path) -> String {
    crate::scanner::sanitize_for_agent(&path.to_string_lossy(), 1_000)
}

fn find_binary(name: &str) -> Option<PathBuf> {
    find_on_path(&format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn find_on_path(filename: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| {
            let candidate = dir.join(filename);
            let metadata = candidate.metadata().ok()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o111 == 0 {
                    return None;
                }
            }
            metadata.is_file().then_some(candidate)
        })
}

struct AgentHook {
    name: &'static str,
    file: &'static str,
    event: &'static str,
    matcher: Option<&'static str>,
    install_hint: &'static str,
}

const HOOKS: [AgentHook; 3] = [
    AgentHook {
        name: "claude",
        file: ".claude/settings.json",
        event: "PreToolUse",
        matcher: Some("Bash"),
        install_hint: "Run frisk install-hooks --claude.",
    },
    AgentHook {
        name: "gemini",
        file: ".gemini/settings.json",
        event: "BeforeTool",
        matcher: Some("run_shell_command"),
        install_hint: "Run frisk install-hooks --gemini.",
    },
    AgentHook {
        name: "cursor",
        file: ".cursor/hooks.json",
        event: "beforeShellExecution",
        matcher: None,
        install_hint: "Run frisk install-hooks --cursor.",
    },
];

fn parse_frisk_hook_command<'a>(command: &'a str, expected_harness: &str) -> Option<Option<&'a str>> {
    let trimmed = command.trim();
    let (bin, rest) = if let Some(quote) = trimmed.chars().next().filter(|c| matches!(c, '"' | '\''))
    {
        let after_open = &trimmed[quote.len_utf8()..];
        let close = after_open.find(quote)?;
        let bin = &after_open[..close];
        let rest = &after_open[close + quote.len_utf8()..];
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        (bin, rest)
    } else {
        match trimmed.find(char::is_whitespace) {
            Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
            None => (trimmed, ""),
        }
    };

    let bin_name = bin.rsplit(['/', '\\']).next().unwrap_or(bin);
    if !(bin_name.eq_ignore_ascii_case("frisk") || bin_name.eq_ignore_ascii_case("frisk.exe")) {
        return None;
    }

    let mut args = rest.split_whitespace();
    if args.next() != Some("hook") {
        return None;
    }

    let mut seen_harness = false;
    while let Some(arg) = args.next() {
        match arg {
            "--strict" | "--no-github-meta" => {}
            "--harness" => {
                if seen_harness {
                    return None;
                }
                let harness = args.next()?;
                if harness != expected_harness && harness != "auto" {
                    return None;
                }
                seen_harness = true;
            }
            _ if arg.starts_with("--harness=") => {
                if seen_harness {
                    return None;
                }
                let harness = &arg["--harness=".len()..];
                if harness != expected_harness && harness != "auto" {
                    return None;
                }
                seen_harness = true;
            }
            _ => return None,
        }
    }

    let explicit_path = (bin.contains('/') || bin.contains('\\')).then_some(bin);
    Some(explicit_path)
}

fn check_hook(home: Option<&Path>, hook: &AgentHook, frisk_on_path: bool) -> DoctorCheck {
    let path = home.map(|home| home.join(hook.file));
    let details = json!({"path": path.as_deref().map(display_path), "event": hook.event});
    let Some(path) = path else {
        return DoctorCheck::new(hook.name, "unavailable", details)
            .hint("Set a valid user home directory.");
    };
    let invalid = || {
        DoctorCheck::new(hook.name, "invalid", details.clone())
            .hint("Fix the hook settings JSON and check that the hook is enabled.")
    };
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return DoctorCheck::new(hook.name, "missing", details).hint(hook.install_hint);
        }
        Err(_) => return invalid(),
    };
    let Ok(settings) = serde_json::from_str::<Value>(content.trim_start_matches('\u{feff}')) else {
        return invalid();
    };
    if !settings.is_object()
        || settings["disableAllHooks"] == true
        || settings["tools"]["enableHooks"] == false
    {
        return invalid();
    }
    if (!settings["hooks"].is_null() && !settings["hooks"].is_object())
        || (!settings["hooks"][hook.event].is_null() && !settings["hooks"][hook.event].is_array())
    {
        return invalid();
    }
    let mut registered = false;
    let mut binary_ready = false;
    let mut inspect_item = |item: &Value| {
        if item["enabled"] == false {
            return;
        }
        let Some(command) = item["command"].as_str() else {
            return;
        };
        if let Some(explicit_path) = parse_frisk_hook_command(command, hook.name) {
            registered = true;
            let resolved = explicit_path.map_or(frisk_on_path, |p| Path::new(p).is_file());
            if resolved {
                binary_ready = true;
            }
        }
    };
    for entry in settings["hooks"][hook.event].as_array().into_iter().flatten() {
        let Some(matcher) = hook.matcher else {
            inspect_item(entry);
            continue;
        };
        let actual = &entry["matcher"];
        let matcher_ok = actual.is_null()
            || actual.as_str().is_some_and(|s| {
                s.is_empty() || s == "*" || s.split('|').any(|part| part.trim() == matcher)
            });
        if matcher_ok {
            for item in entry["hooks"].as_array().into_iter().flatten() {
                if item["type"] == "command" {
                    inspect_item(item);
                }
            }
        }
    }
    if !registered {
        return DoctorCheck::new(hook.name, "missing", details).hint(hook.install_hint);
    }
    if !binary_ready {
        return DoctorCheck::new(hook.name, "unavailable", details)
            .hint("Add frisk to PATH for this agent.");
    }
    DoctorCheck::new(hook.name, "ok", details)
}

fn online_checks() -> [DoctorCheck; 2] {
    let client = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(2))
        .build();
    std::thread::scope(|scope| {
        let github = scope.spawn(|| {
            let remaining = client
                .get("https://api.github.com/rate_limit")
                .set("User-Agent", concat!("frisk/", env!("CARGO_PKG_VERSION")))
                .call()
                .ok()
                .and_then(|res| res.into_json::<Value>().ok())
                .and_then(|body| body["resources"]["core"]["remaining"].as_u64());
            let details = json!({"remaining": remaining, "authenticated": false});
            match remaining {
                Some(0) => DoctorCheck::new("github_api", "warning", details)
                    .hint("Retry after the unauthenticated GitHub rate limit resets."),
                Some(_) => DoctorCheck::new("github_api", "ok", details),
                None => DoctorCheck::new("github_api", "unavailable", details)
                    .hint("Check connectivity to api.github.com and retry."),
            }
        });
        let osv = if client
            .get("https://api.osv.dev/v1/vulns/OSV-2020-111")
            .call()
            .is_ok()
        {
            DoctorCheck::new("osv_api", "ok", json!({"reachable": true}))
        } else {
            DoctorCheck::new("osv_api", "unavailable", json!({"reachable": false}))
                .hint("Check connectivity to api.osv.dev and retry.")
        };
        [github.join().expect("GitHub probe should not panic"), osv]
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_validates_agent_hook_shape_and_binary_resolution() {
        let home = tempfile::tempdir().unwrap();
        let settings = [
            json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"frisk hook --harness claude --strict"}]}]}}),
            json!({"hooks":{"BeforeTool":[{"matcher":"run_shell_command","hooks":[{"type":"command","command":"frisk hook --harness gemini"}]}]}}),
            json!({"version":1,"hooks":{"beforeShellExecution":[{"command":"frisk hook --harness cursor"}]}}),
        ];
        for (hook, setting) in HOOKS.into_iter().zip(settings) {
            let path = home.path().join(hook.file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, format!("\u{feff}{setting}")).unwrap();
            assert_eq!(check_hook(Some(home.path()), &hook, true).status, "ok");
            assert_eq!(
                check_hook(Some(home.path()), &hook, false).status,
                "unavailable"
            );
            fs::write(
                &path,
                setting.to_string().replace("frisk hook", "echo frisk hook"),
            )
            .unwrap();
            assert_eq!(check_hook(Some(home.path()), &hook, true).status, "missing");
            fs::write(&path, "{").unwrap();
            assert_eq!(check_hook(Some(home.path()), &hook, true).status, "invalid");
        }
        // Claude Code PowerShell-aware matcher (`Bash|PowerShell`) written by `install-hooks --claude`
        let claude_path = home.path().join(HOOKS[0].file);
        fs::write(
            &claude_path,
            json!({"hooks":{"PreToolUse":[{"matcher":"Bash|PowerShell","hooks":[{"type":"command","command":"frisk hook --harness claude"}]}]}}).to_string(),
        )
        .unwrap();
        assert_eq!(check_hook(Some(home.path()), &HOOKS[0], true).status, "ok");
        // Default auto-harness invocation (`frisk hook`) and `--harness=<name>` syntax
        for cmd in [
            "frisk hook",
            "frisk hook --strict",
            "frisk hook --harness=claude",
            "frisk hook --harness auto",
        ] {
            fs::write(
                &claude_path,
                json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":cmd}]}]}}).to_string(),
            )
            .unwrap();
            assert_eq!(
                check_hook(Some(home.path()), &HOOKS[0], true).status,
                "ok",
                "expected ok for command `{cmd}`"
            );
        }
        // Mismatched harness flag is rejected
        fs::write(
            &claude_path,
            json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"frisk hook --harness gemini"}]}]}}).to_string(),
        )
        .unwrap();
        assert_eq!(
            check_hook(Some(home.path()), &HOOKS[0], true).status,
            "missing"
        );
        // Explicit path to frisk binary resolves even when PATH does not contain frisk
        let fake_bin = home.path().join("bin").join("frisk.exe");
        fs::create_dir_all(fake_bin.parent().unwrap()).unwrap();
        fs::write(&fake_bin, "").unwrap();
        let explicit_cmd = format!("\"{}\" hook", fake_bin.display());
        fs::write(
            &claude_path,
            json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":explicit_cmd}]}]}}).to_string(),
        )
        .unwrap();
        assert_eq!(check_hook(Some(home.path()), &HOOKS[0], false).status, "ok");
        fs::remove_file(&fake_bin).unwrap();
        assert_eq!(
            check_hook(Some(home.path()), &HOOKS[0], false).status,
            "unavailable"
        );
    }

    #[test]
    fn policy_only_matches_non_red_findings_from_complete_scans() {
        let policy = Policy {
            allow_codes: vec!["SIGNAL".into(), "DIFF_TRUNCATED".into()],
            ignore_paths: vec!["fixtures\\shared/".into(), " ".into()],
            ..Policy::default()
        };
        let mut finding = Finding {
            layer: "test".into(),
            code: "SIGNAL".into(),
            severity: Severity::Yellow,
            title: String::new(),
            detail: String::new(),
            file: None,
            line: None,
            snippet: None,
        };
        assert!(policy
            .suppression(&finding)
            .unwrap()
            .contains("allow_codes"));
        assert!(Config::default().policy.suppression(&finding).is_none());
        finding.code = "OTHER".into();
        finding.file = Some("src/fixtures/shared/example.txt".into());
        assert!(policy
            .suppression(&finding)
            .unwrap()
            .contains("ignore_paths"));
        finding.severity = Severity::Red;
        assert!(policy.suppression(&finding).is_none());
        finding.severity = Severity::Yellow;
        finding.code = "DIFF_TRUNCATED".into();
        assert!(policy.suppression(&finding).is_none());
        finding.code = "OTHER".into();
        finding.file = Some("another.rs".into());
        assert!(policy.suppression(&finding).is_none());
    }
}
