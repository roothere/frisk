use crate::agent_config::{AgentConfigAuditReport, ConfigVerifyReport};
use crate::clone_audit::CloneAuditReport;
use crate::config::{DoctorReport, Policy};
use crate::git::{ChangedFile, DiscoveredRepo, RepoDisposition};
use crate::ledger::{LedgerAction, LedgerEntry};
use crate::mcp_audit::McpAuditReport;
use crate::scanner::{self, Finding, RepoReport, RiskLevel, Severity};
use crate::skills::{SkillsAuditReport, SkillsVerifyReport};
use owo_colors::OwoColorize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

pub fn print_doctor(report: &DoctorReport) {
    println!("frisk {} readiness", report.version);
    for check in &report.checks {
        println!("  {:<12} {}", check.name, check.status);
        if let Some(details) = check.details.as_object() {
            for (key, value) in details.iter().filter(|(_, value)| !value.is_null()) {
                println!("    {key}: {value}");
            }
        }
        if let Some(hint) = check.hint {
            println!("    {hint}");
        }
    }
}

pub fn clone_sarif(report: &CloneAuditReport, policy: &Policy) -> Value {
    let mut sarif = Sarif::default();
    sarif.add_findings(&report.findings, &[], Some(""), policy);
    sarif.finish()
}

pub fn mcp_audit_sarif(report: &McpAuditReport, policy: &Policy) -> Value {
    let mut sarif = Sarif::default();
    for cfg in &report.configs {
        sarif.add_findings(&cfg.findings, &[], Some(""), policy);
    }
    for listing in &report.listings {
        sarif.add_findings(&listing.findings, &[], Some(""), policy);
    }
    sarif.finish()
}

pub fn agent_config_sarif(report: &AgentConfigAuditReport, policy: &Policy) -> Value {
    let mut sarif = Sarif::default();
    for file in &report.files {
        sarif.add_findings(&file.findings, &[], Some(""), policy);
    }
    sarif.finish()
}

pub fn print_mcp_audit(report: &McpAuditReport) {
    println!(
        "{} — {} config file(s), {} saved listing tool(s)",
        "frisk mcp audit".bold(),
        report.total_configs,
        report.total_tools
    );
    for cfg in &report.configs {
        let badge = risk_badge(cfg.risk);
        println!(
            "\n{} {} — {} server(s)",
            badge,
            scanner::sanitize_for_agent(&cfg.path, 160),
            cfg.servers
        );
        for f in cfg.findings.iter().take(12) {
            println!(
                "  - [{:?}] {} — {}",
                f.severity,
                f.code,
                scanner::sanitize_for_agent(&f.title, 140)
            );
        }
    }
    for listing in &report.listings {
        let badge = risk_badge(listing.risk);
        println!(
            "\n{} {} — {} tool(s)",
            badge,
            scanner::sanitize_for_agent(&listing.path, 160),
            listing.tools
        );
        for f in listing.findings.iter().take(12) {
            println!(
                "  - [{:?}] {} — {}",
                f.severity,
                f.code,
                scanner::sanitize_for_agent(&f.title, 140)
            );
        }
    }
    if report.configs.is_empty() && report.listings.is_empty() {
        println!("No MCP configs or listings found. Pass --config <path> or --listings <path>.");
    }
    println!(
        "\nSummary: {} red, {} yellow, {} green — overall {}",
        report.red,
        report.yellow,
        report.green,
        risk_badge(report.risk)
    );
}

pub fn print_agent_config_audit(report: &AgentConfigAuditReport) {
    println!(
        "{} — {} file(s) scanned, {} with findings",
        "frisk config audit".bold(),
        report.total,
        report.files_with_findings
    );
    for file in &report.files {
        if file.findings.is_empty() {
            continue;
        }
        println!(
            "\n{} {} ({})",
            risk_badge(scanner::grade_risk(&file.findings)),
            scanner::sanitize_for_agent(&file.path, 160),
            scanner::sanitize_for_agent(&file.kind, 40)
        );
        for f in file.findings.iter().take(12) {
            println!(
                "  - [{:?}] {} — {}",
                f.severity,
                f.code,
                scanner::sanitize_for_agent(&f.title, 140)
            );
        }
    }
    if report.total == 0 {
        println!("No agent config or instruction files found.");
    }
    println!(
        "\nSummary: {} file(s): {} red, {} yellow, {} green — overall {}",
        report.total,
        report.red,
        report.yellow,
        report.green,
        risk_badge(report.risk)
    );
}

pub fn print_config_verify(report: &ConfigVerifyReport) {
    println!(
        "{} — ledger: {}{}",
        "frisk config verify".bold(),
        scanner::sanitize_for_agent(&report.ledger_path, 160),
        if report.ledger_present { "" } else { " (not created yet)" }
    );
    for item in &report.items {
        println!(
            "  {} {:<11} {}",
            risk_badge(item.risk),
            item.status,
            scanner::sanitize_for_agent(&item.path, 160)
        );
    }
    if report.items.is_empty() {
        println!("  No locked or discovered agent config/instruction files found.");
    }
    println!("  {}", report.recommended_action);
}

fn risk_badge(risk: RiskLevel) -> String {
    match risk {
        RiskLevel::Red | RiskLevel::Error => "RED".red().bold().to_string(),
        RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
        _ => "GREEN".green().bold().to_string(),
    }
}

pub fn skills_sarif(report: &SkillsAuditReport, policy: &Policy) -> Value {
    let mut sarif = Sarif::default();
    for skill in &report.skills {
        let prefix = scanner::sanitize_for_agent(&skill.name, 80);
        sarif.add_findings(
            &skill.findings,
            &[],
            if prefix.is_empty() { None } else { Some(prefix.as_str()) },
            policy,
        );
    }
    sarif.finish()
}

pub fn repos_sarif(reports: &[RepoReport], policy: &Policy) -> Value {
    let mut sarif = Sarif::default();
    let checkout = std::env::current_dir().and_then(std::fs::canonicalize).ok();
    for report in reports {
        let relative = checkout
            .as_deref()
            .and_then(|checkout| Path::new(&report.path).strip_prefix(checkout).ok());
        let prefix = relative
            .and_then(Path::to_str)
            .or_else(|| (reports.len() == 1).then_some(""));
        sarif.add_findings(&report.findings, &report.changed_files, prefix, policy);
        if report.risk == RiskLevel::Error {
            sarif.errors.push(json!({
                "level": "error",
                "message": {"text": format!("frisk could not complete the scan of {}", scanner::sanitize_for_agent(&report.name, 120))}
            }));
        }
    }
    sarif.finish()
}

#[derive(Default)]
struct Sarif {
    rules: BTreeMap<String, Value>,
    results: Vec<Value>,
    errors: Vec<Value>,
    suppressed: Vec<Value>,
}

impl Sarif {
    fn add_findings(
        &mut self,
        findings: &[Finding],
        changed: &[ChangedFile],
        prefix: Option<&str>,
        policy: &Policy,
    ) {
        for finding in findings {
            let level = match finding.severity {
                Severity::Red => "error",
                Severity::Yellow => "warning",
                Severity::Info => "note",
            };
            let mut id = scanner::sanitize_for_agent(&finding.code, 160);
            if id.is_empty() {
                id = "FRISK_FINDING".into();
            }
            let title = scanner::sanitize_for_agent(&finding.title, 300);
            self.rules.entry(id.clone()).or_insert_with(|| json!({
                "id": id, "shortDescription": {"text": id}, "helpUri": "https://github.com/roothere/frisk"
            }));
            let mut result = json!({
                "ruleId": id, "level": level, "message": {"text": if title.is_empty() { &id } else { &title }}
            });
            let file = finding
                .file
                .as_deref()
                .map(|file| sarif_file(file, changed));
            if let Some(uri) = prefix
                .zip(file)
                .and_then(|(prefix, file)| artifact_uri(prefix, file))
            {
                let mut physical = json!({"artifactLocation": {"uri": uri}});
                if let Some(line) = finding.line.filter(|&line| line > 0) {
                    physical["region"] = json!({"startLine": line});
                }
                result["locations"] = json!([{"physicalLocation": physical}]);
            }
            if let Some(justification) = policy.suppression(finding) {
                result["suppressions"] = json!([{
                    "kind": "external", "status": "accepted", "justification": justification
                }]);
                self.suppressed.push(result);
            } else {
                self.results.push(result);
            }
        }
    }

    fn finish(self) -> Value {
        let mut log = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "frisk", "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/roothere/frisk",
                    "rules": self.rules.into_values().collect::<Vec<_>>(),
                }},
                "results": self.results,
                "invocations": [{"executionSuccessful": self.errors.is_empty(), "toolExecutionNotifications": self.errors}]
            }]
        });
        // GitHub processes every result; keep reporting exceptions in the SARIF property bag.
        if !self.suppressed.is_empty() {
            log["runs"][0]["properties"] = json!({"friskPolicySuppressions": self.suppressed});
        }
        log
    }
}

fn sarif_file<'a>(file: &'a str, changed: &[ChangedFile]) -> &'a str {
    // Git appends a tab to some patch headers. Confirm it against the raw, NUL-delimited paths.
    file.strip_suffix('\t')
        .filter(|&path| {
            changed.iter().any(|entry| entry.path == path)
                && !changed.iter().any(|entry| entry.path == file)
        })
        .unwrap_or(file)
}

fn artifact_uri(prefix: &str, file: &str) -> Option<String> {
    #[cfg(windows)]
    let prefix = &prefix.replace('\\', "/");
    // Drop ambiguous or unsafe paths instead of attributing an alert to a different file.
    let path = if prefix.is_empty() {
        file.to_owned()
    } else {
        format!("{prefix}/{file}")
    };
    if path.len() > 4096
        || path != scanner::sanitize_for_agent(&path, 4096)
        || path.contains('\\')
        || file.as_bytes().get(1) == Some(&b':')
        || file.split('/').any(|part| matches!(part, "" | "." | ".."))
        || prefix.split('/').any(|part| matches!(part, "." | ".."))
    {
        return None;
    }
    let mut uri = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    Some(uri)
}

pub fn print_scan_table(repos: &[DiscoveredRepo]) {
    let tracked = repos
        .iter()
        .filter(|r| r.disposition == RepoDisposition::Tracked)
        .count();
    let skipped = repos.len() - tracked;

    println!(
        "{} ({} tracked OSS, {} skipped)\n",
        "Discovered repositories".bold(),
        tracked.to_string().green().bold(),
        skipped.to_string().dimmed()
    );

    println!(
        "{:<24} {:<16} {:<18} {}",
        "REPO".bold(),
        "STATUS".bold(),
        "OWNER".bold(),
        "PATH".bold()
    );
    println!("{}", "-".repeat(86).dimmed());

    for r in repos {
        let owner = r
            .remote
            .as_ref()
            .and_then(|rem| rem.owner.as_deref())
            .unwrap_or("-");
        let status_cell = match &r.disposition {
            RepoDisposition::Tracked => format!("{:<16}", "TRACKED").green().bold().to_string(),
            RepoDisposition::SkippedOwn(_) => format!("{:<16}", "SKIP (own)").dimmed().to_string(),
            RepoDisposition::SkippedNoRemote => {
                format!("{:<16}", "SKIP (local)").dimmed().to_string()
            }
            RepoDisposition::SkippedExcluded => {
                format!("{:<16}", "SKIP (excluded)").dimmed().to_string()
            }
        };
        println!(
            "{:<24} {} {:<18} {}",
            truncate(&r.name, 23),
            status_cell,
            truncate(owner, 17),
            r.path.display()
        );
    }
}

pub fn print_check_table(reports: &[RepoReport], elapsed_ms: u128) {
    let mut green = 0usize;
    let mut yellow = 0usize;
    let mut red = 0usize;
    let mut up_to_date = 0usize;
    let mut errors = 0usize;

    for r in reports {
        match r.risk {
            RiskLevel::Green => green += 1,
            RiskLevel::Yellow => yellow += 1,
            RiskLevel::Red => red += 1,
            RiskLevel::UpToDate => up_to_date += 1,
            RiskLevel::Error => errors += 1,
        }
    }

    println!(
        "{:<24} {:<10} {:<10} {:<8} {}",
        "REPO".bold(),
        "GRADE".bold(),
        "UPDATES".bold(),
        "AGE".bold(),
        "TOP SIGNALS".bold()
    );
    println!("{}", "-".repeat(92).dimmed());

    for r in reports {
        let grade = match r.risk {
            RiskLevel::UpToDate => format!("{:<10}", "CURRENT").dimmed().to_string(),
            RiskLevel::Green => format!("{:<10}", "GREEN").green().bold().to_string(),
            RiskLevel::Yellow => format!("{:<10}", "YELLOW").yellow().bold().to_string(),
            RiskLevel::Red => format!("{:<10}", "RED").red().bold().to_string(),
            RiskLevel::Error => format!("{:<10}", "ERROR").magenta().bold().to_string(),
        };

        let updates = if r.error.is_some() {
            "-".to_string()
        } else if r.behind == 0 && r.ahead == 0 {
            "0".to_string()
        } else if r.ahead > 0 && r.behind > 0 {
            format!("+{} -{}", r.ahead, r.behind)
        } else if r.behind > 0 {
            format!("{} new", r.behind)
        } else {
            format!("+{} ahead", r.ahead)
        };

        let age = r
            .newest_commit_age_hours
            .map(format_age)
            .unwrap_or_else(|| "-".to_string());

        let signals = if let Some(err) = &r.error {
            truncate(err, 46).magenta().to_string()
        } else if r.findings.is_empty() {
            let mut notes = Vec::new();
            if r.dirty {
                notes.push("dirty".to_string());
            }
            if !r.deps_changed.is_empty() {
                notes.push(format!("deps({})", r.deps_changed.len()));
            }
            if r.risk == RiskLevel::Green {
                if notes.is_empty() {
                    "clean fast-forward".green().to_string()
                } else {
                    format!("clean ({})", notes.join(", ")).green().to_string()
                }
            } else if r.dirty {
                "dirty working tree".dimmed().to_string()
            } else {
                "-".dimmed().to_string()
            }
        } else {
            let mut grouped: Vec<(String, Severity, usize)> = Vec::new();
            for f in &r.findings {
                if let Some(existing) = grouped.iter_mut().find(|(c, _, _)| c == &f.code) {
                    existing.2 += 1;
                    if f.severity > existing.1 {
                        existing.1 = f.severity;
                    }
                } else {
                    grouped.push((f.code.clone(), f.severity, 1));
                }
            }
            grouped.sort_by_key(|a| std::cmp::Reverse(a.1));

            let mut tags: Vec<String> = grouped
                .iter()
                .take(3)
                .map(|(code, sev, cnt)| {
                    let label = if *cnt > 1 {
                        format!("{code}({cnt})")
                    } else {
                        code.clone()
                    };
                    match sev {
                        Severity::Red => label.red().bold().to_string(),
                        Severity::Yellow => label.yellow().to_string(),
                        Severity::Info => label.dimmed().to_string(),
                    }
                })
                .collect();
            if grouped.len() > 3 {
                tags.push(format!("+{} types", grouped.len() - 3).dimmed().to_string());
            }
            if r.dirty {
                tags.push("DIRTY".dimmed().to_string());
            }
            tags.join(", ")
        };

        println!(
            "{:<24} {} {:<10} {:<8} {}",
            truncate(&r.name, 23),
            grade,
            updates,
            age,
            signals
        );
    }

    println!("{}", "-".repeat(92).dimmed());
    println!(
        "Checked {} repos in {:.2}s  |  {} current  {} green  {} yellow  {} red  {} err",
        reports.len().to_string().bold(),
        elapsed_ms as f64 / 1000.0,
        up_to_date.to_string().dimmed(),
        green.to_string().green().bold(),
        yellow.to_string().yellow().bold(),
        red.to_string().red().bold(),
        errors.to_string().magenta()
    );
}

pub fn print_clone_audit(report: &CloneAuditReport) {
    let badge = match report.risk {
        RiskLevel::UpToDate | RiskLevel::Green => "GREEN".green().bold().to_string(),
        RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
        RiskLevel::Red => "RED".red().bold().to_string(),
        RiskLevel::Error => "ERROR".magenta().bold().to_string(),
    };
    println!(
        "{}  [{}]",
        scanner::sanitize_for_agent(&report.url, 160).bold(),
        badge
    );
    println!(
        "  Scanned:  {}/{} text/config files, {} binary assets ({} tree entries) in {:.2}s",
        report.scanned_files,
        report.total_scannable_files,
        report.scanned_assets,
        report.total_files,
        report.duration_ms as f64 / 1000.0
    );
    if report.partial_scan {
        println!(
            "  {} repo exceeded 250-file / 4 MiB cap (hooks, configs, scripts prioritized first)",
            "Note (partial scan):".yellow()
        );
    }
    if let Some(meta) = &report.github_meta {
        println!(
            "  GitHub:   {}  ★{}  forks={}  age={:.1}d  fork={}  archived={}",
            meta.full_name, meta.stars, meta.forks, meta.age_days, meta.is_fork, meta.archived
        );
    }
    if let Some(owner) = &report.github_owner {
        println!(
            "  Owner:    {} ({})  account_age={:.1}d  repos={}  followers={}  following={}",
            owner.login,
            owner.account_type,
            owner.age_days,
            owner.public_repos,
            owner.followers,
            owner.following
        );
    }
    if report.findings.is_empty() {
        println!("  {}", "No security findings — clean quarantine.".green());
    } else {
        println!("\n{}", "Findings:".bold());
        for f in &report.findings {
            let tag = match f.severity {
                Severity::Red => format!("[RED:{}]", f.code).red().bold().to_string(),
                Severity::Yellow => format!("[YLW:{}]", f.code).yellow().bold().to_string(),
                Severity::Info => format!("[INF:{}]", f.code).dimmed().to_string(),
            };
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => {
                    format!(" @ {}:{line}", scanner::sanitize_for_agent(file, 120))
                }
                (Some(file), None) => format!(" @ {}", scanner::sanitize_for_agent(file, 120)),
                _ => String::new(),
            };
            println!(
                "  {} {}{}",
                tag,
                scanner::sanitize_for_agent(&f.title, 180).bold(),
                loc.cyan()
            );
            println!(
                "      {}",
                scanner::sanitize_for_agent(&f.detail, 220).dimmed()
            );
            if let Some(snip) = &f.snippet {
                println!(
                    "      > {}",
                    scanner::sanitize_for_agent(snip, 160).dimmed()
                );
            }
        }
    }
}

pub fn print_inspect(report: &RepoReport, diff_excerpt: Option<&str>) {
    let badge = match report.risk {
        RiskLevel::UpToDate => "CURRENT".dimmed().to_string(),
        RiskLevel::Green => "GREEN".green().bold().to_string(),
        RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
        RiskLevel::Red => "RED".red().bold().to_string(),
        RiskLevel::Error => "ERROR".magenta().bold().to_string(),
    };

    println!("{}  [{}]", report.name.bold(), badge);
    println!("  Path:     {}", report.path);
    if let Some(rem) = &report.remote {
        println!("  Remote:   {rem}");
    }
    println!(
        "  Branch:   {} -> {} (behind {}, ahead {}, dirty={})",
        report.branch.as_deref().unwrap_or("(detached)"),
        report.upstream_ref.as_deref().unwrap_or("-"),
        report.behind,
        report.ahead,
        report.dirty
    );
    if let Some(age) = report.newest_commit_age_hours {
        println!("  Newest:   {} ago", format_age(age));
    }
    if let Some(err) = &report.error {
        println!("  Error:    {}", err.red());
        return;
    }

    if !report.findings.is_empty() {
        println!("\n{}", "Findings:".bold());
        for f in &report.findings {
            let tag = match f.severity {
                Severity::Red => format!("[RED:{}]", f.code).red().bold().to_string(),
                Severity::Yellow => format!("[YLW:{}]", f.code).yellow().bold().to_string(),
                Severity::Info => format!("[INF:{}]", f.code).dimmed().to_string(),
            };
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => {
                    format!(" @ {}:{line}", scanner::sanitize_for_agent(file, 120))
                }
                (Some(file), None) => format!(" @ {}", scanner::sanitize_for_agent(file, 120)),
                _ => String::new(),
            };
            println!(
                "  {} {}{}",
                tag,
                scanner::sanitize_for_agent(&f.title, 180).bold(),
                loc.cyan()
            );
            println!(
                "      {}",
                scanner::sanitize_for_agent(&f.detail, 220).dimmed()
            );
            if let Some(snip) = &f.snippet {
                println!(
                    "      > {}",
                    scanner::sanitize_for_agent(snip, 160).dimmed()
                );
            }
        }
    } else {
        println!("\n  {}", "No security findings.".green());
    }

    if !report.commits.is_empty() {
        println!(
            "\n{} ({}):",
            "Incoming commits".bold(),
            report.commits.len()
        );
        for c in report.commits.iter().take(15) {
            println!(
                "  {}  {:<22}  {}",
                scanner::short_sha(&c.sha, 8).yellow(),
                truncate(&scanner::sanitize_for_agent(&c.author_name, 40), 21).dimmed(),
                scanner::sanitize_for_agent(&c.subject, 120)
            );
        }
        if report.commits.len() > 15 {
            println!("  ... and {} more commits", report.commits.len() - 15);
        }
    }

    if !report.changed_files.is_empty() {
        println!(
            "\n{} ({}):",
            "Changed files".bold(),
            report.changed_files.len()
        );
        for cf in report.changed_files.iter().take(25) {
            println!(
                "  {}  {}",
                cf.status.cyan(),
                scanner::sanitize_for_agent(&cf.path, 140)
            );
        }
        if report.changed_files.len() > 25 {
            println!("  ... and {} more files", report.changed_files.len() - 25);
        }
    }

    if !report.deps_changed.is_empty() {
        let safe_deps: Vec<String> = report
            .deps_changed
            .iter()
            .map(|d| scanner::sanitize_for_agent(d, 100))
            .collect();
        println!(
            "\n{} {}",
            "Dependency manifests changed:".yellow().bold(),
            safe_deps.join(", ")
        );
    }

    if let Some(diff) = diff_excerpt {
        println!("\n{}", "Flagged diff excerpt:".bold());
        println!("{}", scanner::sanitize_multiline_for_agent(diff, 16_000));
    }
}

pub fn print_skills_audit(report: &SkillsAuditReport) {
    println!(
        "{} — {} skill(s) scanned",
        "frisk skills audit".bold(),
        report.total
    );
    if report.skills.is_empty() {
        println!(
            "No skills found. Pass a skill directory/SKILL.md or use --installed after installing skills."
        );
    }
    for skill in &report.skills {
        let badge = match skill.risk {
            RiskLevel::Red | RiskLevel::Error => "RED".red().bold().to_string(),
            RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
            _ => "GREEN".green().bold().to_string(),
        };
        println!(
            "\n{} {} ({}) — {} file(s), {} finding(s)",
            badge,
            scanner::sanitize_for_agent(&skill.name, 80),
            scanner::sanitize_for_agent(&skill.path, 160),
            skill.scanned_files,
            skill.findings.len()
        );
        for f in skill.findings.iter().take(10) {
            let loc = match (&f.file, f.line) {
                (Some(file), Some(line)) => {
                    format!(" @ {}:{}", scanner::sanitize_for_agent(file, 80), line)
                }
                (Some(file), None) => format!(" @ {}", scanner::sanitize_for_agent(file, 80)),
                _ => String::new(),
            };
            println!(
                "  - [{:?}] {} — {}{}",
                f.severity,
                f.code,
                scanner::sanitize_for_agent(&f.title, 120),
                loc
            );
        }
        if skill.findings.len() > 10 {
            println!("  - ... and {} more finding(s)", skill.findings.len() - 10);
        }
    }
    let overall = match report.risk {
        RiskLevel::Red | RiskLevel::Error => "RED".red().bold().to_string(),
        RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
        _ => "GREEN".green().bold().to_string(),
    };
    for warning in &report.capability_warnings {
        println!(
            "\n{} {}",
            "CAPABILITY WARNING:".yellow().bold(),
            scanner::sanitize_for_agent(warning, 220)
        );
    }
    println!(
        "\nSummary: {} skill(s): {} red, {} yellow, {} green — overall {}",
        report.total, report.red, report.yellow, report.green, overall
    );
}

pub fn print_skills_verify(report: &SkillsVerifyReport) {
    println!(
        "{} — ledger: {}{}",
        "frisk skills verify".bold(),
        scanner::sanitize_for_agent(&report.ledger_path, 160),
        if report.ledger_present { "" } else { " (not created yet)" }
    );
    for item in &report.items {
        let badge = match item.risk {
            RiskLevel::Red | RiskLevel::Error => "RED".red().bold().to_string(),
            RiskLevel::Yellow => "YELLOW".yellow().bold().to_string(),
            _ => "GREEN".green().bold().to_string(),
        };
        let detail = if item.status == "modified" || item.status == "missing" {
            format!(
                " (added: {}, modified: {}, removed: {})",
                item.added.len(),
                item.modified.len(),
                item.removed.len()
            )
        } else {
            String::new()
        };
        println!(
            "  {} {:<11} {} — {}{}",
            badge,
            item.status,
            scanner::sanitize_for_agent(&item.name, 80),
            scanner::sanitize_for_agent(&item.path, 160),
            detail
        );
        for file in item.modified.iter().take(5) {
            println!("     modified: {}", scanner::sanitize_for_agent(file, 100));
        }
        for file in item.added.iter().take(5) {
            println!("     added:    {}", scanner::sanitize_for_agent(file, 100));
        }
        for file in item.removed.iter().take(5) {
            println!("     removed:  {}", scanner::sanitize_for_agent(file, 100));
        }
    }
    if report.items.is_empty() {
        println!("  No locked or installed skills found.");
    }
    println!("  {}", report.recommended_action);
}

pub fn print_history(entries: &[LedgerEntry], limit: usize) {
    if entries.is_empty() {
        println!("{}", "No pull/undo history recorded yet.".dimmed());
        return;
    }
    println!(
        "{:<20} {:<6} {:<22} {:<19} {}",
        "TIME (UTC)".bold(),
        "ACT".bold(),
        "REPO".bold(),
        "SHA TRANSITION".bold(),
        "GRADE".bold()
    );
    println!("{}", "-".repeat(82).dimmed());

    for e in entries.iter().rev().take(limit) {
        let act = match e.action {
            LedgerAction::Pull => format!("{:<6}", "PULL").green().bold().to_string(),
            LedgerAction::Undo => format!("{:<6}", "UNDO").yellow().bold().to_string(),
        };
        let transition = format!(
            "{} -> {}",
            scanner::short_sha(&e.before_sha, 7),
            scanner::short_sha(&e.after_sha, 7)
        );
        println!(
            "{:<20} {} {:<22} {:<19} {}",
            e.timestamp.format("%Y-%m-%d %H:%M:%S"),
            act,
            truncate(&e.repo_name, 21),
            transition,
            e.risk
        );
    }
}

fn format_age(hours: f64) -> String {
    if hours < 1.0 {
        format!("{}m", (hours * 60.0).round() as u64)
    } else if hours < 48.0 {
        format!("{:.0}h", hours)
    } else {
        format!("{:.0}d", hours / 24.0)
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod sarif_tests {
    use super::*;

    #[test]
    fn artifact_paths_are_encoded_or_omitted() {
        assert_eq!(
            artifact_uri("tools", "src/a #é.rs").as_deref(),
            Some("tools/src/a%20%23%C3%A9.rs")
        );
        for path in [
            "/abs",
            "//host",
            "C:/abs",
            "../escape",
            "src/../escape",
            "src/a\u{202e}.rs",
            "src/a\u{1b}[0m.rs",
        ] {
            assert_eq!(artifact_uri("", path), None, "{path:?}");
        }
    }

    #[test]
    fn sarif_deduplicates_rules_and_sanitizes_messages() {
        let finding = Finding {
            layer: "test".into(),
            code: "RULE\u{1b}[31m".into(),
            severity: Severity::Red,
            title: "Title\n\u{202e} ok".into(),
            detail: "detail not exported".into(),
            file: Some("src/plain.rs".into()),
            line: Some(0),
            snippet: Some("snippet not exported".into()),
        };
        let mut sarif = Sarif::default();
        sarif.add_findings(
            &[finding.clone(), finding],
            &[],
            Some(""),
            &Policy::default(),
        );
        let log = sarif.finish();
        let run = &log["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 1);
        let result = &run["results"][0];
        assert_eq!(result["ruleId"], "RULE");
        assert_eq!(result["message"]["text"], "Title?? ok");
        assert!(result["locations"][0]["physicalLocation"]["region"].is_null());
        assert!(!log.to_string().contains("not exported"));
    }
}
