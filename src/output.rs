use crate::clone_audit::CloneAuditReport;
use crate::git::{DiscoveredRepo, RepoDisposition};
use crate::ledger::{LedgerAction, LedgerEntry};
use crate::scanner::{self, RepoReport, RiskLevel, Severity};
use owo_colors::OwoColorize;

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
        println!("\n{} ({}):", "Incoming commits".bold(), report.commits.len());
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
        println!("\n{} ({}):", "Changed files".bold(), report.changed_files.len());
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
