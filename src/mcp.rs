use crate::clone_audit::{self, CloneAuditOptions};
use crate::config::Config;
use crate::git;
use crate::ledger::{self, LedgerAction, LedgerEntry};
use crate::scanner::{self, RiskLevel, ScanOptions};
use anyhow::Result;
use chrono::Utc;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

/// Runs the zero-dependency built-in stdio MCP server (`frisk mcp`), speaking JSON-RPC 2.0
/// (newline-delimited) so any AI coding agent (Claude Code, Codex, Antigravity, Cursor, OpenCode)
/// can quarantine-audit repos before cloning and safely update local OSS fleets.
pub fn run_stdio_server(cfg: &Config) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };

        // Notifications have no `id` and require no response
        let Some(id) = req.get("id").cloned() else {
            continue;
        };
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let resp = handle_rpc(id, method, params, cfg);
        writeln!(out, "{}", resp)?;
        out.flush()?;
    }
    Ok(())
}

pub fn handle_rpc(id: Value, method: &str, params: Value, cfg: &Config) -> Value {
    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "frisk",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions()
            }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match dispatch_tool(name, &args, cfg) {
                Ok((payload, is_error)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }
                        ],
                        "isError": is_error
                    }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": format!("error: {e}")
                            }
                        ],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("method not found: {method}")
            }
        }),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "frisk_audit_repo",
            "description": "Quarantine-audit a remote Git/GitHub repository BEFORE cloning (--no-checkout, zero files written to disk). Detects malicious hooks (.vscode/tasks.json, .claude/settings.json), npm postinstall, Unicode Tag prompt-injection in SKILL.md, Trojan Source BiDi, off-screen whitespace droppers, fake .woff2/.png assets, and star-farm lures.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Git URL or GitHub owner/repo shorthand" },
                    "check_github_meta": { "type": "boolean", "description": "Query GitHub API for repo age/star-farm check (default true)" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "frisk_clone",
            "description": "Safely clone a remote Git repository into dest ONLY after quarantine audit passes. Refuses RED repositories; blocks YELLOW unless allow_yellow=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Git URL or GitHub owner/repo shorthand" },
                    "dest": { "type": "string", "description": "Target local directory path (must not already exist)" },
                    "allow_yellow": { "type": "boolean", "description": "Allow checkout on YELLOW findings (default false)" },
                    "check_github_meta": { "type": "boolean", "description": "Check GitHub repo age/star-farm (default true)" }
                },
                "required": ["url", "dest"]
            }
        },
        {
            "name": "frisk_check_fleet",
            "description": "Parallel hardened fetch + 4-layer pre-pull supply-chain scan across all tracked third-party OSS repos on this machine (auto-skips user's own private/local repos).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "roots": { "type": "array", "items": { "type": "string" }, "description": "Optional override workspace directories" },
                    "no_fetch": { "type": "boolean", "description": "Offline scan without git fetch (default false)" },
                    "cooldown_hours": { "type": "integer", "description": "Cooldown window in hours (default from config, 72)" }
                }
            }
        },
        {
            "name": "frisk_inspect",
            "description": "Inspect detailed sanitized security findings, incoming commits, and optional bounded diff for one tracked local repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository folder name or substring" },
                    "no_fetch": { "type": "boolean", "description": "Skip git fetch (default true)" },
                    "include_diff": { "type": "boolean", "description": "Include bounded raw diff for flagged files (default false)" }
                },
                "required": ["repo"]
            }
        },
        {
            "name": "frisk_pull_green",
            "description": "Safely fast-forward update GREEN repositories with Git hooks disabled and record rollback SHA in the local ledger. Never auto-runs npm/pip install.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repos": { "type": "array", "items": { "type": "string" }, "description": "Optional subset of repo names" },
                    "allow_yellow": { "type": "boolean", "description": "Allow pulling explicitly named YELLOW repos (default false)" },
                    "dry_run": { "type": "boolean", "description": "Preview without pulling (default false)" }
                }
            }
        },
        {
            "name": "frisk_undo",
            "description": "Roll back the most recent frisk pull (or a specific repository) using the local SHA ledger.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Optional repository name; omit to undo the latest pull" }
                }
            }
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value, cfg: &Config) -> Result<(Value, bool)> {
    match name {
        "frisk_audit_repo" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required `url`"))?;
            let check_meta = args
                .get("check_github_meta")
                .and_then(|v| v.as_bool())
                .unwrap_or(cfg.check_github_meta);
            let report = clone_audit::audit_url(
                url,
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                },
            )?;
            let is_red = report.risk == RiskLevel::Red;
            Ok((serde_json::to_value(&report)?, is_red))
        }

        "frisk_clone" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required `url`"))?;
            let dest = args
                .get("dest")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required `dest`"))?;
            let allow_yellow = args
                .get("allow_yellow")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let check_meta = args
                .get("check_github_meta")
                .and_then(|v| v.as_bool())
                .unwrap_or(cfg.check_github_meta);
            let (report, cloned) = clone_audit::safe_clone(
                url,
                Path::new(dest),
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                },
                allow_yellow,
                false, // MCP never bypasses RED automatically
            )?;
            Ok((
                json!({
                    "cloned": cloned,
                    "dest": dest,
                    "report": report
                }),
                !cloned,
            ))
        }

        "frisk_check_fleet" => {
            let roots: Vec<PathBuf> = args
                .get("roots")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(PathBuf::from))
                        .collect()
                })
                .filter(|v: &Vec<PathBuf>| !v.is_empty())
                .unwrap_or_else(|| {
                    if !cfg.roots.is_empty() {
                        cfg.roots.clone()
                    } else {
                        vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
                    }
                });

            let no_fetch = args
                .get("no_fetch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let cooldown = args
                .get("cooldown_hours")
                .and_then(|v| v.as_u64())
                .unwrap_or(cfg.cooldown_hours);

            let tracked: Vec<_> = git::discover_repos(&roots, cfg, false)
                .into_iter()
                .filter(|r| r.disposition == git::RepoDisposition::Tracked)
                .collect();

            let opts = ScanOptions {
                fetch: !no_fetch,
                cooldown_hours: cooldown,
                run_external: cfg.external_scanners,
            };
            let reports: Vec<_> = tracked
                .par_iter()
                .map(|r| scanner::scan_repo(r, &opts))
                .collect();
            Ok((serde_json::to_value(&reports)?, false))
        }

        "frisk_inspect" => {
            let query = args
                .get("repo")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing required `repo`"))?
                .to_lowercase();
            let no_fetch = args
                .get("no_fetch")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let include_diff = args
                .get("include_diff")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let roots = if !cfg.roots.is_empty() {
                cfg.roots.clone()
            } else {
                vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
            };
            let discovered = git::discover_repos(&roots, cfg, false);
            let target = discovered
                .into_iter()
                .find(|r| r.name.to_lowercase() == query || r.name.to_lowercase().contains(&query))
                .ok_or_else(|| anyhow::anyhow!("repository matching `{query}` not found"))?;

            let report = scanner::scan_repo(
                &target,
                &ScanOptions {
                    fetch: !no_fetch,
                    cooldown_hours: cfg.cooldown_hours,
                    run_external: cfg.external_scanners,
                },
            );

            let diff_excerpt = if include_diff {
                if let (Some(h), Some(u)) = (&report.head_sha, &report.upstream_sha) {
                    let files: Vec<String> = report
                        .findings
                        .iter()
                        .filter_map(|f| f.file.clone())
                        .collect();
                    if !files.is_empty() {
                        git::raw_diff_for_files(Path::new(&report.path), h, u, &files, 8_000)
                            .ok()
                            .map(|d| scanner::sanitize_for_agent(&d, 8_000))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            Ok((
                json!({
                    "report": report,
                    "sanitized_diff": diff_excerpt
                }),
                false,
            ))
        }

        "frisk_pull_green" => {
            let filter: Vec<String> = args
                .get("repos")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let allow_yellow = args
                .get("allow_yellow")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let dry_run = args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let roots = if !cfg.roots.is_empty() {
                cfg.roots.clone()
            } else {
                vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
            };
            let tracked: Vec<_> = git::discover_repos(&roots, cfg, false)
                .into_iter()
                .filter(|r| r.disposition == git::RepoDisposition::Tracked)
                .filter(|r| {
                    filter.is_empty()
                        || filter
                            .iter()
                            .any(|f| r.name.to_lowercase().contains(f))
                })
                .collect();

            let opts = ScanOptions {
                fetch: true,
                cooldown_hours: cfg.cooldown_hours,
                run_external: cfg.external_scanners,
            };
            let reports: Vec<_> = tracked
                .par_iter()
                .map(|r| scanner::scan_repo(r, &opts))
                .collect();

            let mut results = Vec::new();
            for r in reports {
                if r.risk == RiskLevel::UpToDate {
                    continue;
                }
                let allowed = r.risk == RiskLevel::Green
                    || (r.risk == RiskLevel::Yellow && allow_yellow && !filter.is_empty());
                if !allowed || r.dirty {
                    results.push(json!({
                        "repo": r.name,
                        "status": if r.dirty { "skipped_dirty" } else { "blocked" },
                        "risk": r.risk
                    }));
                    continue;
                }
                let (Some(before), Some(up_ref), Some(after)) =
                    (&r.head_sha, &r.upstream_ref, &r.upstream_sha)
                else {
                    continue;
                };
                if dry_run {
                    results.push(json!({
                        "repo": r.name,
                        "status": "dry_run",
                        "before_sha": before,
                        "after_sha": after
                    }));
                    continue;
                }
                git::safe_ff_merge(Path::new(&r.path), up_ref)?;
                ledger::append_entry(&LedgerEntry {
                    timestamp: Utc::now(),
                    action: LedgerAction::Pull,
                    repo_name: r.name.clone(),
                    repo_path: r.path.clone(),
                    branch: r.branch.clone(),
                    upstream_ref: Some(up_ref.clone()),
                    before_sha: before.clone(),
                    after_sha: after.clone(),
                    risk: format!("{:?}", r.risk).to_lowercase(),
                })?;
                results.push(json!({
                    "repo": r.name,
                    "status": "pulled",
                    "before_sha": before,
                    "after_sha": after,
                    "deps_changed": r.deps_changed
                }));
            }
            Ok((json!({ "results": results }), false))
        }

        "frisk_undo" => {
            let repo = args.get("repo").and_then(|v| v.as_str());
            let entries = ledger::read_entries()?;
            let target = ledger::find_undo_candidate(&entries, repo)
                .ok_or_else(|| anyhow::anyhow!("no eligible pull entry found in ledger to undo"))?;
            git::safe_reset_hard(
                Path::new(&target.repo_path),
                &target.before_sha,
                Some(&target.after_sha),
                false,
            )?;
            ledger::append_entry(&LedgerEntry {
                timestamp: Utc::now(),
                action: LedgerAction::Undo,
                repo_name: target.repo_name.clone(),
                repo_path: target.repo_path.clone(),
                branch: target.branch.clone(),
                upstream_ref: target.upstream_ref.clone(),
                before_sha: target.after_sha.clone(),
                after_sha: target.before_sha.clone(),
                risk: "undo".into(),
            })?;
            Ok((
                json!({
                    "undone": target.repo_name,
                    "rolled_back_from": target.after_sha,
                    "restored_sha": target.before_sha
                }),
                false,
            ))
        }

        _ => Err(anyhow::anyhow!("unknown tool: {name}")),
    }
}
