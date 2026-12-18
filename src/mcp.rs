use crate::clone_audit::{self, CloneAuditOptions, CloneAuditReport};
use crate::config::Config;
use crate::git;
use crate::ledger::{self, LedgerAction, LedgerEntry};
use crate::scanner::{self, Finding, RepoReport, RiskLevel, ScanOptions};
use anyhow::Result;
use chrono::Utc;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

/// Runs the zero-dependency built-in stdio MCP server (`frisk mcp`), speaking JSON-RPC 2.0
/// (newline-delimited) so any MCP-compatible AI coding agent can quarantine-audit repos
/// before cloning and safely update local OSS fleets with compact context-safe payloads.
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
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("parse error: {e}")
                    }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            }
        };

        // Notifications have no `id` and require no response
        let Some(id) = req.get("id").cloned() else {
            continue;
        };

        let is_valid_jsonrpc = req.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0");
        let method_opt = req.get("method").and_then(|m| m.as_str());
        let resp = if !is_valid_jsonrpc || method_opt.map(|m| m.is_empty()).unwrap_or(true) {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32600,
                    "message": "invalid request: expected jsonrpc=\"2.0\" and non-empty method"
                }
            })
        } else {
            let method = method_opt.unwrap();
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            handle_rpc(id, method, params, cfg)
        };
        writeln!(out, "{resp}")?;
        out.flush()?;
    }
    Ok(())
}

pub fn handle_rpc(id: Value, method: &str, params: Value, cfg: &Config) -> Value {
    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(|v| v.as_str());
            let negotiated = requested
                .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "frisk",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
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
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: missing tool `name`"
                    }
                });
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match dispatch_tool(name, &args, cfg) {
                Ok((payload, is_error)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": serde_json::to_string(&payload).unwrap_or_default()
                            }
                        ],
                        "isError": is_error
                    }
                }),
                Err(DispatchErr::InvalidParams(msg)) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": msg
                    }
                }),
                Err(DispatchErr::Execution(e)) => json!({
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

enum DispatchErr {
    InvalidParams(String),
    Execution(anyhow::Error),
}

impl From<anyhow::Error> for DispatchErr {
    fn from(e: anyhow::Error) -> Self {
        Self::Execution(e)
    }
}

impl From<serde_json::Error> for DispatchErr {
    fn from(e: serde_json::Error) -> Self {
        Self::Execution(e.into())
    }
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "frisk_audit_repo",
            "title": "Audit Remote Git Repository in Quarantine",
            "description": "Quarantine-audit a remote Git/GitHub repository BEFORE cloning (--no-checkout, no working-tree files written to disk). Returns compact grouped findings by default (pass full=true for every raw finding).",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Git URL or GitHub owner/repo shorthand" },
                    "check_github_meta": { "type": "boolean", "description": "Query GitHub API for repo age/push cooldown/star-farm check (default true)" },
                    "full": { "type": "boolean", "description": "Return full raw findings array instead of compact grouped summary (default false)" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "frisk_clone",
            "title": "Safely Clone Git Repository After Quarantine Audit",
            "description": "Safely clone a remote Git repository into dest ONLY after quarantine audit passes. Refuses RED repositories; blocks YELLOW unless allow_yellow=true.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Git URL or GitHub owner/repo shorthand" },
                    "dest": { "type": "string", "description": "Target local directory path (must not already exist)" },
                    "allow_yellow": { "type": "boolean", "description": "Allow checkout on YELLOW findings (default false)" },
                    "check_github_meta": { "type": "boolean", "description": "Check GitHub repo age/push cooldown/star-farm (default true)" },
                    "full": { "type": "boolean", "description": "Include full raw findings array (default false)" }
                },
                "required": ["url", "dest"]
            }
        },
        {
            "name": "frisk_check_fleet",
            "title": "Scan Tracked Local OSS Repositories",
            "description": "Parallel hardened fetch + 4-layer pre-pull supply-chain scan across tracked third-party OSS repos (auto-skips own repos). Returns compact summary by default; pass repos=[...] to filter or full=true for verbose output.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "roots": { "type": "array", "items": { "type": "string" }, "description": "Optional override workspace directories" },
                    "repos": { "type": "array", "items": { "type": "string" }, "description": "Optional subset of repo names/substrings to scan" },
                    "no_fetch": { "type": "boolean", "description": "Offline scan without git fetch (default false)" },
                    "cooldown_hours": { "type": "integer", "description": "Cooldown window in hours (default from config, 72)" },
                    "full": { "type": "boolean", "description": "Return full verbose reports including all changed_files/commits (default false)" }
                }
            }
        },
        {
            "name": "frisk_inspect",
            "title": "Inspect Single Tracked Repository",
            "description": "Inspect sanitized security findings, incoming commits, and optional bounded diff for one tracked local repository.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository folder name or substring" },
                    "no_fetch": { "type": "boolean", "description": "Skip git fetch (default true)" },
                    "include_diff": { "type": "boolean", "description": "Include bounded sanitized diff for flagged files (default false)" },
                    "full": { "type": "boolean", "description": "Return full raw report instead of compact summary (default false)" }
                },
                "required": ["repo"]
            }
        },
        {
            "name": "frisk_pull_green",
            "title": "Fast-Forward Update Verified GREEN Repositories",
            "description": "Safely fast-forward update GREEN repositories with Git hooks disabled and record rollback SHA in the local ledger. Never auto-runs npm/pip install.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": true
            },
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
            "title": "Roll Back Previous Pull via SHA Ledger",
            "description": "Roll back the most recent frisk pull (or a specific repository) using the local SHA ledger.",
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Optional repository name; omit to undo the latest pull" }
                }
            }
        }
    ])
}

fn group_findings_compact(findings: &[Finding]) -> Vec<Value> {
    let mut groups: BTreeMap<(u8, &str), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        let sev_rank = match f.severity {
            scanner::Severity::Red => 0,
            scanner::Severity::Yellow => 1,
            scanner::Severity::Info => 2,
        };
        groups.entry((sev_rank, f.code.as_str())).or_default().push(f);
    }
    groups
        .into_values()
        .map(|items| {
            let first = items[0];
            let sample_files: Vec<String> = items
                .iter()
                .filter_map(|f| f.file.as_ref())
                .take(5)
                .map(|s| scanner::sanitize_for_agent(s, 80))
                .collect();
            json!({
                "code": first.code,
                "severity": first.severity,
                "layer": first.layer,
                "count": items.len(),
                "title": scanner::sanitize_for_agent(&first.title, 120),
                "sample_files": sample_files,
                "sample_snippet": first.snippet.as_deref().map(|s| scanner::sanitize_for_agent(s, 120)),
            })
        })
        .collect()
}

fn compact_clone_report(r: &CloneAuditReport) -> Value {
    json!({
        "url": r.url,
        "owner": r.owner,
        "repo": r.repo,
        "head_sha": r.head_sha,
        "risk": r.risk,
        "total_files": r.total_files,
        "scanned_files": r.scanned_files,
        "total_scannable_files": r.total_scannable_files,
        "partial_scan": r.partial_scan,
        "scanned_assets": r.scanned_assets,
        "github_meta_status": r.github_meta_status,
        "github_meta": r.github_meta,
        "findings_count": r.findings.len(),
        "findings_grouped": group_findings_compact(&r.findings),
        "deps_present": r.deps_present,
        "duration_ms": r.duration_ms,
    })
}

fn compact_repo_report(r: &RepoReport) -> Value {
    json!({
        "name": r.name,
        "path": r.path,
        "branch": r.branch,
        "risk": r.risk,
        "ancestry": r.ancestry,
        "dirty": r.dirty,
        "head_sha": r.head_sha,
        "upstream_sha": r.upstream_sha,
        "behind": r.behind,
        "commits_count": r.commits.len(),
        "changed_files_count": r.changed_files.len(),
        "deps_changed": r.deps_changed,
        "findings_count": r.findings.len(),
        "findings_grouped": group_findings_compact(&r.findings),
        "error": r.error,
    })
}

fn dispatch_tool(name: &str, args: &Value, cfg: &Config) -> std::result::Result<(Value, bool), DispatchErr> {
    match name {
        "frisk_audit_repo" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DispatchErr::InvalidParams("missing required `url`".into()))?;
            let check_meta = args
                .get("check_github_meta")
                .and_then(|v| v.as_bool())
                .unwrap_or(cfg.check_github_meta);
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);
            let report = clone_audit::audit_url(
                url,
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                    cooldown_hours: cfg.cooldown_hours,
                },
            )?;
            let out = if full {
                serde_json::to_value(&report)?
            } else {
                compact_clone_report(&report)
            };
            // Audit succeeded; RED is a data verdict inside `risk`, NOT a tool execution error.
            Ok((out, false))
        }

        "frisk_clone" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DispatchErr::InvalidParams("missing required `url`".into()))?;
            let dest = args
                .get("dest")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DispatchErr::InvalidParams("missing required `dest`".into()))?;
            let allow_yellow = args
                .get("allow_yellow")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let check_meta = args
                .get("check_github_meta")
                .and_then(|v| v.as_bool())
                .unwrap_or(cfg.check_github_meta);
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);
            let (report, cloned) = clone_audit::safe_clone(
                url,
                Path::new(dest),
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                    cooldown_hours: cfg.cooldown_hours,
                },
                allow_yellow,
                false, // MCP never bypasses RED automatically
            )?;
            let rep_val = if full {
                serde_json::to_value(&report)?
            } else {
                compact_clone_report(&report)
            };
            Ok((
                json!({
                    "cloned": cloned,
                    "dest": dest,
                    "report": rep_val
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
            let repo_filter: Vec<String> = args
                .get("repos")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                        .collect()
                })
                .unwrap_or_default();
            let no_fetch = args
                .get("no_fetch")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let cooldown = args
                .get("cooldown_hours")
                .and_then(|v| v.as_u64())
                .unwrap_or(cfg.cooldown_hours);
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);

            let tracked: Vec<_> = git::discover_repos(&roots, cfg, false)
                .into_iter()
                .filter(|r| r.disposition == git::RepoDisposition::Tracked)
                .filter(|r| {
                    repo_filter.is_empty()
                        || repo_filter
                            .iter()
                            .any(|f| r.name.to_lowercase().contains(f))
                })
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

            if full {
                return Ok((serde_json::to_value(&reports)?, false));
            }
            let red = reports.iter().filter(|r| r.risk == RiskLevel::Red).count();
            let yellow = reports.iter().filter(|r| r.risk == RiskLevel::Yellow).count();
            let green = reports.iter().filter(|r| r.risk == RiskLevel::Green).count();
            let up_to_date = reports.iter().filter(|r| r.risk == RiskLevel::UpToDate).count();
            let compact: Vec<Value> = reports.iter().map(compact_repo_report).collect();
            Ok((
                json!({
                    "summary": {
                        "total": reports.len(),
                        "red": red,
                        "yellow": yellow,
                        "green": green,
                        "up_to_date": up_to_date
                    },
                    "repos": compact
                }),
                false,
            ))
        }

        "frisk_inspect" => {
            let query = args
                .get("repo")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DispatchErr::InvalidParams("missing required `repo`".into()))?
                .to_lowercase();
            let no_fetch = args
                .get("no_fetch")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let include_diff = args
                .get("include_diff")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);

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

            let rep_val = if full {
                serde_json::to_value(&report)?
            } else {
                compact_repo_report(&report)
            };
            Ok((
                json!({
                    "report": rep_val,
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

        _ => Err(DispatchErr::Execution(anyhow::anyhow!("unknown tool: {name}"))),
    }
}
