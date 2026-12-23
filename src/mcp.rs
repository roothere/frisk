use crate::clone_audit::{self, CloneAuditOptions, CloneAuditReport};
use crate::config::Config;
use crate::git;
use crate::ledger::{self, LedgerAction, LedgerEntry};
use crate::scanner::{self, Finding, RepoReport, RiskLevel, ScanOptions};
use crate::skills::{self, SkillReport};
use anyhow::Result;
use chrono::Utc;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

const MAX_RPC_LINE_BYTES: usize = 2 * 1024 * 1024;

fn discard_rpc_line(reader: &mut impl BufRead) -> io::Result<()> {
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(());
        }
        if let Some(newline) = chunk.iter().position(|&b| b == b'\n') {
            reader.consume(newline + 1);
            return Ok(());
        }
        let len = chunk.len();
        reader.consume(len);
    }
}

#[cfg(test)]
#[test]
fn discards_oversized_rpc_tail_and_preserves_next_message() {
    let tail = io::repeat(b' ').take((MAX_RPC_LINE_BYTES * 4) as u64);
    let mut reader = io::BufReader::new(tail.chain(b"\n{}\n".as_slice()));
    discard_rpc_line(&mut reader).unwrap();
    let mut next = String::new();
    reader.read_line(&mut next).unwrap();
    assert_eq!(next, "{}\n");
}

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
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = reader
            .by_ref()
            .take((MAX_RPC_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_RPC_LINE_BYTES {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "invalid request: JSON-RPC message exceeds 2 MiB limit"
                }
            });
            writeln!(out, "{err}")?;
            out.flush()?;
            if !buf.ends_with(b"\n") {
                discard_rpc_line(&mut reader)?;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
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

        if !req.is_object() {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "invalid request: expected JSON object"
                }
            });
            writeln!(out, "{err}")?;
            out.flush()?;
            continue;
        }

        // Notifications have no `id` and require no response
        let Some(id) = req.get("id").cloned() else {
            continue;
        };

        // Ignore incoming JSON-RPC responses (no `method`, has `result` or `error`)
        if req.get("method").is_none()
            && (req.get("result").is_some() || req.get("error").is_some())
        {
            continue;
        }

        if !matches!(id, Value::String(_) | Value::Number(_)) {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "invalid request: `id` must be a string or number"
                }
            });
            writeln!(out, "{err}")?;
            out.flush()?;
            continue;
        }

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
            match req.get("params") {
                None | Some(Value::Null) => handle_rpc(id, method, json!({}), cfg),
                Some(p) if p.is_object() => handle_rpc(id, method, p.clone(), cfg),
                Some(_) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: expected JSON object"
                    }
                }),
            }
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
            if !params.is_object() {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: expected JSON object"
                    }
                });
            }
            let Some(name) = params.get("name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32602,
                        "message": "invalid params: missing tool `name`"
                    }
                });
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": "invalid params: `arguments` must be a JSON object"
                        }
                    });
                }
            };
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
                                "text": format!("error: {}", scanner::sanitize_for_agent(&e.to_string(), 800))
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
            "name": "frisk_audit_skill",
            "title": "Audit AI Agent Skill or Plugin Before Installing",
            "description": "Audit an installed skill directory (`path`) or remote skill source (`source`: owner/repo, GitHub URL, skills.sh URL) for prompt-only droppers, credential/session exfiltration, hidden Unicode, and plugin hook payloads. Read-only; writes nothing.",
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Skill repo source: owner/repo, owner/repo@skill, GitHub URL, or https://skills.sh/owner/repo/skill" },
                    "path": { "type": "string", "description": "Local skill directory or SKILL.md path to audit" },
                    "check_github_meta": { "type": "boolean", "description": "Query GitHub API for repo age/push cooldown/star-farm check (default true)" },
                    "full": { "type": "boolean", "description": "Return full raw findings array instead of compact grouped summary (default false)" }
                }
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

fn compact_skill_report(r: &SkillReport) -> Value {
    json!({
        "name": scanner::sanitize_for_agent(&r.name, 120),
        "path": scanner::sanitize_for_agent(&r.path, 240),
        "risk": r.risk,
        "files": r.files,
        "scanned_files": r.scanned_files,
        "truncated": r.truncated,
        "findings_count": r.findings.len(),
        "findings_grouped": group_findings_compact(&r.findings),
    })
}

fn sanitize_skill_report(r: &SkillReport) -> SkillReport {
    let mut out = r.clone();
    out.name = scanner::sanitize_for_agent(&r.name, 120);
    out.path = scanner::sanitize_for_agent(&r.path, 240);
    out.findings = sanitize_findings_vec(&r.findings);
    out
}

fn compact_clone_report(r: &CloneAuditReport) -> Value {
    json!({
        "url": scanner::sanitize_for_agent(&r.url, 240),
        "owner": r.owner.as_deref().map(|s| scanner::sanitize_for_agent(s, 100)),
        "repo": r.repo.as_deref().map(|s| scanner::sanitize_for_agent(s, 100)),
        "head_sha": r.head_sha,
        "risk": r.risk,
        "total_files": r.total_files,
        "scanned_files": r.scanned_files,
        "total_scannable_files": r.total_scannable_files,
        "partial_scan": r.partial_scan,
        "scanned_assets": r.scanned_assets,
        "github_meta_status": r.github_meta_status,
        "github_meta": r.github_meta,
        "github_owner_status": r.github_owner_status,
        "github_owner": r.github_owner,
        "findings_count": r.findings.len(),
        "findings_grouped": group_findings_compact(&r.findings),
        "deps_present": r
            .deps_present
            .iter()
            .map(|s| scanner::sanitize_for_agent(s, 120))
            .collect::<Vec<_>>(),
        "duration_ms": r.duration_ms,
    })
}

fn compact_repo_report(r: &RepoReport) -> Value {
    json!({
        "name": scanner::sanitize_for_agent(&r.name, 120),
        "path": scanner::sanitize_for_agent(&r.path, 240),
        "branch": r.branch.as_deref().map(|s| scanner::sanitize_for_agent(s, 120)),
        "risk": r.risk,
        "ancestry": r.ancestry,
        "dirty": r.dirty,
        "head_sha": r.head_sha,
        "upstream_sha": r.upstream_sha,
        "behind": r.behind,
        "commits_count": r.commits.len(),
        "changed_files_count": r.changed_files.len(),
        "deps_changed": r
            .deps_changed
            .iter()
            .map(|s| scanner::sanitize_for_agent(s, 120))
            .collect::<Vec<_>>(),
        "findings_count": r.findings.len(),
        "findings_grouped": group_findings_compact(&r.findings),
        "error": r.error.as_deref().map(|s| scanner::sanitize_for_agent(s, 240)),
    })
}

fn sanitize_findings_vec(findings: &[Finding]) -> Vec<Finding> {
    findings
        .iter()
        .map(|f| Finding {
            severity: f.severity,
            layer: f.layer.clone(),
            code: f.code.clone(),
            title: scanner::sanitize_for_agent(&f.title, 200),
            detail: scanner::sanitize_for_agent(&f.detail, 400),
            file: f.file.as_deref().map(|s| scanner::sanitize_for_agent(s, 200)),
            line: f.line,
            snippet: f
                .snippet
                .as_deref()
                .map(|s| scanner::sanitize_for_agent(s, 240)),
        })
        .collect()
}

fn sanitize_commit_info(c: &git::CommitInfo) -> git::CommitInfo {
    git::CommitInfo {
        sha: c.sha.clone(),
        author_name: scanner::sanitize_for_agent(&c.author_name, 100),
        author_email: scanner::sanitize_for_agent(&c.author_email, 120),
        timestamp: c.timestamp,
        sig_status: c.sig_status.clone(),
        subject: scanner::sanitize_for_agent(&c.subject, 200),
    }
}

fn sanitize_clone_report(r: &CloneAuditReport) -> CloneAuditReport {
    let mut out = r.clone();
    out.url = scanner::sanitize_for_agent(&r.url, 240);
    out.normalized_url = scanner::sanitize_for_agent(&r.normalized_url, 240);
    out.owner = r.owner.as_deref().map(|s| scanner::sanitize_for_agent(s, 100));
    out.repo = r.repo.as_deref().map(|s| scanner::sanitize_for_agent(s, 100));
    out.head_commit = r.head_commit.as_ref().map(sanitize_commit_info);
    out.findings = sanitize_findings_vec(&r.findings);
    out.deps_present = r
        .deps_present
        .iter()
        .map(|s| scanner::sanitize_for_agent(s, 120))
        .collect();
    out
}

fn sanitize_repo_report(r: &RepoReport) -> RepoReport {
    let mut out = r.clone();
    out.name = scanner::sanitize_for_agent(&r.name, 120);
    out.path = scanner::sanitize_for_agent(&r.path, 240);
    out.remote = r.remote.as_deref().map(|s| scanner::sanitize_for_agent(s, 240));
    out.owner = r.owner.as_deref().map(|s| scanner::sanitize_for_agent(s, 100));
    out.branch = r.branch.as_deref().map(|s| scanner::sanitize_for_agent(s, 120));
    out.upstream_ref = r
        .upstream_ref
        .as_deref()
        .map(|s| scanner::sanitize_for_agent(s, 120));
    out.commits = r.commits.iter().map(sanitize_commit_info).collect();
    out.changed_files = r
        .changed_files
        .iter()
        .map(|cf| git::ChangedFile {
            status: cf.status.clone(),
            path: scanner::sanitize_for_agent(&cf.path, 200),
            old_path: cf
                .old_path
                .as_deref()
                .map(|s| scanner::sanitize_for_agent(s, 200)),
            new_mode: cf.new_mode.clone(),
            new_oid: cf.new_oid.clone(),
        })
        .collect();
    out.findings = sanitize_findings_vec(&r.findings);
    out.deps_changed = r
        .deps_changed
        .iter()
        .map(|s| scanner::sanitize_for_agent(s, 120))
        .collect();
    out.error = r.error.as_deref().map(|s| scanner::sanitize_for_agent(s, 240));
    out
}

fn opt_bool(args: &Value, key: &str, default: bool) -> std::result::Result<bool, DispatchErr> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(DispatchErr::InvalidParams(format!(
            "invalid `{key}`: expected boolean"
        ))),
    }
}

fn opt_u64(args: &Value, key: &str, default: u64) -> std::result::Result<u64, DispatchErr> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| DispatchErr::InvalidParams(format!("invalid `{key}`: expected non-negative integer"))),
    }
}

fn req_nonempty_str<'a>(args: &'a Value, key: &str) -> std::result::Result<&'a str, DispatchErr> {
    let raw = args
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| DispatchErr::InvalidParams(format!("missing or non-string `{key}`")))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DispatchErr::InvalidParams(format!(
            "invalid `{key}`: must not be empty"
        )));
    }
    Ok(trimmed)
}

fn opt_nonempty_str<'a>(
    args: &'a Value,
    key: &str,
) -> std::result::Result<Option<&'a str>, DispatchErr> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(DispatchErr::InvalidParams(format!(
                    "invalid `{key}`: must not be empty"
                )))
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(DispatchErr::InvalidParams(format!(
            "invalid `{key}`: expected string"
        ))),
    }
}

fn opt_nonempty_str_vec(
    args: &Value,
    key: &str,
) -> std::result::Result<Vec<String>, DispatchErr> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    DispatchErr::InvalidParams(format!("invalid `{key}`: every item must be a string"))
                })?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(DispatchErr::InvalidParams(format!(
                        "invalid `{key}`: entries must not be empty"
                    )));
                }
                out.push(trimmed.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(DispatchErr::InvalidParams(format!(
            "invalid `{key}`: expected array of strings"
        ))),
    }
}

fn recommended_action(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::UpToDate => "No update available.",
        RiskLevel::Green => "Proceed using the guarded frisk operation if needed.",
        RiskLevel::Yellow => "Review the findings before approving checkout or pull.",
        RiskLevel::Red => "Keep checkout or pull blocked. Review the findings with the user.",
        RiskLevel::Error => "Resolve the scan error and rerun before proceeding.",
    }
}

fn dispatch_tool(name: &str, args: &Value, cfg: &Config) -> std::result::Result<(Value, bool), DispatchErr> {
    match name {
        "frisk_audit_repo" => {
            let url = req_nonempty_str(args, "url")?;
            if url.starts_with('-') {
                return Err(DispatchErr::InvalidParams(
                    "invalid `url`: must not start with `-`".into(),
                ));
            }
            let check_meta = opt_bool(args, "check_github_meta", cfg.check_github_meta)?;
            let full = opt_bool(args, "full", false)?;
            let report = clone_audit::audit_url(
                url,
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                    cooldown_hours: cfg.cooldown_hours,
                },
            )?;
            let mut out = if full {
                serde_json::to_value(sanitize_clone_report(&report))?
            } else {
                compact_clone_report(&report)
            };
            out["recommended_action"] = json!(recommended_action(report.risk));
            // Audit succeeded; RED is a data verdict inside `risk`, NOT a tool execution error.
            Ok((out, false))
        }

        "frisk_audit_skill" => {
            let source = opt_nonempty_str(args, "source")?;
            let path = opt_nonempty_str(args, "path")?;
            if source.is_some() == path.is_some() {
                return Err(DispatchErr::InvalidParams(
                    "provide exactly one of `source` or `path`".into(),
                ));
            }
            let full = opt_bool(args, "full", false)?;
            if let Some(path) = path {
                if path.starts_with('-') {
                    return Err(DispatchErr::InvalidParams(
                        "invalid `path`: must not start with `-`".into(),
                    ));
                }
                let report = skills::audit_skill_dir(Path::new(path))?;
                let mut out = if full {
                    serde_json::to_value(sanitize_skill_report(&report))?
                } else {
                    compact_skill_report(&report)
                };
                out["recommended_action"] = json!(recommended_action(report.risk));
                return Ok((out, false));
            }
            let url = source.unwrap_or_default();
            if url.starts_with('-') {
                return Err(DispatchErr::InvalidParams(
                    "invalid `source`: must not start with `-`".into(),
                ));
            }
            let check_meta = opt_bool(args, "check_github_meta", cfg.check_github_meta)?;
            let report = clone_audit::audit_url(
                url,
                &CloneAuditOptions {
                    check_github_meta: check_meta,
                    run_external: cfg.external_scanners,
                    cooldown_hours: cfg.cooldown_hours,
                },
            )?;
            let mut out = if full {
                serde_json::to_value(sanitize_clone_report(&report))?
            } else {
                compact_clone_report(&report)
            };
            out["recommended_action"] = json!(recommended_action(report.risk));
            Ok((out, false))
        }

        "frisk_clone" => {
            let url = req_nonempty_str(args, "url")?;
            let dest = req_nonempty_str(args, "dest")?;
            if url.starts_with('-') {
                return Err(DispatchErr::InvalidParams(
                    "invalid `url`: must not start with `-`".into(),
                ));
            }
            if dest.starts_with('-') {
                return Err(DispatchErr::InvalidParams(
                    "invalid `dest`: must not start with `-`".into(),
                ));
            }
            let allow_yellow = opt_bool(args, "allow_yellow", false)?;
            let check_meta = opt_bool(args, "check_github_meta", cfg.check_github_meta)?;
            let full = opt_bool(args, "full", false)?;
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
                serde_json::to_value(sanitize_clone_report(&report))?
            } else {
                compact_clone_report(&report)
            };
            Ok((
                json!({
                    "cloned": cloned,
                    "dest": scanner::sanitize_for_agent(dest, 240),
                    "report": rep_val,
                    "recommended_action": if cloned { "Checkout completed." } else { recommended_action(report.risk) }
                }),
                !cloned,
            ))
        }

        "frisk_check_fleet" => {
            let roots_raw = opt_nonempty_str_vec(args, "roots")?;
            let roots: Vec<PathBuf> = if !roots_raw.is_empty() {
                roots_raw.into_iter().map(PathBuf::from).collect()
            } else if !cfg.roots.is_empty() {
                cfg.roots.clone()
            } else {
                vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
            };
            let repo_filter: Vec<String> = opt_nonempty_str_vec(args, "repos")?
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect();
            let no_fetch = opt_bool(args, "no_fetch", false)?;
            let cooldown = opt_u64(args, "cooldown_hours", cfg.cooldown_hours)?;
            let full = opt_bool(args, "full", false)?;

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
                let mut sanitized = Vec::with_capacity(reports.len());
                for report in &reports {
                    let mut entry = serde_json::to_value(sanitize_repo_report(report))?;
                    entry["recommended_action"] = json!(recommended_action(report.risk));
                    sanitized.push(entry);
                }
                return Ok((json!(sanitized), false));
            }
            let red = reports.iter().filter(|r| r.risk == RiskLevel::Red).count();
            let yellow = reports.iter().filter(|r| r.risk == RiskLevel::Yellow).count();
            let green = reports.iter().filter(|r| r.risk == RiskLevel::Green).count();
            let errors = reports.iter().filter(|r| r.risk == RiskLevel::Error).count();
            let up_to_date = reports.iter().filter(|r| r.risk == RiskLevel::UpToDate).count();
            let compact: Vec<Value> = reports.iter().map(compact_repo_report).collect();
            Ok((
                json!({
                    "summary": {
                        "total": reports.len(),
                        "red": red,
                        "yellow": yellow,
                        "green": green,
                        "up_to_date": up_to_date,
                        "errors": errors
                    },
                    "recommended_action": if reports.is_empty() {
                        "Verify that the workspace roots contain tracked repositories."
                    } else {
                        recommended_action(reports.iter().map(|r| r.risk).max().unwrap_or(RiskLevel::UpToDate))
                    },
                    "repos": compact
                }),
                false,
            ))
        }

        "frisk_inspect" => {
            let query = req_nonempty_str(args, "repo")?.to_lowercase();
            let no_fetch = opt_bool(args, "no_fetch", true)?;
            let include_diff = opt_bool(args, "include_diff", false)?;
            let full = opt_bool(args, "full", false)?;

            let roots = if !cfg.roots.is_empty() {
                cfg.roots.clone()
            } else {
                vec![std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))]
            };
            let discovered = git::discover_repos(&roots, cfg, false);
            let target = if let Some(exact) = discovered
                .iter()
                .find(|r| r.name.to_lowercase() == query)
            {
                exact.clone()
            } else {
                let matches: Vec<_> = discovered
                    .into_iter()
                    .filter(|r| r.name.to_lowercase().contains(&query))
                    .collect();
                match matches.len() {
                    0 => {
                        return Err(DispatchErr::Execution(anyhow::anyhow!(
                            "repository matching `{query}` not found"
                        )));
                    }
                    1 => matches.into_iter().next().unwrap(),
                    _ => {
                        let names: Vec<String> = matches
                            .iter()
                            .map(|r| scanner::sanitize_for_agent(&r.name, 60))
                            .collect();
                        return Err(DispatchErr::Execution(anyhow::anyhow!(
                            "ambiguous repository `{query}`: matches {names:?}"
                        )));
                    }
                }
            };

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
                            .map(|d| scanner::sanitize_multiline_for_agent(&d, 8_000))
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
                serde_json::to_value(sanitize_repo_report(&report))?
            } else {
                compact_repo_report(&report)
            };
            Ok((
                json!({
                    "report": rep_val,
                    "sanitized_diff": diff_excerpt,
                    "recommended_action": recommended_action(report.risk)
                }),
                false,
            ))
        }

        "frisk_pull_green" => {
            let filter: Vec<String> = opt_nonempty_str_vec(args, "repos")?
                .into_iter()
                .map(|s| s.to_lowercase())
                .collect();
            let allow_yellow = opt_bool(args, "allow_yellow", false)?;
            let dry_run = opt_bool(args, "dry_run", false)?;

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
                            .any(|f| r.name.to_lowercase() == *f || r.name.to_lowercase().contains(f))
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
            let mut any_failed = false;
            for r in reports {
                let safe_name = scanner::sanitize_for_agent(&r.name, 120);
                if r.risk == RiskLevel::UpToDate {
                    continue;
                }
                let allowed = r.risk == RiskLevel::Green
                    || (r.risk == RiskLevel::Yellow && allow_yellow && !filter.is_empty());
                if !allowed || r.dirty {
                    results.push(json!({
                        "repo": safe_name,
                        "status": if r.dirty { "skipped_dirty" } else { "blocked" },
                        "risk": r.risk,
                        "recommended_action": if r.dirty { "Review the working tree changes before pulling." } else { recommended_action(r.risk) }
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
                        "repo": safe_name,
                        "status": "dry_run",
                        "before_sha": before,
                        "after_sha": after
                    }));
                    continue;
                }
                let entry = LedgerEntry {
                    timestamp: Utc::now(),
                    action: LedgerAction::Pull,
                    repo_name: r.name.clone(),
                    repo_path: r.path.clone(),
                    branch: r.branch.clone(),
                    upstream_ref: Some(up_ref.clone()),
                    before_sha: before.clone(),
                    after_sha: after.clone(),
                    risk: format!("{:?}", r.risk).to_lowercase(),
                };
                match ledger::apply_pull(&entry) {
                    Ok(()) => {
                        results.push(json!({
                            "repo": safe_name,
                            "status": "pulled",
                            "before_sha": before,
                            "after_sha": after,
                            "deps_changed": r
                                .deps_changed
                                .iter()
                                .map(|s| scanner::sanitize_for_agent(s, 120))
                                .collect::<Vec<_>>()
                        }));
                    }
                    Err(e) => {
                        any_failed = true;
                        results.push(json!({
                            "repo": safe_name,
                            "status": "failed",
                            "error": scanner::sanitize_for_agent(&e.to_string(), 200)
                        }));
                    }
                }
            }
            Ok((json!({
                "results": results,
                "recommended_action": "Review the per-repository pull outcomes."
            }), any_failed))
        }

        "frisk_undo" => {
            let repo = opt_nonempty_str(args, "repo")?;
            let target = ledger::apply_undo(repo, false)?;
            Ok((
                json!({
                    "undone": scanner::sanitize_for_agent(&target.repo_name, 120),
                    "rolled_back_from": target.after_sha,
                    "restored_sha": target.before_sha,
                    "recommended_action": "Rollback completed. Review the restored revision before updating again."
                }),
                false,
            ))
        }

        _ => Err(DispatchErr::InvalidParams(format!("unknown tool: {name}"))),
    }
}
