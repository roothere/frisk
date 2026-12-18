use crate::git::{self, ChangedFile};
use crate::scanner::{Finding, Severity};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Optionally invokes `zizmor` (for GitHub workflows) and `osv-scanner` (for lockfiles)
/// against files extracted from `rev` into an isolated temp dir — zero working-tree touch.
pub fn run_external_scanners(repo: &Path, rev: &str, changed: &[ChangedFile]) -> Vec<Finding> {
    let mut findings = Vec::new();

    let workflow_paths: Vec<&str> = changed
        .iter()
        .filter(|c| c.status != "D")
        .map(|c| c.path.as_str())
        .filter(|p| {
            let low = p.to_lowercase().replace('\\', "/");
            (low.starts_with(".github/workflows/") || low.contains("/.github/workflows/"))
                && (low.ends_with(".yml") || low.ends_with(".yaml"))
        })
        .collect();

    if !workflow_paths.is_empty() && tool_exists("zizmor") {
        findings.extend(run_zizmor(repo, rev, &workflow_paths));
    }

    let lockfile_paths: Vec<&str> = changed
        .iter()
        .filter(|c| c.status != "D")
        .map(|c| c.path.as_str())
        .filter(|p| {
            let low = p.to_lowercase().replace('\\', "/");
            let name = low.rsplit('/').next().unwrap_or(&low);
            matches!(
                name,
                "package-lock.json"
                    | "pnpm-lock.yaml"
                    | "yarn.lock"
                    | "cargo.lock"
                    | "go.sum"
                    | "go.mod"
                    | "requirements.txt"
                    | "poetry.lock"
                    | "uv.lock"
            )
        })
        .collect();

    if !lockfile_paths.is_empty() && tool_exists("osv-scanner") {
        findings.extend(run_osv_scanner(repo, rev, &lockfile_paths));
    }

    findings
}

fn tool_exists(bin: &str) -> bool {
    Command::new(bin)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_zizmor(repo: &Path, rev: &str, paths: &[&str]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let mut extracted = Vec::new();
    for p in paths {
        if let Ok(bytes) = git::git_show_bytes(repo, rev, p) {
            let dest = tmp.path().join(p);
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&dest, bytes).is_ok() {
                extracted.push(dest);
            }
        }
    }
    if extracted.is_empty() {
        return Vec::new();
    }

    let mut cmd = Command::new("zizmor");
    cmd.args(["--offline", "--format", "json"]);
    for f in &extracted {
        cmd.arg(f);
    }

    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    if let Some(arr) = val.as_array() {
        let mut critical_idents = Vec::new();
        let mut high = 0usize;
        for item in arr {
            let ident = item
                .get("ident")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sev = item
                .pointer("/determinations/severity")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(
                ident,
                "template-injection" | "dangerous-triggers" | "unsecure-commands" | "bot-conditions"
            ) && (sev.eq_ignore_ascii_case("High") || sev.eq_ignore_ascii_case("Critical"))
            {
                critical_idents.push(ident.to_string());
            } else if sev.eq_ignore_ascii_case("High") || sev.eq_ignore_ascii_case("Critical") {
                high += 1;
            }
        }
        if !critical_idents.is_empty() {
            critical_idents.sort();
            critical_idents.dedup();
            return vec![Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_RISK".into(),
                // GitHub Actions workflows execute on GitHub CI runners, not on local clone —
                // surface as Yellow advisory so clean OSS repos (e.g. ripgrep/zod) are not false-blocked.
                severity: Severity::Yellow,
                title: format!(
                    "zizmor flagged CI workflow risk: {}",
                    critical_idents.join(", ")
                ),
                detail: format!("Scanned {} workflow file(s) in quarantine (runs on GitHub CI, not local clone)", extracted.len()),
                file: paths.first().map(|s| s.to_string()),
                line: None,
                snippet: None,
            }];
        } else if high > 0 {
            return vec![Finding {
                layer: "external:zizmor".into(),
                code: "ZIZMOR_WORKFLOW_FINDING".into(),
                severity: Severity::Yellow,
                title: format!("zizmor flagged {} high-severity CI workflow finding(s)", high),
                detail: format!("Scanned {} workflow file(s) in quarantine", extracted.len()),
                file: paths.first().map(|s| s.to_string()),
                line: None,
                snippet: None,
            }];
        }
    }
    Vec::new()
}

fn run_osv_scanner(repo: &Path, rev: &str, paths: &[&str]) -> Vec<Finding> {
    let Ok(tmp) = tempfile::tempdir() else {
        return Vec::new();
    };
    let mut extracted = 0usize;
    for p in paths {
        if let Ok(bytes) = git::git_show_bytes(repo, rev, p) {
            let dest = tmp.path().join(p);
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&dest, bytes).is_ok() {
                extracted += 1;
            }
        }
    }
    if extracted == 0 {
        return Vec::new();
    }

    let Ok(out) = Command::new("osv-scanner")
        .args(["scan", "source", "--format", "json", "-r"])
        .arg(tmp.path())
        .output()
    else {
        return Vec::new();
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout) else {
        return Vec::new();
    };

    let mut mal_ids: Vec<String> = Vec::new();
    let mut cve_count = 0usize;
    if let Some(results) = val.get("results").and_then(|r| r.as_array()) {
        for r in results {
            if let Some(pkgs) = r.get("packages").and_then(|p| p.as_array()) {
                for pkg in pkgs {
                    if let Some(vulns) = pkg.get("vulnerabilities").and_then(|v| v.as_array()) {
                        for v in vulns {
                            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
                            if id.starts_with("MAL-") {
                                mal_ids.push(id.to_string());
                            } else {
                                cve_count += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out_findings = Vec::new();
    if !mal_ids.is_empty() {
        mal_ids.sort();
        mal_ids.dedup();
        out_findings.push(Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_MALICIOUS_PACKAGE".into(),
            severity: Severity::Red,
            title: format!(
                "osv-scanner detected {} CONFIRMED MALICIOUS package(s): {}",
                mal_ids.len(),
                mal_ids.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
            ),
            detail: format!("Matched OpenSSF Malicious Packages (MAL-*) across {} lockfile(s)", extracted),
            file: paths.first().map(|s| s.to_string()),
            line: None,
            snippet: None,
        });
    }
    if cve_count > 0 {
        out_findings.push(Finding {
            layer: "external:osv-scanner".into(),
            code: "OSV_VULNERABILITY".into(),
            severity: Severity::Yellow,
            title: format!(
                "osv-scanner detected {} known dependency vulnerability advisory(ies)",
                cve_count
            ),
            detail: format!("Scanned {} lockfile(s) against OSV.dev in quarantine", extracted),
            file: paths.first().map(|s| s.to_string()),
            line: None,
            snippet: None,
        });
    }
    out_findings
}
