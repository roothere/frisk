# Security Policy

## Scope & Honest Threat Model

`frisk` is a **deterministic pre-clone and pre-pull static/heuristic gate** for AI coding agents and developers.

- **What `frisk` IS:** an early supply-chain checkpoint that scans untrusted Git repositories inside a `--no-checkout` quarantine (or unmerged `HEAD..@{u}` diff) before working-tree files hit your workspace.
- **Limits:** Frisk does not sandbox code. A `GREEN` verdict means the checks that ran raised no `YELLOW` or `RED` findings. Static checks can miss clean-looking malicious code, aged or hijacked repositories, and runtime-only payloads.

## Network Egress & Privacy

`frisk` can contact these services, depending on the operation:

- **Git:** requests go to the target remote when a command clones or fetches.
- **GitHub reputation:** clone and skill-source audits use `https://api.github.com/repos/<owner>/<repo>` for repository metadata and `https://api.github.com/users/<owner>` for owner metadata. If `GITHUB_TOKEN` or `GH_TOKEN` is set, these requests use it, and repositories with at least 50 stars can also be checked via `/repos/<owner>/<repo>/stargazers`. Requests have a 4-second timeout. Successful repository lookups without a token are cached locally for 5 minutes; successful owner lookups are cached for 6 hours. Use `--no-github-meta` on `clone` or `hook`, or set `check_github_meta = false` in local config to disable these lookups.
- **Setup:** `frisk init` can use the installed GitHub CLI to look up the active GitHub login (`gh api user`) for its own-repository filter.
- **Dependency checks:** `--external` or `external_scanners = true` enables native `https://api.osv.dev/v1/querybatch` lookups and allows supported external scanners to run when available. `frisk doctor --online` separately probes GitHub rate limits and OSV reachability.
- **Explanations:** `frisk explain` sends the findings, commit metadata, and a bounded, sanitized diff excerpt to your configured OpenAI-compatible endpoint.

Frisk sends no telemetry. Policy suppressions (`[policy]`) come from your local `config.toml`; a scanned repository cannot suppress its own findings via project config or `.friskignore`.

## Reporting Bypasses or Vulnerabilities

Security reports — especially **hook parser bypasses**, **shell-quoting/wrapper evasions**, **false negatives on real-world droppers**, and **prompt-injection escapes** — are warmly welcomed:

- Please use GitHub **Private Vulnerability Reporting** (Security tab → Report a vulnerability) on `roothere/frisk` so we can reproduce, patch, add regression fixtures, and credit you cleanly.
- If private reporting is unavailable, open a minimal issue requesting a private contact channel without posting active exploit payloads targeting third parties.
