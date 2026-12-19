# Security Policy

## Scope & Honest Threat Model

`frisk` is a **deterministic pre-clone and pre-pull static/heuristic gate** for AI coding agents and developers.

- **What `frisk` IS:** an early supply-chain checkpoint that scans untrusted Git repositories inside a `--no-checkout` quarantine (or unmerged `HEAD..@{u}` diff) before working-tree files hit your workspace.
- **What `frisk` is NOT:** a sandbox, VM, antivirus, or formal proof of safety. **A `GREEN` verdict means no known indicator was detected — NOT that a repository is guaranteed safe.** Clean-looking malicious code, aged/hijacked repositories, and runtime-only payloads remain out of scope for static analysis alone. Pair `frisk` with command guardrails (`dcg`), package-install scanners (`pmg`), CI workflow analyzers (`zizmor`), and OS/container isolation where needed.

## Network Egress & Privacy

By default, `frisk` contacts only:
1. The target Git remote you (or your agent) explicitly asked to clone or fetch.
2. `https://api.github.com/repos/<owner>/<repo>` (4s timeout, 5m local cache) for GitHub repository age / server-observed `pushed_at` / star-farm signals (disable with `--no-github-meta`).
3. `https://api.osv.dev/v1/querybatch` only when `--external` / `external_scanners = true` is enabled (and `api.github.com/rate_limit` / `api.osv.dev` only when you explicitly pass `frisk doctor --online`).
4. Your configured OpenAI-compatible endpoint only when you explicitly run `frisk explain`.

No telemetry, analytics, or third-party cloud uploads exist. Policy suppressions (`[policy]`) are read strictly from your local `config.toml`; untrusted repositories cannot suppress findings via repo-local configs or `.friskignore`.

## Reporting Bypasses or Vulnerabilities

Security reports — especially **hook parser bypasses**, **shell-quoting/wrapper evasions**, **false negatives on real-world droppers**, and **prompt-injection escapes** — are warmly welcomed:

- Please use GitHub **Private Vulnerability Reporting** (Security tab → Report a vulnerability) on `roothere/frisk` so we can reproduce, patch, add regression fixtures, and credit you cleanly.
- If private reporting is unavailable, open a minimal issue requesting a private contact channel without posting active exploit payloads targeting third parties.
