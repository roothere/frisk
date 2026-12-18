# frisk

**Pat down every GitHub repo before your AI agent touches it.**

`dcg` stops AI coding agents from *destroying* your machine (`rm -rf`, `git reset --hard`).
**`frisk` stops AI coding agents from *infecting* your machine (`git clone`, `gh repo clone`, `git pull`).**

One single ~4.6 MB Rust binary. Zero runtime dependencies. Install it once as a **`PreToolUse` hook** and/or **stdio MCP server** — and never manually babysit `git clone` or `git pull` again.

---

## How It Works (Zero Manual Babysitting)

### 1. Invisible `PreToolUse` Hook (`frisk install-hooks`)
Whenever **Claude Code, Codex CLI, Gemini CLI, Cursor, or OpenCode** tries to execute `git clone <url>`, `gh repo clone <owner/repo>`, or `git pull`:

- Non-git commands exit in **<2 ms** (invisible pass-through).
- `git clone` / `gh repo clone` → `frisk` clones into an isolated **`--no-checkout --depth 1` quarantine** (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.file.allow=never` — **zero files hit your disk**), checks GitHub repo age & star-farm anomalies, inspects binary asset magic bytes, and scans all code/config/AI-skill blobs in memory.
- `git pull` → `frisk` runs a hardened `git fetch` and audits the unmerged diff `HEAD..@{u}` **before merge**.
- **GREEN** → transparent pass-through.
- **RED** (or **YELLOW** in `--strict` mode) → **hard blocks** the tool call (`permissionDecision: "deny"`, exit `2`) and returns strictly sanitized findings (stripping invisible Unicode Tags/BiDi so a poisoned repo cannot prompt-inject the agent via error output).

```bash
# Install once for Claude Code (and/or --gemini / --all-agents)
frisk install-hooks --claude
```

### 2. Built-in Zero-Dependency MCP Server (`frisk mcp`)
Just tell your agent *"safely check and update all my cloned OSS repos"* or *"audit this repo before installing"*:

```json
{
  "mcpServers": {
    "frisk": {
      "command": "frisk",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `frisk_audit_repo` — `--no-checkout` quarantine audit of any Git URL before cloning
- `frisk_clone` — quarantine-audit + clone ONLY if clean (hard-refuses `RED`)
- `frisk_check_fleet` — parallel scan of all third-party OSS clones (auto-skips your own personal/private repos)
- `frisk_inspect` — sanitized deep-dive findings + bounded diff
- `frisk_pull_green` — fast-forward update `GREEN` repos with Git hooks disabled + rollback SHA ledger
- `frisk_undo` — instant rollback via local SHA ledger

---

## What `frisk` Catches (5-Layer Defense, 0 LLM Required)

| Layer | Threat Class | Why Attackers Can't Easily Bypass It |
|---|---|---|
| **1. Time & Reputation** | `COOLING_PERIOD` (<72h), `FRESH_GITHUB_REPO` (<7d), `STAR_FARM_SUSPECT` | Structural invariants — hijacked accounts & fresh lures cannot forge 72h+ history |
| **2. Identity & History** | `FORCE_PUSH_OR_DIVERGED`, `FIRST_TIME_AUTHOR`, `SIGNATURE_DROP` | Checked against local Git commit history before merge |
| **3. Dev & AI Attack Surface** | `.vscode/tasks.json`, `.claude/` / `.codex/` / `.agents/` hooks, `SKILL.md` / `AGENTS.md` / `CLAUDE.md`, `.mcp.json`, `.gitattributes` smudge filters, `.gitmodules`, workflows, compiled binaries | Attackers *must* touch an execution surface to auto-run code on open/install |
| **4. Payload, Obfuscation & Snare Droppers** | **Off-screen whitespace-padded payloads** (`postcss.config.js` / `vite.config.ts`), **fake assets disguised as `.woff2`/`.png`/`.jpg`/`.ttf`** (magic-byte mismatch + script/PE/ELF check), **JS obfuscator (`_0x...`), hex/unicode escape cascades (`\xNN`), split-string evasion (`'child_'+'process'`), high-entropy eval/exec blobs**, `setup.py` / `build.rs` / bundler-config shell & network execution, Trojan Source BiDi (`U+202E`), **Unicode Tag prompt-injection smuggling (`U+E0000..U+E007F`)**, zero-width clusters, `package.json` `preinstall`/`postinstall`, `curl\|sh`, `irm\|iex`, `powershell -enc`, reverse shells, credential/browser harvesting, Discord/Telegram/OAST webhooks | Diff-only (`+` lines) on pulls = low noise; magic-byte & entropy checks beat string evasion |
| **5. Private Rules & External Scanners** | Local private `~/.config/frisk/rules.toml` (invisible to public attackers) + built-in zero-disk OSV.dev batch API scanner (`MAL-*` OpenSSF Malicious Packages → `RED`, CVEs → `YELLOW`) across npm/pnpm/Cargo/PyPI/Go lockfiles + pluggable `zizmor` (workflow injection) & `osv-scanner` fallback extracted via `git cat-file --batch` + optional BYO-LLM `frisk explain`. Pair with [`safedep/pmg`](https://github.com/safedep/pmg) for `npm`/`pip`/`uv` install-time package guarding. | Combines private rules, threat-intel DBs, and semantic LLM review of obfuscated code |

---

## CLI Quick Reference

```bash
# Build & install from source (Rust 1.80+)
cargo install --path .

# One-time setup: auto-detects your GitHub handle to skip your personal/private repos
frisk init --root /path/to/oss-repos
frisk install-hooks --all-agents

# Quarantine-audit or safely clone any new repo
frisk clone --audit-only https://github.com/owner/repo
frisk clone https://github.com/owner/repo ./dest

# Fast parallel check & safe fleet update across all cloned OSS repos
frisk check
frisk inspect <repo> --diff
frisk pull --green
frisk undo --last
```

### Private Custom Rules (`~/.config/frisk/rules.toml`)
Add private regex rules that never live in this public repository:

```toml
[[rules]]
code = "INTERNAL_DOMAIN_LEAK"
severity = "red"
pattern = "evil-c2\\.example"
title = "Blocked internal threat indicator"
```

## Exit Codes
- `0` — Clean / `GREEN` / `CURRENT` (hook pass-through)
- `2` — `YELLOW` warning (or `PreToolUse` hook **DENY**)
- `3` — `RED` critical finding / force-push / malware indicator

## License

MIT — see [LICENSE](LICENSE).
