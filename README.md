<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/frisk-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/frisk-hero-light.svg">
  <img alt="frisk — Pre-clone Git quarantine for AI agents" src="docs/assets/frisk-hero-dark.svg" width="900">
</picture>

<br><br>

[![CI](https://github.com/roothere/frisk/actions/workflows/ci.yml/badge.svg)](https://github.com/roothere/frisk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/roothere/frisk?color=8957e5)](https://github.com/roothere/frisk/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-238636.svg)](LICENSE)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-1f6feb.svg)](Cargo.toml)
[![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-8957e5.svg)](llms.txt)

<p>
  <a href="https://roothere.github.io/frisk/">Website</a> ·
  <a href="#try-it-in-5-seconds-offline">Offline Demo</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#for-humans-cli--hooks">For Humans</a> ·
  <a href="#for-ai-agents-mcp--llmstxt">For AI Agents</a> ·
  <a href="docs/detections.md">Detections</a> ·
  <a href="#how-frisk-compares">Compare</a> ·
  <a href="#frequently-asked-questions">FAQ</a> ·
  <a href="#install--verify">Install</a>
</p>

<img src="docs/assets/frisk-demo.gif" alt="Real frisk demo: clean control passes GREEN in 0.24s, hostile lure blocked RED with 6 findings, and Claude Code PreToolUse hook denies git -c core.sshCommand RCE" width="900">

<sub><i>100% real terminal output from <code>frisk demo --offline</code> and <code>frisk hook --harness claude</code> — zero LLM required.</i></sub>

</div>

---

# frisk — Pre-Clone Git Quarantine & MCP Security Gate for AI Coding Agents

**frisk** is a single-binary (~5.5 MB, MIT-licensed) Rust security gate that scans untrusted Git and GitHub repositories inside a `--no-checkout` quarantine before working-tree files touch your workspace. It intercepts risky `git clone`, `gh repo clone`, `git pull`, and VCS package installs across **7 AI coding harnesses** (Claude Code, Gemini CLI, Cursor, Codex CLI, Windsurf, GitHub Copilot CLI, Kiro CLI) and ships a built-in **MCP `2025-11-25`** server — passing normal shell commands in **~10 ms** and auditing local repositories in **~95 ms** with **zero LLM requirement**.

- **`dcg`** stops AI coding agents from *destroying* your machine (`rm -rf`, `git reset --hard`).
- **`frisk`** stops AI coding agents from *infecting* your machine (`git clone`, `gh repo clone`, `git fetch`/`pull`, `npm install owner/repo`).

> **Trust contract:** **`GREEN` means no known indicator was found — not that a repository is guaranteed safe.** `frisk` is a fast deterministic static/heuristic gate; pair it with OS isolation, `dcg`, and `pmg`. See [SECURITY.md](SECURITY.md).

---

## Try It in 5 Seconds (Offline, Zero Config Changes)

Before touching any agent settings, test `frisk` against inert local fixtures (nothing is executed, nothing is installed, temp directory auto-cleans):

```bash
frisk demo --offline
```

It creates two temporary local Git repos (`demo-clean-lib` and `demo-hostile-lure` with `.vscode/tasks.json`, a disguised `.woff2` JS dropper, invisible `U+E0042` Unicode Tag smuggling in `SKILL.md`, and `npm postinstall` `curl | sh`), scans both inside `--no-checkout` quarantine, and shows the exact verdicts.

---

## How It Works

<div align="center">
  <img src="docs/assets/how-it-works.svg" alt="How frisk works: Agent command -> raw-byte prefilter -> no-checkout quarantine 5-layer scan -> GREEN allow or RED sanitized deny" width="900">
</div>

In plain English:
1. **Intercepts before files touch disk:** When an AI agent (or you) runs `git clone`, `gh repo clone`, `git fetch`/`pull`, `npm i owner/repo`, `pip install git+...`, `npx degit`, or a GitHub `/archive/` download — even wrapped in `sudo`, `env`, `bash -xc`, or `pwsh -EncodedCommand` — `frisk` steps in first. Non-git commands (`ls`, `rg`, `git status`, `cargo test`) pass through in **<2 ms** via a zero-allocation byte prefilter.
2. **Quarantines with zero checkout:** Remote clones run with `--no-checkout --depth 1`, `core.hooksPath=/dev/null` (`NUL` on Windows), `core.fsmonitor=false`, `protocol.file.allow=never`, `GIT_NO_LAZY_FETCH=1`, and hard subprocess timeouts. No working-tree files are written to your workspace during scanning.
3. **Scans 5 deterministic layers in memory:** Blobs stream through `git cat-file --batch` into SIMD `aho-corasick` + `RegexSet` detectors + 4 KiB magic-byte asset checks + lockfile/OSV checks + server-observed GitHub `pushed_at` cooldown.
4. **Allows exact SHA or returns a sanitized deny:** Clean repos proceed (and `frisk pull --green` logs the exact SHA for instant `frisk undo`). Hostile repos are blocked and every filename, URL, and snippet in the denial is stripped of invisible Unicode Tags/BiDi so a malicious repo cannot prompt-inject your agent through error output.

---

## For Humans (CLI & Hooks)

### Automatic Agent Hooks (`frisk install-hooks`)
Native hook installers for **7 AI coding harnesses** — **Claude Code** (`PreToolUse`, `Bash|PowerShell`), **Gemini CLI** (`BeforeTool`), **Cursor** (`beforeShellExecution`), **Codex CLI** (`PreToolUse`), **Windsurf Cascade** (`pre_run_command`), **GitHub Copilot CLI** (`preToolUse`), and **Kiro CLI** (`PreToolUse`):

```bash
# Preview changes without modifying any files
frisk install-hooks --all-agents --dry-run

# Install once (supports --claude, --gemini, --cursor, --codex, --windsurf, --copilot, --kiro, --strict)
frisk install-hooks --all-agents

# Verify Git, local config, optional scanners, and installed hooks
frisk doctor
```

### Daily CLI Commands
```bash
frisk init --root /path/to/oss-repos            # Auto-detect your GitHub handle (auto-skips own repos)
frisk doctor [--online] [--json]                # Check Git, config, rules, scanners, and agent hooks
frisk clone --audit-only https://github.com/o/r # Quarantine audit without checking out any files (--sarif supported)
frisk clone https://github.com/o/r ./dest       # Audit in quarantine -> promote to ./dest only if clean
frisk check [--sarif]                           # Parallel pre-pull audit across all tracked OSS clones
frisk inspect <repo> --diff                     # Sanitized findings + flagged diff (--sarif supported)
frisk pull --green                              # Fast-forward GREEN repos only (hooks disabled + SHA ledger)
frisk undo --last                               # Instant rollback via local SHA ledger
```

---

## For AI Agents (`MCP` + `llms.txt`)

> **Machine-readable spec for agents:** read [`llms.txt`](llms.txt) directly for exact CLI flags, MCP schemas, hook JSON shapes, and exit codes in ~100 lines.

### Built-in Stdio MCP Server (`frisk mcp`)
Works with **any MCP client** (Claude Code, Codex CLI, Antigravity, Cursor, OpenCode, Kiro, Windsurf).
Speaks **MCP `2025-11-25`** (backward-negotiated to `2024-11-05`), ships proper `annotations` (`readOnlyHint` / `destructiveHint`), returns **compact grouped JSON by default** so fleet scans don't blow up your context window (pass `"full": true` for raw arrays), and sets `isError: false` on completed `RED` audits (verdict lives in `"risk": "red"`).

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

| MCP Tool | Mode | Purpose |
|---|---|---|
| `frisk_audit_repo` | Read-only | `--no-checkout` quarantine audit of any Git URL or `owner/repo` |
| `frisk_clone` | Write | Quarantine-audit and clone into `dest` ONLY if clean (refuses `RED`) |
| `frisk_check_fleet` | Read-only | Parallel scan of tracked local OSS repos (supports `repos` filter) |
| `frisk_inspect` | Read-only | Detailed findings + optional bounded sanitized diff for one repo |
| `frisk_pull_green` | Mutating | Fast-forward `GREEN` repos with hooks disabled + rollback SHA ledger |
| `frisk_undo` | Mutating | Roll back the latest pull (or a named repo) via the local SHA ledger |

---

## 5-Layer Defense Summary

Full rule catalog with examples and rule codes: **[docs/detections.md](docs/detections.md)**.

| Layer | What It Catches |
|---|---|
| **1. Time & Reputation** | Server-observed GitHub `pushed_at` cooldown (immune to `GIT_AUTHOR_DATE` backdating), committer+author timestamp check, `<7d` fresh repo, `disabled`/`archived` status, star-farm velocity anomaly (5m public cache) |
| **2. Identity & History** | `FORCE_PUSH_OR_DIVERGED`, `FIRST_TIME_AUTHOR` (vs 500-commit history), `SIGNATURE_DROP` |
| **3. Dev, IDE, Archive & AI Surfaces** | `.vscode/tasks.json` & `settings.json` RCE, Zed / JetBrains `.idea/` / Neovim editor payloads, `mise` / `flake.nix` / `justfile` task runners, Python startup hooks (`sitecustomize.py`, `conftest.py`, `noxfile.py`), `.devcontainer`, `.cargo/config.toml`, `.npmrc`, `.envrc`, `CMakeLists.txt`, MSBuild `<Exec>`, Unity `Editor/*.cs`, `pyproject.toml`, `.gitattributes`, content-verified `.gitmodules`, escaping symlinks, compiled binaries, **pure-Rust ZIP metadata audit** (ZipSlip / header mismatch / disguised executables), and **all 2026 AI configs** (`.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.opencode/`, `.kiro/`, `.roo/`, `.windsurf/`, `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `opencode.json`, `copilot-instructions.md`, `.mcp.json`) |
| **4. Payloads, Stego & Lockfiles** | Off-screen whitespace payloads, 4 KiB magic-byte check on fake `.woff2`/`.png`/`.ttf` assets, JS `_0x` / `Buffer.from` / `vm.runInContext` / PowerShell / Python `__import__`/`pickle`, **AI-CLI yolo-mode weaponization** (`claude --dangerously-skip-permissions`, `gemini --yolo`), **Shai-Hulud cred harvesters** & CI `/proc/*/mem` secret dumps, **CamoLeak Markdown image beacons** & reference secrets, Unicode Tag / Variation Selector / Hangul-Braille filler / BiDi Trojan Source smuggling, native GitHub Actions `pull_request_target` & expression injection checks, `package.json` lifecycle hooks & `bin` shadowing, plus offline lockfile auditing (untrusted URLs/registries, tarball package substitution, missing `integrity`, escaping `file:`/`path` deps, external override/lifecycle correlation) across 11 lockfile formats |
| **5. Private Rules, Policy & Threat Intel** | Local `~/.config/frisk/rules.toml` (never public) + strictly local `[policy]` suppressions (never hides `RED`, ignores repo-local configs) + built-in OSV.dev batch API (npm/pnpm/Yarn/Bun/Cargo/Python/Composer/Bundler; `MAL-*` → `RED`) + optional `zizmor` / `osv-scanner` (`--external`) + SARIF 2.1.0 output (`--sarif`) + optional BYO-LLM `frisk explain` |

---

## How `frisk` Compares

| Tool | Primary Control Point | Relationship to `frisk` |
|---|---|---|
| **`frisk`** | Pre-clone `--no-checkout` quarantine, pre-merge `HEAD..@{u}` audit, agent hooks & stdio MCP | Inbound Git repo gate; static/heuristic, not a sandbox |
| [`dcg`](https://github.com/Dicklesworthstone/destructive_command_guard) | Blocks destructive shell/Git/filesystem commands | Complementary — run together |
| [`pmg`](https://github.com/safedep/pmg) | Intercepts `npm`/`pip`/`uv` package registry installs | Complementary — guards dependency install after clone |
| [`zizmor`](https://github.com/zizmorcore/zizmor) | Deep static analysis for CI/CD workflows | Complementary — integrated optionally via `--external` |
| `snare` / `gitshield` | Repo-borne dropper scanners (obfuscated configs, fake fonts) | Overlapping dropper classes; `frisk` adds agent hooks, pre-pull SHA ledger & MCP |

---

## Frequently Asked Questions

### Does Microsoft Defender or antivirus already stop malicious Git repositories?
No. Endpoint antivirus targets known compiled malware binaries after files touch disk or execute. Modern developer supply-chain attacks rely on plain-text configuration files (`.vscode/tasks.json`, `package.json` `postinstall`, `.cargo/config.toml`, `conftest.py`, `.claude/` hooks) and hidden Unicode prompt injections (`SKILL.md`, `CLAUDE.md`) executed by trusted runtimes like `node`, `python`, or your AI agent — which antivirus ignores. `frisk` inspects these text, lockfile, ZIP-header, and GitHub-reputation signals inside `--no-checkout` quarantine *before* working-tree files are written.

### How do I stop Claude Code, Cursor, Codex, or Gemini CLI from cloning malicious repos?
Install `frisk` and run `frisk install-hooks --all-agents` (or target a single tool such as `--claude`, `--cursor`, `--codex`, `--gemini`, `--windsurf`, `--copilot`, or `--kiro`). `frisk` registers a shell pre-execution hook that passes normal commands (`git status`, `cargo test`, `ls`) in ~10 ms while intercepting `git clone`, `gh repo clone`, `git fetch`/`pull`, and Git-backed package installs to scan them in quarantine first.

### How does `frisk` differ from `dcg`, `pmg`, and `zizmor`?
Each covers a distinct layer of the workflow: `dcg` blocks destructive local commands (`rm -rf`, `git reset --hard`), `pmg` guards package registry installs (`npm`/`pip`/`uv`), `zizmor` performs deep static analysis on GitHub Actions workflows (and `frisk --external` invokes it automatically), and `frisk` guards untrusted Git repositories before clone or fast-forward pull.

### Does a `GREEN` verdict guarantee a repository is safe?
No. `GREEN` means none of `frisk`'s deterministic static, lockfile, archive, or GitHub-reputation indicators fired. Clean-looking custom backdoors and runtime-only payloads remain outside static analysis; pair `frisk` with OS isolation for high-risk untrusted code.

---

## Install & Verify

### Option 1 — Package Managers (Recommended)
```bash
# macOS / Linux (Homebrew)
brew install roothere/tap/frisk

# Windows (Scoop)
scoop bucket add roothere https://github.com/roothere/homebrew-tap
scoop install roothere/frisk

# Agent Skill & Claude Code Plugin (adds frisk skill & workflow guidance)
npx skills add roothere/frisk
# or inside Claude Code:
# /plugin install frisk --marketplace roothere/frisk
```

### Option 2 — Prebuilt Binary + SHA-256 Check
Download your platform archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/roothere/frisk/releases) (6 targets: Linux x86_64 gnu/musl, Linux aarch64, macOS Intel/Apple Silicon, Windows x86_64; every artifact ships with GitHub Artifact Attestations):

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf frisk-v0.3.0-<target>.tar.gz

# Windows (PowerShell)
Get-FileHash frisk-v0.3.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

### Option 3 — Build From Source (Rust 1.80+)
```bash
cargo install --git https://github.com/roothere/frisk --locked
```

<details>
<summary><strong>Private Custom Rules, Local Policy &amp; Exit Codes</strong></summary>

Add private local regex rules in `~/.config/frisk/rules.toml` (invisible to attackers inspecting public source):

```toml
[[rules]]
code = "INTERNAL_C2_INDICATOR"
severity = "red"
pattern = "evil-c2\\.example"
title = "Matched private threat-intel rule"
```

Suppress known non-critical noise strictly from your local `~/.config/frisk/config.toml` (`RED` findings and incomplete-scan warnings can never be suppressed, and repo-local config/ignore files are never honored):

```toml
[policy]
allow_codes = ["AI_AGENT_CONFIG_PRESENT"]
ignore_paths = ["fixtures/"]
```

| Mode | Exit `0` | Exit `2` | Exit `3` |
|---|---|---|---|
| CLI (`check`, `inspect`, `clone`) | `GREEN` / `UP_TO_DATE` / cloned | `YELLOW` warning | `RED` critical / blocked |
| Hook (`frisk hook`) | Pass-through OR structured JSON `deny` on stdout (Claude/Gemini/Cursor/Codex/Copilot/Kiro) | Fallback / Windsurf block | — |

</details>

---

## Security & License

- Threat model, network egress list, and vulnerability reporting: **[SECURITY.md](SECURITY.md)**
- Licensed under **[MIT](LICENSE)**
