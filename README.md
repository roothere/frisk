<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/frisk-hero-dark.svg">
  <img alt="frisk: Audit Git repos before checkout" src="docs/assets/frisk-hero-light.svg" width="900" height="293">
</picture>

[![CI](https://github.com/roothere/frisk/actions/workflows/ci.yml/badge.svg)](https://github.com/roothere/frisk/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/roothere/frisk?color=875810)](https://github.com/roothere/frisk/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-238636.svg)](LICENSE)
[![MCP 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-386362.svg)](llms.txt)

</div>

# frisk — Git quarantine for AI coding agents

**frisk** audits untrusted Git repositories before checkout and scans incoming Git changes before a pull merges them. It ships one MIT-licensed Rust binary with a CLI, hooks for **7 coding agents**, and a built-in **MCP `2025-11-25`** server. The audits use system Git and deterministic rules, with no LLM required.

**[Install](#install--verify)** · [Offline demo](#try-it-offline) · [CLI & hooks](#for-humans-cli--hooks) · [MCP](#for-ai-agents-mcp--llmstxt) · [Detection rules](docs/detections.md) · [Website](https://roothere.github.io/frisk/)

> **`GREEN` means the checks that ran raised no warnings or critical findings.** See the [threat model](SECURITY.md) for what this verdict covers.

## Try It Offline

If `frisk` is installed, run its offline demo before changing any agent settings:

```bash
frisk demo --offline
```

It scans three temporary Git repositories: a clean control, a repo with suspicious IDE and package files, and a prompt-only skill lure. The fixtures are inert and the temporary directory is cleaned up automatically.

<details>
<summary>Watch the recorded terminal demo</summary>

<img src="docs/assets/frisk-demo.gif" alt="Terminal recording of a clean fixture passing the audit and a suspicious fixture and command being blocked" width="900">

</details>

## How It Works

<div align="center">
  <img src="docs/assets/how-it-works.svg" alt="Clone workflow: audit Git objects in a no-checkout quarantine, then report GREEN, YELLOW, or RED" width="900" height="266">
</div>

1. **Check the request.** Installed agent hooks intercept Git clone and update commands, Git-backed package installs, and supported skill and plugin installers. Ordinary tool calls can pass a raw-byte prefilter before config is loaded.
2. **Audit Git objects.** Clone audits read from a temporary `--no-checkout` quarantine; pre-pull audits inspect incoming changes against local `HEAD`. Checks cover Git history, GitHub reputation when available, repository files, and dependencies. OSV lookups are opt-in.
3. **Apply the verdict.** `frisk clone --audit-only` reports findings without checking out files. `frisk clone` checks out the audited copy on `GREEN` by default. The clone hook instead allows or denies the original agent command: `YELLOW` produces a warning, or a block with `--strict`. Skill and plugin installs also block [specific reputation and incomplete-scan warnings](docs/detections.md#ai-skill--plugin-supply-chain-frisk-skills--install-gates) in default mode.

`frisk pull --green` fast-forwards approved updates and records their SHAs for `frisk undo`. Hook denials sanitize untrusted filenames, URLs, and snippets before returning them to the agent.

---

## For Humans (CLI & Hooks)

### Automatic Agent Hooks (`frisk install-hooks`)
Native hook installers for **7 AI coding harnesses** — **Claude Code** (`PreToolUse`), **Gemini CLI** (`BeforeTool`), **Cursor** (`beforeShellExecution`), **Codex CLI** (`PreToolUse`), **Windsurf Cascade** (`pre_run_command`), **GitHub Copilot CLI** (`preToolUse`), and **Kiro CLI** (`PreToolUse`). See the [setup guide](https://roothere.github.io/frisk/guides/claude-code-git-security/) for hook matchers and config paths.

```bash
# Preview changes without modifying any files
frisk install-hooks --all-agents --dry-run

# Install hooks (add --strict to block YELLOW clone warnings)
frisk install-hooks --all-agents

# Verify Git, local config, optional scanners, and installed hooks
frisk doctor
```

### Daily CLI Commands
```bash
frisk init --root ~/oss-repos                  # Set the scan root and auto-detect your GitHub handle
frisk doctor                                  # Check Git, config, optional scanners, and agent hooks
frisk clone --audit-only owner/repo            # Report findings without checkout
frisk clone owner/repo ./dest                  # Audit and check out the audited copy on GREEN
frisk check                                    # Audit incoming changes across tracked repositories
frisk inspect <repo> --diff                    # Show detailed findings and flagged diff hunks
frisk pull --green                             # Fast-forward GREEN repositories
frisk undo --last                              # Roll back the latest pull recorded in the local ledger
frisk skills audit --installed                 # Audit installed skills
frisk skills lock <reviewed-skill-dir>          # Record hashes for a reviewed skill
frisk skills verify                            # Check installed skills against recorded hashes
frisk mcp audit --listings <file>              # Audit MCP configs and saved tool definitions
frisk mcp lock --listings <file>               # Pin reviewed tool definitions to detect drift
frisk config audit                             # Audit agent configs and instruction files
frisk config lock <reviewed-config-file>        # Record hashes for a reviewed config
frisk config verify                            # Check agent configs against recorded hashes
frisk session-check                            # Verify skills and configs and audit MCP configs
```

Use `--sarif` with `clone --audit-only`, `check`, `inspect`, `skills audit`, `mcp audit`, or `config audit`. For `inspect`, use `--diff` and `--sarif` in separate invocations.

---

## For AI Agents (`MCP` + `llms.txt`)

> **Agent quick reference:** [`llms.txt`](llms.txt) covers CLI flags, MCP inputs, hook decisions, and exit codes.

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
| `frisk_audit_skill` | Read-only | Audit an installed skill `path` or remote skill `source` (`owner/repo`, skills.sh URL) for prompt-only malware |
| `frisk_clone` | Write | Check out the audited copy into `dest` on `GREEN`, or `YELLOW` with `allow_yellow`; refuses `RED` |
| `frisk_check_fleet` | Read-only | Parallel scan of tracked local OSS repos (supports `repos` filter) |
| `frisk_inspect` | Read-only | Detailed findings + optional bounded sanitized diff for one repo |
| `frisk_pull_green` | Mutating | Fast-forward `GREEN` repos with hooks disabled + rollback SHA ledger |
| `frisk_undo` | Mutating | Roll back the latest pull (or a named repo) via the local SHA ledger |

---

## 5-Layer Defense Summary

Full rule catalog with examples and rule codes: **[docs/detections.md](docs/detections.md)**.

| Layer | What It Catches |
|---|---|
| **1. Time & Reputation** | Commit and GitHub `pushed_at` cooldowns, fresh repositories, new and sparse owner profiles, low star counts, suspected star farming, and disabled or archived repositories |
| **2. Identity & History** | `FORCE_PUSH_OR_DIVERGED`, `FIRST_TIME_AUTHOR` (vs 500-commit history), `SIGNATURE_DROP` |
| **3. Dev, IDE, Archive & AI Surfaces** | Auto-executed IDE tasks, build hooks, submodule transports, escaping symlinks, compiled artifacts, ZIP metadata anomalies, agent instructions, and MCP and plugin configs |
| **4. Payloads, Obfuscation & Lockfiles** | Disguised assets, encoded payloads, hidden Unicode, prompt injection, credential harvesting, risky CI and lifecycle scripts, and offline checks for dependency source and path changes |
| **5. Private Rules, Policy & Threat Intel** | Local rules and non-critical suppressions, optional OSV.dev lookups and external scanners (`--external`), SARIF reports, and optional explanations via a configured LLM |

---

## Malicious AI Skills & Plugins (`skills.sh` / `npx skills add`)

`frisk` checks both skill instructions and bundled files, including prompt-only requests to download scripts or access credentials:

- **Install gate (hook):** intercepts `npx`/`bunx`/`pnpm dlx`/`npm exec skills add|install`, `claude plugin marketplace add`, and `gemini extensions install`; normalizes `owner/repo`, `owner/repo@skill`, GitHub tree URLs, and `https://skills.sh/<owner>/<repo>/<skill>` to a quarantine repo audit. `RED` blocks. `FRESH_GITHUB_REPO`, suspected star farming/bursts, and incomplete scans also block in default mode. Low-star, new/sparse-owner, and recent-push `YELLOW` findings are reported but do not block by themselves; `--strict` blocks other `YELLOW` findings too.
- **Strict AI instruction scanning:** primary skill/plugin instruction files (`SKILL.md`, `commands/*.md`, `agents/*.md`, plugin manifests and hooks) keep dropper and credential-harvest patterns at `RED`; bundle reference docs are scanned as `YELLOW` context. Legitimate HTTPS `curl | sh` lines whose URLs all point to a built-in vendor installer domain (rustup, bun, astral, docker, unity, claude.ai, etc.) or to your local `[policy] trusted_installer_domains` list downgrade to `YELLOW`; lookalike domains, `http://`, mixed URLs, and unknown hosts stay `RED`.
- **Scanner-bypass hardening:** decodes UTF-16/UTF-32 and BOM-prefixed `SKILL.md` files (binary/NUL-obfuscated AI instruction files become `UNSUPPORTED_ENCODING` `RED` instead of being skipped), reconstructs split-line/single-word instructions, decodes base64/hex instruction blobs (`ENCODED_HIDDEN_INSTRUCTION`), detects multilingual and concealment/stealth directives, scans bounded archive contents (ZIP/WHL/DOCX/XLSX/PPTX/ODT/TAR/TGZ and nested archives with virtual `outer!/member` paths), and flags poisoned or orphan `.pyc` bytecode (`BYTECODE_POISONING`).
- **Installed-skill lifecycle:** `frisk skills audit --installed` scans `~/.claude/skills`, `~/.agents/skills`, `.cursor`, `.codex`, `.gemini`, `.opencode`, `.kiro`, `.roo`, `.windsurf`, and `~/.claude/plugins` (and project-local equivalents); `frisk skills lock --installed` records SHA-256 hashes in `~/.config/frisk/skills-ledger.json`; `frisk skills verify` flags modified, missing, or unverified skills.
- **Runtime shell guard (hook):** blocks untrusted `curl|sh` / `wget|bash` / `irm|iex`, process substitution (`bash <(curl …)`), `eval "$(curl …)"`, PowerShell download cradles, and `base64 -d|sh`; trusted vendor HTTPS install lines are allowed with a `YELLOW` warning. Blocks risky MCP registration (`claude/codex/gemini mcp add` with remote URL, shell wrapper, or unpinned `npx -y`), ClawHub/OpenClaw skill installs, and editor extension installs (`code --install-extension`). Persistence guard blocks dangerous `git config` keys (`core.hooksPath`, `core.sshCommand`, `alias.*`, `credential.*`, `http.*`, …), writes to shell rc/SSH/Git/agent-config/autostart files, cron/systemd/schtasks/launchd/registry autostart, and `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES`/`NODE_OPTIONS --require`/`PYTHONSTARTUP`.
- **MCP audit & pinning:** `frisk mcp audit [--listings <file>]` scans active MCP configs (`~/.claude.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, project `.mcp.json`, …) for shell wrappers, remote endpoints, unpinned `npx -y` runners, sensitive filesystem args, auto-approve, and hardcoded secrets, and scans saved tool listings for tool-description poisoning, hidden Unicode, toxic read+egress flows, tool-name shadowing, and description/schema drift against pinned hashes (`frisk mcp lock --listings`).
- **Local agent config audit & integrity:** `frisk config audit` scans agent settings, hooks, and memory/instruction files (`CLAUDE.md`, `AGENTS.md`, rules, settings, `.claude/commands|agents|skills`) for wildcard permissions (`Bash(*)`, `Write(*)`, `allow: ["*"]`), skip-approval/full-access modes, malicious hook payloads, and hardcoded provider secrets (`SECRET_LEAK`, values never printed); `frisk config lock` / `frisk config verify` baseline them like skills. `frisk session-check` runs skill/config verification plus MCP config audit for SessionStart hooks.
- **Non-shell write guard:** the hook now matches `Write`/`Edit`/`MultiEdit`/`NotebookEdit` (Claude), `apply_patch` (Codex), and `write_file`/`replace` (Gemini). Writes to sensitive agent/SSH/Git/autostart paths are denied; writes to high-risk repo config/instruction files (`.vscode/tasks.json`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.mcp.json` payloads, hooks, CI, project files) are scanned in-flight and blocked on `RED`. `SKILL.md` frontmatter `allowed-tools` is checked against bundled scripts/shell instructions (`UNDECLARED_CAPABILITY`), and `skills audit --installed` flags cross-skill lethal-trifecta combinations (private-data access skill + egress skill).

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
Install `frisk` and run `frisk install-hooks --all-agents` (or target one client, such as `--claude`, `--cursor`, `--codex`, or `--gemini`). The hook audits supported clone and package sources in quarantine and checks incoming changes for Git updates.

### How does `frisk` differ from `dcg`, `pmg`, and `zizmor`?
`dcg` blocks destructive local commands, `pmg` guards package registry installs, and `zizmor` analyzes GitHub Actions workflows. `frisk` audits untrusted Git repositories before checkout or merge and can invoke `zizmor` when installed and external scanning is enabled, for example with `frisk clone --audit-only --external owner/repo`.

### Does a `GREEN` verdict guarantee a repository is safe?
No. `GREEN` means the checks that ran raised no `YELLOW` or `RED` findings. Availability of optional checks depends on your configuration and the data Frisk can read. See the [threat model](SECURITY.md).

### Does `frisk` protect against malicious AI skills and the `skills.sh` trend?
Yes, within the same trust contract. `frisk install-hooks --all-agents` makes the agent hook audit `npx skills add ...` / plugin marketplace sources before files are installed and denies shell commands that read agent/browser credential stores or upload secret paths. `frisk skills audit --installed` scans skills already on disk, and `frisk skills lock` / `verify` detect post-install tampering. Already-installed skills are not retroactively trusted: run `frisk skills audit --installed` first, then lock only what you reviewed.

---

## Install & Verify

Install Git alongside `frisk`. This README describes the current source tree; prebuilt archives contain the code from their release tag.

### Option 1 — Package Managers (Recommended)
```bash
# macOS / Linux (Homebrew)
brew install roothere/tap/frisk

# Windows (Scoop)
scoop bucket add roothere https://github.com/roothere/homebrew-tap
scoop install roothere/frisk
```

To add workflow guidance after installing the binary, run `npx skills add roothere/frisk`, or use these commands inside Claude Code:

```text
/plugin marketplace add roothere/frisk
/plugin install frisk@frisk-marketplace
```

### Option 2 — Prebuilt Binary + SHA-256 Check
Download your platform archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/roothere/frisk/releases) (Linux x86_64 gnu/musl and ARM64, macOS Intel and Apple Silicon, and Windows x86_64). Compare the hash of your download with the matching entry before extracting the archive:

```bash
# Linux (x86_64 GNU example)
sha256sum frisk-v0.4.0-x86_64-unknown-linux-gnu.tar.gz

# macOS (Apple Silicon example)
shasum -a 256 frisk-v0.4.0-aarch64-apple-darwin.tar.gz

# Windows (PowerShell)
Get-FileHash frisk-v0.4.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

### Option 3 — Build from Source

Use a current stable Rust toolchain. The dependencies in `Cargo.lock` require at least Rust 1.88:

```bash
cargo install --git https://github.com/roothere/frisk --locked
```

<details>
<summary><strong>Private Custom Rules, Local Policy &amp; Exit Codes</strong></summary>

Add private regex rules in `rules.toml` in Frisk's data directory. The default is `~/.config/frisk` on Linux (or under `$XDG_CONFIG_HOME`), `~/Library/Application Support/frisk` on macOS, and `%APPDATA%\frisk` on Windows. Use `FRISK_DATA_DIR` to change that directory or `FRISK_CONFIG` to select a different `config.toml`.

```toml
[[rules]]
code = "INTERNAL_C2_INDICATOR"
severity = "red"
pattern = "evil-c2\\.example"
title = "Matched private threat-intel rule"
```

Set `[policy]` in your local `config.toml`. `allow_codes` and `ignore_paths` filter SARIF results without changing verdicts or hook decisions. SARIF records each omission in `friskPolicySuppressions`; `RED`, `DIFF_TRUNCATED`, and `PARTIAL_SCAN_TRUNCATED` cannot be omitted.

```toml
[policy]
allow_codes = ["AI_AGENT_CONFIG_PRESENT"]
ignore_paths = ["fixtures/"]
trusted_installer_domains = ["downloads.acme.example"]
trusted_mcp_hosts = ["mcp.context7.com"]
trusted_mcp_servers = ["company-docs"]
```

`trusted_installer_domains` extends the built-in official vendor installer allowlist; matching requires HTTPS and every URL on the `curl | sh` line to be on a trusted domain (subdomains included). Entries may also include a path prefix (for example `github.com/acme-corp/tool` or `raw.githubusercontent.com/acme-corp/install`) to trust only that specific GitHub owner/repository installer path while keeping all other URLs on the same host `RED`. `trusted_mcp_hosts` and `trusted_mcp_servers` are explicit local allowlists for `frisk mcp audit` (`MCP_REMOTE_SERVER`, and `MCP_UNPINNED_RUNNER` for named servers); exact package pins such as `@scope/pkg@1.2.3` are accepted without allowlisting, while `@latest`, ranges, and unversioned packages remain `YELLOW`.

| Mode | Exit `0` | Exit `2` | Exit `3` |
|---|---|---|---|
| CLI (`check`, `inspect`, `clone --audit-only`) | `GREEN` / `UP_TO_DATE` | `YELLOW` warning | `RED` or scan `ERROR` |
| CLI (`clone` with checkout) | Checkout completed | `YELLOW`, checkout declined | `RED` or scan `ERROR`, checkout declined |
| Hook (`frisk hook`) | Pass-through or structured JSON denial on stdout (Claude, Gemini, Cursor, Codex, Copilot) | Denial on stderr (Kiro, Windsurf) | — |

Operational errors can exit `1`. See [`llms.txt`](llms.txt) for the hook stderr and stdout contract.

</details>

---

## Security & License

- Threat model, network egress list, and vulnerability reporting: **[SECURITY.md](SECURITY.md)**
- Licensed under **[MIT](LICENSE)**
