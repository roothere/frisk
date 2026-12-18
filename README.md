# frisk

**Pat down every GitHub repo before your AI agent touches it.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](.github/workflows/release.yml)

`clone / pull → --no-checkout quarantine → deterministic 5-layer scan → pass or sanitized deny`

One single Rust binary using your existing `git` installation. **No LLM required. Not a sandbox.**

> **Trust contract:** **`GREEN` means no known indicator was found — not that a repository is safe.** `frisk` is a fast pre-execution static/heuristic gate; pair it with OS isolation and package-install guards.

---

## Try It Safely in 5 Seconds (Zero Config Changes, Offline)

```bash
frisk demo --offline
```

`frisk demo --offline` generates two inert local fixture repositories in a temporary directory (`demo-clean-lib` and `demo-hostile-lure` containing non-executable `.vscode/tasks.json`, a fake `.woff2` JS dropper, invisible Unicode Tag smuggling in `SKILL.md`, and an `npm postinstall` curl-pipe dropper), audits both in quarantine, displays sanitized verdicts, and deletes the temporary directory.

---

## Where It Fits

`dcg` stops AI coding agents from *destroying* your machine (`rm -rf`, `git reset --hard`).
**`frisk` stops AI coding agents from *infecting* your machine (`git clone`, `gh repo clone`, `git fetch`/`pull`, `npm install owner/repo`).**

```mermaid
flowchart LR
  A[Agent shell tool call] --> B{frisk raw-byte prefilter}
  B -->|non-git command| P[fast pass-through]
  B -->|clone / pkg git| Q[--no-checkout quarantine]
  B -->|pull / merge / rebase| F[hardened fetch + HEAD..upstream diff]
  Q --> S[5-layer scan: time, identity, dev/AI surfaces, payloads, lockfiles/OSV]
  F --> S
  S -->|GREEN| G[allow operation]
  S -->|RED or strict YELLOW| D[deny with sanitized findings]
```

### Comparison With Adjacent Tools

| Tool | Primary Control Point | Relationship to `frisk` |
|---|---|---|
| **`frisk`** | Pre-clone `--no-checkout` quarantine, pre-merge `HEAD..@{u}` audit, agent hooks & stdio MCP | Inbound Git repository gate; static/heuristic, not a sandbox |
| [`dcg`](https://github.com/Dicklesworthstone/destructive_command_guard) | Blocks destructive shell/Git/filesystem commands before execution | Complementary — run both together |
| [`pmg`](https://github.com/safedep/pmg) | Intercepts `npm`/`pip`/`uv` registry installs with threat intel & cooldowns | Complementary — guards package-install phase after clone |
| [`zizmor`](https://github.com/zizmorcore/zizmor) | Deep static analysis for GitHub Actions / CI workflows | Complementary — integrated optionally inside `frisk` (`--external`) |
| `snare` / `gitshield` | Repo-borne dropper scanning (obfuscated configs, fake fonts, VS Code loaders) | Overlapping dropper classes; `frisk` adds agent hooks, pre-pull SHA ledger & MCP |

---

## Install & Verify

### Option 1 — Prebuilt Release Binary + SHA-256 Verification
Download the matching archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/roothere/frisk/releases) (all release artifacts include GitHub Artifact Attestations):

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf frisk-v0.2.0-<target>.tar.gz

# Windows (PowerShell)
Get-FileHash frisk-v0.2.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

### Option 2 — Build From Source (Rust 1.80+)
```bash
git clone https://github.com/roothere/frisk
cd frisk
cargo install --path . --locked
```

---

## Two Ways AI Agents Use `frisk`

### 1. Automatic Agent Hook (`frisk install-hooks`)
Supported native hook installers: **Claude Code** (`~/.claude/settings.json` `PreToolUse`), **Gemini CLI** (`~/.gemini/settings.json` `BeforeTool`), and **Cursor** (`~/.cursor/hooks.json` `beforeShellExecution`).

```bash
# Preview first without modifying files
frisk install-hooks --all-agents --dry-run

# Install for Claude Code, Gemini CLI, and/or Cursor
frisk install-hooks --claude --gemini --cursor
```

- **Fast path:** Benign commands (`ls`, `rg`, `git status`, `cargo test`) exit `0` via a zero-allocation byte prefilter before `clap`, config I/O, or JSON parsing.
- **Broad interception:** Catches `git clone`, `gh repo clone`, `git fetch` (including dangerous `-c core.sshCommand` / `--upload-pack` / `--exec-path` flags), `git pull`, `git fetch && git merge/rebase/checkout`, `git submodule add/update`, `npm/pnpm/yarn/bun install owner/repo`, `pip/uv git+...`, `npx degit/giget`, `cargo install --git`, and GitHub `/archive/` downloads — even through `env`, `sudo`, `nice`, `timeout`, `exec`, `bash -c`/`-xc`, `pwsh -EncodedCommand`, and chained commands.
- **No working-tree checkout during audit:** Quarantine clones use `--no-checkout --depth 1` with `core.hooksPath=/dev/null` (`NUL` on Windows), `core.fsmonitor=false`, `protocol.file.allow=never`, `GIT_NO_LAZY_FETCH=1`, and bounded subprocess timeouts.
- **Sanitized deny JSON:** Emits harness-specific deny JSON (`Claude` / `Gemini` / `Cursor`) on stdout with exit `0` (per official hook contracts) and strips invisible Unicode Tags/BiDi/control chars from paths, URLs, and titles to block prompt injection through error messages.

### 2. Built-in Stdio MCP Server (`frisk mcp`)
Works with **any** MCP-compatible agent (Claude Code, Codex CLI, Antigravity, Cursor, OpenCode, Kiro, Windsurf). Speaks MCP `2025-11-25` (with backward negotiation to `2024-11-05`), compact context-safe JSON by default (pass `full: true` for verbose raw arrays), and proper tool `annotations` (`readOnlyHint` / `destructiveHint`).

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

Tools exposed: `frisk_audit_repo`, `frisk_clone`, `frisk_check_fleet` (supports `repos` filter), `frisk_inspect`, `frisk_pull_green`, `frisk_undo`.

---

## 5-Layer Detection Overview (Zero LLM Required)

1. **Time & Reputation:** Server-observed GitHub `pushed_at` cooldown (cannot be forged by `GIT_AUTHOR_DATE`), committer+author timestamp check on pull diffs, `<7d` fresh repo alert, `disabled` repo check, and star-farm velocity anomaly.
2. **Identity & Git History:** `FORCE_PUSH_OR_DIVERGED`, `FIRST_TIME_AUTHOR`, and `SIGNATURE_DROP` before fast-forward merge.
3. **Dev, IDE, Build & AI Attack Surfaces:** `.vscode/tasks.json` & `.vscode/settings.json`, `.devcontainer/devcontainer.json`, `.cargo/config.toml`, `.npmrc`/`.yarnrc`, `.envrc`, `.lfsconfig`, `.pth`, `CMakeLists.txt`, MSBuild `<Exec>`, Unity `Editor/*.cs` (`[InitializeOnLoad]` + `Process.Start`), `pyproject.toml` custom `build-backend`, Rust `proc-macro`, `.gitattributes` filters, submodules, escaping symlinks, compiled binaries, and 2026 AI configs (`.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.opencode/`, `.kiro/`, `.roo/`, `.windsurf/`, `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `opencode.json`, `copilot-instructions.md`, `.mcp.json`).
4. **Payloads, Obfuscation & Steganography:** Off-screen whitespace payloads (`postcss.config.js`/`vite.config.ts`), 4 KiB magic-byte check on disguised assets (`.woff2`/`.png`/`.jpg`/`.ttf`), JS `_0x` obfuscation, hex/unicode cascades, `Buffer.from([...])`, `vm.runInContext`, Python `__import__`/`pickle`, AI-CLI yolo-mode weaponization (`claude --dangerously-skip-permissions`, `gemini --yolo`, `codex --dangerously-bypass-approvals-and-sandbox`), credential harvesters (`~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.config/gh`, `~/.git-credentials`, `~/.kube/config`, `trufflehog`), CamoLeak Markdown image beacons, Unicode Tag (`U+E0000..U+E007F`), Variation Selectors (`U+E0100..U+E01EF`), Trojan Source BiDi, hidden HTML-comment prompt injection, native GitHub Actions `pull_request_target` & expression injection checks, `package.json` lifecycle hooks (`preinstall`/`postinstall`/`prepare`/`prepack`/`prepublishOnly`) & `bin` shadowing, plus untrusted URL/git checks across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `requirements.txt`, `uv.lock`, `poetry.lock`, `go.mod`, `composer.lock`, and `Gemfile.lock`.
5. **Private Rules & Optional Scanners:** Local private `~/.config/frisk/rules.toml` + built-in OSV.dev batch check (`MAL-*` → `RED`, CVEs → `YELLOW`) + optional `zizmor` / `osv-scanner` (`--external`) + optional BYO-LLM `frisk explain`.

---

## CLI Quick Reference

```bash
frisk demo --offline                            # Zero-risk offline self-demo (GREEN + RED)
frisk init --root /path/to/oss-repos            # Auto-detect your GitHub handle (skip own repos)
frisk clone --audit-only https://github.com/o/r # Quarantine audit without checkout
frisk clone https://github.com/o/r ./dest       # Audit + promote to ./dest only if clean
frisk check                                     # Parallel scan of all tracked OSS clones
frisk inspect <repo> --diff                     # Sanitized findings + flagged diff
frisk pull --green                              # Safe ff-only update + SHA rollback ledger
frisk undo --last                               # Instant rollback via local SHA ledger
```

### Exit Codes

| Mode | `0` | `2` | `3` |
|---|---|---|---|
| CLI (`check`, `inspect`, `clone`) | `GREEN` / `CURRENT` / cloned | `YELLOW` warning | `RED` critical / blocked |
| Hook (`frisk hook`) | Pass-through OR structured JSON `deny` on stdout (per Claude/Gemini/Cursor specs) | Fallback block without JSON | — |

## Security & License

See [SECURITY.md](SECURITY.md) for threat model, network egress details, and reporting bypasses.
Licensed under [MIT](LICENSE).
