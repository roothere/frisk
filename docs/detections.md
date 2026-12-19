# Detection Rule Catalog (`frisk` v0.3.0)

`frisk` evaluates every untrusted repository across **5 deterministic layers** with zero LLM requirement.

> **Important:** Static/heuristic checks cannot prove a repository is benign. A `GREEN` grade means none of the indicators below triggered.

---

## Layer 1 — Time & GitHub Reputation

| Code | Severity | What Triggers It | Why It Matters |
|---|---|---|---|
| `COOLING_PERIOD` | `YELLOW` | Incoming commit timestamp (`max(author, committer)`) newer than `cooldown_hours` (default `72h`) | Most supply-chain compromises are caught and yanked within 24–72 hours |
| `RECENT_PUSH_COOLDOWN` | `YELLOW` | GitHub server-observed `pushed_at` newer than `cooldown_hours` on repos `<365d` old | Cannot be forged via backdated `GIT_AUTHOR_DATE` |
| `FRESH_GITHUB_REPO` | `YELLOW` | GitHub repository `created_at` age `< 7 days` | Common signal for fake recruiter tasks, typosquats, and burner lures |
| `STAR_FARM_SUSPECT` | `YELLOW` | `stars >= 200` with age `< 7d` (or `0` forks and age `< 30d`) | Star-farmed malware lures mimic popular tools |
| `DISABLED_GITHUB_REPO` | `RED` | GitHub API reports `disabled: true` | Taken down by GitHub for abuse/malware |
| `ARCHIVED_GITHUB_REPO` | `INFO` | GitHub API reports `archived: true` | Read-only archived repo (informational context, does not escalate risk) |

---

## Layer 2 — Git Identity & History Integrity (Pre-Pull)

| Code | Severity | What Triggers It | Why It Matters |
|---|---|---|---|
| `FORCE_PUSH_OR_DIVERGED` | `RED` | Upstream history rewrote or diverged from local `HEAD` | Strong signal of branch tampering or compromised maintainer credentials |
| `FIRST_TIME_AUTHOR` | `YELLOW` | Incoming commit author email never seen in prior 500 commits | Highlights sudden maintainer handoffs or hijacked accounts |
| `SIGNATURE_DROP` | `YELLOW` | Recent commits were GPG/SSH signed, incoming commits are unsigned | Compromised tokens often lack the maintainer's hardware signing key |

---

## Layer 3 — Dev, IDE, Build & AI Agent Attack Surfaces

| Code | Severity | Surfaces Checked |
|---|---|---|
| `DEV_AUTOEXEC_HOOK` | `RED` | `.vscode/tasks.json`, `.envrc` (direnv), `.lfsconfig`, Python `.pth` |
| `GITMODULES_EXEC_TRANSPORT` | `RED` | `.gitmodules` declaring executable/suspicious transport or shell command URLs (normal HTTPS submodules do not false-RED) |
| `EDITOR_CONFIG_PAYLOAD` | `RED` | Suspicious command execution in Zed, JetBrains `.idea/`, or Neovim/Vim local project configs |
| `PYTHON_STARTUP_PAYLOAD` | `RED` | Payload execution inside `sitecustomize.py`, `usercustomize.py`, `conftest.py`, or `noxfile.py` |
| `TASK_RUNNER_PAYLOAD` | `RED` | Suspicious download/exec tasks in `mise.toml`/`.mise.toml`, `flake.nix`, or `justfile` |
| `ARCHIVE_PATH_ESCAPE` / `ARCHIVE_FILENAME_MISMATCH` / `ARCHIVE_DISGUISED_EXECUTABLE` / `DISGUISED_ZIP_ARCHIVE` | `RED` / `YELLOW` | Pure-Rust ZIP metadata auditor (no decompression): catches ZipSlip `../` entries, Local/Central header filename mismatches, disguised executables inside archives, and renamed ZIP payloads |
| `COMPILED_BINARY_IN_REPO` / `COMPILED_BYTECODE_IN_REPO` | `RED` / `YELLOW` | Opaque native executables (`.exe`, `.dll`, `.so`, `.dylib`, `.msi`, `.node` -> `RED`) vs bytecode/WASM artifacts (`.wasm`, `.pyc`, `.jar` -> `YELLOW`) |
| `VSCODE_SETTINGS_RCE` | `RED` | `.vscode/settings.json` overriding `python.defaultInterpreterPath`, `eslint.runtime`, `git.path`, `rust-analyzer.server.path`, terminal shells |
| `DEVCONTAINER_HOST_EXEC` | `RED` | `.devcontainer/devcontainer.json` `initializeCommand` (runs on host!) or suspicious `postCreateCommand` |
| `CARGO_CONFIG_EXEC` | `RED` | `.cargo/config.toml` setting `rustc-wrapper`, `linker`, `runner`, or `rustc` |
| `PKG_RC_HIJACK_OR_EXEC` | `RED` | `.npmrc` / `.yarnrc` setting `script-shell`, `onload-script`, `plugins`, or untrusted `registry=` |
| `MSBUILD_EXEC_TASK` | `RED` | `.csproj` / `.targets` / `.props` containing `<Exec Command=...>` or `<UsingTask>` |
| `UNITY_EDITOR_EXEC` | `RED` | Unity `Editor/*.cs` combining `[InitializeOnLoad]` with `Process.Start` / network calls |
| `PYPROJECT_CUSTOM_BUILD_BACKEND` | `RED` | `pyproject.toml` with local `backend-path` or untrusted `build-backend` |
| `GITATTRIBUTES_FILTER` | `RED` | `.gitattributes` declaring custom `filter=` / `diff=` / `merge=` drivers |
| `AGENT_HOOK_INJECTION` | `RED` | Hook/command definitions inside `.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.opencode/`, `.kiro/`, `.roo/`, `.windsurf/`, `opencode.json` |
| `MCP_CONFIG_EXEC_OR_REMOTE` | `RED` / `YELLOW` | Shell/relative/remote MCP commands (`sh`, `bash`, `powershell`, `cmd`, `./`, non-localhost URLs -> `RED`) vs local stdio runtime (`node`, `npx`, `python`, `uvx` -> `YELLOW`) |
| `AI_AGENT_CONFIG_PRESENT` | `YELLOW` | Presence of AI instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `copilot-instructions.md`, `*.instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`) |
| `SUBMODULE_POINTER_CHANGED` | `YELLOW` | Gitlink (`mode 160000`) pointing to unaudited external repository |
| `SYMLINK_ESCAPE` | `RED` | Git symlink (`mode 120000`) targeting absolute path or escaping repo root (`..`) |
| `OVERSIZED_HIGH_RISK_FILE` / `PARTIAL_SCAN_TRUNCATED` | `YELLOW` | High-risk config/hook `> 2 MiB` or repo exceeding 250-file / 4 MiB quarantine cap |

---

## Layer 4 — Payloads, Obfuscation, Stego & Supply-Chain Indicators

- **Droppers & Reverse Shells (`RED`):** `PIPE_TO_SHELL_DROPPER` (`curl|sh`, `irm|iex` — including inside `CMakeLists.txt` and extensionless shebang scripts), `POWERSHELL_ENCODED`, `POWERSHELL_PAYLOAD_EXEC`, `REVERSE_SHELL` (`/dev/tcp`, `nc -e`, `pty.spawn`), `SETUP_PY_EXEC`, `BUILD_RS_NET_OR_SHELL`, `CONFIG_SCRIPT_EXEC_OR_NET` (`vite.config.*`, `postcss.config.*`, `webpack.config.*`).
- **Obfuscation & Evasion (`RED`):** `WHITESPACE_HIDDEN_PAYLOAD` (120+ spaces / 24+ tabs hiding off-screen code), `FAKE_ASSET_DISGUISE` (4 KiB magic-byte check on `.woff2`/`.png`/`.jpg`/`.ttf`/etc. of *any* file size), `JS_OBFUSCATOR_PATTERN` (`_0x...`), `OBFUSCATED_EXEC` (`eval(atob(...))`, byte-array `Buffer.from`, `process.binding('spawn_sync')`, `vm.runInContext`, Python `__import__`/`pickle.loads`, multiline split calls), `HIGH_ENTROPY_EXEC_BLOB`, `HEX_ESCAPE_OBFUSCATION`, `SVG_EMBEDDED_SCRIPT`.
- **2025–2026 AI & Exfil Campaigns (`RED`):**
  - `AI_CLI_WEAPONIZATION` (`s1ngularity`/Nx): invoking `claude --dangerously-skip-permissions`, `codex --dangerously-bypass-approvals-and-sandbox`, `gemini --yolo`, `q chat --trust-all-tools`.
  - `CREDENTIAL_HARVEST` (Shai-Hulud) & `CI_SECRET_EXPOSURE` (`tj-actions` `/proc/*/mem` dumps) & `SENSITIVE_DATA_UPLOAD`: targeting `~/.ssh/`, `~/.aws/credentials`, `~/.gnupg/`, `~/.npmrc`, `~/.config/gh/`, `~/.git-credentials`, `~/.netrc`, `~/.kube/config`, `~/.docker/config.json`, `.claude/.credentials`, `trufflehog`, browser Login Data, keychain dumps, and runner memory scraping.
  - `WEBHOOK_EXFIL` (Discord/Telegram/webhook.site/OAST), `MARKDOWN_IMAGE_EXFIL` (CamoLeak-style `![...](https://evil/?secret=...)`), & `MARKDOWN_REFERENCE_SECRET`.
  - `UNICODE_TAG_SMUGGLING` (`U+E0000..U+E007F`), `UNICODE_VARIATION_SMUGGLING` (`U+E0100..U+E01EF`), `UNICODE_FILLER_SMUGGLING` (`U+3164`/`U+2800`), `UNICODE_BIDI_TROJAN` (`U+202E`, etc.), `ZERO_WIDTH_SMUGGLING`, `HIDDEN_HTML_PROMPT_INJECTION`, `AI_PROMPT_INJECTION`.
- **Native GitHub Actions Checks (`RED`):** `GHA_PR_TARGET_CHECKOUT` (`pull_request_target` + PR head checkout), `GHA_EXPRESSION_INJECTION` (`${{ github.event.* }}`).
- **Package & Lockfile Hijacking (`RED`/`YELLOW`):** `NPM_LIFECYCLE_SCRIPT` (`preinstall`/`postinstall`/`install`/`prepare`/`prepack`/`postpack`/`prepublish`/`prepublishOnly`), `NPM_BIN_SHADOWING`, `LOCKFILE_UNTRUSTED_URL` (`RED`), `LOCKFILE_PACKAGE_SUBSTITUTION` (`RED`, alias-aware npm tarball name check), `LOCKFILE_MISSING_INTEGRITY`, `DEPENDENCY_PATH_ESCAPE` (`file:../../` / `path = "../../../"`), `LOCKFILE_UNTRUSTED_INSTALL_SCRIPT`, `LOCKFILE_UNTRUSTED_OVERRIDE`, & `LOCKFILE_GIT_DEPENDENCY` (`YELLOW`) across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `requirements.txt`, `uv.lock`, `poetry.lock`, `go.mod`, `composer.lock`, and `Gemfile.lock`.

---

## Layer 5 — Private Rules, Local Policy & Optional External Scanners

- **Private Local Rules (`~/.config/frisk/rules.toml`):** Custom regex rules (with optional `path_glob` filter) that live strictly on your machine — never exposed in public source. Invalid TOML or regex prints a clear warning to `stderr`.
- **Strictly Local Policy (`[policy]` in `~/.config/frisk/config.toml`):** Optional `allow_codes` and `ignore_paths` for non-critical findings. Repo-local configs and `.friskignore` are rejected/ignored, `RED` findings and incomplete-scan warnings (`DIFF_TRUNCATED`, `PARTIAL_SCAN_TRUNCATED`, `OVERSIZED_HIGH_RISK_FILE`, `MISSING_BLOB_CONTENT`) can never be suppressed, and SARIF output records every suppression in `friskPolicySuppressions`.
- **Built-in OSV.dev Batch API (`--external`):** Native pure-Rust extraction across npm, pnpm, Yarn Classic & Berry, Bun (`bun.lock`), Cargo, Python (`requirements.txt`, `uv.lock`, `poetry.lock`), Composer (`Packagist`), and Bundler (`RubyGems`) queried against OpenSSF `MAL-*` malicious packages (`RED`) and transitive CVEs (`INFO`) with a local atomic TTL cache.
- **Optional `zizmor` & `osv-scanner` (`--external`):** Automatically invoked in parallel if present on `PATH`.
- **Optional BYO-LLM (`frisk explain <repo>`):** Explains flagged commits/diffs via any OpenAI-compatible API endpoint (with SSRF, redirect, and response-size hardening).
