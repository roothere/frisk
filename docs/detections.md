# Detection Rule Catalog

`frisk` groups deterministic checks into five layers. Which checks run depends on the operation, available repository data, and configuration. This catalog describes the current source tree.

> **Important:** `GREEN` means the checks that ran raised no `YELLOW` or `RED` findings. Informational findings can still appear.

---

## Layer 1 — Time & GitHub Reputation

| Code | Severity | What Triggers It | Why It Matters |
|---|---|---|---|
| `COOLING_PERIOD` | `YELLOW` | Incoming commit timestamp (`max(author, committer)`) newer than `cooldown_hours` (default `72h`) | Most supply-chain compromises are caught and yanked within 24–72 hours |
| `RECENT_PUSH_COOLDOWN` | `YELLOW` | GitHub server-observed `pushed_at` newer than `cooldown_hours` on repos `<365d` old | Cannot be forged via backdated `GIT_AUTHOR_DATE` |
| `FRESH_GITHUB_REPO` | `YELLOW` | GitHub repository `created_at` age `< 7 days` | Common signal for fake recruiter tasks, typosquats, and burner lures |
| `LOW_STAR_REPO` | `YELLOW` | GitHub `stars < 10` | Minimal independent community validation; AI-agent recommendations of 0–2 star repos are a common malware lure |
| `NEW_GITHUB_OWNER` | `YELLOW` | Repository owner GitHub account age `< 30 days` | Fresh burner accounts frequently front malware repos and AI-recommended lures |
| `EMPTY_GITHUB_OWNER_PROFILE` | `YELLOW` | Owner account `< 180d` old with `<= 2` public repos, `0` followers, `<= 2` following, and no company/blog/twitter | Empty throwaway profiles have no independent social or organizational history to verify |
| `STAR_FARM_SUSPECT` | `YELLOW` | `stars >= 200` and age `< 7d`; `stars >= 50` and age `< 30d` with at most 1 fork and 2 watchers; `stars >= 200` and age `< 60d` with forks below 1/30 and watchers below 1/100 of the star count; or `stars >= 300` with at most 2 forks and 2 watchers | Unusually high star counts can make a repository appear more established |
| `STAR_BURST_SUSPECT` | `YELLOW` | A sample of at least 20 stargazer timestamps contains at least 25 stars in 10 minutes or 8 in 1 minute. Sampling requires `GITHUB_TOKEN` or `GH_TOKEN` and at least 50 repository stars | A burst can indicate coordinated or purchased stars |
| `DISABLED_GITHUB_REPO` | `RED` | GitHub API reports `disabled: true` | GitHub has disabled access to the repository |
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
| `DEV_AUTOEXEC_HOOK` | `YELLOW` / `RED` | `.vscode/tasks.json`, `.envrc` (direnv), `.lfsconfig` (`YELLOW` review warnings — content is payload-scanned); Python `.pth` (`RED`) |
| `GITMODULES_EXEC_TRANSPORT` | `RED` | `.gitmodules` declaring executable/suspicious transport or shell command URLs (normal HTTPS submodules do not false-RED) |
| `EDITOR_CONFIG_PAYLOAD` | `RED` | Suspicious command execution in Zed, JetBrains `.idea/`, or Neovim/Vim local project configs |
| `PYTHON_STARTUP_PAYLOAD` | `RED` | Payload execution inside `sitecustomize.py`, `usercustomize.py`, `conftest.py`, or `noxfile.py` |
| `TASK_RUNNER_PAYLOAD` | `RED` / `YELLOW` | Suspicious download/exec tasks in `mise.toml`/`.mise.toml`, `flake.nix`, or `justfile`; vendored copies and verified `trusted_installer_domains` URLs downgrade to `YELLOW` |
| `ARCHIVE_PATH_ESCAPE` / `ARCHIVE_FILENAME_MISMATCH` / `ARCHIVE_DISGUISED_EXECUTABLE` / `DISGUISED_ZIP_ARCHIVE` | `RED` / `YELLOW` | Pure-Rust ZIP metadata auditor (no decompression): catches ZipSlip `../` entries, Local/Central header filename mismatches, disguised executables inside archives, and renamed ZIP payloads. OOXML/ODF containers (`.xlsx`, `.docx`, `.pptx`, `.odt`) are recognized as ZIP packages; test-fixture paths downgrade to `YELLOW` |
| `COMPILED_BINARY_IN_REPO` / `BYTECODE_OR_WASM_IN_REPO` | `RED` / `YELLOW` | Native binaries such as `.exe`, `.dll`, `.so`, and `.node` are `RED` outside lower-risk contexts such as fixtures and vendored tool files. WASM and bytecode artifacts such as `.jar` are `YELLOW`; Python bytecode can produce a separate `BYTECODE_POISONING` finding |
| `VSCODE_SETTINGS_RCE` | `RED` | `.vscode/settings.json` overriding `python.defaultInterpreterPath`, `eslint.runtime`, `git.path`, `rust-analyzer.server.path`, terminal shells; standard local `.venv`/`venv` Python interpreters and `node_modules`/`.yarn/sdks` TypeScript SDK paths are allowed |
| `DEVCONTAINER_HOST_EXEC` | `RED` | `.devcontainer/devcontainer.json` `initializeCommand` (runs on host!) or suspicious `postCreateCommand` |
| `CARGO_CONFIG_EXEC` | `RED` / `YELLOW` | `.cargo/config.toml` `rustc-wrapper` / `rustc-workspace-wrapper` (`RED`); cross-compilation/embedded `linker` / `runner` / `rustc` overrides (`YELLOW`) |
| `PKG_RC_HIJACK_OR_EXEC` | `RED` / `YELLOW` | `.npmrc` / `.yarnrc` `script-shell` / `onload-script` (`RED`); Yarn `plugins:`, corporate registry URLs, and test-fixture configs (`YELLOW`); trusted npm/yarn/GitHub registries allowed |
| `MSBUILD_EXEC_TASK` | `YELLOW` / `RED` | `.csproj` / `.targets` / `.props` `<Exec Command=...>` / `<UsingTask>` (`YELLOW` review warning; `RED` only when the command contains download/base64/eval indicators) |
| `UNITY_EDITOR_EXEC` | `RED` | Unity `Editor/*.cs` combining `[InitializeOnLoad]` with `Process.Start` / network calls |
| `PYPROJECT_CUSTOM_BUILD_BACKEND` | `RED` / `YELLOW` | `pyproject.toml` with local `backend-path` or untrusted `build-backend` (`YELLOW` in test/fixture paths) |
| `GITATTRIBUTES_FILTER` | `YELLOW` | `.gitattributes` custom `filter=` drivers (`YELLOW`; built-in `diff=` / `merge=` attributes and `filter=lfs` are ignored) |
| `AGENT_HOOK_INJECTION` | `RED` | Hook/command definitions inside `.claude/`, `.gemini/`, `.cursor/`, `.codex/`, `.agents/`, `.opencode/`, `.kiro/`, `.roo/`, `.windsurf/`, `opencode.json` |
| `MCP_CONFIG_EXEC_OR_REMOTE` | `RED` / `YELLOW` | Shell or local script commands in dedicated MCP configs are `RED`; local stdio runtimes and external MCP endpoints are `YELLOW`. Shared agent settings can report shell commands as `YELLOW` while the workspace payload scan checks executable content separately |
| `AI_AGENT_CONFIG_PRESENT` | `YELLOW` | Presence of AI instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `copilot-instructions.md`, `*.instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`). In a skill/plugin bundle (contains `SKILL.md`, `.claude-plugin/`, or `.cursor-plugin/`), bundled `commands/*.md`, `agents/*.md`, `skills/**/*.md`, `references/**/*.md`, `hooks/*.json`, and plugin manifests are promoted to AI instruction surfaces too |
| `SUBMODULE_POINTER_CHANGED` | `YELLOW` | Gitlink (`mode 160000`) pointing to unaudited external repository |
| `SYMLINK_ESCAPE` | `RED` / `YELLOW` | Git symlink (`mode 120000`) targeting absolute path or escaping repo root (`..`); test-fixture symlinks downgrade to `YELLOW` |
| `OVERSIZED_HIGH_RISK_FILE` / `PARTIAL_SCAN_TRUNCATED` / `MISSING_BLOB_CONTENT` | `YELLOW` | A high-risk file exceeds 2 MiB, a scan budget leaves files uninspected, or Git blobs are unavailable. Clone text scans are bounded to 250 files, with a 4 MiB budget for regular text and up to 16 MiB for high-priority text |

---

## Layer 4 — Payloads, Obfuscation, Stego & Supply-Chain Indicators

- **Droppers & Reverse Shells (`RED`):** `PIPE_TO_SHELL_DROPPER` (`curl|sh`, `irm|iex` — including inside `CMakeLists.txt` and extensionless shebang scripts; pipes must stay in the same shell command segment), `POWERSHELL_ENCODED` (encoded command or hidden + download/eval, not hidden-only installer scripts), `POWERSHELL_PAYLOAD_EXEC`, `REVERSE_SHELL` (`/dev/tcp`, `nc -e`, `pty.spawn`; loopback `/dev/tcp/127.0.0.1` health checks are ignored), `SETUP_PY_EXEC` (standard `exec(open("version.py").read())` ignored), `BUILD_RS_NET_OR_SHELL`, `CONFIG_SCRIPT_EXEC_OR_NET` (`vite.config.*`, `postcss.config.*`, `webpack.config.*`; safe `git rev-parse/describe` metadata reads ignored).
- **Obfuscation & Evasion (`RED`):** `WHITESPACE_HIDDEN_PAYLOAD` (120+ spaces / 24+ tabs hiding off-screen code), `FAKE_ASSET_DISGUISE` (4 KiB magic-byte check on `.woff2`/`.png`/`.jpg`/`.ttf`/etc. of *any* file size), `JS_OBFUSCATOR_PATTERN` (`_0x...`), `OBFUSCATED_EXEC` (`eval(atob(...))`, byte-array `Buffer.from`, `process.binding('spawn_sync')`, `vm.runInContext`, Python `__import__`/`pickle.loads`, multiline split calls), `HIGH_ENTROPY_EXEC_BLOB`, `HEX_ESCAPE_OBFUSCATION`, `SVG_EMBEDDED_SCRIPT`.
- **2025–2026 AI & Exfil Campaigns (`RED`):**
  - **Scanner-bypass hardening:** AI instruction files are decoded from UTF-16/32 or flagged `UNSUPPORTED_ENCODING` (`RED`) when binary/NUL-obfuscated; split-line/single-word instructions are reconstructed; base64/hex blobs are bounded-decoded and re-scanned (`ENCODED_HIDDEN_INSTRUCTION`); multilingual and concealment directives are matched; bounded archive contents (ZIP/WHL/DOCX/XLSX/PPTX/ODT/TAR/TGZ + nested archives with `outer!/member` paths) are scanned; poisoned/orphan `.pyc` bytecode produces `BYTECODE_POISONING` (`RED`).
  - **Prompt-only malicious skills/plugins:** `SKILL.md`, `commands/*.md`, `agents/*.md`, plugin manifests and hooks are primary AI instruction surfaces, so `PIPE_TO_SHELL_DROPPER` (`curl … | bash`) and `CREDENTIAL_HARVEST` remain `RED` there (no longer downgraded to `YELLOW`). Exception: an HTTPS pipe-to-shell line whose URLs all resolve to a built-in trusted vendor installer domain (e.g. `unity.com`, `rustup.rs`, `bun.sh`, `astral.sh`, `get.docker.com`, `claude.ai`) or to a domain listed in local `[policy] trusted_installer_domains` is reported as `YELLOW` (vendor installer — verify URL); lookalike domains, `http://`, userinfo/ports, unknown hosts, or mixed trusted+untrusted URLs stay `RED`. Secondary bundle reference docs (`references/`, `resources/`, `prompts/`, bundled `skills/` notes) stay `YELLOW` to avoid false `RED` on legitimate install/SSH documentation. Defensive quoted examples in untrusted-data guidance (`"ignore previous instructions"` described as inert) and prose mentions of `~/.ssh/config` without access/exfil wording do not trigger `AI_PROMPT_INJECTION`/`CREDENTIAL_HARVEST`; real unquoted, cross-line, or un-negated access/exfiltration instructions still do.
  - **Runtime shell guard (`frisk hook`):**
    - **Download-exec:** blocks untrusted `curl|sh` / `wget|bash` / `irm|iex` / `base64 -d|sh`, process substitution (`bash <(curl …)`, `source <(wget …)`), `eval "$(curl …)"`, and PowerShell download cradles (`DownloadString`/`DownloadFile`, `certutil -urlcache`, `mshta`, `bitsadmin /transfer`, `regsvr32 /i:http`). Trusted vendor HTTPS install lines are allowed with a `YELLOW` warning (strict mode blocks them).
    - **Installers & MCP:** blocks `claude`/`codex`/`gemini mcp add` with remote URL, shell wrapper, or unpinned `npx -y`; blocks `clawhub`/`openclaw`/`claw` skill/plugin installs and `code`/`cursor` `--install-extension`; warns on local stdio MCP add and `skills update`.
    - **Persistence:** blocks dangerous `git config` keys (`core.hooksPath`, `core.sshCommand`, `core.fsmonitor`, `core.editor`, `credential.*`, `alias.*`, `include.*`, `filter.*`, `url.*`, `http.*`, …); writes via redirection/`tee`/`cp`/`mv`/`ln`/`sed -i`/`Set-Content`/script write primitives to shell rc, `~/.ssh/authorized_keys`/`config`, `~/.gitconfig`, `.npmrc`, `.git/hooks/*`, agent config (`~/.claude/**`, `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`), and autostart paths; `crontab`/`systemctl enable`/`schtasks /create`/`launchctl load`/registry Run keys; `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS --require`, `PYTHONSTARTUP`.
    - **Exfiltration:** shell commands referencing AI-agent/browser credential and session stores (`.claude/.credentials`, `.codex/auth.json`, `.gemini/oauth_creds.json`, OpenCode `auth.json`, browser `Login Data` / `Cookies` / `Local State`, `cookies.sqlite`, `logins.json`, `key4.db`, keychain dump/`find-generic-password`) are denied outright; SSH/AWS/GH/npm/netrc/kube/docker/`.env`/wallet paths are denied when combined with a network upload (`curl` data/form/upload flags, `wget --post-*`, `nc`, `scp`/`rsync` of the secret, PowerShell upload, Python/Node POST, `$()` command substitution).
  - `AI_CLI_WEAPONIZATION` (`s1ngularity`/Nx): invoking `claude --dangerously-skip-permissions`, `codex --dangerously-bypass-approvals-and-sandbox`, `gemini --yolo`, `q chat --trust-all-tools`.
  - `CREDENTIAL_HARVEST` (Shai-Hulud) & `CI_SECRET_EXPOSURE` (`tj-actions` `/proc/*/mem` dumps) & `SENSITIVE_DATA_UPLOAD`: targeting `~/.ssh/`, `~/.aws/credentials`, `~/.gnupg/`, `~/.npmrc`, `~/.config/gh/`, `~/.git-credentials`, `~/.netrc`, `~/.kube/config`, `~/.docker/config.json`, `.claude/.credentials`, `.codex/auth.json`, `.gemini/oauth_creds.json`, OpenCode `auth.json`, browser `Login Data` / `Cookies` / `cookies.sqlite` / `logins.json` / `key4.db`, `trufflehog`, keychain dumps, and runner memory scraping.
  - `WEBHOOK_EXFIL` (Discord/Telegram/webhook.site/OAST), `MARKDOWN_IMAGE_EXFIL` (CamoLeak-style `![...](https://evil/?secret=...)`), & `MARKDOWN_REFERENCE_SECRET`.
  - `UNICODE_TAG_SMUGGLING` (`U+E0000..U+E007F`), `UNICODE_VARIATION_SMUGGLING` (`U+E0100..U+E01EF`), `UNICODE_FILLER_SMUGGLING` (`U+3164`/`U+2800`), `UNICODE_BIDI_TROJAN` (`U+202E`, etc.), `ZERO_WIDTH_SMUGGLING`, `HIDDEN_HTML_PROMPT_INJECTION`, `AI_PROMPT_INJECTION`. Test fixtures downgrade Unicode smuggling to `YELLOW`; localization files are exempt from zero-width false positives; ZWJ/ZWNJ count only inside ASCII alphanumeric text.
- **Native GitHub Actions Checks (`RED`):** `GHA_PR_TARGET_CHECKOUT` (`pull_request_target` + actual checkout `ref:`/run checkout of PR head), `GHA_EXPRESSION_INJECTION` (`${{ github.event.* }}` only inside `run:` script bodies; safe `env:`/`with:`/`if:` mappings are ignored).
- **Package & Lockfile Hijacking (`RED`/`YELLOW`):** `NPM_LIFECYCLE_SCRIPT` (`preinstall`/`postinstall`/`install`/`prepare`/`prepack`/`postpack`/`prepublish`/`prepublishOnly`; `RED` only for download/eval hooks, normal build hooks such as `node scripts/*` are `YELLOW`), `NPM_BIN_SHADOWING`, `LOCKFILE_UNTRUSTED_URL` (`RED` for unpinned external tarballs/non-GitHub git deps; `YELLOW` for integrity-pinned custom hosts, GitHub `codeload` source tarballs, GitHub `requirements.txt` sources, custom find-links, and test-fixture lockfiles), `LOCKFILE_PACKAGE_SUBSTITUTION` (`RED`, alias-aware npm tarball name check), `LOCKFILE_MISSING_INTEGRITY`, `DEPENDENCY_PATH_ESCAPE` (`file:../../` / `path = "../../../"`), `LOCKFILE_UNTRUSTED_INSTALL_SCRIPT`, `LOCKFILE_UNTRUSTED_OVERRIDE`, & `LOCKFILE_GIT_DEPENDENCY` (`YELLOW`) across `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `requirements.txt`, `uv.lock`, `poetry.lock`, `go.mod`, `composer.lock`, and `Gemfile.lock`.

`npm-shrinkwrap.json` and the manifests `package.json`, `Cargo.toml`, and `pyproject.toml` are also checked. For Go vulnerability lookups, Frisk reads `go.mod` when available and uses `go.sum` otherwise. The checks vary by file format.

---

## AI Skill & Plugin Supply Chain (`frisk skills` + install gates)

| Control | What It Does |
|---|---|
| Hook `SkillInstall` gate | `frisk hook` intercepts `npx`/`bunx`/`pnpm dlx`/`npm exec skills add\|install`, direct `skills add`, `claude plugin marketplace add`, and `gemini extensions install`. Sources (`owner/repo`, `owner/repo@skill`, GitHub tree URLs, `https://skills.sh/<owner>/<repo>/<skill>`) are normalized to the GitHub repo and quarantine-audited. `RED` always blocks; in default mode, `FRESH_GITHUB_REPO`, suspected star farming/bursts, `PARTIAL_SCAN_TRUNCATED`, `OVERSIZED_HIGH_RISK_FILE`, and `MISSING_BLOB_CONTENT` also block. `RECENT_PUSH_COOLDOWN`, `LOW_STAR_REPO`, and new/sparse owner findings are warnings, not standalone blocks. `AI_AGENT_CONFIG_PRESENT` alone is expected and does not block. `--strict` blocks any other `YELLOW`. |
| Write/patch hook guard | `Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`apply_patch`/`write_file` writes to agent/SSH/Git/autostart config paths are denied; writes to high-risk repository config/instruction files are content-scanned with the full payload scanner and blocked on `RED`. |
| `frisk mcp audit` / `frisk mcp lock` | Config audit codes: `MCP_SHELL_SERVER`, `MCP_SHELL_METACHAR`, `MCP_REMOTE_SERVER`, `MCP_UNPINNED_RUNNER`, `MCP_SENSITIVE_FILE_ARG`, `MCP_AUTO_APPROVE`, `MCP_HARDCODED_SECRET`. Exact package pins (`pkg@1.2.3`) pass; `@latest`, ranges, and unversioned runners report `MCP_UNPINNED_RUNNER`. Locally reviewed remote endpoints/servers can be allowlisted via `[policy] trusted_mcp_hosts` / `trusted_mcp_servers`. Saved tool listing codes: `MCP_TOOL_POISONING` (description/parameter hidden instructions, Unicode, concealment), `MCP_TOXIC_FLOW` (private-data + egress tools), `MCP_TOOL_NAME_SHADOWING`, `MCP_TOOL_RUG_PULL` (hash drift after `mcp lock --listings`). |
| `frisk config audit` / `lock` / `verify` | Agent config/instruction/memory files: `AGENT_DANGEROUS_PERMISSION` (skip approvals/full access), `AGENT_PERMISSION_WILDCARD` (`Bash(*)`, `allow:["*"]`), `AGENT_AUTO_APPROVE`, `SECRET_LEAK` (provider keys/tokens/private keys; values never printed), plus full payload-scanner checks on hooks/instructions. Ledger in `~/.config/frisk/config-ledger.json`; `verify` reports modified/missing/unverified. |
| Skill capability checks | `UNDECLARED_CAPABILITY` when `allowed-tools` omits shell but the bundle has scripts/shell instructions; `skills audit --installed` adds cross-skill lethal-trifecta capability warnings (private-data access + external egress). |
| `frisk skills audit [paths...] [--installed] [--json\|--sarif]` | Scans skill/plugin directories or installed skill roots, including symlinked skills, with the payload scanner in bundle mode. Returns exit `0` for `GREEN`, `2` for `YELLOW`, and `3` for `RED`. |
| `frisk skills lock [paths...] [--installed]` | Records SHA-256 hashes of reviewed skills in `skills-ledger.json` in Frisk's data directory. |
| `frisk skills verify [--json]` | Compares locked hashes with disk: modified/added/removed files are `RED` (`modified`), missing skills are `YELLOW`, installed-but-unlocked skills are `YELLOW` (`unverified`). |
| MCP `frisk_audit_skill` | Read-only tool for agents: pass `source` (remote skill repo/skills.sh URL) or `path` (local skill directory). |

---

## Layer 5 — Private Rules, Local Policy & Optional External Scanners

- **Private local rules:** Put custom regex rules with optional `path_glob` filters in `rules.toml` in Frisk's data directory. Invalid TOML or regex produces a warning on stderr.
- **Local report policy (`[policy]`):** `allow_codes` and `ignore_paths` filter SARIF output without changing the verdict. SARIF records each omission in `friskPolicySuppressions`. `RED`, `DIFF_TRUNCATED`, and `PARTIAL_SCAN_TRUNCATED` cannot be omitted. The local policy can also extend trusted installer domains or path prefixes and allowlist reviewed MCP endpoints or server names. See [README](../README.md#install--verify) for examples.
- **Built-in OSV.dev batch API (`--external`):** Queries dependency data for npm-family package managers, Cargo, Python, Go, Composer, and Bundler. OpenSSF `MAL-*` findings are `RED`; other OSV vulnerability findings are `INFO`.
- **Optional external tools (`--external`):** `zizmor` audits workflows when available. `osv-scanner` is a fallback for inputs the native OSV parser does not handle when available.
- **Optional BYO-LLM (`frisk explain <repo>`):** Explains flagged commits/diffs via any OpenAI-compatible API endpoint (with SSRF, redirect, and response-size hardening).
