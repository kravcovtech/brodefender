# Changelog

## 1.1.0 — 2026-12-20

### Security
- **SSH `ProxyCommand` & `UserKnownHostsFile` hardening (`ssh.py`):** properly shell-quote `ProxyCommand` arguments across POSIX and Windows, reject shell metacharacters in `ProxyJump` specs, and quote `UserKnownHostsFile` paths containing spaces.
- **Symlink-escape prevention (`stack.py`, `apps/leaks.py`):** skip symlinked files and enforce `resolve().is_relative_to(root)` in `LocalSource` and `leaks.scan_tracked` so untrusted repositories cannot cause reads outside the project root.
- **Read-only `git` hardening (`reports.py`):** `_exclude_from_git` now uses `SAFE_GIT` (`core.fsmonitor=false`, `core.hooksPath=<devnull>`, `GIT_CONFIG_NOSYSTEM=1`) and resolves `.git` files for git worktrees and submodules.
- **Automatic Threat Feed SHA-256 verification (`vulndata/upstream.py`):** `fetch_feed_json` now automatically fetches and caches `manifest.json` and verifies canonical SHA-256 checksums whenever a mirror provides a manifest (plus `BRODEFENDER_REQUIRE_MANIFEST=1` strict mode).
- **CI supply-chain hardening (`build-feeds.yml`, `feeds_builder/sources.py`):** pinned SHA-256 fingerprints for Russian Trusted Root/Sub CA certificates in CI, switched Apache HTTPd XML parsing to `defusedxml`, and guarded `publish-pypi.yml` with `v*` tag checks and pre-publish test execution.
- **Fail-closed `Masker` hardening (`masking.py`):** `assert_clean` now also catches unmasked high-confidence tokens/keys; fixed pattern-masking bypass when a secret contains `«`; added masking for truncated PEM private keys.
- **POSIX file permissions (`registry.py`, `ssh.py`, `reports.py`, `vulndata/fetch.py`):** restricted `~/.brodefender/`, `targets.yaml`, `known_hosts`, cache files, and `.brodefender/reports/` to `0700`/`0600` on POSIX systems.

### Fixed
- **`targets(action="forget")` (`server.py`, `ssh.py`):** now actually removes matching host keys from `~/.brodefender/known_hosts`.
- **IDE installer (`setup_ide.py`):** refuses to overwrite malformed JSON/JSONC configs instead of silently wiping them, fixes Windows backslash & CRLF corruption in Codex `config.toml`, and reads `plugin.json` version dynamically from `brodefender.__version__`.
- **Resource & error handling (`server.py`, `dbclient.py`):** ensured SSH connections are always closed via `try...finally` across the full `audit()` lifecycle, and wrapped `wp_admins_query` in `try...except UnsafeQuery`.
- **Alpine Linux / BusyBox compatibility & collector efficiency (`collector.py`):** added portable BusyBox fallbacks for GNU-only `find -printf` and `ps --no-headers --sort`, and refactored `sec()` to capture stdout and stderr in a single pass without re-running failing/timed-out commands.

### Improved
- **Performance & stability (`apps/leaks.py`, `rules/ioc/host.py`, `vulndata/fetch.py`):** streamed `git log` in `leaks.history()` with a 32 MB memory cap; optimized `IOC-14` active-connection matching from `O(N×M)` regex loops to `O(N+M)` set lookups; replaced static `.tmp` cache writes with unique atomic temp files and added `Fetcher.close()`.
- **CI/CD & hygiene (`ci.yml`, `ssh.py`, `sshconfig.py`, `tests/`):** added Linux/Windows/macOS CI matrix with `uv sync --frozen` and `ruff format --check`, introduced `BRODEFENDER_SSH` / `BRODEFENDER_SSH_CONFIG` env vars (with legacy fallback), expanded public hygiene checks to `feeds_builder/`, and added sync tests across IDE skill/plugin bundles.

## 1.0.0 — 2026-12-20

### Added
- Public cross-IDE release of **BroDefender** (`brodefender` / `brodefender-mcp`) under the MIT License (`https://github.com/kravcovtech/brodefender`).
- Native IDE plugin bundles and universal Agent Skill (`skills/brodefender/SKILL.md`) for **Antigravity**, **Claude Code**, **OpenAI Codex**, and **Cursor / Windsurf**, plus one-command `brodefender setup --ide all` and CLI `--help` / `--version`.
- MCP `ToolAnnotations` across all 6 MCP tools (`audit`, `audit_diff`, `accept_risk`, `targets`, `update_data`, `selftest`).
- Independent primary-source **BroDefender Threat Feed** pipeline (`feeds_builder/` + SHA-pinned `.github/workflows/build-feeds.yml`) aggregating CVEListV5, live GitHub Advisory Database (GHSA), Apache HTTPd XML, Node.js security-wg, nginx advisories, CISA KEV + VulnCheck KEV, FIRST EPSS, endoflife.date, Wordfence Intelligence (with mandatory Defiant Inc. attribution), live BDU FSTEC (`vullist.xlsx` for 1C-Bitrix), and Abuse.ch (ThreatFox & Feodo Tracker, CC0).
- Expanded OS coverage: Alpine Linux (`apk` + OSV + EOL), RHEL, Oracle Linux, Amazon Linux alongside Ubuntu, Debian, AlmaLinux, Rocky Linux.
- Expanded upstream & EOL coverage across 30+ web servers, proxies, runtimes, databases/caches (`DB-04`), and 10 hosting panels/tools (`PNL-02`).
- New dependency lock ecosystems: **Go** (`go.mod`), **Rust** (`Cargo.lock`), **Ruby** (`Gemfile.lock`), and **GitHub Actions** workflows.
- Read-only CMS core detection & vulnerability checks (`VER-04`) for **Drupal**, **Joomla**, **Magento**, **PrestaShop**, **OpenCart**, and **MODX** in addition to WordPress and 1C-Bitrix.
- Read-only Docker / Compose security rule (`CODE-13`): EOL base images, `privileged: true`, and hardcoded secrets in `ENV`/`ARG`.
- Live verified Abuse.ch C2 IoC matching (`IOC-14`).
- Full end-to-end Russian (`lang="ru"`, default) and English (`lang="en"` / `BRODEFENDER_LANG=en`) localization across all 91 rules, reports, remediation plans, MCP/CLI responses, and reference YAML files, enforced by the Zero-Cyrillic EN gate with cross-language fingerprint invariance.
- Automated public-release hygiene guard (`tests/test_public_hygiene.py`).
