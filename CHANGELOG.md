# Changelog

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
