# BroDefender — Security Audit for Code, Linux Servers & Websites

**BroDefender** is an automated security audit tool for your projects. It inspects **source code**, **Linux servers (over SSH)**, and **live websites** to find vulnerabilities, leaked secrets, misconfigurations, and signs of compromise (web shells, miners, backdoors) — then generates a clear owner report and an actionable remediation plan.

It runs strictly **read-only** (never modifies files or server state) as an **MCP server, Agent Skill, and native plugin** for AI agents in **Antigravity**, **Claude Code**, **OpenAI Codex**, and **Cursor / Windsurf**.

> [Русская документация](https://github.com/kravcovtech/brodefender/blob/main/README.md) · License: [MIT](https://github.com/kravcovtech/brodefender/blob/main/LICENSE)

### Why BroDefender

- **Instant security visibility:** a single prompt to your IDE agent replaces dozens of manual checks across code, dependencies, Docker, OS packages, and web servers.
- **Real risks, not noise:** detects leaked credentials, known CVEs (including actively exploited KEV), end-of-life software, CMS vulnerabilities (WordPress, 1C-Bitrix, etc.), and active indicators of compromise (IOC).
- **Ready-to-ship remediation:** produces an executive report (`report.md`) prioritized by `P0/P1/P2` plus a step-by-step fix guide (`tz.md`) with config snippets and verification commands.
- **Safe & private by design:** strictly read-only with rate-limited external probes; your source code, git history, and credentials never leave your machine.

---

## What BroDefender Checks

A single `audit` call inspects three attack surfaces plus two dedicated sections — **Signs of Compromise** and **Detection Readiness**:

1. **Project code & containers (`scope="code"`):**
   - Secrets in tracked files and `git` history, leaked server credentials (`CODE-01`…`CODE-03`);
   - Debug modes and insecure settings in Laravel / Symfony / Django / Next.js (`CODE-04`…`CODE-07`, `CODE-12`);
   - CI/CD (GitHub Actions: `pull_request_target`, unpinned actions, missing lockfiles, SRI — `CODE-08`…`CODE-11`);
   - **Docker (`CODE-13`):** EOL/vulnerable `FROM` base images, `privileged: true`, hardcoded secrets in `ENV`/`ARG`;
   - **Dependencies (`VER-05`, `VER-06`):** `Packagist`, `npm`, `PyPI`, `Go` (`go.mod`), `crates.io` (`Cargo.lock`), `RubyGems` (`Gemfile.lock`), `GitHub Actions` via OSV + OpenSSF Malicious Packages (`MAL-*`);
   - **CMS (`VER-01`…`VER-04`):** WordPress (core, plugins, and themes), 1C-Bitrix, Drupal, Joomla, Magento / Adobe Commerce, PrestaShop, OpenCart, MODX.
2. **Linux servers over SSH (`scope="server"`, strictly read-only):**
   - **OS & packages (`SRV`, `PHP`, `WEB`, `DB`):** Ubuntu, Debian, AlmaLinux, Rocky Linux, **Alpine Linux (`apk`)**, **RHEL**, **Oracle Linux**, **Amazon Linux** — distro security backports, third-party repositories (`sury`, `Remi`, `nginx.org`, `PGDG`, `MariaDB`, `MongoDB`), PHP stopgap mitigations (`PHP-05`), and EOL tracking for 25+ products;
   - **Hosting panels (`PNL-01`…`PNL-03`):** phpMyAdmin, Adminer, Roundcube, Plesk, cPanel, Webmin, CyberPanel, DirectAdmin, HestiaCP, aaPanel;
   - **Signs of compromise (`IOC`):** web shells, WordPress core tampering, `cron` / `authorized_keys` / `.pth` persistence, crypto-miners, rogue CMS admins, live C2 indicators (**Abuse.ch** ThreatFox + Feodo Tracker);
   - **Detection readiness (`DET`):** logging, WAF, `auditd`, file integrity monitoring — with ready-to-apply configuration snippets.
3. **External website checks (`scope="external"`):**
   - Exposed `.git`, `.env`, dumps, and backups (verified by content signatures), CORS, session cookies, HTTPS/HSTS, TLS, CDN bypass — rate-limited to ≤ 2 req/s and ≤ 300 requests per domain.

Results are written to `<project>/.brodefender/reports/<YYYY-MM-DD_HHMM>/` (and automatically added to `.git/info/exclude`):
- `report.md` — executive & owner report (summary, incidents, P0/P1/P2 findings, diff vs previous run, honest Coverage section);
- `tz.md` — remediation plan (actionable steps, config snippets, verification commands, risks & rollback);
- `findings.json` — structured JSON conforming to [docs/findings.schema.json](https://github.com/kravcovtech/brodefender/blob/main/docs/findings.schema.json).

---

## Quick Install

Requires [uv](https://docs.astral.sh/uv/) (automatically provisions Python 3.13+) and a standard OpenSSH client.

### Option 1: One-command IDE auto-setup

```bash
# Install into all supported IDEs (Antigravity, Claude Code, Codex, Cursor)
uvx brodefender setup --ide all

# Or install selectively:
uvx brodefender setup --ide antigravity
uvx brodefender setup --ide claude
uvx brodefender setup --ide codex
uvx brodefender setup --ide cursor
```

### Option 2: Install from a local clone

```bash
git clone https://github.com/kravcovtech/brodefender.git
cd brodefender
uv sync
uv run brodefender setup --ide all --command "uv --directory $(pwd) run brodefender-mcp"
```

### Included IDE Manifests

| IDE | Repository paths |
|---|---|
| **Antigravity** | `plugins/antigravity/` (`plugin.json`, `mcp_config.json`, `skills/brodefender/SKILL.md`, `rules/AGENTS.md`, `assets/logo.svg`) |
| **Claude Code** | `.claude-plugin/plugin.json` + `.mcp.json` (plus `plugins/claude-code/` with `/audit` and `/diff`) |
| **OpenAI Codex** | `plugins/codex/` (`skills/brodefender/SKILL.md` + `config.toml` snippet) |
| **Cursor / Windsurf** | `plugins/cursor/` (`mcp.json` + `rules/brodefender.mdc`) |
| **Universal Skill** | `skills/brodefender/SKILL.md` |

---

## Usage

Open a project in your IDE and ask:

> "Audit this project's security with BroDefender"

The agent invokes `audit(project_path=...)`. Russian is the default (`lang="ru"`); full English output is enabled via `lang="en"` or `BRODEFENDER_LANG=en`.

### Passwords & API Keys (Never Paste in Chat!)

```bash
# Store an SSH password in the OS keyring (Windows Credential Manager / macOS Keychain / Secret Service)
brodefender set-password <target>
brodefender delete-password <target>

# Optional: configure your own free Wordfence Intelligence API key (if not using the centralized feed)
brodefender set-secret wordfence
```

### MCP Tools

| Tool | Description |
|---|---|
| `audit(project_path?, scope?, target?, lang?)` | Run security audit (`scope`: `all`, `code`, `server`, `external`; `lang`: `ru` / `en`) |
| `audit_diff(project_path?, from_run?, to_run?)` | Compare two audit runs: fixed, new, remaining, and accepted findings |
| `accept_risk(finding_id, reason, review_date, project_path?)` | Accept a finding until a review date (`.brodefender/accept.yml`) |
| `targets(action, name?, project_path?)` | Manage saved project servers (`~/.brodefender/targets.yaml`): `list`, `show`, `forget` |
| `update_data()` | Refresh the local vulnerability database cache for offline audits |
| `selftest()` | Check version, protocol, form support, and project path diagnostics |

---

## Data Sources & Privacy

- **Source code, git history, SSH keys, and passwords never leave your machine.**
- Every generated report and MCP tool response passes through a fail-closed `Masker` (if an unmasked secret is detected, writing is aborted).
- **Vulnerability databases:**
  - **BroDefender Threat Feed** (automatically built open static snapshot from official primary sources: CVEListV5, GHSA, Apache HTTPd XML, Node.js security-wg, nginx advisories, BDU FSTEC, Abuse.ch CC0, CISA KEV + VulnCheck KEV, Wordfence Intelligence with required Defiant Inc. attribution);
  - **OSV** (Google / OpenSSF) — OS distro packages and dependency lockfiles;
  - **endoflife.date** (MIT) — end-of-life timelines for OSes, databases, runtimes, and frameworks;
  - **FIRST EPSS** and **api.wordpress.org**.
- **Environment variables:**
  - `BRODEFENDER_FEED_URL` — custom mirror URL for threat feeds (supports `https://` and `file://`);
  - `BRODEFENDER_OFFLINE=1` — strictly offline mode (local cache and bundled reference data only);
  - `BRODEFENDER_SOURCE_MODE=standard|minimal` — source attribution verbosity in reports (`standard` by default);
  - `BRODEFENDER_LANG=ru|en` — default report language (`ru`).

---

## Development & Testing

```bash
uv run ruff check .
uv run pytest -m "not ssh and not live"
uv run pytest                             # with Docker testbeds
uv run python -m feeds_builder.cli --out dist/feeds --offline
```
