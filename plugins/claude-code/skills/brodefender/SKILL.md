---
name: brodefender
description: Read-only security audit of codebases, Linux servers (SSH), and websites (GET/HEAD/OPTIONS) via the BroDefender MCP server — checks vulnerabilities (OSV, BroDefender Threat Feed, KEV, EPSS, EOL, WordPress, 1C-Bitrix, Drupal/Joomla/Magento/PrestaShop/OpenCart/MODX, Docker), misconfigurations, signs of compromise (IOC, Abuse.ch), and detection readiness (DET). Use when the user asks to audit project/server/site security, check for vulnerabilities or hacks, review remediation tasks (tz.md), compare runs (audit_diff), or accept a risk.
---

# BroDefender — Read-Only Security Audit

BroDefender performs evidence-based, strictly **read-only** security audits across three surfaces:
1. **Project code & dependencies** (`scope="code"`): secrets in files/git history, CI/CD, Dockerfiles, lock files (PHP, JS/TS, Python, Go, Rust, Ruby, GitHub Actions), frameworks, CMS cores.
2. **Linux server over SSH** (`scope="server"`): OS/distro packages, third-party builds, PHP-FPM/nginx/Apache, DBs, hosting panels, firewall, permissions, IOC (web shells, persistence, Abuse.ch C2), and detection readiness.
3. **External website checks** (`scope="external"`): safe GET/HEAD/OPTIONS probes, TLS/HTTPS, cookies, CORS, exposed `.git`/`.env`/backups.

Reports are written to `<project>/.brodefender/reports/<YYYY-MM-DD_HHMM>/` (`report.md`, `tz.md`, `findings.json`) with automatic fail-closed secret masking.

## Mandatory Operating Rules

1. **Always pass `project_path`:** pass the absolute path of the active workspace directory when calling `audit`, `audit_diff`, `accept_risk`, or `targets`.
2. **Never ask for passwords or API keys in chat:** if BroDefender requires an SSH password or optional Wordfence key, tell the user to run in their own terminal:
   - `brodefender set-password <target>`
   - `brodefender set-secret wordfence`
3. **Handle `need_input` cleanly:** if a tool returns `status: "need_input"`, ask the user for the exact requested non-secret fields (e.g. target choice, host key SHA-256 confirmation, `web_root`) and re-invoke the tool with the user's answer.
4. **Never auto-accept risks or forget targets:** call `accept_risk` or `targets(action="forget")` only when the user explicitly requests it.
5. **Respect read-only discipline during audit:** do not modify the server during `audit`. Only apply fixes from `tz.md` if the user explicitly asks to remediate, and follow with `audit_diff` to verify.

## Standard Workflow

1. **Run audit:** call `audit(project_path="<workspace>", scope="all")` (or `code` / `server` / `external` if the user narrowed the scope; pass `lang="en"` for English reports, default is `"ru"`).
2. **Present results in strict priority order:**
   - **Incidents (IOC)** first — treat as active compromise, never as a normal task; highlight the incident response order from `report.md`.
   - **P0** (fix today — KEV / critical exposure) → **P1** (this week) → **P2** (this month / detection readiness).
   - **Coverage («Охват»):** clearly list what could not be checked and why (never report unchecked areas as "clean").
3. **Remediate (when asked):** read `<report_dir>/tz.md`, apply fixes step-by-step with rollback awareness, then re-run `audit` and `audit_diff` to confirm closure.
