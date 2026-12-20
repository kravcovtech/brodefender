"""Cross-IDE installer for BroDefender (Antigravity, Claude Code, OpenAI Codex, Cursor/Windsurf).

Usage::

    brodefender setup --ide antigravity|claude|codex|cursor|all [--command "uvx --from brodefender brodefender-mcp"]
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import sys
from pathlib import Path
from typing import Literal

from brodefender import __version__
from brodefender.i18n import tr

IdeName = Literal["antigravity", "claude", "codex", "cursor"]
ALL_IDES: tuple[IdeName, ...] = ("antigravity", "claude", "codex", "cursor")

DEFAULT_LAUNCH = ["uvx", "--from", "brodefender", "brodefender-mcp"]

LOGO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <defs>
    <linearGradient id="bg" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0F172A"/>
      <stop offset="100%" stop-color="#1E293B"/>
    </linearGradient>
    <linearGradient id="shield" x1="16" y1="12" x2="48" y2="52" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#22C55E"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="14" fill="url(#bg)"/>
  <path d="M32 10L50 17V31C50 43.2 42.3 51.8 32 55C21.7 51.8 14 43.2 14 31V17L32 10Z" stroke="url(#shield)" stroke-width="3.5" fill="#0B1220"/>
  <path d="M24 32.5L29.5 38L41 25.5" stroke="#22C55E" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

SKILL_MD = """---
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
"""

ANTIGRAVITY_RULES_MD = """# BroDefender Security Audit Rules

- When invoking `brodefender` MCP tools (`audit`, `audit_diff`, `accept_risk`, `targets`), always pass `project_path` pointing to the active workspace folder.
- Never ask the user to paste SSH passwords or API tokens in chat — instruct them to store credentials in the OS keyring via `brodefender set-password <target>`.
- Present any detected signs of compromise (IOC) first as an incident before P0/P1/P2 remediation tasks, and always surface unchecked items from the Coverage section.
"""


def _parse_launch(command: str | None) -> tuple[str, list[str]]:
    if not command:
        return DEFAULT_LAUNCH[0], list(DEFAULT_LAUNCH[1:])
    parts = shlex.split(command, posix=False)
    cleaned = [p.strip('"').strip("'") for p in parts if p.strip()]
    if not cleaned:
        return DEFAULT_LAUNCH[0], list(DEFAULT_LAUNCH[1:])
    return cleaned[0], cleaned[1:]


def _merge_json_mcp(config_path: Path, cmd: str, args: list[str], *, root_key: str = "mcpServers") -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    if config_path.is_file():
        raw = config_path.read_text(encoding="utf-8")
        if raw.strip():
            try:
                loaded = json.loads(raw)
            except ValueError as e:
                raise ValueError(
                    tr(
                        f"Файл {config_path} содержит некорректный JSON (возможно, комментарии JSONC): {e}. "
                        "Чтобы не потерять существующие настройки, файл не изменён.",
                        f"File {config_path} contains invalid JSON (possibly JSONC comments): {e}. "
                        "Refusing to overwrite so existing settings are not lost.",
                    )
                ) from e
            if not isinstance(loaded, dict):
                raise ValueError(
                    tr(
                        f"Файл {config_path} должен содержать JSON-объект на верхнем уровне.",
                        f"File {config_path} must contain a top-level JSON object.",
                    )
                )
            data = loaded
    servers = data.setdefault(root_key, {})
    if not isinstance(servers, dict):
        servers = {}
        data[root_key] = servers
    servers["brodefender"] = {"command": cmd, "args": args}
    config_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _merge_codex_toml(config_path: Path, cmd: str, args: list[str]) -> None:
    config_path.parent.mkdir(parents=True, exist_ok=True)
    existing = config_path.read_text(encoding="utf-8").replace("\r\n", "\n") if config_path.is_file() else ""
    args_toml = ", ".join(json.dumps(a) for a in args)
    block = f"[mcp_servers.brodefender]\ncommand = {json.dumps(cmd)}\nargs = [{args_toml}]\n"
    section_re = re.compile(r"(?ms)^\[mcp_servers\.brodefender\]\s*\n.*?(?=^\[|\Z)")
    if section_re.search(existing):
        updated = section_re.sub(lambda _: block + "\n", existing).rstrip() + "\n"
    else:
        sep = "\n\n" if existing.strip() else ""
        updated = existing.rstrip() + sep + block
    config_path.write_text(updated, encoding="utf-8", newline="\n")


def _write_skill(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    skill_path = dest_dir / "SKILL.md"
    skill_path.write_text(SKILL_MD, encoding="utf-8", newline="\n")
    return skill_path


def install_antigravity(home: Path, cmd: str, args: list[str]) -> list[Path]:
    plugin_dir = home / ".gemini" / "config" / "plugins" / "brodefender"
    (plugin_dir / "assets").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "rules").mkdir(parents=True, exist_ok=True)
    plugin_json = {
        "name": "brodefender",
        "displayName": "BroDefender",
        "version": __version__,
        "author": {"name": "kravcovtech", "url": "https://github.com/kravcovtech"},
        "homepage": "https://github.com/kravcovtech/brodefender",
        "repository": "https://github.com/kravcovtech/brodefender",
        "description": "Read-only security audit of code, Linux servers (SSH), and websites (GET/HEAD/OPTIONS) with IOC & detection readiness.",
        "logo": "assets/logo.svg",
        "suggestedPrompts": [
            "Audit this project and its server security with BroDefender",
            "Check code, Dockerfiles, and dependency locks for vulnerabilities",
            "Compare the latest security audit with the previous run using audit_diff",
        ],
    }
    p_json = plugin_dir / "plugin.json"
    p_json.write_text(json.dumps(plugin_json, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    p_logo = plugin_dir / "assets" / "logo.svg"
    p_logo.write_text(LOGO_SVG, encoding="utf-8", newline="\n")
    p_mcp = plugin_dir / "mcp_config.json"
    _merge_json_mcp(p_mcp, cmd, args)
    p_rules = plugin_dir / "rules" / "AGENTS.md"
    p_rules.write_text(ANTIGRAVITY_RULES_MD, encoding="utf-8", newline="\n")
    p_skill = _write_skill(plugin_dir / "skills" / "brodefender")
    return [p_json, p_mcp, p_skill, p_rules, p_logo]


def install_claude(home: Path, cmd: str, args: list[str]) -> list[Path]:
    p_skill = _write_skill(home / ".claude" / "skills" / "brodefender")
    p_cfg = home / ".claude.json"
    _merge_json_mcp(p_cfg, cmd, args)
    return [p_skill, p_cfg]


def install_codex(home: Path, cmd: str, args: list[str]) -> list[Path]:
    p_skill = _write_skill(home / ".codex" / "skills" / "brodefender")
    p_cfg = home / ".codex" / "config.toml"
    _merge_codex_toml(p_cfg, cmd, args)
    return [p_skill, p_cfg]


def install_cursor(home: Path, cmd: str, args: list[str]) -> list[Path]:
    p_skill = _write_skill(home / ".cursor" / "skills" / "brodefender")
    p_cfg = home / ".cursor" / "mcp.json"
    _merge_json_mcp(p_cfg, cmd, args)
    return [p_skill, p_cfg]


def install_ide(ide: IdeName, *, home: Path | None = None, command: str | None = None) -> list[Path]:
    base = home or Path.home()
    cmd, args = _parse_launch(command)
    if ide == "antigravity":
        return install_antigravity(base, cmd, args)
    if ide == "claude":
        return install_claude(base, cmd, args)
    if ide == "codex":
        return install_codex(base, cmd, args)
    return install_cursor(base, cmd, args)


def setup_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="brodefender setup", description="Install BroDefender plugin/skill and MCP config into IDEs."
    )
    parser.add_argument("--ide", choices=[*ALL_IDES, "all"], default="all", help="Target IDE (default: all)")
    parser.add_argument(
        "--command", default=None, help='Custom MCP launch command (default: "uvx --from brodefender brodefender-mcp")'
    )
    parser.add_argument("--home", type=Path, default=None, help="Override user home directory")
    args = parser.parse_args(argv)
    targets = ALL_IDES if args.ide == "all" else (args.ide,)
    for ide in targets:
        try:
            written = install_ide(ide, home=args.home, command=args.command)
        except ValueError as e:
            print(f"[{ide}] error: {e}", file=sys.stderr)
            return 1
        print(
            tr(
                f"[{ide}] установлено ({len(written)} файлов): {', '.join(str(p) for p in written)}",
                f"[{ide}] installed ({len(written)} files): {', '.join(str(p) for p in written)}",
            )
        )
    if shutil.which("uvx") is None and args.command is None:
        print(
            tr(
                "Подсказка: установите uv (https://docs.astral.sh/uv/) или передайте --command с путём к brodefender-mcp.",
                "Tip: install uv (https://docs.astral.sh/uv/) or pass --command with the path to brodefender-mcp.",
            )
        )
    return 0
