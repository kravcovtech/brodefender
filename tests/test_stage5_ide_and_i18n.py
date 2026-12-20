"""Stage 5 tests: cross-IDE plugin bundles, setup_ide installer (non-destructive & idempotent), and RU/EN i18n."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
from mcp import Client

from brodefender import setup_ide
from brodefender.engine import run_audit
from brodefender.server import mcp

ROOT = Path(__file__).resolve().parent.parent


def test_shipped_ide_bundles_are_valid() -> None:
    # Universal Agent Skill
    skill = (ROOT / "skills" / "brodefender" / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---\nname: brodefender\n") and "project_path" in skill

    # Antigravity plugin bundle
    ag_dir = ROOT / "plugins" / "antigravity"
    ag_meta = json.loads((ag_dir / "plugin.json").read_text(encoding="utf-8"))
    assert ag_meta["name"] == "brodefender" and ag_meta["displayName"] == "BroDefender"
    assert len(ag_meta["suggestedPrompts"]) == 3
    assert (ag_dir / ag_meta["logo"]).is_file()
    ag_mcp = json.loads((ag_dir / "mcp_config.json").read_text(encoding="utf-8"))
    assert "brodefender" in ag_mcp["mcpServers"]
    assert (ag_dir / "rules" / "AGENTS.md").is_file()
    assert (ag_dir / "skills" / "brodefender" / "SKILL.md").is_file()

    # Claude Code plugin bundle (root + plugins/claude-code)
    cc_meta = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert cc_meta["name"] == "brodefender" and cc_meta["license"] == "MIT"
    cc_mcp = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    assert "brodefender" in cc_mcp["mcpServers"]
    assert (ROOT / "plugins" / "claude-code" / "commands" / "audit.md").is_file()
    assert (ROOT / "plugins" / "claude-code" / "commands" / "diff.md").is_file()

    # OpenAI Codex bundle
    codex_cfg = tomllib.loads((ROOT / "plugins" / "codex" / "config.toml").read_text(encoding="utf-8"))
    assert codex_cfg["mcp_servers"]["brodefender"]["command"] == "uvx"
    assert (ROOT / "plugins" / "codex" / "skills" / "brodefender" / "SKILL.md").is_file()

    # Cursor bundle
    cur_mcp = json.loads((ROOT / "plugins" / "cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert "brodefender" in cur_mcp["mcpServers"]
    assert (ROOT / "plugins" / "cursor" / "rules" / "brodefender.mdc").is_file()


def test_setup_ide_preserves_existing_configs_and_is_idempotent(tmp_path: Path) -> None:
    # Seed pre-existing configs with unrelated MCP servers to prove non-destructive merge
    (tmp_path / ".claude.json").write_text(
        json.dumps({"mcpServers": {"other": {"command": "npx", "args": ["other-mcp"]}}}),
        encoding="utf-8",
    )
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").write_text(
        '[mcp_servers.existing]\ncommand = "node"\nargs = ["server.js"]\n',
        encoding="utf-8",
    )

    rc = setup_ide.setup_cli(["--ide", "all", "--home", str(tmp_path)])
    assert rc == 0
    # Second run must be idempotent
    assert setup_ide.setup_cli(["--ide", "all", "--home", str(tmp_path)]) == 0

    claude = json.loads((tmp_path / ".claude.json").read_text(encoding="utf-8"))
    assert "other" in claude["mcpServers"] and "brodefender" in claude["mcpServers"]

    codex_text = (tmp_path / ".codex" / "config.toml").read_text(encoding="utf-8")
    assert codex_text.count("[mcp_servers.brodefender]") == 1
    parsed_codex = tomllib.loads(codex_text)
    assert "existing" in parsed_codex["mcp_servers"] and "brodefender" in parsed_codex["mcp_servers"]

    assert (tmp_path / ".gemini" / "config" / "plugins" / "brodefender" / "plugin.json").is_file()
    assert (tmp_path / ".cursor" / "mcp.json").is_file()


@pytest.mark.anyio
async def test_i18n_ru_default_and_en_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BRODEFENDER_LANG", raising=False)
    ru_dir = tmp_path / "ru_proj"
    ru_dir.mkdir()
    res_ru = run_audit(ru_dir, "code")
    assert "# Отчёт о безопасности" in (res_ru.report_dir / "report.md").read_text(encoding="utf-8")
    assert "# ТЗ на устранение уязвимостей" in (res_ru.report_dir / "tz.md").read_text(encoding="utf-8")

    en_dir = tmp_path / "en_proj"
    en_dir.mkdir()
    async with Client(mcp) as c:
        r = await c.call_tool("audit", {"project_path": str(en_dir), "scope": "code", "lang": "en"})
    assert r.structured_content["status"] == "ok"
    assert r.structured_content["message"].startswith("Run ")
    en_report = Path(r.structured_content["data"]["report_dir"]) / "report.md"
    en_tz = Path(r.structured_content["data"]["report_dir"]) / "tz.md"
    assert "# Security Audit Report" in en_report.read_text(encoding="utf-8")
    assert "# Vulnerability Remediation Plan" in en_tz.read_text(encoding="utf-8")


@pytest.mark.anyio
async def test_cli_help_version_and_mcp_annotations(capsys: pytest.CaptureFixture[str]) -> None:
    from brodefender import __version__
    from brodefender.server import main as cli_main

    with pytest.raises(SystemExit) as e_help:
        cli_main(["--help"])
    assert e_help.value.code == 0
    assert "brodefender setup" in capsys.readouterr().out

    with pytest.raises(SystemExit) as e_ver:
        cli_main(["--version"])
    assert e_ver.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as e_bad:
        cli_main(["nonexistent-subcommand"])
    assert e_bad.value.code == 2

    tools = await mcp.list_tools()
    by_name = {t.name: t for t in tools}
    assert by_name["selftest"].annotations is not None and by_name["selftest"].annotations.read_only_hint is True
    assert by_name["audit_diff"].annotations is not None and by_name["audit_diff"].annotations.read_only_hint is True
    assert by_name["targets"].annotations is not None and by_name["targets"].annotations.destructive_hint is True
    assert all(t.annotations is not None for t in tools)
