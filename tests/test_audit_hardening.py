"""Regression tests for v1.1.0 security, reliability, Alpine, performance, and hygiene hardening."""

from __future__ import annotations

import json
import os
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp import Client

from brodefender import __version__, collector, dbclient, reports, setup_ide, ssh
from brodefender.apps import leaks
from brodefender.masking import Masker, SecretLeakError
from brodefender.models import CoverageItem
from brodefender.registry import Registry, SshTarget, TargetRecord
from brodefender.rules.base import AuditContext
from brodefender.rules.ioc.host import IocMatches
from brodefender.server import mcp
from brodefender.stack import LocalSource
from brodefender.vulndata import upstream
from brodefender.vulndata.fetch import DataUnavailable
from brodefender.vulndata.refdata import Ioc
from feeds_builder import cli as feed_cli

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ Stage 1 (P0)


def test_ssh_proxycommand_quoting_and_injection_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    # Quote known_hosts paths with spaces
    kh = ssh._quote_kh_paths(["/home/user/.ssh/known_hosts", "C:/Users/John Doe/.brodefender/known_hosts"])
    assert kh == '/home/user/.ssh/known_hosts "C:/Users/John Doe/.brodefender/known_hosts"'

    # Reject shell metacharacters in ProxyJump
    bad = ssh.OpenSsh(SshTarget(host="inner"))
    bad._effective = {"proxyjump": ["jump;id"], "userknownhostsfile": ["/tmp/kh"]}
    with pytest.raises(ssh.SshFailure) as exc:
        bad.jump()
    assert exc.value.kind == "other"

    # Valid ProxyJump with spaced ssh binary produces properly quoted ProxyCommand
    monkeypatch.setenv("BRODEFENDER_SSH", "C:/Program Files/OpenSSH/ssh.exe")
    monkeypatch.delenv("BRODEFENDER_SSH_CONFIG", raising=False)
    monkeypatch.delenv("GUARD_SSH_CONFIG", raising=False)
    ok = ssh.OpenSsh(SshTarget(host="inner"))
    ok._effective = {
        "proxyjump": ["bastion.example.test"],
        "userknownhostsfile": ["C:/Users/John Doe/.ssh/known_hosts"],
    }
    args = ok._jump_args()
    assert len(args) == 2 and args[0] == "-o" and args[1].startswith("ProxyCommand=")
    if os.name == "nt":
        assert '"C:/Program Files/OpenSSH/ssh.exe"' in args[1]
    else:
        assert "'C:/Program Files/OpenSSH/ssh.exe'" in args[1]


def test_local_source_and_leaks_block_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("DB_PASSWORD=SuperSecretOutsidePassword123\n", encoding="utf-8")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("print('ok')\n", encoding="utf-8")
    link = proj / ".env"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks require elevated privileges on this Windows host")

    src = LocalSource(proj)
    assert ".env" not in set(src.files())
    assert src.read_text(".env") is None
    assert src.read_text("../outside.txt") is None
    assert src.read_text("app.py") == "print('ok')\n"

    # Also verify leaks.scan_tracked refuses to follow a tracked symlink
    subprocess.run(["git", "-C", str(proj), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(proj), "add", ".env", "app.py"], check=True)
    hits, _guarded, tracked = leaks.scan_tracked(proj)
    assert ".env" in tracked
    assert hits == []


def test_exclude_from_git_handles_worktree_dot_git_file(tmp_path: Path) -> None:
    common = tmp_path / "repo.git"
    wt_git = common / "worktrees" / "wt1"
    wt_git.mkdir(parents=True)
    (wt_git / "commondir").write_text("../..\n", encoding="utf-8")
    proj = tmp_path / "wt1"
    proj.mkdir()
    (proj / ".git").write_text(f"gitdir: {wt_git}\n", encoding="utf-8")

    reports._exclude_from_git(proj)
    exclude = common / "info" / "exclude"
    assert exclude.is_file()
    assert ".brodefender/" in exclude.read_text(encoding="utf-8")


def test_manifest_sha256_automatically_verified_on_fetch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cve_dir = tmp_path / "cves"
    cve_dir.mkdir()
    (cve_dir / "CVE-2026-33333.json").write_text(
        json.dumps(
            {
                "cveMetadata": {"cveId": "CVE-2026-33333", "state": "PUBLISHED"},
                "containers": {
                    "cna": {
                        "title": "Redis test issue",
                        "metrics": [{"cvssV3_1": {"baseScore": 8.1}}],
                        "affected": [
                            {
                                "vendor": "Redis",
                                "product": "Redis",
                                "versions": [{"status": "affected", "version": "7.0.0", "lessThan": "7.2.5"}],
                            }
                        ],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "feeds"
    feed_cli.build_from_sources(out_dir, cvelist_dir=cve_dir, live=False)
    monkeypatch.setenv("BRODEFENDER_FEED_URL", out_dir.as_uri())

    # Intact feed passes automatic manifest SHA-256 verification
    prod = upstream.fetch_product("redis", force=True)
    assert len(prod.vulns) == 1 and prod.vulns[0].id == "CVE-2026-33333"

    # Tampering with upstream-redis.json must be rejected via manifest.json SHA-256 check:
    # 1) direct fetch fails closed with DataUnavailable("...SHA-256...")
    # 2) cached fetch_product rejects tampered payload and falls back to intact cache ("stale")
    tampered = json.loads((out_dir / "upstream-redis.json").read_text(encoding="utf-8"))
    tampered["items"] = []
    (out_dir / "upstream-redis.json").write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(DataUnavailable, match="SHA-256"):
        upstream.fetch_feed_json("upstream-redis.json")
    stale = upstream.fetch_product("redis", force=True)
    assert stale.loaded.origin == "stale" and "SHA-256" in (stale.loaded.note or "")
    assert len(stale.vulns) == 1 and stale.vulns[0].id == "CVE-2026-33333"


# ------------------------------------------------------------------ Stage 2 (P1)


@pytest.mark.anyio
async def test_targets_forget_removes_host_key_from_known_hosts(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    rec = TargetRecord(
        project=str(proj.resolve()),
        name="prod-box",
        ssh=SshTarget(host="198.51.100.88", port=2222, user="deploy"),
        basis="test",
        host_key="SHA256:abc",
    )
    reg = Registry()
    reg.upsert(rec)
    reg.save()

    kh = ssh.guard_known_hosts()
    kh.parent.mkdir(parents=True, exist_ok=True)
    kh.write_text(
        "[198.51.100.88]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey1\n"
        "203.0.113.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2\n",
        encoding="utf-8",
    )

    async with Client(mcp) as c:
        res = (
            await c.call_tool("targets", {"action": "forget", "name": "prod-box", "project_path": str(proj)})
        ).structured_content
    assert res["status"] == "ok"
    remaining = kh.read_text(encoding="utf-8")
    assert "198.51.100.88" not in remaining
    assert "203.0.113.10" in remaining


def test_setup_ide_refuses_corrupt_json_and_handles_windows_toml(tmp_path: Path) -> None:
    # Malformed JSON / JSONC must NOT be wiped
    claude_cfg = tmp_path / ".claude.json"
    original = '// user comment\n{"mcpServers": {"keep": {"command": "node"}}}\n'
    claude_cfg.write_text(original, encoding="utf-8")
    rc = setup_ide.setup_cli(["--ide", "claude", "--home", str(tmp_path)])
    assert rc == 1
    assert claude_cfg.read_text(encoding="utf-8") == original

    # Windows paths with backslashes and CRLF in Codex TOML must not be corrupted by re.sub
    codex_cfg = tmp_path / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_bytes(
        b'[mcp_servers.brodefender]\r\ncommand = "old"\r\nargs = []\r\n\r\n[mcp_servers.other]\r\ncommand = "x"\r\n'
    )
    win_cmd = r'"C:\Users\new_user\AppData\uvx.exe" --from brodefender brodefender-mcp'
    assert setup_ide.setup_cli(["--ide", "codex", "--home", str(tmp_path), "--command", win_cmd]) == 0
    parsed = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
    assert parsed["mcp_servers"]["brodefender"]["command"] == r"C:\Users\new_user\AppData\uvx.exe"
    assert parsed["mcp_servers"]["other"]["command"] == "x"

    # Antigravity plugin.json uses dynamic __version__
    assert setup_ide.setup_cli(["--ide", "antigravity", "--home", str(tmp_path)]) == 0
    ag_meta = json.loads(
        (tmp_path / ".gemini" / "config" / "plugins" / "brodefender" / "plugin.json").read_text(encoding="utf-8")
    )
    assert ag_meta["version"] == __version__


@pytest.mark.anyio
async def test_dbclient_cms_state_guards_long_wp_prefix() -> None:
    # 57-char prefix passes wp_options (57+7=64) but fails wp_usermeta (57+8=65)
    long_prefix = "a" * 57
    wp_cfg = (
        "<?php\n"
        "define('DB_NAME', 'wpdb');\n"
        "define('DB_USER', 'wpuser');\n"
        "define('DB_PASSWORD', 'secretpw');\n"
        f"$table_prefix = '{long_prefix}';\n"
    )
    c = collector.Collected(
        web_root="/var/www/site",
        files={
            "/var/www/site/wp-config.php": collector.RemoteFile(
                "/var/www/site/wp-config.php", len(wp_cfg), wp_cfg.encode()
            )
        },
    )

    class DummyConn:
        method = "key"

        async def run(self, command: str, stdin: bytes | None = None, timeout: float = 30):
            raise AssertionError("should not execute query for invalid prefix")

        async def close(self) -> None:
            return None

    st = await dbclient.cms_state(DummyConn(), c, "/var/www/site", Masker())  # type: ignore[arg-type]
    assert st.notes and st.queries == []


def test_masker_hardening_partial_pem_guillemet_and_assert_clean() -> None:
    m = Masker()
    # Secret containing guillemet « must NOT bypass pattern masking
    out = m.mask_text("DB_PASSWORD=my«secret»password123")
    assert "my«secret»password123" not in out

    # Truncated PEM private key (no END marker) must still be masked
    partial_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEAAAA"
    masked_pem = m.mask_text(partial_pem)
    assert "b3BlbnNzaC1rZXktdjE" not in masked_pem
    m.assert_clean(masked_pem, "report.md")

    # assert_clean catches unmasked high-confidence tokens even without add_secret()
    with pytest.raises(SecretLeakError):
        m.assert_clean("leaked key AKIAIOSFODNN7ABCDEFG in output", "report.md")
    with pytest.raises(SecretLeakError):
        m.assert_clean(partial_pem, "tz.md")


def test_collector_single_pass_and_busybox_fallbacks() -> None:
    script = collector.build_script("/var/www/site").decode("utf-8")
    # sec() must execute $TO sh -c "$2" only ONCE (single-pass stdout + stderr capture)
    sec_block = script.split("sec() {", 1)[1].split("} 3>&1", 1)[0]
    assert sec_block.count('$TO sh -c "$2"') == 1
    # BusyBox fallbacks exist for find -printf and ps --no-headers
    assert "_FP=0" in script and 'if [ "$_FP" = 1 ]; then' in script
    assert "ps -o pid,ppid,user,comm" in script


# ------------------------------------------------------------------ Stage 3 (P2)


def test_ioc14_fast_set_lookup_handles_large_live_iocs() -> None:
    live = [
        Ioc(type="ip", value=f"198.51.100.{i}", context="test", source="feodo:cc0", verified=True, added="2026-12-20")
        for i in range(1, 250)
    ]
    live.append(
        Ioc(
            type="ip",
            value="203.0.113.77",
            context="CobaltStrike C2",
            source="feodo:cc0",
            verified=True,
            added="2026-12-20",
        )
    )
    bundle = SimpleNamespace(live_iocs=lambda: live)
    collected = collector.Collected(
        uid=0,
        complete=True,
        sections={
            "conns": collector.Section(
                "conns", rc=0, out=b'0 0 10.0.0.5:41234 203.0.113.77:443 users:(("php",pid=1,fd=3))\n'
            ),
            "ioc_hits": collector.Section("ioc_hits", rc=0, out=b""),
        },
    )
    ctx = AuditContext(
        project_path=".",
        scope="server",
        facts={"server": collected, "vulndata": bundle},
        available={"server"},
    )
    outcomes = list(IocMatches().evaluate(ctx))
    assert len(outcomes) == 1
    assert not isinstance(outcomes[0], CoverageItem)
    assert outcomes[0].incident is True and outcomes[0].confidence.value == "confirmed"


def test_ide_skill_and_plugin_assets_stay_in_sync() -> None:
    for rel in (
        "skills/brodefender/SKILL.md",
        "plugins/antigravity/skills/brodefender/SKILL.md",
        "plugins/claude-code/skills/brodefender/SKILL.md",
        "plugins/codex/skills/brodefender/SKILL.md",
    ):
        assert (ROOT / rel).read_text(encoding="utf-8") == setup_ide.SKILL_MD, f"drift in {rel}"
    assert (ROOT / "plugins/antigravity/assets/logo.svg").read_text(encoding="utf-8") == setup_ide.LOGO_SVG
    assert (ROOT / "plugins/antigravity/rules/AGENTS.md").read_text(encoding="utf-8") == setup_ide.ANTIGRAVITY_RULES_MD
    for rel in (
        "plugins/antigravity/plugin.json",
        ".claude-plugin/plugin.json",
        "plugins/claude-code/.claude-plugin/plugin.json",
    ):
        meta = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        assert meta["version"] == __version__, f"version drift in {rel}"
