"""Stage 2.7: asking for missing access, and saying which source failed and why."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import mcp_types as types
import pytest
from mcp import Client

from brodefender import collector, ssh
from brodefender.registry import Registry
from brodefender.server import mcp

FORM = {"host": "203.0.113.40", "port": 2222, "user": "web", "identity_file": "~/.ssh/client_key",
        "web_root": "/srv/www/app", "allowed": True}  # fmt: skip


def responder(log: list, action: str = "accept", content: dict | None = None):
    async def cb(context, params):
        log.append(params)
        assert "password" not in json.dumps(params.requested_schema).lower()
        return types.ElicitResult(action=action, content=content)

    return cb


async def call(args: dict, cb=None) -> dict:
    async with Client(mcp, elicitation_callback=cb) as c:
        return (await c.call_tool("audit", args)).structured_content


def empty_project(tmp_path: Path) -> Path:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "index.php").write_text("<?php echo 1;", encoding="utf-8")
    return p


def coverage(r: dict) -> dict[str, str]:
    data = json.loads((Path(r["data"]["report_dir"]) / "findings.json").read_text(encoding="utf-8"))
    return {c["subject"]: c["reason"] for c in data["coverage"]}


@pytest.mark.anyio
async def test_form_collects_access_and_is_not_asked_again(tmp_path: Path) -> None:
    p = empty_project(tmp_path)
    log: list = []
    r = await call({"project_path": str(p)}, responder(log, content=FORM))
    assert r["status"] == "ok" and len(log) == 1
    assert set(log[0].requested_schema["properties"]) == {
        "host",
        "port",
        "user",
        "identity_file",
        "web_root",
        "allowed",
    }
    (rec,) = Registry.load().for_project(p)
    assert (rec.ssh.host, rec.ssh.port, rec.ssh.user, rec.ssh.identity_file, rec.web_root) == (
        "203.0.113.40", 2222, "web", "~/.ssh/client_key", "/srv/www/app",
    )  # fmt: skip
    assert rec.default and rec.basis.startswith("указано в форме")
    again: list = []
    r2 = await call({"project_path": str(p)}, responder(again, action="cancel"))
    assert r2["status"] == "ok" and again == []
    # the offline test guard makes the connection fail: the reason names the target and where access came from
    assert "цель web@203.0.113.40:2222, доступ: указано в форме" in coverage(r2)["server:connection"]


@pytest.mark.anyio
async def test_form_without_permission_does_not_register(tmp_path: Path) -> None:
    p = empty_project(tmp_path)
    r = await call({"project_path": str(p)}, responder([], content={**FORM, "allowed": False}))
    assert r["status"] == "error" and "право не подтверждено" in r["message"]
    assert not Registry.path().exists()


@pytest.mark.anyio
async def test_decline_means_no_server_and_is_remembered(tmp_path: Path) -> None:
    p = empty_project(tmp_path)
    r = await call({"project_path": str(p)}, responder([], action="decline"))
    assert r["status"] == "ok" and Registry.load().has_no_server(p)
    log: list = []
    r2 = await call({"project_path": str(p)}, responder(log, action="cancel"))
    assert r2["status"] == "ok" and log == []
    assert "владелец указал, что сервера нет" in coverage(r2)["server:access"]
    r3 = await call({"project_path": str(p), "target": "admin@198.51.100.9", "confirm_target": True})
    assert r3["status"] == "ok" and not Registry.load().has_no_server(p)


@pytest.mark.anyio
async def test_cancel_does_not_remember_and_server_scope_decline_is_an_error(tmp_path: Path) -> None:
    p = empty_project(tmp_path)
    assert (await call({"project_path": str(p)}, responder([], action="cancel")))["status"] == "ok"
    assert not Registry.path().exists()
    r = await call({"project_path": str(p), "scope": "server"}, responder([], action="decline"))
    assert r["status"] == "error" and "сервер не указан" in r["message"]


@pytest.mark.anyio
async def test_server_scope_without_forms_asks_in_chat_then_uses_args(tmp_path: Path) -> None:
    p = empty_project(tmp_path)
    r = await call({"project_path": str(p), "scope": "server"})
    assert r["status"] == "need_input"
    assert set(r["data"]["fields"]) == {"target", "identity_file", "web_root", "confirm_target"}
    args = {"project_path": str(p), "scope": "server", "target": "web@203.0.113.41:2200", "confirm_target": True,
            "identity_file": "~/.ssh/k2", "web_root": "/srv/app"}  # fmt: skip
    r2 = await call(args)
    assert r2["status"] == "ok"
    rec = Registry.load().default_for(p)
    assert (rec.ssh.port, rec.ssh.identity_file, rec.web_root) == (2200, "~/.ssh/k2", "/srv/app")


@pytest.mark.anyio
async def test_overrides_update_a_registered_target(tmp_path: Path) -> None:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CLAUDE.md").write_text("`ssh deploy@shop.example.org`\n", encoding="utf-8")
    assert (await call({"project_path": str(p), "scope": "server"}))["status"] == "ok"
    r = await call({"project_path": str(p), "scope": "server", "web_root": "/var/www/shop", "identity_file": "~/k"})
    assert r["status"] == "ok"
    (rec,) = Registry.load().for_project(p)
    assert (rec.web_root, rec.ssh.identity_file) == ("/var/www/shop", "~/k")


def test_web_root_frames_and_coverage() -> None:
    enc = [base64.b64encode(x.encode()).decode() for x in ("/var/www/a", "/var/www/b c")]
    out = f"@@GUARD v=1 uid=0\n@@W {enc[0]} {enc[1]}\n@@WR given \n@@END\n".encode()
    c = collector.parse(out)
    assert c.web_root is None and c.web_root_candidates == ["/var/www/a", "/var/www/b c"]
    (item,) = [i for i in collector.coverage(c, None) if i.subject == "server:webroot"]
    assert item.status == "not_checked" and "/var/www/b c" in item.reason and "web_root" in item.reason
    c2 = collector.parse(f"@@GUARD v=1 uid=0\n@@W {enc[0]}\n@@WR nginx {enc[0]}\n@@END\n".encode())
    assert (c2.web_root, c2.web_root_source) == ("/var/www/a", "nginx")


# ------------------------------------------------------------------ real failures (-m ssh)


@pytest.fixture
def ssh_env(test_servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        f"Host *\n    UserKnownHostsFile {(tmp_path / 'kh').as_posix()}\n"
        f"    IdentityFile {test_servers.KEY.as_posix()}\n    IdentitiesOnly yes\n"
        "Host ubuntu-deployer\n    HostName 127.0.0.1\n    Port 2201\n    User deployer\n"
        "Host alma-deployer\n    HostName 127.0.0.1\n    Port 2203\n    User deployer\n"
        "Host ubuntu-passuser\n    HostName 127.0.0.1\n    Port 2201\n    User passuser\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))
    monkeypatch.setattr(ssh, "CONNECT_TIMEOUT", 3)
    return test_servers


def accept_key():
    async def cb(context, params):
        fp = params.requested_schema["properties"]["fingerprint"]["default"]
        return types.ElicitResult(action="accept", content={"trust": True, "fingerprint": fp})

    return cb


@pytest.mark.ssh
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("ssh deploy@10.255.255.1", ("таймаут подключения", "сервер недоступен")),
        ("ssh deploy@nohost.invalid", ("имя хоста не найдено в DNS",)),
        (
            "ssh ubuntu-passuser",
            ("ключ (и пароль, если есть) не подошли", "brodefender-mcp set-password ubuntu-passuser"),
        ),
    ],
)
async def test_failure_reason_and_source(ssh_env, tmp_path: Path, line: str, expected: tuple[str, ...]) -> None:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CLAUDE.md").write_text(f"Сервер:\n\n    {line}\n", encoding="utf-8")
    r = await call({"project_path": str(p), "scope": "server"}, accept_key())
    assert r["status"] == "ok", r
    reason = coverage(r)["server:connection"]
    assert any(e in reason for e in expected), reason
    assert "доступ: CLAUDE.md:3" in reason


@pytest.mark.ssh
@pytest.mark.anyio
@pytest.mark.parametrize("alias", ["ubuntu-deployer", "alma-deployer"])
async def test_web_root_found_in_nginx_and_remembered(ssh_env, tmp_path: Path, alias: str) -> None:
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CLAUDE.md").write_text(f"`ssh {alias}`\n", encoding="utf-8")
    r = await call({"project_path": str(p), "scope": "server"}, accept_key())
    assert r["status"] == "ok" and r["data"]["server"]["stack"] == ["php"], r["data"]
    assert coverage(r)["server:webroot"] == "определён по nginx: /var/www/site"  # public/ → app root
    assert Registry.load().default_for(p).web_root == "/var/www/site"
