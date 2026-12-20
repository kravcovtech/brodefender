"""Stage 2.5: SSH connection against the Docker test servers (pytest -m ssh)."""

from __future__ import annotations

from pathlib import Path

import mcp_types as types
import pytest
from keyring.backend import KeyringBackend
from mcp import Client
from pydantic import SecretStr

from brodefender import ssh
from brodefender.registry import Registry, SshTarget
from tests.servers import harness

pytestmark = [pytest.mark.ssh, pytest.mark.anyio]

PASS = harness.CREDS["GUARD_TEST_PASSUSER_PASSWORD"]


@pytest.fixture
def env(test_servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """Own ssh config + empty known_hosts: nothing of the owner's ~/.ssh is read or written."""
    key = test_servers.KEY.as_posix()
    user_kh = (tmp_path / "user_known_hosts").as_posix()
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        f"Host *\n    UserKnownHostsFile {user_kh}\n    IdentityFile {key}\n    IdentitiesOnly yes\n"
        "Host jump\n    HostName 127.0.0.1\n    Port 2201\n    User deployer\n"
        "Host inner\n    HostName alma-clean\n    User deployer\n    ProxyJump jump\n"
        "Host ubuntu-deployer\n    HostName 127.0.0.1\n    Port 2201\n    User deployer\n"
        "Host ubuntu-passuser\n    HostName 127.0.0.1\n    Port 2201\n    User passuser\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))
    return {"user_kh": Path(user_kh)}


async def trusted(t: SshTarget) -> None:
    """Confirm whatever keys are unknown on the way (jump first, then the target)."""
    for _ in range(3):
        try:
            await ssh.check_host_key(t)
            return
        except ssh.HostKeyUnknown as e:
            ssh.trust_host_keys(e.keys)
    raise AssertionError("host key still unknown")


def ubuntu(user: str) -> SshTarget:
    return SshTarget(host="127.0.0.1", port=2201, user=user)


async def test_unknown_host_key_blocks_connection(env) -> None:
    t = ubuntu("deployer")
    with pytest.raises(ssh.HostKeyUnknown) as e:
        await ssh.check_host_key(t)
    assert e.value.keys[0].fingerprint.startswith("SHA256:") and e.value.host == "deployer@127.0.0.1:2201"
    with pytest.raises(ssh.SshFailure) as f:
        await ssh.connect(t)
    assert f.value.kind == "host_key_unknown"
    assert not ssh.guard_known_hosts().exists() and not env["user_kh"].exists()  # nothing written silently


async def test_key_login_and_privileges(env) -> None:
    await trusted(ubuntu("root"))
    assert env["user_kh"].exists() is False  # trust goes to Guard's own file only
    for user, expected in (("root", "root"), ("deployer", "sudo"), ("siteuser", "user")):
        conn = await ssh.connect(ubuntu(user))
        assert conn.method == "key" and await ssh.privilege(conn) == expected
    r = await conn.run("cat", stdin=b"line with 'quotes' and $dollar")
    assert r.rc == 0 and r.stdout == b"line with 'quotes' and $dollar"


async def test_password_login_only_when_key_refused(env) -> None:
    await trusted(ubuntu("passuser"))
    with pytest.raises(ssh.SshFailure) as f:
        await ssh.connect(ubuntu("passuser"))
    assert f.value.kind == "auth"
    conn = await ssh.connect(ubuntu("passuser"), SecretStr(PASS))
    try:
        assert conn.method == "password" and await ssh.privilege(conn) == "user"
    finally:
        await conn.close()
    with pytest.raises(ssh.SshFailure) as f:
        await ssh.connect(ubuntu("passuser"), SecretStr("wrong-password-123"))
    assert f.value.kind == "auth"
    key_conn = await ssh.connect(ubuntu("deployer"), SecretStr("unused-password"))  # key works: no password path
    assert key_conn.method == "key"


async def test_jump_host(env) -> None:
    inner = SshTarget(host="inner", via_alias=True)
    with pytest.raises(ssh.HostKeyUnknown) as e:
        await ssh.check_host_key(inner)
    assert (e.value.host, e.value.display) == ("jump", "jump (deployer@127.0.0.1:2201)")  # jump host first
    await trusted(inner)
    conn = await ssh.connect(inner)
    assert await ssh.privilege(conn) == "sudo"
    assert (await conn.run("cat /etc/os-release")).stdout.count(b"AlmaLinux") >= 1


async def test_changed_host_key_is_refused(env) -> None:
    other = "[127.0.0.1]:2201 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
    env["user_kh"].write_text(other, encoding="utf-8")
    with pytest.raises(ssh.SshFailure) as f:
        await ssh.check_host_key(ubuntu("deployer"))
    assert f.value.kind == "host_key_changed"


async def test_failures_are_classified(env) -> None:
    for t, kind in ((SshTarget(host="127.0.0.1", port=2299), "refused"), (SshTarget(host="nohost.invalid"), "no_host")):
        with pytest.raises(ssh.SshFailure) as f:
            await ssh.check_host_key(t)
        assert f.value.kind == kind


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


def accept_host_key(log: list):
    async def cb(context, params):
        log.append(params)
        props = params.requested_schema["properties"]
        return types.ElicitResult(
            action="accept", content={"trust": True, "fingerprint": props["fingerprint"]["default"]}
        )

    return cb


async def test_audit_end_to_end_read_only(env, test_servers, tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("Сервер: `ssh ubuntu-deployer`, сайт /var/www/site\n", encoding="utf-8")
    server = test_servers.SERVERS["ubuntu-clean"]
    before = test_servers.snapshot(server)
    log: list = []
    async with Client(mcp_server(), elicitation_callback=accept_host_key(log)) as c:
        r = (await c.call_tool("audit", {"project_path": str(project), "scope": "server"})).structured_content
        assert r["status"] == "ok" and len(log) == 1, r
        assert r["data"]["connection"] == "подключение по ключу, права: sudo"
        r2 = (await c.call_tool("audit", {"project_path": str(project), "scope": "server"})).structured_content
        assert r2["status"] == "ok" and len(log) == 1  # key remembered: no second question
        assert r2["data"]["connection"] == "подключение по ключу, права: sudo"
        collected = r2["data"]["server"]
        assert collected["stack"] == ["php"] and collected["files"] >= 3
        assert collected["sections"]["sudoers"] == "ok" and collected["sections"]["webroot_tree"] == "ok"
        report = (Path(r2["data"]["report_dir"]) / "report.md").read_text(encoding="utf-8")
        assert "Guard-Test-Db-Pass-2026" not in report  # .env was fetched into memory only
    (rec,) = Registry.load().for_project(project)
    assert rec.host_key and rec.host_key.startswith("SHA256:")
    assert test_servers.snapshot_diff(before, test_servers.snapshot(server)) == []


async def test_audit_password_from_keyring_never_in_report(env, tmp_path: Path, monkeypatch) -> None:
    import keyring

    ring = MemoryKeyring()
    monkeypatch.setattr(keyring, "get_keyring", lambda: ring)
    keyring.set_keyring(ring)
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("`ssh ubuntu-passuser`\n", encoding="utf-8")
    await trusted(ubuntu("passuser"))
    async with Client(mcp_server()) as c:
        r = (await c.call_tool("audit", {"project_path": str(project), "scope": "server"})).structured_content
    assert "brodefender-mcp set-password ubuntu-passuser" in str(r["data"]["connection"])
    ring.set_password("brodefender-mcp", "ubuntu-passuser", PASS)
    async with Client(mcp_server()) as c:
        r = (await c.call_tool("audit", {"project_path": str(project), "scope": "server"})).structured_content
    assert r["data"]["connection"] == "подключение по паролю (пароль: хранилище ОС), права: user"
    for name in ("report.md", "tz.md", "findings.json"):
        assert PASS not in (Path(r["data"]["report_dir"]) / name).read_text(encoding="utf-8")


def mcp_server():
    from brodefender.server import mcp

    return mcp


async def test_audit_host_key_via_chat_without_forms(env, tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("`ssh ubuntu-deployer`\n", encoding="utf-8")
    args = {"project_path": str(project), "scope": "server"}
    async with Client(mcp_server()) as c:
        r = (await c.call_tool("audit", args)).structured_content
        assert r["status"] == "need_input" and "SHA256:" in r["message"]
        fp = r["data"]["fields"]["trust_host_key"].split()[0]
        wrong = (await c.call_tool("audit", {**args, "trust_host_key": "SHA256:not-the-key"})).structured_content
        assert wrong["status"] == "need_input" and not ssh.guard_known_hosts().exists()
        ok = (await c.call_tool("audit", {**args, "trust_host_key": fp})).structured_content
    assert ok["status"] == "ok" and ok["data"]["connection"] == "подключение по ключу, права: sudo"
    assert Registry.load().for_project(project)[0].host_key == fp
