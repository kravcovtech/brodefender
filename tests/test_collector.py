"""Stage 2.6: read-only collector — frame parsing (unit) and real runs on the test servers (-m ssh)."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from brodefender import collector, dbclient, ssh, stack
from brodefender.masking import Masker
from brodefender.registry import SshTarget


def b64(data: bytes) -> bytes:
    return base64.encodebytes(data)


def frames(*parts: bytes) -> bytes:
    return b"".join(parts)


def test_parse_sections_files_and_statuses() -> None:
    weird = "/var/www/site/dir with space/it's $weird\nname.txt"
    out = frames(
        b"@@GUARD v=1 uid=1001\n",
        b"@@S os\n", b64(b"ID=ubuntu\n"), b"@@R os 0\n",
        b"@@S sudoers\n", b"@@R sudoers 1\n@@E sudoers\n", b64(b"cat: /etc/sudoers: Permission denied\n"),
        b"@@S nginx\n", b"@@R nginx 1\n@@E nginx\n", b64(b"nginx: [emerg] open() failed\n"),
        b"@@S firewall\n", b"@@R firewall 127\n",
        b"@@S big\n", b64(b"x" * 100), b"@@R big 141\n",
        b"@@F ", base64.b64encode(weird.encode()), b" 11\n", b64(b"@@S fake\nhi"), b"@@FR 0\n",
        b"@@END\n",
    )  # fmt: skip
    c = collector.parse(out)
    assert (c.version, c.uid, c.complete, c.fatal) == (1, 1001, True, None)
    st = {n: s.status for n, s in c.sections.items()}
    assert st == {"os": "ok", "sudoers": "denied", "nginx": "denied", "firewall": "missing", "big": "truncated"}
    f = c.files[weird]
    assert f.data == b"@@S fake\nhi" and f.size == 11 and not f.truncated  # content never parsed as a frame
    assert c.sections["os"].text == "ID=ubuntu\n"


def test_parse_incomplete_output_is_reported() -> None:
    c = collector.parse(b"@@GUARD v=1 uid=0\n@@S os\n" + b64(b"partial"))
    assert not c.complete and c.sections["os"].rc is None and c.sections["os"].out == b"partial"


def test_script_quotes_web_root_and_sections() -> None:
    script = collector.build_script("/var/www/it's site", {"x": "echo 'a b'"}).decode()
    assert "WEBROOT='/var/www/it'\"'\"'s site'" in script
    assert "sec x 'echo '\"'\"'a b'\"'\"''" in script
    for forbidden in (
        "mktemp",
        "> /tmp",
        ">/tmp",
        "tee ",
        "rm -",
        "wp-cli",
        "wp core",
        "php artisan",
        "python manage.py",
    ):
        assert forbidden not in script


def test_coverage_mapping() -> None:
    c = collector.parse(b"@@GUARD v=1 uid=5\n@@S sshd\n@@R sshd 255\n@@E sshd\n" + b64(b"no hostkeys") + b"@@END\n")
    items = {i.subject: i for i in collector.coverage(c, None)}
    assert items["server:sshd"].status == "not_checked" and "нет прав" in items["server:sshd"].reason
    assert items["server:webroot"].status == "not_checked"
    (fail,) = collector.coverage(None, "/w", "таймаут подключения")
    assert fail.subject == "server:collector" and fail.reason == "таймаут подключения"


# ------------------------------------------------------------------ against containers


@pytest.fixture
def ssh_env(test_servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        f"Host *\n    UserKnownHostsFile {(tmp_path / 'kh').as_posix()}\n"
        f"    IdentityFile {test_servers.KEY.as_posix()}\n    IdentitiesOnly yes\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))
    return test_servers


async def _open(port: int, user: str) -> tuple[ssh.Connection, str]:
    t = SshTarget(host="127.0.0.1", port=port, user=user)
    try:
        await ssh.check_host_key(t)
    except ssh.HostKeyUnknown as e:
        ssh.trust_host_keys(e.keys)
    conn = await ssh.connect(t)
    return conn, await ssh.privilege(conn)


@pytest.mark.ssh
@pytest.mark.anyio
@pytest.mark.parametrize("name", ["ubuntu-clean", "alma-clean"])
@pytest.mark.parametrize("user", ["root", "siteuser"])
async def test_collect_read_only(ssh_env, name: str, user: str) -> None:
    server = ssh_env.SERVERS[name]
    # login first: PAM on Ubuntu writes ~/.cache/motd.legal-displayed on the first login — sshd, not the audit
    conn, priv = await _open(server.port, user)
    before = ssh_env.snapshot(server)
    c = await collector.collect(conn, priv, "/var/www/site")
    probe = await dbclient.probe_grants(conn, c, "/var/www/site", Masker())  # the DB query is read-only too
    state = await dbclient.cms_state(conn, c, "/var/www/site", Masker())  # no CMS on the stand: no query
    assert ssh_env.snapshot_diff(before, ssh_env.snapshot(server)) == []
    assert probe.status == "ok", probe
    assert state.queries == [] and c.sections["cms_components"].status == "ok"  # parsed by dash and bash
    assert c.complete and c.fatal is None and c.version == collector.COLLECTOR_VERSION
    st = {n: s.status for n, s in c.sections.items()}
    assert st["os"] == st["packages"] == st["passwd"] == st["webroot_tree"] == "ok"
    assert len(c.sections["packages"].text.splitlines()) > 100
    assert st["sudoers"] == ("ok" if user == "root" else "denied")
    assert "/var/www/site/composer.lock" in c.files and "/var/www/site/.env" in c.files
    assert "dir with space/it's $weird.txt" in [row[4] for row in c.tree()]
    assert [s.name for s in stack.detect(collector.RemoteSource(c, "/var/www/site"))] == ["php"]


@pytest.mark.ssh
@pytest.mark.anyio
async def test_collect_web_root_with_space_and_sudo(ssh_env) -> None:
    conn, priv = await _open(ssh_env.SERVERS["ubuntu-clean"].port, "deployer")
    assert priv == "sudo"
    c = await collector.collect(conn, priv, "/var/www/site/dir with space")
    assert c.uid == 0 and c.sections["sudoers"].status == "ok"
    assert [row[4] for row in c.tree() if row[0] == "f"] == ["it's $weird.txt"]
    missing = await collector.collect(conn, priv, "/var/www/no such dir")
    assert missing.sections["webroot_tree"].status == "failed" and missing.complete
