"""Plan task 4.4: the database client reads only, the password never leaves stdin."""

from __future__ import annotations

import pytest

from brodefender import dbclient
from brodefender.collector import Collected, RemoteFile
from brodefender.masking import Masker
from brodefender.ssh import RunResult

PASSWORD = "S3cret-Pass-2026"


class FakeConn:
    method = "key"

    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", rc: int = 0) -> None:
        self.calls: list[tuple[str, bytes | None]] = []
        self.result = RunResult(rc=rc, stdout=stdout, stderr=stderr)

    async def run(self, command: str, stdin: bytes | None = None, timeout: float = 30) -> RunResult:
        self.calls.append((command, stdin))
        return self.result

    async def close(self) -> None:
        return None


def collected(name: str, text: str) -> Collected:
    c = Collected(web_root="/var/www/site")
    path = f"/var/www/site/{name}"
    c.files[path] = RemoteFile(path, len(text), text.encode())
    return c


@pytest.mark.parametrize(
    "query",
    [
        "DROP TABLE users", "SHOW GRANTS; DROP TABLE users", "SELECT 1 INTO OUTFILE '/tmp/x'",
        "SELECT LOAD_FILE('/etc/passwd')", "SELECT 1 -- x", "SELECT /* x */ 1", "UPDATE users SET a=1",
        "SELECT SLEEP(10)", "SELECT pg_read_file('/etc/passwd')", "select 1; select 2",
    ],
)  # fmt: skip
@pytest.mark.anyio
async def test_unsafe_query_is_blocked_before_sending(query: str) -> None:
    conn = FakeConn()
    creds = dbclient.DbCreds("mysql", "localhost", None, "site", PASSWORD, "site", ".env")
    with pytest.raises(dbclient.UnsafeQuery):
        await dbclient.run_query(conn, creds, query, Masker())
    assert conn.calls == []


@pytest.mark.anyio
async def test_password_only_on_stdin_and_masked() -> None:
    c = collected(".env", f'DB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_USERNAME=site\nDB_PASSWORD="{PASSWORD}"\n')
    conn = FakeConn(stdout=b"GRANT USAGE ON *.* TO `site`@`127.0.0.1`\n",
                    stderr=f"warning: using password {PASSWORD}\n".encode())  # fmt: skip
    masker = Masker()
    p = await dbclient.probe_grants(conn, c, "/var/www/site", masker)
    assert p.status == "ok" and p.rows == ["GRANT USAGE ON *.* TO `site`@`127.0.0.1`"]
    command, stdin = conn.calls[0]
    assert PASSWORD not in command and stdin == (PASSWORD + "\n").encode()
    assert "--no-defaults" in command and "MYSQL_PWD" in command and "'SHOW GRANTS'" in command
    assert PASSWORD not in masker.mask_text(f"err {PASSWORD}")
    failing = FakeConn(stderr=f"ERROR 1045: Access denied (using password: {PASSWORD})\n".encode(), rc=1)
    p = await dbclient.probe_grants(failing, c, "/var/www/site", masker)
    assert p.status == "failed" and PASSWORD not in (p.reason or "")


def test_credentials_from_application_configs() -> None:
    wp = "<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_USER', 'wpuser' );\ndefine('DB_PASSWORD', 'x1');\n" \
         "define( 'DB_HOST', 'db.local:3307' );\n"  # fmt: skip
    cr = dbclient.find_creds(collected("wp-config.php", wp), None)[0]
    assert (cr.engine, cr.host, cr.port, cr.user, cr.password, cr.database) == ("mysql", "db.local", "3307", "wpuser",
                                                                              "x1", "wp")  # fmt: skip
    bx = "<?php return ['connections' => ['value' => ['default' => ['host' => 'localhost', 'database' => 'bx', " \
         "'login' => 'bxuser', 'password' => 'x2']]]];"  # fmt: skip
    cr = dbclient.find_creds(collected("bitrix/.settings.php", bx), None)[0]
    assert (cr.user, cr.password, cr.database) == ("bxuser", "x2", "bx")
    url = "DATABASE_URL=postgresql://app:p%40ss@10.0.0.5:5432/appdb\n"
    cr = dbclient.find_creds(collected(".env", url), None)[0]
    assert (cr.engine, cr.host, cr.port, cr.user, cr.password) == ("pgsql", "10.0.0.5", "5432", "app", "p@ss")
    assert dbclient.find_creds(collected(".env", "DB_CONNECTION=sqlite\nDB_USERNAME=x\n"), None) == []
    assert "psql -X" in dbclient.command(cr, dbclient.GRANTS_QUERY["pgsql"])
