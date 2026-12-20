"""Stage 6, task 6.2: open files and interfaces (EXT-01…EXT-07) on mock sites."""

from __future__ import annotations

import copy
import gzip
from pathlib import Path

import httpx
import pytest

from brodefender.collector import Section
from brodefender.engine import run_audit
from brodefender.masking import Masker
from brodefender.models import AuditRun, Priority
from brodefender.web.client import WebClient
from brodefender.web.domains import Origin, Selection
from brodefender.web.site import build
from tests.test_server_rules import load, target

pytestmark = pytest.mark.external

APP_KEY = "base64:" + "Q" * 43 + "="
DB_PASS = "Ext-Test-Db-Pass-77"
ENV = f"APP_NAME=Shop\nAPP_KEY={APP_KEY}\nDB_HOST=127.0.0.1\nDB_PASSWORD={DB_PASS}\n"
PHPINFO = ("<html><head><title>PHP 8.3.6 - phpinfo()</title></head><body><h1 class=\"p\">PHP Version 8.3.6</h1>"
           "<table><tr><td class=\"e\">Configuration File (php.ini) Path</td></tr></table>PHP License</body></html>")  # fmt: skip
LISTING = '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1><a href="../">../</a>' \
          '<a href="photo.jpg">photo.jpg</a><a href="old-site.zip">old-site.zip</a></body></html>'  # fmt: skip
PMA = '<html><title>phpMyAdmin</title><form><input id="input_username" name="pma_username"><input type="password" ' \
      'name="pma_password"></form></html>'  # fmt: skip
TELESCOPE = "<html><head><title>Telescope - Shop</title></head><script>window.Telescope = {};</script></html>"
DUMP = b"-- MariaDB dump 10.19  Distrib 10.11.6-MariaDB\n--\nCREATE TABLE `users` (id int);\n"
TGZ = gzip.compress(b"x" * 2000)

DIRTY = {
    "/.env": ENV,
    "/.git/HEAD": "ref: refs/heads/main\n",
    "/backup.sql": DUMP,
    "/site.zip": b"PK\x03\x04" + b"\0" * 600,
    "/old/site.tar.gz": TGZ,
    "/phpinfo.php": PHPINFO,
    "/nginx_status": "Active connections: 1 \nserver accepts handled requests\n 5 5 5 \nReading: 0 Writing: 1 Waiting: 0\n",
    "/uploads/": LISTING,
    "/phpmyadmin/": PMA,
    "/telescope/requests": TELESCOPE,
}


def dirty_handler(files: dict[str, object]):
    def h(r: httpx.Request) -> httpx.Response:
        body = files.get(r.url.path)
        if body is None:
            return httpx.Response(404, text="<html><title>404 Not Found</title>nginx</html>")
        data = body.encode() if isinstance(body, str) else body
        if "range" in r.headers:
            end = int(r.headers["range"].split("-")[1])
            return httpx.Response(206, content=data[: end + 1],
                                  headers={"content-range": f"bytes 0-{min(end, len(data) - 1)}/{len(data)}"})  # fmt: skip
        return httpx.Response(200, content=data)

    return h


SOFT_PAGE = ("<html><title>Laravel tips</title><body><h1>How to configure .env</h1><pre>APP_KEY=base64:example\n"
             "DB_PASSWORD=secret\nDB_HOST=127.0.0.1</pre><p>Index of /docs</p> ref: refs/heads/main PHP Version 8.3 "
             "phpMyAdmin pma_username window.Telescope = {} Active connections: server accepts handled requests"
             "</body></html>")  # fmt: skip


def soft_handler(r: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=SOFT_PAGE)


class NoTls:
    """Offline TLS: a valid certificate far from expiry, TLS 1.0 refused."""

    @staticmethod
    def certificate(client, host, port=443, cafile=None):
        from datetime import UTC, datetime, timedelta

        from brodefender.web.tls import CertResult

        return CertResult(True, not_after=datetime.now(UTC) + timedelta(days=80), issuer="Test CA")

    @staticmethod
    def accepts(client, host, version, port=443):
        from brodefender.web.tls import ProtoResult

        return ProtoResult(False, "сервер отказал")


def well_configured(handler):
    """HTTP redirects to HTTPS with HSTS, requests by bare IP are refused: only the handler's files differ."""

    def h(r: httpx.Request) -> httpx.Response:
        if r.url.host.replace(".", "").isdigit():
            raise httpx.ConnectError("connection closed (444)")
        if r.url.scheme == "http":
            return httpx.Response(301, headers={"location": f"https://{r.url.host}{r.url.path}"})
        resp = handler(r)
        resp.headers["strict-transport-security"] = "max-age=31536000"
        return resp

    return h


def ext_for(handler, domains=("site.test",), tls=NoTls, resolver=lambda d: ["203.0.113.5"], raw=False):
    c = WebClient(httpx.MockTransport(handler if raw else well_configured(handler)), sleep=lambda s: None)
    sel = Selection([Origin(d, "server_name сайта в nginx", 0, i == 0) for i, d in enumerate(domains)], [])
    ext = build(c, sel, "203.0.113.5", resolver)
    ext.tls = tls
    return ext


def audit(tmp_path: Path, handler, server=None, masker: Masker | None = None) -> AuditRun:
    facts = {"external": ext_for(handler)}
    if server is not None:
        facts["server"] = server
    scope = "all" if server is not None else "external"
    return run_audit(tmp_path, scope, masker, target=target(), facts=facts).run


def ids(run: AuditRun, prefix: str = "EXT") -> dict[str, list]:
    out: dict[str, list] = {}
    for f in run.findings:
        if f.rule_id.startswith(prefix):
            out.setdefault(f.rule_id, []).append(f)
    return out


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


def test_dirty_site_all_found(tmp_path: Path) -> None:
    run = audit(tmp_path, dirty_handler(DIRTY))
    no_rule_errors(run)
    got = ids(run)
    assert set(got) == {"EXT-01", "EXT-02", "EXT-03", "EXT-04", "EXT-05", "EXT-06", "EXT-07"}
    assert got["EXT-01"][0].priority is Priority.P0 and got["EXT-02"][0].priority is Priority.P0
    (b,) = got["EXT-03"]
    assert "backup.sql: дамп SQL" in b.evidence[0].excerpt and "site.zip: zip" in b.evidence[0].excerpt
    assert "old/site.tar.gz" not in b.evidence[0].excerpt  # not in the dictionary, server path unknown
    assert "phpinfo 8.3.6" in got["EXT-04"][0].evidence[0].excerpt
    assert got["EXT-05"][0].priority is Priority.P1 and "old-site.zip" in got["EXT-05"][0].evidence[0].excerpt
    assert got["EXT-06"][0].location.component == "Laravel Telescope"
    assert got["EXT-07"][0].location.component == "phpMyAdmin"


def test_env_values_never_reach_reports(tmp_path: Path) -> None:
    m = Masker()
    run = audit(tmp_path, dirty_handler(DIRTY), masker=m)
    (f,) = ids(run)["EXT-01"]
    assert "APP_KEY=" in f.evidence[0].excerpt and APP_KEY not in f.evidence[0].excerpt
    report_dir = Path(run.project_path) / ".brodefender" / "reports"
    for p in report_dir.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            assert APP_KEY not in text and DB_PASS not in text, p


def test_soft404_site_gives_nothing(tmp_path: Path) -> None:
    run = audit(tmp_path, soft_handler)
    no_rule_errors(run)
    assert not run.findings


def test_plain_text_soft404_is_suppressed(tmp_path: Path) -> None:
    """A catch-all that answers every path with the same KEY=VALUE text: the baseline silences EXT-01."""
    run = audit(tmp_path, lambda r: httpx.Response(200, text=ENV))
    assert not run.findings
    assert any(s.rule_id == "EXT-01" and "soft-404" in (s.note or "") for s in run.suppressed)


def test_closed_and_basic_auth_are_silent(tmp_path: Path) -> None:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.path in DIRTY:
            return httpx.Response(401 if "phpmyadmin" in r.url.path else 403, text="<title>403 Forbidden</title>")
        return httpx.Response(404, text="<title>404</title>")

    assert not audit(tmp_path, h).findings


def test_env_without_known_keys_is_silent(tmp_path: Path) -> None:
    run = audit(tmp_path, dirty_handler({"/.env": "NODE_ENV=production\nPORT=3000\n"}))
    assert not run.findings


def test_redirect_only_and_secondary_names_are_not_probed(tmp_path: Path) -> None:
    def h(r: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"location": "https://site.test" + r.url.path})

    ext = ext_for(h, ("www.site.test",))
    assert ext.probe_sites() == []
    ext2 = ext_for(dirty_handler(DIRTY), ("site.test", "www.site.test"))
    assert [s.domain for s in ext2.probe_sites()] == ["site.test"]


# ------------------------------------------------------------------ with the server


def server_with(**sections: str):
    c = copy.deepcopy(load("ubuntu-clean-root"))
    for name, text in sections.items():
        c.sections[name] = Section(name, rc=0, out=text.encode(), as_root=True)
    return c


def test_server_paths_are_probed_and_named(tmp_path: Path) -> None:
    c = server_with(webroot_dumps="public/old/site.tar.gz\t2000\tsiteuser\n", webroot_vcs="public/old/.git\n")
    files = {**DIRTY, "/old/.git/HEAD": "ref: refs/heads/master\n"}
    run = audit(tmp_path, dirty_handler(files), server=c)
    no_rule_errors(run)
    got = ids(run)
    (b,) = got["EXT-03"]
    assert "/old/site.tar.gz: gzip" in b.evidence[0].excerpt
    assert "на сервере: /var/www/site/public/old/site.tar.gz" in b.evidence[0].excerpt
    assert any("/old/.git/" in f.title for f in got["EXT-02"])
    assert not ids(run, "FS-03")  # served → EXT-03 only, no second finding
    cov = {x.subject: x for x in run.coverage}
    assert cov["FS-02"].status == "checked" and "EXT-01" in cov["FS-02"].reason


def test_fs03_closed_outside_is_suppressed(tmp_path: Path) -> None:
    c = server_with(webroot_dumps="public/backup.sql\t40\tsiteuser\n")
    run = audit(tmp_path, dirty_handler({}), server=c)
    assert not ids(run, "FS-03")
    assert any(s.rule_id == "FS-03" and "403/404" in (s.note or "") for s in run.suppressed)


def test_fs03_without_external_stays_p2(tmp_path: Path) -> None:
    c = server_with(webroot_dumps="public/backup.sql\t40\tsiteuser\n")
    run = run_audit(tmp_path, "server", target=target(), facts={"server": c}).run
    (f,) = ids(run, "FS-03")["FS-03"]
    assert f.priority is Priority.P2
