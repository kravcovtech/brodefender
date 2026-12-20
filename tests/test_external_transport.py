"""Stage 6, task 6.3: CORS, cookies, HTTPS/HSTS, certificate, TLS 1.0, CDN bypass, default_server (EXT-08…EXT-14)."""

from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from brodefender.collector import Section
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority
from brodefender.web.tls import CertResult, ProtoResult
from tests.test_external_files import NoTls, ext_for, well_configured
from tests.test_server_rules import load, target

pytestmark = pytest.mark.external

HOME = "<html><title>Shop Example</title><body>Catalog</body></html>"
LOGIN = '<html><title>Login</title><form><input name="user"><input type="password" name="pass"></form></html>'


def page(text: str = HOME, **headers: str) -> httpx.Response:
    return httpx.Response(200, text=text, headers=headers)


def run_with(tmp_path: Path, handler, *, raw: bool = False, tls=NoTls, resolver=lambda d: ["203.0.113.5"],
             server=None) -> AuditRun:  # fmt: skip
    ext = ext_for(handler, tls=tls, resolver=resolver, raw=raw)
    facts = {"external": ext}
    if server is not None:
        facts["server"] = server
    return run_audit(tmp_path, "all" if server is not None else "external", target=target(), facts=facts).run


def rule(run: AuditRun, rid: str) -> list:
    return [f for f in run.findings if f.rule_id == rid]


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


def not404(handler):
    def h(r: httpx.Request) -> httpx.Response:
        got = handler(r)
        return got if got is not None else httpx.Response(404, text="<title>404</title>")

    return h


# ------------------------------------------------------------------ EXT-08


def cors(session: bool):
    def h(r: httpx.Request):
        if r.url.path != "/":
            return None
        hdrs = {}
        if "origin" in r.headers:
            hdrs = {"access-control-allow-origin": r.headers["origin"], "access-control-allow-credentials": "true"}
        if session:
            hdrs["set-cookie"] = "PHPSESSID=abc; path=/; secure; HttpOnly"
        return page(**hdrs)

    return not404(h)


def test_ext08_cors_reflects_origin_with_credentials(tmp_path: Path) -> None:
    run = run_with(tmp_path, cors(session=True))
    no_rule_errors(run)
    (f,) = rule(run, "EXT-08")
    assert f.priority is Priority.P1 and "guard-probe.invalid" in f.evidence[0].excerpt


def test_ext08_silent_without_cookie_auth(tmp_path: Path) -> None:
    run = run_with(tmp_path, cors(session=False))
    assert not rule(run, "EXT-08") and any(s.rule_id == "EXT-08" for s in run.suppressed)


# ------------------------------------------------------------------ EXT-09


def test_ext09_session_cookie_flags(tmp_path: Path) -> None:
    h = not404(lambda r: page(**{"set-cookie": "PHPSESSID=abc; path=/"}) if r.url.path == "/" else None)
    (f,) = rule(run_with(tmp_path, h), "EXT-09")
    assert "HttpOnly и Secure" in f.title and f.priority is Priority.P2


def test_ext09_non_session_cookies_are_silent(tmp_path: Path) -> None:
    h = not404(lambda r: httpx.Response(200, text=HOME, headers=[("set-cookie", "_ga=GA1.1; path=/"),
                                                                ("set-cookie", "XSRF-TOKEN=x; path=/; secure")])
               if r.url.path == "/" else None)  # fmt: skip
    assert not rule(run_with(tmp_path, h), "EXT-09")


# ------------------------------------------------------------------ EXT-10


def test_ext10_http_without_redirect(tmp_path: Path) -> None:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.host.replace(".", "").isdigit():
            raise httpx.ConnectError("closed")
        return page(**({"strict-transport-security": "max-age=1"} if r.url.scheme == "https" else {}))

    (f,) = rule(run_with(tmp_path, h, raw=True), "EXT-10")
    assert f.priority is Priority.P1 and "не перенаправляет" in f.title


def test_ext10_no_https_at_all(tmp_path: Path) -> None:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.scheme == "https" or r.url.host.replace(".", "").isdigit():
            raise httpx.ConnectError("refused")
        return page()

    (f,) = rule(run_with(tmp_path, h, raw=True), "EXT-10")
    assert "без HTTPS" in f.title


def test_ext10_hsts_only_matters_with_login(tmp_path: Path) -> None:
    def site(login: bool):
        def h(r: httpx.Request) -> httpx.Response:
            if r.url.host.replace(".", "").isdigit():
                raise httpx.ConnectError("closed")
            if r.url.scheme == "http":
                return httpx.Response(301, headers={"location": "https://site.test/"})
            if r.url.path == "/login" and login:
                return page(LOGIN)
            return page() if r.url.path == "/" else httpx.Response(404, text="<title>404</title>")

        return h

    (f,) = rule(run_with(tmp_path, site(True), raw=True), "EXT-10")
    assert f.priority is Priority.P2 and "HSTS" in f.title
    assert not rule(run_with(tmp_path / "b", site(False), raw=True), "EXT-10")


# ------------------------------------------------------------------ EXT-11, EXT-12


def tls_with(cert: CertResult, proto: ProtoResult | None = None):
    class T:
        @staticmethod
        def certificate(client, host, port=443, cafile=None):
            return cert

        @staticmethod
        def accepts(client, host, version, port=443):
            return proto or ProtoResult(False, "отказ")

    return T


HOME_ONLY = not404(lambda r: page() if r.url.path == "/" else None)


def soon(days: int, issuer: str = "Let's Encrypt, R11") -> CertResult:
    return CertResult(True, not_after=datetime.now(UTC) + timedelta(days=days, hours=1), issuer=issuer)


def test_ext11_expired_and_mismatch(tmp_path: Path) -> None:
    (f,) = rule(run_with(tmp_path, HOME_ONLY, tls=tls_with(CertResult(False, 10, "certificate has expired"))), "EXT-11")
    assert f.priority is Priority.P0
    (g,) = rule(run_with(tmp_path, HOME_ONLY, tls=tls_with(CertResult(False, 62, "Hostname mismatch"))), "EXT-11")
    assert g.priority is Priority.P1


def test_ext11_untrusted_chain_is_coverage(tmp_path: Path) -> None:
    run = run_with(tmp_path, HOME_ONLY, tls=tls_with(CertResult(False, 20, "unable to get local issuer certificate")))
    assert not rule(run, "EXT-11") and any(c.subject == "EXT-11" and c.status == "not_checked" for c in run.coverage)


def test_ext11_short_expiry_and_renewal(tmp_path: Path) -> None:
    assert not rule(run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(40))), "EXT-11")  # > 14 days: never reported
    (f,) = rule(run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(5))), "EXT-11")  # ACME issuer, no server
    assert "автопродления нет" in f.title
    run = run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(5, "Sectigo")))
    assert not rule(run, "EXT-11")  # paid certificate, renewal unknown without the server
    c = copy.deepcopy(load("ubuntu-clean-root"))
    c.sections["timers"] = Section(
        "timers", rc=0, out=b"Thu 2026-11-06 00:00 certbot.timer certbot.service\n", as_root=True
    )
    run = run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(5)), server=c)
    assert not rule(run, "EXT-11") and any(s.rule_id == "EXT-11" for s in run.suppressed)


def test_ext12_tls10(tmp_path: Path) -> None:
    (f,) = rule(run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(60), ProtoResult(True, "согласован TLSv1"))), "EXT-12")
    assert f.priority is Priority.P2
    run = run_with(tmp_path, HOME_ONLY, tls=tls_with(soon(60), ProtoResult(None, "локальная библиотека не умеет")))
    assert not rule(run, "EXT-12") and any(c.subject == "EXT-12" and c.status == "not_checked" for c in run.coverage)


# ------------------------------------------------------------------ EXT-13, EXT-14


def cdn_site(direct_answers: bool):
    def h(r: httpx.Request) -> httpx.Response:
        direct = r.url.host == "203.0.113.5"
        if direct:
            if not direct_answers or r.headers.get("host") != "site.test":
                raise httpx.ConnectError("filtered")
            return page()
        if r.url.scheme == "http":
            return httpx.Response(301, headers={"location": "https://site.test/"})
        if r.url.path == "/":
            return page(**{"cf-ray": "8a1b-AMS", "server": "cloudflare", "strict-transport-security": "max-age=1"})
        return httpx.Response(404, text="<title>404</title>")

    return h


def test_ext13_origin_answers_directly(tmp_path: Path) -> None:
    run = run_with(tmp_path, cdn_site(True), raw=True, resolver=lambda d: ["104.16.0.1"])
    no_rule_errors(run)
    (f,) = rule(run, "EXT-13")
    assert f.priority is Priority.P1 and "Cloudflare" in f.title
    assert not rule(run, "EXT-14")  # wrong Host is refused


def test_ext13_silent_when_firewalled_or_no_cdn(tmp_path: Path) -> None:
    assert not rule(run_with(tmp_path, cdn_site(False), raw=True, resolver=lambda d: ["104.16.0.1"]), "EXT-13")
    assert not rule(run_with(tmp_path, cdn_site(True), raw=True), "EXT-13")  # resolves to the server: no CDN


def test_ext14_default_server(tmp_path: Path) -> None:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.scheme == "http" and not r.url.host.replace(".", "").isdigit():
            return httpx.Response(301, headers={"location": "https://site.test/"})
        if r.url.path == "/":
            return page(**{"strict-transport-security": "max-age=1"})
        return httpx.Response(404, text="<title>404</title>")

    (f,) = rule(run_with(tmp_path, h, raw=True), "EXT-14")
    assert f.priority is Priority.P2

    def stub(r: httpx.Request) -> httpx.Response:
        if r.url.host.replace(".", "").isdigit():
            return page("<html><title>Welcome to nginx!</title></html>")
        return well_configured(lambda q: page() if q.url.path == "/" else httpx.Response(404))(r)

    assert not rule(run_with(tmp_path, stub, raw=True), "EXT-14")


# ------------------------------------------------------------------ SRV-10


@pytest.mark.parametrize(("text", "found"), [
    ("vendor=Amazon EC2 Amazon EC2 \nv1=200\n", True),
    ("vendor=Amazon EC2 Amazon EC2 \nv1=401\n", False),  # IMDSv2 required
    ("vendor=QEMU SeaBIOS \n", False),  # not AWS: nothing is requested
])  # fmt: skip
def test_srv10_imdsv1(tmp_path: Path, text: str, found: bool) -> None:
    c = copy.deepcopy(load("ubuntu-clean-root"))
    c.sections["imds"] = Section("imds", rc=0, out=text.encode(), as_root=True)
    run = run_audit(tmp_path, "server", target=target(), facts={"server": c}).run
    assert bool(rule(run, "SRV-10")) is found
