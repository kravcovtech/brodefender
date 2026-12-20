"""Stage 6, task 6.1: safe HTTP client, target domains, soft-404 baseline."""

from __future__ import annotations

import itertools
from pathlib import Path

import httpx
import pytest

from brodefender.engine import run_audit
from brodefender.web import domains as dom
from brodefender.web.client import UA, UnsafeRequest, WebClient
from brodefender.web.prepare import prepare
from brodefender.web.site import Site, kind_of
from tests.test_external_files import NoTls, well_configured
from tests.test_server_rules import load, target

pytestmark = pytest.mark.external


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.slept = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.slept += s
        self.now += s


def client(handler, **kw) -> WebClient:
    clock = FakeClock()
    return WebClient(httpx.MockTransport(handler), clock=clock, sleep=clock.sleep, **kw)


def ok(_r: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="hello")


# ------------------------------------------------------------------ limits


def test_budget_per_domain_and_coverage() -> None:
    c = client(ok, budget=5)
    rs = [c.get(f"https://site.test/p{i}") for i in range(7)]
    assert [r.status for r in rs] == [200] * 5 + [0, 0]
    assert c.counts["site.test"] == 5 and c.refused["site.test"] == 2
    assert c.get("https://other.test/").status == 200  # budget is per host


def test_rate_limit_two_per_second() -> None:
    clock = FakeClock()
    c = WebClient(httpx.MockTransport(ok), clock=clock, sleep=clock.sleep)
    for i in range(5):
        c.get(f"https://site.test/{i}")
    times = [t for t, _m, _u in c.sent]
    assert all(b - a >= 0.5 - 1e-9 for a, b in itertools.pairwise(times))
    assert clock.slept == pytest.approx(2.0)


def test_only_safe_methods_and_honest_user_agent() -> None:
    seen: list[httpx.Request] = []

    def h(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(200)

    c = client(h)
    for m in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(UnsafeRequest):
            c.request(m, "https://site.test/")
    c.request("OPTIONS", "https://site.test/")
    assert not c.sent[:-1] and seen[0].headers["user-agent"] == UA and UA.startswith("brodefender-audit/")


def test_connect_map_keeps_host_and_sni() -> None:
    seen: list[httpx.Request] = []

    def h(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(200)

    c = client(h, connect={"site.test:443": "127.0.0.1:8445"})
    r = c.get("https://site.test/x")
    assert r.url == "https://site.test/x"
    assert seen[0].url.host == "127.0.0.1" and seen[0].url.port == 8445
    assert seen[0].headers["host"] == "site.test" and seen[0].extensions["sni_hostname"] == "site.test"


def test_body_is_capped() -> None:
    c = client(lambda r: httpx.Response(200, content=b"x" * 500_000))
    assert len(c.get("https://site.test/big").body) == 128 * 1024


# ------------------------------------------------------------------ domains


def test_normalize() -> None:
    assert dom.normalize("https://Site.Test:8443/path") == "site.test"
    for bad in ("_", "localhost", "*.site.test", "~^www", "10.0.0.1", "intranet", "app.local"):
        assert dom.normalize(bad) is None


def test_select_domains() -> None:
    resolve = {"shop.test": ["203.0.113.5"], "cdn-only.test": ["198.51.100.7"], "foreign.test": ["198.51.100.9"]}.get
    sel = dom.select(
        site_names=[["site.test", "www.site.test"], ["*.site.test"]],
        other_names=["neighbour.test", "cdn-only.test"],
        candidates=[
            ("shop.test", ".env"),
            ("foreign.test", ".env"),
            ("api.site.test", ".env"),
            ("cdn-only.test", "реестр целей"),
            ("neighbour-unlisted.test", ".env"),
        ],
        server_ips={"203.0.113.5"},
        resolver=lambda d: resolve(d) or [],
    )
    got = {o.domain: o for o in sel.accepted}
    assert set(got) == {"site.test", "www.site.test", "shop.test", "api.site.test", "cdn-only.test"}
    assert got["site.test"].primary and not got["www.site.test"].primary  # same server block
    assert "резолвится на IP сервера" in got["shop.test"].why
    dropped = dict(sel.dropped)
    assert set(dropped) == {"foreign.test", "neighbour-unlisted.test"}
    assert "198.51.100.9" in dropped["foreign.test"]
    assert "neighbour.test" not in got  # names of other sites on the server are not candidates


def test_select_without_server_ip_drops_project_domains() -> None:
    sel = dom.select([], [], [("site.test", ".env")], set(), resolver=lambda d: ["203.0.113.5"])
    assert not sel.accepted and "IP сервера неизвестен" in sel.dropped[0][1]


def test_project_domains(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("APP_URL=https://site.test\nOTHER=https://x.test\n", encoding="utf-8")
    (tmp_path / "wp-config.php").write_text("<?php define( 'WP_HOME', 'https://blog.site.test/' );", encoding="utf-8")
    assert dom.project_domains(tmp_path) == [("site.test", ".env"), ("blog.site.test", "wp-config.php")]


# ------------------------------------------------------------------ soft-404


def soft_site(handler) -> Site:
    return Site(client(handler), dom.Origin("site.test", "test"), "https")


def test_kind_of() -> None:
    assert [kind_of(p) for p in ("/.env", "/info.php", "/uploads/", "/backup.sql.gz", "/robots.txt")] == [
        "dot", "php", "dir", "archive", "file"]  # fmt: skip


def test_soft404_everything_200() -> None:
    page = "<html><title>Shop</title><body>Welcome! Requested: {path}</body></html>"

    def h(r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=page.format(path=r.url.path))

    s = soft_site(h)
    r = s.get("/.env")
    assert r.status == 200 and s.soft404(r, "/.env")


def test_real_file_differs_from_baseline() -> None:
    def h(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/.env":
            return httpx.Response(200, text="APP_KEY=x\nDB_PASSWORD=y\n")
        return httpx.Response(404, text="<title>404</title>not found " + r.url.path)

    s = soft_site(h)
    assert not s.soft404(s.get("/.env"), "/.env")


def test_redirect_only_site() -> None:
    s = soft_site(lambda r: httpx.Response(301, headers={"location": "https://site.test" + r.url.path}))
    assert s.redirect_only


# ------------------------------------------------------------------ prepare + engine


def test_prepare_from_server_names(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("APP_URL=https://foreign.test\n", encoding="utf-8")
    facts = {"server": load("ubuntu-clean-root")}
    ext = prepare(
        tmp_path, facts, target(), client(well_configured(ok)), resolver=lambda d: ["198.51.100.9"], ip="203.0.113.5"
    )
    ext.tls = NoTls
    assert [s.domain for s in ext.sites] == ["site.test", "www.site.test"]
    assert [s.domain for s in ext.probe_sites()] == ["site.test"]
    run = run_audit(tmp_path, "external", target=target(), facts={**facts, "external": ext}).run
    cov = {c.subject: c for c in run.coverage}
    assert cov["external:site.test"].status == "checked" and "server_name сайта" in cov["external:site.test"].reason
    assert cov["external:foreign.test"].status == "not_checked"
    assert "не принадлежать цели" in cov["external:foreign.test"].reason
    assert not run.findings


def test_external_not_run_is_coverage(tmp_path: Path) -> None:
    run = run_audit(tmp_path, "all").run
    (c,) = [c for c in run.coverage if c.subject == "external"]
    assert c.status == "not_checked"
