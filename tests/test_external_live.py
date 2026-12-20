"""Stage 6 DoD: external checks against the Docker web server (``pytest -m external``, needs Docker)."""

from __future__ import annotations

import itertools
import subprocess
from pathlib import Path

import pytest

from brodefender.engine import run_audit
from brodefender.masking import Masker
from brodefender.models import AuditRun, Priority
from brodefender.web.client import DOMAIN_BUDGET, WebClient
from brodefender.web.prepare import prepare
from tests.servers import harness
from tests.test_server_rules import target

pytestmark = [pytest.mark.external, pytest.mark.ssh]

IP = "192.0.2.10"  # documentation address standing for the server; mapped to the container
CONNECT = {
    "site.test:80": "127.0.0.1:8205", "site.test:443": "127.0.0.1:8445",
    "www.site.test:80": "127.0.0.1:8205", "www.site.test:443": "127.0.0.1:8445",
    "clean.test:80": "127.0.0.1:8205", "clean.test:443": "127.0.0.1:8446",
    "soft.test:80": "127.0.0.1:8205", "soft.test:443": "127.0.0.1:8446",
    f"{IP}:80": "127.0.0.1:8205", f"{IP}:443": "127.0.0.1:8445",
}  # fmt: skip
# what the "web" profile plants on site.test (tests/servers/common/web.sh)
PLANTED_EXT = {"EXT-01": Priority.P0, "EXT-02": Priority.P0, "EXT-03": Priority.P0, "EXT-04": Priority.P1,
               "EXT-05": Priority.P1, "EXT-08": Priority.P1, "EXT-09": Priority.P2, "EXT-10": Priority.P1,
               "EXT-12": Priority.P2, "EXT-14": Priority.P2}  # fmt: skip


@pytest.fixture(scope="module")
def ca(tmp_path_factory: pytest.TempPathFactory) -> str:
    if not harness.docker_available():
        pytest.skip("Docker is not available")
    harness.ensure_up()
    pem = subprocess.run(["docker", "compose", "-f", str(harness.HERE / "docker-compose.yml"), "exec", "-T",
                          "ubuntu-web", "cat", "/etc/guard-ca/ca.pem"], capture_output=True, check=True).stdout  # fmt: skip
    p = tmp_path_factory.mktemp("ca") / "ca.pem"
    p.write_bytes(pem)
    return str(p)


def live(tmp_path: Path, ca: str, domains: list[str], masker: Masker | None = None) -> tuple[AuditRun, WebClient]:
    (tmp_path / ".env").write_text("".join(f"{v}=https://{d}\n" for v, d in zip(
        ("APP_URL", "SITE_URL", "BASE_URL"), domains, strict=False)), encoding="utf-8")  # fmt: skip
    client = WebClient(connect=CONNECT)
    ext = prepare(tmp_path, {}, target(), client, resolver=lambda d: [IP], ip=IP)
    ext.cafile = ca
    try:
        run = run_audit(tmp_path, "external", masker, target=target(), facts={"external": ext}).run
    finally:
        client.close()
    return run, client


def test_dirty_site_found_within_limits(tmp_path: Path, ca: str) -> None:
    m = Masker()
    run, client = live(tmp_path, ca, ["site.test"], m)
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage
    got = {f.rule_id: f.priority for f in run.findings}
    assert got == PLANTED_EXT, got
    assert max(client.counts.values()) <= DOMAIN_BUDGET and not client.refused
    times = [t for t, _m, _u in client.sent]
    assert all(b - a >= 0.49 for a, b in itertools.pairwise(times))  # 2 requests per second
    reports = Path(run.project_path) / ".brodefender" / "reports"
    for p in reports.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            assert "R3VhcmRUZXN0V2ViS2V5" not in text and "Guard-Web-Db-2026" not in text, p


def test_clean_and_soft404_sites_give_nothing(tmp_path: Path, ca: str) -> None:
    run, _client = live(tmp_path, ca, ["clean.test", "soft.test"])
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage
    assert not run.findings, [(f.rule_id, f.location.domain, f.title) for f in run.findings]
    checked = {c.subject for c in run.coverage if c.status == "checked"}
    assert {"external:clean.test", "external:soft.test"} <= checked
    tls = [c for c in run.coverage if c.subject in ("EXT-11", "EXT-12") and c.status == "not_checked"]
    assert not tls, tls  # certificate verified with the test CA, TLS 1.0 really refused


def test_foreign_domain_is_dropped(tmp_path: Path, ca: str) -> None:
    (tmp_path / ".env").write_text("APP_URL=https://example.org\n", encoding="utf-8")
    client = WebClient(connect=CONNECT)
    ext = prepare(tmp_path, {}, target(), client, resolver=lambda d: ["93.184.215.14"], ip=IP)
    client.close()
    assert not ext.sites and not client.sent
    assert "не принадлежать цели" in ext.selection.dropped[0][1]


def test_server_and_outside_together(tmp_path: Path, ca: str) -> None:
    """Domains from nginx server_name of the site, paths from the server listing, one finding per URL."""
    from tests.test_server_rules import load

    facts: dict = {"server": load("ubuntu-web-root")}
    client = WebClient(connect=CONNECT)
    ext = prepare(tmp_path, facts, target(), client, resolver=lambda d: [IP], ip=IP)
    ext.cafile = ca
    try:
        assert [s.domain for s in ext.sites] == ["site.test", "www.site.test"]  # clean/soft: other sites' blocks
        run = run_audit(tmp_path, "all", target=target(), facts={**facts, "external": ext}).run
    finally:
        client.close()
    (dump,) = [f for f in run.findings if f.rule_id == "EXT-03"]
    assert (
        "/old/site.tar.gz: gzip" in dump.evidence[0].excerpt
        and "на сервере: /var/www/site/public/old" in dump.evidence[0].excerpt
    )
    assert not [f for f in run.findings if f.rule_id == "FS-03"]  # served → EXT-03 only
    assert client.counts["www.site.test"] < client.counts["site.test"]  # same server block: files probed once
