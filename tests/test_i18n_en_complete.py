"""Executable Zero-Cyrillic EN i18n gate & cross-language fingerprint invariant tests.

Proves that running BroDefender with ``lang="en"`` (or ``BRODEFENDER_LANG=en``) produces
zero Cyrillic characters across report.md, tz.md, findings.json, and MCP tool responses
for all acceptance server/project/IOC/DET/external scenarios, while preserving 100%
identical finding fingerprints and IDs between RU and EN runs.
"""

from __future__ import annotations

import re
import shutil
from datetime import date, timedelta
from pathlib import Path

import httpx
import pytest
from mcp import Client

from brodefender import history, masking, registry
from brodefender.dbclient import DbProbe
from brodefender.engine import run_audit
from brodefender.netcheck import Reach
from brodefender.server import mcp
from brodefender.vulndata import feeds
from brodefender.vulndata.bundle import VulnBundle
from brodefender.vulndata.fetch import Fetcher, Loaded
from brodefender.web.client import WebClient
from brodefender.web.domains import Origin, Selection
from brodefender.web.site import build as build_external
from tests import test_app_deps as deps_t
from tests import test_app_rules as app_t
from tests import test_det as det_t
from tests import test_external_files as ext_f
from tests import test_server_rules as srv_t

CYRILLIC = re.compile(r"[А-Яа-яЁё]")
PROJECTS_DIR = Path(__file__).parent / "data" / "projects"


def _assert_no_cyrillic(label: str, text: str) -> None:
    hits = [f"line {i}: {ln.strip()[:140]}" for i, ln in enumerate(text.splitlines(), 1) if CYRILLIC.search(ln)]
    assert not hits, f"Cyrillic leaked in EN output ({label}):\n" + "\n".join(hits[:25])


def _run_server_fixture(tmp_path: Path, name: str, lang: str):
    c = srv_t.load(name)
    src_lbl = (
        "site@127.0.0.1 (mysql, from /var/www/site/.env)"
        if lang == "en"
        else "site@127.0.0.1 (mysql, из /var/www/site/.env)"
    )
    probe = (
        DbProbe("ok", src_lbl, "mysql", list(srv_t.GRANTS_DIRTY.rows), query="SHOW GRANTS")
        if "dirty" in name
        else DbProbe("ok", src_lbl, "mysql", list(srv_t.GRANTS_CLEAN.rows), query="SHOW GRANTS")
    )
    facts: dict = {
        "server": c,
        "db_probe": probe,
        "reach": Reach(None, note="test fixture"),
        "vulndata": VulnBundle(fetcher=Fetcher()),
    }
    proj = tmp_path / f"{name}_{lang}"
    proj.mkdir()
    return run_audit(
        proj,
        "server",
        target=srv_t.target(),
        privilege="root" if c.uid == 0 else "user",
        facts=facts,
        lang=lang,
    )


@pytest.mark.parametrize(
    "fixture_name",
    [
        "ubuntu-dirty-root",
        "alma-dirty-root",
        "ubuntu-hacked-root",
        "ubuntu-clean-root",
        "alma-clean-root",
        "ubuntu-dirty-siteuser",
        "alma-dirty-siteuser",
        "ubuntu-clean-siteuser",
        "alma-clean-siteuser",
    ],
)
def test_en_zero_cyrillic_and_stable_fingerprints_on_servers(tmp_path: Path, fixture_name: str) -> None:
    ru = _run_server_fixture(tmp_path, fixture_name, "ru")
    en = _run_server_fixture(tmp_path, fixture_name, "en")

    # 1. Cross-language fingerprint & ID invariance
    assert {f.fingerprint for f in ru.run.findings} == {f.fingerprint for f in en.run.findings}
    assert {f.id for f in ru.run.findings} == {f.id for f in en.run.findings}
    diff = history.compare(ru.run, en.run)
    assert diff.counts()["fixed"] == 0 and diff.counts()["new"] == 0

    # 2. Zero Cyrillic in EN report.md, tz.md, findings.json
    for fname in ("report.md", "tz.md", "findings.json"):
        _assert_no_cyrillic(f"{fixture_name}/{fname}", (en.report_dir / fname).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("project_name", "use_deps"),
    [
        ("wordpress", False),
        ("bitrix", False),
        ("laravel", True),
        ("nextjs", True),
        ("django", True),
    ],
)
def test_en_zero_cyrillic_and_stable_fingerprints_on_projects(
    tmp_path: Path, project_name: str, use_deps: bool
) -> None:
    ru_proj = tmp_path / f"{project_name}_ru"
    en_proj = tmp_path / f"{project_name}_en"
    shutil.copytree(PROJECTS_DIR / project_name, ru_proj)
    shutil.copytree(PROJECTS_DIR / project_name, en_proj)
    kev_next = {"CVE-2025-29927": {"cveID": "CVE-2025-29927"}} if project_name == "nextjs" else None
    bundle = deps_t.bundle(kev=kev_next) if use_deps else app_t.bundle()

    ru = run_audit(ru_proj, "code", facts={"vulndata": bundle}, lang="ru")
    en = run_audit(en_proj, "code", facts={"vulndata": bundle}, lang="en")

    assert {f.fingerprint for f in ru.run.findings} == {f.fingerprint for f in en.run.findings}
    assert {f.id for f in ru.run.findings} == {f.id for f in en.run.findings}
    for fname in ("report.md", "tz.md", "findings.json"):
        _assert_no_cyrillic(f"{project_name}/{fname}", (en.report_dir / fname).read_text(encoding="utf-8"))


def test_en_zero_cyrillic_on_det_equipped_and_external_dirty(tmp_path: Path) -> None:
    det_proj = tmp_path / "det_en"
    det_proj.mkdir()
    res_det = run_audit(
        det_proj,
        "server",
        target=srv_t.target(),
        privilege="root",
        facts={
            "server": det_t.equipped(),
            "db_probe": DbProbe(
                "ok", "site@127.0.0.1 (mysql)", "mysql", list(srv_t.GRANTS_CLEAN.rows), query="SHOW GRANTS"
            ),
            "vulndata": VulnBundle(fetcher=Fetcher()),
        },
        lang="en",
    )
    for fname in ("report.md", "tz.md", "findings.json"):
        _assert_no_cyrillic(f"det/{fname}", (res_det.report_dir / fname).read_text(encoding="utf-8"))

    ext_proj = tmp_path / "ext_en"
    ext_proj.mkdir()
    c_web = WebClient(
        httpx.MockTransport(ext_f.well_configured(ext_f.dirty_handler(ext_f.DIRTY))), sleep=lambda _s: None
    )
    sel = Selection([Origin("site.test", "nginx server_name", 0, True)], [])
    ext_obj = build_external(c_web, sel, "203.0.113.5", lambda _d: ["203.0.113.5"])
    ext_obj.tls = ext_f.NoTls
    try:
        res_ext = run_audit(
            ext_proj,
            "external",
            target=srv_t.target(),
            facts={"external": ext_obj},
            lang="en",
        )
    finally:
        ext_obj.client.close()
    assert res_ext.run.findings, "expected external findings on DIRTY fixture"
    for fname in ("report.md", "tz.md", "findings.json"):
        _assert_no_cyrillic(f"external/{fname}", (res_ext.report_dir / fname).read_text(encoding="utf-8"))


def test_en_zero_cyrillic_on_docker_and_masker(tmp_path: Path) -> None:
    proj = tmp_path / "docker_en"
    proj.mkdir()
    fake_stripe = "sk_" + "live_" + "99999999999999999"
    (proj / "Dockerfile").write_text(
        f"FROM node:18-alpine\nENV STRIPE_API_KEY={fake_stripe}\n",
        encoding="utf-8",
    )
    (proj / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n    privileged: true\n", encoding="utf-8"
    )
    b = VulnBundle(
        fetcher=Fetcher(),
        eol={
            "nodejs": feeds.EolProduct(
                "nodejs",
                [feeds.Cycle("nodejs", "18", True, date(2025, 4, 30), "18.20.8", True, None)],
                Loaded({}, None, "cache"),
            )
        },
    )
    res = run_audit(proj, "code", masker=masking.Masker(), facts={"vulndata": b}, lang="en")
    assert len([f for f in res.run.findings if f.rule_id == "CODE-13"]) == 3
    for fname in ("report.md", "tz.md", "findings.json"):
        _assert_no_cyrillic(f"docker/{fname}", (res.report_dir / fname).read_text(encoding="utf-8"))


@pytest.mark.anyio
async def test_en_zero_cyrillic_across_mcp_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BRODEFENDER_LANG", "en")
    monkeypatch.setenv("BRODEFENDER_OFFLINE", "1")
    monkeypatch.setenv("BRODEFENDER_HOME", str(tmp_path / "home"))
    proj = tmp_path / "mcp_en_proj"
    shutil.copytree(PROJECTS_DIR / "laravel", proj)

    async with Client(mcp) as c:
        r_self = await c.call_tool("selftest", {"ask_form": False, "lang": "en"})
        _assert_no_cyrillic("mcp:selftest", r_self.structured_content["message"])

        r_a1 = await c.call_tool("audit", {"project_path": str(proj), "scope": "code", "lang": "en"})
        _assert_no_cyrillic("mcp:audit1", r_a1.structured_content["message"])
        r_dir = Path(r_a1.structured_content["data"]["report_dir"])
        for fname in ("report.md", "tz.md", "findings.json"):
            _assert_no_cyrillic(f"mcp:audit1/{fname}", (r_dir / fname).read_text(encoding="utf-8"))

        r_a2 = await c.call_tool("audit", {"project_path": str(proj), "scope": "code", "lang": "en"})
        _assert_no_cyrillic("mcp:audit2", r_a2.structured_content["message"])

        r_diff = await c.call_tool("audit_diff", {"project_path": str(proj), "lang": "en"})
        _assert_no_cyrillic("mcp:audit_diff", r_diff.structured_content["message"])

        r_acc_err = await c.call_tool(
            "accept_risk",
            {
                "finding_id": "BDF-NONE-000000",
                "reason": "test",
                "review_date": (date.today() + timedelta(days=30)).isoformat(),
                "project_path": str(proj),
                "lang": "en",
            },
        )
        _assert_no_cyrillic("mcp:accept_risk_err", r_acc_err.structured_content["message"])

        reg = registry.Registry.load()
        assert reg.for_project(proj) == []
        r_tgt = await c.call_tool("targets", {"action": "list", "project_path": str(proj), "lang": "en"})
        _assert_no_cyrillic("mcp:targets", r_tgt.structured_content["message"])
