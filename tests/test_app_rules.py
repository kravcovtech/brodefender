"""Stage 5: application components (VER) and project code (CODE) on fixture projects (``pytest -m code``).

Fixture projects live in ``tests/data/projects``. The server variant reuses recorded container output
(``tests/data/servers``) with the ``cms_components`` section produced from the same fixture project, so
the server and the local-copy paths are tested on identical files.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from brodefender import collector, dbclient
from brodefender.apps import cms
from brodefender.dbclient import CmsState
from brodefender.engine import run_audit
from brodefender.models import AuditRun, Priority
from brodefender.vulndata.bundle import VulnBundle
from brodefender.vulndata.feeds import Kev
from brodefender.vulndata.fetch import Fetcher
from brodefender.vulndata.wordpress import WpIntel, index_feed
from tests.test_server_rules import load, patched, target

pytestmark = pytest.mark.code

PROJECTS = Path(__file__).parent / "data" / "projects"


@pytest.fixture(autouse=True)
def _projects_out_of_tree(project_copies: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(__import__(__name__, fromlist=["PROJECTS"]), "PROJECTS", project_copies)


def _wf(uid: str, title: str, kind: str, slug: str, to: str, patched_in: list[str], cvss: float, cve: str | None):
    return uid, {
        "id": uid, "title": title, "informational": False, "cve": cve,
        "software": [{"type": kind, "slug": slug, "patched_versions": patched_in,
                      "affected_versions": {f"* - {to}": {"from_version": "*", "from_inclusive": True,
                                                          "to_version": to, "to_inclusive": True}}}],
        "references": [f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{uid}"],
        "cvss": {"score": cvss},
    }  # fmt: skip


# Synthetic records in the shape of the Wordfence v3 scanner feed (the real feed needs a key).
WF_FEED = dict([
    _wf("wf-cfx", "Contact Form X <= 5.3.1 - Unauthenticated Arbitrary File Upload", "plugin", "contact-form-x",
        "5.3.1", ["5.3.2"], 10.0, "CVE-2020-35489"),
    _wf("wf-core-pop", "WordPress Core 6.4.0 - 6.4.1 - Unauthenticated PHP Object Injection", "core", "wordpress",
        "6.4.1", ["6.4.2"], 8.1, "CVE-2023-0001"),
    _wf("wf-core-xss", "WordPress Core < 6.4.3 - Authenticated (Contributor+) Stored Cross-Site Scripting", "core",
        "wordpress", "6.4.2", ["6.4.3"], 6.4, "CVE-2023-0002"),
    _wf("wf-theme", "Twenty Twenty-Four <= 1.0 - Authenticated (Contributor+) Stored XSS to Admin Takeover", "theme",
        "twentytwentyfour", "1.0", [], 7.2, "CVE-2023-0003"),
])  # fmt: skip


def _epss_empty(request: httpx.Request) -> httpx.Response:
    if request.url.host == "api.first.org":
        return httpx.Response(200, json={"data": []})
    return httpx.Response(599)


def bundle(kev: dict | None = None, wordfence: bool = True, stable: dict | None = None) -> VulnBundle:
    return VulnBundle(
        fetcher=Fetcher(httpx.MockTransport(_epss_empty)),
        kev=Kev(entries=kev or {}, catalog_version="test", released=None, loaded=None),  # type: ignore[arg-type]
        wp=WpIntel(
            index=index_feed(WF_FEED) if wordfence else None,
            stable=stable if stable is not None else {"6.4.1": "insecure", "6.4.3": "latest"},
            notes=[] if wordfence else ["Wordfence Intelligence: ключ API не задан"],
        ),
    )


def local(project: str, b: VulnBundle | None = None, path: Path | None = None) -> AuditRun:
    return run_audit(path or PROJECTS / project, "code", facts={"vulndata": b or bundle()}).run


def on_server(tmp_path: Path, project: str, state: CmsState | None, b: VulnBundle | None = None) -> AuditRun:
    c = patched(load("ubuntu-clean-root"), cms_components=cms.local_text(PROJECTS / project))
    facts = {"server": c, "vulndata": b or bundle(), "cms_state": state}
    return run_audit(tmp_path, "all", target=target(), facts=facts).run


def ver(run: AuditRun) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in run.findings:
        if f.rule_id.startswith("VER"):
            out.setdefault(f.rule_id, []).append(f)
    return out


def by_component(run: AuditRun, rule: str) -> dict:
    return {f.location.component: f for f in run.findings if f.rule_id == rule}


def no_rule_errors(run: AuditRun) -> None:
    assert not [c for c in run.coverage if "ошибка правила" in (c.reason or "")], run.coverage


# ------------------------------------------------------------------ inventory


def test_inventory_reads_headers_not_code() -> None:
    inv = cms.parse(cms.local_text(PROJECTS / "wordpress"))
    (site,) = inv.wp
    assert site.root == "" and site.version == "6.4.1"
    comps = {(c.kind, c.slug): c for c in site.components}
    assert comps[("plugin", "contact-form-x")].version == "5.3.0"  # not "9.9.9" of a helper file
    assert comps[("plugin", "hello")].plugin_file == "hello.php"
    assert comps[("mu-plugin", "loader")].version == "1.0.0"
    assert comps[("theme", "shop-child")].template == "storefront"
    bx = {m.module: m.version for m in cms.parse(cms.local_text(PROJECTS / "bitrix")).bitrix}
    assert bx == {"vote": "21.0.0", "main": "26.150.100", "landing": "25.1100.100", "iblock": "24.0.0"}


@pytest.mark.skipif(shutil.which("sh") is None, reason="no POSIX sh")
@pytest.mark.parametrize("project", ["wordpress", "bitrix"])
def test_server_section_matches_local_reader(project: str) -> None:
    script = cms.section_script(collector._shell_or(collector.PRUNE, "-name"))
    env = {**os.environ, "WEBROOT": (PROJECTS / project).as_posix()}
    out = subprocess.run(["sh", "-c", script], capture_output=True, env=env, timeout=60, check=True).stdout
    assert cms.parse(out.decode()) == cms.parse(cms.local_text(PROJECTS / project))


# ------------------------------------------------------------------ VER-01, VER-02 (WordPress)


def test_wordpress_local_copy() -> None:
    run = local("wordpress")
    no_rule_errors(run)
    found = ver(run)
    (core,) = found["VER-01"]
    assert core.priority is Priority.P1 and "Object Injection" in core.evidence[1].excerpt
    assert "по локальной копии" in core.evidence[0].source
    plugins = by_component(run, "VER-02")
    assert set(plugins) == {"contact-form-x", "twentytwentyfour"}
    cfx = plugins["contact-form-x"]
    assert cfx.priority is Priority.P1 and "5.3.2" in cfx.fix.steps[0]
    assert "активность не определена" in cfx.title
    assert plugins["twentytwentyfour"].priority is Priority.P1  # no fix; registration unknown → not lowered
    assert any(s.rule_id == "VER-01" and s.reason == "below_threshold" and "Contributor" in s.note
               for s in run.suppressed)  # fmt: skip


def test_inactive_plugin_stays_a_finding_and_is_marked(tmp_path: Path) -> None:
    state = CmsState(wp_root="/var/www/site", wp_active={"akismet/akismet.php"}, wp_themes={"shop-child", "storefront"},
                     wp_registration=False)  # fmt: skip
    run = on_server(tmp_path, "wordpress", state)
    no_rule_errors(run)
    plugins = by_component(run, "VER-02")
    cfx = plugins["contact-form-x"]
    assert "неактивен" in cfx.title and cfx.location.host
    assert cfx.location.path == "/var/www/site/wp-content/plugins/contact-form-x/contact-form-x.php"
    assert any("Неактивный" in s for s in cfx.fix.steps)
    assert "по локальной копии" not in cfx.evidence[0].source
    # no fix, Contributor+, registration closed → P2 (catalog VER-02)
    assert plugins["twentytwentyfour"].priority is Priority.P2 and "неактивна" in plugins["twentytwentyfour"].title


def test_kev_makes_it_p0() -> None:
    run = local("wordpress", bundle(kev={"CVE-2020-35489": {"cveID": "CVE-2020-35489"}}))
    cfx = by_component(run, "VER-02")["contact-form-x"]
    assert cfx.priority is Priority.P0 and "KEV" in cfx.title


def test_without_wordfence_key_core_by_wordpress_org_plugins_to_coverage() -> None:
    run = local("wordpress", bundle(wordfence=False))
    no_rule_errors(run)
    (core,) = ver(run)["VER-01"]
    assert "insecure" in core.evidence[1].excerpt
    assert "VER-02" not in ver(run)
    assert any(c.subject == "VER-02" and "ключ API" in (c.reason or "") for c in run.coverage)


def test_updated_wordpress_is_clean(tmp_path: Path) -> None:
    site = tmp_path / "site"
    shutil.copytree(PROJECTS / "wordpress", site)
    (site / "wp-includes" / "version.php").write_text("<?php\n$wp_version = '6.4.3';\n", encoding="utf-8")
    cfx = site / "wp-content" / "plugins" / "contact-form-x" / "contact-form-x.php"
    cfx.write_text(cfx.read_text(encoding="utf-8").replace("5.3.0", "5.3.2"), encoding="utf-8")
    shutil.rmtree(site / "wp-content" / "themes" / "twentytwentyfour")
    run = local("wordpress", path=site)
    no_rule_errors(run)
    assert ver(run) == {}


# ------------------------------------------------------------------ VER-03 (Bitrix)


def test_bitrix_local_copy() -> None:
    run = local("bitrix")
    no_rule_errors(run)
    mods = by_component(run, "VER-03")
    assert set(mods) == {"vote", "iblock"}  # main and landing are at fixed versions
    assert mods["vote"].priority is Priority.P1 and "BDU:2022-01141" in mods["vote"].evidence[1].excerpt
    assert "не проверялась" in mods["vote"].evidence[0].excerpt
    # two medium iblock advisories (CVSS 6.9, admin rights) are below the threshold, the high one is not
    assert "BDU:2025-08666" in mods["iblock"].evidence[1].excerpt
    assert "BDU:2025-08664" not in mods["iblock"].evidence[1].excerpt
    assert sum(1 for s in run.suppressed if s.rule_id == "VER-03" and s.reason == "below_threshold") == 2


def test_bitrix_module_not_installed_is_silent(tmp_path: Path) -> None:
    run = on_server(tmp_path, "bitrix", CmsState(bx_installed={"main", "vote", "landing"}))
    mods = by_component(run, "VER-03")
    assert set(mods) == {"vote"} and "установлен" in mods["vote"].evidence[0].excerpt
    assert any(s.rule_id == "VER-03" and s.reason == "fp_guard" and "iblock" in s.note for s in run.suppressed)


def test_bitrix_kev_alias_makes_it_p0() -> None:
    run = local("bitrix", bundle(kev={"CVE-2022-27228": {"cveID": "CVE-2022-27228"}}))
    assert by_component(run, "VER-03")["vote"].priority is Priority.P0


def test_no_vulnerability_data_goes_to_coverage() -> None:
    run = run_audit(PROJECTS / "wordpress", "code").run
    assert ver(run) == {}
    assert {"VER-01", "VER-02"} <= {c.subject for c in run.coverage if c.status == "not_checked"}


def test_no_cms_rules_stay_silent(tmp_path: Path) -> None:
    run = local("none", path=tmp_path)
    assert ver(run) == {}
    silent = [c for c in run.coverage if c.subject.startswith("VER") and c.status == "not_checked"]
    assert {c.subject for c in silent} == {"VER-07", "VER-08"}  # need the server: honest coverage, not "clean"
    assert all("server" in (c.reason or "") for c in silent)


# ------------------------------------------------------------------ database state (SELECT only)


def test_state_queries_are_read_only_and_validated() -> None:
    q = dbclient.wp_options_query("wpsite", "wp_")
    assert dbclient.check_query(q) and "`wpsite`.`wp_options`" in q
    assert dbclient.check_query(dbclient.bx_modules_query("bxsite"))
    for bad in ("wp`; DROP", "a b", "x'y"):
        with pytest.raises(dbclient.UnsafeQuery):
            dbclient.wp_options_query("wpsite", bad)
    active, themes, reg = dbclient.parse_wp_options(
        'active_plugins\ta:2:{i:0;s:19:"akismet/akismet.php";i:1;s:9:"hello.php";}\n'
        "template\tstorefront\nstylesheet\tshop-child\nusers_can_register\t0\n"
    )
    assert active == {"akismet/akismet.php", "hello.php"} and themes == {"storefront", "shop-child"} and reg is False


class _Conn:
    def __init__(self, out: bytes) -> None:
        self.out, self.calls = out, []

    async def run(self, command: str, stdin: bytes | None = None, timeout: float | None = None):
        self.calls.append((command, stdin))
        return type("R", (), {"rc": 0, "stdout": self.out, "stderr": b""})()


@pytest.mark.anyio
async def test_cms_state_uses_wp_config_and_hides_the_password() -> None:
    from brodefender.masking import Masker

    c = collector.Collected(web_root="/var/www/site")
    text = (PROJECTS / "wordpress" / "wp-config.php").read_bytes()
    c.files["/var/www/site/wp-config.php"] = collector.RemoteFile("/var/www/site/wp-config.php", len(text), text)
    conn = _Conn(b'active_plugins\ta:1:{i:0;s:19:"akismet/akismet.php";}\nusers_can_register\t1\n')
    st = await dbclient.cms_state(conn, c, None, Masker())  # type: ignore[arg-type]
    assert st.wp_root == "/var/www/site" and st.wp_active == {"akismet/akismet.php"} and st.wp_registration is True
    (command, stdin), (admins, _stdin2) = conn.calls  # options, then administrators (IOC-10)
    assert "fixture-wp-db-pass-7731" not in command + admins and stdin == b"fixture-wp-db-pass-7731\n"
    assert "`wpsite`.`wp_options`" in command
    assert "`wpsite`.`wp_usermeta`" in admins and "SELECT" in admins
