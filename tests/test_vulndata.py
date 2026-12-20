"""Stage 3: version comparison, CVSS, feeds on recorded responses (-m data), offline behaviour."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import keyring
import pytest
from keyring.backend import KeyringBackend

from brodefender.vulndata import bundle, cvss, feeds, osv, wordpress
from brodefender.vulndata.fetch import DataUnavailable, Fetcher, set_default_fetcher
from brodefender.vulndata.versions import (
    composer_compare,
    dpkg_compare,
    generic_compare,
    osv_affected,
    osv_fixed_for,
    pep440_compare,
    rpm_compare,
    satisfies,
    semver_compare,
)

FEEDS = Path(__file__).parent / "data" / "feeds"


def rec(name: str):
    return json.loads((FEEDS / name).read_text(encoding="utf-8"))


# ------------------------------------------------------------------ versions


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.18.0-6ubuntu14.4", "1.18.0-6ubuntu14.5", -1),  # backport: same upstream, newer revision
        ("1.18.0-6ubuntu14.10", "1.18.0-6ubuntu14.9", 1),
        ("1.18.0-6ubuntu14.4", "1.20.0-1", -1),
        ("1:9.6p1-3ubuntu13.5", "9.9p1-1", 1),  # epoch wins
        ("1.0~rc1-1", "1.0-1", -1),  # tilde sorts before release
        ("2.36-9+deb12u4", "2.36-9+deb12u10", -1),
        ("1.22.1-9", "1.22.1-9+deb12u1", -1),
        ("3.0.13-0ubuntu3.16", "3.0.13-0ubuntu3.16", 0),
    ],
)
def test_dpkg(a: str, b: str, expected: int) -> None:
    assert dpkg_compare(a, b) == expected
    assert dpkg_compare(b, a) == -expected


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("8.7p1-38.el9", "8.7p1-38.el9_4.1", -1),
        ("8.7p1-47.el9_7.alma.1", "8.7p1-38.el9_4.4", 1),
        ("1:1.0-1.el9", "2.0-1.el9", 1),
        ("1.0~rc1-1", "1.0-1", -1),
        ("1.0^git1-1", "1.0-1", 1),
        ("1.0^git1-1", "1.0.1-1", -1),
        ("2.02-1", "2.2-1", 0),  # leading zeros ignored
        ("1.0a-1", "1.0-1", 1),
        ("1.0-1", "1.0", 0),  # no release on one side: version decides
    ],
)
def test_rpm(a: str, b: str, expected: int) -> None:
    assert rpm_compare(a, b) == expected
    assert rpm_compare(b, a) == -expected


def test_semver_pep440_composer_generic() -> None:
    assert semver_compare("1.0.0-alpha", "1.0.0") == -1
    assert semver_compare("1.0.0-alpha.1", "1.0.0-alpha.beta") == -1
    assert semver_compare("v4.17.21", "4.17.15") == 1
    assert pep440_compare("3.2.0", "3.2.13") == -1 and pep440_compare("2.0rc1", "2.0") == -1
    assert composer_compare("2.3.0", "v2.3.0") == 0 and composer_compare("1.0.0-beta1", "1.0.0") == -1
    assert composer_compare("1.0.0-RC2", "1.0.0-beta9") == 1
    assert generic_compare("21.0.100", "21.0.99") == 1 and generic_compare("24.1100.0", "24.300.100") == 1
    assert satisfies("21.0.0", "<21.0.100") and not satisfies("21.0.100", "<21.0.100")
    assert satisfies("21.100.0", ">=21.0.0,<21.200.100") and not satisfies("20.9", ">=21.0.0,<21.200.100")


def test_osv_ranges() -> None:
    r = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.18.0-6ubuntu14.5"}]}]
    assert osv_affected("1.18.0-6ubuntu14.4", r, [], dpkg_compare)
    assert not osv_affected("1.18.0-6ubuntu14.5", r, [], dpkg_compare)
    assert osv_fixed_for("1.18.0-6ubuntu14.4", r, dpkg_compare) == "1.18.0-6ubuntu14.5"
    two = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"},
                                          {"last_affected": "2.1.0"}]}]  # fmt: skip
    cmp = semver_compare
    assert [osv_affected(v, two, [], cmp) for v in ("0.9.0", "1.1.0", "1.2.0", "2.1.0", "2.2.0")] == [
        False, True, False, True, False,
    ]  # fmt: skip
    assert osv_affected("0.5.0", [], ["0.5.0"], cmp)
    assert not osv_affected("1.0", [{"type": "GIT", "events": [{"introduced": "0"}]}], [], cmp)


def test_cvss_v3_scores() -> None:
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss.base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H") == 8.1
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss.base_score("CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H") == 4.7
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert cvss.base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert cvss.rating_score("Important") == 7.5 and cvss.rating_score("??") is None


# ------------------------------------------------------------------ recorded feeds

WF_FEED = {  # shape per Wordfence Intelligence v3 docs (scanner feed); not recorded live — no API key
    "11111111-1111-1111-1111-111111111111": {
        "id": "11111111-1111-1111-1111-111111111111",
        "title": "Contact Form X <= 5.3.1 - Unauthenticated Arbitrary File Upload",
        "software": [{"type": "plugin", "name": "Contact Form X", "slug": "contact-form-x",
                      "affected_versions": {"* - 5.3.1": {"from_version": "*", "from_inclusive": True,
                                                          "to_version": "5.3.1", "to_inclusive": True}},
                      "patched": True, "patched_versions": ["5.3.2"]}],
        "informational": False,
        "references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/11111111"],
        "cve": "CVE-2020-35489",
        "cvss": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "score": 10.0, "rating": "Critical"},
    },
    "22222222-2222-2222-2222-222222222222": {
        "id": "22222222-2222-2222-2222-222222222222", "title": "informational only",
        "software": [{"type": "plugin", "slug": "contact-form-x", "affected_versions": {}}],
        "informational": True,
    },
}  # fmt: skip


def recorded_transport(calls: list | None = None) -> httpx.MockTransport:
    batch = rec("osv-querybatch.json")
    by_query = {
        json.dumps(q, sort_keys=True): res
        for q, res in zip(batch["request"]["queries"], batch["response"]["results"], strict=True)
    }
    vulns = rec("osv-vulns.json")

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        url = request.url
        if url.host == "api.osv.dev" and url.path == "/v1/querybatch":
            qs = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [by_query.get(json.dumps(q, sort_keys=True), {}) for q in qs]})
        if url.host == "api.osv.dev" and url.path.startswith("/v1/vulns/"):
            vid = url.path.rsplit("/", 1)[1]
            return httpx.Response(200, json=vulns[vid]) if vid in vulns else httpx.Response(404, json={})
        if url.host == "www.cisa.gov":
            return httpx.Response(200, json=rec("kev.json"))
        if url.host == "api.first.org":
            want = set(url.params["cve"].split(","))
            data = rec("epss.json")
            return httpx.Response(200, json={**data, "data": [r for r in data["data"] if r["cve"] in want]})
        if url.host == "endoflife.date":
            product = url.path.strip("/").split("/")[-1]
            f = FEEDS / f"eol-{product}.json"
            return httpx.Response(200, json=rec(f.name)) if f.exists() else httpx.Response(404, json={})
        if url.host == "api.wordpress.org":
            return httpx.Response(200, json=rec("wp-stable.json"))
        if url.host == "www.wordfence.com":
            if request.headers.get("Authorization") != "Bearer wf-test-key":
                return httpx.Response(401, json={"errors": [{"detail": "API key must be supplied"}]})
            return httpx.Response(200, json=WF_FEED)
        return httpx.Response(599)

    return httpx.MockTransport(handler)


@pytest.fixture
def fetcher() -> Fetcher:
    f = Fetcher(recorded_transport())
    set_default_fetcher(f)
    yield f
    set_default_fetcher(None)


PKGS = [
    osv.Package("Ubuntu:22.04:LTS", "nginx", "1.18.0-6ubuntu14.4"),
    osv.Package("Ubuntu:22.04:LTS", "nginx", "1.18.0-6ubuntu14.99"),
    osv.Package("AlmaLinux:9", "openssh-server", "8.7p1-38.el9"),
    osv.Package("npm", "lodash", "4.17.15"),
]


@pytest.mark.data
def test_osv_backport_and_fixes(fetcher: Fetcher) -> None:
    r = osv.OsvClient(fetcher).query(PKGS)
    ng = {v.id: v for v in r.vulns[PKGS[0]]}
    assert ng["UBUNTU-CVE-2024-7347"].fixed == "1.18.0-6ubuntu14.5"  # distribution fix, not upstream 1.27
    assert ng["UBUNTU-CVE-2024-7347"].cves == ["CVE-2024-7347"] and ng["UBUNTU-CVE-2024-7347"].score == 4.7
    assert PKGS[1] not in r.vulns  # newer revision than every fix: nothing
    alma = {v.id: v for v in r.vulns[PKGS[2]]}
    assert alma["ALSA-2024:4312"].fixed == "8.7p1-38.el9_4.1"
    assert alma["ALSA-2024:4312"].score == 8.1 and "CVE" in alma["ALSA-2024:4312"].score_source  # from CVE record
    assert all(v.fixed == "4.17.21" or v.fixed == "4.17.19" for v in r.vulns[PKGS[3]])
    assert r.as_of is not None


@pytest.mark.data
def test_osv_cache_then_offline(fetcher: Fetcher, monkeypatch: pytest.MonkeyPatch) -> None:
    osv.OsvClient(fetcher).query(PKGS[:1])
    offline = Fetcher()
    assert offline.offline
    r = osv.OsvClient(offline).query(PKGS[:1])  # fresh cache: no network needed
    assert "UBUNTU-CVE-2024-7347" in [v.id for v in r.vulns[PKGS[0]]]
    with pytest.raises(DataUnavailable) as e:
        osv.OsvClient(offline).query([osv.Package("PyPI", "django", "3.2.0")])
    assert "кэша нет" in e.value.reason


@pytest.mark.data
def test_kev_epss_eol(fetcher: Fetcher) -> None:
    k = feeds.kev(fetcher)
    assert k.get("cve-2021-44228") and not k.get("CVE-2024-7347")
    assert k.as_of is not None and k.catalog_version
    scores, notes = feeds.epss(["CVE-2024-6387", "CVE-2024-7347", "CVE-2099-0001"], fetcher)
    assert scores["CVE-2024-6387"].score > 0.9 and "CVE-2099-0001" not in scores and notes == []
    php = feeds.eol("php", fetcher)
    assert php.cycle_for("8.1.2").is_eol and not php.cycle_for("8.4.27").is_eol
    assert php.cycle_for("8.1.2").name == "8.1"
    assert feeds.eol("nodejs", fetcher).cycle_for("v18.19.0").is_eol
    assert not feeds.eol("ubuntu", fetcher).cycle_for("24.04").is_eol


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        self.store: dict = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


@pytest.fixture
def ring():
    saved = keyring.get_keyring()
    r = MemoryKeyring()
    keyring.set_keyring(r)
    yield r
    keyring.set_keyring(saved)


@pytest.mark.data
def test_wordpress_without_and_with_key(fetcher: Fetcher, ring: MemoryKeyring) -> None:
    w = wordpress.wp_intel(fetcher)
    assert w.index is None and w.core_status("6.4.1") == "insecure" and w.core_status("7.1.4") == "latest"
    assert any("set-secret wordfence" in n for n in w.notes)
    ring.set_password("brodefender-mcp", "secret:wordfence", "wf-test-key")
    w = wordpress.wp_intel(fetcher, force=True)
    (hit,) = w.match("plugin", "contact-form-x", "5.3.1")
    assert hit.fixed_for("5.3.1") == "5.3.2" and hit.cves == ("CVE-2020-35489",) and hit.cvss == 10.0
    assert w.match("plugin", "contact-form-x", "5.3.2") == []
    assert w.match("theme", "contact-form-x", "1.0") == [] and w.notes == []


@pytest.mark.data
def test_wordfence_wrong_key_goes_to_coverage(fetcher: Fetcher, ring: MemoryKeyring) -> None:
    ring.set_password("brodefender-mcp", "secret:wordfence", "wrong")
    b = bundle.load_bundle(fetcher)
    reasons = {c.subject: c.reason for c in b.coverage}
    assert "доступ запрещён" in reasons["data:wordpress"] and "VER-01" in reasons["data:wordpress"]
    assert {s.name.split()[0] for s in b.sources} >= {"CISA", "endoflife.date", "wordpress.org"}


def test_offline_without_cache_is_not_clean() -> None:
    b = bundle.load_bundle()
    subjects = {c.subject: c for c in b.coverage}
    assert set(subjects) == {"data:kev", "data:eol", "data:wordpress"}
    assert all(c.status == "not_checked" and "не проверено" in c.reason for c in subjects.values())
    assert "BRODEFENDER_OFFLINE" in subjects["data:kev"].reason and b.sources == []


@pytest.mark.data
def test_stale_cache_used_with_date_when_network_fails(fetcher: Fetcher, monkeypatch) -> None:
    feeds.kev(fetcher)
    import brodefender.vulndata.feeds as fm

    monkeypatch.setattr(fm, "KEV_TTL", fm.timedelta(seconds=0))
    k = feeds.kev(Fetcher())  # offline, cache expired
    assert k.loaded.origin == "stale" and "из кэша" in k.loaded.note and k.get("CVE-2021-44228")


@pytest.mark.data
@pytest.mark.anyio
async def test_update_data_tool_and_audit_sources(fetcher: Fetcher, tmp_path: Path) -> None:
    from mcp import Client

    from brodefender.server import mcp

    async with Client(mcp) as c:
        r = (await c.call_tool("update_data", {})).structured_content
        assert r["status"] == "ok" and "CISA KEV" in r["message"], r
        assert all(v == "ok" for v in r["data"]["reference_files"].values()), r["data"]["reference_files"]
        a = (await c.call_tool("audit", {"project_path": str(tmp_path), "scope": "code"})).structured_content
    report = (Path(a["data"]["report_dir"]) / "report.md").read_text(encoding="utf-8")
    assert "Данные об уязвимостях:" in report and "CISA KEV" in report and "endoflife.date" in report


def _alsa(fixed: str) -> dict:
    return {"id": "ALSA-TEST", "affected": [{"package": {"ecosystem": "AlmaLinux:9", "name": "php"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}  # fmt: skip


def test_rpm_module_stream_advisory_applies_only_to_its_stream() -> None:
    """Stage 4 live run: php:8.1 module advisories matched base php 8.0.30 (a different stream)."""
    stream_fix = _alsa("8.1.14-1.module_el9.2.0+24+ca6bd7c2")
    base = osv.Package("AlmaLinux:9", "php", "8.0.30-8.el9_8.1")
    assert osv.evaluate(base, stream_fix) is None
    other_stream = osv.Package("AlmaLinux:9", "php", "8.2.20-1.module_el9.4.0+99+aaaa")
    assert osv.evaluate(other_stream, stream_fix) is None
    same = osv.Package("AlmaLinux:9", "php", "8.1.10-1.module_el9.1.0+15+bbbb")
    assert osv.evaluate(same, stream_fix) is not None
    assert osv.evaluate(base, _alsa("8.0.30-9.el9_8")) is not None  # base fix still applies to base


@pytest.mark.data
def test_osv_endless_paging_is_capped_and_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Pilot 9.2: the Ubuntu kernel has thousands of OSV records — the audit hung on page after page."""
    monkeypatch.setenv("BRODEFENDER_HOME", str(tmp_path / "home"))
    pages: list[str] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        if r.url.path == "/v1/querybatch":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "X-1"}], "next_page_token": "t"}, {}]})
        pages.append(body["package"]["name"])
        return httpx.Response(200, json={"vulns": [{"id": f"X-{len(pages) + 1}"}], "next_page_token": "t"})

    client = osv.OsvClient(Fetcher(httpx.MockTransport(handler)))
    found, _as_of, _notes = client.ids(
        [osv.Package("Ubuntu:24.04:LTS", "big", "1"), osv.Package("Ubuntu:24.04:LTS", "small", "1")]
    )
    assert len(pages) == osv.MAX_PAGES and client.oversized == {"big"}
    assert [p.name for p in found] == ["small"]  # a partial list is never cached or reported as checked
