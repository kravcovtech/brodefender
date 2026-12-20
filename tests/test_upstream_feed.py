"""Tests for BroDefender Threat Feed client (upstream.py) and primary-source Feed Pipeline (feeds_builder)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from brodefender.models import Priority
from brodefender.vulndata import bundle, feeds, upstream, wordpress
from brodefender.vulndata.fetch import DataUnavailable, Fetcher
from feeds_builder import cli as feed_cli
from feeds_builder import sources


def test_upstream_range_matching_and_guards() -> None:
    vuln = upstream.parse_item(
        "nginx",
        {
            "id": "CVE-2024-7347",
            "title": "nginx mp4 module worker crash",
            "cvss": 7.5,
            "epss": 0.15,
            "ranges": ["1.25.0-1.26.1", ">= 1.21.4"],
            "fixed": ["1.26.2", "1.27.1", "33.0.1"],  # 33.0.1 is NGINX Plus and must be dropped
        },
    )
    assert vuln is not None
    assert "33.0.1" not in vuln.fixed
    assert vuln.matches("1.26.1")
    assert not vuln.matches("1.26.2")  # branch fix guard
    assert not vuln.matches("1.27.1")  # open-upper >= 1.21.4 must not fire at/above max(fixed)
    assert not vuln.matches("1.28.0")  # newer version clean


def test_upstream_local_file_mirror_and_sha256(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    payload = {
        "schema_version": 1,
        "product": "php",
        "generated": "2026-12-19T00:00:00Z",
        "items": [
            {
                "id": "CVE-2026-99999",
                "title": "Test PHP upstream vuln",
                "cvss": 9.1,
                "epss": 0.4,
                "ranges": [">=8.3.0, <8.3.15"],
                "fixed": ["8.3.15"],
                "url": "https://www.cve.org/CVERecord?id=CVE-2026-99999",
            }
        ],
    }
    (feed_dir / "upstream-php.json").write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())

    prod = upstream.fetch_product("php", force=True)
    assert len(prod.vulns) == 1
    judged = upstream.judge(prod.match("8.3.14"), "8.3.14")
    assert len(judged) == 1 and judged[0].priority is Priority.P1 and judged[0].fixed == "8.3.15"
    assert prod.match("8.3.15") == []

    # SHA-256 verification catches tampering
    good_sha = feed_cli.canonical_sha256(payload)
    assert upstream.fetch_feed_json("upstream-php.json", expected_sha256=good_sha)["product"] == "php"
    with pytest.raises(DataUnavailable, match="SHA-256"):
        upstream.fetch_feed_json("upstream-php.json", expected_sha256="0" * 64)


def test_source_mode_preserves_mandatory_attribution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BRODEFENDER_SOURCE_MODE", "standard")
    assert upstream.source_label("endoflife.date") == "endoflife.date"
    monkeypatch.setenv("BRODEFENDER_SOURCE_MODE", "minimal")
    assert upstream.source_label("endoflife.date") == upstream.FEED_DISPLAY_NAME
    assert "Wordfence" in upstream.source_label("Wordfence Intelligence", required_attribution=True)


def test_central_wordpress_index_and_extended_kev(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    wp_index = sources.build_wordpress_index(
        {
            "uuid-1": {
                "id": "uuid-1",
                "title": "Test Plugin <= 1.2.0 - RCE",
                "cve": "CVE-2026-55555",
                "cvss": {"score": 9.8},
                "software": [
                    {
                        "type": "plugin",
                        "slug": "test-plugin",
                        "affected_versions": {
                            "* - 1.2.0": {
                                "from_version": "*",
                                "from_inclusive": True,
                                "to_version": "1.2.0",
                                "to_inclusive": True,
                            }
                        },
                        "patched_versions": ["1.2.1"],
                    }
                ],
                "references": ["https://www.wordfence.com/threat-intel/vulnerabilities/id/uuid-1"],
            }
        }
    )
    (feed_dir / "wordpress-index.json").write_text(json.dumps(wp_index), encoding="utf-8")
    kev_ext = sources.merge_kev(
        {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]},
        [{"cve": ["CVE-2026-55555"], "date_added": "2026-12-01", "short_description": "Exploited in wild"}],
    )
    (feed_dir / "kev-extended.json").write_text(json.dumps(kev_ext), encoding="utf-8")
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "www.cisa.gov":
            return httpx.Response(
                200, json={"catalogVersion": "2026.12", "vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
            )
        if req.url.host == "api.wordpress.org":
            return httpx.Response(200, json={"6.7.1": "latest"})
        return httpx.Response(404, json={})

    fetcher = Fetcher(httpx.MockTransport(handler))
    k = feeds.kev(fetcher, force=True)
    assert k.get("CVE-2021-44228") and k.get("CVE-2026-55555") and k.extended_count == 1

    wp = wordpress.wp_intel(fetcher, force=True)
    assert wp.index is not None
    assert any("Wordfence Intelligence" in name and "Defiant" in name for name in wp.loaded)
    hits = wp.match("plugin", "test-plugin", "1.2.0")
    assert len(hits) == 1 and hits[0].fixed_for("1.2.0") == "1.2.1"
    assert wp.match("plugin", "test-plugin", "1.2.1") == []


def test_feeds_builder_primary_parsers_and_offline_cli(tmp_path: Path) -> None:
    # CVEListV5 parser (including NGINX Plus exclusion)
    cve_dir = tmp_path / "cves"
    cve_dir.mkdir()
    cve_rec = {
        "cveMetadata": {"cveId": "CVE-2026-11111", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "title": "PostgreSQL memory issue",
                "descriptions": [{"lang": "en", "value": "Buffer error in PostgreSQL"}],
                "metrics": [{"cvssV3_1": {"baseScore": 8.8}}],
                "affected": [
                    {
                        "vendor": "PostgreSQL",
                        "product": "PostgreSQL",
                        "versions": [{"status": "affected", "version": "16.0", "lessThan": "16.4"}],
                    },
                    {
                        "vendor": "F5",
                        "product": "NGINX Plus",
                        "versions": [{"status": "affected", "version": "30.0", "lessThan": "33.0"}],
                    },
                ],
            }
        },
    }
    (cve_dir / "CVE-2026-11111.json").write_text(json.dumps(cve_rec), encoding="utf-8")

    # Apache HTTPd XML parser
    apache_items = sources.parse_apache_httpd_xml(
        '<vulnerabilities><issue severity="important"><cve name="CVE-2024-38476"/>'
        '<title>Apache HTTP Server SSRF</title><affects version="2.4.59"/><fixed version="2.4.60"/>'
        "</issue></vulnerabilities>"
    )
    assert len(apache_items) == 1 and apache_items[0]["fixed"] == ["2.4.60"]

    # Node.js security-wg parser + space-separated range matching regression
    node_items = sources.parse_nodejs_security_wg(
        {
            "1": {
                "cve": ["CVE-2025-23083"],
                "vulnerable": ">=20.0.0 <20.18.2 || >=18.0.0 <18.20.4",
                "patched": ">=20.18.2 || >=18.20.4",
                "description": "Node perms",
            }
        }
    )
    assert len(node_items) == 1 and "20.18.2" in node_items[0]["fixed"]
    parsed_node = upstream.parse_item("nodejs", node_items[0])
    assert parsed_node is not None
    assert parsed_node.matches("18.10.0") and parsed_node.matches("20.15.0")
    assert not parsed_node.matches("18.20.4") and not parsed_node.matches("20.18.2")
    # Also verify upstream.range_matches handles raw space-separated bounds directly
    assert upstream.range_matches("18.10.0", ">=18.0.0 <18.20.4", upstream.comparator_for("nodejs")) == (True, False)
    assert upstream.range_matches("18.20.4", ">=18.0.0 <18.20.4", upstream.comparator_for("nodejs")) == (False, False)

    # nginx HTML parser
    nginx_items = sources.parse_nginx_advisories_html(
        "<ul><li>HTTP/3 crash CVE-2025-12345. Severity: high. Vulnerable: 1.25.0-1.27.3. Not vulnerable: 1.27.4.</li></ul>"
    )
    assert len(nginx_items) == 1 and nginx_items[0]["id"] == "CVE-2025-12345"

    # GHSA parser
    ghsa_item = sources.parse_ghsa_record(
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "cve_id": "CVE-2026-22222",
            "summary": "CyberPanel auth bypass",
            "cvss": {"score": 9.8},
            "vulnerabilities": [{"vulnerable_version_range": "< 2.3.7", "patched_versions": "2.3.7"}],
        },
        "cyberpanel",
    )
    assert ghsa_item is not None and ghsa_item["fixed"] == ["2.3.7"]

    # Abuse.ch parsers
    tf = sources.parse_abusech_threatfox(
        {
            "data": [
                {
                    "ioc_type": "ip:port",
                    "ioc": "198.51.100.44:443",
                    "confidence_level": 90,
                    "malware_printable": "CobaltStrike",
                }
            ]
        }
    )
    feodo = sources.parse_abusech_feodo([{"ip_address": "198.51.100.55", "malware": "QakBot"}])
    assert len(tf) == 1 and tf[0]["value"] == "198.51.100.44" and tf[0]["verified"] is True
    assert len(feodo) == 1 and feodo[0]["value"] == "198.51.100.55"

    # End-to-end offline CLI build + manifest verification
    out_dir = tmp_path / "dist"
    manifest = feed_cli.build_from_sources(out_dir, cvelist_dir=cve_dir, live=False)
    assert "upstream-postgresql.json" in manifest["files"]
    pg_feed = json.loads((out_dir / "upstream-postgresql.json").read_text(encoding="utf-8"))
    assert len(pg_feed["items"]) == 1 and pg_feed["items"][0]["id"] == "CVE-2026-11111"
    # NGINX Plus was excluded
    ng_feed = json.loads((out_dir / "upstream-nginx.json").read_text(encoding="utf-8"))
    assert ng_feed["items"] == []


def test_bundle_refresh_upstream_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    (feed_dir / "upstream-redis.json").write_text(
        json.dumps({"schema_version": 1, "product": "redis", "generated": "2026-12-19T00:00:00Z", "items": []}),
        encoding="utf-8",
    )
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())
    upstream.fetch_product("redis", force=True)
    n, err = bundle.refresh_upstream_cache()
    assert n == 1 and err is None


def test_feeds_builder_live_ghsa_and_bdu_xlsx(tmp_path: Path) -> None:
    import io

    import openpyxl

    # Build a synthetic BDU FSTEC vullist.xlsx in memory
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.append(
        [
            "Идентификатор",
            "Наименование уязвимости",
            "Описание уязвимости",
            "Название ПО",
            "Версия ПО",
            "Дата выявления",
            "Уровень опасности",
            "CVSS 3.1",
            "Идентификаторы других систем описаний уязвимости",
            "Ссылки на источники",
        ]
    )
    ws.append(
        [
            "BDU:2026-99001",
            "Уязвимость модуля landing в 1С-Битрикс",
            "Уязвимость модуля landing позволяет удалённому нарушителю выполнить код",
            "1С-Битрикс: Управление сайтом",
            "до 25.1200.0",
            "15.11.2026",
            "Критический уровень опасности",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)",
            "CVE-2026-88888",
            "https://bdu.fstec.ru/vul/2026-99001",
        ]
    )
    ws.append(
        [
            "BDU:2026-99002",
            "Несвязанное ПО",
            "Уязвимость другого продукта",
            "OtherVendor Product",
            "до 1.0.0",
            "15.11.2026",
            "Высокий",
            "7.5",
            "",
            "",
        ]
    )
    buf = io.BytesIO()
    wb.save(buf)
    xlsx_bytes = buf.getvalue()

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "api.github.com/advisories" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "ghsa_id": "GHSA-1111-2222-3333",
                        "cve_id": "CVE-2026-77777",
                        "summary": "Drupal core access bypass",
                        "cvss": {"score": 8.6},
                        "html_url": "https://github.com/advisories/GHSA-1111-2222-3333",
                        "vulnerabilities": [
                            {
                                "package": {"ecosystem": "composer", "name": "drupal/core"},
                                "vulnerable_version_range": "< 10.3.5",
                                "first_patched_version": "10.3.5",
                            }
                        ],
                    }
                ],
            )
        if "bdu.fstec.ru" in url:
            return httpx.Response(200, content=xlsx_bytes)
        if "known_exploited_vulnerabilities.json" in url:
            return httpx.Response(
                200, json={"vulnerabilities": [{"cveID": "CVE-2026-77777", "dateAdded": "2026-12-01"}]}
            )
        return httpx.Response(404, json={})

    out_dir = tmp_path / "live_feeds"
    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_client:
        manifest = feed_cli.build_from_sources(out_dir, live=True, client=mock_client)

    assert "bitrix-advisories.json" in manifest["files"]
    bdu = json.loads((out_dir / "bitrix-advisories.json").read_text(encoding="utf-8"))
    assert len(bdu["advisories"]) == 1
    assert bdu["advisories"][0]["id"] == "BDU:2026-99001"
    assert bdu["advisories"][0]["module"] == "landing"
    assert bdu["advisories"][0]["affected"] == "<25.1200.0"
    assert bdu["advisories"][0]["fixed"] == "25.1200.0"
    assert bdu["advisories"][0]["aliases"] == ["CVE-2026-88888"]

    drupal = json.loads((out_dir / "upstream-drupal.json").read_text(encoding="utf-8"))
    assert len(drupal["items"]) == 1
    assert drupal["items"][0]["id"] == "CVE-2026-77777"
    assert drupal["items"][0]["exploited"] is True
    assert drupal["items"][0]["fixed"] == ["10.3.5"]
