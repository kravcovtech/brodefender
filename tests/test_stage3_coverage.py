"""Stage 3 tests: Alpine/RHEL/Oracle/Amazon OS ecosystems, expanded PNL-02 panels, DB-04 EOL and third-party DBs."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from brodefender.models import Priority
from brodefender.rules.server import vulns
from brodefender.vulndata import bundle, feeds, osv
from brodefender.vulndata.fetch import Fetcher, Loaded
from tests.test_server_rules import audit, load, patched


def _eol(product: str, cycles: list[feeds.Cycle]) -> feeds.EolProduct:
    return feeds.EolProduct(product, cycles, Loaded({}, datetime.now(UTC), "cache"))


def test_alpine_rhel_oracle_amazon_osv_mapping() -> None:
    assert osv.distro_ecosystem({"ID": "alpine", "VERSION_ID": "3.20.3"}) == ("Alpine:v3.20", "apk")
    assert osv.distro_ecosystem({"ID": "rhel", "VERSION_ID": "9.4"}) == (
        "Red Hat:enterprise_linux:9::appstream",
        "binary",
    )
    assert osv.distro_ecosystem({"ID": "ol", "VERSION_ID": "9.4"}) == ("Oracle Linux:9", "binary")
    assert osv.distro_ecosystem({"ID": "amzn", "VERSION_ID": "2023"}) == ("Amazon Linux:2023", "binary")

    pkgs = osv.server_packages("openssl-3.3.1-r3\nnginx-1.26.2-r0\n", "Alpine:v3.20", "apk")
    assert [(p.name, p.version) for p in pkgs] == [("nginx", "1.26.2-r0"), ("openssl", "3.3.1-r3")]


def test_alpine_os_eol_and_clean(tmp_path: Path) -> None:
    b = bundle.VulnBundle(
        fetcher=Fetcher(),
        eol={
            "alpine": _eol(
                "alpine",
                [
                    feeds.Cycle("alpine", "3.16", True, date(2024, 5, 23), "3.16.9", False, None),
                    feeds.Cycle("alpine", "3.20", False, date(2026, 5, 1), "3.20.3", False, None),
                ],
            )
        },
    )
    old = patched(load("ubuntu-clean-root"), os="ID=alpine\nVERSION_ID=3.16.9\nLinux host 6.6\n", os_support="")
    run_old = audit(tmp_path / "old", old, vulndata=b)
    assert any(f.rule_id == "SRV-05" and "alpine 3.16.9" in f.title.lower() for f in run_old.findings)

    fresh = patched(load("ubuntu-clean-root"), os="ID=alpine\nVERSION_ID=3.20.3\nLinux host 6.6\n", os_support="")
    run_fresh = audit(tmp_path / "fresh", fresh, vulndata=b)
    assert not any(f.rule_id == "SRV-05" for f in run_fresh.findings)


def test_pnl02_cyberpanel_vulnerable_kev_and_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    (feed_dir / "upstream-cyberpanel.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "product": "cyberpanel",
                "generated": "2026-12-19T00:00:00Z",
                "items": [
                    {
                        "id": "CVE-2024-51567",
                        "title": "CyberPanel pre-auth RCE",
                        "exploited": True,
                        "cvss": 10.0,
                        "epss": 0.94,
                        "ranges": ["<2.3.7"],
                        "fixed": ["2.3.7"],
                        "url": "https://www.cve.org/CVERecord?id=CVE-2024-51567",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())
    b = bundle.VulnBundle(fetcher=Fetcher())

    vuln_c = patched(
        load("ubuntu-clean-root"),
        panels='@@detect cyberpanel /usr/local/CyberCP\n@@version cyberpanel /usr/local/CyberCP/version.txt\n{"version": "2.3.6"}\n',
    )
    run_vuln = audit(tmp_path / "vuln", vuln_c, vulndata=b)
    pnl = [f for f in run_vuln.findings if f.rule_id == "PNL-02"]
    assert len(pnl) == 1 and pnl[0].priority is Priority.P0 and "CyberPanel" in pnl[0].title

    # Clean patched version: 0 findings
    clean_c = patched(
        load("ubuntu-clean-root"),
        panels='@@detect cyberpanel /usr/local/CyberCP\n@@version cyberpanel /usr/local/CyberCP/version.txt\n{"version": "2.3.7"}\n',
    )
    run_clean = audit(tmp_path / "clean", clean_c, vulndata=b)
    assert not any(f.rule_id == "PNL-02" for f in run_clean.findings)


def test_db04_third_party_postgres_eol_and_distro_fp_guard(tmp_path: Path) -> None:
    b = bundle.VulnBundle(
        fetcher=Fetcher(),
        eol={
            "postgresql": _eol(
                "postgresql",
                [
                    feeds.Cycle("postgresql", "12", True, date(2024, 11, 14), "12.22", False, None),
                    feeds.Cycle("postgresql", "16", False, date(2028, 11, 9), "16.6", False, None),
                ],
            )
        },
    )
    assert vulns.third_party("postgresql-12", "12.20-1.pgdg22.04+1")
    assert not vulns.third_party("postgresql-12", "12.20-0ubuntu0.22.04.1")

    # PGDG EOL triggers DB-04
    eol_c = patched(
        load("ubuntu-clean-root"),
        packages="postgresql-12\t12.20-1.pgdg22.04+1\tinstall ok installed\tpostgresql-12\t12.20-1.pgdg22.04+1\n",
    )
    run_eol = audit(tmp_path / "eol", eol_c, vulndata=b)
    assert any(f.rule_id == "DB-04" and "PostgreSQL 12.20" in f.title for f in run_eol.findings)

    # Supported PGDG 16 is clean
    ok_c = patched(
        load("ubuntu-clean-root"),
        packages="postgresql-16\t16.6-1.pgdg22.04+1\tinstall ok installed\tpostgresql-16\t16.6-1.pgdg22.04+1\n",
    )
    run_ok = audit(tmp_path / "ok", ok_c, vulndata=b)
    assert not any(f.rule_id == "DB-04" for f in run_ok.findings)

    # Distro package is protected by FP guard
    distro_c = patched(
        load("ubuntu-clean-root"),
        packages="postgresql-12\t12.20-0ubuntu0.22.04.1\tinstall ok installed\tpostgresql-12\t12.20-0ubuntu0.22.04.1\n",
    )
    run_distro = audit(tmp_path / "distro", distro_c, vulndata=b)
    assert not any(f.rule_id == "DB-04" for f in run_distro.findings)
