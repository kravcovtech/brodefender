"""Stage 4 tests: Go/Rust/Ruby/GitHub Actions locks, VER-04 (6 CMS), CODE-13 Docker, and live Abuse.ch IoCs."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from brodefender.apps import locks
from brodefender.engine import run_audit
from brodefender.models import Confidence, Priority
from brodefender.vulndata import bundle, feeds
from brodefender.vulndata.fetch import Fetcher, Loaded
from tests.test_server_rules import audit as server_audit
from tests.test_server_rules import load, patched


def _eol(product: str, cycles: list[feeds.Cycle]) -> feeds.EolProduct:
    return feeds.EolProduct(product, cycles, Loaded({}, datetime.now(UTC), "cache"))


def test_go_cargo_gemfile_and_github_actions_parsers() -> None:
    go_res = locks.parse(
        "go.mod",
        "module example.com/app\ngo 1.22\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgolang.org/x/net v0.21.0 // indirect\n)\n",
        None,
    )
    assert [(d.ecosystem, d.name, d.version, d.dev) for d in go_res.deps] == [
        ("Go", "github.com/gin-gonic/gin", "1.9.1", False),
        ("Go", "golang.org/x/net", "0.21.0", False),
    ]

    cargo_res = locks.parse(
        "Cargo.lock",
        '[[package]]\nname = "app"\nversion = "0.1.0"\n\n'
        '[[package]]\nname = "tokio"\nversion = "1.38.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        '[[package]]\nname = "pretty_assertions"\nversion = "1.4.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
        '[dependencies]\ntokio = "1"\n[dev-dependencies]\npretty_assertions = "1"\n',
    )
    assert [(d.ecosystem, d.name, d.version, d.dev) for d in cargo_res.deps] == [
        ("crates.io", "tokio", "1.38.0", False),
        ("crates.io", "pretty_assertions", "1.4.0", True),
    ]

    gem_res = locks.parse(
        "Gemfile.lock",
        "GEM\n  specs:\n    rails (7.1.3)\n    rspec (3.13.0)\n",
        'gem "rails"\ngroup :development, :test do\n  gem "rspec"\nend\n',
    )
    assert [(d.ecosystem, d.name, d.version, d.dev) for d in gem_res.deps] == [
        ("RubyGems", "rails", "7.1.3", False),
        ("RubyGems", "rspec", "3.13.0", True),
    ]

    gh_res = locks.github_actions(
        ".github/workflows/ci.yml",
        "steps:\n  - uses: actions/checkout@v4.1.1\n  - uses: tj-actions/changed-files@v45.0.7\n",
    )
    assert [(d.ecosystem, d.name, d.version) for d in gh_res.deps] == [
        ("GitHub Actions", "actions/checkout", "4.1.1"),
        ("GitHub Actions", "tj-actions/changed-files", "45.0.7"),
    ]


def test_ver04_drupal_joomla_magento_vulnerable_and_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    (feed_dir / "upstream-drupal.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "product": "drupal",
                "generated": "2026-12-19T00:00:00Z",
                "items": [
                    {
                        "id": "CVE-2025-12340",
                        "title": "Drupal core RCE",
                        "cvss": 9.8,
                        "epss": 0.5,
                        "ranges": [">=10.0.0, <10.3.2"],
                        "fixed": ["10.3.2"],
                        "url": "https://www.cve.org/CVERecord?id=CVE-2025-12340",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())
    b = bundle.VulnBundle(fetcher=Fetcher())

    vuln_proj = tmp_path / "drupal_vuln"
    (vuln_proj / "core" / "lib").mkdir(parents=True)
    (vuln_proj / "core" / "lib" / "Drupal.php").write_text(
        "<?php class Drupal { const VERSION = '10.3.1'; }\n", encoding="utf-8"
    )
    res_vuln = run_audit(vuln_proj, "code", facts={"vulndata": b}).run
    assert any(f.rule_id == "VER-04" and "Drupal 10.3.1" in f.title for f in res_vuln.findings)

    clean_proj = tmp_path / "drupal_clean"
    (clean_proj / "core" / "lib").mkdir(parents=True)
    (clean_proj / "core" / "lib" / "Drupal.php").write_text(
        "<?php class Drupal { const VERSION = '10.3.2'; }\n", encoding="utf-8"
    )
    res_clean = run_audit(clean_proj, "code", facts={"vulndata": b}).run
    assert not any(f.rule_id == "VER-04" for f in res_clean.findings)


def test_code13_docker_eol_privileged_secrets_and_clean(tmp_path: Path) -> None:
    b = bundle.VulnBundle(
        fetcher=Fetcher(),
        eol={
            "nodejs": _eol(
                "nodejs",
                [
                    feeds.Cycle("nodejs", "18", True, date(2025, 4, 30), "18.20.8", True, None),
                    feeds.Cycle("nodejs", "22", False, date(2027, 4, 30), "22.12.0", True, None),
                ],
            )
        },
    )
    dirty = tmp_path / "docker_dirty"
    dirty.mkdir()
    fake_stripe = "sk_" + "live_" + "99999999999999999"
    (dirty / "Dockerfile").write_text(
        f'FROM node:18-alpine\nENV STRIPE_API_KEY={fake_stripe}\nCMD ["node", "app.js"]\n',
        encoding="utf-8",
    )
    (dirty / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n    privileged: true\n", encoding="utf-8"
    )
    res_dirty = run_audit(dirty, "code", facts={"vulndata": b}).run
    titles = [f.title for f in res_dirty.findings if f.rule_id == "CODE-13"]
    assert len(titles) == 3
    assert any("node:18-alpine" in t for t in titles)
    assert any("privileged: true" in t for t in titles)
    assert any("ENV/ARG" in t for t in titles)

    # Clean Dockerfile + compose: 0 CODE-13 findings
    clean = tmp_path / "docker_clean"
    clean.mkdir()
    (clean / "Dockerfile").write_text(
        'FROM node:22-alpine\nENV STRIPE_API_KEY=${STRIPE_API_KEY}\nUSER node\nCMD ["node", "app.js"]\n',
        encoding="utf-8",
    )
    (clean / "docker-compose.yml").write_text("services:\n  app:\n    image: node:22-alpine\n", encoding="utf-8")
    res_clean = run_audit(clean, "code", facts={"vulndata": b}).run
    assert not any(f.rule_id == "CODE-13" for f in res_clean.findings)


def test_ioc14_live_abusech_confirmed_c2_and_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    feed_dir = tmp_path / "feeds"
    feed_dir.mkdir()
    (feed_dir / "ioc-live.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generated": "2026-12-19T00:00:00Z",
                "iocs": [
                    {
                        "type": "ip",
                        "value": "198.51.100.77",
                        "context": "Abuse.ch Feodo Tracker C2 (QakBot)",
                        "source": "feodo:cc0",
                        "source_date": "2026-12-19",
                        "verified": True,
                        "added": "2026-12-19",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("BRODEFENDER_FEED_URL", feed_dir.as_uri())
    b = bundle.VulnBundle(fetcher=Fetcher())

    hacked_c = patched(
        load("ubuntu-clean-root"),
        conns="ESTAB 0 0 203.0.113.20:49152 198.51.100.77:443\n",
    )
    run_hit = server_audit(tmp_path / "hit", hacked_c, vulndata=b)
    ioc14 = [f for f in run_hit.findings if f.rule_id == "IOC-14"]
    assert len(ioc14) == 1
    assert ioc14[0].confidence is Confidence.CONFIRMED
    assert ioc14[0].priority is Priority.P0

    # Clean connections: 0 IOC-14 findings
    clean_c = patched(load("ubuntu-clean-root"), conns="ESTAB 0 0 203.0.113.20:443 192.0.2.10:51234\n")
    run_clean = server_audit(tmp_path / "clean", clean_c, vulndata=b)
    assert not any(f.rule_id == "IOC-14" for f in run_clean.findings)
