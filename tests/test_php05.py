"""Stage 10: PHP-05 — bulletin measures (data/php-mitigations.yaml) not applied in the site's FPM pool.

The vulnerability data is replaced at ``vulns.analyse``: the distribution path needs an OSV record for the
bulletin CVE, with or without a distribution fix; third-party builds are decided by the upstream version.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from brodefender.models import Priority
from brodefender.rules.server import vulns
from brodefender.vulndata import refdata
from brodefender.vulndata.osv import Vuln
from tests.test_server_rules import audit, coverage, ids, load, no_rule_errors, patched, tasks

CVE = "CVE-2026-109619"
POOL = "/etc/php/8.3/fpm/pool.d/www.conf"
SURY = "8.3.12-1+ubuntu24.04.1+deb.sury.org+1"


def _record(fixed: str | None) -> Vuln:
    return Vuln(id=f"UBUNTU-{CVE}", aliases=[], summary="", modified=None, score=9.2, score_source="CVSS:4.0",
                fixed=fixed, unfixed=fixed is None, urgency=None, url=f"https://ubuntu.com/security/{CVE}",
                upstream=[CVE])  # as OSV publishes Ubuntu records: no aliases, the CVE in `upstream`  # fmt: skip


def _analysis(fixed: str | None = None, *, in_php01: bool = False, records: bool = True) -> vulns.PkgAnalysis:
    version = "8.3.6-0ubuntu0.24.04.12"
    rec = [_record(fixed)] if records else []
    a = vulns.PkgAnalysis(True, php={"php8.3": (version, rec)} if records else {})
    if in_php01:
        a.issues.append(
            vulns.PkgIssue("php8.3", version, "php", Priority.P1, rec, [], ["php8.3-fpm"], "Ubuntu:24.04:LTS")
        )
    return a


@pytest.fixture
def osv(monkeypatch):
    def use(a: vulns.PkgAnalysis) -> None:
        monkeypatch.setattr(vulns, "analyse", lambda sf: a)

    return use


def _server(*, version: str = "8.3.6", upload_progress: str | None = "On", backtraces: str | None = None,
            pool_line: str = "", modules: bool = True, package: str | None = None):  # fmt: skip
    clean = load("ubuntu-clean-root")
    fpm = clean.sections["php_fpm"].text.replace("PHP Version => 8.3.6", f"PHP Version => {version}")
    extra = "".join(f"{k} => {v} => {v}\n" for k, v in (("session.upload_progress.enabled", upload_progress),
                                                          ("fatal_error_backtraces", backtraces)) if v)  # fmt: skip
    fpm = fpm.replace("display_errors => Off => Off\n", "display_errors => Off => Off\n" + extra)
    if not modules:
        fpm = fpm.replace("\nsession\n", "\n")
    pools = clean.sections["php_pools"].text + pool_line
    sections = {"php_fpm": fpm, "php_pools": pools}
    if package:
        sections["packages"] = f"php8.3-fpm\t{package}\tinstall ok installed\tphp8.3\t{package}\n"
    return patched(clean, **sections)


def _php05(run):
    return [f for f in run.findings if f.rule_id == "PHP-05"]


def test_table_is_valid_and_primary() -> None:
    assert refdata.validate_all()["php-mitigations.yaml"] is None
    table = refdata.php_mitigations()
    assert len(table.mitigations) >= 4
    for entry in table.mitigations:
        assert entry.source.endswith(entry.id) and entry.checked >= entry.source_date
    m = table.by_cve(CVE)
    assert m is not None
    with pytest.raises(ValueError, match="php-src"):
        refdata.PhpMitigation.model_validate({**m.model_dump(), "source": "https://example.com/" + m.id})
    with pytest.raises(ValueError, match="introduced"):
        refdata.PhpMitigation.model_validate({**m.model_dump(), "introduced": "bad"})


@pytest.mark.parametrize(("version", "affected"), [
    ("8.3.12", True), ("8.3.36", False), ("8.3.40", False), ("8.5.11", True), ("8.5.12", False),
    ("8.6.0", False),  # released after the fix
    ("8.1.30", None), ("7.4.33", None),  # end of life upstream: a backport by the builder cannot be checked
    (SURY, True),
])  # fmt: skip
def test_upstream_version_decides_for_third_party_builds(version: str, affected: bool | None) -> None:
    assert refdata.php_mitigations().by_cve(CVE).upstream_affected(version) is affected


def test_distribution_without_fix_and_measure_missing(tmp_path: Path, osv) -> None:
    osv(_analysis(fixed=None))
    run = audit(tmp_path, _server())
    no_rule_errors(run)
    (f,) = _php05(run)
    assert f.priority is Priority.P1 and CVE in f.title and f.location.path == POOL
    assert f.fix.snippet == "php_admin_value[session.upload_progress.enabled] = 0"  # 8.3: no fatal_error_backtraces
    assert "session.upload_progress.enabled => On" in f.evidence[0].excerpt
    assert "не выпустил исправление" in f.evidence[-1].excerpt and f.fix.risks and f.verify
    assert any("php-src" in r for r in f.refs)


def test_measure_applied_in_the_pool_is_silent(tmp_path: Path, osv) -> None:
    osv(_analysis(fixed=None))
    run = audit(tmp_path, _server(pool_line="php_admin_flag[session.upload_progress.enabled] = off\n"))
    assert not _php05(run)
    run = audit(tmp_path, _server(upload_progress="Off"))  # php.ini of FPM
    assert not _php05(run)


def test_distribution_fix_goes_into_php01_not_a_second_task(tmp_path: Path, osv) -> None:
    osv(_analysis(fixed="8.3.6-0ubuntu0.24.04.13", in_php01=True))
    run = audit(tmp_path, _server())
    no_rule_errors(run)
    assert not _php05(run)
    (php01,) = [f for f in run.findings if f.rule_id == "PHP-01"]
    stopgap = [s for s in php01.fix.steps if s.startswith("Если обновить сразу нельзя")]
    assert stopgap and "php_admin_value[session.upload_progress.enabled] = 0" in stopgap[0] and CVE in stopgap[0]


def test_updated_or_unaffected_php_is_silent(tmp_path: Path, osv) -> None:
    osv(_analysis(records=False))  # the distribution data has no record for the installed version
    assert not _php05(audit(tmp_path, _server()))
    osv(_analysis(fixed=None))
    assert not _php05(audit(tmp_path, _server(modules=False)))  # session extension not loaded


@pytest.mark.parametrize(("version", "affected"), [
    ("8.3.12", False), ("8.4.28", False), ("8.1.30", False),  # introduced in 8.5.0: older branches are unaffected
    ("8.5.12", True), ("8.5.13", False), ("8.6.0", False),
])  # fmt: skip
def test_introduced_prevents_false_eol_on_older_branches(version: str, affected: bool | None) -> None:
    assert refdata.php_mitigations().by_cve("CVE-2026-129182").upstream_affected(version) is affected


def test_third_party_build_by_upstream_version(tmp_path: Path, osv) -> None:
    osv(vulns.PkgAnalysis(True))
    run_old = audit(tmp_path, _server(version="8.3.12", package=SURY))
    found_old = {f.title.split(":", 1)[0]: f for f in _php05(run_old)}
    assert set(found_old) == {CVE, "CVE-2026-115560", "CVE-2026-126714"}
    assert "сборка sury" in found_old[CVE].evidence[-1].excerpt and "8.3.36" in found_old[CVE].evidence[-1].excerpt
    assert not coverage(run_old, "PHP-05")  # CVE-2026-129182 (8.5 only) must not emit EOL coverage on 8.3
    found_36 = {
        f.title.split(":", 1)[0]
        for f in _php05(audit(tmp_path, _server(version="8.3.36", package=SURY.replace("8.3.12", "8.3.36"))))
    }
    assert found_36 == {"CVE-2026-115560", "CVE-2026-126714"}
    assert not _php05(audit(tmp_path, _server(version="8.3.37", package=SURY.replace("8.3.12", "8.3.37"))))
    run = audit(tmp_path, _server(version="8.1.30", package=SURY.replace("8.3.12", "8.1.30")))
    assert not _php05(run) and any("бэкпорт" in r for r in coverage(run, "PHP-05"))


def test_php85_needs_both_measures(tmp_path: Path, osv) -> None:
    osv(vulns.PkgAnalysis(True))
    pkg = SURY.replace("8.3.12", "8.5.10")
    found = {
        f.title.split(":", 1)[0]: f
        for f in _php05(audit(tmp_path, _server(version="8.5.10", backtraces="On", package=pkg)))
    }
    assert set(found) == {CVE, "CVE-2026-129182", "CVE-2026-115560", "CVE-2026-126714"}
    assert found[CVE].fix.snippet.splitlines() == ["php_admin_value[session.upload_progress.enabled] = 0",
                                                   "php_admin_value[fatal_error_backtraces] = 0"]  # fmt: skip
    assert found["CVE-2026-129182"].fix.snippet == "php_admin_value[fatal_error_backtraces] = 0"
    assert not _php05(
        audit(tmp_path, _server(version="8.5.13", backtraces="On", package=pkg.replace("8.5.10", "8.5.13")))
    )


def test_clean_fixture_has_no_php05(tmp_path: Path) -> None:
    run = audit(tmp_path, load("ubuntu-clean-root"))
    assert "PHP-05" not in ids(run) and not [f for f in tasks(run) if f.rule_id == "PHP-05"]
