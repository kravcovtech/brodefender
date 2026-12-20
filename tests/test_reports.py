"""Stage 1.5: report.md, tz.md, findings.json layout and safety."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest

from brodefender.engine import run_audit
from brodefender.masking import Masker, SecretLeakError
from brodefender.models import (
    Area,
    AuditRun,
    Confidence,
    CoverageItem,
    Evidence,
    Finding,
    Fix,
    Location,
    Priority,
    Suppressed,
    Target,
)
from brodefender.reports import write_run

SCHEMA = json.loads((Path(__file__).parents[1] / "docs/findings.schema.json").read_text(encoding="utf-8"))


def task(rule: str, prio: Priority, path: str, excerpt: str = "x") -> Finding:
    return Finding(
        rule_id=rule,
        area=Area(rule.split("-")[0]),
        title=f"title {rule}",
        priority=prio,
        confidence=Confidence.CONFIRMED,
        location=Location(host="srv1", path=path),
        evidence=[Evidence(kind="config", source="nginx -T", excerpt=excerpt)],
        scenario=f"scenario {rule}",
        fix=Fix(steps=["step one", "step two"], snippet="deny all;", risks="reload nginx"),
        verify="curl -I https://site.test/x",
        refs=["SPEC 17.1"],
    )


def incident(conf: Confidence) -> Finding:
    return Finding(
        rule_id="IOC-03",
        area=Area.IOC,
        title="Webshell signature",
        priority=Priority.P0,
        confidence=conf,
        location=Location(host="srv1", path="/var/www/uploads/a.php"),
        evidence=[Evidence(kind="file", source="/var/www/uploads/a.php", excerpt="eval(base64_decode(...")],
        scenario="Remote code execution as www-data",
        incident=True,
    )


def make_run(project: Path, findings: list[Finding]) -> AuditRun:
    return AuditRun(
        tool_version="0.1.0",
        run_id="2026-11-05_1600",
        started_at=datetime(2026, 11, 5, 16, 0, tzinfo=UTC),
        project_path=str(project),
        scope="all",
        target=Target(name="site", host="srv1", privilege="root"),
        findings=findings,
        coverage=[
            CoverageItem(subject="SRV-01", status="checked"),
            CoverageItem(subject="DET-07", status="not_checked", reason="нет root"),
        ],
        suppressed=[Suppressed(rule_id="EXT-09", reason="trivia", location=Location(url="https://site.test"))],
    )


def test_files_written_and_sections_present(tmp_path: Path) -> None:
    run = make_run(
        tmp_path,
        [
            task("WEB-03", Priority.P1, "/etc/nginx/sites/site.conf"),
            task("EXT-01", Priority.P0, "/.env"),
            task("DET-01", Priority.P2, "/etc/nginx/nginx.conf"),
            incident(Confidence.LIKELY),
        ],
    )
    out = write_run(run, Masker())
    assert out == tmp_path / ".brodefender" / "reports" / "2026-11-05_1600"
    report = (out / "report.md").read_text(encoding="utf-8")
    tz = (out / "tz.md").read_text(encoding="utf-8")
    doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    jsonschema.validate(doc, SCHEMA)

    order = [report.index(s) for s in ("## Сводка", "## Признаки взлома", "## Находки", "## Изменения", "## Охват")]
    assert order == sorted(order)
    assert "P0 — 1, P1 — 1, P2 — 1" in report
    assert "требует ручной проверки" in report
    assert "| DET-07 | нет root |" in report
    assert "Отсечено как незначимое: 1." in report

    # tz: P0 before P1 before P2, no incident task, every task has steps/verify/risks
    assert tz.index("EXT-01") < tz.index("WEB-03") < tz.index("DET-01")
    assert "IOC-03" not in tz.split("Сначала инцидент")[1].split("##", 1)[-1]
    assert tz.count("**Как проверить:**") == 3
    assert tz.count("**Риски и откат:**") == 3
    assert "Сначала инцидент" in tz


def test_masking_applied_and_leak_blocked(tmp_path: Path) -> None:
    m = Masker()
    m.add_secret("very-secret-db-password", "db_password")
    run = make_run(
        tmp_path,
        [task("CODE-03", Priority.P1, "/sftp.json", excerpt='"password": "very-secret-db-password"')],
    )
    out = write_run(run, m)
    for name in ("report.md", "tz.md", "findings.json"):
        assert "very-secret-db-password" not in (out / name).read_text(encoding="utf-8")

    with pytest.raises(SecretLeakError):
        m.assert_clean("very-secret-db-password", "x")


def test_second_run_same_minute_gets_new_folder(tmp_path: Path) -> None:
    a = write_run(make_run(tmp_path, []), Masker())
    b = write_run(make_run(tmp_path, []), Masker())
    assert a != b and b.name.endswith("-2")


def test_guard_dir_hidden_from_git(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    write_run(make_run(tmp_path, []), Masker())
    status = subprocess.run(
        ["git", "-C", str(tmp_path), "status", "--porcelain"], capture_output=True, text=True, check=True
    )
    assert ".brodefender" not in status.stdout
    assert ".brodefender/" in (tmp_path / ".git/info/exclude").read_text(encoding="utf-8")


def test_empty_project_audit_reports_coverage(tmp_path: Path) -> None:
    result = run_audit(tmp_path)
    s = result.summary()
    assert s["counts"] == {"P0": 0, "P1": 0, "P2": 0}
    assert s["not_checked"] >= 3
    report = (result.report_dir / "report.md").read_text(encoding="utf-8")
    assert "Подтверждённых проблем не найдено." in report
    assert (
        "правила DB, DET, FS, IOC, PHP, PNL, SRV, WEB не выполнялись" in report
    )  # honest coverage, never a silent "clean"
