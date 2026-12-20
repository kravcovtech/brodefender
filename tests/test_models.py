"""Stage 1.2: finding model, stable fingerprint, findings.json schema."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from brodefender.models import (
    Area,
    AuditRun,
    Confidence,
    Evidence,
    Finding,
    Fix,
    Location,
    Priority,
    json_schema,
)

SCHEMA_FILE = Path(__file__).parents[1] / "docs" / "findings.schema.json"


def make_finding(**over: object) -> Finding:
    base: dict = {
        "rule_id": "EXT-01",
        "area": Area.EXT,
        "title": ".env is served over HTTP",
        "priority": Priority.P0,
        "confidence": Confidence.CONFIRMED,
        "location": Location(url="https://example.test/.env", domain="example.test"),
        "evidence": [Evidence(kind="http", source="GET /.env", excerpt="APP_KEY=base…")],
        "scenario": "Anyone can read database credentials and APP_KEY.",
        "fix": Fix(steps=["Deny dotfiles in nginx"], snippet="location ~ /\\.(?!well-known/) { deny all; }"),
        "verify": "curl -s -o /dev/null -w '%{http_code}' https://example.test/.env  # → 403/404",
    }
    base.update(over)
    return Finding(**base)


def make_run(findings: list[Finding]) -> AuditRun:
    return AuditRun(
        tool_version="0.1.0",
        run_id="2026-11-05_1530",
        started_at=datetime(2026, 11, 5, 15, 30, tzinfo=UTC),
        project_path="C:/projects/site",
        scope="all",
        findings=findings,
    )


def test_fingerprint_stable_and_ignores_evidence() -> None:
    a = make_finding()
    b = make_finding(evidence=[Evidence(kind="http", source="GET /.env", excerpt="other")], title="x")
    assert a.fingerprint == b.fingerprint
    assert a.id == b.id
    assert a.id.startswith("BDF-EXT-01-")


def test_fingerprint_changes_with_location_and_rule() -> None:
    a = make_finding()
    assert a.fingerprint != make_finding(location=Location(url="https://other.test/.env")).fingerprint
    assert a.fingerprint != make_finding(rule_id="EXT-02").fingerprint


def test_finding_requires_evidence() -> None:
    with pytest.raises(ValidationError):
        make_finding(evidence=[])


def test_rule_id_format_enforced() -> None:
    with pytest.raises(ValidationError):
        make_finding(rule_id="XSS-1")


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"confidence": Confidence.UNVERIFIED}, "unverified"),
        ({"confidence": Confidence.LIKELY}, "likely"),
        ({"fix": None}, "fix"),
        ({"verify": None}, "fix"),
        ({"incident": True}, "incident"),
    ],
)
def test_confidence_policy(over: dict, why: str) -> None:
    with pytest.raises(ValidationError, match=why):
        make_finding(**over)


def test_ioc_incident_may_be_likely_without_fix() -> None:
    f = make_finding(
        rule_id="IOC-03",
        area=Area.IOC,
        confidence=Confidence.LIKELY,
        incident=True,
        fix=None,
        verify=None,
        location=Location(host="srv1", path="/var/www/uploads/x.php"),
    )
    assert f.incident


def test_run_serializes_and_validates_against_committed_schema() -> None:
    run = make_run([make_finding()])
    doc = json.loads(run.model_dump_json())
    assert doc["findings"][0]["fingerprint"] == run.findings[0].fingerprint
    schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)


def test_committed_schema_is_up_to_date() -> None:
    committed = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    assert committed == json_schema(), "run: uv run python -m brodefender.schema_dump"
