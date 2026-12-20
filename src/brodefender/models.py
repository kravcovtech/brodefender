"""Data model of an audit run: findings, coverage, data sources.

The JSON form of :class:`AuditRun` is ``findings.json``; its schema is committed as
``docs/spec/findings.schema.json`` and must match :func:`json_schema` (spec section 13).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

SCHEMA_VERSION = "1.0"


class Priority(StrEnum):
    """Spec section 8. There is no cosmetic level by design."""

    P0 = "P0"  # today
    P1 = "P1"  # this week
    P2 = "P2"  # this month


class Confidence(StrEnum):
    """Spec section 7. Only ``confirmed`` goes to the remediation spec (tz.md)."""

    CONFIRMED = "confirmed"
    LIKELY = "likely"  # allowed only for IOC findings, marked "needs manual check"
    UNVERIFIED = "unverified"  # never a finding; goes to coverage instead


class Area(StrEnum):
    """Rule areas of the checks catalog."""

    SRV = "SRV"
    PHP = "PHP"
    WEB = "WEB"
    DB = "DB"
    PNL = "PNL"
    FS = "FS"
    VER = "VER"
    CODE = "CODE"
    EXT = "EXT"
    DET = "DET"
    IOC = "IOC"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


READINESS_IDS = frozenset({"SRV-09", "WEB-06"})  # catalog: P2 "в разделе «Готовность»"


def is_readiness(f: Finding) -> bool:
    """Detection-readiness findings: the DET area plus SRV-09 and WEB-06 — a separate block of the report."""
    return f.area is Area.DET or f.rule_id in READINESS_IDS


class Location(_Model):
    """Where the problem is. Only identity fields; used for the fingerprint."""

    host: str | None = None
    path: str | None = None
    line: int | None = None
    url: str | None = None
    domain: str | None = None
    component: str | None = Field(default=None, description="Package, plugin, module or service name")

    def identity(self) -> dict[str, str | int]:
        return {k: v for k, v in self.model_dump().items() if v is not None}


class Evidence(_Model):
    """Observed fact behind a finding. ``excerpt`` is always masked before it gets here."""

    kind: Literal["command", "file", "http", "config", "feed", "derived"]
    source: str = Field(description="Command, file path, URL or feed name the fact came from")
    excerpt: str = Field(default="", description="Masked excerpt of the observed output")


class Fix(_Model):
    steps: list[str] = Field(min_length=1)
    snippet: str | None = Field(default=None, description="Config fragment or command to apply")
    risks: str | None = Field(default=None, description="Risks of the change and how to roll back")


class Finding(_Model):
    rule_id: str = Field(pattern=r"^(SRV|PHP|WEB|DB|PNL|FS|VER|CODE|EXT|DET|IOC)-\d{2}$")
    area: Area
    title: str
    priority: Priority
    confidence: Confidence
    location: Location
    evidence: list[Evidence] = Field(min_length=1)
    scenario: str = Field(description="Realistic attack scenario and damage (spec section 8)")
    fix: Fix | None = Field(default=None, description="Remediation; None for IOC incidents")
    verify: str | None = Field(default=None, description="How to check that the fix worked")
    refs: list[str] = Field(default_factory=list, description="Advisories, docs, catalog sources")
    incident: bool = Field(default=False, description="IOC finding: incident, not a task")

    @model_validator(mode="after")
    def _confidence_policy(self) -> Finding:
        """Spec section 7: unverified is never a finding; likely only for IOC; tasks need a fix."""
        if self.confidence is Confidence.UNVERIFIED:
            raise ValueError("unverified facts go to coverage, not to findings")
        if self.confidence is Confidence.LIKELY and self.area is not Area.IOC:
            raise ValueError("'likely' is allowed only for IOC findings")
        if self.incident != (self.area is Area.IOC):
            raise ValueError("incident=True exactly for IOC findings")
        if not self.incident and (self.fix is None or not self.verify):
            raise ValueError("non-incident findings need fix and verify")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        """Stable across runs: depends only on the rule and the location identity."""
        key = json.dumps({"rule": self.rule_id, "loc": self.location.identity()}, sort_keys=True)
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        return f"BDF-{self.rule_id}-{self.fingerprint[:6]}"


class CoverageItem(_Model):
    """What was or was not checked, and why (spec section 13, 'Охват')."""

    subject: str = Field(description="Rule id, area or node, e.g. 'SRV-01' or 'server:sshd'")
    status: Literal["checked", "not_checked", "not_applicable"]
    reason: str | None = None


class DataSource(_Model):
    name: str
    as_of: datetime | None = Field(default=None, description="Snapshot date of the data")
    note: str | None = None


class Suppressed(_Model):
    """Dropped as trivia or by a false-positive guard; kept only for rule debugging."""

    rule_id: str
    reason: Literal["trivia", "fp_guard", "accepted", "below_threshold"]
    location: Location
    note: str | None = None


class AcceptedRisk(_Model):
    fingerprint: str
    reason: str
    review_date: str
    accepted_at: str | None = None
    rule_id: str | None = None
    title: str | None = Field(default=None, description="Finding title at acceptance time, for the report line")


class Target(_Model):
    name: str
    host: str | None = None
    environment: Literal["prod", "staging"] = "prod"
    domains: list[str] = Field(default_factory=list)
    privilege: Literal["root", "sudo", "user", "none"] = "none"


class AuditRun(_Model):
    schema_version: Literal["1.0"] = SCHEMA_VERSION
    tool_version: str
    run_id: str = Field(description="Folder name under .brodefender/reports, YYYY-MM-DD_HHMM")
    started_at: datetime
    finished_at: datetime | None = None
    project_path: str
    scope: Literal["all", "code", "server", "external"]
    target: Target | None = None
    sources: list[DataSource] = Field(default_factory=list)
    coverage: list[CoverageItem] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    suppressed: list[Suppressed] = Field(default_factory=list)
    accepted: list[AcceptedRisk] = Field(default_factory=list)


def new_run_id(now: datetime | None = None) -> str:
    return (now or datetime.now(UTC).astimezone()).strftime("%Y-%m-%d_%H%M")


def json_schema() -> dict:
    """JSON Schema of findings.json (serialization mode, so computed fields are included)."""
    schema = AuditRun.model_json_schema(mode="serialization")
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = "https://brodefender.dev/schemas/findings.schema.json"
    return schema
