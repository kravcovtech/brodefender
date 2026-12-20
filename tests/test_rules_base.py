"""Stage 1.3: rule contract and fault-isolating runner."""

from __future__ import annotations

from collections.abc import Iterable

import pytest

from brodefender.models import Area, Confidence, CoverageItem, Evidence, Finding, Fix, Location, Priority
from brodefender.rules import (
    NO_LEGIT_ANALOG,
    AuditContext,
    Rule,
    RuleDefinitionError,
    RuleMeta,
    register,
    run_rules,
)


def meta(**over: object) -> RuleMeta:
    base: dict = {
        "id": "EXT-02",
        "area": Area.EXT,
        "title": "Repository served",
        "priority": Priority.P0,
        "fp_guards": (NO_LEGIT_ANALOG, ".git/HEAD content is never public on purpose"),
        "sources": ("MET 6.1",),
    }
    base.update(over)
    return RuleMeta(**base)


@pytest.mark.parametrize(
    ("over", "msg"),
    [
        ({"fp_guards": ()}, "guards are mandatory"),
        ({"fp_guards": ("  ",)}, "guards are mandatory"),
        ({"fp_guards": (NO_LEGIT_ANALOG,)}, "justification"),
        ({"id": "EXT-2"}, "AREA-NN"),
        ({"area": Area.WEB}, "does not match"),
        ({"sources": ()}, "source"),
    ],
)
def test_rule_contract_rejected(over: dict, msg: str) -> None:
    with pytest.raises(RuleDefinitionError, match=msg):
        meta(**over).validate()


def test_register_rejects_duplicates() -> None:
    @register
    class First(Rule):
        meta = meta(id="EXT-90")

        def evaluate(self, ctx: AuditContext) -> Iterable:
            return []

    class Second(Rule):
        meta = meta(id="EXT-90")

        def evaluate(self, ctx: AuditContext) -> Iterable:
            return []

    with pytest.raises(RuleDefinitionError, match="duplicate"):
        register(Second)


class _Finds(Rule):
    meta = meta(id="EXT-91", needs=frozenset({"http"}))

    def evaluate(self, ctx: AuditContext) -> Iterable:
        yield Finding(
            rule_id="EXT-91",
            area=Area.EXT,
            title="t",
            priority=Priority.P0,
            confidence=Confidence.CONFIRMED,
            location=Location(url="https://x.test/.git/HEAD"),
            evidence=[Evidence(kind="http", source="GET /.git/HEAD", excerpt="ref: refs/heads/main")],
            scenario="s",
            fix=Fix(steps=["deny"]),
            verify="curl",
        )


class _Crashes(Rule):
    meta = meta(id="EXT-92")

    def evaluate(self, ctx: AuditContext) -> Iterable:
        raise RuntimeError("boom with secret=abc")


class _NotApplicable(Rule):
    meta = meta(id="EXT-93")

    def applies(self, ctx: AuditContext) -> bool:
        return False

    def evaluate(self, ctx: AuditContext) -> Iterable:  # pragma: no cover
        raise AssertionError("must not run")


def test_runner_isolates_failures_and_reports_coverage() -> None:
    ctx = AuditContext(project_path=".", available={"http"})
    out = list(run_rules(ctx, [_Finds, _Crashes, _NotApplicable]))
    findings = [o for o in out if isinstance(o, Finding)]
    cov = {o.subject: o for o in out if isinstance(o, CoverageItem)}
    assert len(findings) == 1
    assert cov["EXT-91"].status == "checked"
    assert cov["EXT-92"].status == "not_checked"
    assert "secret" not in (cov["EXT-92"].reason or "")  # exception text never leaks
    assert "EXT-93" not in cov  # not applicable: silent


def test_runner_skips_rules_without_capability() -> None:
    out = list(run_rules(AuditContext(project_path="."), [_Finds]))
    assert out == [CoverageItem(subject="EXT-91", status="not_checked", reason="нет доступа: http")]
