"""Rule base class, registry and a fault-isolating runner (spec section 7, catalog header).

Every rule declares its false-positive guards. A rule whose confirmed fact has no
legitimate analog (e.g. ``.git/HEAD`` served publicly) says so explicitly with
:data:`NO_LEGIT_ANALOG` plus a justification — an empty guard list is rejected.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, ClassVar

from brodefender.i18n import Lang, tr
from brodefender.models import Area, CoverageItem, Finding, Priority, Suppressed

NO_LEGIT_ANALOG = "no legitimate analog"
_ID_RE = re.compile(r"^(SRV|PHP|WEB|DB|PNL|FS|VER|CODE|EXT|DET|IOC)-\d{2}$")

Outcome = Finding | Suppressed | CoverageItem


class RuleDefinitionError(ValueError):
    """A rule violates the catalog contract and cannot be registered."""


@dataclass(frozen=True)
class RuleMeta:
    id: str
    area: Area
    title: str
    priority: Priority
    fp_guards: tuple[str, ...]
    sources: tuple[str, ...] = ()
    needs: frozenset[str] = field(default_factory=frozenset)  # e.g. {"ssh", "http", "code", "feeds"}

    def validate(self) -> None:
        if not _ID_RE.match(self.id):
            raise RuleDefinitionError(f"{self.id}: id must look like AREA-NN")
        if self.id.split("-")[0] != self.area.value:
            raise RuleDefinitionError(f"{self.id}: area {self.area} does not match id prefix")
        guards = [g.strip() for g in self.fp_guards if g.strip()]
        if not guards:
            raise RuleDefinitionError(f"{self.id}: false-positive guards are mandatory (spec 7 p.9)")
        if NO_LEGIT_ANALOG in guards and len(guards) < 2:
            raise RuleDefinitionError(f"{self.id}: '{NO_LEGIT_ANALOG}' needs a justification line")
        if not self.sources:
            raise RuleDefinitionError(f"{self.id}: at least one source (catalog reference) is required")


@dataclass
class AuditContext:
    """Facts collected for one run. Collectors fill ``facts``; rules only read it."""

    project_path: str
    scope: str = "all"
    available: set[str] = field(default_factory=set)  # capabilities reached: "ssh", "http", "code", ...
    facts: dict[str, Any] = field(default_factory=dict)
    lang: Lang = "ru"


class Rule(ABC):
    meta: ClassVar[RuleMeta]

    def applies(self, ctx: AuditContext) -> bool:
        """False when the checked component is absent: the rule stays silent, no coverage entry."""
        return True

    @abstractmethod
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        """Yield findings, suppressed candidates and coverage notes."""


_REGISTRY: dict[str, type[Rule]] = {}


def register(cls: type[Rule]) -> type[Rule]:
    """Class decorator: validate the rule contract and add it to the registry."""
    meta = getattr(cls, "meta", None)
    if not isinstance(meta, RuleMeta):
        raise RuleDefinitionError(f"{cls.__name__}: missing RuleMeta")
    meta.validate()
    if meta.id in _REGISTRY and _REGISTRY[meta.id] is not cls:
        raise RuleDefinitionError(f"{meta.id}: duplicate rule id")
    _REGISTRY[meta.id] = cls
    return cls


def registered() -> dict[str, type[Rule]]:
    return dict(sorted(_REGISTRY.items()))


def run_rules(ctx: AuditContext, rules: Iterable[type[Rule]]) -> Iterator[Outcome]:
    """Run rules in isolation. Missing capabilities and crashes become coverage, never findings."""
    for cls in rules:
        rule = cls()
        missing = sorted(rule.meta.needs - ctx.available)
        if missing:
            yield CoverageItem(
                subject=rule.meta.id,
                status="not_checked",
                reason=tr(f"нет доступа: {', '.join(missing)}", f"missing access: {', '.join(missing)}"),
            )
            continue
        try:
            if not rule.applies(ctx):
                continue
            produced = list(rule.evaluate(ctx))
        except Exception as exc:  # one broken rule must not break the audit
            yield CoverageItem(
                subject=rule.meta.id,
                status="not_checked",
                reason=tr(f"ошибка правила: {type(exc).__name__}", f"rule error: {type(exc).__name__}"),
            )
            continue
        yield from produced
        if not any(isinstance(o, CoverageItem) for o in produced):
            yield CoverageItem(subject=rule.meta.id, status="checked")
