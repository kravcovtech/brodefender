"""Audit orchestration: build the context, run rules, write the reports."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from brodefender import __version__, significance
from brodefender.collector import Collected
from brodefender.history import Changes, apply_accepted, load_accepted, previous_changes
from brodefender.i18n import tr, use_lang
from brodefender.masking import Masker
from brodefender.models import Area, AuditRun, CoverageItem, Finding, Priority, Suppressed, Target, new_run_id
from brodefender.registry import TargetRecord
from brodefender.reports import tz_findings, write_run
from brodefender.rules import AuditContext, Rule, det, ioc, registered, run_rules  # noqa: F401 — importing registers the rules
from brodefender.rules.app import app_coverage
from brodefender.rules.ext import merged_coverage
from brodefender.rules.server import SERVER_AREAS, extra_coverage
from brodefender.web.site import External


def _select(rules: list[type[Rule]], scope: str, server_ready: bool) -> list[type[Rule]]:
    """Rules for the requested scope. Server rules run only when the server state was collected."""
    out = []
    for r in rules:
        is_server = r.meta.area in SERVER_AREAS
        is_ext = r.meta.area is Area.EXT
        kind = "server" if is_server else "external" if is_ext else "code"
        if scope != "all" and kind != scope:
            continue
        if is_server and not server_ready:
            continue
        out.append(r)
    return out


@dataclass(frozen=True)
class AuditResult:
    run: AuditRun
    report_dir: Path
    changes: Changes | None = None

    def summary(self) -> dict:
        tasks = tz_findings(self.run)
        return {
            "run_id": self.run.run_id,
            "report_dir": str(self.report_dir),
            "files": ["report.md", "tz.md", "findings.json"],
            "counts": {p.value: sum(1 for f in tasks if f.priority is p) for p in Priority},
            "incident": any(f.incident for f in self.run.findings),
            "not_checked": sum(1 for c in self.run.coverage if c.status == "not_checked"),
            "accepted": len(self.run.accepted),
            "changes": self.changes.counts() if self.changes else None,
        }


def run_audit(
    project_path: Path,
    scope: str = "all",
    masker: Masker | None = None,
    target: TargetRecord | None = None,
    target_notes: list[str] | None = None,
    connection: CoverageItem | None = None,
    privilege: str | None = None,
    server_coverage: list[CoverageItem] | None = None,
    facts: dict | None = None,
    sources: list | None = None,
    data_coverage: list[CoverageItem] | None = None,
    lang: str | None = None,
) -> AuditResult:
    with use_lang(lang) as effective_lang:
        return _run_audit_impl(
            project_path,
            scope=scope,
            masker=masker,
            target=target,
            target_notes=target_notes,
            connection=connection,
            privilege=privilege,
            server_coverage=server_coverage,
            facts=facts,
            sources=sources,
            data_coverage=data_coverage,
            lang=effective_lang,
        )


def _run_audit_impl(
    project_path: Path,
    scope: str = "all",
    masker: Masker | None = None,
    target: TargetRecord | None = None,
    target_notes: list[str] | None = None,
    connection: CoverageItem | None = None,
    privilege: str | None = None,
    server_coverage: list[CoverageItem] | None = None,
    facts: dict | None = None,
    sources: list | None = None,
    data_coverage: list[CoverageItem] | None = None,
    lang: str = "ru",
) -> AuditResult:
    masker = masker or Masker()
    started = datetime.now(UTC)
    ctx = AuditContext(project_path=str(project_path), scope=scope, facts=dict(facts or {}), lang=lang)  # type: ignore[arg-type]
    if target is not None:
        ctx.facts.setdefault("target", target)
    ctx.facts["_masker"] = masker  # rules register every secret value they find (spec 4, 14)
    server_ready = isinstance(ctx.facts.get("server"), Collected)
    if server_ready:
        ctx.available.add("server")
    external = ctx.facts.get("external")
    if isinstance(external, External):
        ctx.available.add("http")

    findings: list[Finding] = []
    suppressed: list[Suppressed] = []
    coverage: list[CoverageItem] = []
    rules = _select(list(registered().values()), scope, server_ready)
    for outcome in run_rules(ctx, rules):
        if isinstance(outcome, Finding):
            findings.append(outcome)
        elif isinstance(outcome, Suppressed):
            suppressed.append(outcome)
        else:
            coverage.append(outcome)

    if scope in ("all", "external"):
        if isinstance(external, External):
            coverage += external.coverage()
        else:
            why = ctx.facts.get("external_note") or tr(
                "внешние проверки не выполнялись", "external checks were not run"
            )
            coverage.append(CoverageItem(subject="external", status="not_checked", reason=why))
    if scope in ("all", "server"):
        if server_ready:
            coverage += extra_coverage(ctx)
        else:
            where = (
                tr(
                    f"цель {target.describe()}: данные не собраны",
                    f"target {target.describe()}: server data not collected",
                )
                if target
                else tr(
                    "сервер не найден в файлах проекта и в реестре", "server not found in project files or registry"
                )
            )
            areas = ", ".join(sorted(a.value for a in SERVER_AREAS))
            coverage.append(
                CoverageItem(
                    subject="server",
                    status="not_checked",
                    reason=tr(f"{where} — правила {areas} не выполнялись", f"{where} — {areas} rules were skipped"),
                )
            )
    if scope in ("all", "code"):
        coverage += app_coverage(ctx)
    if scope in ("all", "server", "external"):
        coverage += merged_coverage(ctx, server_ready)
    if connection is not None:
        coverage.append(connection)
    coverage += server_coverage or []
    coverage += data_coverage or []
    coverage += [CoverageItem(subject="server:access", status="not_checked", reason=n) for n in target_notes or []]

    findings, trivia = significance.apply(findings)  # spec 8: «never in the report»
    findings, taken, matched = apply_accepted(findings, load_accepted(project_path))  # spec 7 п. 14
    suppressed += trivia + taken

    run = AuditRun(
        tool_version=__version__,
        run_id=new_run_id(started.astimezone()),
        started_at=started,
        finished_at=datetime.now(UTC),
        project_path=str(project_path),
        scope=scope,  # type: ignore[arg-type]
        target=Target(
            name=target.name,
            host=target.ssh.host,
            environment=target.env,
            domains=target.domains,
            privilege=privilege or "none",  # type: ignore[arg-type]
        )
        if target
        else None,
        sources=list(sources or []),
        coverage=coverage,
        findings=findings,
        suppressed=suppressed,
        accepted=matched,
    )
    changes = previous_changes(project_path, run)
    return AuditResult(run=run, report_dir=write_run(run, masker, changes, lang=lang), changes=changes)
