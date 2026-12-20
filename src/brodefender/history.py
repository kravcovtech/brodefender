"""Past runs and accepted risks of a project (spec 7 п. 14, 12, 13 «Изменения»).

* ``.brodefender/accept.yml`` — risks the owner accepted: fingerprint, reason, review date. An active acceptance takes the
  finding out of the report and the ТЗ; once the review date has passed the finding comes back.
* ``.brodefender/reports/<run>/findings.json`` — earlier runs. A finding is «исправлено» only when the newer run actually
  checked that place again: same scope kind, same server, the rule was not in «Охват». Otherwise it is «не
  перепроверено» — never a false «fixed».
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from brodefender.i18n import tr
from brodefender.models import AcceptedRisk, Area, AuditRun, Finding, Suppressed

ACCEPT_FILE = Path(".brodefender") / "accept.yml"
REPORTS = Path(".brodefender") / "reports"
_SERVER_AREAS = {"SRV", "PHP", "WEB", "DB", "PNL", "FS", "IOC", "DET"}  # rules.server.SERVER_AREAS, without the import


# ------------------------------------------------------------------ accepted risks


def accept_path(project: str | Path) -> Path:
    return Path(project) / ACCEPT_FILE


def load_accepted(project: str | Path) -> list[AcceptedRisk]:
    p = accept_path(project)
    if not p.is_file():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    out = []
    for item in data.get("accepted") or []:
        try:
            out.append(AcceptedRisk.model_validate({k: str(v) if v is not None else None for k, v in item.items()}))
        except Exception:  # noqa: S112 — a hand-edited broken line must not stop the audit
            continue
    return out


def is_active(a: AcceptedRisk, today: date | None = None) -> bool:
    try:
        return date.fromisoformat(a.review_date) >= (today or date.today())
    except ValueError:
        return False


def apply_accepted(findings: list[Finding], accepted: list[AcceptedRisk], today: date | None = None):
    """-> (findings left, suppressed as accepted, acceptances that matched a finding of this run)."""
    by_fp = {a.fingerprint: a for a in accepted}
    kept: list[Finding] = []
    dropped: list[Suppressed] = []
    matched: list[AcceptedRisk] = []
    for f in findings:
        a = by_fp.get(f.fingerprint)
        if a is None or f.incident:
            kept.append(f)
            continue
        matched.append(a)
        if is_active(a, today):
            dropped.append(Suppressed(rule_id=f.rule_id, reason="accepted", location=f.location, note=a.reason))
        else:
            kept.append(f)  # review date passed: back in the report and the ТЗ
    return kept, dropped, matched


class AcceptError(ValueError):
    pass


def accept(
    project: str | Path, finding_id: str, reason: str, review_date: str, today: date | None = None
) -> AcceptedRisk:
    """Record an acceptance for a finding of the latest run. ``finding_id`` = id (BDF-…) or fingerprint."""
    today = today or date.today()
    reason = reason.strip()
    if len(reason) < 5:
        raise AcceptError(
            tr(
                "Укажите причину, по которой риск принимается (хотя бы одно предложение).",
                "Provide a reason for accepting the risk (at least one sentence).",
            )
        )
    try:
        review = date.fromisoformat(review_date.strip())
    except ValueError as e:
        raise AcceptError(
            tr("Дата пересмотра — в формате ГГГГ-ММ-ДД.", "Review date must be in YYYY-MM-DD format.")
        ) from e
    if review <= today:
        raise AcceptError(tr("Дата пересмотра должна быть в будущем.", "Review date must be in the future."))
    latest = latest_run(project)
    if latest is None:
        raise AcceptError(
            tr(
                "Проверок этого проекта ещё нет: сначала запустите audit.",
                "No audit runs exist for this project yet: run audit first.",
            )
        )
    run = load_run(latest)
    key = finding_id.strip()
    found = [f for f in run.findings if key in (f.id, f.fingerprint)]
    if not found:
        raise AcceptError(
            tr(
                f"Находки {key} нет в последней проверке {run.run_id}.",
                f"Finding {key} was not found in the latest run {run.run_id}.",
            )
        )
    f = found[0]
    if f.incident:
        raise AcceptError(
            tr(
                "Признак взлома нельзя принять как риск: это инцидент, его нужно разобрать.",
                "A sign of compromise cannot be accepted as a risk: it is a security incident and must be investigated.",
            )
        )
    rec = AcceptedRisk(fingerprint=f.fingerprint, reason=reason, review_date=review.isoformat(),
                       accepted_at=today.isoformat(), rule_id=f.rule_id, title=f.title)  # fmt: skip
    items = [a for a in load_accepted(project) if a.fingerprint != f.fingerprint] + [rec]
    p = accept_path(project)
    p.parent.mkdir(parents=True, exist_ok=True)
    head = tr(
        "# Принятые риски (brodefender accept_risk). Находка уходит из ТЗ до даты пересмотра.\n",
        "# Accepted risks (brodefender accept_risk). Finding is excluded from the remediation plan until the review date.\n",
    )
    body = yaml.safe_dump({"accepted": [a.model_dump(exclude_none=True) for a in items]}, allow_unicode=True,
                          sort_keys=False)  # fmt: skip
    p.write_text(head + body, encoding="utf-8", newline="\n")
    return rec


# ------------------------------------------------------------------ past runs


def run_dirs(project: str | Path) -> list[Path]:
    """Run folders with a findings.json, oldest first (by the start time recorded in the run)."""
    base = Path(project) / REPORTS
    if not base.is_dir():
        return []
    dirs = [d for d in base.iterdir() if (d / "findings.json").is_file()]

    def started(d: Path) -> str:
        m = re.search(r'"started_at":\s*"([^"]+)"', (d / "findings.json").read_text(encoding="utf-8")[:4000])
        return m.group(1) if m else d.name

    return sorted(dirs, key=lambda d: (started(d), d.name))


def latest_run(project: str | Path) -> Path | None:
    dirs = run_dirs(project)
    return dirs[-1] if dirs else None


def load_run(run_dir: Path) -> AuditRun:
    data = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
    for f in data.get("findings", []):
        f.pop("id", None)
        f.pop("fingerprint", None)  # computed fields: rebuilt from rule and location
    return AuditRun.model_validate(data)


def find_run(project: str | Path, run_id: str) -> Path | None:
    return next((d for d in run_dirs(project) if d.name == run_id), None)


@dataclass
class Changes:
    old_run: str
    fixed: list[Finding] = field(default_factory=list)
    new: list[Finding] = field(default_factory=list)
    remaining: list[Finding] = field(default_factory=list)
    not_rechecked: list[Finding] = field(default_factory=list)
    accepted: list[Finding] = field(default_factory=list)  # present before, accepted by the owner since

    def counts(self) -> dict[str, int]:
        return {k: len(getattr(self, k)) for k in ("fixed", "new", "remaining", "not_rechecked", "accepted")}


def _kind(f: Finding) -> str:
    return "server" if f.area.value in _SERVER_AREAS else "external" if f.area is Area.EXT else "code"


def rechecked(new: AuditRun, old: AuditRun, f: Finding) -> bool:
    """Did ``new`` look at the place of ``f`` again? Only then can its absence mean «fixed»."""
    kind = _kind(f)
    if new.scope not in ("all", kind):
        return False
    skipped = {c.subject for c in new.coverage if c.status == "not_checked"}
    if f.rule_id in skipped or (kind in ("server", "external") and kind in skipped):
        return False
    if kind != "code":
        old_host = old.target.host if old.target else None
        new_host = new.target.host if new.target else None
        if old_host != new_host:
            return False
    return True


def compare(old: AuditRun, new: AuditRun) -> Changes:
    old_fp = {f.fingerprint: f for f in old.findings}
    new_fp = {f.fingerprint: f for f in new.findings}
    accepted_now = {s.location.model_dump_json() + s.rule_id for s in new.suppressed if s.reason == "accepted"}
    ch = Changes(old_run=old.run_id)
    for fp, f in new_fp.items():
        (ch.remaining if fp in old_fp else ch.new).append(f)
    for fp, f in old_fp.items():
        if fp in new_fp:
            continue
        if f.location.model_dump_json() + f.rule_id in accepted_now:
            ch.accepted.append(f)
        elif rechecked(new, old, f):
            ch.fixed.append(f)
        else:
            ch.not_rechecked.append(f)
    return ch


def previous_changes(project: str | Path, new: AuditRun) -> Changes | None:
    """Changes against the latest run already on disk (call before the new run is written)."""
    last = latest_run(project)
    if last is None:
        return None
    try:
        old = load_run(last)
    except Exception:  # an unreadable old run: report as the first one
        return None
    return compare(old, new)
