"""Shared helpers of the IOC rules: incident findings, web users, the "something was found" flag for SRV-08."""

from __future__ import annotations

from brodefender.i18n import tr
from brodefender.models import Area, Confidence, Evidence, Finding, Location
from brodefender.rules.base import AuditContext, RuleMeta
from brodefender.rules.server.facts import ServerFacts

WEB_ACCOUNTS = frozenset({"www-data", "nginx", "apache", "httpd", "nobody", "bitrix", "wwwrun", "http"})
IOC_FLAG = "_ioc_found"


def web_users(sf: ServerFacts) -> set[str]:
    """Accounts the web processes run as: known service names and FPM pool users, minus the SSH login user."""
    users = set(WEB_ACCOUNTS) | {p.user for p in sf.pools if p.user}
    ssh_user = getattr(getattr(sf.target, "ssh", None), "user", None)
    users.discard(ssh_user or "")
    users.discard("root")
    return users


def service_accounts(sf: ServerFacts) -> set[str]:
    """Accounts that must never have SSH keys: service names, and pool users without a login shell.

    A pool user with a shell is the hosting "site user" model (ISPmanager, the owner's deploy user): its keys
    are the owner's and cannot be told apart from foreign ones."""
    login = {u.name for u in sf.users if u.can_login}
    users = set(WEB_ACCOUNTS) | {p.user for p in sf.pools if p.user and p.user not in login}
    ssh_user = getattr(getattr(sf.target, "ssh", None), "user", None)
    users.discard(ssh_user or "")
    users.discard("root")
    return users


def incident(meta: RuleMeta, sf: ServerFacts, ctx: AuditContext | None, *, title: str, evidence: list[Evidence],
             scenario: str, likely: bool = False, path: str | None = None, component: str | None = None) -> Finding:  # fmt: skip
    """An IOC finding: no fix task, a response order in the report (spec С11). ``likely`` = needs manual check."""
    if ctx is not None:
        ctx.facts[IOC_FLAG] = True
    return Finding(
        rule_id=meta.id,
        area=Area.IOC,
        title=title + (tr(" — требует ручной проверки", " — requires manual verification") if likely else ""),
        priority=meta.priority,
        confidence=Confidence.LIKELY if likely else Confidence.CONFIRMED,
        location=Location(host=sf.host_label, path=path, component=component),
        evidence=evidence,
        scenario=scenario,
        refs=list(meta.sources),
        incident=True,
    )


def ev(source: str, excerpt: str, kind: str = "command") -> Evidence:
    return Evidence(kind=kind, source=source, excerpt=excerpt[:1500])  # type: ignore[arg-type]
