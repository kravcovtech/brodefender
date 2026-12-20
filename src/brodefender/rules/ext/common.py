"""Shared helpers of the EXT rules: the external view, outcomes, paths the server says exist."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

from brodefender.i18n import tr
from brodefender.masking import Masker
from brodefender.models import Area, Confidence, CoverageItem, Evidence, Finding, Fix, Location, Priority, Suppressed
from brodefender.rules.base import AuditContext, Rule, RuleMeta
from brodefender.rules.server.facts import server_facts
from brodefender.rules.server.fs import SECRET_FILES
from brodefender.web.client import Resp
from brodefender.web.site import External, Site

HTTP = frozenset({"http"})


def external(ctx: AuditContext) -> External | None:
    e = ctx.facts.get("external")
    return e if isinstance(e, External) else None


def masker(ctx: AuditContext) -> Masker:
    m = ctx.facts.get("_masker")
    if not isinstance(m, Masker):
        m = Masker()
        ctx.facts["_masker"] = m
    return m


class ExtRule(Rule):
    """Base of EXT rules: runs with the external view; ``check`` gets it."""

    def evaluate(self, ctx: AuditContext):
        ext = external(ctx)
        if ext is None:
            return
        yield from self.check(ctx, ext)

    def check(self, ctx: AuditContext, ext: External):  # pragma: no cover — abstract
        raise NotImplementedError


def http_ev(r: Resp, excerpt: str = "") -> Evidence:
    return Evidence(kind="http", source=f"{r.method} {r.url} → {r.status}", excerpt=excerpt[:1500])


def finding(meta: RuleMeta, site: Site | None, *, title: str, url: str, evidence: list[Evidence], scenario: str,
            fix: list[str], verify: str, priority: Priority | None = None, snippet: str | None = None,
            risks: str, component: str | None = None, refs: list[str] | None = None,
            domain: str | None = None) -> Finding:  # fmt: skip
    return Finding(
        rule_id=meta.id,
        area=Area.EXT if meta.area is Area.EXT else meta.area,
        title=title,
        priority=priority or meta.priority,
        confidence=Confidence.CONFIRMED,
        location=Location(domain=domain or (site.domain if site else None), url=url, component=component),
        evidence=evidence,
        scenario=scenario,
        fix=Fix(steps=fix, snippet=snippet, risks=risks),
        verify=verify,
        refs=list(refs or meta.sources),
    )


def suppressed(meta: RuleMeta, site: Site | None, url: str, reason: str, note: str) -> Suppressed:
    return Suppressed(rule_id=meta.id, reason=reason,  # type: ignore[arg-type]
                      location=Location(domain=site.domain if site else None, url=url), note=note)  # fmt: skip


def not_checked(meta: RuleMeta, reason: str) -> CoverageItem:
    return CoverageItem(subject=meta.id, status="not_checked", reason=reason)


def served(site: Site, r: Resp, path: str, statuses: tuple[int, ...] = (200,)) -> bool:
    """The path really answered with content: expected status and not the site's soft-404 page."""
    return r.status in statuses and bool(r.body) and not site.soft404(r, path)


# ------------------------------------------------------------------ paths known from the server


@dataclass
class ServerPaths:
    """URIs of files the server listing found inside the site's document roots, with their server paths."""

    env: list[tuple[str, str]] = field(default_factory=list)
    vcs: list[tuple[str, str]] = field(default_factory=list)  # URI of the VCS directory, e.g. /old/.git/
    dumps: list[tuple[str, str]] = field(default_factory=list)
    diag: list[tuple[str, str]] = field(default_factory=list)
    upload_dirs: list[tuple[str, str]] = field(default_factory=list)

    def all(self) -> list[tuple[str, str]]:
        return self.env + self.vcs + self.dumps + self.diag + self.upload_dirs


def server_paths(ctx: AuditContext) -> ServerPaths:
    cached = ctx.facts.get("_ext_server_paths")
    if isinstance(cached, ServerPaths):
        return cached
    out = ServerPaths()
    ctx.facts["_ext_server_paths"] = out
    sf = server_facts(ctx)
    if sf is None or not sf.web_root:
        return out
    docroots = sorted({r for _s, r in sf.site_servers()}, key=len, reverse=True)
    root = sf.web_root

    def uri(rel: str) -> tuple[str, str] | None:
        path = posixpath.normpath(f"{root}/{rel.removeprefix('./')}")
        for d in docroots:
            if path.startswith(d.rstrip("/") + "/"):
                return path[len(d.rstrip("/")) :], path
        return None

    def add(bucket: list[tuple[str, str]], rel: str, suffix: str = "") -> None:
        got = uri(rel)
        if got and (got[0] + suffix, got[1]) not in bucket:
            bucket.append((got[0] + suffix, got[1]))

    for kind, _mode, _owner, _size, rel in sf.tree:
        if kind == "f" and SECRET_FILES.search(rel) and posixpath.basename(rel).startswith(".env"):
            add(out.env, rel)
    for rel in sf.text("webroot_vcs").splitlines():
        if rel.strip():
            add(out.vcs, rel.strip(), "/")
    for row in sf.text("webroot_dumps").splitlines():
        if row.strip():
            add(out.dumps, row.split("\t")[0])
    for rel in sf.text("webroot_diag").splitlines():
        if rel.strip():
            add(out.diag, rel.strip())
    for rel in sf.text("webroot_dirs").splitlines():
        if rel.strip():
            add(out.upload_dirs, rel.strip(), "/")
    return out


def server_note(ctx: AuditContext, path: str) -> str:
    """Evidence suffix naming the server file behind a probed URI."""
    for uri, server_path in server_paths(ctx).all():
        if uri == path:
            return tr(f"; на сервере: {server_path}", f"; on server: {server_path}")
    return ""


def merge(base: tuple[str, ...], extra: list[tuple[str, str]], cap: int = 30) -> list[str]:
    seen: list[str] = []
    for p in [*base, *(u for u, _s in extra)]:
        if p not in seen:
            seen.append(p)
    return seen[: len(base) + cap]


__all__ = [
    "HTTP",
    "ExtRule",
    "ServerPaths",
    "external",
    "finding",
    "http_ev",
    "masker",
    "merge",
    "not_checked",
    "served",
    "server_note",
    "server_paths",
    "suppressed",
]
