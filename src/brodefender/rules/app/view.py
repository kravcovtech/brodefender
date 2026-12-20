"""What application rules (VER, CODE) read: server files first, the local copy otherwise (spec С7 п. 11).

:func:`app_view` is built once per run and cached in ``ctx.facts["_app_view"]``. ``origin`` says where
the facts came from; findings made from the local copy carry «по локальной копии» in their evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from brodefender.apps import cms
from brodefender.collector import Collected
from brodefender.dbclient import CmsState
from brodefender.i18n import tr
from brodefender.models import Area, Confidence, CoverageItem, Evidence, Finding, Fix, Location, Priority, Suppressed
from brodefender.rules.base import AuditContext, RuleMeta

LOCAL_NOTE = "по локальной копии"


def local_note() -> str:
    return tr(LOCAL_NOTE, "from local copy")


READ_LIMIT = 16 * 1024 * 1024
LOCAL_DEPTH = 4
# Not deployed code: dependencies, build output, test fixtures.
LOCAL_SKIP = frozenset({".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".brodefender", "dist", "build",
                        ".next", "fixtures", "__fixtures__", "testdata", "tests", "test"})  # fmt: skip


@dataclass
class AppView:
    origin: str  # "server" | "local" | "none"
    base: str  # absolute web root on the server, or the local project folder
    host: str | None = None
    inventory: cms.Inventory = field(default_factory=cms.Inventory)
    state: CmsState | None = None
    bundle: object | None = None  # brodefender.vulndata.bundle.VulnBundle
    why_local: str | None = None  # why the server files were not used
    cache: dict = field(default_factory=dict)
    collected: Collected | None = None
    cms_error: str | None = None  # the server's CMS section was not read

    def files(self) -> list[str]:
        """All relative file paths (up to LOCAL_DEPTH, skipping LOCAL_SKIP)."""
        cached = self.cache.get("_files")
        if cached is not None:
            return cached
        if self.origin == "server" and self.collected is not None:
            prefix = self.base.rstrip("/") + "/"
            out = sorted(p[len(prefix) :] for p in self.collected.files if p.startswith(prefix))
            self.cache["_files"] = out
            return out
        if self.origin != "local":
            self.cache["_files"] = []
            return []
        root = Path(self.base)
        out: list[str] = []
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                entries = sorted(d.iterdir())
            except OSError:
                continue
            for e in entries:
                if e.is_dir() and not e.is_symlink():
                    if depth < LOCAL_DEPTH and e.name not in LOCAL_SKIP:
                        stack.append((e, depth + 1))
                elif e.is_file():
                    out.append(e.relative_to(root).as_posix())
        out.sort()
        self.cache["_files"] = out
        return out

    def find(self, names: tuple[str, ...]) -> list[str]:
        """Relative paths of files with these basenames: fetched from the server, or found in the local copy."""
        if self.origin == "server" and self.collected is not None:
            prefix = self.base.rstrip("/") + "/"
            return sorted(p[len(prefix):] for p in self.collected.files
                          if p.startswith(prefix) and p.rsplit("/", 1)[-1] in names)  # fmt: skip
        if self.origin != "local":
            return []
        root = Path(self.base)
        out: list[str] = []
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                entries = sorted(d.iterdir())
            except OSError:
                continue
            for e in entries:
                if e.is_dir() and not e.is_symlink():
                    if depth < LOCAL_DEPTH and e.name not in LOCAL_SKIP:
                        stack.append((e, depth + 1))
                elif e.name in names and e.is_file():
                    out.append(e.relative_to(root).as_posix())
        return sorted(out)

    def read(self, rel: str, limit: int = READ_LIMIT) -> str | None:
        """Text of a file; None when missing, unreadable or cut by the collector's limit."""
        if self.origin == "server" and self.collected is not None:
            f = self.collected.files.get(self.path(rel))
            return f.data.decode("utf-8", "replace") if f and not f.truncated else None
        if self.origin != "local":
            return None
        p = Path(self.base) / rel
        try:
            if p.stat().st_size > limit:
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def installed(self, folder: str) -> dict[str, set[str]] | None:
        """Server only: package directories under ``<folder>/vendor`` and ``<folder>/node_modules``."""
        if self.origin != "server" or self.collected is None:
            return None
        sec = self.collected.sections.get("installed_deps")
        if sec is None or sec.status not in ("ok", "truncated"):
            return None
        listing = self.cache.get("_installed")
        if listing is None:
            listing, cur = {}, None
            for line in sec.text.splitlines():
                if line.startswith("@@dir "):
                    cur = listing.setdefault(line[6:].strip("/"), set())
                elif cur is not None and line.strip():
                    cur.add(line.strip())
            self.cache["_installed"] = listing
        prefix = f"{folder}/" if folder else ""
        return {kind: listing[f"{prefix}{kind}"] for kind in ("vendor", "node_modules") if f"{prefix}{kind}" in listing}

    @property
    def local(self) -> bool:
        return self.origin == "local"

    def path(self, rel: str) -> str:
        rel = rel.strip("/")
        if self.origin == "server":
            return f"{self.base.rstrip('/')}/{rel}" if rel else self.base
        return rel or "."

    def source(self, rel: str) -> str:
        """Evidence source: the path, marked when it is the local copy."""
        return f"{self.path(rel)} ({local_note()})" if self.local else self.path(rel)


def _server_inventory(c: Collected) -> tuple[bool, cms.Inventory, str | None]:
    """(server files usable, CMS inventory, problem). Usable = the web root was read on the server."""
    tree = c.sections.get("webroot_tree")
    if not c.web_root or tree is None or tree.status not in ("ok", "truncated"):
        return (
            False,
            cms.Inventory(),
            tr("каталог сайта на сервере не прочитан", "site directory on the server was not read"),
        )
    sec = c.sections.get("cms_components")
    if sec is None or sec.status not in ("ok", "truncated"):
        status = sec.status if sec else tr("нет секции", "missing section")
        return (
            True,
            cms.Inventory(),
            tr(
                f"файлы CMS на сервере не прочитаны ({status})",
                f"CMS files on the server were not read ({status})",
            ),
        )
    return True, cms.parse(sec.text), None


def app_view(ctx: AuditContext) -> AppView:
    got = ctx.facts.get("_app_view")
    if isinstance(got, AppView):
        return got
    bundle = ctx.facts.get("vulndata")
    c = ctx.facts.get("server")
    why = None
    view: AppView | None = None
    if isinstance(c, Collected):
        usable, inv, why = _server_inventory(c)
        if usable:
            from brodefender.rules.server.facts import server_facts

            sf = server_facts(ctx)
            state = ctx.facts.get("cms_state")
            view = AppView("server", c.web_root or "", sf.host_label if sf else None, inv,
                           state if isinstance(state, CmsState) else None, bundle, collected=c,
                           cms_error=why)  # fmt: skip
    if view is None:
        root = Path(ctx.project_path)
        if root.is_dir():
            view = AppView("local", str(root), None, cms.parse(cms.local_text(root)), None, bundle, why_local=why)
        else:
            view = AppView("none", "", None, cms.Inventory(), None, bundle, why_local=why)
    ctx.facts["_app_view"] = view
    return view


# ------------------------------------------------------------------ outcome helpers


def finding(meta: RuleMeta, v: AppView, *, title: str, evidence: list[Evidence], scenario: str, fix: list[str],
            verify: str, priority: Priority | None = None, path: str | None = None, component: str | None = None,
            snippet: str | None = None, risks: str, refs: list[str] | None = None) -> Finding:  # fmt: skip
    return Finding(
        rule_id=meta.id,
        area=meta.area,
        title=title,
        priority=priority or meta.priority,
        confidence=Confidence.CONFIRMED,
        location=Location(host=v.host, path=v.path(path) if path is not None else None, component=component),
        evidence=evidence,
        scenario=scenario,
        fix=Fix(steps=fix, snippet=snippet, risks=risks),
        verify=verify,
        refs=list(refs or meta.sources),
    )


def suppressed(meta: RuleMeta, v: AppView, reason: str, note: str, path: str | None = None,
               component: str | None = None) -> Suppressed:  # fmt: skip
    return Suppressed(rule_id=meta.id, reason=reason,  # type: ignore[arg-type]
                      location=Location(host=v.host, path=v.path(path) if path is not None else None,
                                        component=component), note=note)  # fmt: skip


def not_checked(meta: RuleMeta, reason: str) -> CoverageItem:
    return CoverageItem(subject=meta.id, status="not_checked", reason=reason)


def file_ev(v: AppView, rel: str, excerpt: str) -> Evidence:
    return Evidence(kind="file", source=v.source(rel), excerpt=excerpt[:1500])


def feed_ev(source: str, excerpt: str) -> Evidence:
    return Evidence(kind="feed", source=source, excerpt=excerpt[:1500])


APP_AREAS = frozenset({Area.VER, Area.CODE})
