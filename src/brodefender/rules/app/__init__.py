"""Application rules (stage 5): VER, CODE. Importing this package registers them."""

from brodefender.i18n import tr
from brodefender.models import CoverageItem
from brodefender.rules.app import ci, code, deps, docker, framework, nextjs, ver  # noqa: F401 — importing registers the rules
from brodefender.rules.app.view import APP_AREAS, app_view, local_note


def app_coverage(ctx) -> list[CoverageItem]:
    """Where application facts came from, and data notes of the application rules."""
    v = ctx.facts.get("_app_view")
    if v is None:
        return []
    items = []
    if v.local:
        why = f" — {v.why_local}" if v.why_local else ""
        items.append(CoverageItem(subject="app:files", status="checked", reason=f"{local_note()}: {v.base}{why}"))
    elif v.origin == "server":
        items.append(
            CoverageItem(
                subject="app:files",
                status="checked",
                reason=tr(f"файлы на сервере: {v.base}", f"files on server: {v.base}"),
            )
        )
        if v.cms_error:
            items.append(CoverageItem(subject="VER-01", status="not_checked", reason=f"VER-01…VER-03: {v.cms_error}"))
        if v.state is not None:
            items += [CoverageItem(subject="app:db", status="not_checked", reason=n) for n in v.state.notes]
    items += [CoverageItem(subject="data:epss", status="checked", reason=n) for n in v.cache.get("notes", [])]
    d = v.cache.get("deps")
    if d is not None:
        items += [CoverageItem(subject="data:osv", status="checked", reason=n) for n in d.notes]
        skipped = sum(ld.lock.skipped for ld in d.locks)
        if skipped:
            items.append(
                CoverageItem(
                    subject="VER-05",
                    status="not_checked",
                    reason=tr(
                        f"{skipped} зависимостей без версии релиза (git, путь, ветка, не закреплены) — не сверялись",
                        f"{skipped} dependencies without a release version (git, path, branch, unpinned) — skipped",
                    ),
                )
            )
    return items


__all__ = ["APP_AREAS", "app_coverage", "app_view"]
