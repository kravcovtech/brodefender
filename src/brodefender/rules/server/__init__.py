"""Server rules (stage 4): SRV, PHP, WEB, DB, PNL, FS. Importing this package registers them."""

from brodefender.i18n import tr
from brodefender.models import CoverageItem
from brodefender.rules.server import db, fs, php, pnl, srv, web  # noqa: F401 — importing registers the rules
from brodefender.rules.server.facts import SERVER_AREAS, server_facts

DEFERRED: dict[str, str] = {**srv.DEFERRED, **php.DEFERRED, **web.DEFERRED, **fs.DEFERRED}
DEFERRED_EN: dict[str, str] = {**srv.DEFERRED_EN, **php.DEFERRED_EN, **web.DEFERRED_EN, **fs.DEFERRED_EN}


def extra_coverage(ctx) -> list[CoverageItem]:
    """Coverage that belongs to the server as a whole: deferred catalog rules, unconfirmed panels, data notes."""
    sf = server_facts(ctx)
    if sf is None:
        return []
    items = [
        CoverageItem(subject=k, status="not_checked", reason=tr(v, DEFERRED_EN.get(k, v)))
        for k, v in sorted(DEFERRED.items())
    ]
    items += [CoverageItem(subject="PNL", status="not_checked", reason=h) for h in pnl.unconfirmed_hints(sf)]
    a = getattr(sf, "_pkg_analysis", None)
    if a is not None:
        items += [CoverageItem(subject="data:osv", status="checked", reason=n) for n in a.notes]
        items += [
            CoverageItem(subject=tr(f"пакет {name}", f"package {name}"), status="not_checked", reason=why)
            for name, why in a.not_checked
        ]
    return items


__all__ = ["DEFERRED", "SERVER_AREAS", "extra_coverage", "server_facts"]
