"""External rules (stage 6): EXT. Importing this package registers them.

Catalog rules of other areas whose finding is "served to the outside" are confirmed here, once, by the
EXT rule with the server path in the evidence (no second finding for the same URL):
FS-02 → EXT-01, FS-04 → EXT-02, FS-05 → EXT-04/EXT-07, WEB-04 → EXT-01…03, WEB-08 → EXT-04, PNL-03 → EXT-07,
CODE-05 → EXT-06.
"""

from brodefender.i18n import tr
from brodefender.models import CoverageItem
from brodefender.rules.ext import files, transport  # noqa: F401 — importing registers the rules
from brodefender.rules.ext.common import external

MERGED = {
    "FS-02": "EXT-01: .env из document root (пути с сервера добавлены к проверке снаружи)",
    "FS-04": "EXT-02: каталоги VCS из document root (пути с сервера добавлены к проверке снаружи)",
    "FS-05": "EXT-04 и EXT-07: диагностические скрипты и Adminer из document root (пути с сервера добавлены)",
    "WEB-04": "EXT-01…EXT-03: отдача служебных файлов подтверждается снаружи",
    "WEB-08": "EXT-04: status-страницы подтверждаются снаружи",
}

_MERGED_EN = {
    "FS-02": "EXT-01: .env inside document root (server paths added to external probes)",
    "FS-04": "EXT-02: VCS directories inside document root (server paths added to external probes)",
    "FS-05": "EXT-04 and EXT-07: diagnostic scripts and Adminer inside document root (server paths added)",
    "WEB-04": "EXT-01…EXT-03: serving of service files is confirmed externally",
    "WEB-08": "EXT-04: status pages are confirmed externally",
}


def merged_coverage(ctx, server_ready: bool) -> list[CoverageItem]:
    """Coverage lines for server rules that are confirmed by EXT rules."""
    if not server_ready:
        return []
    ran = external(ctx) is not None
    return [
        CoverageItem(
            subject=k,
            status="checked" if ran else "not_checked",
            reason=(
                tr(f"объединено с {v}", f"merged with {_MERGED_EN[k]}")
                if ran
                else tr(f"нужна внешняя проверка — {v}", f"external check required — {_MERGED_EN[k]}")
            ),
        )
        for k, v in sorted(MERGED.items())
    ]


__all__ = ["MERGED", "merged_coverage"]
