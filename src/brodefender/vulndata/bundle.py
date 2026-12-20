"""Vulnerability data for one audit run, and the ``update_data`` refresh.

:func:`load_bundle` loads shared feeds (KEV, EOL, WordPress data) with cache rules;
OSV, EPSS, extended EOL products and BroDefender Threat Feed upstream advisories are queried lazily
by the rules that need them. Each source yields a :class:`~brodefender.models.DataSource` with its
snapshot date, or a «не проверено» coverage item with the reason — never a silent "clean".
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from brodefender.i18n import tr
from brodefender.models import CoverageItem, DataSource
from brodefender.registry import brodefender_home
from brodefender.vulndata import feeds, osv, refdata, upstream, wordpress
from brodefender.vulndata.fetch import DataUnavailable, Fetcher, Loaded, default_fetcher, load

# Which checks lose their data when a source is missing (for the coverage reason).
DEPENDS = {
    "kev": "приоритет «уже эксплуатируется» (P0 по KEV)",
    "eol": "проверки окончания поддержки ОС, СУБД и рантаймов (SRV-05, PHP-02, DB, VER-07)",
    "osv": "уязвимые версии пакетов и зависимостей (SRV-03, PHP-01, WEB-01, VER-02, VER-05, VER-06)",
    "wordpress": "уязвимости WordPress (VER-01)",
    "upstream": "upstream-уязвимости (PHP-01, WEB-01, DB, PNL-02, VER-07, VER-01)",
}
_DEPENDS_EN = {
    "kev": '"actively exploited" priority (P0 via KEV)',
    "eol": "end-of-life checks for OS, DBMS, and runtimes (SRV-05, PHP-02, DB, VER-07)",
    "osv": "vulnerable package and dependency versions (SRV-03, PHP-01, WEB-01, VER-02, VER-05, VER-06)",
    "wordpress": "WordPress vulnerabilities (VER-01)",
    "upstream": "upstream vulnerabilities (PHP-01, WEB-01, DB, PNL-02, VER-07, VER-01)",
}


def _depends(key: str) -> str:
    return tr(DEPENDS[key], _DEPENDS_EN[key])


_EXT_TTL = timedelta(hours=24)


def _source(
    name: str,
    loaded: Loaded,
    as_of: datetime | None = None,
    *,
    required_attribution: bool = False,
) -> DataSource:
    note = loaded.note if loaded.origin == "stale" else None
    label = upstream.source_label(name, required_attribution=required_attribution)
    return DataSource(name=label, as_of=as_of or loaded.fetched_at, note=note)


@dataclass
class VulnBundle:
    fetcher: Fetcher
    kev: feeds.Kev | None = None
    eol: dict[str, feeds.EolProduct] = field(default_factory=dict)
    wp: wordpress.WpIntel | None = None
    _upstream: dict[str, upstream.UpstreamProduct | str] = field(default_factory=dict)
    _bitrix_live: list[refdata.BitrixAdvisory] | None = None
    _ioc_live: list[refdata.Ioc] | None = None
    sources: list[DataSource] = field(default_factory=list)
    coverage: list[CoverageItem] = field(default_factory=list)

    def osv(self) -> osv.OsvClient:
        return osv.OsvClient(self.fetcher)

    def eol_for(self, product: str) -> feeds.EolProduct | None:
        """Return EOL cycles for *product*, loading extended products lazily on demand."""
        if product in self.eol:
            return self.eol[product]
        try:
            got = feeds.eol(product, self.fetcher)
        except DataUnavailable:
            return None
        self.eol[product] = got
        return got

    def upstream_product(self, product: str) -> tuple[upstream.UpstreamProduct | None, str | None]:
        """Lazy per-product BroDefender Threat Feed lookup; records DataSource once on first load."""
        if product in self._upstream:
            cached = self._upstream[product]
            return (cached, None) if isinstance(cached, upstream.UpstreamProduct) else (None, cached)
        try:
            got = upstream.fetch_product(product, self.fetcher)
        except DataUnavailable as e:
            self._upstream[product] = e.reason
            return None, e.reason
        self._upstream[product] = got
        if not any(s.name == upstream.FEED_DISPLAY_NAME for s in self.sources):
            self.sources.append(_source(upstream.FEED_DISPLAY_NAME, got.loaded, got.as_of))
        return got, None

    def bitrix_advisories(self) -> list[refdata.BitrixAdvisory]:
        """Bundled Bitrix advisories merged with optional live BDU FSTEC feed updates."""
        base = {a.id: a for a in refdata.bitrix().advisories}
        if self._bitrix_live is None:
            self._bitrix_live = []
            try:
                got = load(
                    "bitrix",
                    "advisories",
                    lambda: upstream.fetch_feed_json("bitrix-advisories.json", self.fetcher),
                    _EXT_TTL,
                )
                raw = got.data if isinstance(got.data, dict) else {}
                for row in raw.get("advisories") or []:
                    with contextlib.suppress(ValueError):
                        self._bitrix_live.append(refdata.BitrixAdvisory.model_validate(row))
            except DataUnavailable:
                pass
        for a in self._bitrix_live:
            base.setdefault(a.id, a)
        return list(base.values())

    def live_iocs(self) -> list[refdata.Ioc]:
        """Optional live Abuse.ch / Threat Intel IoCs merged on top of bundled ``iocs.yaml``."""
        if self._ioc_live is None:
            self._ioc_live = []
            try:
                got = load(
                    "ioc",
                    "live",
                    lambda: upstream.fetch_feed_json("ioc-live.json", self.fetcher),
                    _EXT_TTL,
                )
                raw = got.data if isinstance(got.data, dict) else {}
                for row in raw.get("iocs") or []:
                    with contextlib.suppress(ValueError):
                        self._ioc_live.append(refdata.Ioc.model_validate(row))
                if self._ioc_live and not any("Abuse.ch" in s.name for s in self.sources):
                    self.sources.append(_source("Abuse.ch IoC Feed (CC0)", got))
            except DataUnavailable:
                pass
        return list(self._ioc_live)

    def unavailable(self, key: str, reason: str) -> None:
        dep = _depends(key)
        self.coverage.append(
            CoverageItem(
                subject=f"data:{key}",
                status="not_checked",
                reason=tr(f"{reason} — не проверено: {dep}", f"{reason} — not checked: {dep}"),
            )
        )


def load_bundle(fetcher: Fetcher | None = None, force: bool = False, wordpress_needed: bool = True) -> VulnBundle:
    f = fetcher or default_fetcher()
    b = VulnBundle(fetcher=f)
    try:
        b.kev = feeds.kev(f, force)
        kev_name = f"CISA KEV {b.kev.catalog_version or ''}".strip()
        if b.kev.extended_count:
            kev_name += f" + VulnCheck KEV (+{b.kev.extended_count})"
        b.sources.append(_source(kev_name, b.kev.loaded, b.kev.as_of))
    except DataUnavailable as e:
        b.unavailable("kev", e.reason)
    missing = []
    for product in feeds.EOL_PRODUCTS:
        try:
            b.eol[product] = feeds.eol(product, f, force)
        except DataUnavailable as e:
            missing.append(f"{product}: {e.reason}")
    if b.eol:
        oldest = min(b.eol.values(), key=lambda p: p.loaded.fetched_at)
        b.sources.append(_source("endoflife.date", oldest.loaded))
    if missing:
        joined = "; ".join(missing)
        b.unavailable(
            "eol",
            tr(f"endoflife.date недоступен для {joined}", f"endoflife.date unavailable for {joined}"),
        )
    if wordpress_needed:
        b.wp = wordpress.wp_intel(f, force)
        for name, got in b.wp.loaded.items():
            req_attr = "Wordfence" in name
            b.sources.append(_source(name, got, required_attribution=req_attr))
        if b.wp.notes:
            b.unavailable("wordpress", "; ".join(b.wp.notes))
    return b


def refresh_osv_cache(fetcher: Fetcher | None = None) -> tuple[int, str | None]:
    """Re-query every package version already in the OSV cache (``update_data``). Returns (count, error)."""
    d = brodefender_home() / "cache" / "osv-query"
    pkgs = []
    for p in sorted(d.glob("*.json")) if d.is_dir() else []:
        try:
            eco, name, version = json.loads(p.read_text(encoding="utf-8"))["key"].split("|", 2)
        except (OSError, ValueError, KeyError):
            continue
        pkgs.append(osv.Package(eco, name, version))
    if not pkgs:
        return 0, None
    client = osv.OsvClient(fetcher or default_fetcher())
    try:
        from brodefender.vulndata.fetch import Cache

        cache = Cache("osv-query")
        for i in range(0, len(pkgs), osv.BATCH):
            for p, ids in client._batch(pkgs[i : i + osv.BATCH]).items():
                cache.put(p.key(), ids)
    except DataUnavailable as e:
        return 0, e.reason
    return len(pkgs), None


def refresh_upstream_cache(fetcher: Fetcher | None = None) -> tuple[int, str | None]:
    """Re-query every upstream product already in the local cache (``update_data``)."""
    d = brodefender_home() / "cache" / "upstream"
    products: list[str] = []
    for p in sorted(d.glob("*.json")) if d.is_dir() else []:
        try:
            key = json.loads(p.read_text(encoding="utf-8"))["key"]
        except (OSError, ValueError, KeyError):
            continue
        if isinstance(key, str) and key:
            products.append(key)
    if not products:
        return 0, None
    f = fetcher or default_fetcher()
    refreshed = 0
    errors: list[str] = []
    for prod in products:
        try:
            upstream.fetch_product(prod, f, force=True)
            refreshed += 1
        except DataUnavailable as e:
            errors.append(f"{prod}: {e.reason}")
    return refreshed, "; ".join(errors) if errors else None


def update_all(fetcher: Fetcher | None = None) -> dict:
    """Force-refresh every source; report per source what was loaded and when."""
    f = fetcher or default_fetcher()
    b = load_bundle(f, force=True)
    n_osv, osv_err = refresh_osv_cache(f)
    n_up, up_err = refresh_upstream_cache(f)
    report = {
        "sources": [
            {"name": s.name, "as_of": s.as_of.isoformat() if s.as_of else None, "note": s.note} for s in b.sources
        ],
        "unavailable": [{"source": c.subject, "reason": c.reason} for c in b.coverage],
        "osv_cached_packages_refreshed": n_osv,
        "upstream_cached_products_refreshed": n_up,
        "reference_files": {k: ("ok" if v is None else v[:300]) for k, v in refdata.validate_all().items()},
    }
    if osv_err:
        report["unavailable"].append({"source": "data:osv", "reason": osv_err})
    if up_err:
        report["unavailable"].append({"source": "data:upstream", "reason": up_err})
    if b.kev:
        report["kev_entries"] = len(b.kev.entries)
    return report
