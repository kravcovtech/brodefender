"""WordPress core, plugins and themes (plan task 3.3, spec 10, decision В-1).

* Wordfence Intelligence v3 *scanner* feed (needs a free API key: ``brodefender-mcp set-secret wordfence``)
  — core, plugins and themes by slug and version range.
* Without the key: core only, from the official ``api.wordpress.org/core/stable-check`` (a version
  marked ``insecure`` has security releases after it); plugins and themes go to «Охват».

The feed is reduced to a compact index before caching: it is large, and only slug, type,
ranges, fixes, CVE and CVSS are needed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from brodefender import secrets
from brodefender.i18n import tr
from brodefender.vulndata.fetch import DataUnavailable, Fetcher, Loaded, default_fetcher, load
from brodefender.vulndata.versions import generic_compare

WORDFENCE_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner"
STABLE_CHECK_URL = "https://api.wordpress.org/core/stable-check/1.0/"
TTL = timedelta(hours=24)


@dataclass(frozen=True)
class Range:
    from_version: str
    from_inclusive: bool
    to_version: str
    to_inclusive: bool

    def contains(self, v: str) -> bool:
        if self.from_version not in ("*", ""):
            c = generic_compare(v, self.from_version)
            if c < 0 or (c == 0 and not self.from_inclusive):
                return False
        if self.to_version not in ("*", ""):
            c = generic_compare(v, self.to_version)
            if c > 0 or (c == 0 and not self.to_inclusive):
                return False
        return True


@dataclass(frozen=True)
class WpVuln:
    id: str
    title: str
    kind: str  # core | plugin | theme
    slug: str
    ranges: tuple[Range, ...]
    patched_versions: tuple[str, ...]
    cves: tuple[str, ...]
    cvss: float | None
    url: str

    def fixed_for(self, version: str) -> str | None:
        above = [p for p in self.patched_versions if generic_compare(p, version) > 0]
        return min(above, key=_cmp_key) if above else None


def _cmp_key(v: str):
    from functools import cmp_to_key

    return cmp_to_key(generic_compare)(v)


def index_feed(feed: dict[str, Any]) -> dict[str, list[dict]]:
    """Wordfence v3 feed (object keyed by UUID) → {"plugin:slug": [compact records]}."""
    out: dict[str, list[dict]] = {}
    for vid, rec in feed.items():
        if not isinstance(rec, dict) or rec.get("informational"):
            continue
        cve = rec.get("cve")
        cvss = (rec.get("cvss") or {}).get("score")
        for sw in rec.get("software", []):
            ranges = [
                [r.get("from_version", "*"), bool(r.get("from_inclusive")), r.get("to_version", "*"),
                 bool(r.get("to_inclusive"))]
                for r in (sw.get("affected_versions") or {}).values()
            ]  # fmt: skip
            out.setdefault(f"{sw.get('type')}:{sw.get('slug')}", []).append(
                {
                    "id": rec.get("id", vid),
                    "title": rec.get("title", ""),
                    "ranges": ranges,
                    "patched": list(sw.get("patched_versions") or []),
                    "cves": [cve] if cve else [],
                    "cvss": cvss,
                    "url": (
                        rec.get("references") or [f"https://www.wordfence.com/threat-intel/vulnerabilities/id/{vid}"]
                    )[0],
                }
            )
    return out


@dataclass
class WpIntel:
    index: dict[str, list[dict]] | None  # None: no Wordfence data (no key / unavailable)
    stable: dict[str, str] | None  # core version -> latest|outdated|insecure
    loaded: dict[str, Loaded] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def match(self, kind: str, slug: str, version: str) -> list[WpVuln]:
        if self.index is None:
            return []
        hits = []
        for r in self.index.get(f"{kind}:{slug}", []):
            ranges = tuple(Range(a, b, c, d) for a, b, c, d in r["ranges"])
            if any(rg.contains(version) for rg in ranges):
                hits.append(
                    WpVuln(r["id"], r["title"], kind, slug, ranges, tuple(r["patched"]), tuple(r["cves"]),
                           r["cvss"], r["url"])
                )  # fmt: skip
        return hits

    def core_status(self, version: str) -> str | None:
        """'insecure' | 'outdated' | 'latest' from api.wordpress.org, or None when unknown."""
        return (self.stable or {}).get(version)


def wp_intel(fetcher: Fetcher | None = None, force: bool = False) -> WpIntel:
    f = fetcher or default_fetcher()
    intel = WpIntel(index=None, stable=None)
    try:
        got = load("wp-stable", "stable-check", lambda: f.get_json(STABLE_CHECK_URL), TTL, force)
        intel.stable, intel.loaded["wordpress.org stable-check"] = got.data, got
    except DataUnavailable as e:
        intel.notes.append(
            tr(
                f"api.wordpress.org: {e.reason} — ядро WordPress не проверено",
                f"api.wordpress.org: {e.reason} — WordPress core not checked",
            )
        )
    key = secrets.get_secret("wordfence")
    if key is None:
        # Try centralized BroDefender Threat Feed WordPress index (preserves mandatory Wordfence attribution).
        try:
            from brodefender.vulndata.upstream import fetch_feed_json

            got = load("wordfence", "central-index", lambda: fetch_feed_json("wordpress-index.json", f), TTL, force)
            raw = got.data if isinstance(got.data, dict) else {}
            idx = raw.get("index") if isinstance(raw.get("index"), dict) else raw
            if idx:
                intel.index = idx
                intel.loaded["Wordfence Intelligence (Copyright Defiant Inc., via BroDefender Threat Feed)"] = got
                return intel
        except DataUnavailable:
            pass
        intel.notes.append(
            tr(
                "Wordfence Intelligence: ключ API не задан (brodefender set-secret wordfence) и централизованный "
                "индекс недоступен — плагины и темы WordPress не проверены, ядро — по api.wordpress.org",
                "Wordfence Intelligence: API key not set (brodefender set-secret wordfence) and centralized "
                "index unavailable — WordPress plugins and themes not checked, core checked via api.wordpress.org",
            )
        )
        return intel

    def fetch() -> dict:
        feed = f.get_json(WORDFENCE_URL, headers={"Authorization": f"Bearer {key.get_secret_value()}"})
        return index_feed(feed)

    try:
        got = load("wordfence", "scanner-index", fetch, TTL, force)
        intel.index, intel.loaded["Wordfence Intelligence (Copyright Defiant Inc.)"] = got.data, got
    except DataUnavailable as e:
        intel.notes.append(
            tr(
                f"Wordfence Intelligence: {e.reason} — плагины и темы WordPress не проверены",
                f"Wordfence Intelligence: {e.reason} — WordPress plugins and themes not checked",
            )
        )
    return intel
