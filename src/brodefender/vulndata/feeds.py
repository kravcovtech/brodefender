"""CISA KEV, FIRST EPSS and endoflife.date (plan task 3.2, spec section 10).

* KEV — the whole catalogue, refreshed when older than 24 h; "already exploited" → P0.
* EPSS — per CVE, only for CVEs actually found, cached 24 h.
* EOL — release cycles of OS, PHP, Node.js, Python and nginx, cached 7 days.

Each loader returns the data with its snapshot date; the report prints that date per source.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

from brodefender.i18n import tr
from brodefender.vulndata.fetch import Cache, DataUnavailable, Fetcher, Loaded, default_fetcher, load

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EOL_URL = "https://endoflife.date/api/v1/products/{product}/"
KEV_TTL = timedelta(hours=24)
EPSS_TTL = timedelta(hours=24)
EOL_TTL = timedelta(days=7)
EOL_PRODUCTS = ("ubuntu", "debian", "almalinux", "rocky-linux", "rhel", "php", "nodejs", "python", "nginx")
EOL_EXTENDED = (
    "alpine",
    "centos",
    "oracle-linux",
    "amazon-linux",
    "apache",
    "mysql",
    "mariadb",
    "postgresql",
    "redis",
    "mongodb",
    "wordpress",
    "drupal",
    "joomla",
    "laravel",
    "symfony",
    "django",
    "nextjs",
)
ALL_EOL_PRODUCTS = EOL_PRODUCTS + EOL_EXTENDED


# ------------------------------------------------------------------ KEV


@dataclass
class Kev:
    entries: dict[str, dict]  # CVE -> KEV record
    catalog_version: str | None
    released: datetime | None
    loaded: Loaded
    extended_count: int = 0  # additional CVEs merged from VulnCheck KEV / BroDefender Threat Feed

    def get(self, cve: str) -> dict | None:
        return self.entries.get(cve.upper())

    @property
    def as_of(self) -> datetime | None:
        return self.released or self.loaded.fetched_at


def kev(fetcher: Fetcher | None = None, force: bool = False) -> Kev:
    f = fetcher or default_fetcher()
    got = load("kev", "catalog", lambda: f.get_json(KEV_URL), KEV_TTL, force)
    data = got.data or {}
    released = data.get("dateReleased")
    entries = {v["cveID"].upper(): v for v in data.get("vulnerabilities", []) if v.get("cveID")}
    extra = 0
    try:
        from brodefender.vulndata.upstream import fetch_feed_json

        ext_got = load("kev", "extended", lambda: fetch_feed_json("kev-extended.json", f), KEV_TTL, force)
        ext_data = ext_got.data if isinstance(ext_got.data, dict) else {}
        for rec in ext_data.get("vulnerabilities") or []:
            cid = str(rec.get("cveID") or rec.get("cve") or "").upper()
            if cid and cid not in entries:
                entries[cid] = rec
                extra += 1
    except DataUnavailable:
        pass
    return Kev(
        entries=entries,
        catalog_version=data.get("catalogVersion"),
        released=datetime.fromisoformat(released.replace("Z", "+00:00")) if released else None,
        loaded=got,
        extended_count=extra,
    )


# ------------------------------------------------------------------ EPSS


@dataclass(frozen=True)
class Epss:
    cve: str
    score: float
    percentile: float
    date: str


def epss(cves: list[str], fetcher: Fetcher | None = None) -> tuple[dict[str, Epss], list[str]]:
    """Scores for the given CVEs; CVEs EPSS does not know are simply absent. Returns (scores, notes)."""
    f = fetcher or default_fetcher()
    cache = Cache("epss")
    out: dict[str, Epss] = {}
    notes: list[str] = []
    todo = []
    now = datetime.now(UTC)
    for c in sorted({c.upper() for c in cves}):
        hit = cache.get(c)
        if hit and now - hit[1] < EPSS_TTL:
            if hit[0]:
                out[c] = Epss(**hit[0])
        else:
            todo.append(c)
    for i in range(0, len(todo), 100):
        chunk = todo[i : i + 100]
        try:
            data = f.get_json(EPSS_URL, params={"cve": ",".join(chunk)})
        except DataUnavailable as e:
            for c in chunk:
                hit = cache.get(c)
                if hit and hit[0]:
                    out[c] = Epss(**hit[0])
            notes.append(
                tr(
                    f"EPSS: {e.reason}; для части CVE оценка не получена",
                    f"EPSS: {e.reason}; scores could not be retrieved for some CVEs",
                )
            )
            continue
        seen = set()
        for row in data.get("data", []):
            e = Epss(row["cve"].upper(), float(row["epss"]), float(row["percentile"]), row.get("date", ""))
            out[e.cve] = e
            seen.add(e.cve)
            cache.put(e.cve, e.__dict__)
        for c in set(chunk) - seen:
            cache.put(c, None)  # EPSS has no score for it: remember, do not ask again for 24 h
    return out, notes


# ------------------------------------------------------------------ EOL


@dataclass(frozen=True)
class Cycle:
    product: str
    name: str
    is_eol: bool
    eol_from: date | None
    latest: str | None
    is_lts: bool
    extended_until: date | None  # e.g. Ubuntu ESM


def _d(s: str | None) -> date | None:
    try:
        return date.fromisoformat(s) if s else None
    except ValueError:
        return None


@dataclass
class EolProduct:
    product: str
    cycles: list[Cycle]
    loaded: Loaded

    def cycle_for(self, version: str) -> Cycle | None:
        """The release cycle a version belongs to: the longest cycle name that prefixes it on a dot boundary."""
        v = version.strip().lstrip("v")
        best: Cycle | None = None
        for c in self.cycles:
            if (v == c.name or v.startswith(c.name + ".")) and (best is None or len(c.name) > len(best.name)):
                best = c
        return best


def eol(product: str, fetcher: Fetcher | None = None, force: bool = False) -> EolProduct:
    f = fetcher or default_fetcher()
    got = load("eol", product, lambda: f.get_json(EOL_URL.format(product=product)), EOL_TTL, force)
    cycles = []
    for r in (got.data or {}).get("result", {}).get("releases", []):
        latest = r.get("latest") or {}
        cycles.append(
            Cycle(
                product=product,
                name=str(r.get("name")),
                is_eol=bool(r.get("isEol")),
                eol_from=_d(r.get("eolFrom")),
                latest=latest.get("name") if isinstance(latest, dict) else latest,
                is_lts=bool(r.get("isLts")),
                extended_until=_d(r.get("eoesFrom")),
            )
        )
    return EolProduct(product, cycles, got)
