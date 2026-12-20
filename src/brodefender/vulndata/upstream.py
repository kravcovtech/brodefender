"""Upstream advisories client for BroDefender Threat Feed.

Covers components without a distribution backport tracker in OSV:
* third-party PHP, nginx, Apache, Caddy, HAProxy, Traefik, OpenLiteSpeed, OpenSSH builds;
* databases and caches from vendor repos (PostgreSQL, MySQL, MariaDB, Redis, Valkey, MongoDB, Memcached);
* hosting panels & tools (phpMyAdmin, Adminer, Roundcube, Plesk, cPanel, Webmin, CyberPanel, Hestia, aaPanel);
* non-distribution Node.js and Python runtimes;
* CMS cores (WordPress, Drupal, Joomla, Magento, PrestaShop, OpenCart, MODX).

Distribution packages (Debian, Ubuntu, AlmaLinux, Rocky, Alpine, RHEL) are never queried here —
their backports are checked against distribution advisories.

Feed base URL defaults to the BroDefender Threat Feed static release and can be overridden via
``BRODEFENDER_FEED_URL`` (supports ``https://...`` or ``file://...`` mirrors). Responses are cached
for 24 h through :func:`brodefender.vulndata.fetch.load` (honours ``BRODEFENDER_OFFLINE=1`` and stale fallback).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cmp_to_key
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from brodefender.i18n import tr
from brodefender.models import Priority
from brodefender.vulndata import feeds
from brodefender.vulndata.fetch import DataUnavailable, Fetcher, Loaded, default_fetcher, load
from brodefender.vulndata.versions import Cmp, generic_compare, pep440_compare, semver_compare

DEFAULT_FEED_URL = "https://github.com/kravcovtech/brodefender/releases/download/feeds-latest"
FEED_DISPLAY_NAME = "BroDefender Threat Feed"
TTL = timedelta(hours=24)

PRODUCTS: tuple[str, ...] = (
    # Runtimes & Web servers / proxies
    "php",
    "nginx",
    "apache-httpd",
    "caddy",
    "haproxy",
    "traefik",
    "openlitespeed",
    "nodejs",
    "python",
    "openssh",
    # Databases & caches
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "valkey",
    "mongodb",
    "memcached",
    # Hosting panels & web tools
    "phpmyadmin",
    "adminer",
    "roundcube",
    "plesk",
    "cpanel",
    "webmin",
    "cyberpanel",
    "directadmin",
    "hestiacp",
    "aapanel",
    # CMS cores
    "wordpress",
    "drupal",
    "joomla",
    "magento",
    "prestashop",
    "opencart",
    "modx",
)

SCORE_THRESHOLD = 7.0
CRITICAL_THRESHOLD = 9.0
EPSS_THRESHOLD = 0.1

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_VER_RE = re.compile(r"^\d+(?:\.\d+)+(?:[a-zA-Z0-9._~+-]*)$")
_UPSTREAM_RE = re.compile(r"^(?:\d+:)?v?(\d+(?:\.\d+)+(?:(?:a|b|rc|alpha|beta)\d*)?)", re.I)
_HYPHEN_RANGE_RE = re.compile(r"^(\d[\w.+~]*)\s*-\s*(\d[\w.+~]*)$")
_CLAUSE_RE = re.compile(r"^(<=|>=|<|>|==|=)\s*(\S+)$")


def feed_base_url() -> str:
    raw = os.environ.get("BRODEFENDER_FEED_URL", "").strip().rstrip("/")
    return raw or DEFAULT_FEED_URL


def source_mode() -> str:
    raw = os.environ.get("BRODEFENDER_SOURCE_MODE", "standard").strip().lower()
    return "minimal" if raw == "minimal" else "standard"


def source_label(standard_name: str, *, required_attribution: bool = False) -> str:
    """Return display label respecting ``BRODEFENDER_SOURCE_MODE`` and mandatory legal attribution."""
    if required_attribution or source_mode() == "standard":
        return standard_name
    return FEED_DISPLAY_NAME


def _read_local_feed(url: str) -> Any:
    parsed = urlparse(url)
    raw_path = unquote(parsed.path)
    if os.name == "nt" and raw_path.startswith("/") and len(raw_path) > 2 and raw_path[2] == ":":
        raw_path = raw_path[1:]
    p = Path(raw_path)
    if not p.is_file():
        raise DataUnavailable(url, tr(f"локальный файл фида не найден: {p}", f"local feed file not found: {p}"))
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise DataUnavailable(url, tr(f"ошибка чтения локального фида: {e}", f"failed to read local feed: {e}")) from e


def _fetch_raw_feed_json(rel_path: str, fetcher: Fetcher | None = None) -> tuple[str, Any]:
    """Fetch a raw JSON document from ``BRODEFENDER_FEED_URL`` without manifest lookup."""
    url = f"{feed_base_url()}/{rel_path.lstrip('/')}"
    if url.startswith("file://"):
        return url, _read_local_feed(url)
    f = fetcher or default_fetcher()
    return url, f.get_json(url)


def fetch_manifest(fetcher: Fetcher | None = None, *, force: bool = False) -> dict[str, Any] | None:
    """Load and cache ``manifest.json`` from ``BRODEFENDER_FEED_URL`` for SHA-256 verification."""
    base = feed_base_url()
    try:
        got = load(
            "upstream-manifest",
            base,
            lambda: _fetch_raw_feed_json("manifest.json", fetcher)[1],
            TTL,
            force,
        )
    except DataUnavailable:
        if os.environ.get("BRODEFENDER_REQUIRE_MANIFEST") == "1":
            raise
        return None
    return got.data if isinstance(got.data, dict) else None


def fetch_feed_json(
    rel_path: str,
    fetcher: Fetcher | None = None,
    expected_sha256: str | None = None,
    *,
    verify_manifest: bool = True,
    force_manifest: bool = False,
) -> Any:
    """Fetch a JSON file from ``BRODEFENDER_FEED_URL`` (supports ``https://`` and ``file://``).

    When ``expected_sha256`` is omitted and ``verify_manifest`` is True, automatically checks the
    file's canonical SHA-256 against ``manifest.json`` whenever the mirror provides one.
    """
    clean_rel = rel_path.lstrip("/")
    if expected_sha256 is None and verify_manifest and clean_rel != "manifest.json":
        manifest = fetch_manifest(fetcher, force=force_manifest)
        if manifest is not None:
            files_map = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
            entry = files_map.get(clean_rel)
            if isinstance(entry, dict) and entry.get("sha256"):
                expected_sha256 = str(entry["sha256"])
            elif os.environ.get("BRODEFENDER_REQUIRE_MANIFEST") == "1":
                raise DataUnavailable(
                    clean_rel,
                    tr(
                        f"файл {clean_rel} отсутствует в manifest.json фида",
                        f"{clean_rel} is missing from feed manifest.json",
                    ),
                )
    url, data = _fetch_raw_feed_json(clean_rel, fetcher)
    if expected_sha256:
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        if digest.lower() != expected_sha256.lower():
            raise DataUnavailable(
                url, tr("контрольная сумма SHA-256 фида не совпала", "feed SHA-256 checksum mismatch")
            )
    return data


def comparator_for(product: str) -> Cmp:
    if product == "python":
        return pep440_compare
    if product == "nodejs":
        return semver_compare
    return generic_compare


def upstream_version(raw: str) -> str | None:
    """Extract the upstream version from a third-party package or binary version string."""
    s = raw.strip()
    if not s:
        return None
    m = _UPSTREAM_RE.match(s)
    return m.group(1) if m else None


def branch_of(version: str) -> str | None:
    """Major.minor branch of a numeric version (e.g. ``8.3.14`` → ``8.3``)."""
    m = re.match(r"^v?(\d+\.\d+)", version.strip())
    return m.group(1) if m else None


def _is_ver(s: str) -> bool:
    return bool(_VER_RE.match(s.strip()))


def _clean_fixed(product: str, values: list[Any]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in values:
        v = str(raw).strip().lstrip("v")
        if not _is_ver(v):
            continue
        # NGINX Plus uses 30+/37+ (and R33) numbering; NGINX Open Source is 0.x / 1.x.
        if product == "nginx":
            major = int(v.split(".", 1)[0])
            if major >= 10:
                continue
        if v not in out:
            out.append(v)
    return tuple(out)


def _select_affected(product: str, item: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extract (ranges, fixed) for *product*, filtering out commercial/other editions."""
    # Direct normalized BroDefender Threat Feed schema
    if isinstance(item.get("ranges"), list):
        ranges = tuple(str(r).strip() for r in item["ranges"] if str(r).strip())
        fixed = _clean_fixed(product, list(item.get("fixed") or item.get("fixed_versions") or []))
        return ranges, fixed

    raw_affected = [a for a in (item.get("affected") or []) if isinstance(a, dict)]
    item_products = item.get("products") or []
    matched: list[dict[str, Any]] = []
    for a in raw_affected:
        name = (a.get("name") or "").lower()
        if product == "nginx" and "plus" in name:
            continue
        a_prod = a.get("product")
        if a_prod == product or (a_prod is None and item_products == [product]):
            matched.append(a)

    if product == "nginx":
        cna_oss = [a for a in matched if a.get("by") != "nginx.org" and (a.get("ranges") or [])]
        range_sources = cna_oss if cna_oss else matched
    else:
        range_sources = matched

    ranges_list: list[str] = []
    for a in range_sources:
        for r in a.get("ranges") or []:
            s = str(r).strip()
            if s and s not in ranges_list:
                ranges_list.append(s)

    fixed_raw: list[Any] = []
    for a in matched:
        fixed_raw.extend(a.get("fixed") or [])
    if not fixed_raw:
        fixed_raw = list(item.get("fixed_versions") or [])
    fixed = _clean_fixed(product, fixed_raw)
    return tuple(ranges_list), fixed


def range_matches(version: str, expr: str, cmp: Cmp) -> tuple[bool, bool]:
    """Check *version* against a single range string.

    Returns ``(matched, is_open_upper)``. ``is_open_upper`` is True when the range has a lower
    bound only (e.g. ``>= 1.21.4``) and no upper bound.
    """
    s = expr.strip()
    if not s or s.lower() in ("all versions", "n/a", "*"):
        return False, False

    m = _HYPHEN_RANGE_RE.match(s)
    if m and _is_ver(m.group(1)) and _is_ver(m.group(2)):
        lo, hi = m.group(1), m.group(2)
        return cmp(version, lo) >= 0 and cmp(version, hi) <= 0, False

    # Support both comma-separated (", ") and npm/semver space-separated (">=18.0.0 <18.20.4") clauses.
    if "," in s:
        parts = [p.strip() for p in s.split(",") if p.strip()]
    else:
        parts = [p.strip() for p in re.split(r"\s+(?=[<>=])", s) if p.strip()]
    if any(_CLAUSE_RE.match(p) for p in parts):
        clauses: list[tuple[str, str]] = []
        for p in parts:
            cm = _CLAUSE_RE.match(p)
            if not cm:
                return False, False
            op, bound = cm.group(1), cm.group(2).lstrip("v")
            if not _is_ver(bound):
                return False, False
            clauses.append((op, bound))
        for op, bound in clauses:
            c = cmp(version, bound)
            ok = (
                c < 0
                if op == "<"
                else c <= 0
                if op == "<="
                else c > 0
                if op == ">"
                else c >= 0
                if op == ">="
                else c == 0
            )
            if not ok:
                return False, False
        has_upper = any(op in ("<", "<=", "=", "==") for op, _b in clauses)
        return True, not has_upper

    for p in parts:
        token = p.split()[0].lstrip("v")
        if _is_ver(token) and cmp(version, token) == 0:
            return True, False
    return False, False


@dataclass(frozen=True)
class UpstreamVuln:
    id: str
    aliases: tuple[str, ...]
    title: str
    headline: str | None
    product: str
    priority: str
    exploited: bool
    cvss: float | None
    epss: float | None
    ranges: tuple[str, ...]
    fixed: tuple[str, ...]
    url: str
    action: str | None

    @property
    def cves(self) -> tuple[str, ...]:
        seen: list[str] = []
        for x in (self.id, *self.aliases):
            if _CVE_RE.match(x) and x.upper() not in seen:
                seen.append(x.upper())
        return tuple(seen)

    def matches(self, version: str, cmp: Cmp | None = None) -> bool:
        v = version.strip().lstrip("v")
        if not _is_ver(v) or not self.ranges:
            return False
        c = cmp or comparator_for(self.product)
        v_branch = branch_of(v)
        # Branch fix guard: if a fixed version exists in the same major.minor branch and
        # installed >= fixed, the version is patched even if a coarse span covers it.
        if v_branch is not None:
            for f in self.fixed:
                if branch_of(f) == v_branch and c(v, f) >= 0:
                    return False

        max_fixed = max(self.fixed, key=cmp_to_key(c)) if self.fixed else None
        for expr in self.ranges:
            hit, open_upper = range_matches(v, expr, c)
            if not hit:
                continue
            # An open-ended ">= X" without a fixed version or above the highest known fix
            # must not fire on newer/patched versions.
            if open_upper and (max_fixed is None or c(v, max_fixed) >= 0):
                continue
            return True
        return False

    def fixed_for(self, version: str, cmp: Cmp | None = None) -> str | None:
        v = version.strip().lstrip("v")
        if not _is_ver(v) or not self.fixed:
            return None
        c = cmp or comparator_for(self.product)
        v_branch = branch_of(v)
        same_branch = [f for f in self.fixed if branch_of(f) == v_branch and c(f, v) > 0]
        if same_branch:
            return min(same_branch, key=cmp_to_key(c))
        above = [f for f in self.fixed if c(f, v) > 0]
        return min(above, key=cmp_to_key(c)) if above else None


@dataclass(frozen=True)
class JudgedUpstream:
    vuln: UpstreamVuln
    priority: Priority | None  # None: below significance threshold
    fixed: str | None
    kev: tuple[str, ...]
    why: str


def judge(
    vulns: list[UpstreamVuln],
    version: str,
    kev: feeds.Kev | None = None,
    cmp: Cmp | None = None,
) -> list[JudgedUpstream]:
    """Apply BroDefender significance thresholds to matched upstream advisories."""
    out: list[JudgedUpstream] = []
    for x in vulns:
        fixed = x.fixed_for(version, cmp)
        in_kev_cves = [c for c in x.cves if kev is not None and kev.get(c)]
        in_kev = x.exploited or bool(in_kev_cves)
        kev_ids = tuple(in_kev_cves) if in_kev_cves else ((x.id,) if x.exploited else ())
        score = x.cvss
        ep = x.epss or 0.0
        high = (score is not None and score >= SCORE_THRESHOLD) or ep >= EPSS_THRESHOLD
        if in_kev:
            out.append(
                JudgedUpstream(
                    x,
                    Priority.P0,
                    fixed,
                    kev_ids,
                    tr("в KEV (подтверждена эксплуатация)", "in KEV (known exploited)"),
                )
            )
        elif fixed is not None:
            if high:
                out.append(JudgedUpstream(x, Priority.P1, fixed, (), ""))
            else:
                out.append(
                    JudgedUpstream(
                        x,
                        None,
                        fixed,
                        (),
                        tr(
                            f"CVSS {score if score is not None else '—'} < 7 и EPSS {ep:.2f} < 0.1",
                            f"CVSS {score if score is not None else '—'} < 7 and EPSS {ep:.2f} < 0.1",
                        ),
                    )
                )
        elif score is not None and score >= CRITICAL_THRESHOLD and ep >= EPSS_THRESHOLD:
            out.append(
                JudgedUpstream(
                    x,
                    Priority.P1,
                    None,
                    (),
                    tr("нет исправления, CVSS ≥ 9 и EPSS ≥ 0.1", "no fix available, CVSS ≥ 9 and EPSS ≥ 0.1"),
                )
            )
        else:
            out.append(
                JudgedUpstream(
                    x,
                    None,
                    None,
                    (),
                    tr(
                        f"нет исправления и не в KEV (CVSS {score if score is not None else '—'}, EPSS {ep:.2f})",
                        f"no fix available and not in KEV (CVSS {score if score is not None else '—'}, EPSS {ep:.2f})",
                    ),
                )
            )
    return out


def _default_advisory_url(vid: str) -> str:
    if _CVE_RE.match(vid):
        return f"https://www.cve.org/CVERecord?id={vid.upper()}"
    if vid.upper().startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    return f"https://osv.dev/vulnerability/{vid}"


def parse_item(product: str, item: dict[str, Any]) -> UpstreamVuln | None:
    vid = str(item.get("id") or "").strip()
    if not vid:
        return None
    ranges, fixed = _select_affected(product, item)
    if not ranges:
        return None
    cvss_raw = item.get("cvss")
    score = cvss_raw.get("score") if isinstance(cvss_raw, dict) else cvss_raw
    epss_raw = item.get("epss")
    epss_score = epss_raw.get("score") if isinstance(epss_raw, dict) else epss_raw
    return UpstreamVuln(
        id=vid,
        aliases=tuple(str(a) for a in (item.get("aliases") or []) if a),
        title=str(item.get("title") or vid),
        headline=str(item["headline"]) if item.get("headline") else None,
        product=product,
        priority=str(item.get("priority") or ""),
        exploited=bool(item.get("exploited")) or bool(item.get("kev")),
        cvss=float(score) if score is not None else None,
        epss=float(epss_score) if epss_score is not None else None,
        ranges=ranges,
        fixed=fixed,
        url=str(item.get("url") or _default_advisory_url(vid)),
        action=str(item["action"]) if item.get("action") else None,
    )


@dataclass
class UpstreamProduct:
    product: str
    vulns: list[UpstreamVuln]
    generated: datetime | None
    loaded: Loaded

    @property
    def as_of(self) -> datetime:
        return self.generated or self.loaded.fetched_at

    def match(self, version: str) -> list[UpstreamVuln]:
        c = comparator_for(self.product)
        return [v for v in self.vulns if v.matches(version, c)]


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def fetch_product(product: str, fetcher: Fetcher | None = None, force: bool = False) -> UpstreamProduct:
    """Load and cache BroDefender Threat Feed advisories for one *product* slug."""
    f = fetcher or default_fetcher()
    got = load(
        "upstream",
        product,
        lambda: fetch_feed_json(f"upstream-{product}.json", f, force_manifest=force),
        TTL,
        force,
    )
    data = got.data if isinstance(got.data, dict) else {}
    vulns = [v for raw in (data.get("items") or []) if isinstance(raw, dict) and (v := parse_item(product, raw))]
    return UpstreamProduct(
        product=product,
        vulns=vulns,
        generated=_parse_iso(data.get("generated")),
        loaded=got,
    )


def format_lines(judged: list[JudgedUpstream]) -> str:
    rows: list[str] = []
    for j in sorted(judged, key=lambda x: -(x.vuln.cvss or 0))[:15]:
        x = j.vuln
        cves = ", ".join(x.cves[:3]) or x.id
        score = f" CVSS {x.cvss:.1f}" if x.cvss is not None else ""
        kev = " KEV" if j.kev else ""
        fix = (
            tr(f"исправлено в {j.fixed}", f"fixed in {j.fixed}")
            if j.fixed
            else tr("исправления нет", "no fix available")
        )
        rows.append(f"{cves}{score}{kev}: {x.headline or x.title[:120]}; {fix}")
    if len(judged) > 15:
        rows.append(tr(f"… ещё {len(judged) - 15}", f"… {len(judged) - 15} more"))
    return "\n".join(rows)
