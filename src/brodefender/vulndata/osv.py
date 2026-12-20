"""OSV client: packages → vulnerabilities with the distribution's own fixed version (plan task 3.1).

``/v1/querybatch`` names the vulnerability ids per package version; details come from
``/v1/vulns/{id}``. The match is re-checked locally with the ecosystem's comparator, and a
vulnerability counts only for the exact ecosystem queried (``Ubuntu:24.04:LTS``, not the
Pro/ESM streams). Debian/Ubuntu records are keyed by *source* package; AlmaLinux/Rocky by binary.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from brodefender.i18n import tr
from brodefender.vulndata import cvss
from brodefender.vulndata.fetch import Cache, DataUnavailable, Fetcher, default_fetcher, load
from brodefender.vulndata.versions import comparator, osv_affected, osv_fixed_for

API = "https://api.osv.dev/v1"
BATCH = 500
MAX_PAGES = 3  # follow-up pages per package; one page of the Ubuntu kernel takes 30–60 s (pilot 9.2)
QUERY_TTL = timedelta(hours=24)
VULN_TTL = timedelta(days=3)
WORKERS = 8


@dataclass(frozen=True)
class Package:
    ecosystem: str  # OSV ecosystem, e.g. "Ubuntu:24.04:LTS", "AlmaLinux:9", "Packagist"
    name: str
    version: str

    def key(self) -> str:
        return f"{self.ecosystem}|{self.name}|{self.version}"


@dataclass
class Vuln:
    id: str
    aliases: list[str]
    summary: str
    modified: str | None
    score: float | None
    score_source: str | None  # "CVSS:3.1" | distribution rating name
    fixed: str | None  # first fixed version above the installed one in this ecosystem
    unfixed: bool  # affected, the distribution has no fix (Debian "unfixed"/"no-dsa")
    urgency: str | None
    url: str

    @property
    def cves(self) -> list[str]:
        ids = [self.id, *self.aliases, *self.upstream]
        return sorted({i for i in ids if i.startswith("CVE-")})

    upstream: list[str] = field(default_factory=list)

    @property
    def malicious(self) -> bool:
        return self.id.startswith("MAL-")


@dataclass
class OsvResult:
    vulns: dict[Package, list[Vuln]]
    as_of: datetime | None  # oldest data used
    notes: list[str] = field(default_factory=list)
    dropped: int = 0  # server matches rejected by the local comparator
    oversized: list[str] = field(default_factory=list)  # too many records to page through: not checked


def _score(v: dict, affected: dict) -> tuple[float | None, str | None]:
    best: tuple[float | None, str | None] = (None, None)
    for s in v.get("severity", []) + affected.get("severity", []):
        if s.get("type") in ("CVSS_V3",):
            sc = cvss.base_score(s.get("score", ""))
            if sc is not None and (best[0] is None or sc > best[0]):
                best = (sc, s["score"].split("/")[0])
    if best[0] is not None:
        return best
    spec = affected.get("ecosystem_specific") or {}
    db = v.get("database_specific") or {}
    for label in (spec.get("severity"), spec.get("urgency"), db.get("severity"), _ubuntu_priority(v)):
        sc = cvss.rating_score(label)
        if sc is not None:
            return sc, str(label)
    return None, None


def _ubuntu_priority(v: dict) -> str | None:
    for s in v.get("severity", []):
        if s.get("type") == "Ubuntu":
            return s.get("score")
    return None


_RPM_ECOSYSTEMS = ("AlmaLinux", "Rocky Linux", "Red Hat", "Oracle Linux", "Amazon Linux")
_MODULE = re.compile(r"\.module_[a-z]*\d+")


def _stream(version: str) -> str:
    """Upstream major.minor of an rpm EVR: ``3:10.11.18-1.module_el9…`` → ``10.11``."""
    upstream = version.split(":", 1)[-1].split("-", 1)[0]
    return ".".join(upstream.split(".")[:2])


def same_stream(installed: str, ranges: list[dict]) -> bool:
    """RHEL-family module streams: a fix built for a module (``.module_el9``) applies only to that stream.

    AlmaLinux/Rocky publish php:8.2, nginx:1.26, redis:7 … advisories under the same package name as the
    base packages; without this check php 8.0.30 from the base repository compares below 8.1.14 of the
    php:8.1 stream and looks vulnerable (found on the live run of stage 4).
    """
    refs = [val for rng in ranges for e in rng.get("events", []) for k, val in e.items()
            if k in ("fixed", "last_affected") and _MODULE.search(val)]  # fmt: skip
    if not refs:
        return True
    if not _MODULE.search(installed):
        return False
    return any(_stream(r) == _stream(installed) for r in refs)


def _norm(ecosystem: str, name: str) -> str:
    """PyPI names compare in PEP 503 normal form (``zope.interface`` = ``zope-interface``), others ignore case."""
    n = name.lower()
    return re.sub(r"[-_.]+", "-", n) if ecosystem == "PyPI" else n


def evaluate(pkg: Package, v: dict) -> Vuln | None:
    """The vulnerability as it applies to ``pkg``, or None if the local check says it does not."""
    cmp = comparator(pkg.ecosystem)
    for aff in v.get("affected", []):
        p = aff.get("package", {})
        same = _norm(pkg.ecosystem, p.get("name", "")) == _norm(pkg.ecosystem, pkg.name)
        if p.get("ecosystem") != pkg.ecosystem or not same:
            continue
        ranges = aff.get("ranges", [])
        if pkg.ecosystem.split(":", 1)[0] in _RPM_ECOSYSTEMS and not same_stream(pkg.version, ranges):
            continue
        if not osv_affected(pkg.version, ranges, aff.get("versions", []), cmp):
            continue
        fixed = osv_fixed_for(pkg.version, ranges, cmp)
        spec = aff.get("ecosystem_specific") or {}
        score, source = _score(v, aff)
        return Vuln(
            id=v["id"],
            aliases=list(v.get("aliases", [])),
            upstream=list(v.get("upstream", [])),
            summary=v.get("summary") or (v.get("details") or "")[:200],
            modified=v.get("modified"),
            score=score,
            score_source=source,
            fixed=fixed,
            unfixed=fixed is None,
            urgency=spec.get("urgency"),
            url=f"https://osv.dev/vulnerability/{v['id']}",
        )
    return None


class OsvClient:
    def __init__(self, fetcher: Fetcher | None = None) -> None:
        self.f = fetcher or default_fetcher()
        self.oversized: set[str] = set()  # packages with more than MAX_PAGES pages of records: not checked

    def _batch(self, pkgs: list[Package]) -> dict[Package, list[str]]:
        payload = {
            "queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version} for p in pkgs]
        }
        res = self.f.post_json(f"{API}/querybatch", payload)["results"]
        out: dict[Package, list[str]] = {}
        for p, r in zip(pkgs, res, strict=True):
            ids = [x["id"] for x in r.get("vulns", [])]
            token = r.get("next_page_token")
            pages = 0
            while token:
                pages += 1
                if pages > MAX_PAGES:  # thousands of records (a kernel): a partial list would read as «checked»
                    self.oversized.add(p.name)
                    break
                more = self.f.post_json(
                    f"{API}/query",
                    {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version, "page_token": token},
                )
                ids += [x["id"] for x in more.get("vulns", [])]
                token = more.get("next_page_token")
            if p.name not in self.oversized:
                out[p] = ids
        return out

    def ids(self, pkgs: list[Package]) -> tuple[dict[Package, list[str]], datetime | None, list[str]]:
        """Vulnerability ids per package; cached per package version for 24 h, stale cache if offline."""
        cache = Cache("osv-query")
        found: dict[Package, list[str]] = {}
        stamps: list[datetime] = []
        notes: list[str] = []
        todo: list[Package] = []
        now = datetime.now(UTC)
        for p in pkgs:
            hit = cache.get(p.key())
            if hit and now - hit[1] < QUERY_TTL:
                found[p] = hit[0]
                stamps.append(hit[1])
            else:
                todo.append(p)
        for i in range(0, len(todo), BATCH):
            chunk = todo[i : i + BATCH]
            try:
                answer = self._batch(chunk)
            except DataUnavailable as e:
                missing = 0
                for p in chunk:
                    hit = cache.get(p.key())
                    if hit:
                        found[p] = hit[0]
                        stamps.append(hit[1])
                    else:
                        missing += 1
                if missing:
                    raise DataUnavailable(
                        "OSV",
                        tr(
                            f"{e.reason}; для {missing} пакетов кэша нет",
                            f"{e.reason}; no cache for {missing} packages",
                        ),
                    ) from e
                notes.append(
                    tr(
                        f"OSV: обновить не удалось ({e.reason}), использован кэш",
                        f"OSV: refresh failed ({e.reason}), using cached data",
                    )
                )
                continue
            for p, vids in answer.items():
                stamps.append(cache.put(p.key(), vids))
                found[p] = vids
        return found, (min(stamps) if stamps else None), notes

    def vuln(self, vid: str) -> dict:
        return load("osv-vuln", vid, lambda: self.f.get_json(f"{API}/vulns/{vid}"), VULN_TTL).data

    def query(self, pkgs: list[Package]) -> OsvResult:
        ids, as_of, notes = self.ids(pkgs)
        unique = sorted({i for v in ids.values() for i in v})
        details: dict[str, dict] = {}
        failed: list[str] = []

        def one(vid: str) -> None:
            try:
                details[vid] = self.vuln(vid)
            except DataUnavailable:
                failed.append(vid)

        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(one, unique))
        if failed:
            notes.append(
                tr(
                    f"OSV: не получены подробности {len(failed)} записей — по ним находок нет",
                    f"OSV: failed to fetch details for {len(failed)} records — no findings reported for them",
                )
            )
        result = OsvResult(vulns={}, as_of=as_of, notes=notes,
                           oversized=sorted(self.oversized & {p.name for p in pkgs}))  # fmt: skip
        for p, vids in ids.items():
            vs = []
            for vid in vids:
                if vid not in details:
                    continue
                ev = evaluate(p, details[vid])
                if ev is None:
                    result.dropped += 1
                else:
                    vs.append(ev)
            if vs:
                result.vulns[p] = vs
        self._fill_scores(result)
        return result

    def _fill_scores(self, result: OsvResult) -> None:
        """Distribution records without CVSS (AlmaLinux, part of Debian): take v3 from OSV's CVE record."""
        need = sorted({c for vs in result.vulns.values() for v in vs if v.score is None for c in v.cves})
        scores: dict[str, float] = {}

        def one(cve: str) -> None:
            try:
                rec = self.vuln(cve)
            except DataUnavailable:
                return
            vals = [cvss.base_score(s.get("score", "")) for s in rec.get("severity", []) if s.get("type") == "CVSS_V3"]
            vals = [x for x in vals if x is not None]
            if vals:
                scores[cve] = max(vals)

        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(one, need))
        for vs in result.vulns.values():
            for v in vs:
                if v.score is None:
                    found = [scores[c] for c in v.cves if c in scores]
                    if found:
                        v.score, v.score_source = (
                            max(found),
                            tr(
                                "CVSS:3.x (запись CVE в OSV)",
                                "CVSS:3.x (CVE record in OSV)",
                            ),
                        )


def distro_ecosystem(os_release: dict[str, str]) -> tuple[str | None, str]:
    """OSV ecosystem for the server OS and the package naming it uses ("source" | "binary" | "apk")."""
    os_id = os_release.get("ID", "").lower()
    ver = os_release.get("VERSION_ID", "")
    parts = ver.split(".")
    major = parts[0] if parts else ""
    minor = parts[1] if len(parts) > 1 else ""
    if os_id == "ubuntu":
        lts = "LTS" in os_release.get("VERSION", "")
        return (f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"), "source"
    if os_id == "debian":
        return f"Debian:{major}", "source"
    if os_id == "almalinux":
        return f"AlmaLinux:{major}", "binary"
    if os_id == "rocky":
        return f"Rocky Linux:{major}", "binary"
    if os_id == "alpine" and major and minor:
        return f"Alpine:v{major}.{minor}", "apk"
    if os_id == "rhel" and major:
        return f"Red Hat:enterprise_linux:{major}::appstream", "binary"
    if os_id == "ol" and major:
        return f"Oracle Linux:{major}", "binary"
    if os_id == "amzn" and major:
        return f"Amazon Linux:{major}", "binary"
    return None, ""


_APK_PKG = re.compile(r"^(.+)-(\d[^-]*-r\d+)$")


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k.strip()] = v.strip().strip('"')
    return out


def server_packages(packages_text: str, ecosystem: str, naming: str) -> list[Package]:
    """Collector ``packages`` section → OSV packages (source for dpkg, binary for rpm, apk for Alpine)."""
    out: dict[tuple[str, str], Package] = {}
    for line in packages_text.splitlines():
        cols = line.split("\t")
        if naming == "source":
            if len(cols) < 5 or "installed" not in cols[2] or "not-installed" in cols[2]:
                continue
            name, version = cols[3] or cols[0], cols[4] or cols[1]
        elif naming == "apk":
            if len(cols) >= 2 and cols[0] and cols[1]:
                name, version = cols[0].strip(), cols[1].strip()
            else:
                m = _APK_PKG.match(line.strip())
                if not m:
                    continue
                name, version = m.group(1), m.group(2)
        else:
            if len(cols) < 2:
                continue
            name, version = cols[0], cols[1]
            if version.startswith("0:"):
                version = version[2:]  # OSV rpm records omit the zero epoch
            if name.startswith("gpg-pubkey"):
                continue
        out[(name, version)] = Package(ecosystem, name, version)
    return sorted(out.values(), key=lambda p: (p.name, p.version))
