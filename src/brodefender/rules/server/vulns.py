"""Vulnerable system packages, shared by SRV-03 (system), PHP-01 (PHP) and WEB-01 (nginx/Apache).

Policy (spec С7 п. 1 and п. 6, catalog SRV-03):

* the installed package version (with the distribution release) against the distribution's own fix data;
* KEV → P0; a distribution fix **and** (CVSS ≥ 7 or EPSS ≥ 0.1) → P1; no fix and no KEV → nothing;
* distribution urgency "unimportant"/"negligible" → suppressed as trivia;
* kernel packages only with KEV (a kernel CVE without exploitation in the wild is trivia for a web server);
* packages that are not part of the web stack and have no running process → suppressed as trivia.

One finding per package (source package for dpkg, base name for rpm), all CVEs listed in the evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from brodefender.i18n import tr
from brodefender.models import Priority
from brodefender.rules.server.facts import ServerFacts
from brodefender.vulndata import feeds, osv
from brodefender.vulndata.fetch import DataUnavailable
from brodefender.vulndata.versions import comparator

EPSS_THRESHOLD = 0.1
SCORE_THRESHOLD = 7.0
TRIVIA_URGENCY = ("unimportant", "negligible")

# Libraries and daemons a PHP site's request path or the server's remote surface depends on (source names).
WEB_STACK = (
    "openssl", "glibc", "libxml2", "libxslt", "curl", "zlib", "pcre2", "pcre3", "pcre", "libgd2", "gd",
    "imagemagick", "ImageMagick", "ghostscript", "libwebp", "libpng1.6", "libpng", "libjpeg-turbo", "freetype",
    "expat", "sqlite3", "sqlite", "openssh", "sudo", "polkit", "policykit-1", "systemd", "mariadb", "mysql",
    "postgresql", "redis", "valkey", "mongodb", "mongodb-org", "memcached", "caddy", "haproxy", "traefik",
    "openlitespeed", "exim4", "postfix", "dovecot", "bind9", "bind", "libssh", "libssh2",
    "nghttp2", "libzip", "oniguruma", "icu", "krb5", "gnutls28", "gnutls", "nss", "libgcrypt20", "libgcrypt",
    "xz-utils", "xz", "bash", "nodejs", "python3", "git", "libarchive", "libtiff", "tiff", "libheif", "libde265",
    "libsodium", "libmemcached", "unixodbc", "cyrus-sasl2", "cyrus-sasl", "libssh-gcrypt",
)  # fmt: skip


# File-processing libraries: reported by VER-08 only when the site uses them (catalog К7, VER-08).
FILE_LIBS = ("imagemagick", "ghostscript", "librsvg", "librsvg2", "libxml2")


def category(name: str) -> str:
    n = name.lower()
    if n in FILE_LIBS:
        return "filelib"
    if re.match(r"^php(\d|-|$)", n):
        return "php"
    if n in ("nginx", "bx-nginx", "apache2", "httpd", "caddy", "haproxy", "traefik", "openlitespeed") or n.startswith(
        ("nginx-", "libnginx-mod", "httpd-", "mod_")
    ):
        return "web"
    if re.match(r"^(linux|kernel)(-|$)", n) or n.startswith("linux-"):
        return "kernel"
    return "system"


@dataclass
class PkgIssue:
    name: str
    version: str
    category: str
    priority: Priority
    vulns: list[osv.Vuln]
    kev: list[str]
    binaries: list[str] = field(default_factory=list)
    ecosystem: str = ""

    @property
    def fixed(self) -> str | None:
        fixes = [v.fixed for v in self.vulns if v.fixed]
        if not fixes:
            return None
        cmp = comparator(self.ecosystem)
        best = fixes[0]
        for f in fixes[1:]:
            try:
                if cmp(f, best) > 0:
                    best = f
            except (ValueError, TypeError):
                continue
        return best

    @property
    def max_score(self) -> float | None:
        s = [v.score for v in self.vulns if v.score is not None]
        return max(s) if s else None


@dataclass
class PkgAnalysis:
    available: bool
    reason: str | None = None
    issues: list[PkgIssue] = field(default_factory=list)
    trivia: list[tuple[str, str]] = field(default_factory=list)  # (package, why)
    third_party: list[tuple[str, str]] = field(default_factory=list)  # (package, version) not from the distribution
    notes: list[str] = field(default_factory=list)
    ecosystem: str | None = None
    not_checked: list[tuple[str, str]] = field(default_factory=list)  # (package, why) → «Охват»
    # PHP packages: group → (installed version, every record affecting it, with or without a distribution fix) — PHP-05
    php: dict[str, tuple[str, list[osv.Vuln]]] = field(default_factory=dict)

    def of(self, cat: str) -> list[PkgIssue]:
        return [i for i in self.issues if i.category == cat]


# Kernel source/binary packages: thousands of OSV records (Ubuntu «linux» — 30–60 s per page, pilot 9.2), mostly local
# privilege escalation; an audit of a web server checks that kernel updates are applied, not CVE by CVE.
_KERNEL = re.compile(
    r"^(?:linux(?:-(?:signed|meta|image|headers|modules|hwe|lowlatency|aws|azure|gcp|oracle|kvm|generic|lts)\S*)?|kernel(?:-\S+)?)$"
)
KERNEL_NOTE = ("ядро Linux: CVE ядра по OSV не сверяются (тысячи записей); проверьте, что обновления ядра "
               "установлены и сервер перезагружен на новое ядро (`uname -r` = последняя установленная версия)")  # fmt: skip
KERNEL_NOTE_EN = ("Linux kernel: kernel CVEs are not matched via OSV (thousands of records); verify that kernel "
                  "updates are installed and the server has rebooted into the new kernel (`uname -r` = latest installed version)")  # fmt: skip

_THIRD_PARTY = re.compile(r"deb\.sury\.org|\.remi\b|\.ngx\b|\.bx\b|\.pgdg\b|\+maria|-\d+~[a-z]+$")
_VENDOR_DB_NAMES = ("mysql-community", "mariadb-server", "mongodb-org", "redis-stack", "valkey", "openlitespeed")


def third_party(name: str, version: str) -> bool:
    """Third-party build from sury, Remi, BitrixVM, nginx.org, PGDG or vendor DB repos: distro fixes do not apply."""
    low = name.lower()
    if low == "bx-nginx" or any(low.startswith(p) for p in _VENDOR_DB_NAMES):
        return True
    if ".pgdg" in version.lower() and "postgres" in low:
        return True
    return category(name) in ("php", "web") and bool(_THIRD_PARTY.search(version))


def _group(pkgs: list[osv.Package], naming: str) -> dict[osv.Package, str]:
    """Package → group label: dpkg source name as is; rpm binaries grouped by base name and version."""
    if naming == "source":
        return {p: p.name for p in pkgs}
    out = {}
    for p in pkgs:
        base = re.split(r"-(?:libs|common|devel|core|modules|tools|cli|fpm|server|client|filesystem)\b", p.name)[0]
        out[p] = base
    return out


def _binaries(packages_text: str) -> dict[str, list[str]]:
    """dpkg source name → installed binary package names (for the fix command)."""
    out: dict[str, list[str]] = {}
    for line in packages_text.splitlines():
        cols = line.split("\t")
        if len(cols) >= 5 and "installed" in cols[2] and "not-installed" not in cols[2]:
            out.setdefault(cols[3] or cols[0], []).append(cols[0])
    return out


def _running(sf: ServerFacts) -> set[str]:
    names = set()
    for line in sf.text("procs").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            names.add(parts[3].lower())
    return names


def analyse(sf: ServerFacts) -> PkgAnalysis:
    cached = getattr(sf, "_pkg_analysis", None)
    if cached is not None:
        return cached
    res = _analyse(sf)
    sf._pkg_analysis = res  # type: ignore[attr-defined]
    return res


def _analyse(sf: ServerFacts) -> PkgAnalysis:
    if not sf.ok("packages") or not sf.ok("os"):
        return PkgAnalysis(
            False,
            tr(
                f"список пакетов не получен ({sf.status('packages')})",
                f"package list not collected ({sf.status('packages')})",
            ),
        )
    eco, naming = osv.distro_ecosystem(sf.os_release)
    if eco is None:
        name = sf.os_release.get("PRETTY_NAME") or sf.os_release.get("ID") or tr("неизвестная ОС", "unknown OS")
        return PkgAnalysis(
            False,
            tr(
                f"{name}: данных дистрибутива в OSV нет (Red Hat и другие — см. этап 3)",
                f"{name}: distribution data not available in OSV (Red Hat and others — see stage 3)",
            ),
        )
    if sf.bundle is None:
        return PkgAnalysis(
            False,
            tr("данные об уязвимостях не загружались", "vulnerability data was not loaded"),
            ecosystem=eco,
        )
    pkgs = osv.server_packages(sf.text("packages"), eco, naming)
    foreign = [p for p in pkgs if third_party(p.name, p.version)]
    kernel = [p for p in pkgs if _KERNEL.match(p.name)]
    pkgs = [p for p in pkgs if p not in foreign and p not in kernel]
    try:
        result = sf.bundle.osv().query(pkgs)
    except DataUnavailable as e:
        return PkgAnalysis(False, tr(f"OSV недоступен: {e.reason}", f"OSV unavailable: {e.reason}"), ecosystem=eco)
    out = PkgAnalysis(True, notes=list(result.notes), ecosystem=eco)
    if kernel:  # one line for all installed kernels (pilot 9.2: 13 rows of the same reason)
        versions = sorted({p.version for p in kernel})
        shown_ru = ", ".join(versions[-3:]) + (f" и ещё {len(versions) - 3}" if len(versions) > 3 else "")
        shown_en = ", ".join(versions[-3:]) + (f" and {len(versions) - 3} more" if len(versions) > 3 else "")
        out.not_checked.append((tr(f"ядро ({shown_ru})", f"kernel ({shown_en})"), tr(KERNEL_NOTE, KERNEL_NOTE_EN)))
    out.not_checked += [
        (
            name,
            tr(
                f"в OSV больше {osv.MAX_PAGES + 1} страниц записей — сверка заняла бы десятки минут",
                f"more than {osv.MAX_PAGES + 1} pages of records in OSV — matching would take tens of minutes",
            ),
        )
        for name in result.oversized
    ]
    out.third_party = sorted({(p.name, p.version) for p in foreign})
    kev = sf.bundle.kev
    groups = _group(pkgs, naming)
    binaries = _binaries(sf.text("packages")) if naming == "source" else {}
    running = _running(sf)

    by_group: dict[str, tuple[osv.Package, list[osv.Vuln], list[str]]] = {}
    for p, vulns in result.vulns.items():
        g = groups.get(p, p.name)
        cur = by_group.setdefault(g, (p, [], []))
        seen = {v.id for v in cur[1]}
        cur[1].extend(v for v in vulns if v.id not in seen)
        cur[2].append(p.name)

    # EPSS only for fixed, non-KEV records below the CVSS threshold — the only ones it can promote
    borderline = sorted({c for _p, vs, _b in by_group.values() for v in vs
                         if v.fixed and not v.unfixed and (v.score or 0) < SCORE_THRESHOLD for c in v.cves})  # fmt: skip
    epss_scores: dict[str, feeds.Epss] = {}
    if borderline:
        try:
            epss_scores, notes = feeds.epss(borderline, sf.bundle.fetcher)
            out.notes += notes
        except DataUnavailable as e:
            out.notes.append(tr(f"EPSS недоступен: {e.reason}", f"EPSS unavailable: {e.reason}"))

    for g, (p, vulns, names) in sorted(by_group.items()):
        cat = category(g)
        if cat == "php":
            out.php[g] = (p.version, [v for v in vulns if not v.malicious
                                      and (v.urgency or "").lower() not in TRIVIA_URGENCY])  # fmt: skip
        qualifying: list[osv.Vuln] = []
        kev_hits: list[str] = []
        for v in vulns:
            if v.malicious or v.unfixed or (v.urgency or "").lower() in TRIVIA_URGENCY:
                continue
            in_kev = [c for c in v.cves if kev is not None and kev.get(c)]
            if in_kev:
                kev_hits += in_kev
                qualifying.append(v)
                continue
            if not v.fixed or cat == "kernel":
                continue
            ep = max((epss_scores[c].score for c in v.cves if c in epss_scores), default=0.0)
            if (v.score or 0) >= SCORE_THRESHOLD or ep >= EPSS_THRESHOLD:
                qualifying.append(v)
        if not qualifying:
            continue
        bins = binaries.get(g, names)
        relevant = (
            cat in ("php", "web", "filelib")
            or bool(kev_hits)
            or g.lower() in {w.lower() for w in WEB_STACK}
            or any(b.lower() in running or any(r.startswith(b.lower()) for r in running) for b in bins)
        )
        if not relevant:
            out.trivia.append(
                (
                    g,
                    tr(
                        "не библиотека веб-стека и нет запущенных процессов пакета",
                        "not a web-stack library and no running processes for this package",
                    ),
                )
            )
            continue
        out.issues.append(
            PkgIssue(
                g,
                p.version,
                cat,
                Priority.P0 if kev_hits else Priority.P1,
                qualifying,
                sorted(set(kev_hits)),
                sorted(set(bins)),
                eco,
            )
        )
    return out
