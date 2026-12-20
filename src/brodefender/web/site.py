"""One probed website and the soft-404 baseline (spec С7 п. 5), plus the run-wide view of external checks.

A 200 answer proves nothing. Before a path is judged, the site's answer to a random path of the same
kind (plain, ``.php``, dot file, directory, archive) is taken once: status, length, title and the hash
of the body with the random token removed. A response that matches that baseline is the site's
"not found" page, whatever markers it happens to contain.
"""

from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

from brodefender.i18n import tr
from brodefender.models import CoverageItem
from brodefender.web.client import Resp, WebClient
from brodefender.web.domains import Origin, Selection, resolve_ipv4

KINDS = ("file", "php", "dot", "dir", "archive")
_ARCHIVE = re.compile(r"\.(?:zip|gz|tgz|tar|bz2|xz|7z|rar|sql|dump|bak|old|backup|pem|key)$", re.I)


def kind_of(path: str) -> str:
    if path.endswith("/"):
        return "dir"
    base = posixpath.basename(path.split("?")[0])
    if base.startswith("."):
        return "dot"
    if base.lower().endswith(".php"):
        return "php"
    if _ARCHIVE.search(base):
        return "archive"
    return "file"


def _digest(body: bytes, token: str) -> str:
    norm = re.sub(rb"\s+", b" ", body.replace(token.encode(), b""))
    return hashlib.sha256(norm).hexdigest()[:16]


@dataclass(frozen=True)
class Fingerprint:
    status: int
    length: int
    title: str
    digest: str
    token: str

    def matches(self, r: Resp) -> bool:
        if r.status != self.status:
            return False
        if _digest(r.body, self.token) == self.digest:
            return True
        tolerance = max(64, self.length // 20)
        return abs(len(r.body) - self.length) <= tolerance and r.title == self.title


class Site:
    """Requests to one origin (``scheme://domain``), cached; the soft-404 baseline taken lazily."""

    def __init__(self, client: WebClient, origin: Origin, scheme: str, home: Resp | None = None) -> None:
        self.client = client
        self.origin = origin
        self.domain = origin.domain
        self.scheme = scheme
        self.base = f"{scheme}://{origin.domain}"
        self._cache: dict[tuple[str, str, tuple[tuple[str, str], ...]], Resp] = {}
        self._baseline: dict[str, Fingerprint | None] = {}
        if home is not None:
            self._cache[("GET", "/", ())] = home

    def url(self, path: str) -> str:
        return self.base + (path if path.startswith("/") else "/" + path)

    def get(self, path: str, headers: dict[str, str] | None = None, method: str = "GET") -> Resp:
        key = (method, path, tuple(sorted((headers or {}).items())))
        if key not in self._cache:
            self._cache[key] = self.client.request(method, self.url(path), headers)
        return self._cache[key]

    @property
    def home(self) -> Resp:
        return self.get("/")

    def baseline(self, kind: str) -> Fingerprint | None:
        if kind not in self._baseline:
            token = "brodefender-" + secrets.token_hex(8)
            path = {"file": f"/{token}.txt", "php": f"/{token}.php", "dot": f"/.{token}", "dir": f"/{token}/",
                    "archive": f"/{token}.zip"}[kind]  # fmt: skip
            r = self.client.get(self.url(path))
            self._baseline[kind] = (
                Fingerprint(r.status, len(r.body), r.title, _digest(r.body, token), token) if r.ok else None
            )
        return self._baseline[kind]

    def soft404(self, r: Resp, path: str) -> bool:
        """True when ``r`` is the site's answer to any path of this kind (or the baseline is unknown)."""
        fp = self.baseline(kind_of(path))
        return fp is None or fp.matches(r)

    @property
    def redirect_only(self) -> bool:
        """Every path answers with a redirect (``www`` → apex, HTTP → HTTPS): nothing to probe here."""
        fp = self.baseline("file")
        return fp is not None and 300 <= fp.status < 400


@dataclass
class External:
    """Run-wide facts of the external checks: probed sites, dropped domains, the server address."""

    client: WebClient
    sites: list[Site]
    selection: Selection
    server_ip: str | None = None
    notes: list[str] = field(default_factory=list)
    resolver: Callable[[str], list[str]] = resolve_ipv4
    cafile: str | None = None  # extra CA for certificate checks (test containers)
    tls: object | None = None  # module-like object with certificate()/accepts(); default brodefender.web.tls

    @property
    def tls_api(self):
        if self.tls is None:
            from brodefender.web import tls

            return tls
        return self.tls

    def probe_sites(self) -> list[Site]:
        """Sites whose files are probed: one per nginx server block, not redirect-only."""
        return [s for s in self.sites if s.origin.primary and not s.redirect_only]

    def coverage(self) -> list[CoverageItem]:
        """«Охват» of the external surface: what was probed, what was dropped and why, the request budget."""
        items = [
            CoverageItem(subject=f"external:{d}", status="not_checked", reason=why) for d, why in self.selection.dropped
        ]
        items += [CoverageItem(subject="external", status="not_checked", reason=n) for n in self.notes]
        for s in self.sites:
            o = s.origin
            used = self.client.counts.get(s.domain, 0)
            extra = (
                ""
                if o.primary
                else tr(
                    "; файлы проверены на другом имени того же server-блока",
                    "; files checked on another name of the same server block",
                )
            )
            items.append(
                CoverageItem(
                    subject=f"external:{s.domain}",
                    status="checked",
                    reason=tr(
                        f"{s.base}: {o.why}; запросов {used}{extra}", f"{s.base}: {o.why}; requests {used}{extra}"
                    ),
                )
            )
        for host, n in sorted(self.client.refused.items()):
            items.append(
                CoverageItem(
                    subject=f"external:{host}",
                    status="not_checked",
                    reason=tr(
                        f"лимит {self.client.budget} запросов исчерпан, не отправлено: {n}",
                        f"budget of {self.client.budget} requests exhausted, unsent: {n}",
                    ),
                )
            )
        if not self.sites and not self.selection.dropped:
            items.append(
                CoverageItem(
                    subject="external",
                    status="not_checked",
                    reason=tr(
                        "доменов цели не найдено: нет server_name сайта на сервере и URL в проекте",
                        "no target domains found: no site server_name on server and no URL in project",
                    ),
                )
            )
        return items


def open_site(client: WebClient, origin: Origin) -> tuple[Site | None, str | None]:
    """HTTPS when it answers, otherwise HTTP; None with a reason when neither does."""
    errors = []
    for scheme in ("https", "http"):
        r = client.get(f"{scheme}://{origin.domain}/")
        if r.ok:
            return Site(client, origin, scheme, r), None
        errors.append(f"{scheme}: {r.error}")
    return None, "; ".join(errors)


def build(
    client: WebClient, selection: Selection, server_ip: str | None, resolver: Callable[[str], list[str]] = resolve_ipv4
) -> External:
    sites: list[Site] = []
    notes: list[str] = []
    for origin in selection.accepted:
        site, why = open_site(client, origin)
        if site is None:
            notes.append(
                tr(f"{origin.domain}: сайт не ответил ({why})", f"{origin.domain}: site did not respond ({why})")
            )
        else:
            sites.append(site)
    return External(client, sites, selection, server_ip, notes, resolver)
