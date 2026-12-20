"""Safe HTTP client for external checks (spec С4).

* only GET, HEAD and OPTIONS, no attack payloads;
* at most :data:`RATE` requests per second for the whole run and :data:`DOMAIN_BUDGET` per host;
* an honest ``User-Agent: brodefender-audit/<version>``;
* redirects are not followed, cookies are not sent back;
* the body is read up to :data:`BODY_LIMIT` and kept only in memory (spec С7 п. 5).

TLS certificates are not verified here: the probe observes what anyone can download, the
certificate itself is judged by :mod:`brodefender.web.tls`. ``connect`` maps ``host:port`` to another
``ip:port`` (``curl --resolve``); tests use it to reach a container while keeping ``Host`` and SNI.
"""

from __future__ import annotations

import re
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from html import unescape
from urllib.parse import urlsplit, urlunsplit

import httpx

from brodefender import __version__
from brodefender.i18n import tr

UA = f"brodefender-audit/{__version__}"
RATE = 2.0  # requests (and TLS handshakes) per second, whole run
DOMAIN_BUDGET = 300  # per host per run
BODY_LIMIT = 128 * 1024
TIMEOUT = 10.0
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


@dataclass(frozen=True)
class Resp:
    """What one request returned. ``status`` 0: no HTTP answer (``error`` says why)."""

    method: str
    url: str
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status > 0

    def header(self, name: str) -> str | None:
        n = name.lower()
        return next((v for k, v in self.headers if k.lower() == n), None)

    def header_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def title(self) -> str:
        m = _TITLE.search(self.body[:16384])
        return " ".join(unescape(m.group(1).decode("utf-8", "replace")).split()) if m else ""

    @property
    def redirect(self) -> str | None:
        return self.header("location") if 300 <= self.status < 400 else None


class UnsafeRequest(ValueError):
    """A method other than GET/HEAD/OPTIONS was requested: a programming error, never sent."""


class WebClient:
    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        *,
        rate: float = RATE,
        budget: int = DOMAIN_BUDGET,
        connect: dict[str, str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = TIMEOUT,
    ) -> None:
        self.rate = rate
        self.budget = budget
        self.connect = {k.lower(): v for k, v in (connect or {}).items()}
        self.counts: Counter[str] = Counter()
        self.refused: Counter[str] = Counter()  # requests not sent because the host budget was spent
        self.sent: list[tuple[float, str, str]] = []  # (time, method, logical URL)
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = threading.Lock()
        self._http = httpx.Client(
            transport=transport,
            verify=False,  # noqa: S501 — content probe; the certificate is judged by web.tls
            timeout=timeout,
            follow_redirects=False,
            trust_env=not self.connect,
            headers={"User-Agent": UA, "Accept": "*/*"},
        )

    def close(self) -> None:
        self._http.close()

    # ------------------------------------------------------------ limits

    def take(self, host: str) -> bool:
        """Spend one unit of the host budget and wait for the global rate. False: budget exhausted."""
        key = host.lower()
        with self._lock:
            if self.counts[key] >= self.budget:
                self.refused[key] += 1
                return False
            self.counts[key] += 1
            now = self._clock()
            wait = self._next - now
            self._next = max(now, self._next) + 1 / self.rate
        if wait > 0:
            self._sleep(wait)
        return True

    def resolve(self, host: str, port: int) -> tuple[str, int]:
        """Address to connect to for ``host:port`` (test mapping or the host itself)."""
        mapped = self.connect.get(f"{host.lower()}:{port}")
        if mapped:
            ip, _, p = mapped.rpartition(":")
            return ip, int(p)
        return host, port

    # ------------------------------------------------------------ requests

    def request(self, method: str, url: str, headers: dict[str, str] | None = None, host: str | None = None) -> Resp:
        """One request. ``host`` overrides the ``Host`` header and SNI (requests to the server IP)."""
        method = method.upper()
        if method not in SAFE_METHODS:
            raise UnsafeRequest(method)
        parts = urlsplit(url)
        target = (parts.hostname or "").lower()
        if not self.take(target):
            return Resp(
                method, url, 0, error=tr("исчерпан лимит запросов на домен", "request budget for domain exhausted")
            )
        scheme = parts.scheme
        port = parts.port or (443 if scheme == "https" else 80)
        ip, real_port = self.resolve(target, port)
        hdrs = dict(headers or {})
        ext: dict[str, object] = {}
        name = host or target
        default = 443 if scheme == "https" else 80
        if ip != target or host:
            hdrs["Host"] = name if port == default else f"{name}:{port}"
            if scheme == "https":
                ext["sni_hostname"] = name
        netloc = ip if ":" not in ip else f"[{ip}]"
        real = urlunsplit((scheme, f"{netloc}:{real_port}", parts.path or "/", parts.query, ""))
        self.sent.append((self._clock(), method, url))
        self._http.cookies.clear()
        try:
            with self._http.stream(method, real, headers=hdrs, extensions=ext) as r:
                body = b""
                if method != "HEAD":
                    for chunk in r.iter_bytes():
                        body += chunk
                        if len(body) >= BODY_LIMIT:
                            body = body[:BODY_LIMIT]
                            break
                return Resp(method, url, r.status_code, tuple(r.headers.multi_items()), body)
        except httpx.HTTPError as e:
            return Resp(method, url, 0, error=f"{type(e).__name__}: {e}"[:200])

    def get(self, url: str, headers: dict[str, str] | None = None, host: str | None = None) -> Resp:
        return self.request("GET", url, headers, host)
