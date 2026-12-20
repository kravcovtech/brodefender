"""Network access and on-disk cache for vulnerability data (plan tasks 3.1-3.3, 3.6).

Every source goes through :func:`load`: fresh cache → network → stale cache (with its date) →
:class:`DataUnavailable`. The caller turns ``DataUnavailable`` into a «не проверено» coverage
item, never into «чисто» (spec section 10).

``BRODEFENDER_OFFLINE=1`` forbids the network (tests and air-gapped runs); a fetcher with an explicit
``httpx`` transport (recorded responses in tests) is never offline.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx

from brodefender import __version__
from brodefender.i18n import tr
from brodefender.registry import brodefender_home

USER_AGENT = f"brodefender-mcp/{__version__} (local security audit)"
TIMEOUT = 60.0


class DataUnavailable(Exception):
    def __init__(self, source: str, reason: str) -> None:
        super().__init__(f"{source}: {reason}")
        self.source = source
        self.reason = reason


@dataclass
class Loaded:
    data: Any
    fetched_at: datetime
    origin: Literal["network", "cache", "stale"]
    note: str | None = None  # why stale data was used


class Fetcher:
    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self.transport = transport
        self.offline = transport is None and os.environ.get("BRODEFENDER_OFFLINE") == "1"
        self._client: httpx.Client | None = None

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                transport=self.transport,
                timeout=TIMEOUT,
                follow_redirects=True,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def get_json(self, url: str, **kw: Any) -> Any:
        return self._json("GET", url, **kw)

    def post_json(self, url: str, payload: Any, **kw: Any) -> Any:
        return self._json("POST", url, json=payload, **kw)

    def _json(self, method: str, url: str, **kw: Any) -> Any:
        if self.offline:
            raise DataUnavailable(
                url, tr("сеть отключена (BRODEFENDER_OFFLINE=1)", "network disabled (BRODEFENDER_OFFLINE=1)")
            )
        try:
            r = self.client.request(method, url, **kw)
        except httpx.TimeoutException as e:
            raise DataUnavailable(url, tr("таймаут", "timeout")) from e
        except httpx.HTTPError as e:
            raise DataUnavailable(
                url, tr(f"нет связи ({type(e).__name__})", f"connection failed ({type(e).__name__})")
            ) from e
        if r.status_code in (401, 403):
            raise DataUnavailable(
                url,
                tr(
                    f"доступ запрещён (HTTP {r.status_code}), нужен ключ API",
                    f"access denied (HTTP {r.status_code}), API key required",
                ),
            )
        if r.status_code >= 400:
            raise DataUnavailable(url, f"HTTP {r.status_code}")
        try:
            return r.json()
        except ValueError as e:
            raise DataUnavailable(url, tr("ответ не JSON", "response is not JSON")) from e


_default: Fetcher | None = None


def default_fetcher() -> Fetcher:
    global _default
    if _default is None or (
        _default.transport is None and _default.offline != (os.environ.get("BRODEFENDER_OFFLINE") == "1")
    ):
        _default = Fetcher()  # an injected fetcher (recorded responses) is kept as is
    return _default


def set_default_fetcher(f: Fetcher | None) -> None:
    """Tests inject a fetcher with recorded responses."""
    global _default
    _default = f


class Cache:
    def __init__(self, source: str) -> None:
        self.dir = brodefender_home() / "cache" / source

    def _path(self, key: str) -> Path:
        return self.dir / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")

    def get(self, key: str) -> tuple[Any, datetime] | None:
        p = self._path(key)
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
            return rec["data"], datetime.fromisoformat(rec["fetched_at"])
        except (OSError, ValueError, KeyError):
            return None

    def put(self, key: str, data: Any, fetched_at: datetime | None = None) -> datetime:
        ts = fetched_at or datetime.now(UTC)
        self.dir.mkdir(parents=True, exist_ok=True)
        p = self._path(key)
        tmp = p.with_name(f"{p.name}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps({"key": key, "fetched_at": ts.isoformat(), "data": data}), encoding="utf-8")
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
        tmp.replace(p)
        return ts


def load(source: str, key: str, fetch: Callable[[], Any], max_age: timedelta, force: bool = False) -> Loaded:
    cache = Cache(source)
    cached = cache.get(key)
    now = datetime.now(UTC)
    if cached and not force and now - cached[1] < max_age:
        return Loaded(cached[0], cached[1], "cache")
    try:
        data = fetch()
    except DataUnavailable as e:
        if cached:
            return Loaded(
                cached[0],
                cached[1],
                "stale",
                tr(
                    f"обновить не удалось ({e.reason}), данные из кэша",
                    f"refresh failed ({e.reason}), using cached data",
                ),
            )
        raise DataUnavailable(source, tr(f"{e.reason}; кэша нет", f"{e.reason}; no cache available")) from e
    return Loaded(data, cache.put(key, data), "network")
