"""Which domains belong to the target (spec С6 «Домены для внешней проверки»).

A domain is checked only when
* it is a ``server_name`` of the site's nginx server blocks (a domain behind a CDN is allowed only this way), or
* it comes from the project or the registry and is a ``server_name`` on the server or resolves to the server IP.

Everything else is dropped with a note for «Охват». Names from server blocks of other sites on the same
server are not candidates: they may belong to someone else.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from brodefender.i18n import tr

MAX_DOMAINS = 6

# Project settings that hold the public URL of the site
_URL_VARS = re.compile(
    r"""^\s*(?:export\s+)?(?:APP_URL|SITE_URL|BASE_URL|PUBLIC_URL|NEXTAUTH_URL|NEXT_PUBLIC_(?:SITE|APP|BASE)_URL|WP_HOME|"""
    r"""WP_SITEURL|FRONTEND_URL)\s*=\s*["']?(https?://[^\s"'#]+)""",
    re.M,
)
_WP_DEFINE = re.compile(r"""define\(\s*['"](?:WP_HOME|WP_SITEURL)['"]\s*,\s*['"](https?://[^'"]+)['"]""")
PROJECT_FILES = (".env", ".env.production", ".env.prod", ".env.local", "wp-config.php")
_NAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+$")


@dataclass(frozen=True)
class Origin:
    domain: str
    why: str
    block: int | None = None  # index of the nginx server block that serves it
    primary: bool = True  # False: another name of an already probed server block (files are probed once)


@dataclass(frozen=True)
class Selection:
    accepted: list[Origin]
    dropped: list[tuple[str, str]]


def normalize(raw: str) -> str | None:
    """Lower-case host name, or None for IPs, wildcards, regexes, ``_``, single labels and local names."""
    host = raw.strip().lower().rstrip(".")
    if "://" in host:
        host = urlsplit(host).hostname or ""
    host = host.split(":")[0] if host.count(":") == 1 else host
    if not host or host.startswith(("~", "*", ".")) or host in ("_", "localhost"):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host.endswith((".local", ".localhost", ".internal", ".lan")):
        return None
    return host if _NAME.match(host) else None


def wildcard_match(pattern: str, host: str) -> bool:
    p = pattern.lower()
    if p.startswith("*."):
        return host.endswith(p[1:]) and host.count(".") >= p.count(".")
    if p.startswith("."):
        return host == p[1:] or host.endswith(p)
    if p.endswith(".*"):
        return host.startswith(p[:-1])
    return False


def project_domains(root: Path, extra_texts: Iterable[str] = ()) -> list[tuple[str, str]]:
    """(domain, source) pairs from the project's URL settings and the copies of them read from the server."""
    out: list[tuple[str, str]] = []
    texts = []
    for name in PROJECT_FILES:
        p = root / name
        if p.is_file():
            try:
                texts.append((name, p.read_text(encoding="utf-8", errors="replace")[:200_000]))
            except OSError:
                continue
    texts += [(tr("сервер", "server"), t) for t in extra_texts]
    for src, text in texts:
        for m in [*_URL_VARS.finditer(text), *_WP_DEFINE.finditer(text)]:
            d = normalize(m.group(1))
            if d:
                out.append((d, src))
    return out


def resolve_ipv4(host: str) -> list[str]:
    try:
        return sorted({str(i[4][0]) for i in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        return []


def select(
    site_names: list[list[str]],
    other_names: list[str],
    candidates: list[tuple[str, str]],
    server_ips: set[str],
    resolver: Callable[[str], list[str]] = resolve_ipv4,
    limit: int = MAX_DOMAINS,
) -> Selection:
    """``site_names``: ``server_name`` lists of the site's server blocks; ``other_names``: of all other blocks."""
    accepted: list[Origin] = []
    dropped: list[tuple[str, str]] = []
    seen: set[str] = set()
    blocks_done: set[int] = set()
    wild = [n for names in site_names for n in names if normalize(n) is None and n not in ("_", "")]

    def add(domain: str, why: str, block: int | None) -> None:
        if domain in seen:
            return
        seen.add(domain)
        if len(accepted) >= limit:
            dropped.append(
                (
                    domain,
                    tr(
                        f"больше {limit} доменов за проверку — не проверялся",
                        f"more than {limit} domains per audit — not checked",
                    ),
                )
            )
            return
        primary = block is None or block not in blocks_done
        if block is not None:
            blocks_done.add(block)
        accepted.append(Origin(domain, why, block, primary))

    for i, names in enumerate(site_names):
        for n in names:
            d = normalize(n)
            if d:
                add(d, tr("server_name сайта в nginx", "site server_name in nginx"), i)
    other = {d for d in (normalize(n) for n in other_names) if d}
    for raw, src in candidates:
        d = normalize(raw)
        if d is None or d in seen:
            continue
        if any(wildcard_match(w, d) for w in wild):
            add(d, tr(f"{src}; подходит под server_name сайта", f"{src}; matches site server_name"), None)
            continue
        ips = resolver(d)
        hit = sorted(set(ips) & server_ips)
        if hit:
            add(d, tr(f"{src}; резолвится на IP сервера {hit[0]}", f"{src}; resolves to server IP {hit[0]}"), None)
        elif d in other:
            add(d, tr(f"{src}; server_name на сервере", f"{src}; server_name on server"), None)
        else:
            seen.add(d)
            if not server_ips:
                why = tr(
                    "IP сервера неизвестен, а в server_name сайта домена нет",
                    "server IP is unknown and domain is not in site server_name",
                )
            elif ips:
                why = tr(
                    f"резолвится на {', '.join(ips[:3])}, а не на IP сервера, и нет в server_name",
                    f"resolves to {', '.join(ips[:3])}, not the server IP, and is not in server_name",
                )
            else:
                why = tr("не резолвится и нет в server_name", "does not resolve and is not in server_name")
            dropped.append(
                (
                    d,
                    tr(
                        f"{why} (источник: {src}) — не проверялся: домен может не принадлежать цели",
                        f"{why} (source: {src}) — not checked: domain may not belong to target",
                    ),
                )
            )
    return Selection(accepted, dropped)
