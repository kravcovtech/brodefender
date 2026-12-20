"""Build the external view of a run: target domains, the server address, the opened sites."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from brodefender.collector import Collected
from brodefender.i18n import tr
from brodefender.web import domains as dom
from brodefender.web.client import WebClient
from brodefender.web.site import External, build


def server_ip(target: Any, reach: Any) -> tuple[str | None, str | None]:
    """Public IPv4 of the audited server: from the reachability probe or the SSH destination."""
    host = getattr(reach, "host", None)
    if host:
        return host, None
    if target is None:
        return None, tr("цель не задана", "target not specified")
    from brodefender import netcheck, ssh

    try:
        base = ssh.OpenSsh(target.ssh)
        if (base.effective().get("proxyjump") or ["none"])[0].lower() != "none":
            return None, tr(
                "сервер доступен через ProxyJump — его внешний адрес неизвестен",
                "server is reached via ProxyJump — its external address is unknown",
            )
        h, _port, _user = base.endpoint()
    except ssh.SshFailure as e:
        return None, tr(
            f"адрес сервера не определён: {e.reason()}",
            f"server address could not be determined: {e.reason()}",
        )
    return netcheck._public_ipv4(h)


_LOCAL_UPSTREAM = re.compile(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\]|unix:)")


def _proxies_locally(sf, server) -> bool:
    return any(
        d.name == "proxy_pass" and d.args and _LOCAL_UPSTREAM.match(d.args[0]) for d in sf.nginx.walk(server.block)
    )


def server_names(facts: dict) -> tuple[list[list[str]], list[str]]:
    """``server_name`` lists of the site's nginx blocks, and the names of all other blocks."""
    from brodefender.rules.server.facts import ServerFacts, domain_names

    c = facts.get("server")
    if not isinstance(c, Collected):
        return [], []
    sf = ServerFacts(c, facts)
    if sf.nginx is None:
        return [], []
    site = [s for s, _root in sf.site_servers()]
    if not site:  # an app behind nginx (Django, Node) has no document root: blocks with a domain proxying locally
        site = [s for s in sf.nginx.servers() if domain_names(s) and _proxies_locally(sf, s)]
        # ...only when that is one site: on a shared server the project's domains come from its files and DNS,
        # never from a neighbour's server_name (pilot 10: a panel include proxied every vhost to Apache)
        if len({tuple(domain_names(s)) for s in site}) > 1:
            site = []
    site_ids = {id(s) for s in site}
    names = [[a for d in s.find("server_name") for a in d.args] for s in site]
    others = [a for s in sf.nginx.servers() if id(s) not in site_ids for d in s.find("server_name") for a in d.args]
    return names, others


def prepare(
    project: Path,
    facts: dict,
    target: Any,
    client: WebClient | None = None,
    resolver: Callable[[str], list[str]] = dom.resolve_ipv4,
    ip: str | None = None,
) -> External:
    notes: list[str] = []
    if ip is None:
        ip, why = server_ip(target, facts.get("reach"))
        if why:
            notes.append(tr(f"IP сервера: {why}", f"Server IP: {why}"))
    site_names, other = server_names(facts)
    c = facts.get("server")
    remote = []
    if isinstance(c, Collected):
        remote = [f.data.decode("utf-8", "replace") for p, f in c.files.items()
                  if p.rsplit("/", 1)[-1] in dom.PROJECT_FILES]  # fmt: skip
    cands = [(d, tr("реестр целей", "target registry")) for d in getattr(target, "domains", None) or []]
    cands += dom.project_domains(project, remote)
    selection = dom.select(site_names, other, cands, {ip} if ip else set(), resolver)
    ext = build(client or WebClient(), selection, ip, resolver)
    ext.notes = notes + ext.notes
    return ext
