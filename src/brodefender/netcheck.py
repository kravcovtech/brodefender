"""Reachability of the target's ports from the owner's machine (spec С7 п. 4 and п. 12).

Only a TCP handshake to the audited server's own public IPv4 address: no protocol bytes are sent, the
socket is closed right after connect. At most ``RATE`` connections per second and ``MAX_PORTS`` per run.
Third-party port scanners are never used (spec С7 п. 12). A target reached through ProxyJump or on a
private address has no public address to probe: the result says so and the rules report «Охват».
"""

from __future__ import annotations

import ipaddress
import socket
import time

import anyio

from brodefender import ssh
from brodefender.collector import Collected
from brodefender.i18n import tr
from brodefender.registry import SshTarget
from brodefender.rules.server.db import DATA_NOAUTH, SQL
from brodefender.rules.server.facts import Reach, listeners, sshd_map
from brodefender.rules.server.srv import MGMT_SERVICES

CONNECT_TIMEOUT = 3.0
RATE = 2.0  # connections per second
MAX_PORTS = 20


def tcp_connect(ip: str, port: int, timeout: float = CONNECT_TIMEOUT) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def interesting_ports(c: Collected) -> list[int]:
    """Public TCP listeners the rules decide on: SSH, management services, data stores, panels."""
    from brodefender.vulndata.refdata import panels

    wanted = set(MGMT_SERVICES) | set(DATA_NOAUTH) | set(SQL)
    wanted |= {p for panel in panels().panels for p in panel.ports}
    sec = c.sections.get("sshd_public_user") or c.sections.get("sshd")
    if sec is not None and sec.status == "ok":
        port = sshd_map(sec.text).get("port", "22").split()[0]
        if port.isdigit():
            wanted.add(int(port))
    else:
        wanted.add(22)
    lst = c.sections.get("listen")
    found = {x.port for x in listeners(lst.text if lst is not None else "") if x.public and x.proto == "tcp"}
    return sorted(found & wanted)[:MAX_PORTS]


def _public_ipv4(host: str) -> tuple[str | None, str | None]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        return None, tr(
            f"адрес {host} не разрешается: {e.strerror or e}",
            f"failed to resolve {host}: {e.strerror or e}",
        )
    for info in infos:
        ip = str(info[4][0])
        if ipaddress.ip_address(ip).is_global:
            return ip, None
    return None, tr(
        f"адрес {host} не публичный — снаружи проверять нечего, решает только firewall",
        f"address {host} is not public — nothing to probe externally, only firewall rules apply",
    )


def _probe(target: SshTarget, ports: list[int]) -> Reach:
    base = ssh.OpenSsh(target)
    try:
        if (base.effective().get("proxyjump") or ["none"])[0].lower() != "none":
            return Reach(
                None,
                note=tr(
                    "сервер доступен через ProxyJump — его внешний адрес неизвестен",
                    "server is reached via ProxyJump — its external address is unknown",
                ),
            )
        host, _port, _user = base.endpoint()
    except ssh.SshFailure as e:
        return Reach(
            None,
            note=tr(f"адрес сервера не определён: {e.reason()}", f"server address not determined: {e.reason()}"),
        )
    ip, why = _public_ipv4(host)
    if ip is None:
        return Reach(None, note=why)
    results: dict[int, bool] = {}
    for i, port in enumerate(ports):
        if i:
            time.sleep(1 / RATE)
        results[port] = tcp_connect(ip, port)
    return Reach(ip, results)


async def probe(target: SshTarget, c: Collected) -> Reach:
    ports = interesting_ports(c)
    if not ports:
        return Reach(
            None,
            note=tr(
                "публичных портов служб, о которых решают правила, нет",
                "no public service ports relevant to audit rules",
            ),
        )
    return await anyio.to_thread.run_sync(_probe, target, ports)
