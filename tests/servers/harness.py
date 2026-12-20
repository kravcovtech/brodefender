"""Docker test servers for SSH tests (plan task 2.1).

Containers are described in ``docker-compose.yml``; SSH ports are bound to 127.0.0.1.
Snapshots are taken with ``docker exec`` so they never depend on the SSH code under test.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).parent
KEY = HERE / "common" / "keys" / "guard_test_ed25519"
CREDS = dict(
    line.split("=", 1)
    for line in (HERE / "test-credentials.env").read_text(encoding="utf-8").splitlines()
    if line and not line.startswith("#")
)


@dataclass(frozen=True)
class Server:
    service: str
    port: int
    http_port: int
    os: str  # ubuntu | alma
    profile: str  # clean | dirty


SERVERS = {
    "ubuntu-clean": Server("ubuntu-clean", 2201, 8201, "ubuntu", "clean"),
    "ubuntu-dirty": Server("ubuntu-dirty", 2202, 8202, "ubuntu", "dirty"),
    "alma-clean": Server("alma-clean", 2203, 8203, "alma", "clean"),
    "alma-dirty": Server("alma-dirty", 2204, 8204, "alma", "dirty"),
    "ubuntu-web": Server("ubuntu-web", 2205, 8205, "ubuntu", "web"),
    "ubuntu-hacked": Server("ubuntu-hacked", 2206, 8206, "ubuntu", "hacked"),
}


def _compose(*args: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "-f", str(HERE / "docker-compose.yml"), *args],
        check=check,
        capture_output=capture,
        text=True,
        encoding="utf-8",
        timeout=900,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"},
    )


def docker_available() -> bool:
    if not shutil.which("docker") or not KEY.exists():
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            return s.recv(4).startswith(b"SSH")
    except OSError:
        return False


def ensure_key() -> None:
    """The test key is not committed: generate it on a fresh checkout (images bake in the .pub)."""
    if not KEY.exists():
        KEY.parent.mkdir(exist_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "guard-test", "-f", str(KEY)], check=True)
    if os.name == "nt":  # Windows OpenSSH refuses a key that other accounts can read
        user = os.environ.get("USERNAME", "")
        subprocess.run(["icacls", str(KEY), "/inheritance:r", "/grant:r", f"{user}:F"], capture_output=True, check=True)


def ensure_up(timeout: float = 300) -> None:
    ensure_key()
    if not all(_port_open(s.port) for s in SERVERS.values()):
        _compose("up", "-d", "--build")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(_port_open(s.port) for s in SERVERS.values()):
            return
        time.sleep(1)
    raise RuntimeError("test servers did not start")


def snapshot(server: Server) -> list[str]:
    out = _compose("exec", "-T", server.service, "sh", "/opt/guard-test/snapshot.sh").stdout
    return out.splitlines()


def snapshot_diff(before: list[str], after: list[str]) -> list[str]:
    """Changed paths; parent-directory ctime bumps (overlayfs copy-up) are reported too."""
    a, b = set(before), set(after)
    return sorted({line.split("\t", 1)[0] for line in a ^ b})
