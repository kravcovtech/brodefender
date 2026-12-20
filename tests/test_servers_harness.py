"""Stage 2.1: test servers are reachable and the snapshot detects changes."""

from __future__ import annotations

import subprocess

import pytest

pytestmark = pytest.mark.ssh


def ssh(h, server, user: str, command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "ssh",
            "-F",
            "/dev/null",
            "-i",
            str(h.KEY),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-p",
            str(server.port),
            f"{user}@127.0.0.1",
            command,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("name", ["ubuntu-clean", "alma-dirty"])
def test_key_login_and_sudo_profiles(test_servers, name: str) -> None:
    server = test_servers.SERVERS[name]
    assert ssh(test_servers, server, "deployer", "sudo -n true").returncode == 0
    assert ssh(test_servers, server, "siteuser", "sudo -n true").returncode != 0
    assert ssh(test_servers, server, "siteuser", "id -un").stdout.strip() == "siteuser"


def test_snapshot_stable_and_sensitive(test_servers) -> None:
    server = test_servers.SERVERS["ubuntu-clean"]
    before = test_servers.snapshot(server)
    ssh(test_servers, server, "deployer", "sudo -n cat /etc/shadow >/dev/null; ls -la /var/www/site >/dev/null")
    assert test_servers.snapshot_diff(before, test_servers.snapshot(server)) == []
    ssh(test_servers, server, "siteuser", "touch /tmp/guard-harness-probe")
    try:
        assert "/tmp/guard-harness-probe" in test_servers.snapshot_diff(before, test_servers.snapshot(server))
    finally:
        ssh(test_servers, server, "siteuser", "rm -f /tmp/guard-harness-probe")
