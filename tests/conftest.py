"""Shared fixtures."""

from __future__ import annotations

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from brodefender.rules import base


@pytest.fixture(autouse=True)
def _isolated_rule_registry() -> Iterator[None]:
    """Rules registered inside a test must not leak into other tests."""
    saved = dict(base._REGISTRY)
    yield
    base._REGISTRY.clear()
    base._REGISTRY.update(saved)


@pytest.fixture(scope="session")
def test_servers():
    """Docker test servers (tests/servers). Skips SSH tests when Docker is unavailable."""
    from tests.servers import harness

    if not harness.docker_available():
        pytest.skip("Docker test servers unavailable")
    harness.ensure_up()
    return harness


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never read the owner's ~/.ssh/config or write the owner's ~/.brodefender."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("BRODEFENDER_HOME", str(home / ".brodefender"))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))


@pytest.fixture(autouse=True)
def _no_network_ssh(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path_factory) -> None:
    """Only @pytest.mark.ssh tests may open SSH connections; others get a clear offline failure."""
    if request.node.get_closest_marker("ssh"):
        cfg = tmp_path_factory.mktemp("sshcfg") / "config"
        cfg.write_text("", encoding="utf-8")
        monkeypatch.setenv("GUARD_SSH_CONFIG", str(cfg))  # never the owner's ~/.ssh/config
        return
    from brodefender import ssh

    async def offline(*args, **kwargs):
        raise ssh.SshFailure("other", "сеть отключена в тестах")

    monkeypatch.setattr(ssh, "check_host_key", offline)
    monkeypatch.setattr(ssh, "connect", offline)


@pytest.fixture(autouse=True)
def _offline_feeds(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """No vulnerability feed is contacted unless the test is marked @pytest.mark.live."""
    if not request.node.get_closest_marker("live"):
        monkeypatch.setenv("BRODEFENDER_OFFLINE", "1")
    from brodefender.vulndata import fetch, refdata

    fetch.set_default_fetcher(None)
    for f in (refdata.bitrix, refdata.iocs, refdata.panels):
        f.cache_clear()


@pytest.fixture(scope="session")
def project_copies(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Fixture projects copied out of the source tree: an audit writes .brodefender/reports into the audited project."""
    dst = tmp_path_factory.mktemp("projects")
    shutil.copytree(Path(__file__).parent / "data" / "projects", dst, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".brodefender"))  # fmt: skip
    return dst
