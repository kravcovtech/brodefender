"""Stage 2.5: passwords live only in the OS keyring; the CLI stores them via getpass."""

from __future__ import annotations

import keyring
import pytest
from keyring.backend import KeyringBackend

from brodefender import secrets


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.store.get((service, username))

    def set_password(self, service, username, password):
        self.store[(service, username)] = password

    def delete_password(self, service, username):
        self.store.pop((service, username), None)


@pytest.fixture
def ring() -> MemoryKeyring:
    saved = keyring.get_keyring()
    r = MemoryKeyring()
    keyring.set_keyring(r)
    yield r
    keyring.set_keyring(saved)


def test_set_password_cli_uses_getpass_and_keyring(ring, monkeypatch, capsys) -> None:
    monkeypatch.setattr(secrets.getpass, "getpass", lambda prompt: "Cli-Secret-Value-9")
    assert secrets.set_password_cli(["prod-shop"]) == 0
    assert ring.store[("brodefender-mcp", "prod-shop")] == "Cli-Secret-Value-9"
    assert "Cli-Secret-Value-9" not in capsys.readouterr().out
    assert secrets.get_password("missing", "prod-shop").get_secret_value() == "Cli-Secret-Value-9"
    assert secrets.get_password("missing") is None


def test_set_password_cli_rejects_empty_and_bad_usage(ring, monkeypatch) -> None:
    monkeypatch.setattr(secrets.getpass, "getpass", lambda prompt: "")
    assert secrets.set_password_cli(["x"]) == 1 and not ring.store
    assert secrets.set_password_cli([]) == 2
