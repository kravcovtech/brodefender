"""Server passwords from the OS credential store (spec section 5).

Passwords are never asked for in chat or forms. The owner stores one once in their own
terminal: ``brodefender set-password <target>`` (input via getpass), and BroDefender reads it from
Windows Credential Manager / macOS Keychain / Secret Service through ``keyring``.
"""

from __future__ import annotations

import getpass
import sys

from pydantic import SecretStr

from brodefender.i18n import tr

SERVICE = "brodefender-mcp"


def get_password(*names: str) -> SecretStr | None:
    try:
        import keyring
        from keyring.errors import KeyringError
    except ImportError:  # pragma: no cover - keyring is a hard dependency
        return None
    for name in names:
        if not name:
            continue
        try:
            value = keyring.get_password(SERVICE, name)
        except KeyringError:
            return None
        if value:
            return SecretStr(value)
    return None


def set_password_cli(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: brodefender-mcp set-password <target>   (target: registry name, SSH alias or user@host)")
        return 2
    import keyring

    value = getpass.getpass(
        tr(
            f"Пароль SSH для {argv[0]} (ввод не отображается): ",
            f"SSH password for {argv[0]} (input hidden): ",
        )
    )
    if not value:
        print(tr("Пустой пароль не сохранён.", "Empty password was not saved."))
        return 1
    keyring.set_password(SERVICE, argv[0], value)
    print(
        tr(
            f"Сохранено в хранилище учётных данных ОС: {SERVICE} / {argv[0]}",
            f"Saved to OS credential store: {SERVICE} / {argv[0]}",
        )
    )
    return 0


def delete_password_cli(argv: list[str]) -> int:
    import keyring
    from keyring.errors import PasswordDeleteError

    try:
        keyring.delete_password(SERVICE, argv[0])
    except (PasswordDeleteError, IndexError):
        print(tr("Не найдено.", "Not found."))
        return 1
    print(tr("Удалено.", "Deleted."))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(set_password_cli(sys.argv[1:]))


# API keys for data sources (Wordfence Intelligence): stored under "secret:<name>" in the same keyring service.
SECRET_NAMES = ("wordfence",)


def get_secret(name: str) -> SecretStr | None:
    return get_password(f"secret:{name}")


def set_secret_cli(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in SECRET_NAMES:
        print(f"usage: brodefender-mcp set-secret <{'|'.join(SECRET_NAMES)}>")
        return 2
    import keyring

    value = getpass.getpass(
        tr(
            f"Ключ API {argv[0]} (ввод не отображается): ",
            f"API key for {argv[0]} (input hidden): ",
        )
    ).strip()
    if not value:
        print(tr("Пустой ключ не сохранён.", "Empty key was not saved."))
        return 1
    keyring.set_password(SERVICE, f"secret:{argv[0]}", value)
    print(
        tr(
            f"Сохранено в хранилище учётных данных ОС: {SERVICE} / secret:{argv[0]}",
            f"Saved to OS credential store: {SERVICE} / secret:{argv[0]}",
        )
    )
    return 0
