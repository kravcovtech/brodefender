"""SSH access to the audited server (plan task 2.5, spec section 5).

* Key and agent login go through the owner's OpenSSH (``ssh.exe`` on Windows), so the
  connection behaves like a manual ``ssh <alias>``: ``~/.ssh/config``, ``IdentityFile``,
  ``ProxyJump`` and the agent all apply. ``BatchMode=yes``: OpenSSH never waits for input.
* Password login (only when the key is refused and a password is known from the project or
  the OS keyring) goes through asyncssh. ProxyJump is not supported on this path.
* Host keys: the owner's known_hosts plus Guard's own ``~/.brodefender/known_hosts``. An unknown key
  is never accepted silently: :func:`check_host_key` raises :class:`HostKeyUnknown` with the
  fingerprints, and only :func:`trust_host_keys` (after the owner confirms) writes Guard's file.
  The owner's ``~/.ssh/known_hosts`` is never written.
* Privilege escalation is ``sudo -n`` only: a sudo password is never asked for.

``BRODEFENDER_SSH`` (or legacy ``GUARD_SSH``) overrides the ssh binary, ``BRODEFENDER_SSH_CONFIG``
(or legacy ``GUARD_SSH_CONFIG``) the client config file (tests).
"""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol

import anyio.to_thread
from pydantic import SecretStr

from brodefender.i18n import tr
from brodefender.registry import SshTarget, brodefender_home

ErrorKind = Literal[
    "timeout",
    "refused",
    "no_host",
    "unreachable",
    "auth",
    "key_perms",
    "host_key_unknown",
    "host_key_changed",
    "no_ssh",
    "other",
]
Privilege = Literal["root", "sudo", "user"]

CONNECT_TIMEOUT = 15  # seconds, TCP + handshake
RUN_TIMEOUT = 120  # seconds, one remote command

_NO_AUTH = [
    "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
    "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no", "-o", "IdentityAgent=none",
]  # fmt: skip

_ERRORS: list[tuple[ErrorKind, re.Pattern[str]]] = [
    ("host_key_changed", re.compile(r"REMOTE HOST IDENTIFICATION HAS CHANGED|Host key for .* has changed", re.I)),
    ("host_key_unknown", re.compile(r"No \S+ host key is known|Host key verification failed", re.I)),
    ("key_perms", re.compile(r"UNPROTECTED PRIVATE KEY FILE|bad permissions", re.I)),
    ("auth", re.compile(r"Permission denied|Too many authentication failures", re.I)),
    ("timeout", re.compile(r"timed out", re.I)),
    ("refused", re.compile(r"Connection refused", re.I)),
    ("no_host", re.compile(r"Could not resolve hostname|Name or service not known|No such host", re.I)),
    ("unreachable", re.compile(r"No route to host|Network is unreachable|Connection closed by|reset by peer", re.I)),
]

REASONS: dict[ErrorKind, str] = {
    "timeout": "таймаут подключения",
    "refused": "порт SSH закрыт (соединение отклонено)",
    "no_host": "имя хоста не найдено в DNS",
    "unreachable": "сервер недоступен по сети или закрыл соединение",
    "auth": "вход не выполнен: ключ (и пароль, если есть) не подошли",
    "key_perms": (
        "OpenSSH отверг файл ключа: он доступен другим пользователям. Windows: "
        'icacls <ключ> /inheritance:r /grant:r "%USERNAME%:R"; Linux/macOS: chmod 600 <ключ>'
    ),
    "host_key_unknown": "ключ хоста не подтверждён владельцем — подключение не выполнялось",
    "host_key_changed": (
        "ключ хоста ИЗМЕНИЛСЯ по сравнению с known_hosts — возможна подмена сервера, подключение не выполнялось"
    ),
    "no_ssh": "не найден клиент OpenSSH (ssh)",
    "other": "ошибка SSH",
}


REASONS_EN: dict[ErrorKind, str] = {
    "timeout": "connection timed out",
    "refused": "SSH port closed (connection refused)",
    "no_host": "hostname not found in DNS",
    "unreachable": "server is unreachable over the network or closed the connection",
    "auth": "authentication failed: key (and password, if configured) did not work",
    "key_perms": (
        "OpenSSH rejected the key file: permissions are too open. Windows: "
        'icacls <key> /inheritance:r /grant:r "%USERNAME%:R"; Linux/macOS: chmod 600 <key>'
    ),
    "host_key_unknown": "host key not confirmed by owner — connection aborted",
    "host_key_changed": ("host key CHANGED compared to known_hosts — possible server spoofing, connection aborted"),
    "no_ssh": "OpenSSH client (ssh) not found",
    "other": "SSH error",
}


def reason_text(kind: ErrorKind) -> str:
    return tr(REASONS[kind], REASONS_EN[kind])


class SshFailure(Exception):
    def __init__(self, kind: ErrorKind, detail: str = "") -> None:
        super().__init__(f"{kind}: {detail}")
        self.kind = kind
        self.detail = detail

    def reason(self) -> str:
        tail = f" ({self.detail})" if self.detail and self.kind in ("other", "unreachable") else ""
        return reason_text(self.kind) + tail


@dataclass(frozen=True)
class HostKey:
    fingerprint: str  # SHA256:...
    key_type: str  # ED25519, RSA, ECDSA
    line: str  # known_hosts line, as OpenSSH wrote it


class HostKeyUnknown(SshFailure):
    def __init__(self, keys: list[HostKey], host: str, display: str | None = None) -> None:
        super().__init__("host_key_unknown", ", ".join(k.fingerprint for k in keys))
        self.keys = keys
        self.host = host  # whose key (SshTarget.label()): the target itself or its ProxyJump host
        self.display = display or host  # for people: alias with the real address


@dataclass
class RunResult:
    rc: int
    stdout: bytes
    stderr: bytes


class Connection(Protocol):
    method: Literal["key", "password"]

    async def run(self, command: str, stdin: bytes | None = None, timeout: float = RUN_TIMEOUT) -> RunResult: ...

    async def close(self) -> None: ...


# ------------------------------------------------------------------ binaries and config


_HOP = re.compile(r"^(?:(?P<user>[^@\s]+)@)?(?P<host>\[[^\]]+\]|[^:\s]+)(?::(?P<port>\d+))?$")
_UNSAFE_SHELL_CHARS = re.compile(r"[;&|`$()<>'\"\r\n\\]")


def _chmod_private(path: Path, mode: int) -> None:
    """Restrict permissions on POSIX (no-op on Windows)."""
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, mode)


def _quote_kh_paths(files: list[str]) -> str:
    """Format UserKnownHostsFile value so paths with spaces survive OpenSSH option parsing."""
    return " ".join(f'"{f}"' if any(ch.isspace() for ch in f) else f for f in files)


def _quote_proxy_cmd(parts: list[str]) -> str:
    """Safely quote a ProxyCommand argv for the platform shell used by OpenSSH."""
    if os.name == "nt":
        return subprocess.list2cmdline(parts)
    return shlex.join(parts)


def ssh_binary() -> str:
    if raw := (os.environ.get("BRODEFENDER_SSH") or os.environ.get("GUARD_SSH")):
        return raw
    if sys.platform == "win32":
        system = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
        if system.is_file():
            return str(system)
    found = shutil.which("ssh")
    if not found:
        raise SshFailure("no_ssh")
    return found


def keygen_binary() -> str:
    exe = "ssh-keygen.exe" if sys.platform == "win32" else "ssh-keygen"
    sibling = Path(ssh_binary()).with_name(exe)
    found = str(sibling) if sibling.is_file() else shutil.which("ssh-keygen")
    if not found:
        raise SshFailure("no_ssh", "ssh-keygen")
    return found


def config_file() -> Path | None:
    raw = os.environ.get("BRODEFENDER_SSH_CONFIG") or os.environ.get("GUARD_SSH_CONFIG")
    return Path(raw) if raw else None


def guard_known_hosts() -> Path:
    return brodefender_home() / "known_hosts"


def _fwd(p: str | Path) -> str:
    return str(p).replace("\\", "/")


def classify(stderr: str) -> SshFailure:
    for kind, rx in _ERRORS:
        if rx.search(stderr):
            return SshFailure(kind)
    first = next((ln.strip() for ln in stderr.splitlines() if ln.strip()), "")
    return SshFailure("other", first[:200])


# ------------------------------------------------------------------ OpenSSH


@dataclass
class OpenSsh:
    target: SshTarget
    method: Literal["key", "password"] = "key"
    _effective: dict[str, list[str]] | None = field(default=None, repr=False)

    def dest(self) -> list[str]:
        args: list[str] = []
        cfg = config_file()
        if cfg:
            args += ["-F", _fwd(cfg)]
        if self.target.port:
            args += ["-p", str(self.target.port)]
        if self.target.user:
            args += ["-l", self.target.user]
        if self.target.identity_file:
            args += ["-i", _fwd(Path(self.target.identity_file).expanduser())]
        return [*args, self.target.host]

    def _exec(self, args: list[str], stdin: bytes | None = None, timeout: float = CONNECT_TIMEOUT + 5) -> RunResult:
        try:
            p = subprocess.run(  # noqa: S603 — fixed argv, no shell
                [ssh_binary(), *args],
                input=stdin if stdin is not None else b"",
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise SshFailure("timeout") from e
        except OSError as e:
            raise SshFailure("no_ssh", type(e).__name__) from e
        return RunResult(p.returncode, p.stdout, p.stderr)

    def effective(self) -> dict[str, list[str]]:
        """Options OpenSSH will really use for this destination (``ssh -G``)."""
        if self._effective is None:
            r = self._exec(["-G", *self.dest()])
            opts: dict[str, list[str]] = {}
            for line in r.stdout.decode("utf-8", "replace").splitlines():
                key, _, value = line.partition(" ")
                opts.setdefault(key.lower(), []).append(value.strip())
            self._effective = opts
        return self._effective

    def endpoint(self) -> tuple[str, int, str | None]:
        e = self.effective()
        host = (e.get("hostname") or [self.target.host])[0]
        port = int((e.get("port") or ["22"])[0])
        user = (e.get("user") or [None])[0]
        return host, port, user

    def display(self) -> str:
        host, port, user = self.endpoint()
        label = self.target.label()
        return label if host == self.target.host else f"{label} ({user + '@' if user else ''}{host}:{port})"

    def known_hosts_files(self) -> list[str]:
        user_files = " ".join(self.effective().get("userknownhostsfile", [])).split()
        return [*(_fwd(f) for f in user_files), _fwd(guard_known_hosts())]

    def _common(self, strict: str, known_hosts: list[str]) -> list[str]:
        return [
            "-o", "BatchMode=yes", "-o", f"ConnectTimeout={CONNECT_TIMEOUT}", "-o", f"StrictHostKeyChecking={strict}",
            "-o", "UserKnownHostsFile=" + _quote_kh_paths(known_hosts), "-T", *self._jump_args(),
        ]  # fmt: skip

    def jump(self) -> OpenSsh | None:
        """The last ProxyJump hop as its own connection, or None."""
        spec = (self.effective().get("proxyjump") or ["none"])[0]
        if spec.lower() == "none":
            return None
        hops = spec.split(",")
        for h in hops:
            if _UNSAFE_SHELL_CHARS.search(h):
                raise SshFailure(
                    "other", tr(f"недопустимые символы в ProxyJump: {h}", f"unsafe characters in ProxyJump: {h}")
                )
        m = _HOP.match(hops[-1].removeprefix("ssh://"))
        if not m:
            raise SshFailure(
                "other", tr(f"ProxyJump не разобран: {hops[-1]}", f"failed to parse ProxyJump: {hops[-1]}")
            )
        hop = OpenSsh(SshTarget(host=m["host"], user=m["user"], port=int(m["port"]) if m["port"] else None))
        hop._earlier = hops[:-1]
        return hop

    _earlier: list[str] = field(default_factory=list, repr=False)

    def _jump_args(self) -> list[str]:
        """ProxyJump rewritten as ProxyCommand: OpenSSH does not pass -o options to the jump process,
        so without this the hop would ignore BatchMode and Guard's known_hosts and could wait for input."""
        hop = self.jump()
        if hop is None:
            return []
        files = _quote_kh_paths(self.known_hosts_files())
        parts = [_fwd(ssh_binary())]
        cfg = config_file()
        if cfg:
            parts += ["-F", _fwd(cfg)]
        parts += ["-o", "BatchMode=yes", "-o", f"ConnectTimeout={CONNECT_TIMEOUT}", "-o", "StrictHostKeyChecking=yes"]
        parts += ["-o", f"UserKnownHostsFile={files}"]
        if hop._earlier:
            parts += ["-J", ",".join(hop._earlier)]
        parts += [a for a in hop.dest() if a != "-F" and a != _fwd(cfg or "")]
        parts += ["-W", "[%h]:%p"]
        return ["-o", "ProxyCommand=" + _quote_proxy_cmd(parts)]

    def check_host_key(self) -> None:
        """Return when the host key is known; raise HostKeyUnknown / SshFailure otherwise. Sends no credentials."""
        hop = self.jump()
        if hop is not None:
            hop.check_host_key()  # the jump host's key must be known first
        r = self._exec([*self._common("yes", self.known_hosts_files()), *_NO_AUTH, *self.dest(), "true"])
        err = r.stderr.decode("utf-8", "replace")
        if r.rc == 0:
            return
        failure = classify(err)
        if failure.kind == "auth":
            return  # reached authentication: the host key was accepted
        if failure.kind == "host_key_unknown":
            raise HostKeyUnknown(self.probe_keys(), self.target.label(), self.display())
        raise failure

    def probe_keys(self) -> list[HostKey]:
        """Fetch the host key into a scratch file (no credentials are offered) and fingerprint it."""
        probe = brodefender_home() / f"probe-{uuid.uuid4().hex}"
        probe.parent.mkdir(parents=True, exist_ok=True)
        try:
            args = [*self._common("accept-new", [_fwd(probe)]), "-o", "HashKnownHosts=no", *_NO_AUTH]
            self._exec([*args, *self.dest(), "true"])
            if not probe.is_file():
                raise SshFailure("other", tr("ключ хоста не получен", "failed to fetch host key"))
            lines = [ln for ln in probe.read_text(encoding="utf-8").splitlines() if ln.strip()]
            fp = subprocess.run(  # noqa: S603
                [keygen_binary(), "-l", "-E", "sha256", "-f", str(probe)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            ).stdout.splitlines()
        finally:
            probe.unlink(missing_ok=True)
        keys = []
        for line, info in zip(lines, fp, strict=False):
            parts = info.split()
            if len(parts) >= 2:
                keys.append(HostKey(fingerprint=parts[1], key_type=parts[-1].strip("()"), line=line))
        if not keys:
            raise SshFailure("other", tr("ключ хоста не получен", "failed to fetch host key"))
        return keys

    def run_sync(self, command: str, stdin: bytes | None = None, timeout: float = RUN_TIMEOUT) -> RunResult:
        r = self._exec([*self._common("yes", self.known_hosts_files()), *self.dest(), command], stdin, timeout)
        if r.rc == 255:
            failure = classify(r.stderr.decode("utf-8", "replace"))
            if failure.kind != "other":
                raise failure
        return r

    async def run(self, command: str, stdin: bytes | None = None, timeout: float = RUN_TIMEOUT) -> RunResult:
        return await anyio.to_thread.run_sync(lambda: self.run_sync(command, stdin, timeout))

    async def close(self) -> None:
        return None


def trust_host_keys(keys: list[HostKey]) -> None:
    """Append confirmed keys to Guard's own known_hosts (never to the owner's file)."""
    path = guard_known_hosts()
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private(path.parent, 0o700)
    existing = set(path.read_text(encoding="utf-8").splitlines()) if path.is_file() else set()
    new = [k.line for k in keys if k.line not in existing]
    if new:
        with path.open("a", encoding="utf-8", newline="\n") as f:
            f.writelines(line + "\n" for line in new)
        _chmod_private(path, 0o600)


def forget_host_key(target: SshTarget) -> bool:
    """Remove matching host key lines for *target* from BroDefender's own known_hosts."""
    path = guard_known_hosts()
    if not path.is_file():
        return False
    names: set[str] = set()

    def _add_host(host: str, port: int | None) -> None:
        h = host.strip().lower()
        if not h:
            return
        if port and port != 22:
            names.add(f"[{h}]:{port}")
        else:
            names.add(h)
            names.add(f"[{h}]:22")

    _add_host(target.host, target.port)
    try:
        r_host, r_port, _r_user = OpenSsh(target).endpoint()
        _add_host(r_host, r_port)
    except SshFailure:
        pass

    lines = path.read_text(encoding="utf-8").splitlines()
    kept: list[str] = []
    removed = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            kept.append(line)
            continue
        first_field = stripped.split(None, 1)[0]
        hosts_in_line = {h.lower() for h in first_field.split(",")}
        if hosts_in_line & names:
            removed = True
            continue
        kept.append(line)
    if removed:
        tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8", newline="\n")
        _chmod_private(tmp, 0o600)
        tmp.replace(path)
    return removed


# ------------------------------------------------------------------ password (asyncssh)


class PasswordSsh:
    method: Literal["key", "password"] = "password"

    def __init__(self, conn: object) -> None:
        self._conn = conn

    @classmethod
    async def open(cls, base: OpenSsh, password: SecretStr) -> PasswordSsh:
        import asyncssh  # local: only the password path needs it

        if base.effective().get("proxyjump", ["none"])[0] != "none":
            raise SshFailure(
                "other",
                tr(
                    "вход по паролю через ProxyJump не поддерживается",
                    "password login via ProxyJump is not supported",
                ),
            )
        host, port, user = base.endpoint()
        files = [f for f in base.known_hosts_files() if Path(f).is_file()]
        try:
            conn = await asyncssh.connect(
                host,
                port,
                username=user,
                password=password.get_secret_value(),
                known_hosts=asyncssh.read_known_hosts(files) if files else (),
                client_keys=None,
                agent_path=None,
                preferred_auth="password,keyboard-interactive",
                config=None,
                connect_timeout=CONNECT_TIMEOUT,
            )
        except asyncssh.PermissionDenied as e:
            raise SshFailure("auth") from e
        except asyncssh.HostKeyNotVerifiable as e:
            raise SshFailure("host_key_unknown") from e
        except TimeoutError as e:
            raise SshFailure("timeout") from e
        except ConnectionRefusedError as e:
            raise SshFailure("refused") from e
        except OSError as e:
            raise SshFailure("unreachable", type(e).__name__) from e
        except asyncssh.Error as e:
            raise SshFailure("other", type(e).__name__) from e
        return cls(conn)

    async def run(self, command: str, stdin: bytes | None = None, timeout: float = RUN_TIMEOUT) -> RunResult:
        try:
            r = await self._conn.run(command, input=stdin or b"", encoding=None, timeout=timeout, check=False)  # type: ignore[attr-defined]
        except TimeoutError as e:
            raise SshFailure("timeout") from e
        return RunResult(r.exit_status if r.exit_status is not None else 255, r.stdout or b"", r.stderr or b"")

    async def close(self) -> None:
        self._conn.close()  # type: ignore[attr-defined]
        await self._conn.wait_closed()  # type: ignore[attr-defined]


# ------------------------------------------------------------------ entry points (patched in tests)


async def check_host_key(target: SshTarget) -> None:
    await anyio.to_thread.run_sync(OpenSsh(target).check_host_key)


async def connect(target: SshTarget, password: SecretStr | None = None) -> Connection:
    """Key/agent login through OpenSSH; password login only if the key was refused and a password is known."""
    base = OpenSsh(target)
    try:
        r = await base.run("echo brodefender-ok", timeout=CONNECT_TIMEOUT + 10)
        if b"brodefender-ok" in r.stdout:
            return base
        raise SshFailure("other", r.stderr.decode("utf-8", "replace").strip()[:200])
    except SshFailure as e:
        if e.kind != "auth" or password is None:
            raise
    conn = await PasswordSsh.open(base, password)
    return conn


async def privilege(conn: Connection) -> Privilege:
    r = await conn.run("id -u; sudo -n true </dev/null >/dev/null 2>&1 && echo brodefender-sudo-ok", timeout=30)
    out = r.stdout.decode("utf-8", "replace").split()
    if out[:1] == ["0"]:
        return "root"
    return "sudo" if "brodefender-sudo-ok" in out else "user"
