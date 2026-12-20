"""Open the SSH session for an audit run (plan task 2.5): host key, password source, privilege.

Called from the ``audit`` tool body after the target is decided. Never asks for a password:
it comes from the project file where it already lies, or from the OS keyring
(``brodefender-mcp set-password <target>``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from mcp.server.elicitation import AcceptedElicitation, CancelledElicitation, DeclinedElicitation
from pydantic import SecretStr

from brodefender import secrets, ssh
from brodefender.access import discover
from brodefender.i18n import tr
from brodefender.interaction import NeedInput
from brodefender.masking import Masker
from brodefender.registry import TargetRecord
from brodefender.sshconfig import SshConfig
from brodefender.stack import LocalSource
from brodefender.targeting import HostKeyConfirm, HostKeyState, host_key_message, remember_host_key


@dataclass
class ServerAccess:
    status: Literal["skip", "connected", "failed", "need_input"]
    target: TargetRecord | None = None
    conn: ssh.Connection | None = None
    method: str | None = None
    privilege: ssh.Privilege | None = None
    password_from: str | None = None  # "проект: file:line" | "хранилище ОС"
    reason: str | None = None
    message: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.status == "connected":
            how = tr("по паролю", "with password") if self.method == "password" else tr("по ключу", "with key")
            src = (
                tr(f" (пароль: {self.password_from})", f" (password: {self.password_from})")
                if self.password_from
                else ""
            )
            return tr(
                f"подключение {how}{src}, права: {self.privilege}",
                f"connected {how}{src}, privilege: {self.privilege}",
            )
        if self.status == "failed" and self.target is not None:
            return tr(
                f"{self.reason}; цель {self.target.ssh.label()}, доступ: {self.target.source_hint()}",
                f"{self.reason}; target {self.target.ssh.label()}, access: {self.target.source_hint()}",
            )
        return self.reason or ""


def find_password(project: Path, rec: TargetRecord, masker: Masker) -> tuple[SecretStr | None, str | None]:
    found = discover(LocalSource(project), SshConfig.load(), masker)
    for c in found.candidates:
        if c.password is not None and rec.ssh.same_as(
            type(rec.ssh)(host=c.host, port=c.port, user=c.user, via_alias=c.via_alias)
        ):
            src = c.sources[0] if c.sources else "?"
            return c.password, tr(f"проект: {src}", f"project: {src}")
    pw = secrets.get_password(rec.name, rec.ssh.label(), rec.ssh.host)
    if pw is not None:
        masker.add_secret(pw.get_secret_value(), "password")
        return pw, tr("хранилище ОС", "OS credential store")
    return None, None


async def _confirm_host_key(rec: TargetRecord, answer: object, trust_arg: str | None) -> ServerAccess | None:
    """None when the host key is now known; a ServerAccess (failed/need_input) otherwise."""
    if isinstance(answer, AcceptedElicitation) and not isinstance(answer.data, HostKeyConfirm):
        answer = answer.data  # the SDK wraps a resolver's plain value (HostKeyState / NeedInput)
    if isinstance(answer, HostKeyState):
        if answer.status == "known":
            return None
        if answer.status == "error":
            return ServerAccess(status="failed", target=rec, reason=answer.reason)
        if answer.status == "unknown" and answer.trusted_by_arg and trust_arg:
            return await _trust(rec, trust_arg)
        return ServerAccess(status="failed", target=rec, reason=ssh.reason_text("host_key_unknown"))
    if isinstance(answer, NeedInput):
        return ServerAccess(status="need_input", target=rec, message=answer.message, fields=answer.fields)
    if isinstance(answer, CancelledElicitation):
        try:
            await ssh.check_host_key(rec.ssh)
            return None
        except ssh.HostKeyUnknown as e:
            fps = [k.fingerprint for k in e.keys]
            return ServerAccess(
                status="need_input",
                target=rec,
                message=tr("Форма закрыта без ответа. ", "Form closed without an answer. ")
                + host_key_message(e.display, fps),
                fields={
                    "trust_host_key": tr(
                        f"{fps[0]} — передайте, только если пользователь подтвердил отпечаток",
                        f"{fps[0]} — pass only if the user confirmed the fingerprint",
                    )
                },
            )
        except ssh.SshFailure as e:
            return ServerAccess(status="failed", target=rec, reason=e.reason())
    if isinstance(answer, DeclinedElicitation):
        return ServerAccess(status="failed", target=rec, reason=ssh.reason_text("host_key_unknown"))
    if isinstance(answer, AcceptedElicitation) and isinstance(answer.data, HostKeyConfirm):
        if not answer.data.trust:
            return ServerAccess(status="failed", target=rec, reason=ssh.reason_text("host_key_unknown"))
        return await _trust(rec, answer.data.fingerprint)
    return ServerAccess(status="failed", target=rec, reason=ssh.reason_text("host_key_unknown"))


async def _trust(rec: TargetRecord, fingerprint: str) -> ServerAccess | None:
    """Re-read the key and save it only if it is still the one the owner confirmed."""
    try:
        await ssh.check_host_key(rec.ssh)
        return None
    except ssh.HostKeyUnknown as e:
        keys = [k for k in e.keys if k.fingerprint == fingerprint]
        if not keys:
            return ServerAccess(
                status="failed",
                target=rec,
                reason=tr(
                    "ключ хоста сменился между показом и подтверждением — подключение не выполнялось",
                    "host key changed between display and confirmation — connection aborted",
                ),
            )
        ssh.trust_host_keys(keys)
        if e.host == rec.ssh.label():
            remember_host_key(rec, fingerprint)
    except ssh.SshFailure as e:
        return ServerAccess(status="failed", target=rec, reason=e.reason())
    try:  # a ProxyJump host may have been confirmed first; the target's own key may still be unknown
        await ssh.check_host_key(rec.ssh)
    except ssh.HostKeyUnknown as e:
        fps = [k.fingerprint for k in e.keys]
        return ServerAccess(
            status="need_input",
            target=rec,
            message=tr("Ключ промежуточного хоста принят. ", "Jump host key accepted. ")
            + host_key_message(e.display, fps),
            fields={
                "trust_host_key": tr(
                    f"{fps[0]} — передайте, только если пользователь подтвердил отпечаток",
                    f"{fps[0]} — pass only if the user confirmed the fingerprint",
                )
            },
        )
    except ssh.SshFailure as e:
        return ServerAccess(status="failed", target=rec, reason=e.reason())
    return None


async def establish(
    rec: TargetRecord | None, hostkey: object, trust_arg: str | None, project: Path, masker: Masker
) -> ServerAccess:
    if rec is None:
        return ServerAccess(status="skip")
    problem = await _confirm_host_key(rec, hostkey, trust_arg)
    if problem is not None:
        return problem
    password, password_from = find_password(project, rec, masker)
    try:
        conn = await ssh.connect(rec.ssh, password)
        priv = await ssh.privilege(conn)
    except ssh.SshFailure as e:
        reason = e.reason()
        if e.kind == "auth" and password is None:
            reason += tr(
                f". Если вход по паролю: сохраните его командой `brodefender-mcp set-password {rec.name}` "
                "в своём терминале — в чат пароль не передавайте",
                f". For password login, save it with `brodefender-mcp set-password {rec.name}` "
                "in your terminal — never paste passwords in chat",
            )
        return ServerAccess(status="failed", target=rec, reason=reason)
    return ServerAccess(
        status="connected",
        target=rec,
        conn=conn,
        method=conn.method,
        privilege=priv,
        password_from=password_from if conn.method == "password" else None,
    )
