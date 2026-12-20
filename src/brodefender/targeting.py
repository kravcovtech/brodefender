"""Which server to audit (plan task 2.4, spec sections 5-6).

:func:`plan_target` is pure: it looks at the registry, what discovery found in the project and
the ``target`` argument, and says what is known and what must be asked. Resolvers built on it
ask at most two questions — which server (several found) and whether a target unrelated to the
project may be audited. The tool body then applies the answers with :func:`apply_plan`; the
registry is written only there, because resolvers may re-run on every protocol round.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Literal

from mcp.server.elicitation import AcceptedElicitation, CancelledElicitation, DeclinedElicitation
from mcp.server.mcpserver import Context, Elicit, Resolve
from pydantic import BaseModel, Field, create_model

from brodefender import ssh
from brodefender.access import Discovery, discover
from brodefender.i18n import Lang, is_en, tr, use_lang
from brodefender.interaction import NeedInput, supports_form, unpack
from brodefender.masking import Masker
from brodefender.project import ProjectAnswer, ProjectDir, ProjectForm, resolve_project
from brodefender.registry import Registry, SshTarget, TargetRecord, record_from_candidate
from brodefender.sshconfig import SshConfig
from brodefender.stack import LocalSource

_MANUAL = re.compile(r"^(?:(?P<user>[\w.-]+)@)?(?P<host>[\w.-]+|\[[0-9a-f:]+\])(?::(?P<port>\d{1,5}))?$", re.I)


class TargetPlan(BaseModel):
    status: Literal["skip", "none", "chosen", "choice", "manual"]
    project: str | None = None
    chosen: TargetRecord | None = None
    options: list[TargetRecord] = Field(default_factory=list)  # discovered, to be registered
    notes: list[str] = Field(default_factory=list)
    needs_save: bool = False  # chosen/options are new or changed and must be saved
    ask_access: bool = False  # nothing found: ask the owner for host/port/user/key/web root (task 2.7)
    web_root_hint: str | None = None  # the one site directory the project docs name (not strict: nginx confirms it)


class Overrides(BaseModel):
    """Values the owner passed explicitly (tool arguments); they win over discovery and are remembered."""

    identity_file: str | None = None
    web_root: str | None = None

    def apply(self, rec: TargetRecord) -> TargetRecord:
        upd: dict = {}
        if self.web_root and (self.web_root != rec.web_root or not rec.web_root_by_user):
            upd["web_root"] = self.web_root
            upd["web_root_by_user"] = True
        if self.identity_file and self.identity_file != rec.ssh.identity_file:
            upd["ssh"] = rec.ssh.model_copy(update={"identity_file": self.identity_file})
        return rec.model_copy(update=upd) if upd else rec


def _manual_record(project: str, target: str, cfg: SshConfig) -> TargetRecord | None:
    if cfg.has_alias(target):
        ssh = SshTarget(host=target, via_alias=True)
    else:
        m = _MANUAL.match(target.strip())
        if not m:
            return None
        ssh = SshTarget(host=m["host"], user=m["user"], port=int(m["port"]) if m["port"] else None)
    return TargetRecord(project=project, name=ssh.label(), ssh=ssh, basis=tr("указано вручную", "specified manually"))


def plan_target(
    project: str,
    discovery: Discovery,
    registry: Registry,
    target: str | None,
    cfg: SshConfig,
    overrides: Overrides | None = None,
) -> TargetPlan:
    plan = _plan(str(Path(project).resolve()), discovery, registry, target, cfg)
    plan = plan.model_copy(update={"web_root_hint": discovery.web_root_hint(project)})
    if plan.chosen is not None and not plan.chosen.web_root and plan.web_root_hint:
        plan = plan.model_copy(update={"chosen": plan.chosen.model_copy(update={"web_root": plan.web_root_hint})})
    ov = overrides or Overrides()
    if plan.chosen is not None:
        changed = ov.apply(plan.chosen)
        if changed is not plan.chosen:
            plan = plan.model_copy(update={"chosen": changed, "needs_save": True})
    return plan


def _plan(project: str, discovery: Discovery, registry: Registry, target: str | None, cfg: SshConfig) -> TargetPlan:
    options = [record_from_candidate(project, c) for c in discovery.candidates]
    notes = list(discovery.notes)

    if target:
        rec = registry.find(project, target)
        if rec:
            return TargetPlan(status="chosen", project=project, chosen=rec, notes=notes)
        t = target.lower()
        hit = next((o for o in options if t in (o.name.lower(), o.ssh.host.lower())), None)
        if hit:
            return TargetPlan(
                status="chosen", project=project, chosen=hit, options=options, notes=notes, needs_save=True
            )
        manual = _manual_record(project, target, cfg)
        if manual is None:
            return TargetPlan(
                status="none",
                project=project,
                notes=[*notes, tr(f"цель «{target}» не распознана", f'target "{target}" not recognized')],
            )
        return TargetPlan(status="manual", project=project, chosen=manual, notes=notes)

    default = registry.default_for(project)
    if default:
        known = registry.for_project(project)
        fresh = [o for o in options if not any(o.ssh.same_as(k.ssh) for k in known)]
        notes += [
            tr(
                f"в проекте найден сервер не из реестра: {o.describe()}",
                f"unregistered server found in project: {o.describe()}",
            )
            for o in fresh
        ]
        return TargetPlan(status="chosen", project=project, chosen=default, notes=notes)
    known = registry.for_project(project)
    if len(known) == 1:
        return TargetPlan(status="chosen", project=project, chosen=known[0], notes=notes, needs_save=True)
    pool = _merge_known(known, options)
    if not pool:
        if registry.has_no_server(project):
            return TargetPlan(
                status="none",
                project=project,
                notes=[*notes, tr("владелец указал, что сервера нет", "owner indicated there is no server")],
            )
        return TargetPlan(status="none", project=project, notes=notes, ask_access=True)
    if len(pool) == 1:
        return TargetPlan(status="chosen", project=project, chosen=pool[0], options=pool, notes=notes, needs_save=True)
    return TargetPlan(status="choice", project=project, options=pool, notes=notes)


def _merge_known(known: list[TargetRecord], found: list[TargetRecord]) -> list[TargetRecord]:
    pool = list(known)
    pool += [f for f in found if not any(f.ssh.same_as(k.ssh) for k in known)]
    return sorted(pool, key=lambda r: (r.env != "prod", r.name))


# ------------------------------------------------------------------ resolvers


def _project_path(answer: object) -> str | None:
    kind, data = unpack(answer)
    if kind != "value":
        return None
    raw = data.path if isinstance(data, ProjectDir | ProjectForm) else None
    p = Path(raw).expanduser() if raw else None
    return str(p.resolve()) if p and p.is_dir() else None


def resolve_target_plan(
    project: Annotated[ProjectAnswer, Resolve(resolve_project)],
    target: str | None,
    scope: str,
    identity_file: str | None,
    web_root: str | None,
    lang: Lang | None = None,
) -> TargetPlan:
    with use_lang(lang):
        path = _project_path(project)
        if path is None or scope not in ("all", "server"):
            return TargetPlan(status="skip", project=path)
        cfg = SshConfig.load()
        found = discover(LocalSource(Path(path)), cfg, Masker())  # passwords re-read later with the run's masker
        ov = Overrides(identity_file=identity_file, web_root=web_root)
        return plan_target(path, found, Registry.load(), target, cfg, ov)


class AccessForm(BaseModel):
    host: str = Field(description="Адрес сервера (IP или домен) или алиас из ~/.ssh/config")
    port: int = Field(default=22, description="Порт SSH")
    user: str = Field(default="", description="Пользователь SSH")
    identity_file: str = Field(default="", description="Путь к закрытому ключу (пусто — ключи и агент по умолчанию)")
    web_root: str = Field(default="", description="Каталог сайта на сервере (пусто — определить по nginx)")
    allowed: bool = Field(default=False, description="У меня есть право проверять этот сервер")


def _access_form_schema() -> type[AccessForm]:
    if not is_en():
        return AccessForm
    return create_model(
        "AccessForm",
        __base__=AccessForm,
        host=(str, Field(description="Server address (IP or domain) or alias from ~/.ssh/config")),
        port=(int, Field(default=22, description="SSH port")),
        user=(str, Field(default="", description="SSH user")),
        identity_file=(
            str,
            Field(default="", description="Path to private key (leave empty for default keys and agent)"),
        ),
        web_root=(
            str,
            Field(default="", description="Site directory on the server (leave empty to detect from nginx)"),
        ),
        allowed=(bool, Field(default=False, description="I am authorized to audit this server")),
    )


AccessAnswer = AcceptedElicitation[AccessForm] | DeclinedElicitation | CancelledElicitation | TargetPlan | NeedInput

ACCESS_FIELDS = {
    "target": "user@host:port сервера или алиас из ~/.ssh/config",
    "identity_file": "путь к закрытому ключу (необязательно)",
    "web_root": "каталог сайта на сервере (необязательно: определится по nginx)",
    "confirm_target": "true — пользователь подтвердил право проверять этот сервер",
}


def _access_fields() -> dict[str, str]:
    return {
        "target": tr(
            "user@host:port сервера или алиас из ~/.ssh/config",
            "server user@host:port or alias from ~/.ssh/config",
        ),
        "identity_file": tr("путь к закрытому ключу (необязательно)", "path to private key (optional)"),
        "web_root": tr(
            "каталог сайта на сервере (необязательно: определится по nginx)",
            "site directory on server (optional: detected from nginx)",
        ),
        "confirm_target": tr(
            "true — пользователь подтвердил право проверять этот сервер",
            "true — user confirmed authorization to audit this server",
        ),
    }


def resolve_access(
    plan: Annotated[TargetPlan, Resolve(resolve_target_plan)],
    scope: str,
    ctx: Context,
    lang: Lang | None = None,
) -> TargetPlan | NeedInput | Elicit[AccessForm]:
    """Nothing found in the project or the registry: ask once. Never blocks a code audit of a client without forms."""
    with use_lang(lang):
        if not plan.ask_access:
            return plan
        msg = tr(
            "В файлах проекта и в реестре нет доступа к серверу. Укажите его, чтобы проверить сервер, "
            "или нажмите «Отклонить», если у проекта нет сервера — вопрос больше не появится. "
            "Пароль сюда не вводите: он берётся из хранилища ОС (brodefender-mcp set-password <цель>).",
            "No server access found in project files or the registry. Provide it to audit the server, "
            'or click "Decline" if this project has no server — you will not be asked again. '
            "Do not enter a password here: it is read from the OS credential store (brodefender-mcp set-password <target>).",
        )
        if supports_form(ctx):
            return Elicit(msg, _access_form_schema())
        if scope == "server":
            return NeedInput(fields=_access_fields(), message=msg)
        return plan


class ServerChoice(BaseModel):
    server: str = Field(description="Какой сервер проверить")


class ManualConfirm(BaseModel):
    allowed: bool = Field(description="У меня есть право проверять этот сервер")
    owner: str = Field(default="не указан", description="Владелец: «свой» или имя клиента")


def _manual_confirm_schema() -> type[ManualConfirm]:
    if not is_en():
        return ManualConfirm
    return create_model(
        "ManualConfirm",
        __base__=ManualConfirm,
        allowed=(bool, Field(description="I am authorized to audit this server")),
        owner=(str, Field(default="not specified", description='Owner: "own" or client name')),
    )


ChoiceAnswer = AcceptedElicitation[ServerChoice] | DeclinedElicitation | CancelledElicitation | TargetPlan | NeedInput
ConfirmAnswer = AcceptedElicitation[ManualConfirm] | DeclinedElicitation | CancelledElicitation | TargetPlan | NeedInput


def _choice_schema(names: list[str]) -> type[ServerChoice]:
    lit = Literal[tuple(names)]  # type: ignore[valid-type]
    return create_model(
        "ServerChoice",
        __base__=ServerChoice,
        server=(lit, Field(description=tr("Какой сервер проверить", "Which server to audit"))),
    )


def resolve_choice(
    plan: Annotated[TargetPlan, Resolve(resolve_target_plan)],
    ctx: Context,
    lang: Lang | None = None,
) -> TargetPlan | NeedInput | Elicit[ServerChoice]:
    with use_lang(lang):
        if plan.status != "choice":
            return plan
        listing = "; ".join(o.describe() for o in plan.options)
        msg = tr(
            f"В проекте несколько серверов: {listing}. Какой проверить? Выбор запомнится.",
            f"Multiple servers found in project: {listing}. Which one should be audited? Your choice will be remembered.",
        )
        if supports_form(ctx):
            return Elicit(msg, _choice_schema([o.name for o in plan.options]))
        return NeedInput(
            fields={"target": tr("имя сервера: ", "server name: ") + ", ".join(o.name for o in plan.options)},
            message=msg,
        )


def resolve_confirm(
    plan: Annotated[TargetPlan, Resolve(resolve_target_plan)],
    confirm_target: bool,
    ctx: Context,
    lang: Lang | None = None,
) -> TargetPlan | NeedInput | Elicit[ManualConfirm]:
    with use_lang(lang):
        if plan.status != "manual" or confirm_target:
            return plan
        assert plan.chosen is not None  # noqa: S101 — manual plans always carry the record
        msg = tr(
            f"Цель {plan.chosen.ssh.label()} не найдена в файлах проекта. Проверять можно только свои серверы "
            "и серверы клиентов с их согласия. Подтвердите право на проверку.",
            f"Target {plan.chosen.ssh.label()} was not found in project files. You may only audit your own servers "
            "or client servers with their consent. Confirm authorization to audit.",
        )
        if supports_form(ctx):
            return Elicit(msg, _manual_confirm_schema())
        return NeedInput(
            fields={
                "confirm_target": tr(
                    "true — спросите пользователя, есть ли у него право проверять этот сервер",
                    "true — ask the user if they are authorized to audit this server",
                )
            },
            message=msg,
        )


# ------------------------------------------------------------------ applying answers


class TargetDecision(BaseModel):
    status: Literal["skip", "none", "chosen", "need_input", "refused"]
    target: TargetRecord | None = None
    message: str = ""
    fields: dict[str, str] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    to_save: list[TargetRecord] = Field(default_factory=list)
    make_default: bool = False
    mark_no_server: bool = False


def _from_access_form(plan: TargetPlan, access: object, scope: str) -> TargetDecision:
    notes = plan.notes
    hint = tr(
        "сервер не найден в проекте: укажите target=user@host:port (и при необходимости identity_file, web_root)",
        "server not found in project: specify target=user@host:port (and optionally identity_file, web_root)",
    )
    if isinstance(access, AcceptedElicitation) and isinstance(access.data, AccessForm):
        f = access.data
        if not f.allowed:
            return TargetDecision(
                status="refused",
                message=tr(
                    "Проверка сервера отменена: право не подтверждено.",
                    "Server audit cancelled: authorization not confirmed.",
                ),
            )
        target = f.host.strip()
        if f.user.strip() and "@" not in target:
            target = f"{f.user.strip()}@{target}"
        cfg = SshConfig.load()
        rec = _manual_record(plan.project or "", target, cfg)
        if rec is None:
            return TargetDecision(
                status="refused",
                message=tr(f"Адрес сервера не распознан: {f.host}", f"Server address not recognized: {f.host}"),
            )
        if f.port and f.port != 22 and not rec.ssh.via_alias:
            rec = rec.model_copy(update={"ssh": rec.ssh.model_copy(update={"port": f.port})})
        if plan.web_root_hint and not f.web_root.strip():
            rec = rec.model_copy(update={"web_root": plan.web_root_hint})  # from the docs, nginx confirms it
        rec = Overrides(identity_file=f.identity_file.strip() or None, web_root=f.web_root.strip() or None).apply(rec)
        rec = rec.model_copy(
            update={
                "name": rec.ssh.label(),
                "basis": tr(
                    f"указано в форме, право подтверждено {rec.added}",
                    f"entered in form, authorization confirmed {rec.added}",
                ),
            }
        )
        return TargetDecision(status="chosen", target=rec, to_save=[rec], make_default=True, notes=notes)
    if isinstance(access, DeclinedElicitation):
        if scope == "server":
            return TargetDecision(
                status="refused",
                message=tr(
                    "Проверка сервера отменена: сервер не указан.",
                    "Server audit cancelled: no server specified.",
                ),
            )
        return TargetDecision(
            status="none",
            notes=[*notes, tr("владелец указал, что сервера нет", "owner indicated there is no server")],
            mark_no_server=True,
        )
    if isinstance(access, CancelledElicitation):
        if scope == "server":
            return TargetDecision(
                status="need_input",
                message=tr("Форма закрыта без ответа.", "Form closed without an answer."),
                fields=_access_fields(),
            )
        return TargetDecision(status="none", notes=[*notes, hint])
    kind, data = unpack(access)
    if kind == "need_input":
        return TargetDecision(status="need_input", message=data.message, fields=data.fields, notes=notes)
    return TargetDecision(status="none", notes=[*notes, hint])


def decide(
    plan: TargetPlan,
    choice: object,
    confirm: object,
    confirm_target: bool = False,
    access: object = None,
    scope: str = "all",
) -> TargetDecision:
    """Combine the plan with the user's answers. Pure: resolvers call it on every round."""
    notes = plan.notes
    if plan.status == "none" and plan.ask_access:
        return _from_access_form(plan, access, scope)
    if plan.status in ("skip", "none"):
        return TargetDecision(status=plan.status, notes=notes)

    if plan.status == "choice":
        if isinstance(choice, CancelledElicitation):
            names = ", ".join(o.name for o in plan.options)
            return TargetDecision(
                status="need_input",
                message=tr(
                    "Форма закрыта без ответа. Укажите сервер в аргументе target.",
                    "Form closed without an answer. Specify the server in the target argument.",
                ),
                fields={"target": tr(f"имя сервера: {names}", f"server name: {names}")},
                notes=notes,
            )
        kind, data = unpack(choice)
        if kind == "refused":
            return TargetDecision(
                status="refused",
                message=tr(
                    "Проверка сервера отменена: сервер не выбран.",
                    "Server audit cancelled: no server selected.",
                ),
                notes=notes,
            )
        if kind == "need_input":
            return TargetDecision(status="need_input", message=data.message, fields=data.fields, notes=notes)
        picked = next(o for o in plan.options if o.name == data.server)
        return TargetDecision(status="chosen", target=picked, to_save=plan.options, make_default=True, notes=notes)

    if plan.status == "manual":
        assert plan.chosen is not None  # noqa: S101
        if confirm_target:
            owner = tr("не указан", "not specified")
        else:
            if isinstance(confirm, CancelledElicitation):
                return TargetDecision(
                    status="need_input",
                    message=tr(
                        "Форма закрыта без ответа. Подтвердите право на проверку: confirm_target=true.",
                        "Form closed without an answer. Confirm authorization to audit with confirm_target=true.",
                    ),
                    fields={
                        "confirm_target": tr(
                            "true — если у пользователя есть право проверять сервер",
                            "true — if the user is authorized to audit the server",
                        )
                    },
                    notes=notes,
                )
            kind, data = unpack(confirm)
            if kind == "need_input":
                return TargetDecision(status="need_input", message=data.message, fields=data.fields, notes=notes)
            if kind == "refused" or not isinstance(data, ManualConfirm) or not data.allowed:
                return TargetDecision(
                    status="refused",
                    message=tr(
                        "Проверка сервера отменена: право не подтверждено.",
                        "Server audit cancelled: authorization not confirmed.",
                    ),
                    notes=notes,
                )
            owner = data.owner or tr("не указан", "not specified")
        rec = plan.chosen.model_copy(
            update={
                "owner": owner,
                "basis": tr(
                    f"указано вручную, право подтверждено владельцем {plan.chosen.added}",
                    f"specified manually, authorization confirmed by owner {plan.chosen.added}",
                ),
            }
        )
        return TargetDecision(status="chosen", target=rec, to_save=[rec], notes=notes)

    assert plan.chosen is not None  # noqa: S101
    chosen = plan.chosen
    to_save = [chosen, *(o for o in plan.options if not o.ssh.same_as(chosen.ssh))] if plan.needs_save else []
    return TargetDecision(status="chosen", target=chosen, to_save=to_save, notes=notes)


def apply_plan(
    plan: TargetPlan,
    choice: object,
    confirm: object,
    confirm_target: bool = False,
    access: object = None,
    scope: str = "all",
) -> TargetDecision:
    """:func:`decide`, then write the registry when something new was decided (tool body only)."""
    d = decide(plan, choice, confirm, confirm_target, access, scope)
    if d.status == "chosen" and d.to_save and d.target is not None:
        reg = Registry.load()
        if reg.has_no_server(d.target.project):
            reg.mark_no_server(d.target.project, False)
            reg.save()
        d = d.model_copy(update={"target": _save(d.to_save, d.target, d.make_default), "to_save": []})
    if d.mark_no_server and plan.project:
        reg = Registry.load()
        reg.mark_no_server(plan.project)
        reg.save()
    return d


def _save(records: list[TargetRecord], chosen: TargetRecord, make_default: bool = False) -> TargetRecord:
    """Register ``records``; ``chosen`` becomes the default when asked to, or when the project has none."""
    reg = Registry.load()
    name = chosen.name
    for r in records:
        stored = reg.upsert(r)
        if r.ssh.same_as(chosen.ssh):
            name = stored.name
    if make_default or reg.default_for(chosen.project) is None:
        reg.set_default(chosen.project, name)
    reg.save()
    found = reg.find(chosen.project, name)
    assert found is not None  # noqa: S101 — just upserted
    return found


def remember_web_root(rec: TargetRecord, web_root: str) -> TargetRecord:
    """Found on the server (nginx): remembered so later runs and reports name it."""
    reg = Registry.load()
    stored = reg.upsert(rec.model_copy(update={"web_root": web_root, "web_root_by_user": False}))
    reg.save()
    return stored


def remember_host_key(rec: TargetRecord, fingerprint: str) -> TargetRecord:
    reg = Registry.load()
    stored = reg.upsert(rec.model_copy(update={"host_key": fingerprint}))
    reg.save()
    return stored


# ------------------------------------------------------------------ host key (task 2.5)


class HostKeyState(BaseModel):
    status: Literal["skip", "known", "unknown", "error"]
    host: str | None = None  # whose key: the target or its ProxyJump host
    fingerprints: list[str] = Field(default_factory=list)
    reason: str | None = None
    trusted_by_arg: bool = False


class HostKeyConfirm(BaseModel):
    trust: bool = Field(description="Отпечаток совпадает с ключом сервера — доверять")
    fingerprint: str = Field(description="Подтверждаемый отпечаток")


HostKeyAnswer = (
    AcceptedElicitation[HostKeyConfirm] | DeclinedElicitation | CancelledElicitation | HostKeyState | NeedInput
)


def _hostkey_schema(fingerprint: str) -> type[HostKeyConfirm]:
    return create_model(
        "HostKeyConfirm",
        __base__=HostKeyConfirm,
        trust=(
            bool,
            Field(
                description=tr(
                    "Отпечаток совпадает с ключом сервера — доверять",
                    "Fingerprint matches the server key — trust it",
                )
            ),
        ),
        fingerprint=(
            Literal[fingerprint],  # type: ignore[valid-type]
            Field(default=fingerprint, description=tr("Подтверждаемый отпечаток", "Fingerprint to confirm")),
        ),
    )


def host_key_message(host: str, fingerprints: list[str]) -> str:
    fps = ", ".join(fingerprints)
    return tr(
        f"Ключ сервера {host} ещё не известен. Отпечаток: {fps}. "
        "Сверьте его с ключом на сервере (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) или в панели хостера. "
        "Без подтверждения подключения не будет; принятый ключ сохранится в ~/.brodefender/known_hosts.",
        f"Server key for {host} is not yet known. Fingerprint: {fps}. "
        "Verify it against the server (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub) or your hosting panel. "
        "No connection will be made without confirmation; accepted keys are saved to ~/.brodefender/known_hosts.",
    )


async def resolve_host_key(
    plan: Annotated[TargetPlan, Resolve(resolve_target_plan)],
    choice: Annotated[ChoiceAnswer, Resolve(resolve_choice)],
    confirm: Annotated[ConfirmAnswer, Resolve(resolve_confirm)],
    access: Annotated[AccessAnswer, Resolve(resolve_access)],
    confirm_target: bool,
    trust_host_key: str | None,
    scope: str,
    ctx: Context,
    lang: Lang | None = None,
) -> HostKeyState | NeedInput | Elicit[HostKeyConfirm]:
    with use_lang(lang):
        d = decide(plan, choice, confirm, confirm_target, access, scope)
        if d.status != "chosen" or d.target is None:
            return HostKeyState(status="skip")
        try:
            await ssh.check_host_key(d.target.ssh)
        except ssh.HostKeyUnknown as e:
            fps = [k.fingerprint for k in e.keys]
            if trust_host_key and trust_host_key in fps:
                return HostKeyState(status="unknown", host=e.host, fingerprints=fps, trusted_by_arg=True)
            msg = host_key_message(e.display, fps)
            if supports_form(ctx):
                return Elicit(msg, _hostkey_schema(fps[0]))
            return NeedInput(
                fields={
                    "trust_host_key": tr(
                        f"{fps[0]} — передайте, только если пользователь подтвердил отпечаток",
                        f"{fps[0]} — pass only if the user confirmed the fingerprint",
                    )
                },
                message=msg,
            )
        except ssh.SshFailure as e:
            return HostKeyState(status="error", reason=e.reason())
        return HostKeyState(status="known")
