"""BroDefender MCP server: stdio entry point and tool definitions.

Tools are thin adapters: they validate input, call the audit engine and return a
compact summary. Full results go to files under ``<project>/.brodefender/reports``.
"""

import sys
from pathlib import Path
from typing import Annotated, Literal

import anyio.to_thread
from mcp.server.elicitation import AcceptedElicitation, CancelledElicitation, DeclinedElicitation
from mcp.server.mcpserver import Context, Elicit, MCPServer, Resolve
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field, create_model

from brodefender import __version__, collector, dbclient, history, netcheck, ssh, stack
from brodefender.engine import run_audit
from brodefender.i18n import Lang, is_en, resolve_lang, t, tr, use_lang
from brodefender.interaction import NeedInput, form_fields, supports_form, unpack
from brodefender.masking import Masker
from brodefender.models import CoverageItem
from brodefender.project import (
    ProjectAnswer,
    ProjectDir,
    ProjectForm,
    find_project,
    project_form_schema,
    resolve_project,
)
from brodefender.registry import Registry
from brodefender.server_access import establish
from brodefender.targeting import (
    AccessAnswer,
    ChoiceAnswer,
    ConfirmAnswer,
    HostKeyAnswer,
    TargetPlan,
    apply_plan,
    remember_web_root,
    resolve_access,
    resolve_choice,
    resolve_confirm,
    resolve_host_key,
    resolve_target_plan,
)
from brodefender.vulndata.bundle import load_bundle, update_all
from brodefender.web.prepare import prepare as prepare_external

Scope = Literal["all", "code", "server", "external"]

mcp = MCPServer(
    "brodefender",
    instructions=(
        "BroDefender audits a project, its server (over SSH, read-only) and its website "
        "(safe external GET/HEAD/OPTIONS checks), then writes report.md, tz.md and findings.json into "
        "<project>/.brodefender/reports/. Always pass `project_path` with the active workspace directory "
        "when calling `audit`, `audit_diff`, `accept_risk`, or `targets`. "
        "Never ask the user for passwords in chat: BroDefender reads them from project files "
        "or the OS credential store (`brodefender set-password <target>`)."
    ),
)


class ToolResult(BaseModel):
    """Common envelope returned by every tool."""

    status: Literal["ok", "need_input", "error", "not_implemented"]
    message: str
    data: dict = Field(default_factory=dict)


def _project_from(answer: object) -> tuple[Path | None, ToolResult | None]:
    if isinstance(answer, CancelledElicitation):
        # Form closed without an answer (or cancelled by the client): fall back to asking in chat.
        return None, ToolResult(
            status="need_input",
            message=tr(
                "Форма закрыта без ответа. Укажите путь к проекту в аргументе project_path.",
                "Form closed without an answer. Specify the project path in the project_path argument.",
            ),
            data={"fields": form_fields(project_form_schema())},
        )
    kind, data = unpack(answer)
    if kind == "refused":
        return None, ToolResult(
            status="error",
            message=tr(
                "Проверка отменена: папка проекта не указана.",
                "Audit cancelled: project folder not specified.",
            ),
        )
    if kind == "need_input":
        return None, ToolResult(status="need_input", message=data.message, data={"fields": data.fields})
    raw = data.path if isinstance(data, ProjectDir | ProjectForm) else None
    path = Path(raw).expanduser() if raw else None
    if path is None or not path.is_dir():
        return None, ToolResult(
            status="error",
            message=tr(f"Папка проекта не найдена: {raw}", f"Project folder not found: {raw}"),
        )
    return path.resolve(), None


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run BroDefender security audit",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=True,
    )
)
async def audit(
    project_path: str | None = None,
    scope: Scope = "all",
    target: str | None = None,
    confirm_target: bool = False,
    trust_host_key: str | None = None,
    identity_file: str | None = None,
    web_root: str | None = None,
    lang: Lang | None = None,
    project: Annotated[ProjectAnswer, Resolve(resolve_project)] = None,  # type: ignore[assignment]
    plan: Annotated[TargetPlan, Resolve(resolve_target_plan)] = None,  # type: ignore[assignment]
    choice: Annotated[ChoiceAnswer, Resolve(resolve_choice)] = None,  # type: ignore[assignment]
    confirm: Annotated[ConfirmAnswer, Resolve(resolve_confirm)] = None,  # type: ignore[assignment]
    access_form: Annotated[AccessAnswer, Resolve(resolve_access)] = None,  # type: ignore[assignment]
    hostkey: Annotated[HostKeyAnswer, Resolve(resolve_host_key)] = None,  # type: ignore[assignment]
) -> ToolResult:
    """Run a security audit of the current project, its server and its website.

    Args:
        project_path: Project folder (active workspace directory; falls back to IDE workspace env).
        scope: What to check: all, code, server or external.
        target: Registry target name, SSH alias or user@host:port, to override auto-discovery.
        confirm_target: Set to true only after the user confirmed in chat that they may audit a
            target that is not found in the project files.
        trust_host_key: SHA256 fingerprint of a new server host key, passed only after the user
            compared it with the server and confirmed it in chat.
        identity_file: Private key for the server, when the project does not say which one.
        web_root: Site directory on the server, when it cannot be found from the project or nginx.
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        path, problem = _project_from(project)
        if problem:
            return problem
        assert path is not None  # noqa: S101 — narrowed by _project_from
        decision = apply_plan(plan, choice, confirm, confirm_target, access_form, scope)
        if decision.status == "need_input":
            return ToolResult(status="need_input", message=decision.message, data={"fields": decision.fields})
        if decision.status == "refused":
            return ToolResult(status="error", message=decision.message)
        masker = Masker()
        access = await establish(decision.target, hostkey, trust_host_key, path, masker)
        if access.status == "need_input":
            return ToolResult(status="need_input", message=access.message, data={"fields": access.fields})
        connection = None
        if access.status in ("connected", "failed"):
            connection = CoverageItem(
                subject="server:connection",
                status="checked" if access.status == "connected" else "not_checked",
                reason=access.summary(),
            )
        facts: dict = {}
        server_coverage: list[CoverageItem] = []
        try:
            if access.conn is not None and scope in ("all", "server"):
                web_root = access.target.web_root if access.target else None
                try:
                    strict = bool(access.target and access.target.web_root_by_user)
                    data = await collector.collect(access.conn, access.privilege, web_root, strict=strict)
                except ssh.SshFailure as e:
                    server_coverage = collector.coverage(None, web_root, e.reason())
                else:
                    facts["server"] = data
                    if data.web_root_source == "app" and data.web_root:  # the docs root was not the site (pilot 9.2)
                        web_root = None  # remembered below like a root found in nginx
                    root = web_root or data.web_root
                    if root:
                        facts["server_stack"] = stack.detect(collector.RemoteSource(data, root))
                    if access.target and not web_root and data.web_root:
                        access.target = remember_web_root(access.target, data.web_root)
                    server_coverage = collector.coverage(data, web_root)
                    facts["db_probe"] = await dbclient.probe_grants(access.conn, data, root, masker)
                    facts["cms_state"] = await dbclient.cms_state(access.conn, data, root, masker)
                    if access.target is not None:
                        facts["reach"] = await netcheck.probe(access.target.ssh, data)
            bundle = None
            if scope != "external":
                bundle = await anyio.to_thread.run_sync(load_bundle)
                facts["vulndata"] = bundle
            the_target = access.target or decision.target
            if scope in ("all", "external"):
                if the_target is None:
                    facts["external_note"] = tr(
                        "цель не определена — проверяются только домены цели, а их неоткуда взять",
                        "target is not defined — only target domains are checked, and none are known",
                    )
                else:
                    facts["external"] = await anyio.to_thread.run_sync(
                        lambda: prepare_external(path, facts, the_target)
                    )
            result = await anyio.to_thread.run_sync(
                lambda: run_audit(
                    path,
                    scope,
                    masker,
                    target=the_target,
                    target_notes=decision.notes,
                    connection=connection,
                    privilege=access.privilege,
                    server_coverage=server_coverage,
                    facts=facts,
                    sources=bundle.sources if bundle else None,
                    data_coverage=bundle.coverage if bundle else None,
                    lang=lang,
                )
            )
        finally:
            if access.conn is not None:
                await access.conn.close()
            if "external" in facts:
                facts["external"].client.close()
        s = result.summary()
        s["connection"] = access.summary() or None
        if "server" in facts:
            s["server"] = {
                "sections": {n: sec.status for n, sec in facts["server"].sections.items()},
                "files": len(facts["server"].files),
                "stack": [f"{st.name} {st.version or ''}".strip() for st in facts.get("server_stack", [])],
            }
        s["target"] = decision.target.describe() if decision.target else None
        lg = resolve_lang(lang)
        return ToolResult(
            status="ok",
            message=t(
                "audit_msg",
                lg,
                run_id=s["run_id"],
                p0=s["counts"]["P0"],
                p1=s["counts"]["P1"],
                p2=s["counts"]["P2"],
                inc=t("yes" if s["incident"] else "no", lg),
                nc=s["not_checked"],
                dir=s["report_dir"],
            ),
            data=masker.mask_obj(s),  # tool answers go through the same filter as reports (С4)
        )


class _FormCheck(BaseModel):
    works: bool = Field(description="Отметьте, если видите эту форму")


def _form_check_schema() -> type[_FormCheck]:
    if not is_en():
        return _FormCheck
    return create_model(
        "_FormCheck",
        __base__=_FormCheck,
        works=(bool, Field(description="Check this box if you see this form")),
    )


async def _ask_form_check(ask_form: bool, ctx: Context, lang: Lang | None = None) -> NeedInput | Elicit[_FormCheck]:
    with use_lang(lang):
        if not ask_form:
            return NeedInput(fields={}, message="skipped")
        if supports_form(ctx):
            return Elicit(
                tr(
                    "BroDefender selftest: формы ввода работают. Отметьте галочку и подтвердите.",
                    "BroDefender selftest: input forms work. Check the box and confirm.",
                ),
                _form_check_schema(),
            )
        return NeedInput(
            fields={},
            message=tr("клиент не объявил поддержку форм", "client did not declare form support"),
        )


@mcp.tool(
    annotations=ToolAnnotations(
        title="BroDefender diagnostics",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def selftest(
    ctx: Context,
    ask_form: bool = True,
    lang: Lang | None = None,
    form: Annotated[
        AcceptedElicitation[_FormCheck] | DeclinedElicitation | CancelledElicitation | NeedInput,
        Resolve(_ask_form_check),
    ] = None,  # type: ignore[assignment]
) -> ToolResult:
    """Diagnostics: version, protocol, client capabilities, detected project folder, form check.

    Args:
        ask_form: Show a test form to the user. False only reports what the client declared.
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        caps = ctx.client_capabilities
        found = find_project(None)
        kind, data = unpack(form)
        form_result = {
            "value": tr("форма показана и подтверждена", "form shown and confirmed"),
            "need_input": tr("формы не поддерживаются клиентом", "forms not supported by client"),
        }.get(kind, tr("форма показана, пользователь отказался", "form shown, user declined"))
        if isinstance(form, CancelledElicitation):
            form_result = tr(
                "форма отменена (закрыта без ответа или клиентом)",
                "form cancelled (closed without answer or by client)",
            )
        elif isinstance(form, DeclinedElicitation):
            form_result = tr(
                "форма показана, пользователь нажал «Отклонить»",
                'form shown, user clicked "Decline"',
            )
        if kind == "need_input" and data.message == "skipped":
            form_result = tr(
                "форма не запрашивалась (ask_form=false)",
                "form was not requested (ask_form=false)",
            )
        if kind == "value" and isinstance(data, _FormCheck) and not data.works:
            form_result = tr("форма показана, галочка не отмечена", "form shown, checkbox not checked")
        return ToolResult(
            status="ok",
            message=f"brodefender {__version__}: {form_result}",
            data={
                "version": __version__,
                "python": sys.version.split()[0],
                "protocol": ctx.protocol_version,
                "client_elicitation": {
                    "form": bool(caps and caps.elicitation and caps.elicitation.form is not None),
                    "url": bool(caps and caps.elicitation and caps.elicitation.url is not None),
                    "declared": bool(caps and caps.elicitation),
                },
                "project_dir": found.model_dump() if found else None,
                "form_check": form_result,
            },
        )


def _project_or_input(project_path: str | None) -> tuple[Path | None, ToolResult | None]:
    found = find_project(project_path)
    if found:
        return Path(found.path), None
    msg = (
        tr(f"Папка «{project_path}» не найдена.", f'Folder "{project_path}" not found.')
        if project_path
        else tr("Не удалось определить папку проекта.", "Could not determine the project folder.")
    )
    return None, ToolResult(
        status="need_input",
        message=msg + tr(" Передайте путь в аргументе project_path.", " Pass the path in the project_path argument."),
        data={"fields": form_fields(project_form_schema())},
    )


def _brief(f) -> dict:
    return {"id": f.id, "title": f.title, "priority": f.priority.value}


@mcp.tool(
    annotations=ToolAnnotations(
        title="Compare two BroDefender audit runs",
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def audit_diff(
    project_path: str | None = None,
    from_run: str | None = None,
    to_run: str | None = None,
    lang: Lang | None = None,
) -> ToolResult:
    """Compare two audit runs: fixed, new and remaining findings.

    Args:
        project_path: Project folder (active workspace directory; falls back to IDE workspace env).
        from_run: Older run id (folder name under .brodefender/reports). Defaults to the previous run.
        to_run: Newer run id. Defaults to the latest run.
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        project, ask = _project_or_input(project_path)
        if ask:
            return ask
        dirs = history.run_dirs(project)
        pick = {}
        for key, rid in (("from", from_run), ("to", to_run)):
            if rid:
                d = history.find_run(project, rid)
                if d is None:
                    avail = ", ".join(x.name for x in dirs) or tr("нет", "none")
                    return ToolResult(
                        status="error",
                        message=tr(
                            f"Проверки {rid} нет. Есть: {avail}.",
                            f"Run {rid} not found. Available: {avail}.",
                        ),
                    )
                pick[key] = d
        new_dir = pick.get("to") or (dirs[-1] if dirs else None)
        older = [d for d in dirs if d != new_dir and (new_dir is None or dirs.index(d) < dirs.index(new_dir))]
        old_dir = pick.get("from") or (older[-1] if older else None)
        if new_dir is None or old_dir is None:
            return ToolResult(
                status="error",
                message=tr(
                    "Для сравнения нужны две проверки этого проекта.",
                    "Two audit runs of this project are needed for comparison.",
                ),
            )
        ch = history.compare(history.load_run(old_dir), history.load_run(new_dir))
        c = ch.counts()
        msg = (
            tr(
                f"{old_dir.name} → {new_dir.name}: исправлено {c['fixed']}, новое {c['new']}, осталось {c['remaining']}",
                f"{old_dir.name} → {new_dir.name}: fixed {c['fixed']}, new {c['new']}, remaining {c['remaining']}",
            )
            + (
                tr(f", не перепроверено {c['not_rechecked']}", f", not rechecked {c['not_rechecked']}")
                if c["not_rechecked"]
                else ""
            )
            + (tr(f", принято {c['accepted']}", f", accepted {c['accepted']}") if c["accepted"] else "")
            + "."
        )
        return ToolResult(
            status="ok",
            message=msg,
            data=Masker().mask_obj(
                {
                    "from": old_dir.name,
                    "to": new_dir.name,
                    "counts": c,
                    **{
                        k: [_brief(f) for f in getattr(ch, k)]
                        for k in ("fixed", "new", "remaining", "not_rechecked", "accepted")
                    },
                }
            ),
        )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Accept a finding as a known risk",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
)
async def accept_risk(
    finding_id: str,
    reason: str,
    review_date: str,
    project_path: str | None = None,
    lang: Lang | None = None,
) -> ToolResult:
    """Accept a finding as a known risk so it no longer appears in the remediation spec.
    Only the owner decides this: call it when the user explicitly asked to accept a specific finding.

    Args:
        finding_id: Finding id (BDF-…) or fingerprint from the latest run.
        reason: Why the owner accepts the risk.
        review_date: Date (YYYY-MM-DD, in the future) when the acceptance must be reviewed.
        project_path: Project folder (active workspace directory; falls back to IDE workspace env).
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        project, ask = _project_or_input(project_path)
        if ask:
            return ask
        try:
            rec = history.accept(project, finding_id, reason, review_date)
        except history.AcceptError as e:
            return ToolResult(status="error", message=str(e))
        return ToolResult(
            status="ok",
            message=tr(
                f"Принято: {rec.rule_id} — {rec.title}, пересмотр {rec.review_date}. Со следующей проверки находка "
                f"не попадёт в ТЗ; запись — {history.ACCEPT_FILE.as_posix()}.",
                f"Accepted: {rec.rule_id} — {rec.title}, review {rec.review_date}. Starting with the next run this finding "
                f"will be excluded from the remediation plan; recorded in {history.ACCEPT_FILE.as_posix()}.",
            ),
            data={"accepted": rec.model_dump(exclude_none=True)},
        )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Manage project server targets",
        read_only_hint=False,
        destructive_hint=True,
        idempotent_hint=False,
        open_world_hint=False,
    )
)
async def targets(
    action: Literal["list", "show", "forget"] = "list",
    name: str | None = None,
    project_path: str | None = None,
    lang: Lang | None = None,
) -> ToolResult:
    """List, show or forget entries of the target registry (~/.brodefender/targets.yaml) for the project.
    forget deletes the entry: call it only when the user asked to forget that server.

    Args:
        action: list, show or forget.
        name: Target name (or host) for show/forget.
        project_path: Project folder (active workspace directory; falls back to IDE workspace env).
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        project, ask = _project_or_input(project_path)
        if ask:
            return ask
        reg = Registry.load()
        recs = reg.for_project(project)
        if action == "list":
            rows = [
                {
                    "name": rec.name,
                    "env": rec.env,
                    "server": rec.ssh.label(),
                    "default": rec.default,
                    "domains": rec.domains,
                    "source": rec.source_hint(),
                }
                for rec in recs
            ]
            listing = "; ".join(
                rec.describe() + (tr(" — по умолчанию", " — default") if rec.default else "") for rec in recs
            )
            return ToolResult(
                status="ok",
                message=tr(f"Целей: {len(recs)}. {listing}", f"Targets: {len(recs)}. {listing}").strip(),
                data={"targets": rows},
            )
        if not name:
            return ToolResult(
                status="need_input",
                message=tr("Укажите имя цели в аргументе name.", "Specify the target name in the name argument."),
                data={"choices": [rec.name for rec in recs]},
            )
        rec = reg.find(project, name)
        if rec is None:
            avail = ", ".join(r.name for r in recs) or tr("нет", "none")
            return ToolResult(
                status="error",
                message=tr(f"Цели «{name}» нет. Есть: {avail}.", f'Target "{name}" not found. Available: {avail}.'),
            )
        if action == "show":
            data = rec.model_dump(mode="json", exclude={"password_source"})
            data["password_source"] = (
                tr("указан", "configured") if rec.password_source else None
            )  # where the password is, not the password
            return ToolResult(status="ok", message=rec.describe(), data={"target": data})
        reg.forget(project, rec.name)
        reg.save()
        ssh.forget_host_key(rec.ssh)
        return ToolResult(
            status="ok",
            message=tr(
                f"Цель {rec.describe()} удалена из реестра. Ключ хоста забыт вместе с ней.",
                f"Target {rec.describe()} removed from registry. Its host key was forgotten as well.",
            ),
        )


@mcp.tool(
    annotations=ToolAnnotations(
        title="Refresh cached vulnerability feeds",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=True,
    )
)
async def update_data(lang: Lang | None = None) -> ToolResult:
    """Refresh cached vulnerability data now: CISA KEV, endoflife.date, WordPress (api.wordpress.org,
    Wordfence Intelligence when its key is set), and every package version already in the OSV cache.
    Audits refresh stale data by themselves; call this before working offline.

    Args:
        lang: Output language ("ru" by default, or "en").
    """
    with use_lang(lang):
        report = await anyio.to_thread.run_sync(update_all)
        bad = report["unavailable"]
        ok = ", ".join(f"{s['name']} ({(s['as_of'] or '?')[:10]})" for s in report["sources"]) or tr("ничего", "none")
        msg = tr(
            f"Обновлено: {ok}. OSV: обновлено пакетов в кэше — {report['osv_cached_packages_refreshed']}.",
            f"Updated: {ok}. OSV: cached packages refreshed — {report['osv_cached_packages_refreshed']}.",
        )
        if bad:
            msg += tr(" Недоступно: ", " Unavailable: ") + "; ".join(f"{b['source']}: {b['reason']}" for b in bad)
        return ToolResult(status="ok" if report["sources"] else "error", message=msg, data=report)


_CLI_HELP = """BroDefender {version} — read-only cross-IDE security audit MCP server & CLI.

Usage:
  brodefender                              Start MCP server over stdio
  brodefender setup [--ide antigravity|claude|codex|cursor|all] [--command CMD] [--home DIR]
                                           Install BroDefender skill/plugin & MCP config into IDEs
  brodefender set-password <target>        Save SSH password into the OS credential store (keyring)
  brodefender delete-password <target>     Remove SSH password from the OS credential store
  brodefender set-secret <name>            Save optional API secret (e.g. wordfence) into keyring
  brodefender --version | -V               Print BroDefender version and exit
  brodefender --help | -h                  Show this help message and exit
"""


def main(argv: list[str] | None = None) -> None:
    """Console entry point: run the server over stdio, or a maintenance command."""
    from brodefender import secrets, setup_ide

    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] in (["-h"], ["--help"], ["help"]):
        print(_CLI_HELP.format(version=__version__).rstrip())
        sys.exit(0)
    if args[:1] in (["-V"], ["--version"], ["version"]):
        print(f"brodefender {__version__}")
        sys.exit(0)
    if args[:1] == ["setup"]:
        sys.exit(setup_ide.setup_cli(args[1:]))
    if args[:1] == ["set-password"]:
        sys.exit(secrets.set_password_cli(args[1:]))
    if args[:1] == ["set-secret"]:
        sys.exit(secrets.set_secret_cli(args[1:]))
    if args[:1] == ["delete-password"]:
        sys.exit(secrets.delete_password_cli(args[1:]))
    if args:
        print(f"brodefender: unknown command {' '.join(args)!r}. Run 'brodefender --help' for usage.", file=sys.stderr)
        sys.exit(2)
    mcp.run("stdio")


if __name__ == "__main__":
    main()
