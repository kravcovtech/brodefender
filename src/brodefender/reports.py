"""Write report.md, tz.md and findings.json for a run (spec section 13).

Everything written goes through the run's :class:`Masker` and its fail-closed gate.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
from collections.abc import Iterable
from pathlib import Path

from brodefender.apps.leaks import SAFE_GIT
from brodefender.history import Changes, is_active
from brodefender.i18n import Lang, resolve_lang, t, tr, use_lang
from brodefender.masking import Masker
from brodefender.models import AuditRun, Confidence, Finding, Priority, is_readiness

REPORTS_DIR = Path(".brodefender") / "reports"


def _chmod_private(path: Path, mode: int) -> None:
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, mode)


PRIORITY_TITLES = {
    Priority.P0: "P0 — исправить сегодня",
    Priority.P1: "P1 — исправить за неделю",
    Priority.P2: "P2 — исправить за месяц",
}
COVERAGE_STATUS = {"checked": "проверено", "not_checked": "не проверено", "not_applicable": "неприменимо"}


def write_run(run: AuditRun, masker: Masker, changes: Changes | None = None, *, lang: Lang | None = None) -> Path:
    """Create the run folder and write the three files. Returns the folder path."""
    with use_lang(lang) as effective_lang:
        project = Path(run.project_path)
        out = _unique_dir(project / REPORTS_DIR / run.run_id)
        out.mkdir(parents=True)
        _chmod_private(project / ".brodefender", 0o700)
        _chmod_private(project / REPORTS_DIR, 0o700)
        _chmod_private(out, 0o700)
        _exclude_from_git(project)

        files = {
            "findings.json": json.dumps(masker.mask_obj(run.model_dump(mode="json")), ensure_ascii=False, indent=2),
            "report.md": masker.mask_text(render_report(run, changes, lang=effective_lang)),
            "tz.md": masker.mask_text(render_tz(run, lang=effective_lang)),
        }
        for name, text in files.items():
            masker.assert_clean(text, name)  # raises before anything leaky touches the disk
        for name, text in files.items():
            dest = out / name
            dest.write_text(text + "\n", encoding="utf-8", newline="\n")
            _chmod_private(dest, 0o600)
        return out


def tz_findings(run: AuditRun) -> list[Finding]:
    """Tasks for the remediation spec: confirmed, non-incident findings only (spec 7)."""
    return [f for f in run.findings if f.confidence is Confidence.CONFIRMED and not f.incident]


def render_report(run: AuditRun, changes: Changes | None = None, *, lang: Lang | None = None) -> str:
    lg = resolve_lang(lang)
    incidents = [f for f in run.findings if f.incident]
    tasks = tz_findings(run)
    counts = {p: sum(1 for f in tasks if f.priority is p) for p in Priority}
    lines = [
        f"# {t('report_title', lg)} — {run.target.name if run.target else Path(run.project_path).name}",
        "",
        f"## {t('summary', lg)}",
        "",
        f"- {t('check', lg)}: `{run.run_id}`, BroDefender {run.tool_version}, {t('scope', lg)}: `{run.scope}`",
        f"- {t('project', lg)}: `{run.project_path}`",
    ]
    if run.target:
        lines.append(
            f"- {t('server', lg)}: `{run.target.host or '—'}`, "
            f"{t('env', lg)}: {run.target.environment}, {t('priv', lg)}: {run.target.privilege}"
        )
    lines += [
        f"- {t('findings_line', lg)}: "
        f"P0 — {counts[Priority.P0]}, P1 — {counts[Priority.P1]}, P2 — {counts[Priority.P2]}",
        f"- {t('incidents_line', lg)}: {t('incidents_yes', lg) if incidents else t('incidents_no', lg)}",
        "",
    ]
    if run.sources:
        lines += [t("vuln_data", lg), ""]
        lines += [
            f"- {s.name}: {s.as_of.date().isoformat() if s.as_of else t('date_unknown', lg)}"
            + (f" ({s.note})" if s.note else "")
            for s in run.sources
        ]
        lines.append("")

    if incidents:
        lines += [f"## {t('incidents_heading', lg)}", ""]
        lines += [t("incidents_note", lg), ""]
        lines += response_order(incidents, lang=lg)
        for f in incidents:
            mark = t("status_confirmed", lg) if f.confidence is Confidence.CONFIRMED else t("status_likely", lg)
            lines += _finding_block(f, extra=f"{t('status_label', lg)}: {mark}", lang=lg)

    fixes = [f for f in tasks if not is_readiness(f)]
    lines += [f"## {t('findings_heading', lg)}", ""]
    if not fixes:
        lines += [t("no_findings", lg), ""]
    for p in Priority:
        group = [f for f in fixes if f.priority is p]
        if group:
            lines += [f"### {t(p.value, lg)}", ""]
            for f in group:
                lines += _finding_block(f, lang=lg)
    readiness = [f for f in tasks if is_readiness(f)]
    if readiness:
        lines += [f"## {t('readiness_heading', lg)}", "", t("readiness_intro", lg), ""]
        for f in readiness:
            lines += _finding_block(f, lang=lg)

    lines += [f"## {t('changes_heading', lg)}", ""]
    lines += render_changes(changes, lang=lg) if changes else [t("first_run", lg), ""]

    lines += [f"## {t('coverage_heading', lg)}", ""]
    not_checked = [c for c in run.coverage if c.status == "not_checked"]
    checked = sum(1 for c in run.coverage if c.status == "checked")
    lines.append(t("coverage_counts", lg, checked=checked, not_checked=len(not_checked)))
    lines.append("")
    if not_checked:
        lines += [f"| {t('cov_col_what', lg)} | {t('cov_col_why', lg)} |", "|---|---|"]
        lines += [f"| {c.subject} | {c.reason or '—'} |" for c in not_checked]
        lines.append("")

    if run.accepted:
        lines += [f"## {t('accepted_heading', lg)}", ""]
        today = run.started_at.astimezone().date()  # local, as in apply_accepted (UTC differs around midnight)
        for a in run.accepted:
            what = f"{a.rule_id} — {a.title}" if a.title else f"`{a.fingerprint}`"
            late = "" if is_active(a, today) else t("review_expired", lg)
            lines.append(f"- {what}: {a.reason} ({t('review_label', lg)} {a.review_date}){late}")
        lines.append("")

    trivia = sum(1 for s in run.suppressed if s.reason == "trivia")
    lines.append(t("trivia_line", lg, trivia=trivia))
    return "\n".join(lines)


def render_tz(run: AuditRun, *, lang: Lang | None = None) -> str:
    lg = resolve_lang(lang)
    tasks = tz_findings(run)
    lines = [
        f"# {t('tz_title', lg)} — {run.target.name if run.target else Path(run.project_path).name}",
        "",
        t("tz_basis", lg, run_id=run.run_id, version=run.tool_version),
        "",
    ]
    if any(f.incident for f in run.findings):
        lines += [t("tz_incident_warn", lg), ""]
    if not tasks:
        lines += [t("tz_empty", lg), ""]
    groups = [(t(p.value, lg), [f for f in tasks if f.priority is p and not is_readiness(f)]) for p in Priority]
    groups.append((t("readiness_heading", lg), [f for f in tasks if is_readiness(f)]))
    for title, group in groups:
        if not group:
            continue
        lines += [f"## {title}", ""]
        for f in group:
            if f.fix is None:  # impossible: the model requires a fix for non-incident findings
                continue
            lines += [
                f"### {f.id} — {f.title}",
                "",
                f"- **{t('where', lg)}:** {_where(f, lang=lg)}",
                f"- **{t('what_wrong', lg)}:** {f.scenario}",
            ]
            lines += [f"- **{t('fact', lg)}:** {e.source}: `{_one_line(e.excerpt)}`" for e in f.evidence if e.excerpt]
            lines += [f"- **{t('what_to_do', lg)}:**", *[f"  {i}. {s}" for i, s in enumerate(f.fix.steps, 1)]]
            if f.fix.snippet:
                lines += ["", "```", f.fix.snippet, "```", ""]
            lines.append(f"- **{t('how_to_verify', lg)}:** {f.verify}")
            if f.fix.risks:
                lines.append(f"- **{t('risks_rollback', lg)}:** {f.fix.risks}")
            if f.refs:
                lines.append(f"- **{t('references', lg)}:** {'; '.join(f.refs)}")
            lines.append("")
    return "\n".join(lines)


def render_changes(ch: Changes, *, lang: Lang | None = None) -> list[str]:
    """«Изменения с прошлой проверки»: fixed / new / remaining by fingerprint (spec 12, 13)."""
    lg = resolve_lang(lang)
    c = ch.counts()
    with use_lang(lg):
        out = [
            tr(
                f"Сравнение с проверкой `{ch.old_run}`: исправлено — {c['fixed']}, новое — {c['new']}, осталось — {c['remaining']}.",
                f"Compared with run `{ch.old_run}`: fixed — {c['fixed']}, new — {c['new']}, remaining — {c['remaining']}.",
            )
        ]
        if c["not_rechecked"]:
            out[0] += tr(
                f" Не перепроверено — {c['not_rechecked']} (эта проверка не смотрела те места).",
                f" Not rechecked — {c['not_rechecked']} (this run did not inspect those areas).",
            )
        if c["accepted"]:
            out[0] += tr(
                f" Принято владельцем с тех пор — {c['accepted']}.",
                f" Accepted by owner since then — {c['accepted']}.",
            )
        out.append("")
        for title, group in (
            (t("diff_fixed", lg), ch.fixed),
            (t("diff_new", lg), ch.new),
            (t("diff_not_rechecked", lg), ch.not_rechecked),
        ):
            if group:
                out += [f"**{title}:**", "", *[f"- {f.id} — {f.title}" for f in group], ""]
        return out


_SHELL = frozenset({"IOC-01", "IOC-02", "IOC-03", "IOC-04", "IOC-11"})
_HOST = frozenset({"IOC-05", "IOC-06", "IOC-07", "IOC-08", "IOC-09", "IOC-12"})
_ACCOUNT = frozenset({"IOC-10"})


def response_order(incidents: list[Finding], *, lang: Lang | None = None) -> list[str]:
    """Response order for the signs found (detection specification, section 16.3). Nothing is automated."""
    lg = resolve_lang(lang)
    ids = {f.rule_id for f in incidents}
    with use_lang(lg):
        steps = [
            tr(
                "Не удаляйте подозрительные файлы и не перезагружайте сервер до сбора следов: они нужны, чтобы найти способ входа.",
                "Do not delete suspicious files or reboot the server before preserving evidence: it is needed to identify the entry vector.",
            ),
            tr(
                "Сохраните журналы (nginx, PHP-FPM, auth.log/secure, журнал приложения) на внешнюю машину и, если возможно, сделайте снапшот диска.",
                "Copy logs (nginx, PHP-FPM, auth.log/secure, application logs) to an external machine and, if possible, take a disk snapshot.",
            ),
        ]
        if ids & _SHELL:
            steps += [
                tr(
                    "Перенесите найденные файлы в карантин с сохранением прав и времени (не удаляйте).",
                    "Move detected files to quarantine while preserving permissions and timestamps (do not delete).",
                ),
                tr(
                    "По времени создания файла найдите в логах запрос, который его создал, и все обращения к нему; забаньте эти адреса и проверьте файлы, созданные в тот же интервал.",
                    "Using file creation timestamps, locate the request that uploaded it and all subsequent hits in logs; block those IPs and inspect other files created in the same window.",
                ),
            ]
        if ids & _HOST:
            steps += [
                tr(
                    "Признаки закрепления в ОС (cron, ключи SSH, процессы, привилегии) означают доступ к системе: ограничьте исходящие соединения веб-пользователя (кроме БД и кэша), снимите список процессов и соединений.",
                    "OS persistence signs (cron, SSH keys, processes, privileges) indicate host access: restrict outbound connections for the web user (except DB/cache) and capture running processes and sockets.",
                ),
                tr(
                    "При признаках root-доступа переустановите сервер из чистого образа и восстановите данные из бэкапа, сделанного до даты компрометации.",
                    "If root compromise is indicated, rebuild the server from a clean image and restore data from a backup taken prior to the compromise date.",
                ),
            ]
        if ids & _ACCOUNT:
            steps += [
                tr(
                    "Заблокируйте неизвестных администраторов CMS, завершите все сессии и смените пароли администраторов.",
                    "Disable unknown CMS administrator accounts, invalidate all active sessions, and rotate admin passwords.",
                ),
            ]
        steps += [
            tr(
                "Проверьте другие места закрепления: cron, .user.ini и .htaccess, администраторов CMS, ключи SSH.",
                "Check other persistence locations: cron, .user.ini and .htaccess, CMS administrators, and SSH keys.",
            ),
            tr(
                "Смените секреты, доступные сайту: пароль БД, APP_KEY/SECRET_KEY, ключи API, SMTP, ключи облака.",
                "Rotate all secrets accessible to the site: DB password, APP_KEY/SECRET_KEY, API keys, SMTP, and cloud credentials.",
            ),
            tr(
                "Найдите и закройте способ входа (уязвимый плагин, пароль, загрузка файлов) до возврата сайта в работу.",
                "Identify and close the initial entry vector (vulnerable plugin, weak password, unrestricted upload) before bringing the site back online.",
            ),
            tr(
                "Повторите проверку BroDefender после очистки.",
                "Re-run BroDefender audit after cleanup.",
            ),
        ]
        return [f"### {t('response_order', lg)}", "", *[f"{i}. {s}" for i, s in enumerate(steps, 1)], ""]


def _finding_block(f: Finding, extra: str | None = None, *, lang: Lang | None = None) -> list[str]:
    lg = resolve_lang(lang)
    out = [
        f"#### {f.id} — {f.title}",
        "",
        f"- {t('where', lg)}: {_where(f, lang=lg)}",
        f"- {t('scenario', lg)}: {f.scenario}",
    ]
    out += [f"- {t('fact', lg)} ({e.kind}): {e.source} — `{_one_line(e.excerpt)}`" for e in f.evidence]
    if extra:
        out.append(f"- {extra}")
    out.append("")
    return out


def _where(f: Finding, *, lang: Lang | None = None) -> str:
    lg = resolve_lang(lang)
    loc = f.location
    parts: Iterable[str] = (
        p
        for p in (
            loc.host and f"{t('loc_server', lg)} `{loc.host}`",
            loc.path and f"`{loc.path}{':' + str(loc.line) if loc.line else ''}`",
            loc.url and f"`{loc.url}`",
            loc.component and f"{t('loc_component', lg)} `{loc.component}`",
        )
        if p
    )
    return ", ".join(parts) or "—"


def _one_line(text: str, limit: int = 300) -> str:
    flat = " ⏎ ".join(line.strip() for line in text.strip().splitlines() if line.strip())
    flat = flat.replace("`", "'")
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _unique_dir(base: Path) -> Path:
    if not base.exists():
        return base
    n = 2
    while (candidate := base.with_name(f"{base.name}-{n}")).exists():
        n += 1
    return candidate


def _resolve_git_dir(project: Path) -> Path | None:
    """Resolve the real .git directory for regular repos, worktrees, and submodules."""
    dot_git = project / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
        except (OSError, IndexError):
            return None
        if first.lower().startswith("gitdir:"):
            raw = first.split(":", 1)[1].strip()
            resolved = (project / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
            commondir = resolved / "commondir"
            if commondir.is_file():
                try:
                    rel_common = commondir.read_text(encoding="utf-8", errors="replace").strip()
                    common = (resolved / rel_common).resolve()
                    if common.is_dir():
                        return common
                except OSError:
                    pass
            return resolved if resolved.is_dir() else None
    return None


def _exclude_from_git(project: Path) -> None:
    """Add .brodefender/ to .git/info/exclude (local, never committed) unless git already ignores it."""
    git_dir = _resolve_git_dir(project)
    if git_dir is None:
        return
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_EXTERNAL_DIFF": "",
    }
    env.pop("GIT_DIR", None)
    try:
        ignored = subprocess.run(  # noqa: S603 — fixed SAFE_GIT argv, no shell, no hooks/fsmonitor
            [*SAFE_GIT, "-C", str(project), "check-ignore", "-q", ".brodefender/"],
            capture_output=True,
            timeout=10,
            env=env,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if ignored.returncode == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    exclude = git_dir / "info" / "exclude"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    current = exclude.read_text(encoding="utf-8") if exclude.exists() else ""
    if ".brodefender/" not in current.split():
        sep = "" if not current or current.endswith("\n") else "\n"
        exclude.write_text(f"{current}{sep}# brodefender-mcp reports (sensitive)\n.brodefender/\n", encoding="utf-8")
