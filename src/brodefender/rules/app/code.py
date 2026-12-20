"""CODE-01…CODE-03: secrets in tracked files and in git history, server access in project files (plan 5.3).

All three read the local project (the git repository lives there). A value seen in the project's access
files (``sftp.json``, ``deploy.php``, deploy scripts, ``.env`` SSH/FTP variables) is CODE-03 and is not
repeated by CODE-01. Every found value is registered in the run's masker before anything is written.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from brodefender import access
from brodefender.apps import leaks
from brodefender.i18n import tr
from brodefender.models import Area, CoverageItem, Evidence, Priority
from brodefender.rules.app.view import AppView, app_view, finding, not_checked, suppressed
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.stack import LocalSource

_KIND_LABEL_EN: dict[str, str] = {
    "private_key": "private key (SSH/TLS)",
    "aws_access_key": "AWS access key",
    "aws_secret_key": "AWS secret key",
    "gcp_service_account": "Google Cloud service account key",
    "stripe_secret": "Stripe secret key (live)",
    "yookassa_secret": "YooKassa secret key (live)",
    "google_api_key": "Google API key",
    "github_token": "GitHub token",
    "gitlab_token": "GitLab token",
    "slack_token": "Slack token",
    "anthropic_key": "Anthropic API key",
    "openai_key": "OpenAI API key",
    "sendgrid_key": "SendGrid key",
    "telegram_bot_token": "Telegram bot token",
    "yandex_oauth": "Yandex OAuth token",
    "laravel_app_key": "Laravel APP_KEY",
    "dsn_password": "password in connection string",
    "jwt_secret": "JWT signing secret",
    "password_assignment": "password in configuration",
    "php_password": "password in PHP configuration",
}


def _kind_label(k: leaks.Kind) -> str:
    return tr(k.label, getattr(k, "label_en", None) or _KIND_LABEL_EN.get(k.name, k.label))


def _tr_guarded(why: str) -> str:
    if why == "файл-пример или шаблон":
        return tr(why, "example or template file")
    if why.startswith("значение-заглушка (") and why.endswith(")"):
        return tr(why, f"placeholder value {why[len('значение-заглушка ') :]}")
    if why.startswith("одноразовая БД CI-сервиса (") and why.endswith(")"):
        return tr(why, f"throwaway CI service DB {why[len('одноразовая БД CI-сервиса ') :]}")
    return why


@dataclass
class AccessSecret:
    kind: str  # ssh | sftp | ftp
    host: str
    user: str | None
    source: str  # "file:line"
    password: str = field(repr=False)


@dataclass
class CodeScan:
    root: Path
    repo: bool
    error: str | None = None
    hits: list[leaks.Hit] = field(default_factory=list)
    guarded: list[tuple[str, str]] = field(default_factory=list)
    tracked: set[str] = field(default_factory=set)
    history: list[leaks.HistoryHit] = field(default_factory=list)
    history_error: str | None = None
    access: list[AccessSecret] = field(default_factory=list)


def _access_secrets(root: Path) -> list[AccessSecret]:
    src = LocalSource(root)
    out = []
    for rel in sorted(src.files()):
        kind = access._classify(rel)
        if kind not in ("sftp", "deployer", "env", "scripts", "docs"):
            continue
        text = src.read_text(rel)
        if text is None:
            continue
        for c in access._PARSERS[kind](text, rel):
            if c.password is not None and not leaks.placeholder(c.password.get_secret_value()):
                out.append(AccessSecret(c.kind, c.host, c.user, (c.sources or (rel,))[0],
                                        c.password.get_secret_value()))  # fmt: skip
    return out


def scan(ctx: AuditContext) -> CodeScan:
    v = app_view(ctx)
    got = v.cache.get("code")
    if isinstance(got, CodeScan):
        return got
    root = Path(ctx.project_path)
    cs = CodeScan(root, leaks.is_repo(root))
    if root.is_dir():
        cs.access = _access_secrets(root)
    if cs.repo:
        try:
            cs.hits, cs.guarded, cs.tracked = leaks.scan_tracked(root)
        except leaks.GitUnavailable as e:
            cs.error = str(e)
        if cs.error is None:
            try:
                cs.history = list(leaks.history(root))
            except leaks.GitUnavailable as e:
                cs.history_error = str(e)
    masker = ctx.facts.get("_masker")
    if masker is not None:
        for h in cs.hits + [x.hit for x in cs.history]:
            masker.add_secret(h.value, h.kind.name)
        for a in cs.access:
            masker.add_secret(a.password, f"{a.kind}_password")
    v.cache["code"] = cs
    return cs


def _git_problem(meta: RuleMeta, cs: CodeScan) -> Outcome | None:
    if not cs.root.is_dir():
        return not_checked(meta, tr("папка проекта недоступна", "project directory is not accessible"))
    if not cs.repo:
        return not_checked(
            meta,
            tr(
                "проект не в git: отслеживаемые файлы и история не определены",
                "project is not a git repository: tracked files and history are unavailable",
            ),
        )
    if cs.error:
        return not_checked(meta, cs.error)
    return None


class _CodeRule(Rule):
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        yield from self.check(app_view(ctx), scan(ctx))

    def check(self, v: AppView, cs: CodeScan) -> Iterable[Outcome]:  # pragma: no cover - overridden
        return ()


def _local(v: AppView) -> AppView:
    """Code rules point at the local project files, whatever the origin of the other application facts."""
    return v if v.local else AppView("local", v.base, None, bundle=v.bundle)


@register
class TrackedSecret(_CodeRule):
    meta = RuleMeta(
        id="CODE-01", area=Area.CODE, title="Секрет в отслеживаемом git файле", priority=Priority.P1,
        fp_guards=("файл — пример или шаблон (*.example, *.dist, *.sample, *.template)",
                   "значение-заглушка (changeme, xxx, ${VAR}, <...>, документационные ключи *EXAMPLE)",
                   "тестовые ключи (sk_test_, pk_test_) — шаблоны распознают только live-ключи",
                   "пароль без формата ключа — только в файлах конфигурации"),
        sources=("OWASP ASVS",),
    )  # fmt: skip

    def check(self, v: AppView, cs: CodeScan) -> Iterable[Outcome]:
        problem = _git_problem(self.meta, cs)
        if problem:
            yield problem
            return
        lv = _local(v)
        access_values = {a.password for a in cs.access}
        groups: dict[tuple[str, str], list[leaks.Hit]] = {}
        for h in cs.hits:
            if h.value not in access_values:
                groups.setdefault((h.path, h.kind.name), []).append(h)
        for path, why in cs.guarded[:50]:
            yield suppressed(self.meta, lv, "fp_guard", _tr_guarded(why), path)
        for (path, _k), hs in sorted(groups.items()):
            k = hs[0].kind
            lbl = _kind_label(k)
            lbl_cap = lbl[:1].upper() + lbl[1:]
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{k.label[:1].upper() + k.label[1:]} в отслеживаемом файле {path}"
                    + (f" ({len(hs)} шт.)" if len(hs) > 1 else ""),
                    f"{lbl_cap} in tracked file {path}"
                    + (f" ({len(hs)} occurrences)" if len(hs) > 1 else ""),
                ),
                priority=k.priority, path=path, component=k.name,
                evidence=[Evidence(kind="file", source=f"{path}:{h.line} (git ls-files)", excerpt=h.excerpt)
                          for h in hs[:5]],
                scenario=tr(
                    "Файл в git: секрет есть у каждого, у кого есть копия репозитория (разработчики, CI, "
                    "хостинг git, утёкшие бэкапы), и останется в истории после удаления из файла.",
                    "File is tracked in git: anyone with a copy of the repository (developers, CI, "
                    "git hosting, leaked backups) has the secret, and it remains in git history even after deletion.",
                ),
                fix=[
                    tr(
                        f"Отозвать и перевыпустить {k.label} — считать его скомпрометированным.",
                        f"Revoke and rotate the {lbl} — treat it as compromised.",
                    ),
                    tr(
                        "Убрать значение из файла: читать из переменной окружения или хранилища секретов; "
                        "файл с реальными значениями — в .gitignore, в git — только *.example с заглушками.",
                        "Remove the value from the file: read it from an environment variable or secret manager; "
                        "add the real config file to .gitignore and commit only *.example with placeholders.",
                    ),
                    tr(
                        "Если репозиторий доступен третьим лицам — очистить историю (git filter-repo) после ротации.",
                        "If the repository is accessible to third parties, purge git history (git filter-repo) after rotation.",
                    ),
                ],
                risks=tr(
                    "После отзыва старого ключа перестанет работать всё, что им пользуется: сначала разложите новый ключ во все места, затем отзывайте. Отката нет — ключ считается утёкшим.",
                    "Revoking the old key will break anything still using it: deploy the new key everywhere first, then revoke. No rollback — the key is considered leaked.",
                ),
                verify=tr(
                    f"Повторный аудит: секрета нет в {path}; старый ключ не принимается сервисом.",
                    f"Re-run audit: secret is absent from {path}; old key is rejected by the service.",
                ),
            )  # fmt: skip


@register
class HistorySecret(_CodeRule):
    meta = RuleMeta(
        id="CODE-02", area=Area.CODE, title="Секрет в истории git", priority=Priority.P1,
        fp_guards=("те же, что у CODE-01: пример, заглушка, тестовый ключ",
                   "значение всё ещё в отслеживаемом файле — это CODE-01, не дублируется"),
        sources=("OWASP ASVS",),
    )  # fmt: skip

    def check(self, v: AppView, cs: CodeScan) -> Iterable[Outcome]:
        problem = _git_problem(self.meta, cs)
        if problem:
            yield problem
            return
        if cs.history_error:
            yield not_checked(self.meta, cs.history_error)
            return
        yield CoverageItem(
            subject=self.meta.id,
            status="checked",
            reason=tr(
                f"история: последние {leaks.HISTORY_COMMITS} коммитов всех веток, встроенные шаблоны "
                "(gitleaks не используется)",
                f"history: last {leaks.HISTORY_COMMITS} commits across all branches, built-in patterns "
                "(gitleaks not used)",
            ),
        )
        lv = _local(v)
        current = {h.fingerprint for h in cs.hits} | {leaks.fingerprint(a.password) for a in cs.access}
        seen: set[str] = set()
        for hh in cs.history:
            h = hh.hit
            if h.fingerprint in current or h.fingerprint in seen:
                continue
            seen.add(h.fingerprint)
            lbl = _kind_label(h.kind)
            lbl_cap = lbl[:1].upper() + lbl[1:]
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{h.kind.label[:1].upper() + h.kind.label[1:]} в истории git ({h.path}, коммит {hh.commit[:8]})",
                    f"{lbl_cap} in git history ({h.path}, commit {hh.commit[:8]})",
                ),
                priority=Priority.P1, path=h.path, component=f"{h.kind.name}:{h.fingerprint}",
                evidence=[
                    Evidence(
                        kind="command",
                        source=tr(
                            f"git log -p --all (коммит {hh.commit[:12]})",
                            f"git log -p --all (commit {hh.commit[:12]})",
                        ),
                        excerpt=f"{h.path}: {h.excerpt}",
                    )
                ],
                scenario=tr(
                    "Секрет удалён из текущих файлов, но лежит в истории: любой клон репозитория "
                    "достаёт его одной командой git log.",
                    "The secret was removed from current files but remains in git history: any clone of the repository "
                    "can extract it with a single git log command.",
                ),
                fix=[
                    tr(
                        f"Отозвать и перевыпустить {h.kind.label} (ротация) — это главное.",
                        f"Revoke and rotate the {lbl} — this is the primary step.",
                    ),
                    tr(
                        "Если репозиторий доступен третьим лицам — очистить историю (git filter-repo или BFG) "
                        "и попросить всех переклонировать.",
                        "If the repository is accessible to third parties, purge git history (git filter-repo or BFG) "
                        "and ask everyone to re-clone.",
                    ),
                ],
                risks=tr(
                    "Переписывание истории (git filter-repo) меняет хэши коммитов: всем участникам нужно заново клонировать репозиторий, открытые PR придётся пересоздать. Сделайте резервную копию репозитория перед очисткой.",
                    "Rewriting history (git filter-repo) changes commit hashes: all contributors must re-clone the repository and open PRs must be recreated. Back up the repository before purging.",
                ),
                verify=tr(
                    "Старый ключ не принимается сервисом; повторный аудит после очистки истории — находки нет.",
                    "Old key is rejected by the service; re-run audit after history purge shows no finding.",
                ),
            )  # fmt: skip


@register
class AccessInProject(_CodeRule):
    meta = RuleMeta(
        id="CODE-03", area=Area.CODE, title="Доступ к серверу в файлах проекта", priority=Priority.P1,
        fp_guards=("файл не в git — P2 вместо P1", "значение-заглушка или ссылка на переменную"),
        sources=("OWASP ASVS",),
    )  # fmt: skip

    def check(self, v: AppView, cs: CodeScan) -> Iterable[Outcome]:
        lv = _local(v)
        for a in cs.access:
            rel = re.sub(r"(?::\d+)?(?: \([^)]*\))?$", "", a.source)  # "file:line (kind)" or "file (entry)"
            in_git = rel in cs.tracked
            what = {"ftp": "FTP", "sftp": "SFTP", "ssh": "SSH"}.get(a.kind, a.kind)
            yield finding(
                self.meta, lv,
                title=tr(
                    f"Пароль {what} {a.user or ''}@{a.host} в {rel}" + (" (файл в git)" if in_git else ""),
                    f"{what} password for {a.user or ''}@{a.host} in {rel}" + (" (tracked in git)" if in_git else ""),
                ),
                priority=Priority.P1 if in_git else Priority.P2, path=rel, component=f"{a.kind}:{a.host}",
                evidence=[
                    Evidence(
                        kind="file",
                        source=a.source + (" (git ls-files)" if in_git else ""),
                        excerpt=tr(
                            f"{what} {a.user or '?'}@{a.host}, пароль задан: "
                            f"«{a.kind}_password, {len(a.password)} симв.»",
                            f"{what} {a.user or '?'}@{a.host}, password set: "
                            f'"{a.kind}_password, {len(a.password)} chars"',
                        ),
                    )
                ],
                scenario=tr(
                    "Пароль доступа к серверу лежит открытым текстом в папке проекта: его получает любой, "
                    "у кого есть копия проекта или репозитория, — это полный доступ к сайту.",
                    "A server access password is stored in plaintext inside the project folder: anyone with a copy "
                    "of the project or repository gets full access to the site.",
                ),
                fix=[
                    tr(
                        "Перейти на вход по SSH-ключу, пароль из файла убрать и сменить на сервере.",
                        "Switch to SSH key authentication, remove the password from the file, and change it on the server.",
                    ),
                    tr(
                        "Файлы с доступами (.vscode/sftp.json, deploy-настройки) — в .gitignore."
                        + (" Удалить из git и, если репозиторий доступен третьим лицам, очистить историю." if in_git else ""),
                        "Add credential files (.vscode/sftp.json, deploy configs) to .gitignore."
                        + (" Remove from git and, if accessible to third parties, purge git history." if in_git else ""),
                    ),
                ],
                risks=tr(
                    "Проверьте вход по ключу в отдельной сессии до отключения пароля, иначе можно потерять доступ; откат — вернуть пароль через консоль хостинга.",
                    "Verify SSH key login in a separate session before disabling password auth to avoid lockout; rollback — restore the password via hosting console.",
                ),
                verify=tr(
                    f"Повторный аудит: в {rel} нет пароля; старый пароль не принимается сервером.",
                    f"Re-run audit: no password in {rel}; old password is rejected by the server.",
                ),
            )  # fmt: skip
