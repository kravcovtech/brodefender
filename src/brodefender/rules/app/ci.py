"""CODE-08…CODE-11: lock files, CI workflows, third-party scripts on payment and login pages (plan task 5.5).

All read the project files (server copy first for manifests; CI and templates live in the repository).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

import yaml

from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.app.view import LOCAL_SKIP, AppView, app_view, finding, suppressed
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register

MANIFESTS = {"package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb"),
             "composer.json": ("composer.lock",),
             "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt")}  # fmt: skip
_INSTALL = re.compile(r"\b(?:npm\s+(?:install|i)\b|yarn(?:\s+install)?\s*(?:$|&&|;|\n)|pnpm\s+(?:install|i)\b|"
                      r"composer\s+(?:install|update)\b|pip3?\s+install\s+(?:-e\s+)?\.|poetry\s+install\b|uv\s+sync\b)",
                      re.M)  # fmt: skip
_DEPLOY_FILES = re.compile(r"(?:^|/)(?:Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|deploy[^/]*\.(?:sh|php|ya?ml)|"
                           r"Makefile|Procfile|\.gitlab-ci\.yml|Jenkinsfile|bitbucket-pipelines\.yml|"
                           r"\.github/workflows/[^/]+\.ya?ml)$")  # fmt: skip


def _project_files(root: Path, depth: int = 4) -> list[str]:
    out: list[str] = []
    stack = [(root, 0)]
    while stack:
        d, lvl = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir() and not e.is_symlink():
                if lvl < depth and (e.name not in LOCAL_SKIP or e.name == ".github") and e.name != ".git":
                    stack.append((e, lvl + 1))
            elif e.is_file():
                out.append(e.relative_to(root).as_posix())
    return sorted(out)


def _read(root: Path, rel: str, limit: int = 1024 * 1024) -> str | None:
    p = root / rel
    try:
        return p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size <= limit else None
    except OSError:
        return None


def _has_deps(name: str, text: str | None) -> bool:
    import json
    import tomllib

    if not text:
        return False
    try:
        if name == "package.json":
            return bool(json.loads(text).get("dependencies"))
        if name == "composer.json":
            req = json.loads(text).get("require") or {}
            return any(not (k == "php" or k.startswith("ext-")) for k in req)
        data = tomllib.loads(text)
        return bool(data.get("project", {}).get("dependencies")) or len(
            data.get("tool", {}).get("poetry", {}).get("dependencies") or {}) > 1  # fmt: skip
    except (ValueError, TypeError, AttributeError):
        return False


def _local(v: AppView, ctx: AuditContext) -> AppView:
    return v if v.local else AppView("local", ctx.project_path, None, bundle=v.bundle)


@register
class NoLockFile(Rule):
    meta = RuleMeta(
        id="CODE-08", area=Area.CODE, title="Нет lock-файла для прод-зависимостей", priority=Priority.P2,
        fp_guards=("lock-файл есть рядом с манифестом",
                   "деплой не ставит зависимости (нет npm install / composer install / pip install в CI и скриптах)",
                   "в манифесте нет прод-зависимостей"),
        sources=("OWASP CI/CD Security",),
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        v = app_view(ctx)
        root = Path(ctx.project_path)
        if not root.is_dir():
            return
        files = _project_files(root)
        installs = []
        for rel in files:
            if _DEPLOY_FILES.search(rel):
                text = _read(root, rel) or ""
                m = _INSTALL.search(text)
                if m:
                    line = text.count("\n", 0, m.start()) + 1
                    installs.append((rel, line, m.group(0).strip()))
        present = set(files) | set(v.find(tuple(n for ls in MANIFESTS.values() for n in ls))) if v.origin == "server" \
            else set(files)  # fmt: skip
        lv = _local(v, ctx)
        for rel in files:
            name = PurePosixPath(rel).name
            if name not in MANIFESTS:
                continue
            folder = str(PurePosixPath(rel).parent)
            sibling = [f"{folder}/{x}" if folder != "." else x for x in MANIFESTS[name]]
            if any(s in present for s in sibling) or not _has_deps(name, _read(root, rel)):
                continue
            kind = {"package.json": "npm", "composer.json": "composer", "pyproject.toml": "pip|poetry|uv"}[name]
            relevant = [i for i in installs if re.search(kind, i[2])]
            if not relevant:
                yield suppressed(
                    self.meta,
                    lv,
                    "fp_guard",
                    tr(
                        f"{rel}: lock нет, но деплой зависимости не ставит",
                        f"{rel}: no lock file, but deployment does not install dependencies",
                    ),
                    rel,
                )
                continue
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{rel}: прод-зависимости без lock-файла, деплой ставит их заново",
                    f"{rel}: production dependencies without a lock file, re-installed on deploy",
                ),
                path=rel, component=name,
                evidence=[
                    Evidence(
                        kind="file",
                        source=rel,
                        excerpt=tr(
                            f"рядом нет {', '.join(MANIFESTS[name][:3])}",
                            f"missing {', '.join(MANIFESTS[name][:3])} next to manifest",
                        ),
                    ),
                    *[Evidence(kind="file", source=f"{r}:{n}", excerpt=c) for r, n, c in relevant[:3]],
                ],
                scenario=tr(
                    "Каждый деплой берёт самые новые версии из диапазонов манифеста: подменённый или "
                    "вредоносный релиз зависимости попадает в прод без ревью (атака на цепочку поставок).",
                    "Each deployment resolves the latest versions matching manifest ranges: a hijacked or "
                    "malicious release can reach production without review (supply-chain attack).",
                ),
                fix=[
                    tr(
                        "Сгенерировать lock-файл (npm install / composer update / poetry lock), закоммитить его.",
                        "Generate a lock file (npm install / composer update / poetry lock) and commit it.",
                    ),
                    tr(
                        "В деплое ставить строго по lock: npm ci, composer install --no-dev, poetry install --only main.",
                        "Install strictly from the lock file during deploy: npm ci, composer install --no-dev, poetry install --only main.",
                    ),
                ],
                risks=tr(
                    "Новый lock-файл может поднять версии пакетов: соберите и проверьте сайт на staging; откат — git revert коммита с lock-файлом.",
                    "A new lock file may bump package versions: build and test the site on staging; rollback — git revert the lock file commit.",
                ),
                verify=tr(
                    f"Повторный аудит: рядом с {rel} есть lock-файл.",
                    f"Re-run audit: a lock file exists alongside {rel}.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ GitHub Actions

_SHA = re.compile(r"^[0-9a-f]{40}$")
_FIRST_PARTY = ("actions/", "github/")
_PR_REF = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|"
                     r"github\.event\.pull_request\.merge_commit_sha|refs/pull/")  # fmt: skip


def workflows(root: Path) -> list[tuple[str, dict, str]]:
    out = []
    d = root / ".github" / "workflows"
    for p in sorted(d.glob("*.y*ml")) if d.is_dir() else []:
        text = _read(root, p.relative_to(root).as_posix()) or ""
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        if isinstance(data, dict):
            out.append((p.relative_to(root).as_posix(), data, text))
    return out


def _on(data: dict) -> set[str]:
    on = data.get("on", data.get(True))  # YAML 1.1 reads a bare `on:` key as True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _writes(perms: object) -> bool:
    if isinstance(perms, str):
        return perms == "write-all"
    if isinstance(perms, dict):
        return any(str(v) == "write" for v in perms.values())
    return False


def _steps(data: dict) -> list[tuple[str, dict, dict]]:
    out = []
    for jname, job in (data.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if isinstance(job.get("uses"), str):
            out.append((str(jname), job, {"uses": job["uses"]}))
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                out.append((str(jname), job, step))
    return out


class _CiRule(Rule):
    def applies(self, ctx: AuditContext) -> bool:
        return bool(workflows(Path(ctx.project_path)))


@register
class UnpinnedActions(_CiRule):
    meta = RuleMeta(
        id="CODE-09", area=Area.CODE, title="CI: сторонние actions по тегу при доступе к секретам", priority=Priority.P2,
        fp_guards=("в workflow нет секретов и прав записи", "action закреплён полным SHA",
                   "action первой стороны: actions/*, github/*, локальный ./"),
        sources=("OWASP CI/CD Security",),
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        lv = _local(app_view(ctx), ctx)
        for rel, data, text in workflows(Path(ctx.project_path)):
            secrets = "secrets." in text
            writes = _writes(data.get("permissions")) or any(_writes((j or {}).get("permissions"))
                                                             for j in (data.get("jobs") or {}).values()
                                                             if isinstance(j, dict))  # fmt: skip
            loose = sorted({s["uses"] for _j, _job, s in _steps(data) if isinstance(s.get("uses"), str)
                            and not s["uses"].startswith(("./", "docker://")) and "@" in s["uses"]
                            and not s["uses"].startswith(_FIRST_PARTY) and not _SHA.match(s["uses"].rsplit("@", 1)[1])})  # fmt: skip
            if not loose:
                continue
            if not (secrets or writes):
                yield suppressed(
                    self.meta,
                    lv,
                    "fp_guard",
                    tr(f"{rel}: нет секретов и прав записи", f"{rel}: no secrets and no write permissions"),
                    rel,
                )
                continue
            why_ru = ", ".join(x for x, on in (("секреты", secrets), ("permissions: write", writes)) if on)
            why_en = ", ".join(x for x, on in (("secrets", secrets), ("permissions: write", writes)) if on)
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{rel}: {len(loose)} сторонних action по тегу, у workflow есть {why_ru}",
                    f"{rel}: {len(loose)} third-party action(s) pinned by tag in workflow with {why_en}",
                ),
                path=rel, component="github-actions",
                evidence=[Evidence(kind="file", source=rel, excerpt="\n".join(f"uses: {u}" for u in loose[:10]))],
                scenario=tr(
                    "Тег стороннего action можно перевесить на другой коммит: взлом его автора даёт код в "
                    "вашем CI с доступом к секретам и праву записи в репозиторий (как с tj-actions/changed-files).",
                    "A third-party action tag can be moved to another commit: compromising its author runs arbitrary code "
                    "in your CI with access to secrets and repository write permissions (as with tj-actions/changed-files).",
                ),
                fix=[
                    tr(
                        "Закрепить каждый сторонний action полным SHA коммита (с комментарием-версией), "
                        "обновлять через Dependabot/Renovate.",
                        "Pin every third-party action to a full commit SHA (with a version comment) and "
                        "keep it updated via Dependabot/Renovate.",
                    ),
                    tr(
                        "Сузить permissions workflow до contents: read, секреты передавать только нужным шагам.",
                        "Restrict workflow permissions to contents: read and pass secrets only to steps that need them.",
                    ),
                ],
                snippet=tr(
                    "- uses: owner/action@<40-символьный SHA> # v1.2.3",
                    "- uses: owner/action@<40-char SHA> # v1.2.3",
                ),
                risks=tr(
                    "Закреплённый SHA не получает исправлений автора: обновляйте его осознанно (Dependabot для actions); откат — вернуть тег в workflow.",
                    "A pinned SHA does not automatically receive upstream fixes: update it intentionally (Dependabot for actions); rollback — restore the tag in the workflow.",
                ),
                verify=tr(
                    f"Повторный аудит: в {rel} сторонние action закреплены SHA.",
                    f"Re-run audit: third-party actions in {rel} are pinned by SHA.",
                ),
            )  # fmt: skip


@register
class PullRequestTarget(_CiRule):
    meta = RuleMeta(
        id="CODE-10", area=Area.CODE, title="CI: pull_request_target с checkout кода PR", priority=Priority.P1,
        fp_guards=("no legitimate analog", "запуск чужого кода PR в контексте с секретами и правом записи — "
                   "опасная конструкция без безопасного варианта; checkout базовой ветки не находка"),
        sources=("OWASP CI/CD Security",),
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        lv = _local(app_view(ctx), ctx)
        for rel, data, _text in workflows(Path(ctx.project_path)):
            if "pull_request_target" not in _on(data):
                continue
            bad = []
            for job, _j, s in _steps(data):
                uses = s.get("uses")
                ref = str((s.get("with") or {}).get("ref", "")) if isinstance(s.get("with"), dict) else ""
                if isinstance(uses, str) and uses.startswith("actions/checkout@") and _PR_REF.search(ref):
                    bad.append(f"job {job}: {uses} ref: {ref}")
                run = s.get("run")
                if isinstance(run, str) and re.search(r"git\s+(?:fetch|checkout)\b.*(?:pull/|head_ref|head\.sha)", run):
                    bad.append(f"job {job}: run: {run.strip()[:120]}")
            if not bad:
                continue
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{rel}: pull_request_target выполняет код из PR",
                    f"{rel}: pull_request_target executes untrusted PR code",
                ),
                path=rel,
                component="github-actions",
                evidence=[Evidence(kind="file", source=rel, excerpt="on: pull_request_target\n" + "\n".join(bad[:5]))],
                scenario=tr(
                    "Любой может открыть PR из форка: его код (скрипты сборки, тесты) выполняется с секретами "
                    "репозитория и токеном с правом записи — кража секретов и подмена кода.",
                    "Anyone can open a PR from a fork: their code (build scripts, tests) runs with repository "
                    "secrets and a write-scoped token, allowing secret theft and code tampering.",
                ),
                fix=[
                    tr(
                        "Перейти на событие pull_request для сборки кода PR (без секретов).",
                        "Switch to the pull_request trigger to build PR code without secrets.",
                    ),
                    tr(
                        "Если нужен pull_request_target — не делать checkout кода PR или запускать его без секретов, "
                        "в отдельном workflow через workflow_run.",
                        "If pull_request_target is required, do not check out PR code or run it without secrets "
                        "in a separate workflow via workflow_run.",
                    ),
                ],
                risks=tr(
                    "Сборки PR из форков перестанут получать секреты — шаги, которым они нужны, вынесите в отдельный workflow после ревью; откат — git revert.",
                    "Fork PR builds will no longer receive secrets — move steps that need them into a separate post-review workflow; rollback — git revert.",
                ),
                verify=tr(
                    f"Повторный аудит: в {rel} нет checkout кода PR при pull_request_target.",
                    f"Re-run audit: {rel} does not check out PR code under pull_request_target.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ third-party scripts

_SENSITIVE_PAGE = re.compile(r"checkout|(?<![a-z])cart(?![a-z])|basket|payment|billing|(?<![a-z])pay(?![a-z])|"
                             r"(?<![a-z])orders?(?![a-z])|login|signin|sign-in|signup|sign-up|register|"
                             r"(?<![a-z])o?auth(?![a-z])|password|korzina|oplata|zakaz", re.I)  # fmt: skip
_TEMPLATE = re.compile(r"\.(?:php|phtml|html?|twig|blade\.php|tpl|vue|jsx|tsx|svelte|erb|njk|hbs|liquid|astro)$", re.I)
_SCRIPT = re.compile(r"<script\b([^>]*)\bsrc\s*=\s*[\"']((?:https?:)?//[^\"'\s>]+)[\"']([^>]*)>", re.I)
# Official scripts that are served dynamically and cannot carry integrity= (provider docs): no SRI by design.
NO_SRI_PROVIDERS = ("js.stripe.com", "checkout.stripe.com", "www.paypal.com", "www.paypalobjects.com",
                    "yookassa.ru", "static.yoomoney.ru", "yoomoney.ru", "widget.cloudpayments.ru",
                    "securepay.tinkoff.ru", "securepayments.sberbank.ru", "auth.robokassa.ru", "pay.google.com",
                    "applepay.cdn-apple.com", "www.google.com", "www.gstatic.com", "www.recaptcha.net",
                    "smartcaptcha.yandexcloud.net", "captcha-api.yandex.ru", "js.hcaptcha.com", "hcaptcha.com",
                    "challenges.cloudflare.com", "telegram.org", "oauth.telegram.org", "accounts.google.com",
                    "appleid.cdn-apple.com", "connect.facebook.net", "id.vk.com", "unpkg.com/@vkid")  # fmt: skip


def _host(url: str) -> str:
    return re.sub(r"^(?:https?:)?//", "", url).split("/", 1)[0].lower()


def _provider(url: str) -> bool:
    bare = re.sub(r"^(?:https?:)?//", "", url).lower()
    return any(bare == p or bare.startswith(p + "/") or _host(url) == p for p in NO_SRI_PROVIDERS)


@register
class ScriptsWithoutSri(Rule):
    meta = RuleMeta(
        id="CODE-11", area=Area.CODE, title="Сторонние скрипты без SRI на страницах оплаты или входа",
        priority=Priority.P1,
        fp_guards=("скрипт платёжного провайдера, капчи или входа через соцсеть, официально без SRI",
                   "скрипт с атрибутом integrity", "скрипт с домена сайта"),
        sources=("OWASP CI/CD Security",),
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        root = Path(ctx.project_path)
        if not root.is_dir():
            return
        lv = _local(app_view(ctx), ctx)
        target = ctx.facts.get("target")
        own = {d.lower().lstrip(".") for d in getattr(target, "domains", None) or []}
        from brodefender.vulndata.refdata import iocs

        ioc_domains = {i.value.lower() for i in iocs().iocs if i.type == "domain"}
        for rel in _project_files(root, depth=6):
            if not (_TEMPLATE.search(rel) and _SENSITIVE_PAGE.search(rel)):
                continue
            text = _read(root, rel) or ""
            bad = []
            for m in _SCRIPT.finditer(text):
                attrs, url = m.group(1) + m.group(3), m.group(2)
                host = _host(url)
                if "integrity" in attrs.lower() or host in own or any(host.endswith("." + d) for d in own):
                    continue
                if _provider(url):
                    yield suppressed(
                        self.meta,
                        lv,
                        "fp_guard",
                        tr(f"{rel}: {host} — провайдер без SRI", f"{rel}: {host} — provider without SRI by design"),
                        rel,
                    )
                    continue
                ioc = any(host == d or host.endswith("." + d) for d in ioc_domains)
                bad.append((text.count("\n", 0, m.start()) + 1, url, ioc))
            if not bad:
                continue
            yield finding(
                self.meta, lv,
                title=tr(
                    f"{rel}: {len(bad)} сторонних скрипта без integrity на странице оплаты или входа",
                    f"{rel}: {len(bad)} third-party script(s) without integrity on payment or login page",
                ),
                path=rel, component="third-party-script",
                evidence=[
                    Evidence(
                        kind="file",
                        source=f"{rel}:{n}",
                        excerpt=tr(
                            f'<script src="{u}"> без integrity'
                            + (" — домен есть в iocs.yaml (не верифицирован, см. «Признаки взлома»)" if i else ""),
                            f'<script src="{u}"> without integrity'
                            + (" — domain listed in iocs.yaml (unverified, see Signs of Compromise)" if i else ""),
                        ),
                    )
                    for n, u, i in bad[:5]
                ],
                scenario=tr(
                    "Скрипт с чужого домена выполняется на странице с формой оплаты или пароля: взлом или "
                    "смена владельца этого домена (как с polyfill.io) даёт кражу карт и паролей (Magecart).",
                    "A script from an external domain runs on a payment or login form: compromise or domain "
                    "takeover (as with polyfill.io) enables credit card and password theft (Magecart).",
                ),
                fix=[
                    tr(
                        'Подключать скрипт с атрибутами integrity и crossorigin="anonymous" (хэш конкретной версии) '
                        "или разместить файл на своём домене.",
                        'Include the script with integrity and crossorigin="anonymous" attributes (pinned version hash) '
                        "or self-host the file on your own domain.",
                    ),
                    tr(
                        "Убрать со страниц оплаты и входа скрипты, которые им не нужны (аналитика, виджеты).",
                        "Remove unnecessary scripts (analytics, widgets) from payment and login pages.",
                    ),
                ],
                snippet='<script src="https://cdn.example/lib@1.2.3/lib.min.js" integrity="sha384-…" '
                        'crossorigin="anonymous"></script>',
                risks=tr(
                    "При обновлении скрипта у поставщика браузер заблокирует его до смены хэша — держите версию в URL; откат — убрать атрибут integrity.",
                    "If the vendor updates the script, browsers will block it until the hash is updated — pin the version in the URL; rollback — remove the integrity attribute.",
                ),
                verify=tr(
                    f"Повторный аудит: в {rel} у сторонних скриптов есть integrity.",
                    f"Re-run audit: third-party scripts in {rel} have integrity attributes.",
                ),
            )  # fmt: skip
