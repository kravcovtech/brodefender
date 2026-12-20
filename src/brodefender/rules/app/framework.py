"""CODE-04…CODE-07: framework configuration on the server (plan task 5.4, spec С7 п. 10 and 11).

Only the server's configuration counts (a local ``.env`` is a developer's): without server data these rules
go to «Охват». Precedence follows each framework: Laravel's ``bootstrap/cache/config.php`` over ``.env``;
Symfony's ``.env.local.php`` over ``.env``/``.env.local``; a variable set in the FPM pool (``env[...]``)
over any dotenv file. On staging (С7 п. 10) debug findings are raised only when the site is not closed
by basic-auth or an IP allow-list in nginx.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

from brodefender.i18n import tr
from brodefender.models import Area, CoverageItem, Evidence, Priority
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.rules.server.facts import ServerFacts, finding, not_checked, server_facts, suppressed
from brodefender.rules.server.nginx import Directive
from brodefender.stack import Stack
from brodefender.web.site import External

SERVER = frozenset({"server"})
_TRUE = ("1", "true", "on", "yes")
WEAK_SECRETS = {"somerandomstring", "thistokenisnotsosecretchangeit", "changeme", "secret", "your-secret-key",
                "put your unique phrase here"}  # fmt: skip
WP_SALTS = ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT",
            "LOGGED_IN_SALT", "NONCE_SALT")  # fmt: skip


@dataclass(frozen=True)
class Setting:
    value: str | None  # None: set in a way we cannot evaluate statically (env lookup, expression)
    source: str  # file path
    line: str  # the line as written (masked by the report writer)


def _dotenv(text: str) -> dict[str, tuple[str, str]]:
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
        if m:
            v = m.group(2)
            v = v[1:-1] if v[:1] in "\"'" and v.endswith(v[:1]) and len(v) > 1 else v.split(" #", 1)[0].strip()
            out[m.group(1)] = (v, line.strip())
    return out


def _abs(sf: ServerFacts, rel: str) -> str:
    """Absolute server path of an application root given relative to the web root."""
    root = sf.web_root or ""
    return f"{root}/{rel}" if rel else root


class Files:
    """Server files of one application root."""

    def __init__(self, sf: ServerFacts, root: str) -> None:
        self.sf = sf
        self.root = root.rstrip("/")

    def path(self, rel: str) -> str:
        return f"{self.root}/{rel}" if rel else self.root

    def text(self, rel: str) -> str | None:
        f = self.sf.c.files.get(self.path(rel))
        return f.data.decode("utf-8", "replace") if f and not f.truncated else None


def _pool_env(sf: ServerFacts, name: str) -> Setting | None:
    for pool in sf.pools:
        for key in (f"env[{name}]",):
            if key in pool.settings:
                v = pool.settings[key].strip().strip("\"'")
                return Setting(v, pool.file, f"{key} = {v}")
    return None


def _env_setting(sf: ServerFacts, fs: Files, name: str, files: tuple[str, ...]) -> Setting | None:
    """Value of an environment variable as the application sees it: FPM pool, then dotenv files in order."""
    got = _pool_env(sf, name)
    if got is not None:
        return got
    found = None
    for rel in files:
        text = fs.text(rel)
        if text is None:
            continue
        vals = _dotenv(text)
        if name in vals:
            found = Setting(vals[name][0], fs.path(rel), vals[name][1])
    return found


def _php_define(text: str, name: str) -> tuple[str | None, str] | None:
    m = re.search(rf"""define\s*\(\s*['"]{name}['"]\s*,\s*([^)]+?)\s*\)""", text)
    if not m:
        return None
    raw = m.group(1).strip()
    if raw.lower() in ("true", "false"):
        return raw.lower(), m.group(0)
    if raw[:1] in "'\"":
        return raw.strip("'\""), m.group(0)
    return None, m.group(0)


def debug_settings(sf: ServerFacts, st: Stack) -> list[tuple[str, Setting]]:
    """(what is enabled, where) for one application on the server; empty when debug is off or unknown."""
    fs = Files(sf, _abs(sf, st.root))
    out: list[tuple[str, Setting]] = []
    if st.name == "laravel":
        cached = fs.text("bootstrap/cache/config.php")
        if cached is not None:
            m = re.search(r"'app'\s*=>\s*(?:array\s*\(|\[).*?'debug'\s*=>\s*(true|false)", cached, re.S)
            if m and m.group(1) == "true":
                out.append(
                    (
                        tr("APP_DEBUG (кэш конфигурации)", "APP_DEBUG (cached config)"),
                        Setting("true", fs.path("bootstrap/cache/config.php"), "'debug' => true"),
                    )
                )
            return out
        s = _env_setting(sf, fs, "APP_DEBUG", (".env",))
        if s and (s.value or "").lower() in _TRUE:
            out.append(("APP_DEBUG", s))
    elif st.name == "symfony":
        local_php = fs.text(".env.local.php")
        if local_php is not None:
            for key in ("APP_ENV", "APP_DEBUG"):
                m = re.search(rf"""['"]{key}['"]\s*=>\s*['"]?([^'",\s]+)""", local_php)
                if m and ((key == "APP_ENV" and m.group(1) == "dev") or (key == "APP_DEBUG" and m.group(1) in _TRUE)):
                    out.append((key, Setting(m.group(1), fs.path(".env.local.php"), m.group(0))))
            return out
        env = _env_setting(sf, fs, "APP_ENV", (".env", ".env.local"))
        dbg = _env_setting(sf, fs, "APP_DEBUG", (".env", ".env.local"))
        if dbg and (dbg.value or "").lower() in _TRUE:
            out.append(("APP_DEBUG", dbg))
        elif env and env.value == "dev" and not (dbg and (dbg.value or "").lower() in ("0", "false")):
            out.append(
                (
                    tr("APP_ENV=dev (отладка включена по умолчанию)", "APP_ENV=dev (debug enabled by default)"),
                    env,
                )
            )
    elif st.name == "yii":
        for rel in ("web/index.php", "frontend/web/index.php", "backend/web/index.php", "index.php"):
            text = fs.text(rel)
            if text is None:
                continue
            got = _php_define(text, "YII_DEBUG")
            if got and got[0] == "true":
                out.append(("YII_DEBUG", Setting("true", fs.path(rel), got[1])))
        s = _env_setting(sf, fs, "YII_DEBUG", (".env",))
        if s and (s.value or "").lower() in _TRUE:
            out.append(("YII_DEBUG", s))
    elif st.name == "django":
        ds = django_settings(fs)
        if ds is not None and ds.get("DEBUG") and ds["DEBUG"].value == "True":
            out.append(("DEBUG", ds["DEBUG"]))
    elif st.name == "wordpress":
        text = fs.text("wp-config.php")
        if text is not None:
            dbg, disp = _php_define(text, "WP_DEBUG"), _php_define(text, "WP_DEBUG_DISPLAY")
            if dbg and dbg[0] == "true" and not (disp and disp[0] == "false"):
                out.append(
                    (
                        tr(
                            "WP_DEBUG при выводе ошибок на страницу (WP_DEBUG_DISPLAY не false)",
                            "WP_DEBUG with on-screen error display (WP_DEBUG_DISPLAY is not false)",
                        ),
                        Setting("true", fs.path("wp-config.php"), dbg[1]),
                    )
                )
    elif st.name == "bitrix":
        text = fs.text("bitrix/.settings.php")
        if text is not None:
            m = re.search(r"'exception_handling'\s*=>.*?'debug'\s*=>\s*(true|false)", text, re.S)
            if m and m.group(1) == "true":
                out.append(("exception_handling.debug", Setting("true", fs.path("bitrix/.settings.php"),
                                                                 "'debug' => true")))  # fmt: skip
    return out


# ------------------------------------------------------------------ Django settings (static, no import)

_PY_ASSIGN = re.compile(r"^([A-Z_][A-Z0-9_]*)\s*=\s*(.+?)\s*(?:#.*)?$")
_PY_STAR = re.compile(r"^from\s+(\.*)([\w.]*)\s+import\s+\*")


def _py_value(raw: str) -> str | None:
    if raw in ("True", "False"):
        return raw
    m = re.fullmatch(r"""[rbu]?(['"])(.*)\1""", raw)
    if m:
        return m.group(2)
    m = re.fullmatch(r"[\[(](.*)[\])]", raw)
    if m and not re.search(r"[a-zA-Z_]\s*\(", m.group(1)):
        return m.group(1)
    return None


def _settings_module(fs: Files) -> str | None:
    for rel in ("manage.py", "wsgi.py", "asgi.py"):
        text = fs.text(rel)
        if text:
            m = re.search(r"""DJANGO_SETTINGS_MODULE['"]\s*,\s*['"]([\w.]+)['"]""", text)
            if m:
                return m.group(1)
    return None


def django_settings(fs: Files, rel: str | None = None, depth: int = 0) -> dict[str, Setting] | None:
    """Top-level assignments of the settings module, star imports merged first; None when not on the server."""
    if rel is None:
        mod = _settings_module(fs)
        candidates = [mod.replace(".", "/") + ".py"] if mod else []
        candidates += [p[len(fs.root) + 1:] for p in fs.sf.c.files if p.startswith(fs.root + "/")
                       and p.endswith("/settings.py")]  # fmt: skip
        rel = next((c for c in candidates if fs.text(c) is not None), None)
        if rel is None:
            return None
    text = fs.text(rel)
    if text is None or depth > 3:
        return None
    out: dict[str, Setting] = {}
    for line in text.splitlines():
        m = _PY_STAR.match(line)
        if m:
            base = PurePosixPath(rel).parent
            for _ in range(max(len(m.group(1)) - 1, 0)):
                base = base.parent
            target = (base / (m.group(2).replace(".", "/") + ".py")).as_posix() if m.group(1) else \
                m.group(2).replace(".", "/") + ".py"  # fmt: skip
            out.update(django_settings(fs, target, depth + 1) or {})
            continue
        m = _PY_ASSIGN.match(line)
        if m:
            out[m.group(1)] = Setting(_py_value(m.group(2)), fs.path(rel), line.strip())
    return out


# ------------------------------------------------------------------ environment and nginx guards


def _restricted(server: Directive) -> str | None:
    """basic-auth or an allow-list on the site's server block (or its "/" location), as written in nginx."""
    blocks = [server] + [d for d in server.find("location") if d.args[-1:] == ["/"]]
    for b in blocks:
        ab = b.first("auth_basic")
        if ab and ab.args and ab.args[0].lower() != "off":
            return tr(f"auth_basic в {b.file}", f"auth_basic in {b.file}")
        allows = b.find("allow")
        denies = [d for d in b.find("deny") if d.args == ["all"]]
        if allows and denies:
            ips = ", ".join(a.args[0] for a in allows[:3])
            return tr(f"allow {ips} + deny all в {b.file}", f"allow {ips} + deny all in {b.file}")
    return None


def staging_open(sf: ServerFacts) -> tuple[bool | None, str]:
    """On staging: is the site open without basic-auth/allow-list? (None: nginx config not read)."""
    sites = sf.site_servers()
    if not sites:
        return None, tr("конфигурация nginx сайта не прочитана", "site nginx configuration was not read")
    closed = [_restricted(s) for s, _r in sites]
    if all(closed):
        return False, "; ".join(c for c in closed if c)
    return True, tr(
        "в nginx нет basic-auth и allow-list для сайта",
        "no basic-auth or IP allow-list configured in nginx for the site",
    )


def _stacks(ctx: AuditContext) -> list[Stack]:
    return [s for s in ctx.facts.get("server_stack") or [] if isinstance(s, Stack)]


class _ServerConfigRule(Rule):
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return
        if not sf.web_root:
            yield not_checked(
                self.meta,
                tr(
                    "каталог сайта на сервере не определён — конфигурация не прочитана",
                    "site directory on the server could not be determined — configuration not read",
                ),
            )
            return
        yield from self.check(sf, _stacks(ctx))

    def check(self, sf: ServerFacts, stacks: list[Stack]) -> Iterable[Outcome]:  # pragma: no cover
        return ()


_NAMES = {"laravel": "Laravel", "symfony": "Symfony", "yii": "Yii", "django": "Django", "wordpress": "WordPress",
          "bitrix": "1С-Битрикс"}  # fmt: skip


def _stack_name(key: str) -> str:
    if key == "bitrix":
        return tr("1С-Битрикс", "1C-Bitrix")
    return _NAMES[key]


_DEBUG_FIX = {
    "laravel": ("APP_DEBUG=false в .env на сервере, затем `php artisan config:cache`.", "APP_DEBUG=false"),
    "symfony": ("APP_ENV=prod и APP_DEBUG=0 (в .env.local или переменных пула FPM), затем "
                "`composer dump-env prod`.", "APP_ENV=prod\nAPP_DEBUG=0"),
    "yii": ("Удалить define('YII_DEBUG', true) и YII_ENV dev из входного скрипта (web/index.php).",
            "defined('YII_DEBUG') or define('YII_DEBUG', false);"),
    "django": ("DEBUG = False в настройках прода (лучше из переменной окружения).", "DEBUG = False"),
    "wordpress": ("define('WP_DEBUG', false); при отладке на проде — WP_DEBUG_DISPLAY false и WP_DEBUG_LOG вне "
                  "docroot.", "define( 'WP_DEBUG', false );\ndefine( 'WP_DEBUG_DISPLAY', false );"),
    "bitrix": ("В bitrix/.settings.php: 'exception_handling' → 'debug' => false.", "'debug' => false,"),
}  # fmt: skip
_DEBUG_FIX_EN = {
    "laravel": "Set APP_DEBUG=false in .env on the server, then run `php artisan config:cache`.",
    "symfony": "Set APP_ENV=prod and APP_DEBUG=0 (in .env.local or FPM pool env), then run `composer dump-env prod`.",
    "yii": "Remove define('YII_DEBUG', true) and YII_ENV dev from the entry script (web/index.php).",
    "django": "Set DEBUG = False in production settings (preferably loaded from an environment variable).",
    "wordpress": "Set define('WP_DEBUG', false); if debugging in production, set WP_DEBUG_DISPLAY to false and place WP_DEBUG_LOG outside docroot.",
    "bitrix": "In bitrix/.settings.php, set 'exception_handling' → 'debug' => false.",
}


def _debug_fix(key: str) -> tuple[str, str]:
    fix_ru, snippet = _DEBUG_FIX[key]
    return tr(fix_ru, _DEBUG_FIX_EN[key]), snippet


@register
class DebugInProd(_ServerConfigRule):
    meta = RuleMeta(
        id="CODE-04", area=Area.CODE, title="Отладочный режим в проде", priority=Priority.P1,
        fp_guards=("только локальная копия, сервер недоступен — не находка (конфигурация разработчика)",
                   "staging закрыт basic-auth или allow-list в nginx (С7 п. 10)",
                   "значение задано выражением или переменной окружения, которую не прочитать"),
        sources=("OWASP Framework Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts, stacks: list[Stack]) -> Iterable[Outcome]:
        for st in stacks:
            if st.name not in _DEBUG_FIX:
                continue
            hits = debug_settings(sf, st)
            if not hits:
                continue
            note_ru = ""
            note_en = ""
            if sf.env == "staging":
                open_, why = staging_open(sf)
                if open_ is False:
                    yield suppressed(
                        self.meta,
                        sf,
                        "fp_guard",
                        tr(f"staging закрыт: {why}", f"staging restricted: {why}"),
                        path=hits[0][1].source,
                    )
                    continue
                if open_ is None:
                    yield not_checked(
                        self.meta,
                        tr(
                            f"staging: {why} — открыт ли сайт, не проверено",
                            f"staging: {why} — could not verify whether the site is publicly accessible",
                        ),
                    )
                    continue
                note_ru = " (staging без ограничения доступа)"
                note_en = " (unrestricted staging)"
            fix, snippet = _debug_fix(st.name)
            name = _stack_name(st.name)
            joined = ", ".join(h[0] for h in hits)
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{name}: включена отладка ({joined}){note_ru}",
                    f"{name}: debug mode enabled ({joined}){note_en}",
                ),
                path=hits[0][1].source, component=st.name,
                evidence=[Evidence(kind="config", source=s.source, excerpt=s.line[:300]) for _w, s in hits[:3]],
                scenario=tr(
                    "Страница ошибки в режиме отладки показывает стек вызовов, пути, фрагменты кода и часто "
                    "переменные окружения с паролями; у части фреймворков отладка даёт выполнение кода.",
                    "Debug error pages expose stack traces, file paths, code snippets, and often environment "
                    "variables containing passwords; in some frameworks debug mode allows remote code execution.",
                ),
                fix=[
                    fix,
                    tr(
                        "Проверить, что страница ошибки после изменения не показывает трассировку.",
                        "Verify that error pages no longer display stack traces after the change.",
                    ),
                ],
                snippet=snippet,
                risks=tr(
                    "Подробности ошибок пропадут со страниц — смотрите их в журнале приложения; откат — вернуть прежнее значение в конфигурации.",
                    "Detailed errors will no longer appear on web pages — check application logs instead; rollback — restore the previous configuration value.",
                ),
                verify=tr(
                    "Повторный аудит: в конфигурации на сервере отладка выключена.",
                    "Re-run audit: debug mode is disabled in the server configuration.",
                ),
            )  # fmt: skip


_DEBUG_TOOLS = {("Packagist", "laravel/telescope"): "Laravel Telescope", ("Packagist", "barryvdh/laravel-debugbar"):
                "Laravel Debugbar", ("Packagist", "symfony/web-profiler-bundle"): "Symfony Profiler",
                ("PyPI", "django-debug-toolbar"): "Django Debug Toolbar", ("PyPI", "werkzeug"): None}  # fmt: skip


@register
class DebugToolsInProd(Rule):
    meta = RuleMeta(
        id="CODE-05", area=Area.CODE, title="Отладочные инструменты в проде", priority=Priority.P1,
        fp_guards=("маршрут инструмента закрыт снаружи (EXT-06)", "инструмент только в dev-зависимостях"),
        sources=("OWASP Framework Security",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return bool(self._tools(ctx))

    def _tools(self, ctx: AuditContext) -> list[str]:
        from brodefender.rules.app.deps import analyse
        from brodefender.rules.app.view import app_view

        out = []
        for ld in analyse(app_view(ctx)).locks:
            for d in [*ld.prod, *ld.dev_installed]:
                label = _DEBUG_TOOLS.get((d.ecosystem, d.name.lower() if d.ecosystem == "PyPI" else d.name))
                if label:
                    out.append(f"{label} ({d.name} {d.version}, {ld.lock.path})")
        return out

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        tools = self._tools(ctx)
        ran = isinstance(ctx.facts.get("external"), External)
        joined = "; ".join(tools)
        yield CoverageItem(
            subject=self.meta.id,
            status="checked" if ran else "not_checked",
            reason=tr(
                f"в прод-зависимостях: {joined}"
                + (
                    " — объединено с EXT-06: находка, если маршрут отвечает снаружи"
                    if ran
                    else " — отвечает ли маршрут снаружи, проверяет EXT-06; внешние проверки не выполнялись"
                ),
                f"in production dependencies: {joined}"
                + (
                    " — merged with EXT-06: reported if the route responds externally"
                    if ran
                    else " — external route accessibility is checked by EXT-06; external checks were not run"
                ),
            ),
        )


def weak_secrets(sf: ServerFacts, st: Stack) -> list[tuple[str, Setting]]:
    fs = Files(sf, _abs(sf, st.root))
    out: list[tuple[str, Setting]] = []

    def weak(v: str | None) -> bool:
        if v is None:
            return False
        s = v.strip()
        from brodefender.apps.leaks import placeholder

        return s == "" or s.lower() in WEAK_SECRETS or len(set(s)) < 5 or (placeholder(s) and not s.startswith("$"))

    if st.name == "laravel":
        s = _env_setting(sf, fs, "APP_KEY", (".env",))
        if s is not None and (weak(s.value.removeprefix("base64:") if s.value else s.value)):
            out.append(("APP_KEY", s))
    elif st.name == "symfony":
        s = _env_setting(sf, fs, "APP_SECRET", (".env", ".env.local"))
        if s is not None and weak(s.value):
            out.append(("APP_SECRET", s))
    elif st.name == "django":
        ds = django_settings(fs) or {}
        s = ds.get("SECRET_KEY")
        if s is not None and weak(s.value):
            out.append(("SECRET_KEY", s))
    elif st.name == "wordpress":
        text = fs.text("wp-config.php") or ""
        for name in WP_SALTS:
            got = _php_define(text, name)
            if got and got[0] is not None and weak(got[0]):
                out.append((name, Setting(got[0], fs.path("wp-config.php"), got[1])))
    return out


_SECRET_FIX = {
    "laravel": ("`php artisan key:generate --force` на сервере, затем `php artisan config:cache`. Старые сессии и "
                "зашифрованные значения станут недействительны."),
    "symfony": "Сгенерировать APP_SECRET (`openssl rand -hex 32`) и задать в .env.local или переменных пула FPM.",
    "django": "Сгенерировать SECRET_KEY (`django.core.management.utils.get_random_secret_key()`) и читать из окружения.",
    "wordpress": "Заменить ключи и соли значениями с https://api.wordpress.org/secret-key/1.1/salt/ — все сессии "
                 "сбросятся.",
}  # fmt: skip
_SECRET_FIX_EN = {
    "laravel": "Run `php artisan key:generate --force` on the server, then `php artisan config:cache`. Existing sessions and encrypted values will be invalidated.",
    "symfony": "Generate APP_SECRET (`openssl rand -hex 32`) and set it in .env.local or FPM pool environment variables.",
    "django": "Generate SECRET_KEY (`django.core.management.utils.get_random_secret_key()`) and load it from the environment.",
    "wordpress": "Replace keys and salts with values from https://api.wordpress.org/secret-key/1.1/salt/ — all sessions will be reset.",
}


def _secret_fix(key: str) -> str:
    return tr(_SECRET_FIX[key], _SECRET_FIX_EN[key])


@register
class WeakFrameworkSecret(_ServerConfigRule):
    meta = RuleMeta(
        id="CODE-06", area=Area.CODE, title="Слабый или стандартный секрет фреймворка", priority=Priority.P1,
        fp_guards=("no legitimate analog", "пустой или публично известный секрет подписи (cookie, сессии, CSRF) "
                   "не бывает правильной настройкой; значение из переменной окружения не оценивается"),
        sources=("OWASP Framework Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts, stacks: list[Stack]) -> Iterable[Outcome]:
        for st in stacks:
            if st.name not in _SECRET_FIX:
                continue
            hits = weak_secrets(sf, st)
            if not hits:
                continue
            keys = ", ".join(sorted({h[0] for h in hits}))[:120]
            sname = _stack_name(st.name)
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{sname}: пустой или стандартный {keys}",
                    f"{sname}: empty or default {keys}",
                ),
                path=hits[0][1].source, component=st.name,
                evidence=[
                    Evidence(
                        kind="config",
                        source=s.source,
                        excerpt=f"{name}: "
                        + (
                            tr("пусто", "empty")
                            if not (s.value or "").strip()
                            else tr("значение из публичного шаблона", "public template value")
                        ),
                    )
                    for name, s in hits[:4]
                ],
                scenario=tr(
                    "Секретом подписываются cookie сессий и токены: известное значение позволяет подделать "
                    "сессию администратора, а у Laravel/Django — и данные, которые фреймворк десериализует.",
                    "Session cookies and tokens are signed with this secret: a known value allows forging "
                    "administrator sessions, and in Laravel/Django tampering with deserialized data.",
                ),
                fix=[_secret_fix(st.name)],
                risks=tr(
                    "Смена ключа завершит все сессии и сделает недействительными подписанные ссылки и cookie — пользователям придётся войти заново. Отката нет: старый ключ известен.",
                    "Rotating the key invalidates all active sessions, signed URLs, and cookies — users will need to log in again. No rollback: the old key is publicly known.",
                ),
                verify=tr(
                    "Повторный аудит: секрет на сервере не пустой и не совпадает с шаблоном.",
                    "Re-run audit: server secret is non-empty and does not match a known template.",
                ),
            )  # fmt: skip


def _host_fixed(sf: ServerFacts) -> str | None:
    """nginx answers other Host values with its own default server, not with the site (guard of CODE-07)."""
    if sf.nginx is None:
        return None
    sites = [s for s, _r in sf.site_servers()]
    if not sites:
        return None
    if any("default_server" in a or a == "default" for s in sites for d in s.find("listen") for a in d.args):
        return None
    if any(n.args and set(n.args) & {"_", "*"} for s in sites for n in s.find("server_name")):
        return None
    others = [s for s in sf.nginx.servers() if s not in sites]
    if any("default_server" in a for s in others for d in s.find("listen") for a in d.args):
        return tr(
            "у nginx отдельный default_server, сайт отвечает только на свои server_name",
            "nginx has a separate default_server; the site only answers its own server_name",
        )
    return None


@register
class DjangoAllowedHosts(_ServerConfigRule):
    meta = RuleMeta(
        id="CODE-07", area=Area.CODE, title="Django: ALLOWED_HOSTS = ['*'] в проде", priority=Priority.P2,
        fp_guards=("прокси жёстко фиксирует Host: отдельный default_server, у сайта нет default и catch-all",
                   "DEBUG=True — это CODE-04", "staging закрыт basic-auth или allow-list (С7 п. 10)"),
        sources=("OWASP Framework Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts, stacks: list[Stack]) -> Iterable[Outcome]:
        for st in stacks:
            if st.name != "django":
                continue
            ds = django_settings(Files(sf, _abs(sf, st.root)))
            if not ds or "ALLOWED_HOSTS" not in ds:
                continue
            hosts, debug = ds["ALLOWED_HOSTS"], ds.get("DEBUG")
            if hosts.value is None or not re.search(r"""['"]\*['"]""", hosts.value):
                continue
            if debug is None or debug.value != "False":
                continue
            fixed = _host_fixed(sf)
            if fixed:
                yield suppressed(self.meta, sf, "fp_guard", fixed, path=hosts.source)
                continue
            if sf.env == "staging" and staging_open(sf)[0] is False:
                yield suppressed(
                    self.meta, sf, "fp_guard", tr("staging закрыт", "staging restricted"), path=hosts.source
                )
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    "Django принимает любой Host (ALLOWED_HOSTS = ['*'])",
                    "Django accepts any Host header (ALLOWED_HOSTS = ['*'])",
                ),
                path=hosts.source, component="django",
                evidence=[Evidence(kind="config", source=hosts.source, excerpt=hosts.line[:200])],
                scenario=tr(
                    "Сайт строит абсолютные ссылки из заголовка Host: письмо сброса пароля со ссылкой на домен "
                    "атакующего, отравление кэша.",
                    "The site builds absolute URLs from the Host header, enabling password-reset link hijacking "
                    "to an attacker-controlled domain and cache poisoning.",
                ),
                fix=[
                    tr(
                        "ALLOWED_HOSTS — список доменов сайта; в nginx — default_server с `return 444` для чужих Host.",
                        "Set ALLOWED_HOSTS to the explicit list of site domains; configure an nginx default_server with `return 444` for unknown Host headers.",
                    )
                ],
                snippet="ALLOWED_HOSTS = ['example.com', 'www.example.com']",
                risks=tr(
                    "Запросы на домены, которых нет в списке, получат 400 — перечислите все домены и поддомены сайта; откат — вернуть прежнее значение.",
                    "Requests to unlisted domains will receive HTTP 400 — include all site domains and subdomains; rollback — restore the previous value.",
                ),
                verify=tr(
                    "Повторный аудит: ALLOWED_HOSTS без '*'.",
                    "Re-run audit: ALLOWED_HOSTS does not contain '*'.",
                ),
            )  # fmt: skip
