"""EXT-01…EXT-07: files and interfaces served to anyone (catalog section 9, plan task 6.2).

Order for every path (catalog header): the soft-404 baseline, one GET (archives: a Range request for the
first bytes), a content marker. A 200 alone is never a finding. Paths come from a short dictionary and
from the files the server listing found inside the document root (FS-02…FS-05). Response bodies are not
stored; evidence carries masked first lines or only the signature.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from brodefender.i18n import tr
from brodefender.models import Area, Priority
from brodefender.rules.base import NO_LEGIT_ANALOG, AuditContext, Outcome, RuleMeta, register
from brodefender.rules.ext.common import (
    HTTP,
    ExtRule,
    finding,
    http_ev,
    masker,
    merge,
    served,
    server_note,
    server_paths,
    suppressed,
)
from brodefender.web.site import External, Site

# ------------------------------------------------------------------ EXT-01 .env

ENV_PATHS = ("/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.backup", "/.env.bak", "/.env.old",
             "/.env.save")  # fmt: skip
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.*?)\s*$", re.M)
_KNOWN_KEY = re.compile(r"^(?:APP_KEY|APP_SECRET|SECRET_KEY|DATABASE_URL|DB_(?:PASSWORD|HOST|USERNAME|USER|DATABASE)|"
                        r"MAIL_PASSWORD|REDIS_PASSWORD|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|JWT_SECRET|NEXTAUTH_SECRET|"
                        r"STRIPE_SECRET(?:_KEY)?|[A-Z0-9_]*(?:PASSWORD|SECRET|_TOKEN|API_KEY|PRIVATE_KEY))$")  # fmt: skip


def env_pairs(text: str) -> list[tuple[str, str]]:
    if text.lstrip().startswith("<"):
        return []  # HTML page, not a dotenv file
    return [(m.group(1), m.group(2).strip("'\"")) for m in _ENV_LINE.finditer(text[:65536])]


def env_excerpt(ctx: AuditContext, pairs: list[tuple[str, str]]) -> str:
    m = masker(ctx)
    lines = []
    for key, value in pairs[:8]:
        if value:
            m.add_secret(value, tr("значение из .env", ".env value"))
            lines.append(f"{key}={m.token(value, tr('значение', 'value'))}")
        else:
            lines.append(f"{key}=")
    return "\n".join(lines) + (
        tr(f"\n… всего переменных: {len(pairs)}", f"\n… total variables: {len(pairs)}") if len(pairs) > 8 else ""
    )


@register
class EnvServed(ExtRule):
    meta = RuleMeta(
        id="EXT-01", area=Area.EXT, title="Отдаётся .env", priority=Priority.P0,
        fp_guards=("тело совпадает с soft-404 сайта", "HTML-страница или меньше двух строк KEY=VALUE",
                   "нет ни одного известного ключа (APP_KEY, DB_PASSWORD, *_SECRET…)"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        paths = merge(ENV_PATHS, server_paths(ctx).env)
        for site in ext.probe_sites():
            hits = []
            for path in paths:
                r = site.get(path)
                pairs = env_pairs(r.text) if r.status == 200 else []
                if len(pairs) < 2:
                    continue
                if not any(_KNOWN_KEY.match(k) for k, _v in pairs):
                    yield suppressed(
                        self.meta, site, r.url, "fp_guard",
                        tr("строки KEY=VALUE без известных ключей", "KEY=VALUE lines without known secret keys"),
                    )  # fmt: skip
                    continue
                if site.soft404(r, path):
                    yield suppressed(
                        self.meta, site, r.url, "fp_guard",
                        tr("ответ совпадает с soft-404 сайта", "response matches the site's soft-404 page"),
                    )  # fmt: skip
                    continue
                hits.append((path, r, pairs))
            for path, r, pairs in hits:
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"Файл {path} с паролями и ключами скачивается с сайта",
                        f"File {path} with passwords and keys is publicly downloadable",
                    ),
                    url=r.url,
                    evidence=[http_ev(r, env_excerpt(ctx, pairs) + server_note(ctx, path))],
                    scenario=tr(
                        "Любой посетитель скачивает файл и получает пароль БД, ключ приложения (подделка "
                        "сессий, расшифровка cookie) и ключи сторонних сервисов. Такие файлы ищут "
                        "автоматические сканеры постоянно.",
                        "Anyone can download this file and obtain database credentials, application keys "
                        "(allowing session forgery and cookie decryption), and third-party API secrets. "
                        "Automated scanners continuously probe for exposed .env files.",
                    ),
                    fix=[
                        tr(
                            "Закройте отдачу файлов, начинающихся с точки, в конфигурации сайта (фрагмент ниже) и "
                            "перезагрузите nginx.",
                            "Deny serving dotfiles in the web server configuration (snippet below) and reload nginx.",
                        ),
                        tr(
                            "Вынесите .env за пределы document root (для Laravel/Symfony document root — `public/`).",
                            "Move .env outside the document root (for Laravel/Symfony, set document root to `public/`).",
                        ),
                        tr(
                            "Смените все секреты из файла: пароль БД, APP_KEY/SECRET_KEY, ключи API — они уже "
                            "могли быть скачаны.",
                            "Rotate all secrets from the file (DB password, APP_KEY/SECRET_KEY, API keys) — assume "
                            "they have already been downloaded.",
                        ),
                    ],
                    snippet="location ~ /\\.(?!well-known) {\n    deny all;\n}",
                    risks=tr(
                        "Смена APP_KEY разлогинит пользователей и сделает нечитаемыми данные, "
                        "зашифрованные старым ключом, — планируйте смену.",
                        "Rotating APP_KEY logs out active users and invalidates data encrypted with the old key — "
                        "plan the rotation carefully.",
                    ),
                    verify=tr(
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 или 404.",
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 or 404.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ EXT-02 VCS

_SHA = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?\s*$")
_CRED_URL = re.compile(r"://[^/\s:@]+:[^@\s/]+@")


def vcs_probe(site: Site, base: str) -> tuple[str, str, object] | None:
    """(kind, path, response) when the VCS directory at ``base`` (``/`` or ``/sub/``) is served."""
    r = site.get(base + ".git/HEAD")
    if r.status == 200 and (r.text.startswith("ref:") or _SHA.match(r.text)) and served(site, r, base + ".git/HEAD"):
        return "git", base + ".git/HEAD", r
    r = site.get(base + ".git/config")
    if (
        r.status == 200
        and "[core]" in r.text
        and not r.text.lstrip().startswith("<")
        and served(site, r, base + ".git/config")
    ):
        return "git", base + ".git/config", r
    return None


def _vcs_bases(ctx: AuditContext) -> list[tuple[str, str]]:
    """(base URI, kind) — the root plus VCS directories found on the server."""
    bases = [("/", "git")]
    for uri, _path in server_paths(ctx).vcs:
        name = uri.rstrip("/").rsplit("/", 1)[-1]
        parent = uri.rstrip("/")[: -len(name)] or "/"
        kind = {".git": "git", ".svn": "svn", ".hg": "hg"}.get(name, "git")
        if (parent, kind) not in bases:
            bases.append((parent, kind))
    return bases[:12]


@register
class VcsServed(ExtRule):
    meta = RuleMeta(
        id="EXT-02", area=Area.EXT, title="Отдаётся репозиторий", priority=Priority.P0,
        fp_guards=(NO_LEGIT_ANALOG, "отдача .git/HEAD или .git/config наружу не бывает штатной; "
                                    "ответ с HTML или совпадающий с soft-404 не считается"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.probe_sites():
            for base, kind in _vcs_bases(ctx):
                got = None
                if kind == "git":
                    got = vcs_probe(site, base)
                elif kind == "svn":
                    r = site.get(base + ".svn/wc.db")
                    if (
                        r.status == 200
                        and r.body.startswith(b"SQLite format 3")
                        and served(site, r, base + ".svn/wc.db")
                    ):
                        got = ("svn", base + ".svn/wc.db", r)
                else:
                    r = site.get(base + ".hg/requires")
                    if r.status == 200 and "revlogv1" in r.text and served(site, r, base + ".hg/requires"):
                        got = ("hg", base + ".hg/requires", r)
                if got is None:
                    continue
                vcs, path, r = got
                text = r.text.splitlines()[0][:80] if r.text else ""  # type: ignore[attr-defined]
                if vcs == "git" and path.endswith("config"):
                    text = "[core] …" + (
                        tr(
                            "; в url удалённого репозитория есть логин и пароль/токен",
                            "; remote repository URL contains a username and password/token",
                        )
                        if _CRED_URL.search(r.text)  # type: ignore[attr-defined]
                        else ""
                    )
                elif vcs != "git":
                    text = tr(f"служебный файл {vcs}", f"{vcs} metadata file")
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"Каталог {vcs} сайта скачивается снаружи ({base}{'.' + vcs}/)",
                        f"Site {vcs} directory is publicly downloadable ({base}{'.' + vcs}/)",
                    ),
                    url=r.url,  # type: ignore[attr-defined]
                    evidence=[http_ev(r, masker(ctx).mask_text(text) + server_note(ctx, base + "." + vcs + "/"))],  # type: ignore[arg-type]
                    scenario=tr(
                        "Открытый каталог репозитория позволяет восстановить исходники целиком (инструменты "
                        "вроде git-dumper), а с ними — пароли из истории коммитов и уязвимости в коде.",
                        "An exposed VCS directory lets an attacker reconstruct the entire source tree (using tools "
                        "like git-dumper), uncovering hardcoded credentials in commit history and code flaws.",
                    ),
                    fix=[
                        tr(
                            f"Запретите отдачу `/.{vcs}` в nginx (фрагмент ниже) или уберите каталог из document root "
                            "(деплой через `git archive`/rsync без `.git`).",
                            f"Deny serving `/.{vcs}` in nginx (snippet below) or remove the directory from document "
                            "root (deploy via `git archive`/rsync excluding `.git`).",
                        ),
                        tr(
                            "Проверьте историю на секреты и смените найденные: история уже могла быть скачана.",
                            "Audit commit history for secrets and rotate any found — assume the repo has already been downloaded.",
                        ),
                    ],
                    snippet="location ~ /\\.(?:git|svn|hg) {\n    deny all;\n}",
                    risks=tr("Нет: сайту каталог VCS не нужен.", "None: the site does not need a VCS directory."),
                    verify=tr(
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {site.url(path)}` → 403 или 404.",
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {site.url(path)}` → 403 or 404.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ EXT-03 backups, dumps, keys

BACKUP_PATHS = ("/backup.zip", "/backup.tar.gz", "/backup.tgz", "/backup.sql", "/backup.sql.gz", "/dump.sql",
                "/dump.sql.gz", "/db.sql", "/database.sql", "/site.zip", "/www.zip", "/public_html.zip", "/html.zip",
                "/wordpress.zip", "/id_rsa", "/.ssh/id_rsa", "/server.key", "/private.key")  # fmt: skip
_SQL = re.compile(rb"^(?:--\s*(?:MySQL|MariaDB|PostgreSQL) (?:database )?dump|/\*!\d{5}|SET NAMES|"
                  rb"(?:DROP TABLE IF EXISTS|CREATE TABLE|INSERT INTO|LOCK TABLES)\s)", re.I | re.M)  # fmt: skip
_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
RANGE = {"Range": "bytes=0-1023"}


def signature(body: bytes) -> str | None:
    head = body[:1024]
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh") and head[3:4].isdigit():
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head[257:262] == b"ustar":
        return "tar"
    if _KEY.search(head):
        return tr("закрытый ключ", "private key")
    if not head.lstrip().startswith(b"<") and _SQL.search(head):
        return tr("дамп SQL", "SQL dump")
    return None


def _size(r) -> str:
    total = (r.header("content-range") or "").rpartition("/")[2]
    size = total if total.isdigit() else r.header("content-length") or "?"
    return tr(f"размер {size} байт", f"size {size} bytes")


def backup_paths(ctx: AuditContext, site: Site) -> list[str]:
    host = site.domain
    names = {host, host.split(".")[0], host.removeprefix("www.")}
    by_domain = [f"/{n}.{ext}" for n in sorted(names) for ext in ("zip", "tar.gz", "sql")]
    return merge(BACKUP_PATHS + tuple(by_domain), server_paths(ctx).dumps)


@register
class BackupServed(ExtRule):
    meta = RuleMeta(
        id="EXT-03", area=Area.EXT, title="Отдаются бэкапы, дампы, ключи", priority=Priority.P0,
        fp_guards=(NO_LEGIT_ANALOG, "находка только по сигнатуре содержимого (магические байты архива, начало "
                                    "SQL-дампа, заголовок закрытого ключа), а не по коду ответа"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.probe_sites():
            hits = []
            for path in backup_paths(ctx, site):
                r = site.get(path, RANGE)
                if r.status not in (200, 206):
                    continue
                sig = signature(r.body)
                if sig and not site.soft404(r, path):
                    hits.append((path, r, sig))
            if not hits:
                continue
            path, r, sig = hits[0]
            lines = [f"{p}: {s}, {_size(x)}{server_note(ctx, p)}" for p, x, s in hits[:10]]
            yield finding(
                self.meta, site,
                title=tr(
                    f"С сайта скачиваются архивы, дампы или ключи ({len(hits)})",
                    f"Archives, database dumps, or private keys are publicly downloadable ({len(hits)})",
                ),
                url=r.url,
                evidence=[http_ev(r, "Range: bytes=0-1023 → " + "\n".join(lines))],
                scenario=tr(
                    "Любой посетитель скачивает архив сайта или дамп базы: пользователи, пароли, ключи, "
                    "исходники. Имена вроде backup.zip и dump.sql перебирают автоматические сканеры.",
                    "Anyone can download a site archive or database dump containing user records, passwords, "
                    "keys, and source code. Automated scanners routinely brute-force filenames like backup.zip and dump.sql.",
                ),
                fix=[
                    tr(
                        "Удалите файлы из каталога сайта или перенесите их за пределы document root (права 600).",
                        "Delete these files from the web root or move them outside document root (with mode 600).",
                    ),
                    tr(
                        "Если это дамп или ключ — считайте его утёкшим: смените пароли и ключи, которые в нём есть.",
                        "If it is a dump or private key, treat it as compromised and rotate all exposed passwords and keys.",
                    ),
                    tr(
                        "Настройте бэкапы так, чтобы они писали вне каталога сайта.",
                        "Configure backup jobs to write outside the web root.",
                    ),
                ],
                risks=tr(
                    "Перед удалением убедитесь, что файл не нужен (сохраните копию вне сервера).",
                    "Verify the file is not needed before deleting (keep an off-server copy if required).",
                ),
                verify=f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 404.",
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-04 phpinfo, status pages

STATUS_PATHS = ("/phpinfo.php", "/info.php", "/php_info.php", "/i.php", "/test.php", "/server-status",
                "/nginx_status", "/status", "/stub_status", "/fpm-status", "/php-fpm-status")  # fmt: skip
_PHPINFO = re.compile(r"<title>[^<]*phpinfo\(\)[^<]*</title>|PHP Version \d[^<]{0,40}</h1>", re.I)
_PHPVER = re.compile(r"PHP Version (\d[\w.+~-]*)")


def status_kind(text: str) -> str | None:
    if _PHPINFO.search(text[:20000]) and ("PHP License" in text or "Configuration File (php.ini) Path" in text):
        return "phpinfo"
    if "Apache Server Status for" in text:
        return "Apache server-status"
    if "Active connections:" in text and "server accepts handled requests" in text:
        return "nginx stub_status"
    if re.search(r"^pool:\s", text, re.M) and "process manager:" in text and "accepted conn:" in text:
        return "php-fpm status"
    return None


@register
class InfoPagesServed(ExtRule):
    meta = RuleMeta(
        id="EXT-04", area=Area.EXT, title="Открыты phpinfo и status-страницы", priority=Priority.P1,
        fp_guards=("ответ совпадает с soft-404", "нет маркеров phpinfo/status в теле (код 200 не считается)",
                   "доступ закрыт (401/403)"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        paths = merge(STATUS_PATHS, server_paths(ctx).diag)
        for site in ext.probe_sites():
            hits = []
            for path in paths:
                r = site.get(path)
                kind = status_kind(r.text) if r.status == 200 else None
                if kind and not site.soft404(r, path):
                    hits.append((path, r, kind))
            if not hits:
                continue
            lines = []
            for p, x, kind in hits[:10]:
                ver = _PHPVER.search(x.text) if kind == "phpinfo" else None
                lines.append(f"{p}: {kind}{' ' + ver.group(1) if ver else ''}{server_note(ctx, p)}")
            path, r, kind = hits[0]
            yield finding(
                self.meta, site,
                title=tr("Снаружи открыты диагностические страницы: ", "Diagnostic pages are publicly exposed: ")
                      + ", ".join(sorted({k for _p, _x, k in hits})),
                url=r.url,
                evidence=[http_ev(r, "\n".join(lines))],
                scenario=tr(
                    "phpinfo раскрывает пути, версии, переменные окружения (часто с паролями) и настройки "
                    "PHP; status-страницы — адреса клиентов и запрашиваемые URL, включая токены в "
                    "параметрах. Это готовая разведка для атаки.",
                    "phpinfo reveals file paths, software versions, environment variables (often containing "
                    "passwords), and PHP settings; status pages expose client IPs and requested URLs including "
                    "query tokens — providing ready-made reconnaissance for attackers.",
                ),
                fix=[
                    tr(
                        "Удалите диагностические скрипты (phpinfo, info.php, test.php) из каталога сайта.",
                        "Delete diagnostic scripts (phpinfo, info.php, test.php) from the web root.",
                    ),
                    tr(
                        "Закройте status-страницы: `allow 127.0.0.1; deny all;` в их location.",
                        "Restrict status pages with `allow 127.0.0.1; deny all;` in their location block.",
                    ),
                ],
                snippet="location = /nginx_status {\n    stub_status;\n    allow 127.0.0.1;\n    deny all;\n}",
                risks=tr(
                    "Мониторинг, который читает status-страницу снаружи, перестанет работать — разрешите его IP.",
                    "External monitoring reading the status page will stop working — allowlist its IP first.",
                ),
                verify=tr(
                    f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 или 404.",
                    f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 or 404.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-05 directory listing

LISTING_PATHS = ("/uploads/", "/upload/", "/wp-content/uploads/", "/files/", "/backup/", "/backups/", "/storage/",
                 "/tmp/")  # fmt: skip  # noqa: S108 — a URL path probed on the site
_INDEX = re.compile(
    r"<title>\s*(?:Index of /|Directory listing for /)|<h1>\s*(?:Index of /|Directory listing for /)", re.I
)
_HREF = re.compile(r'href="([^"?/][^"?]*)"', re.I)
_RISKY = re.compile(r"\.(?:sql|zip|tar|gz|tgz|bak|old|dump|env|php|py|key|pem|7z|rar)$", re.I)


@register
class DirectoryListing(ExtRule):
    meta = RuleMeta(
        id="EXT-05", area=Area.EXT, title="Листинг каталогов", priority=Priority.P2,
        fp_guards=("ответ совпадает с soft-404", "нет заголовка листинга «Index of /» (код 200 не считается)"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        paths = merge(LISTING_PATHS, server_paths(ctx).upload_dirs, cap=10)
        for site in ext.probe_sites():
            hits = []
            for path in paths:
                r = site.get(path)
                if r.status == 200 and _INDEX.search(r.text[:4096]) and not site.soft404(r, path):
                    entries = [h for h in _HREF.findall(r.text) if h not in ("../", "./")]
                    hits.append((path, r, entries))
            if not hits:
                continue
            risky = sorted({e for _p, _r, es in hits for e in es if _RISKY.search(e)})
            path, r, _es = hits[0]
            yield finding(
                self.meta, site,
                title=tr(
                    f"Включён листинг каталогов ({', '.join(p for p, _r, _e in hits[:5])})",
                    f"Directory listing is enabled ({', '.join(p for p, _r, _e in hits[:5])})",
                ) + (
                    tr(" — в листинге видны архивы или код", " — archives or source code are visible in the listing")
                    if risky
                    else ""
                ),
                url=r.url,
                priority=Priority.P1 if risky else None,
                evidence=[http_ev(
                    r,
                    "\n".join(
                        tr(f"{p}: Index of, записей {len(es)}", f"{p}: Index of, {len(es)} entries")
                        for p, _r, es in hits[:5]
                    ) + ((tr("\nфайлы: ", "\nfiles: ") + ", ".join(risky[:10])) if risky else ""),
                )],
                scenario=tr(
                    "Листинг показывает все загруженные файлы: документы пользователей, забытые архивы и "
                    "скрипты — их не нужно угадывать.",
                    "Directory listing exposes all uploaded files, user documents, forgotten archives, and scripts "
                    "without requiring attackers to guess their paths.",
                ),
                fix=[
                    tr(
                        "Выключите листинг: уберите `autoindex on` (nginx) или `Options +Indexes` (Apache).",
                        "Disable directory listing: remove `autoindex on` (nginx) or `Options +Indexes` (Apache).",
                    ),
                    tr(
                        "Уберите из каталогов загрузок архивы и скрипты, которые там видны.",
                        "Remove exposed archives and scripts from upload directories.",
                    ),
                ],
                snippet="autoindex off;",
                risks=tr(
                    "Если листинг нужен для раздачи файлов — оставьте его только в отдельном каталоге без "
                    "пользовательских данных.",
                    "If directory listing is required for public downloads, limit it to a dedicated folder without user data.",
                ),
                verify=f"`curl -s {r.url} | grep -c 'Index of'` → 0.",
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-06 debug and dev interfaces


DEBUG_PROBES: tuple[tuple[str, str, str, re.Pattern[str], Priority], ...] = (
    ("Laravel Telescope", "/telescope/requests", "text", re.compile(r"window\.Telescope\s*=|<title>\s*Telescope"), Priority.P0),
    ("Laravel Horizon", "/horizon/dashboard", "text", re.compile(r"window\.Horizon\s*=|<title>\s*Horizon"), Priority.P1),
    ("Laravel Debugbar", "/_debugbar/open", "json", re.compile(r'^\s*\[\s*\{[^\]]*"utime"'), Priority.P0),
    ("Symfony Profiler", "/_profiler/", "text", re.compile(r"<title>[^<]*Symfony Profiler"), Priority.P0),
    ("Werkzeug debugger", "/console", "text", re.compile(r"Werkzeug[\s\S]{0,4000}(?:__debugger__|CONSOLE_MODE)"), Priority.P0),
    ("Spring Boot actuator /env", "/actuator/env", "json", re.compile(r'"(?:propertySources|activeProfiles)"\s*:'), Priority.P0),
    ("Vite dev server", "/@vite/client", "js", re.compile(r"createHotContext|import\.meta\.hot"), Priority.P0),
    ("Next.js dev server", "/_next/static/development/_buildManifest.js", "js", re.compile(r"self\.__BUILD_MANIFEST\s*="), Priority.P0),
)  # fmt: skip


@register
class DebugInterfaces(ExtRule):
    meta = RuleMeta(
        id="EXT-06", area=Area.EXT, title="Открыты отладочные и dev-интерфейсы", priority=Priority.P0,
        fp_guards=("ответ совпадает с soft-404", "нет маркера интерфейса в теле",
                   "закрыт (401/403/редирект на вход) — на staging тоже молчит"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.probe_sites():
            for name, path, _kind, marker, prio in DEBUG_PROBES:
                r = site.get(path)
                if r.status != 200 or not marker.search(r.text[:65536]) or site.soft404(r, path):
                    continue
                yield finding(
                    self.meta, site,
                    title=tr(f"{name} открыт из интернета", f"{name} is exposed to the internet"),
                    url=r.url,
                    priority=prio,
                    component=name,
                    evidence=[http_ev(
                        r,
                        tr(f"маркер {name} в ответе; тело не сохраняется", f"{name} marker in response; body not saved"),
                    )],
                    scenario=tr(
                        "Отладочный интерфейс показывает запросы с cookie и токенами, переменные окружения с "
                        "паролями, SQL-запросы; dev-серверы отдают исходники, а консоль Werkzeug даёт "
                        "выполнение кода.",
                        "Debug interfaces expose requests with cookies and tokens, environment variables with "
                        "passwords, and SQL queries; dev servers leak source code, and the Werkzeug console allows "
                        "arbitrary code execution.",
                    ),
                    fix=[
                        tr(
                            f"Отключите {name} в проде: уберите пакет из прод-зависимостей или выключите его "
                            "конфигурацией окружения.",
                            f"Disable {name} in production: remove the package from production dependencies or turn "
                            "it off via environment configuration.",
                        ),
                        tr(
                            "Если интерфейс нужен — закройте его авторизацией (gate) и списком IP.",
                            "If the interface is needed, protect it with authentication (gate) and an IP allowlist.",
                        ),
                        tr(
                            "Dev-сервер (Vite, Next dev) не должен обслуживать прод: соберите приложение и "
                            "запускайте production-сервер.",
                            "Never serve production traffic with a dev server (Vite, Next dev): build the app and run "
                            "a production server.",
                        ),
                        tr(
                            "Смените секреты, которые интерфейс мог показать.",
                            "Rotate any secrets the interface may have exposed.",
                        ),
                    ],
                    risks=tr(
                        "Проверьте, что сайт работает без отладочного пакета (кэш конфигурации, провайдеры).",
                        "Verify the application runs cleanly without the debug package (config cache, service providers).",
                    ),
                    verify=tr(
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 или 404.",
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 or 404.",
                    ),
                )  # fmt: skip


# ------------------------------------------------------------------ EXT-07 DB admin interfaces

ADMIN_PATHS = ("/phpmyadmin/", "/phpMyAdmin/", "/pma/", "/myadmin/", "/dbadmin/", "/adminer.php", "/adminer/")
_PMA = re.compile(r"phpMyAdmin", re.I)
_PMA_LOGIN = re.compile(r'name="pma_(?:username|password)"|id="input_username"')
_ADMINER = re.compile(r"Adminer")
_ADMINER_LOGIN = re.compile(r'name="auth\[(?:username|password)\]"')


def admin_kind(text: str) -> str | None:
    head = text[:65536]
    if _PMA.search(head) and _PMA_LOGIN.search(head):
        return "phpMyAdmin"
    if _ADMINER.search(head) and _ADMINER_LOGIN.search(head):
        return "Adminer"
    return None


def admin_paths(ctx: AuditContext) -> list[str]:
    from brodefender.rules.server.facts import server_facts
    from brodefender.rules.server.pnl import detected

    extra = [(u, s) for u, s in server_paths(ctx).diag if "adminer" in u.lower()]
    sf = server_facts(ctx)
    if sf is not None:
        docroots = sorted({r for _s, r in sf.site_servers()}, key=len, reverse=True)
        for p in detected(sf):
            if p.kind != "tool" or not p.path:
                continue
            for d in docroots:
                if p.path.startswith(d + "/"):
                    extra.append((p.path[len(d) :].rstrip("/") + "/", p.path))
                    break
    return merge(ADMIN_PATHS, extra, cap=10)


@register
class DbAdminServed(ExtRule):
    meta = RuleMeta(
        id="EXT-07", area=Area.EXT, title="Админки БД без ограничения", priority=Priority.P1,
        fp_guards=("закрыт по IP или basic-auth (снаружи 401/403)", "нет формы входа phpMyAdmin/Adminer в ответе",
                   "/wp-admin и /bitrix/admin сами по себе не находка: ограничение перебора проверяет DET-09"),
        sources=("OWASP Web Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        paths = admin_paths(ctx)
        for site in ext.probe_sites():
            for path in paths:
                r = site.get(path)
                kind = admin_kind(r.text) if r.status == 200 else None
                if not kind or site.soft404(r, path):
                    continue
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"Форма входа {kind} открыта из интернета ({path})",
                        f"{kind} login page is exposed to the internet ({path})",
                    ),
                    url=r.url,
                    component=kind,
                    evidence=[http_ev(r, tr(f"форма входа {kind}", f"{kind} login form") + server_note(ctx, path.rstrip('/')))],
                    scenario=tr(
                        f"{kind} перебирают ботами круглосуточно; подобранный или утёкший пароль БД даёт "
                        "полный доступ к данным, а уязвимости самой админки — выполнение кода.",
                        f"Bots brute-force {kind} around the clock; a guessed or leaked DB password grants full "
                        "data access, and vulnerabilities in the admin panel itself can lead to code execution.",
                    ),
                    fix=[tr(
                        f"Закройте {kind} списком IP (`allow <ваш IP>; deny all;`) или basic-auth, либо удалите "
                        "его с сервера и подключайтесь к БД через SSH-туннель.",
                        f"Restrict {kind} with an IP allowlist (`allow <your IP>; deny all;`) or HTTP basic auth, "
                        "or remove it from the server and connect to the database over an SSH tunnel.",
                    )],
                    snippet=f"location ^~ {path.rstrip('/') if path.endswith('.php') else path} {{\n"
                            + tr("    allow 203.0.113.10;  # ваш IP\n    deny all;\n}",
                                 "    allow 203.0.113.10;  # your IP\n    deny all;\n}"),
                    risks=tr(
                        "Не забудьте разрешить свой IP до применения, иначе доступ потеряете и вы.",
                        "Make sure to allowlist your own IP before applying, or you will lock yourself out.",
                    ),
                    verify=tr(
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 (или 401 с basic-auth).",
                        f"`curl -s -o /dev/null -w '%{{http_code}}' {r.url}` → 403 (or 401 with basic auth).",
                    ),
                )  # fmt: skip
                break
