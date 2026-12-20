"""WEB: nginx/Apache by the effective configuration (catalog section 3, plan task 4.3)."""

from __future__ import annotations

import re
from collections.abc import Iterable

from brodefender.i18n import tr
from brodefender.models import Area, Priority
from brodefender.rules.base import Outcome, RuleMeta, register
from brodefender.rules.server.facts import ServerFacts, cmd, conf, finding, need, not_checked
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.nginx import handling
from brodefender.rules.server.srv import SERVER, ServerRule, package_findings

PROBE = "brodefender-probe.php"
# .htaccess forms that stop PHP in a directory (catalog WEB-03 "молчит, если").
_HTACCESS_OFF = re.compile(
    r"php_(?:admin_)?flag\s+engine\s+(?:off|0)|RemoveHandler\s+[^\n]*\.php|RemoveType\s+[^\n]*\.php|"
    r"SetHandler\s+(?:none|default-handler)|"
    r"<FilesMatch[^>]*\.(?:php|ph)[^>]*>[^<]*(?:Require\s+all\s+denied|Deny\s+from\s+all)|"
    r"RewriteRule\s+[^\n]*\.php[^\n]*\[[^\]]*F",
    re.I,
)


@register
class VulnerableWebServer(ServerRule):
    meta = RuleMeta(
        id="WEB-01", area=Area.WEB, title="Уязвимая версия nginx/Apache", priority=Priority.P1,
        fp_guards=("бэкпорт подтверждён фидом дистрибутива",
                   "сборки nginx.org/BitrixVM сверяются с BroDefender Threat Feed (upstream OSS, без NGINX Plus)"),
        sources=("OWASP Server Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        yield from package_findings(self, sf, ("web",), tr("Уязвимый веб-сервер", "Vulnerable web server"))


def _upload_dirs(sf: ServerFacts) -> list[str]:
    base = sf.web_root or ""
    return [f"{base}/{d.strip()}" for d in sf.text("webroot_dirs").splitlines() if d.strip()]


@register
class PhpInUploads(ServerRule):
    meta = RuleMeta(
        id="WEB-03", area=Area.WEB, title="Исполнение PHP в каталогах загрузок", priority=Priority.P1,
        fp_guards=("запрет есть в любой форме: location с deny/return, ^~-префикс без PHP, вложенный location, "
                   ".htaccess с `php_flag engine off` / `<FilesMatch>` / `RemoveHandler`",
                   "каталог вне document root (не отдаётся вебом)"),
        sources=("OWASP Server Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "webroot_dirs"):
            yield cov
            return
        dirs = _upload_dirs(sf)
        if not dirs:
            return
        if sf.status("nginx") == "missing":
            yield from self._apache(sf, dirs)
            return
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        servers = sf.site_servers()
        if not servers:
            yield not_checked(
                self.meta,
                tr(
                    f"в nginx нет server с root внутри {sf.web_root}",
                    f"no nginx server block with root inside {sf.web_root}",
                ),
            )
            return
        for server, docroot in servers:
            name = " ".join(server.first("server_name").args) if server.first("server_name") else docroot
            exec_dirs, unknown = [], []
            for d in dirs:
                if not d.startswith(docroot + "/"):
                    continue  # not served
                uri = d[len(docroot) :] + "/" + PROBE
                h = handling(server, uri)
                if h.kind == "php":
                    exec_dirs.append((d, uri, h.where))
                elif h.kind == "unknown":
                    unknown.append(f"{uri}: {h.where}")
            if unknown:
                yield not_checked(self.meta, f"{name}: " + "; ".join(unknown[:3]))
            if not exec_dirs:
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    f"nginx выполняет PHP из каталогов загрузок ({name})",
                    f"nginx executes PHP from upload directories ({name})",
                ),
                path=server.file, component="nginx",
                evidence=[conf("nginx -T", "\n".join(f"{uri} → {where}" for _d, uri, where in exec_dirs[:10])),
                          cmd(f"find {sf.web_root} -type d", "\n".join(d for d, _u, _w in exec_dirs[:10]))],
                scenario=tr(
                    "Любая ошибка загрузки файлов (плагин, форма, редактор) кладёт .php в каталог загрузок, "
                    "и nginx отдаёт его PHP-FPM: веб-шелл и полный контроль над сайтом.",
                    "Any file upload flaw (plugin, form, editor) lets an attacker place a .php file in the upload "
                    "directory and nginx passes it to PHP-FPM: web shell and full site compromise.",
                ),
                fix=[
                    tr(
                        "В server-блок перед `location ~ \\.php$` добавьте запрет для каталогов загрузок.",
                        "Add a deny rule for upload directories in the server block before `location ~ \\.php$`.",
                    ),
                    tr(
                        "Проверьте `nginx -t` и перезагрузите nginx.",
                        "Validate with `nginx -t` and reload nginx.",
                    ),
                ],
                snippet="location ~* ^/(?:" + "|".join(sorted({u.strip("/").split("/" + PROBE)[0]
                                                               for _d, u, _w in exec_dirs})) + r")/.*\.php$ {"
                        "\n    deny all;\n}",
                risks=tr(
                    "Если в каталоге загрузок лежит нужный PHP-скрипт — это ошибка структуры сайта, перенесите его.",
                    "If a legitimate PHP script lives inside the upload directory, that is a site layout defect — relocate it.",
                ),
                verify=tr(
                    f"`curl -I https://<сайт>{exec_dirs[0][1]}` → 403/404, а не 200/500 от PHP.",
                    f"`curl -I https://<site>{exec_dirs[0][1]}` → 403/404, not 200/500 from PHP.",
                ),
            )  # fmt: skip

    def _apache(self, sf: ServerFacts, dirs: list[str]) -> Iterable[Outcome]:
        if sf.status("apache") != "ok":
            return
        open_dirs = []
        for d in dirs:
            f = sf.c.files.get(f"{d}/.htaccess")
            if f is None or not _HTACCESS_OFF.search(f.data.decode("utf-8", "replace")):
                open_dirs.append(d)
        if open_dirs:
            yield not_checked(
                self.meta,
                tr(
                    "Apache: действующая конфигурация не читается (нужен `apachectl -S` и "
                    "vhost); без запрета в .htaccess: ",
                    "Apache: effective configuration cannot be read (`apachectl -S` and "
                    "vhost needed); no restriction in .htaccess: ",
                )
                + ", ".join(open_dirs[:5]),
            )


_SECRET_VARS = ("$http_authorization", "$http_cookie", "$request_body")


@register
class SecretsInLogs(ServerRule):
    meta = RuleMeta(
        id="WEB-07", area=Area.WEB, title="Секреты в логах", priority=Priority.P2,
        fp_guards=("формат с секретами объявлен, но ни один access_log его не использует",),
        sources=("OWASP Server Security",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if sf.status("nginx") == "missing":
            return
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        cfg = sf.nginx
        assert cfg is not None  # noqa: S101 — need() checked the section
        formats = {n: f for n, f in cfg.log_formats().items() if any(v in f for v in _SECRET_VARS)}
        if not formats:
            return
        used = {}
        for d in cfg.access_logs():
            if len(d.args) > 1 and d.args[1] in formats:
                used.setdefault(d.args[1], []).append(f"{d.file}: access_log {' '.join(d.args)}")
        for name in formats:
            if name not in used:
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        f"log_format {name} с секретами не используется",
                        f"log_format {name} containing secrets is not used",
                    ),
                )
        if not used:
            return
        leaked = sorted({v for n in used for v in _SECRET_VARS if v in formats[n]})
        yield finding(
            self.meta, sf,
            title=tr(
                f"nginx пишет в журнал {', '.join(leaked)}",
                f"nginx writes {', '.join(leaked)} to access logs",
            ),
            component="nginx",
            evidence=[conf("nginx -T", "\n".join(f"log_format {n} {formats[n]}" for n in used)),
                      conf("nginx -T", "\n".join(x for v in used.values() for x in v))],
            scenario=tr(
                "Заголовки Authorization, cookie сессий или тела запросов с паролями копятся в журналах: "
                "доступ к логам (бэкап, ротация, сторонний сборщик) даёт захват аккаунтов.",
                "Authorization headers, session cookies, or request bodies with passwords accumulate in log files: "
                "access to logs (backups, rotation, external collectors) leads to account takeover.",
            ),
            fix=[
                tr(
                    "Уберите секретные переменные из log_format (или замените форматом без них).",
                    "Remove sensitive variables from log_format (or switch to a format without them).",
                ),
                tr(
                    "Удалите или очистите уже накопленные журналы с секретами; смените затронутые токены и пароли.",
                    "Delete or purge existing log files containing secrets; rotate exposed tokens and passwords.",
                ),
            ],
            risks=tr(
                "Диагностика по этим полям станет недоступна — логируйте идентификатор запроса.",
                "Diagnostics using these fields will no longer be available — log a request ID instead.",
            ),
            verify=tr(
                "`nginx -T | grep log_format` без $http_authorization, $http_cookie, $request_body.",
                "`nginx -T | grep log_format` does not contain $http_authorization, $http_cookie, or $request_body.",
            ),
        )  # fmt: skip


DEFERRED = {
    "WEB-02": "нет машиночитаемого источника условий конфигурации из бюллетеней: OSV и KEV описывают версии, "
    "а не конструкции nginx; хардкодить CVE запрещено (каталог) — правило ждёт такого фида",
}
DEFERRED_EN = {
    "WEB-02": "no machine-readable source of configuration conditions from advisories: OSV and KEV describe versions, "
    "not nginx constructs; hardcoding CVEs is prohibited (catalog) — rule awaits such a feed",
}
