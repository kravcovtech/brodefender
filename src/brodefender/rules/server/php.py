"""PHP: PHP and PHP-FPM by the effective pool configuration, not the CLI (catalog section 2, plan task 4.2)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from brodefender.i18n import tr, tr_field
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.base import Outcome, RuleMeta, register
from brodefender.rules.server import vulns
from brodefender.rules.server.facts import (
    FpmBinary,
    Pool,
    ServerFacts,
    cmd,
    conf,
    domain_names,
    finding,
    need,
    not_checked,
    php_info,
    truthy,
)
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.srv import SERVER, Evidence_feed, ServerRule, package_findings
from brodefender.vulndata import refdata
from brodefender.vulndata.refdata import PhpMitigation, PhpSetting

# Frameworks that set display_errors themselves in production mode (their error handler wins over php.ini).
_SELF_HANDLING = ("laravel", "symfony")


@register
class VulnerablePhp(ServerRule):
    meta = RuleMeta(
        id="PHP-01", area=Area.PHP, title="Уязвимая версия PHP", priority=Priority.P1,
        fp_guards=("бэкпорт подтверждён фидом дистрибутива (сравнивается версия пакета, не upstream)",
                   "сборки sury/Remi на поддерживаемых ветках сверяются с BroDefender Threat Feed (upstream); "
                   "EOL-ветки Remi с бэкпортами поставщика уходят в «Охват»"),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        yield from package_findings(
            self,
            sf,
            ("php",),
            tr("Уязвимый PHP", "Vulnerable PHP"),
            extra_steps=lambda i: _stopgap_steps(sf, i),
            extra_cves=lambda cves: _stopgap_steps_for_cves(sf, cves, distro_only=False),
        )


def _php_version(sf: ServerFacts) -> tuple[str | None, str]:
    for b in sf.fpm:
        if b.version:
            return b.version, b.path
    v = php_info(sf.text("php_cli")).get("PHP Version")
    return v, "php (CLI)"


def _php_origin(sf: ServerFacts, major_minor: str) -> str:
    """'distro' | 'sury' | 'remi' | 'manual' — who supplies security fixes for this PHP."""
    rows = [line.split("\t") for line in sf.text("packages").splitlines()]
    mm = major_minor.replace(".", "")
    for cols in rows:
        name = cols[0]
        version = cols[1] if len(cols) > 1 else ""
        if not re.match(rf"^php(?:{re.escape(major_minor)}|{mm})?-(?:fpm|cli|common)$|^php{mm}-php-(?:fpm|cli)$", name):
            continue
        if "deb.sury.org" in version:
            return "sury"
        if ".remi" in version or name.startswith(f"php{mm}-php"):
            return "remi"
        return "distro"
    return "manual" if (sf.fpm or sf.text("php_cli")) else "distro"


@register
class PhpEol(ServerRule):
    meta = RuleMeta(
        id="PHP-02", area=Area.PHP, title="Ветка PHP без поддержки безопасности", priority=Priority.P1,
        fp_guards=("PHP из пакетов дистрибутива: исправления бэкпортирует поставщик ОС (поддержка ОС — SRV-05)",
                   "PHP из репозитория Remi: поставщик бэкпортирует исправления"),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        version, where = _php_version(sf)
        if not version:
            return
        mm = ".".join(version.split(".")[:2])
        eol = (sf.bundle.eol if sf.bundle is not None else {}).get("php")
        if eol is None:
            yield not_checked(
                self.meta,
                tr("данные endoflife.date для PHP недоступны", "endoflife.date data for PHP unavailable"),
            )
            return
        cycle = eol.cycle_for(version)
        if cycle is None or not cycle.is_eol:
            return
        origin = _php_origin(sf, mm)
        if origin in ("distro", "remi"):
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"PHP {mm} EOL upstream, но собран {origin}: исправления от поставщика",
                    f"PHP {mm} is EOL upstream, but packaged by {origin}: vendor backports security fixes",
                ),
                component=f"php {version}",
            )
            return
        yield finding(
            self.meta, sf,
            title=tr(
                f"PHP {mm} больше не получает исправлений безопасности",
                f"PHP {mm} no longer receives security fixes (EOL)",
            ),
            component=f"php {version}",
            evidence=[
                cmd(
                    f"{where} -i",
                    tr(f"PHP Version => {version}; источник: {origin}", f"PHP Version => {version}; source: {origin}"),
                ),
                Evidence_feed(
                    tr(
                        f"endoflife.date: php {cycle.name} — EOL с {cycle.eol_from}",
                        f"endoflife.date: php {cycle.name} — EOL since {cycle.eol_from}",
                    )
                ),
            ],
            scenario=tr(
                "Новые уязвимости интерпретатора этой ветки не исправляются; эксплойт против PHP или его "
                "расширений даёт выполнение кода в контексте сайта.",
                "New vulnerabilities in this PHP branch are no longer fixed; an exploit against PHP or its "
                "extensions grants code execution in the site context.",
            ),
            fix=[
                tr(
                    f"Переведите сайт на поддерживаемую ветку PHP (последняя: {cycle.latest or 'см. php.net'}) и "
                    "проверьте совместимость кода и расширений.",
                    f"Migrate the site to a supported PHP branch (latest: {cycle.latest or 'see php.net'}) and "
                    "verify code and extension compatibility.",
                ),
                tr(
                    "После перехода удалите старые пакеты и пул FPM.",
                    "After migrating, remove the old PHP packages and FPM pool.",
                ),
            ],
            risks=tr(
                "Смена ветки PHP может сломать старый код: тестируйте на копии сайта.",
                "Changing the PHP branch may break legacy code: test on a staging copy first.",
            ),
            verify=tr(
                "`php-fpm -i | grep 'PHP Version'` показывает поддерживаемую ветку.",
                "`php-fpm -i | grep 'PHP Version'` shows a supported PHP branch.",
            ),
        )  # fmt: skip


@register
class FpmNotRestarted(ServerRule):
    meta = RuleMeta(
        id="PHP-03", area=Area.PHP, title="Воркеры FPM не перезапущены после обновления", priority=Priority.P1,
        fp_guards=("бинарь master-процесса на диске тот же, что запущен (нет пометки «(deleted)»)",),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if not sf.fpm:
            return
        if not sf.as_root:
            yield not_checked(
                self.meta,
                tr(
                    "нужен root: /proc/<pid>/exe мастер-процесса FPM читает только root",
                    "root required: only root can read /proc/<pid>/exe of the FPM master process",
                ),
            )
            return
        hits = [line for line in sf.text("procs_deleted").splitlines() if "php-fpm" in line]
        if not hits:
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "PHP-FPM работает со старым бинарём: обновление установлено, но не применено",
                "PHP-FPM is running an old binary: update installed but not applied",
            ),
            component="php-fpm",
            evidence=[cmd("readlink /proc/<pid>/exe", "\n".join(hits[:5]))],
            scenario=tr(
                "Пакет PHP обновлён (обычно ради исправлений), но запущенный процесс — прежняя версия: "
                "исправления не действуют до перезапуска.",
                "The PHP package was updated (typically for security fixes), but the running process is still "
                "the previous version: fixes do not take effect until restart.",
            ),
            fix=[
                tr(
                    "Перезапустите FPM: `systemctl restart php*-fpm` (или `php-fpm`).",
                    "Restart FPM: `systemctl restart php*-fpm` (or `php-fpm`).",
                )
            ],
            risks=tr("Короткий перерыв обработки PHP-запросов.", "Brief interruption in PHP request handling."),
            verify=tr(
                "`ls -l /proc/$(pgrep -o php-fpm)/exe` без пометки `(deleted)`.",
                "`ls -l /proc/$(pgrep -o php-fpm)/exe` does not show `(deleted)`.",
            ),
        )  # fmt: skip


def _effective(sf: ServerFacts, pool: Pool, binary: FpmBinary | None, key: str) -> tuple[str | None, str]:
    """Effective value of an ini key for a pool: admin override in the pool, then .user.ini, then php.ini."""
    over = pool.ini(key)
    if over and "admin" in over[0]:
        return over[1], f"{pool.file}: {over[0]} = {over[1]}"
    if key == "display_errors" and sf.web_root:  # PHP_INI_ALL: .user.ini in the web root applies
        for path, f in sf.c.files.items():
            if path.endswith("/.user.ini") and path.startswith(sf.web_root + "/"):
                m = re.search(rf"^\s*{key}\s*=\s*(\S+)", f.data.decode("utf-8", "replace"), re.M | re.I)
                if m:
                    return m.group(1), f"{path}: {key} = {m.group(1)}"
    if over:
        return over[1], f"{pool.file}: {over[0]} = {over[1]}"
    if binary is not None and key in binary.info:
        ini = binary.info.get("Loaded Configuration File", "php.ini")
        return binary.info[key], f"{binary.path} -i: {key} => {binary.info[key]} ({ini})"
    return None, ""


@register
class DangerousPoolSetting(ServerRule):
    meta = RuleMeta(
        id="PHP-04", area=Area.PHP, title="Опасная эффективная настройка пула FPM", priority=Priority.P1,
        fp_guards=("настройка включена только в CLI, а в FPM выключена",
                   "display_errors: staging, или фреймворк (Laravel, Symfony) сам выключает вывод ошибок в проде",
                   "expose_php не учитывается (мелочь)"),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if not sf.fpm:
            return
        if cov := need(self.meta, sf, "php_fpm", "php_pools"):
            yield cov
            return
        cli = php_info(sf.text("php_cli"))
        stacks = {getattr(s, "name", "") for s in sf.stack}
        for pool in sf.pools_for_site():
            binary = sf.binary_for_pool(pool)
            v, src = _effective(sf, pool, binary, "allow_url_include")
            if truthy(v):
                yield finding(
                    self.meta, sf,
                    title=tr(
                        f"allow_url_include включён в пуле FPM «{pool.name}»",
                        f"allow_url_include is enabled in FPM pool '{pool.name}'",
                    ),
                    path=pool.file, component=binary.path if binary else "php-fpm",
                    evidence=[conf(src.split(":")[0], src)],
                    scenario=tr(
                        "Любая уязвимость include/require с пользовательским вводом превращается в выполнение "
                        "кода с чужого сервера (remote file inclusion).",
                        "Any include/require vulnerability with user input escalates to remote code execution "
                        "from an attacker-controlled server (remote file inclusion).",
                    ),
                    fix=[
                        tr(
                            "Выключите в php.ini FPM или в пуле: `php_admin_flag[allow_url_include] = off`.",
                            "Disable it in the FPM php.ini or pool config: `php_admin_flag[allow_url_include] = off`.",
                        ),
                        tr("Перезапустите FPM.", "Restart FPM."),
                    ],
                    snippet="php_admin_flag[allow_url_include] = off",
                    risks=tr(
                        "Код, который подключает файлы по URL, перестанет работать — такой код сам по себе дыра.",
                        "Code that includes files over a URL will stop working — such code is itself a security hole.",
                    ),
                    verify=tr(
                        f"`{binary.path if binary else 'php-fpm'} -i | grep allow_url_include` → Off.",
                        f"`{binary.path if binary else 'php-fpm'} -i | grep allow_url_include` → Off.",
                    ),
                )  # fmt: skip
            elif truthy(cli.get("allow_url_include")):
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        "allow_url_include включён только в CLI, в FPM выключен",
                        "allow_url_include is enabled in CLI only, disabled in FPM",
                    ),
                    path=pool.file,
                )
            v, src = _effective(sf, pool, binary, "display_errors")
            if (v or "").strip().strip("'\"").lower() == "stderr":  # FPM: worker stderr → log, never the response
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        "display_errors = stderr: в FPM ошибки идут в журнал, а не в ответ",
                        "display_errors = stderr: in FPM errors go to the log, not the HTTP response",
                    ),
                    path=pool.file,
                )
                continue
            if not truthy(v):
                continue
            if sf.env != "prod":
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        "display_errors включён на staging (С7 п. 10)",
                        "display_errors is enabled on staging (S7 item 10)",
                    ),
                    path=pool.file,
                )
            elif stacks & set(_SELF_HANDLING):
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        "фреймворк сам выключает вывод ошибок в production",
                        "framework disables error display itself in production",
                    ),
                    path=pool.file,
                )
            else:
                yield finding(
                    self.meta, sf,
                    title=tr(
                        f"display_errors включён в боевом пуле FPM «{pool.name}»",
                        f"display_errors is enabled in production FPM pool '{pool.name}'",
                    ),
                    priority=Priority.P2, path=pool.file, component=binary.path if binary else "php-fpm",
                    evidence=[conf(src.split(":")[0], src)],
                    scenario=tr(
                        "Ошибки PHP показываются посетителям: пути, фрагменты SQL и иногда учётные данные "
                        "облегчают атаку.",
                        "PHP errors are displayed to visitors: file paths, SQL fragments, and sometimes credentials "
                        "assist attackers.",
                    ),
                    fix=[
                        tr(
                            "В пуле: `php_admin_flag[display_errors] = off`, ошибки — в лог (`log_errors = on`).",
                            "In the pool config: `php_admin_flag[display_errors] = off`, log errors instead (`log_errors = on`).",
                        ),
                        tr("Перезапустите FPM.", "Restart FPM."),
                    ],
                    snippet="php_admin_flag[display_errors] = off\nphp_admin_flag[log_errors] = on",
                    risks=tr(
                        "Ошибки перестанут показываться на страницах — разработчикам нужно смотреть журнал PHP; откат — вернуть строку и перезагрузить php-fpm.",
                        "Errors will no longer appear on pages — developers should inspect the PHP error log; rollback: revert the line and reload php-fpm.",
                    ),
                    verify=tr(
                        "Ошибка в коде не выводится на странице, а пишется в журнал.",
                        "A PHP error is not printed on the page and is written to the error log instead.",
                    ),
                )  # fmt: skip


@register
class PoolRunsAsOwner(ServerRule):
    meta = RuleMeta(
        id="PHP-06", area=Area.PHP, title="Пул FPM работает от владельца кода или root", priority=Priority.P2,
        fp_guards=("у сайта штатно включено автообновление CMS из админки и владелец это принял (accept_risk)",),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if not sf.pools:
            return
        if cov := need(self.meta, sf, "webroot_tree"):
            yield cov
            return
        owner = sf.code_owner()
        for pool in sf.pools_for_site():
            user = pool.user or ""
            if user != "root" and (not owner or user != owner):
                continue
            who_ru = "root" if user == "root" else "владельца кода"
            who_en = "root" if user == "root" else "the code owner"
            yield finding(
                self.meta, sf,
                title=tr(
                    f"Пул FPM «{pool.name}» работает от {who_ru} ({user})",
                    f"FPM pool '{pool.name}' runs as {who_en} ({user})",
                ),
                path=pool.file, component="php-fpm",
                evidence=[
                    conf(pool.file, f"[{pool.name}]\nuser = {user}"),
                    cmd(
                        f"find {sf.web_root} -printf '%u'",
                        tr(f"владелец файлов кода: {owner}", f"code files owner: {owner}"),
                    ),
                ],
                scenario=tr(
                    "Уязвимость в коде сайта даёт запись в его собственные PHP-файлы: веб-шелл и бэкдор "
                    "переживают обновление, а под root — захват всего сервера.",
                    "A vulnerability in site code allows overwriting its own PHP files: web shells and backdoors "
                    "persist across updates, and running as root means full server compromise.",
                ),
                fix=[
                    tr(
                        "Создайте отдельного пользователя для пула (например, `www-site`), оставьте ему право записи "
                        "только в каталоги загрузок и кэша.",
                        "Create a dedicated user for the FPM pool (e.g. `www-site`), granting write access only "
                        "to upload and cache directories.",
                    ),
                    tr(
                        "Владелец кода — другой пользователь (деплой); права файлов 644/755.",
                        "Keep code owned by a separate deploy user with 644/755 permissions.",
                    ),
                    tr(
                        "Укажите `user`/`group` пула и перезапустите FPM.",
                        "Update `user`/`group` in the pool config and restart FPM.",
                    ),
                ],
                risks=tr(
                    "Автообновление CMS из админки перестанет писать в код: обновляйте через деплой.",
                    "In-admin CMS auto-updates will no longer be able to write to code files: deploy updates instead.",
                ),
                verify=tr(
                    "`ps -o user= -C php-fpm` для воркеров ≠ владелец файлов кода.",
                    "`ps -o user= -C php-fpm` for workers ≠ code file owner.",
                ),
            )  # fmt: skip


@register
class ModPhp(ServerRule):
    meta = RuleMeta(
        id="PHP-07", area=Area.PHP, title="mod_php вместо FPM", priority=Priority.P2,
        fp_guards=("модуль загружен, но Apache не запущен",),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if sf.status("apache") != "ok":
            return
        mods = [m.strip() for m in sf.text("apache").splitlines() if re.match(r"^\s*php\d*_module\b", m)]
        if not mods:
            return
        running = any(p.split()[-1] in ("apache2", "httpd") for p in sf.text("procs").splitlines() if p.split())
        if not running:
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    "mod_php загружен в конфигурации, Apache не запущен",
                    "mod_php is loaded in configuration, but Apache is not running",
                ),
            )
            return
        itk = sf.itk_users()
        if itk:  # pilot 10: ISPmanager runs every Apache site as its own user
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"Apache с mpm-itk: каждый сайт работает от своего пользователя (AssignUserID: {', '.join(itk)}) — изоляция сайтов есть",
                    f"Apache with mpm-itk: each site runs as its own user (AssignUserID: {', '.join(itk)}) — site isolation is present",
                ),
            )
            return
        sites = _apache_sites(sf)
        if sites is not None and len(sites) <= 1:  # the scenario needs two sites in one Apache (pilot 9.2: ISPmanager)
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"Apache слушает только loopback и обслуживает за nginx не больше одного сервера ({', '.join(sorted(sites)) or 'ни одного'}): изолировать не от кого",
                    f"Apache listens on loopback only and serves at most one site behind nginx ({', '.join(sorted(sites)) or 'none'}): nothing to isolate from",
                ),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr("PHP работает внутри Apache (mod_php)", "PHP runs inside Apache (mod_php)"),
            component="apache mod_php",
            evidence=[cmd("apache2ctl -M / httpd -M", "\n".join(mods))],
            scenario=tr(
                "Код всех сайтов выполняется от пользователя Apache в одном процессе: взлом одного сайта даёт "
                "доступ к файлам остальных, изоляция пулов невозможна.",
                "All sites execute PHP as the shared Apache user in the same process: compromising one site "
                "exposes files of the others, and pool isolation is impossible.",
            ),
            fix=[
                tr(
                    "Переведите обработку PHP на PHP-FPM (`proxy_fcgi`) с отдельным пулом на сайт.",
                    "Switch PHP execution to PHP-FPM (`proxy_fcgi`) with a dedicated pool per site.",
                ),
                tr(
                    "Отключите модуль: `a2dismod php*` (Debian/Ubuntu) или уберите LoadModule (RHEL).",
                    "Disable the module: `a2dismod php*` (Debian/Ubuntu) or remove LoadModule (RHEL).",
                ),
            ],
            risks=tr(
                "Настройки `php_value` в .htaccess перестанут действовать — перенесите их в пул или .user.ini.",
                "`php_value` directives in .htaccess will stop taking effect — move them to the FPM pool or .user.ini.",
            ),
            verify=tr("`apache2ctl -M | grep php` ничего не выводит.", "`apache2ctl -M | grep php` produces no output."),
        )  # fmt: skip


def _apache_sites(sf: ServerFacts) -> set[str] | None:
    """server_name of nginx blocks proxying to a loopback-only Apache; None when Apache is reachable directly or
    the listeners / nginx config are not known."""
    ports = [x for x in sf.listeners if (x.process or "") in ("apache2", "httpd")]
    if not ports or any(x.public for x in ports) or sf.nginx is None:
        return None
    targets = {f"{a}:{x.port}" for x in ports for a in ("127.0.0.1", "localhost", "[::1]")}
    names: set[str] = set()
    for s in sf.nginx.servers():
        for d in sf.nginx.walk(s.block):
            if d.name == "proxy_pass" and d.args and any(t in d.args[0] for t in targets):
                domains = domain_names(s)
                if domains:
                    names.add(domains[0])  # one block = one site, whatever its aliases
                break
    return names


# ------------------------------------------------------------------ PHP-05: bulletin measures


@dataclass
class _Open:
    """A bulletin vulnerability the PHP of one FPM binary is open to."""

    m: PhpMitigation
    basis: str  # why the version is affected, for the evidence
    distro_fix: bool  # the distribution already ships the fix: the update is the task (PHP-01)


@dataclass
class _Gap:
    open: _Open
    pool: Pool
    binary: FpmBinary
    missing: list[tuple[PhpSetting, str]]  # (setting, where its current value comes from)


def _branch(version: str | None) -> str | None:
    m = re.match(r"^(\d+\.\d+)\.", version or "")
    return m.group(1) if m else None


def _open_to(sf: ServerFacts, binary: FpmBinary) -> tuple[list[_Open], list[str]]:
    """Bulletin vulnerabilities this binary is open to, plus reasons it could not be decided (→ «Охват»)."""
    table = refdata.php_mitigations()
    branch = _branch(binary.version)
    if branch is None:
        return [], [
            tr(f"{binary.path}: версия PHP не определена", f"{binary.path}: PHP version could not be determined")
        ]
    origin = _php_origin(sf, branch)
    if origin == "distro":
        a = vulns.analyse(sf)
        if not a.available:
            return [], []  # PHP-01 already lists the reason in «Охват»
        out: dict[str, _Open] = {}
        for group, (version, records) in sorted(a.php.items()):
            for v in records:
                for cve in v.cves:
                    m = table.by_cve(cve)
                    if m is None or cve in out:
                        continue
                    fix = bool(v.fixed) and not v.unfixed
                    basis = (
                        tr(
                            f"{group} {version}: исправление дистрибутива — {v.fixed} ({v.id})",
                            f"{group} {version}: distribution fix — {v.fixed} ({v.id})",
                        )
                        if fix
                        else tr(
                            f"{group} {version}: дистрибутив ещё не выпустил исправление ({v.id})",
                            f"{group} {version}: distribution has not released a fix yet ({v.id})",
                        )
                    )
                    out[cve] = _Open(m, basis, fix)
        return list(out.values()), []
    opened, unknown = [], []
    for m in table.mitigations:
        hit = m.upstream_affected(binary.version or "")
        if hit is None:
            unknown.append(
                tr(
                    f"{m.cve}: PHP {binary.version} (сборка {origin}) — ветка без поддержки upstream, "
                    "бэкпорт исправления сборщиком не проверить",
                    f"{m.cve}: PHP {binary.version} ({origin} build) — upstream-unsupported branch, "
                    "vendor backport cannot be verified",
                )
            )
        elif hit:
            fix = m.fixed.get(branch, "")
            opened.append(
                _Open(
                    m,
                    tr(
                        f"PHP {binary.version} (сборка {origin}): исправлено в {fix}",
                        f"PHP {binary.version} ({origin} build): fixed in {fix}",
                    ),
                    False,
                )
            )
    return opened, unknown


def _applied(setting: PhpSetting, value: str) -> bool:
    if setting.safe == "0":
        return not truthy(value)
    return value.strip().strip("'\"").lower() == setting.safe.lower()


def _gaps(sf: ServerFacts) -> tuple[list[_Gap], list[str]]:
    gaps: list[_Gap] = []
    unknown: list[str] = []
    if not sf.fpm or not sf.ok("php_fpm") or not sf.ok("php_pools"):
        return gaps, unknown
    opened: dict[str, tuple[list[_Open], list[str]]] = {}
    for pool in sf.pools_for_site():
        binary = sf.binary_for_pool(pool) or (sf.fpm[0] if len(sf.fpm) == 1 else None)
        if binary is None:
            continue
        if binary.path not in opened:
            opened[binary.path] = _open_to(sf, binary)
            unknown += opened[binary.path][1]
        branch = _branch(binary.version) or ""
        for o in opened[binary.path][0]:
            missing = []
            for s in o.m.settings:
                if not s.applies_to(branch):
                    continue
                if s.module and binary.modules is not None and s.module not in binary.modules:
                    continue  # extension not loaded: the attack path does not exist
                value, src = _effective(sf, pool, binary, s.key)
                if value is None:
                    unknown.append(
                        tr(
                            f"{o.m.cve}: значение {s.key} в пуле «{pool.name}» не получено",
                            f"{o.m.cve}: value of {s.key} in pool '{pool.name}' was not collected",
                        )
                    )
                elif not _applied(s, value):
                    missing.append((s, src))
            if missing:
                gaps.append(_Gap(o, pool, binary, missing))
    return gaps, unknown


def _snippet(gap: _Gap) -> str:
    return "\n".join(f"php_admin_value[{s.key}] = {s.safe}" for s, _src in gap.missing)


def _stopgap_steps_for_cves(sf: ServerFacts, cves: set[str], distro_only: bool = True) -> list[str]:
    """Bulletin mitigation steps for CVEs already reported by PHP-01."""
    steps = []
    for gap in _gaps(sf)[0]:
        if (not distro_only or gap.open.distro_fix) and gap.open.m.cve in cves:
            lines = "; ".join(f"`php_admin_value[{s.key}] = {s.safe}`" for s, _src in gap.missing)
            partial = tr_field(gap.open.m, "partial") or tr(
                "мера не заменяет обновление", "this mitigation does not replace updating"
            )
            steps.append(
                tr(
                    f"Если обновить сразу нельзя — временная мера из бюллетеня {gap.open.m.cve} в пуле "
                    f"«{gap.pool.name}» ({gap.pool.file}): {lines}, затем перезапуск FPM; {partial}.",
                    f"If you cannot update immediately — temporary mitigation from advisory {gap.open.m.cve} in pool "
                    f"'{gap.pool.name}' ({gap.pool.file}): {lines}, then restart FPM; {partial}.",
                )
            )
    return steps


def _stopgap_steps(sf: ServerFacts, issue: vulns.PkgIssue) -> list[str]:
    """PHP-01 with a distribution fix: the bulletin measure as the step for «cannot update right now»."""
    return _stopgap_steps_for_cves(sf, {c for v in issue.vulns for c in v.cves}, distro_only=True)


@register
class BulletinMeasure(ServerRule):
    meta = RuleMeta(
        id="PHP-05", area=Area.PHP, title="Временные меры из бюллетеня не применены", priority=Priority.P1,
        fp_guards=("PHP уже обновлён до исправления (данные дистрибутива или upstream-версия сборки)",
                   "исправление дистрибутива уже вышло — задача PHP-01, мера идёт в ней шагом «если обновить нельзя»",
                   "расширение, через которое идёт атака, не загружено в FPM"),
        sources=("PHP Security Hardening",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        gaps, unknown = _gaps(sf)
        for why in dict.fromkeys(unknown):
            yield not_checked(self.meta, why)
        php01 = {c for i in vulns.analyse(sf).of("php") for v in i.vulns for c in v.cves} if gaps else set()
        kev = sf.bundle.kev if sf.bundle is not None else None
        for gap in gaps:
            m = gap.open.m
            if gap.open.distro_fix and m.cve in php01:
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        f"{m.cve}: исправление дистрибутива вышло — мера шагом в PHP-01",
                        f"{m.cve}: distribution fix is available — mitigation included as a step in PHP-01",
                    ),
                    path=gap.pool.file,
                )
                continue
            in_kev = kev is not None and bool(kev.get(m.cve))
            keys = ", ".join(s.key for s, _src in gap.missing)
            summary = tr_field(m, "summary")
            partial = tr_field(m, "partial") or tr(
                "мера не заменяет обновление", "this mitigation does not replace updating"
            )
            why_joined = "; ".join(tr_field(s, "why") for s, _src in gap.missing)
            grep_keys = "|".join(s.key for s, _src in gap.missing)
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{m.cve}: временная мера из бюллетеня не применена в пуле FPM «{gap.pool.name}» ({keys})",
                    f"{m.cve}: advisory mitigation not applied in FPM pool '{gap.pool.name}' ({keys})",
                ),
                priority=Priority.P0 if in_kev else Priority.P1,
                path=gap.pool.file, component=gap.binary.path,
                evidence=[
                    *(conf(src.split(":")[0], src) for _s, src in gap.missing),
                    Evidence(
                        kind="feed",
                        source=tr(f"бюллетень php-src {m.id}", f"php-src advisory {m.id}"),
                        excerpt=f"{m.cve} ({m.severity}): {summary}. {gap.open.basis}."
                        + (tr(" В CISA KEV.", " In CISA KEV.") if in_kev else ""),
                    ),
                ],
                scenario=tr(
                    f"{summary}. Пока PHP не обновлён, атака проходит по пути, который мера закрывает: {why_joined}.",
                    f"{summary}. Until PHP is updated, the attack path remains open: {why_joined}.",
                ),
                fix=[
                    tr(
                        f"В пуле «{gap.pool.name}» ({gap.pool.file}) задайте меры из бюллетеня — фрагмент ниже. "
                        "Именно `php_admin_value`: приложение и `.user.ini` не смогут вернуть значение.",
                        f"In pool '{gap.pool.name}' ({gap.pool.file}), apply the advisory mitigations shown below. "
                        "Use `php_admin_value` specifically so the application and `.user.ini` cannot override it.",
                    ),
                    tr(
                        "Перезапустите FPM (`systemctl restart` службы php-fpm) — меры действуют только в новых воркерах.",
                        "Restart FPM (`systemctl restart` for the php-fpm service) — mitigations apply only to new workers.",
                    ),
                    tr(
                        f"Обновите PHP до версии с исправлением, как только она будет доступна: {partial}.",
                        f"Upgrade PHP to a fixed release as soon as available: {partial}.",
                    ),
                ],
                snippet=_snippet(gap),
                risks=tr(
                    "session.upload_progress.enabled = 0 отключает индикатор прогресса загрузки файлов через "
                    "сессию (редкая функция); fatal_error_backtraces = 0 убирает трассировку из сообщений о "
                    "фатальных ошибках. Откат — удалить строки из пула и перезапустить FPM.",
                    "session.upload_progress.enabled = 0 disables session-based file upload progress tracking "
                    "(rarely used); fatal_error_backtraces = 0 removes stack traces from fatal error messages. "
                    "Rollback: remove the lines from the pool config and restart FPM.",
                ),
                verify=tr(
                    f"`{gap.binary.path} -i | grep -E '{grep_keys}'` показывает Off, а пул содержит строки из фрагмента.",
                    f"`{gap.binary.path} -i | grep -E '{grep_keys}'` shows Off, and the pool contains the lines from the snippet.",
                ),
                refs=[m.source],
            )  # fmt: skip


DEFERRED: dict[str, str] = {}
DEFERRED_EN: dict[str, str] = {}
