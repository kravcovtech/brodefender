"""DET-01…DET-09, SRV-09, WEB-06: detection readiness (catalog section 10, plan task 7.5).

The whole section is P2 and a separate block of the report. Every finding carries a ready configuration
fragment from the detection specification (sections 3, 17) with the site's paths, pool user and OS filled in.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable

from brodefender.i18n import tr
from brodefender.models import READINESS_IDS, Area, Priority, is_readiness  # noqa: F401 — re-exported
from brodefender.rules.base import AuditContext, Outcome, RuleMeta, register
from brodefender.rules.ioc.files import IocRule
from brodefender.rules.server.facts import (
    ServerFacts,
    cmd,
    conf,
    domain_names,
    finding,
    need,
    not_checked,
    site_directives,
)
from brodefender.rules.server.facts import suppressed as supp
from brodefender.rules.server.srv import SERVER

# ------------------------------------------------------------------ adaptation to the target


def pool_user(sf: ServerFacts) -> tuple[str, int | None]:
    pools = sf.pools_for_site()
    itk = sf.itk_users() if not pools else []  # Apache mpm-itk runs the site as its owner (pilot 10)
    name = (next((p.user for p in pools if p.user), None) or (itk[0] if len(itk) == 1 else None)
            or ("www-data" if sf.os_release.get("ID") in ("ubuntu", "debian") else "nginx"))  # fmt: skip
    uid = next((u.uid for u in sf.users if u.name == name), None)
    return name, uid


def debian(sf: ServerFacts) -> bool:
    ids = (sf.os_release.get("ID", "") + " " + sf.os_release.get("ID_LIKE", "")).lower()
    return "debian" in ids or "ubuntu" in ids


def agents(sf: ServerFacts) -> dict[str, tuple[str, str]]:
    out = {}
    for line in sf.text("agents").splitlines():
        p = line.split()
        if len(p) == 3:
            out[p[0]] = (p[1], p[2])
    return out


def running(sf: ServerFacts, *names: str) -> bool:
    """Service active by systemd, or a process with that name (containers without systemd)."""
    st = agents(sf)
    if any(st.get(n, ("", ""))[1] == "active" for n in names):
        return True
    comms = {ln.split(None, 3)[3].strip() for ln in sf.text("procs").splitlines() if len(ln.split(None, 3)) == 4}
    return any(c.startswith(n[:15]) for n in names for c in comms)


def det_part(sf: ServerFacts, tag: str) -> list[str]:
    out, on = [], False
    for line in sf.text("det_conf").splitlines():
        if line.startswith("@@"):
            on = line.strip() == f"@@{tag}"
            continue
        if on and line.strip():
            out.append(line.strip())
    return out


class DetRule(IocRule):
    """DET rules read the server; ``check(ctx, sf)`` as for IOC."""


SEC_JSON = ("log_format sec_json escape=json '{'\n"
            "  '\"ts\":\"$time_iso8601\",\"req_id\":\"$request_id\",'\n"
            "  '\"ip\":\"$remote_addr\",\"xff\":\"$http_x_forwarded_for\",'\n"
            "  '\"host\":\"$host\",\"method\":\"$request_method\",\"uri\":\"$request_uri\",'\n"
            "  '\"proto\":\"$server_protocol\",\"status\":$status,'\n"
            "  '\"bytes_in\":$request_length,\"bytes_out\":$body_bytes_sent,'\n"
            "  '\"rt\":$request_time,\"urt\":\"$upstream_response_time\",\"ustatus\":\"$upstream_status\",'\n"
            "  '\"ua\":\"$http_user_agent\",\"ref\":\"$http_referer\",'\n"
            "  '\"ctype\":\"$content_type\",\"clen\":\"$content_length\",'\n"
            "  '\"te\":\"$http_transfer_encoding\",\"cenc\":\"$http_content_encoding\",'\n"
            "  '\"tls\":\"$ssl_protocol\"'\n'}';\n"
            "access_log /var/log/nginx/access.json sec_json;")  # fmt: skip
NEEDED_VARS = ("$request_id", "$request_time", "$upstream_response_time", "$upstream_status", "$content_type",
               "$content_length", "$http_content_encoding", "$http_transfer_encoding")  # fmt: skip


# ------------------------------------------------------------------ DET-01, DET-02, DET-03 nginx and FPM logs


@register
class NginxLogFields(DetRule):
    meta = RuleMeta(
        id="DET-01", area=Area.DET, title="Журнал nginx без полей для детекции", priority=Priority.P2,
        fp_guards=("основной access_log уже пишет все поля минимума SPEC 3.1 (req_id, rt, urt, ustatus, ctype, clen, "
                   "cenc, te)",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        cfg = sf.nginx
        if cfg is None:
            return
        formats = cfg.log_formats()
        logs = cfg.access_logs()
        best: list[str] | None = None
        for d in logs:
            fmt = d.args[1] if len(d.args) > 1 else "combined"
            text = formats.get(fmt, "")
            missing = [v for v in NEEDED_VARS if v not in text]
            if best is None or len(missing) < len(best):
                best = missing
        if best is None:
            best = list(NEEDED_VARS)
        if not best:
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "Журнал nginx не пишет поля, нужные для обнаружения атак",
                "nginx access log does not record fields required for attack detection",
            ),
            evidence=[conf("nginx -T: access_log/log_format", tr("нет полей: ", "missing fields: ") + ", ".join(best))],
            scenario=tr(
                "Без идентификатора запроса, времени ответа бэкенда и типа тела нельзя связать запрос с "
                "падением PHP или веб-шеллом и отличить атаку на парсер от обычного трафика.",
                "Without request IDs, upstream response times, and body metadata, you cannot correlate requests "
                "with PHP crashes or web shells or distinguish parser attacks from normal traffic.",
            ),
            fix=[
                tr(
                    "Добавьте формат sec_json в http {} и второй access_log (старый оставьте для парсеров).",
                    "Add the sec_json log_format inside http {} and a second access_log (keep the existing one for parsers).",
                ),
                tr(
                    "Перезагрузите nginx: `nginx -t && systemctl reload nginx`.",
                    "Reload nginx: `nginx -t && systemctl reload nginx`.",
                ),
            ],
            snippet=SEC_JSON,
            risks=tr(
                "Журнал растёт быстрее — настройте logrotate для access.json.",
                "Log volume will grow faster — configure logrotate for access.json.",
            ),
            verify=tr(
                "`tail -1 /var/log/nginx/access.json` — JSON с полями req_id, rt, urt.",
                "`tail -1 /var/log/nginx/access.json` — JSON containing req_id, rt, urt.",
            ),
        )  # fmt: skip


@register
class RequestIdPassed(DetRule):
    meta = RuleMeta(
        id="DET-02", area=Area.DET, title="Request-ID не передаётся в приложение", priority=Priority.P2,
        fp_guards=("в конфиге есть proxy_set_header X-Request-ID или fastcgi_param HTTP_X_REQUEST_ID",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        text = sf.text("nginx")
        if re.search(r"X-Request-ID|HTTP_X_REQUEST_ID", text, re.I) or sf.nginx is None or not sf.nginx.servers():
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "nginx не передаёт приложению идентификатор запроса",
                "nginx does not forward a request ID to the application",
            ),
            evidence=[conf("nginx -T", tr("нет X-Request-ID / HTTP_X_REQUEST_ID", "no X-Request-ID / HTTP_X_REQUEST_ID"))],
            scenario=tr(
                "Без общего req_id запись приложения о подозрительном действии не связать с запросом в журнале nginx.",
                "Without a shared req_id, suspicious events in application logs cannot be correlated with nginx access logs.",
            ),
            fix=[tr(
                "Передайте $request_id в бэкенд и пишите его в логи приложения.",
                "Forward $request_id to the backend and log it in application logs.",
            )],
            snippet=tr(
                "proxy_set_header X-Request-ID $request_id;      # для proxy_pass\n"
                "fastcgi_param   HTTP_X_REQUEST_ID $request_id;  # для PHP-FPM",
                "proxy_set_header X-Request-ID $request_id;      # for proxy_pass\n"
                "fastcgi_param   HTTP_X_REQUEST_ID $request_id;  # for PHP-FPM",
            ),
            risks=tr("Нет.", "None."),
            verify=tr(
                "`nginx -T | grep -i request_id` — директивы есть.",
                "`nginx -T | grep -i request_id` — directives are present.",
            ),
        )  # fmt: skip


def _site_servers(sf: ServerFacts) -> list:
    """Server blocks of real sites: by the web root when known, else every block with a domain name."""
    if sf.nginx is None:
        return []
    by_root = [s for s, _r in sf.site_servers()]
    return by_root or [s for s in sf.nginx.servers() if domain_names(s)]


def _site_error_logs(sf: ServerFacts) -> list:
    """error_log of the http level and of the site blocks (inherited when a block has none); panel blocks aside."""
    if sf.nginx is None:
        return []
    http = sf.nginx.http()
    top = http.find("error_log") if http else []
    out = list(top)
    for s in _site_servers(sf):
        # server level only: ISPmanager puts `error_log /dev/null crit` into the @fallback / @apache locations, which
        # a site behind proxy_pass never reaches, next to the site's own error_log (pilot 9.2)
        out += s.find("error_log")
    return out


def _php_served(sf: ServerFacts) -> bool:
    return any(d.name == "fastcgi_pass" for s in _site_servers(sf) for d in site_directives(s.block))


@register
class RuntimeCrashVisibility(DetRule):
    meta = RuleMeta(
        id="DET-03", area=Area.DET, title="Падения рантайма не видны", priority=Priority.P2,
        fp_guards=("error_log nginx не строже error, FPM log_level не выше notice и catch_workers_output = yes",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        issues = []
        for d in _site_error_logs(sf):
            level = d.args[1] if len(d.args) > 1 else "error"
            if d.args and (d.args[0] == "/dev/null" or level in ("crit", "alert", "emerg")):
                issues.append(f"nginx: error_log {' '.join(d.args)}")
        fpm = sf.text("fpm_logging")
        php_sites = _php_served(sf)
        if php_sites:  # FPM logging matters only when nginx sends a site to PHP (pilot 9.2: a Django site)
            for m in re.finditer(r"^(\S+?):\s*log_level\s*=\s*(\w+)", fpm, re.M):
                if m.group(2).lower() in ("error", "alert"):
                    issues.append(f"{m.group(1)}: log_level = {m.group(2)}")
            if sf.pools and not re.search(r"catch_workers_output\s*=\s*yes", fpm, re.I):
                issues.append(
                    tr(
                        "пулы FPM: catch_workers_output не включён (вывод воркеров теряется)",
                        "FPM pools: catch_workers_output is not enabled (worker output is discarded)",
                    )
                )
        if not issues:
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "Падения PHP и nginx не попадают в журналы полностью",
                "PHP and nginx runtime crashes are not fully logged",
            ),
            evidence=[conf("nginx -T; php-fpm.conf; pool.d", "\n".join(issues))],
            scenario=tr(
                "Эксплуатация повреждения памяти видна по падениям воркеров (SIGSEGV); если они не пишутся, "
                "атаку не заметить.",
                "Memory-corruption exploits show up as worker crashes (SIGSEGV); if they are not logged, the attack goes unnoticed.",
            ),
            fix=[
                tr(
                    "Оставьте error_log nginx на уровне warn и выше.",
                    "Keep nginx error_log at warn level or more verbose.",
                ),
                tr(
                    "В пулах FPM включите catch_workers_output, в php-fpm.conf — log_level = notice.",
                    "Enable catch_workers_output in FPM pools and set log_level = notice in php-fpm.conf.",
                ),
            ],
            snippet="error_log /var/log/nginx/error.log warn;\n; pool.d/*.conf\ncatch_workers_output = yes\n"
                    "; php-fpm.conf\nlog_level = notice",
            risks=tr("Объём журналов вырастет незначительно.", "Log volume will increase slightly."),
            verify="`grep -E 'catch_workers_output|log_level' <pool.d>/*.conf <php-fpm.conf>`.",
        )  # fmt: skip


# ------------------------------------------------------------------ DET-04, DET-05 WAF and bans


def cdn_waf(ctx: AuditContext) -> str | None:
    ext = ctx.facts.get("external")
    if ext is None:
        return None
    from brodefender.rules.ext.transport import cdn_of

    for s in getattr(ext, "sites", []):
        name = cdn_of(s.home)
        if name:
            return name
    return None


@register
class NoWafOrBan(DetRule):
    meta = RuleMeta(
        id="DET-04", area=Area.DET, title="Нет WAF или поведенческого бана", priority=Priority.P2,
        fp_guards=("есть ModSecurity/Coraza (SecRuleEngine), CrowdSec или fail2ban с jail для nginx",
                   "сайт за WAF у CDN, подтверждённым заголовками"),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        modsec = [ln for ln in det_part(sf, "modsec") if "SecRuleEngine" in ln and not ln.rstrip().endswith("Off")]
        f2b = " ".join(det_part(sf, "f2b"))
        if modsec or running(sf, "crowdsec") or re.search(r"Jail list:.*nginx", f2b, re.I):
            return
        if cdn := cdn_waf(ctx):
            yield supp(self.meta, sf, "fp_guard", tr(f"сайт за {cdn}", f"site is behind {cdn}"))
            return
        if not sf.as_root:
            yield not_checked(
                self.meta,
                tr(
                    "без root конфигурация WAF и fail2ban прочитана не полностью",
                    "WAF and fail2ban configuration could not be fully read without root",
                ),
            )
            return
        install = ("curl -s https://install.crowdsec.net | sudo sh && sudo apt install crowdsec crowdsec-firewall-bouncer-nftables"
                   if debian(sf) else "curl -s https://install.crowdsec.net | sudo sh && sudo dnf install crowdsec crowdsec-firewall-bouncer-nftables")  # fmt: skip
        has_wp = "wp" in sf.text("cms_components")
        yield finding(
            self.meta, sf,
            title=tr(
                "На сервере нет WAF и автоматического бана атакующих",
                "Server has no WAF or behavioral auto-banning",
            ),
            evidence=[cmd(
                "SecRuleEngine; systemctl is-active crowdsec; fail2ban-client status",
                tr(
                    "ModSecurity/Coraza не найдены, CrowdSec не запущен, jail fail2ban для nginx нет",
                    "ModSecurity/Coraza not found, CrowdSec not running, no fail2ban jail for nginx",
                ),
            )],
            scenario=tr(
                "Сканирование уязвимостей и перебор паролей идут без ограничений: никто не банит адрес после "
                "сотен запросов к /.env или wp-login.php.",
                "Vulnerability scans and brute-force attacks run unrestricted: offending IPs are never banned "
                "after hundreds of probes to /.env or wp-login.php.",
            ),
            fix=[
                tr(
                    "Поставьте CrowdSec с коллекциями crowdsecurity/nginx, base-http-scenarios, http-cve"
                    + (" и wordpress" if has_wp else "") + " и bouncer для nftables.",
                    "Install CrowdSec with collections crowdsecurity/nginx, base-http-scenarios, http-cve"
                    + (", and wordpress" if has_wp else "") + " plus the nftables firewall bouncer.",
                ),
                tr(
                    "Либо включите ModSecurity v3 + CRS 4 в режиме DetectionOnly на 2 недели, затем On.",
                    "Alternatively, enable ModSecurity v3 + OWASP CRS 4 in DetectionOnly mode for 2 weeks, then switch to On.",
                ),
            ],
            snippet=install + "\nsudo cscli collections install crowdsecurity/nginx crowdsecurity/base-http-scenarios crowdsecurity/http-cve",
            risks=tr(
                "Сначала смотрите решения (`cscli decisions list`), прежде чем банить: проверьте свои IP в allow-list.",
                "Review decisions (`cscli decisions list`) before enforcing bans and allowlist your own IPs.",
            ),
            verify=tr(
                "`cscli metrics` показывает разобранные строки access.log; `cscli decisions list` работает.",
                "`cscli metrics` shows parsed access.log lines; `cscli decisions list` works.",
            ),
        )  # fmt: skip


@register
class WafDetectionOnly(DetRule):
    meta = RuleMeta(
        id="DET-05", area=Area.DET, title="WAF только в режиме наблюдения", priority=Priority.P2,
        fp_guards=("DetectionOnly включён меньше 14 дней назад (период настройки)",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        for ln in det_part(sf, "modsec"):
            parts = ln.split(" ", 2)
            if len(parts) < 3 or "DetectionOnly" not in parts[2] or not parts[1].isdigit():
                continue
            age = (time.time() - int(parts[1])) / 86400
            if age < 14:
                yield supp(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(
                        f"{parts[0]}: DetectionOnly {age:.0f} дн. — период настройки",
                        f"{parts[0]}: DetectionOnly for {age:.0f} days — tuning period",
                    ),
                )
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    f"ModSecurity в режиме наблюдения уже {age:.0f} дней",
                    f"ModSecurity has been in DetectionOnly mode for {age:.0f} days",
                ),
                path=parts[0],
                evidence=[conf(parts[0], parts[2])],
                scenario=tr(
                    "WAF видит атаки, но ничего не блокирует: защита только на бумаге.",
                    "The WAF logs attacks without blocking anything — protection exists only on paper.",
                ),
                fix=[tr(
                    "Разберите ложные срабатывания из аудит-лога, добавьте исключения и переключите движок в On.",
                    "Review false positives in the audit log, add rule exclusions, and switch SecRuleEngine to On.",
                )],
                snippet="SecRuleEngine On",
                risks=tr(
                    "Неразобранные ложные срабатывания начнут блокировать пользователей.",
                    "Unresolved false positives may start blocking legitimate users once enforcement is enabled.",
                ),
                verify=f"`grep SecRuleEngine {parts[0]}` → On.",
            )  # fmt: skip


# ------------------------------------------------------------------ DET-06 FIM, DET-07 auditd, DET-08 log shipping


@register
class NoFileIntegrity(DetRule):
    meta = RuleMeta(
        id="DET-06", area=Area.DET, title="Нет контроля целостности webroot", priority=Priority.P2,
        fp_guards=("Wazuh/OSSEC syscheck или AIDE охватывает каталог сайта",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        root = sf.web_root or "/var/www"
        watched = det_part(sf, "syscheck") + det_part(sf, "aide")
        if any(root.startswith(p.split()[0].rstrip("/") + "/") or root == p.split()[0].rstrip("/") or
               re.search(r">\s*[^<]*" + re.escape(root.rsplit("/", 1)[0] or "/"), p) for p in watched if p.split()):  # fmt: skip
            return
        if not sf.as_root and not watched:
            yield not_checked(
                self.meta,
                tr(
                    "без root конфигурация Wazuh/AIDE не читается",
                    "Wazuh/AIDE configuration cannot be read without root",
                ),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr(
                f"Изменения файлов в {root} никто не отслеживает",
                f"File changes in {root} are not monitored (no FIM)",
            ),
            evidence=[cmd(
                "grep <directories /var/ossec/etc/ossec.conf; /etc/aide/aide.conf",
                tr("каталог сайта не под контролем", "web root is not monitored"),
            )],
            scenario=tr(
                "Новый веб-шелл или изменённый .user.ini замечают через недели — по жалобам или блокировке хостера.",
                "A newly planted web shell or modified .user.ini goes unnoticed for weeks until user complaints or hosting suspension.",
            ),
            fix=[tr(
                "Поставьте агент Wazuh (или AIDE по cron) и добавьте каталог сайта в syscheck.",
                "Install the Wazuh agent (or scheduled AIDE checks) and add the web root to syscheck.",
            )],
            snippet=(f'<syscheck>\n  <directories realtime="yes" whodata="yes" report_changes="yes"\n'
                     f'    restrict="\\.php$|\\.phtml$|\\.phar$|\\.js$|\\.htaccess$|\\.user\\.ini$">{root}</directories>\n'
                     '  <directories realtime="yes">/etc/cron.d,/var/spool/cron,/etc/systemd/system</directories>\n'
                     "</syscheck>"),
            risks=tr(
                "Исключите каталоги кэша, иначе будет поток событий.",
                "Exclude cache directories to avoid alert fatigue.",
            ),
            verify=tr(
                "Создайте тестовый .php в каталоге загрузок — событие 554 в Wazuh.",
                "Create a test .php file in the uploads directory — verify Wazuh triggers rule 554.",
            ),
        )  # fmt: skip


@register
class NoAuditRules(DetRule):
    meta = RuleMeta(
        id="DET-07", area=Area.DET, title="Нет auditd-правил для веб-пользователя", priority=Priority.P2,
        fp_guards=("auditd активен и есть правило execve для uid пула и наблюдение за cron/sudoers",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        user, uid = pool_user(sf)
        rules = det_part(sf, "auditctl")
        text = "\n".join(rules)
        if not sf.as_root:
            yield not_checked(self.meta, tr("auditctl -l требует root", "auditctl -l requires root"))
            return
        has_exec = uid is not None and re.search(rf"execve.*uid={uid}\b|uid={uid}\b.*execve", text)
        has_watch = re.search(r"/etc/(?:crontab|sudoers)|/var/spool/cron", text)
        if running(sf, "auditd") and has_exec and has_watch:
            return
        root = sf.web_root or "/var/www/site"
        pkg_cmd = "apt install auditd" if debian(sf) else "dnf install audit"
        yield finding(
            self.meta, sf,
            title=tr(
                f"auditd не записывает команды, запущенные от {user}",
                f"auditd does not record commands executed as {user}",
            ),
            evidence=[cmd("auditctl -l", text[:600] or tr("правил нет или auditd не запущен", "no rules or auditd is not running"))],
            scenario=tr(
                "Если веб-шелл запустит команды, в журнале не останется следа: ни что выполнялось, ни когда.",
                "If a web shell runs system commands, no audit trail is left showing what ran or when.",
            ),
            fix=[tr(
                f"Установите auditd ({pkg_cmd}) и добавьте правила ниже в /etc/audit/rules.d/web.rules, затем `augenrules --load`.",
                f"Install auditd ({pkg_cmd}), add the rules below to /etc/audit/rules.d/web.rules, and run `augenrules --load`.",
            )],
            snippet=(f"-a always,exit -F arch=b64 -S execve -F uid={uid if uid is not None else '<uid ' + user + '>'} -k web_exec\n"
                     "-w /tmp -p x -k tmp_exec\n-w /dev/shm -p x -k tmp_exec\n-w /etc/crontab -p wa -k persist\n"
                     "-w /var/spool/cron -p wa -k persist\n-w /etc/sudoers -p wa -k persist\n"
                     f"-w /etc/ld.so.preload -p wa -k persist\n-w {root}/.env -p r -k secret_read"),
            risks=tr(
                "Правило execve на нагруженном сайте пишет много событий — следите за размером журнала.",
                "The execve rule can produce high log volume on busy servers — monitor audit log retention and disk usage.",
            ),
            verify=tr(
                "`auditctl -l | grep web_exec`; `ausearch -k web_exec` после тестовой команды.",
                "`auditctl -l | grep web_exec`; run `ausearch -k web_exec` after a test command.",
            ),
        )  # fmt: skip


@register
class LogsOnlyLocal(DetRule):
    meta = RuleMeta(
        id="DET-08", area=Area.DET, title="Логи только локально", priority=Priority.P2,
        fp_guards=("rsyslog пересылает на удалённый сервер или стоит агент доставки (Wazuh, Fluent Bit, Vector, "
                   "Promtail, Filebeat)",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if det_part(sf, "rsyslog") or det_part(sf, "shippers") or running(
                sf, "wazuh-agent", "fluent-bit", "td-agent-bit", "vector", "promtail", "filebeat"):  # fmt: skip
            return
        if not sf.ok("det_conf"):
            yield not_checked(
                self.meta,
                tr(
                    f"конфигурация доставки логов не прочитана ({sf.status('det_conf')})",
                    f"log shipping configuration was not read ({sf.status('det_conf')})",
                ),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr("Журналы сервера хранятся только на нём самом", "Server logs are stored only locally"),
            evidence=[cmd(
                "grep @@ /etc/rsyslog.d; ls /etc/promtail /etc/vector /etc/fluent-bit",
                tr("пересылки нет", "no remote forwarding configured"),
            )],
            scenario=tr(
                "Взломщик с правами root чистит локальные журналы — и расследовать нечего.",
                "An attacker with root access can wipe local logs, erasing forensic evidence of the intrusion.",
            ),
            fix=[tr(
                "Настройте пересылку журналов на отдельный сервер (rsyslog по TCP/TLS или агент Vector/Fluent Bit).",
                "Configure off-host log shipping to a dedicated log server (rsyslog over TCP/TLS, Vector, or Fluent Bit).",
            )],
            snippet="# /etc/rsyslog.d/90-remote.conf\n*.* @@logs.example.com:514\n"
                    'module(load="imfile")\ninput(type="imfile" File="/var/log/nginx/access.json" Tag="nginx-json")',
            risks=tr(
                "Не отправляйте журналы с секретами: access-лог не должен содержать Authorization и Cookie.",
                "Avoid shipping secrets in logs: ensure access logs do not capture Authorization or Cookie headers.",
            ),
            verify=tr(
                "Тестовое сообщение `logger guard-test` видно на сервере журналов.",
                "Verify that a test message `logger guard-test` arrives on the remote log server.",
            ),
        )  # fmt: skip


# ------------------------------------------------------------------ DET-09 login limits

LOGIN_LOCATIONS = re.compile(r"wp-login\.php|xmlrpc\.php|/bitrix/admin|/login|/admin|/user/login|/auth", re.I)
APP_THROTTLE = ("limit-login-attempts", "wordfence", "loginizer", "wp-limit-login", "all-in-one-wp-security")


@register
class NoLoginLimits(DetRule):
    meta = RuleMeta(
        id="DET-09", area=Area.DET, title="Нет лимитов на вход и дорогие эндпоинты", priority=Priority.P2,
        fp_guards=("limit_req на пути входа или на весь сервер сайта", "плагин ограничения входа WP (Wordfence, "
                   "Limit Login Attempts…)", "CrowdSec запущен", "на сайте нет CMS со входом"),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        inv_text = sf.text("cms_components")
        wp, bx = "@@wp" in inv_text, "@@bx" in inv_text
        if not (wp or bx):
            return
        if any(p in inv_text for p in APP_THROTTLE) or running(sf, "crowdsec"):
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    "ограничение входа есть в плагине CMS или CrowdSec",
                    "login rate limiting is handled by a CMS plugin or CrowdSec",
                ),
            )
            return
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        for server, _root in sf.site_servers():
            for d in sf.nginx.walk(server.block) if sf.nginx else []:
                if d.name == "limit_req":
                    return
        path = "/wp-login.php" if wp else "/bitrix/admin/"
        zone = "limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;  # http {}"
        loc = (
            tr(
                "location = /wp-login.php {\n    limit_req zone=login burst=5 nodelay;\n    include fastcgi_params;\n"
                "    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n    fastcgi_pass <как в location ~ \\.php$>;\n}",
                "location = /wp-login.php {\n    limit_req zone=login burst=5 nodelay;\n    include fastcgi_params;\n"
                "    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n    fastcgi_pass <same as location ~ \\.php$>;\n}",
            )
            if wp
            else tr(
                "location ^~ /bitrix/admin/ {\n    limit_req zone=login burst=5 nodelay;\n    # остальное — как в location ~ \\.php$\n}",
                "location ^~ /bitrix/admin/ {\n    limit_req zone=login burst=5 nodelay;\n    # keep the rest same as location ~ \\.php$\n}",
            )
        )
        yield finding(
            self.meta, sf,
            title=tr(f"Вход {path} не ограничен по частоте", f"Login endpoint {path} has no rate limit"),
            path=path,
            evidence=[conf(
                "nginx -T",
                tr(
                    "limit_req в server-блоке сайта нет; плагинов ограничения входа и CrowdSec нет",
                    "no limit_req in the site server block; no login-throttling plugin or CrowdSec detected",
                ),
            )],
            scenario=tr(
                "Пароли администраторов перебирают ботнетами круглосуточно; без лимита — тысячи попыток в "
                "минуту и нагрузка на PHP.",
                "Botnets continuously brute-force CMS admin logins; without rate limits, attackers can send "
                "thousands of attempts per minute and exhaust PHP workers.",
            ),
            fix=[tr(
                "Добавьте зону limit_req в http {} и ограничение на путь входа (фрагмент ниже) или плагин "
                "ограничения попыток входа.",
                "Add a limit_req_zone in http {} and apply limit_req to the login path (snippet below), or install a login-limiting plugin.",
            )],
            snippet=zone + "\n" + loc,
            risks=tr(
                "Пользователи за общим NAT при частых ошибках получат 429 на минуту.",
                "Users behind a shared NAT who mistype passwords repeatedly may receive HTTP 429 for a minute.",
            ),
            verify=tr(
                f"Шесть быстрых POST на {path} — шестой получает 429.",
                f"Send six rapid POST requests to {path} — the sixth should return 429.",
            ),
        )  # fmt: skip


# ------------------------------------------------------------------ SRV-09 egress, WEB-06 real_ip


@register
class WebEgress(DetRule):
    meta = RuleMeta(
        id="SRV-09", area=Area.SRV, title="Egress веб-пользователя не ограничен", priority=Priority.P2,
        fp_guards=("в firewall есть правила meta skuid / --uid-owner для пользователя пула",),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "firewall"):
            yield cov
            return
        user, uid = pool_user(sf)
        fw = sf.text("firewall")
        if re.search(rf"skuid\s+(?:{re.escape(user)}|{uid})\b|--uid-owner\s+(?:{re.escape(user)}|{uid})\b", fw):
            return
        u = uid if uid is not None else user
        yield finding(
            self.meta, sf,
            title=tr(f"Исходящие соединения от {user} не ограничены", f"Outbound connections from {user} are unrestricted"),
            component=user,
            evidence=[cmd(
                "nft list ruleset / iptables-save",
                tr(f"правил meta skuid / --uid-owner для {user} нет", f"no meta skuid / --uid-owner rules for {user}"),
            )],
            scenario=tr(
                "SSRF или веб-шелл свободно ходят наружу: загружают инструменты, связываются с сервером "
                "управления, читают метаданные облака.",
                "SSRF flaws or web shells can freely connect outbound to fetch payloads, reach C2 servers, or read cloud metadata.",
            ),
            fix=[tr(
                "Добавьте таблицу ниже сначала только с log, через неделю разбора — с drop.",
                "Deploy the nftables rules below in log-only mode first, review for a week, then add a default drop.",
            )],
            snippet=("table inet web_egress {\n  set allow4 { type ipv4_addr . inet_service; flags interval;\n"
                     "    elements = { 127.0.0.1 . 3306, 127.0.0.1 . 6379, 127.0.0.53 . 53 } }\n"
                     "  chain out {\n    type filter hook output priority 0; policy accept;\n"
                     f"    meta skuid {u} ip daddr . tcp dport @allow4 accept\n"
                     f"    meta skuid {u} ip daddr . udp dport @allow4 accept\n"
                     f'    meta skuid {u} ip daddr 169.254.169.254 log prefix "WEB-SSRF-05 " drop\n'
                     f'    meta skuid {u} ct state new log prefix "WEB-HOST-06 "\n  }}\n}}'),
            risks=tr(
                "Платёжные шлюзы и почта перестанут работать после включения drop — внесите их в allow-list заранее.",
                "Payment gateways, APIs, and SMTP will break once drop is enforced — allowlist required destinations first.",
            ),
            verify=tr(
                f"`nft list table inet web_egress`; `journalctl -k | grep WEB-HOST-06` показывает исходящие {user}.",
                f"`nft list table inet web_egress`; `journalctl -k | grep WEB-HOST-06` logs outbound traffic from {user}.",
            ),
        )  # fmt: skip


@register
class RealIpBehindCdn(DetRule):
    meta = RuleMeta(
        id="WEB-06", area=Area.WEB, title="Неверный real_ip за CDN", priority=Priority.P2,
        fp_guards=("CDN нет (по заголовкам внешней проверки)", "set_real_ip_from уже задан"),
        sources=("Detection Engineering Baseline",), needs=SERVER,
    )  # fmt: skip

    def check(self, ctx: AuditContext, sf: ServerFacts) -> Iterable[Outcome]:
        cdn = cdn_waf(ctx)
        if cdn is None:
            if ctx.facts.get("external") is None:
                yield not_checked(
                    self.meta,
                    tr(
                        "внешние проверки не выполнялись — CDN не определён",
                        "external checks were not run — CDN could not be detected",
                    ),
                )
            return
        if cov := need(self.meta, sf, "nginx"):
            yield cov
            return
        if "set_real_ip_from" in sf.text("nginx"):
            return
        yield finding(
            self.meta, sf,
            title=tr(
                f"Сайт за {cdn}, а nginx видит адрес CDN вместо адреса посетителя",
                f"Site is behind {cdn}, but nginx logs CDN IPs instead of real visitor IPs",
            ),
            evidence=[
                conf("nginx -T", tr("set_real_ip_from не задан", "set_real_ip_from is not configured")),
                cmd(tr("внешняя проверка", "external probe"), tr(f"заголовки {cdn}", f"{cdn} headers")),
            ],
            scenario=tr(
                "Все лимиты, баны и журналы работают по адресам CDN: бан атакующего блокирует всех, а "
                "журнал не показывает, кто атаковал.",
                "All rate limits, bans, and access logs operate on CDN edge IPs: banning an attacker blocks all "
                "visitors, and logs hide the true source IP.",
            ),
            fix=[tr(
                f"Задайте set_real_ip_from для диапазонов {cdn} (их публикует провайдер) и real_ip_header.",
                f"Configure set_real_ip_from with {cdn} IP ranges (published by the provider) and real_ip_header.",
            )],
            snippet=(
                tr(
                    "set_real_ip_from 173.245.48.0/20;   # пример: диапазоны провайдера целиком\nreal_ip_header CF-Connecting-IP;",
                    "set_real_ip_from 173.245.48.0/20;   # example: include all provider IP ranges\nreal_ip_header CF-Connecting-IP;",
                )
                if cdn == "Cloudflare"
                else tr(
                    "set_real_ip_from <диапазоны CDN>;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;",
                    "set_real_ip_from <CDN IP ranges>;\nreal_ip_header X-Forwarded-For;\nreal_ip_recursive on;",
                )
            ),
            risks=tr(
                "Доверяйте заголовку только с адресов CDN, иначе адрес подделывается.",
                "Trust the forwarded header only from CDN IP ranges, otherwise clients can spoof their IP address.",
            ),
            verify=tr(
                "В access.log появляются адреса посетителей, а не CDN.",
                "Verify access.log records real visitor IPs instead of CDN edge addresses.",
            ),
        )  # fmt: skip
