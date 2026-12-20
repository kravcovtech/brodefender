"""SRV: OS, SSH, network (catalog section 1, plan task 4.1)."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from datetime import date

from brodefender.i18n import tr
from brodefender.models import Area, CoverageItem, Priority
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.rules.server import vulns
from brodefender.rules.server.facts import ServerFacts, cmd, finding, need, not_checked, server_facts, sshd_map
from brodefender.rules.server.facts import suppressed as supp
from brodefender.vulndata import upstream

SERVER = frozenset({"server"})


class ServerRule(Rule):
    """Base for rules that read the collected server state."""

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return [not_checked(self.meta, tr("данные сервера не собраны", "server data not collected"))]
        return list(self.check(sf))

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        raise NotImplementedError


def _password_login(m: dict[str, str]) -> bool:
    if m.get("passwordauthentication") == "yes":
        return True
    return m.get("kbdinteractiveauthentication", m.get("challengeresponseauthentication")) == "yes" and (
        m.get("usepam") == "yes"
    )


def _sshd_excerpt(m: dict[str, str], keys: tuple[str, ...]) -> str:
    return "\n".join(f"{k} {m[k]}" for k in keys if k in m)


@register
class RootPasswordLogin(ServerRule):
    meta = RuleMeta(
        id="SRV-01", area=Area.SRV, title="SSH: вход root по паролю", priority=Priority.P1,
        fp_guards=("Match-блок ограничивает root адресами из приватных сетей: проверяется `sshd -T -C` для внешнего адреса",
                   "пароль root заблокирован или пуст (вход по паролю невозможен)"),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "sshd_public_root"):
            yield cov
            return
        m = sshd_map(sf.text("sshd_public_root"))
        if m.get("permitrootlogin") != "yes" or not _password_login(m):
            return
        pw = sf.text("root_pw").strip()
        if pw in ("locked", "empty"):
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"PermitRootLogin yes, но пароль root {pw}: вход по паролю невозможен",
                    f"PermitRootLogin yes, but root password is {pw}: password login is not possible",
                ),
            )
            return
        keys = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "usepam")
        yield finding(
            self.meta, sf,
            title=tr("SSH разрешает вход root по паролю из интернета", "SSH allows root password login from the internet"),
            component="openssh-server",
            evidence=[cmd("sshd -T -C user=root,addr=203.0.113.10", _sshd_excerpt(m, keys))]
            + (
                [
                    cmd(
                        tr("/etc/shadow (только признак)", "/etc/shadow (status only)"),
                        tr(f"пароль root: {pw}", f"root password: {pw}"),
                    )
                ]
                if pw
                else []
            ),
            scenario=tr(
                "Перебор пароля root по SSH из интернета даёт полный контроль над сервером: код сайта, базы, "
                "ключи и все остальные сайты на нём.",
                "Brute-forcing the root SSH password from the internet grants full control over the server: "
                "site code, databases, keys, and all other hosted sites.",
            ),
            fix=[
                tr(
                    "Войдите по ключу под отдельным пользователем с sudo и проверьте, что вход работает.",
                    "Log in via SSH key as a separate user with sudo privileges and verify that login works.",
                ),
                tr(
                    "В /etc/ssh/sshd_config.d/ задайте `PermitRootLogin prohibit-password` (или `no`) "
                    "и `PasswordAuthentication no`.",
                    "In /etc/ssh/sshd_config.d/, set `PermitRootLogin prohibit-password` (or `no`) "
                    "and `PasswordAuthentication no`.",
                ),
                tr(
                    "Проверьте конфигурацию `sshd -t` и перезагрузите: `systemctl reload ssh` (или `sshd`).",
                    "Validate the configuration with `sshd -t` and reload: `systemctl reload ssh` (or `sshd`).",
                ),
            ],
            snippet="PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no",
            risks=tr(
                "Без рабочего входа по ключу можно потерять доступ: держите открытой текущую сессию до проверки "
                "нового входа.",
                "Without a working SSH key login you can lose access: keep your current session open until "
                "you verify the new login.",
            ),
            verify=tr(
                "`sshd -T -C user=root,host=x,addr=203.0.113.10 | grep -E 'permitrootlogin|passwordauth'` → "
                "`prohibit-password`/`no`, `passwordauthentication no`.",
                "`sshd -T -C user=root,host=x,addr=203.0.113.10 | grep -E 'permitrootlogin|passwordauth'` → "
                "`prohibit-password`/`no`, `passwordauthentication no`.",
            ),
        )  # fmt: skip


@register
class PasswordLoginAll(ServerRule):
    meta = RuleMeta(
        id="SRV-02", area=Area.SRV, title="SSH: вход по паролю для всех", priority=Priority.P2,
        fp_guards=("SSH доступен только из приватной сети или VPN: нужен успешный TCP-connect на внешний IP и "
                   "firewall, открытый для всех",),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "sshd_public_user"):
            yield cov
            return
        m = sshd_map(sf.text("sshd_public_user"))
        if not _password_login(m):
            return
        port = int(m.get("port", "22").split()[0]) if m.get("port", "22").split()[0].isdigit() else 22
        state, why = sf.exposure(port)
        if state == "no":
            return
        if state != "yes":
            yield not_checked(self.meta, tr(f"вход по паролю включён; {why}", f"password login is enabled; {why}"))
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "SSH принимает пароли от всех пользователей из интернета",
                "SSH accepts password login for all users from the internet",
            ),
            component="openssh-server",
            evidence=[cmd("sshd -T -C user=guard-probe,addr=203.0.113.10",
                          _sshd_excerpt(m, ("passwordauthentication", "kbdinteractiveauthentication", "port"))),
                      cmd("TCP connect", why)],
            scenario=tr(
                "Перебор паролей пользователей с shell по SSH; один слабый пароль — доступ к серверу.",
                "Brute-forcing SSH passwords of users with a login shell; a single weak password grants server access.",
            ),
            fix=[
                tr(
                    "Убедитесь, что у всех, кто входит по SSH, есть ключи.",
                    "Verify that all users who log in over SSH have SSH keys configured.",
                ),
                tr(
                    "Задайте `PasswordAuthentication no` и `KbdInteractiveAuthentication no`, затем `sshd -t` и reload.",
                    "Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, then run `sshd -t` and reload.",
                ),
            ],
            snippet="PasswordAuthentication no\nKbdInteractiveAuthentication no",
            risks=tr(
                "Пользователи без ключей потеряют вход — сначала раздайте ключи.",
                "Users without SSH keys will lose access — distribute keys first.",
            ),
            verify=tr(
                "`sshd -T -C user=anyone,host=x,addr=203.0.113.10 | grep passwordauthentication` → `no`.",
                "`sshd -T -C user=anyone,host=x,addr=203.0.113.10 | grep passwordauthentication` → `no`.",
            ),
        )  # fmt: skip


def _pkg_fix(sf: ServerFacts, issue: vulns.PkgIssue) -> tuple[list[str], str]:
    names = " ".join(issue.binaries) or issue.name
    if sf.os_release.get("ID", "").lower() in ("ubuntu", "debian"):
        command = f"apt-get update && apt-get install --only-upgrade {names}"
    else:
        command = f"dnf upgrade {names}"
    steps = [
        tr(
            f"Обновите пакет из репозитория дистрибутива: `{command}`.",
            f"Upgrade the package from the distribution repository: `{command}`.",
        ),
        tr(
            "Перезапустите службы, использующие пакет (или перезагрузите сервер для ядра и libc).",
            "Restart services using the package (or reboot the server for kernel and libc updates).",
        ),
    ]
    return steps, command


def _vuln_lines(issue: vulns.PkgIssue) -> str:
    lines = []
    for v in sorted(issue.vulns, key=lambda v: -(v.score or 0))[:15]:
        cves = ", ".join(v.cves[:3]) or v.id
        kev = " KEV" if any(c in issue.kev for c in v.cves) else ""
        score = f" {v.score:.1f}" if v.score is not None else ""
        lines.append(
            tr(
                f"{v.id} ({cves}){score}{kev}; исправлено в {v.fixed or '—'}",
                f"{v.id} ({cves}){score}{kev}; fixed in {v.fixed or '—'}",
            )
        )
    if len(issue.vulns) > 15:
        lines.append(tr(f"… ещё {len(issue.vulns) - 15}", f"… {len(issue.vulns) - 15} more"))
    return "\n".join(lines)


def _upstream_slug(name: str, cat: str) -> str | None:
    low = name.lower()
    if cat == "php":
        return "php"
    if cat == "web":
        if "nginx" in low:
            return "nginx"
        if low.startswith(("apache", "httpd")):
            return "apache-httpd"
        if "caddy" in low:
            return "caddy"
        if "haproxy" in low:
            return "haproxy"
        if "traefik" in low:
            return "traefik"
        if "litespeed" in low:
            return "openlitespeed"
    if "postgres" in low:
        return "postgresql"
    if "mariadb" in low:
        return "mariadb"
    if "mysql" in low:
        return "mysql"
    if "valkey" in low:
        return "valkey"
    if "redis" in low:
        return "redis"
    if "mongo" in low:
        return "mongodb"
    if "memcached" in low:
        return "memcached"
    if "openssh" in low:
        return "openssh"
    return None


def _third_party_findings(
    rule: Rule,
    sf: ServerFacts,
    name: str,
    version: str,
    what: str,
    extra_cves: Callable[[set[str]], list[str]] | None = None,
) -> Iterable[Outcome]:
    cat = vulns.category(name)
    slug = _upstream_slug(name, cat)
    if slug is None:
        yield not_checked(
            rule.meta,
            tr(
                f"{name} {version}: сборка не из дистрибутива — upstream-фид для пакета не задан",
                f"{name} {version}: non-distribution build — no upstream feed configured for this package",
            ),
        )
        return
    up = upstream.upstream_version(version)
    if up is None:
        yield not_checked(
            rule.meta,
            tr(
                f"{name} {version}: сборка не из дистрибутива — upstream-версия не распознана",
                f"{name} {version}: non-distribution build — upstream version could not be parsed",
            ),
        )
        return
    if slug == "php" and ".remi" in version.lower():
        eol = (getattr(sf.bundle, "eol", None) or {}).get("php")
        cycle = eol.cycle_for(up) if eol is not None else None
        if cycle is not None and cycle.is_eol:
            yield not_checked(
                rule.meta,
                tr(
                    f"{name} {version}: сборка не из дистрибутива (Remi, EOL-ветка {cycle.name}) — "
                    "бэкпорты поставщика не сверяются по upstream-фиду",
                    f"{name} {version}: non-distribution build (Remi, EOL branch {cycle.name}) — "
                    "vendor backports are not matched against the upstream feed",
                ),
            )
            return
    lookup = getattr(sf.bundle, "upstream_product", None)
    if lookup is None:
        yield not_checked(
            rule.meta,
            tr(
                f"{name} {version}: сборка не из дистрибутива — BroDefender Threat Feed не подключён",
                f"{name} {version}: non-distribution build — BroDefender Threat Feed is not enabled",
            ),
        )
        return
    ws, err = lookup(slug)
    if ws is None:
        yield not_checked(
            rule.meta,
            tr(
                f"{name} {version}: сборка не из дистрибутива — BroDefender Threat Feed недоступен ({err})",
                f"{name} {version}: non-distribution build — BroDefender Threat Feed unavailable ({err})",
            ),
        )
        return
    judged = upstream.judge(ws.match(up), up, kev=getattr(sf.bundle, "kev", None))
    for j in judged:
        if j.priority is None:
            yield supp(rule.meta, sf, "trivia", f"{name} {up}: {j.vuln.id} — {j.why}", component=name)
    hits = [j for j in judged if j.priority is not None]
    if not hits:
        return
    kev_ids = sorted({c for j in hits for c in j.kev})
    prio = Priority.P0 if kev_ids else Priority.P1
    cmp = upstream.comparator_for(slug)
    from functools import cmp_to_key

    fixed = max((j.fixed for j in hits if j.fixed), default=None, key=cmp_to_key(cmp))
    if sf.os_release.get("ID", "").lower() in ("ubuntu", "debian"):
        command = f"apt-get update && apt-get install --only-upgrade {name}"
    else:
        command = f"dnf upgrade {name}"
    steps = [
        tr(
            f"Обновите стороннюю сборку {name} до {fixed or 'исправленной версии ветки'}: `{command}`.",
            f"Upgrade the third-party build {name} to {fixed or 'a fixed version in this branch'}: `{command}`.",
        ),
        tr(
            "Перезапустите службы, использующие пакет.",
            "Restart services using the package.",
        ),
    ]
    if extra_cves is not None:
        steps = [*steps, *extra_cves({c for j in hits for c in j.vuln.cves})]
    kev_ru = f"; в KEV: {', '.join(kev_ids)}" if kev_ids else ""
    kev_en = f"; in KEV: {', '.join(kev_ids)}" if kev_ids else ""
    from brodefender.models import Evidence

    yield finding(
        rule.meta, sf,
        title=tr(
            f"{what}: {name} {version} (upstream {up}) — {len(hits)} уязвимост(и){kev_ru}",
            f"{what}: {name} {version} (upstream {up}) — {len(hits)} vulnerability(ies){kev_en}",
        ),
        priority=prio,
        component=name,
        evidence=[
            cmd(
                "dpkg-query -W / rpm -qa",
                tr(
                    f"{name} {version} (сторонняя сборка, upstream {up})",
                    f"{name} {version} (third-party build, upstream {up})",
                ),
            ),
            Evidence(kind="feed", source="BroDefender Threat Feed (upstream), KEV, EPSS", excerpt=upstream.format_lines(hits)[:1500]),
        ],
        scenario=tr(
            "Известная уязвимость установленной сторонней сборки (upstream): "
            + ("уже эксплуатируется (KEV) — " if kev_ids else "")
            + "атака на сервис или процесс, использующий пакет.",
            "Known vulnerability in an installed third-party (upstream) build: "
            + ("actively exploited (KEV) — " if kev_ids else "")
            + "attack against a service or process using this package.",
        ),
        fix=steps,
        snippet=command,
        risks=tr(
            "Обновление пакета в пределах ветки стороннего репозитория; перезапуск службы даёт короткий простой.",
            "Package upgrade within the third-party repository branch; restarting the service causes brief downtime.",
        ),
        verify=tr(
            f"Повторный аудит: upstream-версия {name} ≥ {fixed or 'исправленной'}.",
            f"Re-run audit: upstream version of {name} ≥ {fixed or 'fixed version'}.",
        ),
        refs=[j.vuln.url for j in hits[:5]],
    )  # fmt: skip


def package_findings(rule: Rule, sf: ServerFacts, cats: tuple[str, ...], what: str,
                     extra_steps: Callable[[vulns.PkgIssue], list[str]] | None = None,
                     extra_cves: Callable[[set[str]], list[str]] | None = None) -> Iterable[Outcome]:  # fmt: skip
    """Shared body of SRV-03, PHP-01 and WEB-01; ``extra_steps`` adds fix steps per package (PHP-05 stopgaps)."""
    a = vulns.analyse(sf)
    if not a.available:
        yield not_checked(rule.meta, a.reason or tr("данные недоступны", "data unavailable"))
        return
    for name, version in a.third_party:
        if vulns.category(name) in cats:
            yield from _third_party_findings(rule, sf, name, version, what, extra_cves)
    for issue in a.issues:
        if issue.category not in cats:
            continue
        steps, command = _pkg_fix(sf, issue)
        if extra_steps is not None:
            steps = [*steps, *extra_steps(issue)]
        kev_ru = f"; в CISA KEV: {', '.join(issue.kev)}" if issue.kev else ""
        kev_en = f"; in CISA KEV: {', '.join(issue.kev)}" if issue.kev else ""
        yield finding(
            rule.meta, sf,
            title=tr(
                f"{what}: {issue.name} {issue.version} — {len(issue.vulns)} уязвимост(и) с исправлением{kev_ru}",
                f"{what}: {issue.name} {issue.version} — {len(issue.vulns)} fixed vulnerability(ies){kev_en}",
            ),
            priority=issue.priority,
            component=issue.name,
            evidence=[cmd("dpkg-query -W / rpm -qa", f"{issue.name} {issue.version} ({a.ecosystem})"),
                      Evidence_feed(_vuln_lines(issue))],
            scenario=tr(
                "Известная уязвимость установленной версии с опубликованным исправлением дистрибутива: "
                + ("уже эксплуатируется (CISA KEV) — " if issue.kev else "")
                + "атака на сервис или процесс, использующий пакет.",
                "Known vulnerability in the installed version with a published distribution fix: "
                + ("actively exploited (CISA KEV) — " if issue.kev else "")
                + "attack against a service or process using this package.",
            ),
            fix=steps,
            snippet=command,
            risks=tr(
                "Обновление в пределах ветки дистрибутива; перезапуск службы даёт короткий простой.",
                "Upgrade within the distribution release branch; restarting the service causes brief downtime.",
            ),
            verify=tr(
                f"Повторный аудит: {issue.name} ≥ {issue.fixed or 'версии с исправлением'}.",
                f"Re-run audit: {issue.name} ≥ {issue.fixed or 'fixed version'}.",
            ),
            refs=[v.url for v in issue.vulns[:5]],
        )  # fmt: skip
    for name, why in a.trivia:
        if vulns.category(name) in cats:
            yield supp(rule.meta, sf, "trivia", why, component=name)


def Evidence_feed(text: str):
    from brodefender.models import Evidence

    return Evidence(
        kind="feed",
        source=tr("OSV (данные дистрибутива), CISA KEV, EPSS", "OSV (distribution data), CISA KEV, EPSS"),
        excerpt=text[:1500],
    )


@register
class VulnerablePackages(ServerRule):
    meta = RuleMeta(
        id="SRV-03", area=Area.SRV, title="Системные пакеты с уязвимостями", priority=Priority.P1,
        fp_guards=("исправление только в upstream, дистрибутив пометил запись not affected / unimportant",
                   "у пакета нет запущенных процессов и он не библиотека веб-стека",
                   "уязвимость без исправления дистрибутива и без KEV",
                   "ядро — только при KEV"),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        yield from package_findings(self, sf, ("system", "kernel"), tr("Уязвимый пакет", "Vulnerable package"))


def _autoupdate_off(sf: ServerFacts) -> tuple[bool | None, str]:
    text = sf.text("autoupdate")
    pkgs = {line.split("\t")[0] for line in sf.text("packages").splitlines()}
    enabled = {}
    for line in text.splitlines():
        parts = line.split()
        if parts and not line.startswith("#"):
            enabled[parts[0]] = parts[1] if len(parts) > 1 else ""
    debian = sf.os_release.get("ID", "").lower() in ("ubuntu", "debian")
    if debian:
        if "unattended-upgrades" not in pkgs:
            return True, tr("пакет unattended-upgrades не установлен", "unattended-upgrades package is not installed")
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', text)
        if m and m.group(1) == "0":
            return True, 'APT::Periodic::Unattended-Upgrade "0"'
        if enabled.get("unattended-upgrades.service") in ("disabled", "masked"):
            return True, tr("unattended-upgrades.service выключен", "unattended-upgrades.service is disabled")
        if m and enabled.get("unattended-upgrades.service") == "enabled":
            return False, tr("unattended-upgrades включён", "unattended-upgrades is enabled")
        return None, tr(
            "состояние unattended-upgrades не определено (systemd не отвечает)",
            "unattended-upgrades status undetermined (systemd did not respond)",
        )
    if not any(p.startswith("dnf-automatic") for p in pkgs):
        return True, tr("пакет dnf-automatic не установлен", "dnf-automatic package is not installed")
    if enabled.get("dnf-automatic-install.timer") == "enabled":
        return False, tr("dnf-automatic-install.timer включён", "dnf-automatic-install.timer is enabled")
    if enabled.get("dnf-automatic.timer") == "enabled":
        on = re.search(r"apply_updates\s*=\s*(yes|true|1)", text)
        return (
            (False, tr("dnf-automatic применяет обновления", "dnf-automatic applies updates"))
            if on
            else (True, tr("dnf-automatic без apply_updates", "dnf-automatic without apply_updates"))
        )
    if enabled.get("dnf-automatic.timer") in ("disabled", "masked") and enabled.get("dnf-automatic-install.timer") in (
        "disabled",
        "masked",
        "not-found",
    ):
        return True, tr("таймеры dnf-automatic выключены", "dnf-automatic timers are disabled")
    return None, tr(
        "состояние dnf-automatic не определено (systemd не отвечает)",
        "dnf-automatic status undetermined (systemd did not respond)",
    )


@register
class AutoUpdatesOff(ServerRule):
    meta = RuleMeta(
        id="SRV-04", area=Area.SRV, title="Автообновления безопасности выключены", priority=Priority.P2,
        fp_guards=("находка только вместе с ≥ 1 уязвимым пакетом (SRV-03, PHP-01, WEB-01)",
                   "состояние таймера не определено — «Охват», не находка"),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        a = vulns.analyse(sf)
        if not a.available:
            yield not_checked(self.meta, tr(f"нет данных о пакетах: {a.reason}", f"no package data: {a.reason}"))
            return
        if not a.issues:
            return
        off, why = _autoupdate_off(sf)
        if off is None:
            yield not_checked(self.meta, why)
            return
        if not off:
            return
        debian = sf.os_release.get("ID", "").lower() in ("ubuntu", "debian")
        yield finding(
            self.meta, sf,
            title=tr(
                "Обновления безопасности не ставятся автоматически, а уязвимые пакеты уже есть",
                "Automatic security updates are disabled while vulnerable packages are already present",
            ),
            evidence=[cmd("systemctl is-enabled; apt/dnf automatic config", why),
                      cmd("SRV-03/PHP-01/WEB-01", ", ".join(f"{i.name} {i.version}" for i in a.issues[:10]))],
            scenario=tr(
                "Исправления дистрибутива выходят, но сервер их не получает: окно уязвимости растёт до ручного "
                "обновления.",
                "Distribution security fixes are published, but the server does not install them: the exposure "
                "window grows until a manual upgrade.",
            ),
            fix=(
                [
                    "`apt-get install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`",
                    tr(
                        "Оставьте в /etc/apt/apt.conf.d/50unattended-upgrades только источник `-security`.",
                        "Keep only the `-security` origin enabled in /etc/apt/apt.conf.d/50unattended-upgrades.",
                    ),
                ]
                if debian
                else [
                    "`dnf install dnf-automatic`",
                    tr(
                        "В /etc/dnf/automatic.conf: `upgrade_type = security`, `apply_updates = yes`.",
                        "In /etc/dnf/automatic.conf set `upgrade_type = security`, `apply_updates = yes`.",
                    ),
                    "`systemctl enable --now dnf-automatic.timer`",
                ]
            ),
            risks=tr(
                "Только обновления безопасности; перезапуски служб пакетный менеджер делает сам.",
                "Security updates only; the package manager handles service restarts automatically.",
            ),
            verify=tr(
                "Повторный аудит: SRV-04 молчит; в журнале unattended-upgrades/dnf-automatic есть запуск.",
                "Re-run audit: SRV-04 is silent; unattended-upgrades/dnf-automatic log shows a completed run.",
            ),
        )  # fmt: skip


_EOL_PRODUCT = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "almalinux": "almalinux",
    "rocky": "rocky-linux",
    "rhel": "rhel",
    "alpine": "alpine",
    "ol": "oracle-linux",
    "amzn": "amazon-linux",
    "centos": "centos",
}


@register
class OsEol(ServerRule):
    meta = RuleMeta(
        id="SRV-05", area=Area.SRV, title="ОС без поддержки безопасности (EOL)", priority=Priority.P1,
        fp_guards=("есть подписка ESM/ELS (`pro status` attached, репозиторий *els*)",),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        os_id = sf.os_release.get("ID", "").lower()
        ver = sf.os_release.get("VERSION_ID", "")
        product = _EOL_PRODUCT.get(os_id)
        if not product or not ver:
            yield not_checked(
                self.meta,
                tr(
                    f"ОС {os_id or 'не определена'}: нет в справочнике EOL BroDefender",
                    f"OS {os_id or 'unknown'}: not in BroDefender EOL catalog",
                ),
            )
            return
        eol = (sf.bundle.eol if sf.bundle is not None else {}).get(product)
        if eol is None and sf.bundle is not None and hasattr(sf.bundle, "eol_for"):
            eol = sf.bundle.eol_for(product)
        if eol is None:
            yield not_checked(self.meta, tr("данные endoflife.date недоступны", "endoflife.date data unavailable"))
            return
        cycle = eol.cycle_for(ver)
        if cycle is None:
            yield not_checked(
                self.meta,
                tr(
                    f"{product} {ver}: ветки нет в endoflife.date",
                    f"{product} {ver}: release cycle not found in endoflife.date",
                ),
            )
            return
        if not cycle.is_eol:
            return
        support = sf.text("os_support")
        if re.search(r'"attached":\s*true', support) or re.search(r"els", support, re.I):
            yield supp(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"{product} {ver} EOL, но подключена расширенная поддержка (ESM/ELS)",
                    f"{product} {ver} is EOL, but extended security support (ESM/ELS) is attached",
                ),
            )
            return
        if cycle.extended_until and cycle.extended_until > date.today() and sf.status("os_support") != "ok":
            yield not_checked(
                self.meta,
                tr(
                    f"{product} {ver} EOL; подписку ESM/ELS проверить не удалось",
                    f"{product} {ver} is EOL; could not verify ESM/ELS subscription",
                ),
            )
            return
        pretty = sf.os_release.get("PRETTY_NAME", product + " " + ver)
        yield finding(
            self.meta, sf,
            title=tr(
                f"{pretty}: поддержка безопасности закончилась",
                f"{pretty}: security support has ended (EOL)",
            ),
            component=f"{product} {ver}",
            evidence=[
                cmd("cat /etc/os-release", f"ID={os_id} VERSION_ID={ver}"),
                Evidence_feed(
                    tr(
                        f"endoflife.date: {product} {cycle.name} — EOL с {cycle.eol_from}",
                        f"endoflife.date: {product} {cycle.name} — EOL since {cycle.eol_from}",
                    )
                ),
            ],
            scenario=tr(
                "Новые уязвимости ядра, OpenSSL, nginx и PHP этой версии ОС больше не исправляются: каждая "
                "свежая CVE остаётся открытой навсегда.",
                "New vulnerabilities in the kernel, OpenSSL, nginx, and PHP for this OS release are no longer "
                "patched: every newly disclosed CVE stays open permanently.",
            ),
            fix=[
                tr(
                    "Запланируйте переезд на поддерживаемый релиз (новый сервер или in-place upgrade).",
                    "Plan a migration to a supported OS release (new server or in-place upgrade).",
                ),
                tr(
                    "До переезда — подключите расширенную поддержку (Ubuntu Pro ESM, TuxCare/ELS), если она доступна.",
                    "Until migration, enable extended security support (Ubuntu Pro ESM, TuxCare/ELS) if available.",
                ),
            ],
            risks=tr(
                "Обновление релиза меняет версии PHP/nginx/БД — тестируйте на копии.",
                "Upgrading the OS release changes PHP/nginx/DB versions — test on a staging copy first.",
            ),
            verify=tr(
                "`cat /etc/os-release` показывает поддерживаемый релиз; или `pro status` — attached.",
                "`cat /etc/os-release` shows a supported release; or `pro status` shows attached.",
            ),
        )  # fmt: skip


@register
class RebootPending(ServerRule):
    meta = RuleMeta(
        id="SRV-06", area=Area.SRV, title="Требуется перезагрузка после обновления", priority=Priority.P1,
        fp_guards=("перезагрузка ожидается, но среди её пакетов нет уязвимого по фиду",),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        text = sf.text("reboot")
        if "@@reboot-required" not in text:
            return
        pending = {x.strip() for x in text.splitlines() if x.strip() and not x.startswith("@@")}
        a = vulns.analyse(sf)
        if not a.available:
            yield not_checked(
                self.meta,
                tr(
                    f"перезагрузка ожидается; связь с уязвимостями не проверена: {a.reason}",
                    f"reboot pending; link to vulnerabilities not checked: {a.reason}",
                ),
            )
            return
        linked = [i for i in a.issues if pending & ({i.name, *i.binaries})]
        if not linked:
            yield supp(
                self.meta,
                sf,
                "below_threshold",
                tr("перезагрузка ожидается: ", "reboot pending: ") + ", ".join(sorted(pending)[:5]),
            )
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "Обновлённые пакеты не загружены: нужна перезагрузка",
                "Updated packages are not loaded yet: server reboot required",
            ),
            evidence=[cmd("cat /var/run/reboot-required.pkgs", "\n".join(sorted(pending))),
                      cmd("SRV-03", ", ".join(f"{i.name} {i.version}" for i in linked))],
            scenario=tr(
                "Работает старая копия ядра или библиотеки с уязвимостью, хотя исправление уже установлено.",
                "An older vulnerable kernel or library is still running in memory even though the fix is already installed.",
            ),
            fix=[
                tr(
                    "Перезагрузите сервер в окно обслуживания: `systemctl reboot`.",
                    "Reboot the server during a maintenance window: `systemctl reboot`.",
                )
            ],
            risks=tr("Короткий простой сайта.", "Brief site downtime."),
            verify=tr(
                "Файла /var/run/reboot-required нет; `uname -r` — новая версия ядра.",
                "/var/run/reboot-required is absent; `uname -r` reports the new kernel version.",
            ),
        )  # fmt: skip


# Management and orchestration services (data stores are DB-01/DB-02, panels are PNL).
MGMT_SERVICES: dict[int, tuple[str, tuple[str, ...], bool]] = {
    # port: (name, process names, authenticates by default)
    2375: ("Docker Engine API без TLS", ("dockerd",), False),
    2376: ("Docker Engine API (TLS)", ("dockerd",), True),
    2379: ("etcd", ("etcd",), False),
    10250: ("kubelet API", ("kubelet",), True),
    10255: ("kubelet read-only API", ("kubelet",), False),
    6443: ("Kubernetes API", ("kube-apiserver",), True),
    8500: ("Consul HTTP API", ("consul",), False),
    873: ("rsync daemon", ("rsync",), False),
    9000: ("PHP-FPM FastCGI", ("php-fpm",), False),
    15672: ("RabbitMQ management", ("beam.smp",), True),
    5900: ("VNC", ("Xvnc", "vncserver", "x11vnc"), True),
}
_MGMT_EN: dict[int, str] = {
    2375: "Docker Engine API without TLS",
}


@register
class ExposedManagement(ServerRule):
    meta = RuleMeta(
        id="SRV-07", area=Area.SRV, title="Сервис управления открыт в интернет", priority=Priority.P0,
        fp_guards=("порт закрыт снаружи: TCP-connect с машины владельца не проходит или firewall ограничивает "
                   "источники",
                   "firewall не прочитан — находка «вероятная», уходит в «Охват» (С7 п. 12)"),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "listen"):
            yield cov
            return
        for lst in sf.public_listeners():
            svc = MGMT_SERVICES.get(lst.port)
            if svc is None:
                continue
            name, procs, auth = svc
            if lst.process and not any(lst.process.startswith(p) for p in procs):
                continue
            state, why = sf.exposure(lst.port)
            if state == "no":
                continue
            label = tr(name, _MGMT_EN.get(lst.port, name))
            if state != "yes":
                yield not_checked(
                    self.meta,
                    tr(
                        f"{name} слушает {lst.address}:{lst.port}; {why}",
                        f"{label} listens on {lst.address}:{lst.port}; {why}",
                    ),
                )
                continue
            yield finding(
                self.meta, sf,
                title=tr(
                    f"{name} доступен из интернета (порт {lst.port})",
                    f"{label} is exposed to the internet (port {lst.port})",
                ),
                priority=Priority.P1 if auth else Priority.P0,
                component=name,
                evidence=[cmd("ss -tulpn", f"{lst.proto} {lst.address}:{lst.port} {lst.process or ''}".strip()),
                          cmd("TCP connect + firewall", why)],
                scenario=(
                    tr(
                        f"{name} принимает команды без аутентификации: выполнение кода и захват сервера.",
                        f"{label} accepts commands without authentication: remote code execution and full server compromise.",
                    )
                    if not auth
                    else tr(
                        f"{name} открыт для перебора и эксплуатации уязвимостей службы.",
                        f"{label} is exposed to brute-force attacks and exploitation of service vulnerabilities.",
                    )
                ),
                fix=[
                    tr(
                        f"Привяжите {name} к 127.0.0.1 или внутреннему интерфейсу.",
                        f"Bind {label} to 127.0.0.1 or an internal interface.",
                    ),
                    tr(
                        f"Закройте порт {lst.port} в firewall для всех, кроме нужных адресов.",
                        f"Restrict port {lst.port} in the firewall to authorized IP addresses only.",
                    ),
                ],
                risks=tr(
                    "Внешние клиенты службы (если они есть) потеряют доступ — перечислите их адреса в правиле.",
                    "External clients of this service (if any) will lose access — allowlist their IP addresses first.",
                ),
                verify=tr(
                    f"С внешнего адреса `nc -vz <ip> {lst.port}` не соединяется; повторный аудит.",
                    f"From an external host `nc -vz <ip> {lst.port}` fails to connect; re-run audit.",
                ),
            )  # fmt: skip


# Rules of the catalog that need data from later stages: reported as not checked, never silently skipped.
DEFERRED: dict[str, str] = {}
DEFERRED_EN: dict[str, str] = {}


@register
class CloudMetadataV1(ServerRule):
    meta = RuleMeta(
        id="SRV-10", area=Area.SRV, title="Облачные метаданные без защиты (AWS IMDSv1)", priority=Priority.P1,
        fp_guards=("не AWS (по DMI sys_vendor/bios_vendor)",
                   "метаданные требуют токен (IMDSv2): запрос без токена получает 401"),
        sources=("CIS Linux Benchmark",), needs=SERVER,
    )  # fmt: skip

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "imds"):
            yield cov
            return
        text = sf.text("imds")
        if "Amazon" not in text:
            return
        code = next((ln.split("=", 1)[1].strip() for ln in text.splitlines() if ln.startswith("v1=")), "")
        if code == "nocurl":
            yield not_checked(
                self.meta,
                tr(
                    "сервер на AWS, но curl нет — IMDS не проверен",
                    "AWS server detected, but curl is missing — IMDS not checked",
                ),
            )
            return
        if code != "200":
            return
        yield finding(
            self.meta, sf,
            title=tr(
                "На AWS-сервере метаданные доступны без токена (IMDSv1)",
                "AWS instance metadata is accessible without a token (IMDSv1)",
            ),
            evidence=[cmd("curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/", text.strip())],
            scenario=tr(
                "Любая SSRF в сайте (загрузка картинки по URL, oEmbed, вебхуки, импорт) читает "
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/ и получает ключи IAM-роли "
                "сервера — доступ к S3, базам и другим ресурсам аккаунта AWS.",
                "Any SSRF in the site (image fetch by URL, oEmbed, webhooks, imports) can read "
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/ and steal the instance IAM role "
                "credentials — granting access to S3, databases, and other AWS account resources.",
            ),
            fix=[
                tr(
                    "Включите обязательный IMDSv2 для инстанса (команда ниже) и ограничьте hop limit до 1.",
                    "Require IMDSv2 on the instance (command below) and set hop limit to 1.",
                ),
                tr(
                    "Проверьте, что SDK и агенты на сервере поддерживают IMDSv2 (современные версии — да).",
                    "Verify that SDKs and agents on the server support IMDSv2 (modern versions do).",
                ),
            ],
            snippet="aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required "
                    "--http-put-response-hop-limit 1",
            risks=tr(
                "Старые агенты без поддержки IMDSv2 перестанут получать метаданные — обновите их до смены.",
                "Legacy agents without IMDSv2 support will stop receiving metadata — upgrade them before switching.",
            ),
            verify=tr(
                "На сервере `curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/` → 401.",
                "On the server, `curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/` → 401.",
            ),
        )  # fmt: skip


def deferred_coverage() -> list[CoverageItem]:
    return [
        CoverageItem(subject=k, status="not_checked", reason=tr(v, DEFERRED_EN.get(k, v))) for k, v in DEFERRED.items()
    ]
