"""PNL: hosting panels by ``panels.yaml`` (catalog section 5, plan task 4.5).

On the server side guard only detects panels and their versions. Whether the login page answers from the
internet (PNL-01, PNL-03) is an external check (stage 6); a vulnerability feed for panel versions does not
exist (PNL-02 → «Охват», as the catalog says).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cmp_to_key

from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.base import Outcome, RuleMeta, register
from brodefender.rules.server.facts import ServerFacts, cmd, finding, need, not_checked, suppressed
from brodefender.rules.server.srv import SERVER, ServerRule
from brodefender.vulndata import upstream
from brodefender.vulndata.refdata import panels


@dataclass
class DetectedPanel:
    id: str
    name: str
    kind: str
    path: str
    version: str | None
    ports: list[int]
    listening: list[int]


def detected(sf: ServerFacts) -> list[DetectedPanel]:
    ref = {p.id: p for p in panels().panels}
    found: dict[str, str] = {}
    version_text: dict[str, list[str]] = {}
    current = None
    for line in sf.text("panels").splitlines():
        if line.startswith("@@detect "):
            _tag, pid, path = line.split(" ", 2)
            found.setdefault(pid, path)
            current = None
        elif line.startswith("@@version "):
            _tag, pid, _path = line.split(" ", 2)
            current = pid
            version_text.setdefault(pid, [])
        elif current:
            version_text[current].append(line)
    listening = {x.port for x in sf.listeners if x.proto == "tcp"}
    out = []
    for pid, path in found.items():
        p = ref.get(pid)
        if p is None:
            continue
        version = None
        text = "\n".join(version_text.get(pid, []))
        for vf in p.version_files:
            if vf.regex and (m := re.search(vf.regex, text, re.M)):
                version = m.group(1)
                break
        out.append(DetectedPanel(pid, p.name, p.kind, path, version, list(p.ports),
                                 sorted(set(p.ports) & listening)))  # fmt: skip
    return out


class PanelRule(ServerRule):
    kinds: tuple[str, ...] = ("panel",)

    def check(self, sf: ServerFacts) -> Iterable[Outcome]:
        if cov := need(self.meta, sf, "panels"):
            yield cov
            return
        for p in detected(sf):
            if p.kind in self.kinds:
                yield from self.one(sf, p)

    def one(self, sf: ServerFacts, p: DetectedPanel) -> Iterable[Outcome]:
        raise NotImplementedError


@register
class PanelExposed(PanelRule):
    meta = RuleMeta(
        id="PNL-01", area=Area.PNL, title="Панель доступна из интернета без ограничения", priority=Priority.P1,
        fp_guards=("доступ ограничен по IP (снаружи закрыто) — проверяется внешним запросом страницы логина",),
        sources=("Hosting Panel Security",), needs=SERVER,
    )  # fmt: skip

    def one(self, sf: ServerFacts, p: DetectedPanel) -> Iterable[Outcome]:
        ports = ", ".join(map(str, p.listening or p.ports)) or "—"
        ext = sf.external
        ip = getattr(ext, "server_ip", None)
        if ext is None or not ip:
            why = (
                tr("внешние проверки не выполнялись", "external checks were not run")
                if ext is None
                else tr("IP сервера неизвестен", "server IP is unknown")
            )
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} установлена ({p.path}), порты {ports}: страница логина снаружи не проверена — {why}",
                    f"{p.name} is installed ({p.path}), ports {ports}: login page not checked externally — {why}",
                ),
            )
            return
        if not p.listening:
            yield suppressed(
                self.meta,
                sf,
                "fp_guard",
                tr(
                    f"{p.name}: порты панели ({ports}) не слушаются",
                    f"{p.name}: panel ports ({ports}) are not listening",
                ),
                component=p.name,
            )
            return
        for port in p.listening:
            r = panel_login(ext.client, ip, port)
            if r is None:
                continue
            ver_ru = f", версия {p.version}" if p.version else ""
            ver_en = f", version {p.version}" if p.version else ""
            yield finding(
                self.meta, sf,
                title=tr(
                    f"Страница входа {p.name} открыта из интернета (порт {port})",
                    f"{p.name} login page is exposed to the internet (port {port})",
                ),
                component=p.name,
                evidence=[
                    Evidence(
                        kind="http",
                        source=f"GET {r.url} → {r.status}",
                        excerpt=tr("форма входа с полем пароля", "login form with password field"),
                    ),
                    cmd(
                        "panels",
                        tr(f"{p.name}: {p.path}{ver_ru}", f"{p.name}: {p.path}{ver_en}"),
                    ),
                ],
                scenario=tr(
                    "Панель хостинга управляет всем сервером: подбор пароля или уязвимость панели дают root. "
                    "Открытую страницу входа находят сканеры портов.",
                    "A hosting panel controls the entire server: password brute-forcing or a panel vulnerability "
                    "yields root access. Exposed login pages are routinely discovered by port scanners.",
                ),
                fix=[
                    tr(
                        f"Ограничьте доступ к порту {port} списком своих IP в firewall или настройках панели.",
                        f"Restrict access to port {port} to your trusted IP addresses in the firewall or panel settings.",
                    ),
                    tr(
                        "Включите двухфакторную аутентификацию в панели и обновите её до последней версии.",
                        "Enable two-factor authentication in the panel and update it to the latest version.",
                    ),
                ],
                snippet=tr(
                    f"ufw allow from 203.0.113.10 to any port {port} proto tcp  # ваш IP\nufw deny {port}/tcp",
                    f"ufw allow from 203.0.113.10 to any port {port} proto tcp  # your IP\nufw deny {port}/tcp",
                ),
                risks=tr(
                    "Сначала разрешите свой IP, иначе потеряете доступ к панели.",
                    "Allowlist your own IP address first, otherwise you will lose access to the panel.",
                ),
                verify=tr(
                    f"С другого IP `curl -sk -m 5 https://{ip}:{port}/` не отвечает.",
                    f"From another IP, `curl -sk -m 5 https://{ip}:{port}/` does not respond.",
                ),
            )  # fmt: skip
            return
        yield suppressed(
            self.meta,
            sf,
            "fp_guard",
            tr(
                f"{p.name}: снаружи страница входа не ответила (порты {ports})",
                f"{p.name}: login page did not respond externally (ports {ports})",
            ),
            component=p.name,
        )


_PANEL_FEED_SLUGS: dict[str, str] = {
    "phpmyadmin": "phpmyadmin",
    "adminer": "adminer",
    "roundcube": "roundcube",
    "plesk": "plesk",
    "cpanel": "cpanel",
    "webmin": "webmin",
    "cyberpanel": "cyberpanel",
    "directadmin": "directadmin",
    "hestia": "hestiacp",
    "aapanel": "aapanel",
}


@register
class PanelVersion(PanelRule):
    meta = RuleMeta(
        id="PNL-02", area=Area.PNL, title="Уязвимая версия панели", priority=Priority.P1,
        fp_guards=("данных о версиях панели в фиде нет — «Охват»",
                   "версия панели или инструмента не попадает в уязвимые диапазоны BroDefender Threat Feed или ниже порога значимости"),
        sources=("Hosting Panel Security",), needs=SERVER,
    )  # fmt: skip
    kinds = ("panel", "tool")

    def one(self, sf: ServerFacts, p: DetectedPanel) -> Iterable[Outcome]:
        slug = _PANEL_FEED_SLUGS.get(p.id)
        if slug is None:
            v_ru = f"версия {p.version}" if p.version else "версия не определена"
            v_en = f"version {p.version}" if p.version else "version unknown"
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name}: {v_ru}; машиночитаемого фида для этой панели нет — сверьте с бюллетенем вендора",
                    f"{p.name}: {v_en}; no machine-readable feed for this panel — check the vendor advisory",
                ),
            )
            return
        if not p.version:
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} ({p.path}): версия не определена — сверка с BroDefender Threat Feed невозможна",
                    f"{p.name} ({p.path}): version unknown — cannot match against BroDefender Threat Feed",
                ),
            )
            return
        up = upstream.upstream_version(p.version)
        if up is None:
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} {p.version}: версия не распознана",
                    f"{p.name} {p.version}: version could not be parsed",
                ),
            )
            return
        lookup = getattr(sf.bundle, "upstream_product", None)
        if sf.bundle is None or lookup is None:
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} {p.version}: данные об уязвимостях не загружались",
                    f"{p.name} {p.version}: vulnerability data was not loaded",
                ),
            )
            return
        ws, err = lookup(slug)
        if ws is None:
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} {p.version}: BroDefender Threat Feed недоступен ({err})",
                    f"{p.name} {p.version}: BroDefender Threat Feed unavailable ({err})",
                ),
            )
            return
        judged = upstream.judge(ws.match(up), up, kev=getattr(sf.bundle, "kev", None))
        for j in judged:
            if j.priority is None:
                yield suppressed(self.meta, sf, "trivia", f"{p.name} {up}: {j.vuln.id} — {j.why}",
                                 path=p.path, component=p.name)  # fmt: skip
        hits = [j for j in judged if j.priority is not None]
        if not hits:
            return
        kev_ids = sorted({c for j in hits for c in j.kev})
        cmp = upstream.comparator_for(slug)
        fixed = max((j.fixed for j in hits if j.fixed), default=None, key=cmp_to_key(cmp))
        kev_ru = f"; в KEV: {', '.join(kev_ids)}" if kev_ids else ""
        kev_en = f"; in KEV: {', '.join(kev_ids)}" if kev_ids else ""
        yield finding(
            self.meta, sf,
            title=tr(
                f"Уязвимый {p.name} {p.version} — {len(hits)} уязвимост(и){kev_ru}",
                f"Vulnerable {p.name} {p.version} — {len(hits)} vulnerability(ies){kev_en}",
            ),
            priority=Priority.P0 if kev_ids else Priority.P1,
            path=p.path,
            component=p.name,
            evidence=[
                cmd("panels", tr(f"{p.name}: {p.path}, версия {p.version}", f"{p.name}: {p.path}, version {p.version}")),
                Evidence(kind="feed", source="BroDefender Threat Feed (upstream), KEV, EPSS", excerpt=upstream.format_lines(hits)[:1500]),
            ],
            scenario=tr(
                f"{p.name} даёт привилегированный доступ к серверу или БД; известная уязвимость установленной версии "
                "позволяет выполнить код, прочитать данные или обойти аутентификацию.",
                f"{p.name} provides privileged access to the server or database; a known vulnerability in the "
                "installed version allows code execution, data exposure, or authentication bypass.",
            ),
            fix=[
                tr(
                    f"Обновите {p.name} до {fixed or 'последней исправленной версии'}.",
                    f"Upgrade {p.name} to {fixed or 'the latest fixed version'}.",
                ),
                tr(
                    "Ограничьте доступ к интерфейсу по IP-адресу или basic-auth на уровне веб-сервера / firewall.",
                    "Restrict access to the interface by IP address or HTTP basic auth at the web server / firewall level.",
                ),
            ],
            risks=tr(
                f"Перед обновлением {p.name} сделайте резервную копию конфигурации и проверьте совместимость со стеком.",
                f"Back up the configuration before upgrading {p.name} and verify stack compatibility.",
            ),
            verify=tr(
                f"Повторный аудит: {p.name} ≥ {fixed or 'исправленной версии'}.",
                f"Re-run audit: {p.name} ≥ {fixed or 'fixed version'}.",
            ),
            refs=[j.vuln.url for j in hits[:5]],
        )  # fmt: skip


@register
class DbToolPublic(PanelRule):
    meta = RuleMeta(
        id="PNL-03", area=Area.PNL, title="phpMyAdmin/Adminer публично", priority=Priority.P1,
        fp_guards=("закрыт по IP или basic-auth — проверяется внешним запросом (EXT-07)",),
        sources=("Hosting Panel Security",), needs=SERVER,
    )  # fmt: skip
    kinds = ("tool",)

    def one(self, sf: ServerFacts, p: DetectedPanel) -> Iterable[Outcome]:
        if sf.external is None:
            yield not_checked(
                self.meta,
                tr(
                    f"{p.name} установлен ({p.path}): публичность проверяет EXT-07 — внешние проверки не выполнялись",
                    f"{p.name} is installed ({p.path}): public exposure is checked by EXT-07 — external checks were not run",
                ),
            )
        # with external checks EXT-07 reports an exposed login form (one finding per URL)


_PASSWORD = re.compile(r"<input[^>]+type=[\"']?password", re.I)


def panel_login(client, ip: str, port: int):
    """The panel's login page on the server IP: HTTPS, then HTTP; one same-port redirect is followed."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{ip}:{port}/"
        r = client.get(url)
        if r.redirect:
            nxt = r.redirect if "://" in r.redirect else url.rstrip("/") + "/" + r.redirect.lstrip("/")
            if f"{ip}:{port}" in nxt:
                r = client.get(nxt)
        if r.status == 200 and _PASSWORD.search(r.text):
            return r
        if r.ok:
            return None
    return None


def unconfirmed_hints(sf: ServerFacts) -> list[str]:
    """Public listeners on ports of panels whose install path no official source confirmed."""
    ports = {x.port for x in sf.public_listeners()}
    return [
        tr(
            f"порт {port}: возможно, {u.name} (путь установки не подтверждён, см. panels.yaml)",
            f"port {port}: possibly {u.name} (install path unconfirmed, see panels.yaml)",
        )
        for u in panels().unconfirmed
        for port in u.ports
        if port in ports
    ]
