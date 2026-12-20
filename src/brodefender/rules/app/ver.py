"""VER-01…VER-03: WordPress core, plugins and themes, 1C-Bitrix modules (plan task 5.1, catalog section 7).

Versions come from the installation files (С7 п. 7): server first, the local copy otherwise (С7 п. 11).
An inactive vulnerable plugin is still a finding — its files are reachable directly; the status comes
from the application's database (``active_plugins``, SELECT only) and is shown in the evidence.

Significance (spec section 8, same thresholds as С7 п. 6 for packages):

* KEV → P0;
* a fixed version exists **and** (CVSS ≥ 7 or EPSS ≥ 0.1) → P1, otherwise suppressed as trivia;
* no fix (abandoned or closed plugin): CVSS ≥ 7 → P1, the task is to remove or replace it; P2 when the
  vulnerability needs a role above subscriber and registration is closed (catalog VER-02); below 7 — trivia.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from brodefender.apps.cms import BxModule, WpComponent, WpSite
from brodefender.i18n import tr, tr_field
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.app.view import AppView, app_view, feed_ev, file_ev, finding, not_checked, suppressed
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.vulndata import feeds, upstream
from brodefender.vulndata.fetch import DataUnavailable
from brodefender.vulndata.refdata import bitrix
from brodefender.vulndata.versions import satisfies
from brodefender.vulndata.wordpress import WpVuln

SCORE_THRESHOLD = 7.0
EPSS_THRESHOLD = 0.1
_ROLE_ABOVE_SUBSCRIBER = re.compile(
    r"\((?:Contributor|Author|Editor|Shop[ -]?Manager|Administrator|Admin|Super[ -]?Admin)\+?\)", re.I)  # fmt: skip
_ORDER = {Priority.P0: 0, Priority.P1: 1, Priority.P2: 2}


@dataclass
class Judged:
    vuln: WpVuln
    priority: Priority | None  # None: below the significance threshold
    fixed: str | None
    kev: list[str]
    why: str


def _bundle_parts(v: AppView):
    b = v.bundle
    return (getattr(b, "kev", None), getattr(b, "wp", None), getattr(b, "fetcher", None))


def _epss(v: AppView, cves: set[str]) -> dict[str, float]:
    """EPSS for borderline CVEs, once per run; a failure is a note, not an error."""
    have: dict[str, float] = v.cache.setdefault("epss", {})
    todo = sorted(c for c in cves if c not in have)
    if todo:
        _kev, _wp, fetcher = _bundle_parts(v)
        try:
            got, notes = feeds.epss(todo, fetcher)
        except DataUnavailable as e:
            got, notes = {}, [tr(f"EPSS недоступен: {e.reason}", f"EPSS unavailable: {e.reason}")]
        for c in todo:
            have[c] = got[c].score if c in got else 0.0
        v.cache.setdefault("notes", []).extend(notes)
    return have


def judge(v: AppView, vulns: list[WpVuln], version: str, closed_registration: bool) -> list[Judged]:
    kev, _wp, _f = _bundle_parts(v)
    borderline = {c for x in vulns if x.fixed_for(version) and (x.cvss or 0) < SCORE_THRESHOLD for c in x.cves}
    ep = _epss(v, borderline) if borderline else {}
    out = []
    for x in vulns:
        fixed = x.fixed_for(version)
        in_kev = [c for c in x.cves if kev is not None and kev.get(c)]
        e = max((ep.get(c, 0.0) for c in x.cves), default=0.0)
        high = x.cvss is None or x.cvss >= SCORE_THRESHOLD or e >= EPSS_THRESHOLD
        if in_kev:
            out.append(Judged(x, Priority.P0, fixed, in_kev, tr("в CISA KEV", "in CISA KEV")))
        elif fixed:
            out.append(
                Judged(
                    x,
                    Priority.P1 if high else None,
                    fixed,
                    [],
                    ""
                    if high
                    else tr(f"CVSS {x.cvss} < 7 и EPSS {e:.2f} < 0.1", f"CVSS {x.cvss} < 7 and EPSS {e:.2f} < 0.1"),
                )
            )
        elif x.cvss is not None and x.cvss >= SCORE_THRESHOLD:
            role = bool(_ROLE_ABOVE_SUBSCRIBER.search(x.title))
            p = Priority.P2 if role and closed_registration else Priority.P1
            out.append(
                Judged(
                    x,
                    p,
                    None,
                    [],
                    tr(
                        "исправления нет"
                        + (", нужна роль выше подписчика, регистрация закрыта" if p is Priority.P2 else ""),
                        "no fix available"
                        + (", requires role above subscriber, registration closed" if p is Priority.P2 else ""),
                    ),
                )
            )
        else:
            out.append(
                Judged(
                    x,
                    None,
                    None,
                    [],
                    tr(f"исправления нет, CVSS {x.cvss} < 7", f"no fix available, CVSS {x.cvss} < 7"),
                )
            )
    return out


def _lines(js: list[Judged]) -> str:
    rows = []
    for j in js:
        x = j.vuln
        cve = ", ".join(x.cves) or tr("без CVE", "no CVE")
        fix = (
            tr(f"исправлено в {j.fixed}", f"fixed in {j.fixed}")
            if j.fixed
            else tr("исправления нет", "no fix available")
        )
        kev = f"; CISA KEV: {', '.join(j.kev)}" if j.kev else ""
        rows.append(f"{x.title} — {cve}; CVSS {x.cvss if x.cvss is not None else '—'}; {fix}{kev}")
    return "\n".join(rows)


def _best(js: list[Judged]) -> Priority:
    return min((j.priority for j in js if j.priority), key=lambda p: _ORDER[p])


def _site_rel(site: WpSite, rel: str) -> str:
    return f"{site.root}/{rel}".strip("/") if site.root else rel


def _state_for(v: AppView, site: WpSite):
    """CmsState if it belongs to this WordPress install (wp-config.php in its folder or one level up)."""
    st = v.state
    if st is None or st.wp_root is None or v.origin != "server":
        return None
    site_abs = v.path(site.root).rstrip("/")
    return st if st.wp_root in (site_abs, site_abs.rsplit("/", 1)[0]) else None


def _status(v: AppView, site: WpSite, c: WpComponent) -> str:
    if c.kind == "mu-plugin":
        return tr("must-use: загружается всегда", "must-use: always loaded")
    st = _state_for(v, site)
    if c.kind == "plugin":
        if st is None or st.wp_active is None:
            return tr(
                "активность не определена" + ("" if v.origin == "server" else " (нет доступа к БД)"),
                "status unknown" + ("" if v.origin == "server" else " (no DB access)"),
            )
        return (
            tr("активен", "active")
            if c.plugin_file in st.wp_active
            else tr(
                "неактивен — файлы плагина всё равно достижимы напрямую",
                "inactive — plugin files are still directly reachable",
            )
        )
    if st is None or st.wp_themes is None:
        return tr("активность не определена", "status unknown")
    return (
        tr("активна", "active")
        if c.slug in st.wp_themes
        else tr(
            "неактивна — файлы темы всё равно достижимы напрямую",
            "inactive — theme files are still directly reachable",
        )
    )


def _closed_registration(v: AppView, site: WpSite) -> bool:
    st = _state_for(v, site)
    return st is not None and st.wp_registration is False


class AppRule(Rule):
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        v = app_view(ctx)
        if v.bundle is None:
            yield not_checked(
                self.meta, tr("данные об уязвимостях не загружались", "vulnerability data was not loaded")
            )
            return
        yield from self.check(v)

    def check(self, v: AppView) -> Iterable[Outcome]:  # pragma: no cover - overridden
        return ()


def _wp_applies(ctx: AuditContext) -> bool:
    return bool(app_view(ctx).inventory.wp)


@register
class WpCore(AppRule):
    meta = RuleMeta(
        id="VER-01", area=Area.VER, title="Ядро WordPress уязвимо", priority=Priority.P1,
        fp_guards=("версия ядра не попадает в диапазон фида",
                   "уязвимость с исправлением ниже порога значимости (CVSS < 7 и EPSS < 0.1)"),
        sources=("Vendor Security Advisories",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return _wp_applies(ctx)

    def check(self, v: AppView) -> Iterable[Outcome]:
        kev, wp, _f = _bundle_parts(v)
        for site in v.inventory.wp:
            rel = _site_rel(site, "wp-includes/version.php")
            if not site.version:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{v.path(rel)}: версия ядра не прочитана",
                        f"{v.path(rel)}: core version could not be read",
                    ),
                )
                continue
            header = f"$wp_version = '{site.version}'"
            if wp is not None and wp.index is not None:
                js = judge(v, wp.match("core", "wordpress", site.version), site.version, False)
                for j in js:
                    if j.priority is None:
                        yield suppressed(self.meta, v, "below_threshold", f"{j.vuln.title}: {j.why}", rel, "wordpress")
                hits = [j for j in js if j.priority]
                if not hits:
                    continue
                fixed = max((j.fixed for j in hits if j.fixed), default=None, key=_vkey)
                yield finding(
                    self.meta, v,
                    title=tr(
                        f"Ядро WordPress {site.version}: {len(hits)} уязвимост(и)"
                        + ("; уже эксплуатируется (CISA KEV)" if any(j.kev for j in hits) else ""),
                        f"WordPress core {site.version}: {len(hits)} vulnerability(ies)"
                        + ("; actively exploited (CISA KEV)" if any(j.kev for j in hits) else ""),
                    ),
                    priority=_best(hits), path=rel, component="wordpress",
                    evidence=[file_ev(v, rel, header), feed_ev("Wordfence Intelligence, CISA KEV, EPSS", _lines(hits))],
                    scenario=tr(
                        "Известная уязвимость ядра установленной версии: атака на сайт без участия владельца "
                        "(массовые сканеры перебирают версии WordPress).",
                        "Known vulnerability in the installed core version: attacks occur without owner involvement "
                        "(mass scanners probe WordPress versions).",
                    ),
                    fix=[
                        tr(
                            f"Обновить WordPress до {fixed or 'последней версии ветки'} (Консоль → Обновления), "
                            "перед обновлением сделать бэкап файлов и БД.",
                            f"Update WordPress to {fixed or 'the latest version in this branch'} (Dashboard → Updates), "
                            "backing up files and database first.",
                        )
                    ],
                    risks=tr(
                        "Обновление ядра может сломать несовместимые плагины или тему: сделайте резервную копию файлов и БД и проверьте сайт после обновления; откат — восстановление из копии.",
                        "A core update may break incompatible plugins or themes: back up files and database and verify the site afterwards; rollback — restore from backup.",
                    ),
                    verify=tr(
                        f"Повторный аудит: в {v.path(rel)} версия ≥ {fixed or 'исправленной'}.",
                        f"Re-run audit: version in {v.path(rel)} ≥ {fixed or 'fixed version'}.",
                    ),
                    refs=[j.vuln.url for j in hits[:5]],
                )  # fmt: skip
                continue
            ws = None
            ws_err = None
            lookup = getattr(v.bundle, "upstream_product", None)
            if lookup is not None:
                ws, ws_err = lookup("wordpress")
            if ws is not None:
                up = upstream.upstream_version(site.version)
                if up is not None:
                    wjs = upstream.judge(ws.match(up), up, kev=kev)
                    for j in wjs:
                        if j.priority is None:
                            yield suppressed(
                                self.meta, v, "below_threshold", f"{j.vuln.title}: {j.why}", rel, "wordpress"
                            )
                    whits = [j for j in wjs if j.priority]
                    if whits:
                        kev_ids = sorted({c for j in whits for c in j.kev})
                        fixed = max((j.fixed for j in whits if j.fixed), default=None, key=_vkey)
                        yield finding(
                            self.meta, v,
                            title=tr(
                                f"Ядро WordPress {site.version}: {len(whits)} уязвимост(и)"
                                + ("; уже эксплуатируется (KEV)" if kev_ids else ""),
                                f"WordPress core {site.version}: {len(whits)} vulnerability(ies)"
                                + ("; actively exploited (KEV)" if kev_ids else ""),
                            ),
                            priority=Priority.P0 if kev_ids else Priority.P1, path=rel, component="wordpress",
                            evidence=[file_ev(v, rel, header),
                                      feed_ev("BroDefender Threat Feed, KEV, EPSS", upstream.format_lines(whits))],
                            scenario=tr(
                                "Известная уязвимость ядра установленной версии: атака на сайт без участия владельца "
                                "(массовые сканеры перебирают версии WordPress).",
                                "Known vulnerability in the installed core version: attacks occur without owner involvement "
                                "(mass scanners probe WordPress versions).",
                            ),
                            fix=[
                                tr(
                                    f"Обновить WordPress до {fixed or 'последней версии ветки'} (Консоль → Обновления), "
                                    "перед обновлением сделать бэкап файлов и БД.",
                                    f"Update WordPress to {fixed or 'the latest version in this branch'} (Dashboard → Updates), "
                                    "backing up files and database first.",
                                )
                            ],
                            risks=tr(
                                "Обновление ядра может сломать несовместимые плагины или тему: сделайте резервную копию файлов и БД и проверьте сайт после обновления; откат — восстановление из копии.",
                                "A core update may break incompatible plugins or themes: back up files and database and verify the site afterwards; rollback — restore from backup.",
                            ),
                            verify=tr(
                                f"Повторный аудит: в {v.path(rel)} версия ≥ {fixed or 'исправленной'}.",
                                f"Re-run audit: version in {v.path(rel)} ≥ {fixed or 'fixed version'}.",
                            ),
                            refs=[j.vuln.url for j in whits[:5]],
                        )  # fmt: skip
                        continue
            status = wp.core_status(site.version) if wp is not None else None
            if status is None:
                if ws is None:
                    why = (
                        "; ".join(wp.notes)
                        if wp is not None and wp.notes
                        else tr("данные о версиях WordPress недоступны", "WordPress version data unavailable")
                    )
                    if ws_err:
                        why = f"{why}; BroDefender Threat Feed: {ws_err}"
                    yield not_checked(self.meta, f"WordPress {site.version}: {why}")
            elif status == "insecure":
                yield finding(
                    self.meta, v,
                    title=tr(
                        f"Ядро WordPress {site.version} без выпущенных исправлений безопасности",
                        f"WordPress core {site.version} is missing published security fixes",
                    ),
                    path=rel, component="wordpress",
                    evidence=[
                        file_ev(v, rel, header),
                        feed_ev(
                            "api.wordpress.org/core/stable-check",
                            tr(
                                f"{site.version}: insecure — после этой версии выпущены исправления безопасности",
                                f"{site.version}: insecure — security fixes have been released after this version",
                            ),
                        ),
                    ],
                    scenario=tr(
                        "Для версии опубликованы исправления уязвимостей; их описание публично, "
                        "сканеры проверяют сайты на старые версии.",
                        "Security fixes have been published for this version; vulnerability details are public "
                        "and scanners actively target outdated versions.",
                    ),
                    fix=[
                        tr(
                            "Обновить WordPress до последней версии ветки (Консоль → Обновления), "
                            "перед обновлением сделать бэкап файлов и БД.",
                            "Update WordPress to the latest version in this branch (Dashboard → Updates), "
                            "backing up files and database first.",
                        )
                    ],
                    risks=tr(
                        "Обновление ядра может сломать несовместимые плагины или тему: сделайте резервную копию файлов и БД и проверьте сайт после обновления; откат — восстановление из копии.",
                        "A core update may break incompatible plugins or themes: back up files and database and verify the site afterwards; rollback — restore from backup.",
                    ),
                    verify=tr(
                        "Повторный аудит: api.wordpress.org не отмечает версию как insecure.",
                        "Re-run audit: api.wordpress.org no longer reports this version as insecure.",
                    ),
                    refs=["https://api.wordpress.org/core/stable-check/1.0/"],
                )  # fmt: skip


def _vkey(v: str):
    from brodefender.vulndata.wordpress import _cmp_key

    return _cmp_key(v)


@register
class WpPlugins(AppRule):
    meta = RuleMeta(
        id="VER-02", area=Area.VER, title="Уязвимый плагин или тема WordPress", priority=Priority.P1,
        fp_guards=("версия из заголовка не попадает в диапазон фида",
                   "уязвимость с исправлением ниже порога значимости (CVSS < 7 и EPSS < 0.1)",
                   "фикса нет и уязвимость требует роли выше подписчика при закрытой регистрации — P2 вместо P1"),
        sources=("Vendor Security Advisories",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return _wp_applies(ctx)

    def check(self, v: AppView) -> Iterable[Outcome]:
        _kev, wp, _f = _bundle_parts(v)
        if wp is None or wp.index is None:
            why = (
                "; ".join(wp.notes)
                if wp is not None and wp.notes
                else tr("фид Wordfence не загружен", "Wordfence feed not loaded")
            )
            n = sum(len(s.components) for s in v.inventory.wp)
            yield not_checked(
                self.meta,
                tr(
                    f"{n} плагинов и тем не сверены с фидом: {why}",
                    f"{n} plugins and themes were not checked against the feed: {why}",
                ),
            )
            return
        for site in v.inventory.wp:
            closed = _closed_registration(v, site)
            for c in site.components:
                rel = _site_rel(site, c.file)
                if not c.version:
                    yield not_checked(
                        self.meta,
                        tr(f"{v.path(rel)}: в заголовке нет Version", f"{v.path(rel)}: missing Version header"),
                    )
                    continue
                kind = "theme" if c.kind == "theme" else "plugin"
                js = judge(v, wp.match(kind, c.slug, c.version), c.version, closed)
                for j in js:
                    if j.priority is None:
                        yield suppressed(self.meta, v, "below_threshold", f"{j.vuln.title}: {j.why}", rel, c.slug)
                hits = [j for j in js if j.priority]
                if not hits:
                    continue
                yield self._finding(v, site, c, rel, hits)

    def _finding(self, v: AppView, site: WpSite, c: WpComponent, rel: str, hits: list[Judged]):
        what_ru = "Тема" if c.kind == "theme" else "Плагин"
        what_en = "Theme" if c.kind == "theme" else "Plugin"
        status = _status(v, site, c)
        fixed = max((j.fixed for j in hits if j.fixed), default=None, key=_vkey)
        unfixed = [j for j in hits if not j.fixed]
        steps = []
        if fixed:
            steps.append(
                tr(
                    f"Обновить {what_ru.lower()} {c.slug} до {fixed} или новее.",
                    f"Update {what_en.lower()} {c.slug} to {fixed} or newer.",
                )
            )
        if unfixed:
            steps.append(
                tr(
                    f"Исправления нет ({len(unfixed)} уязвимост(и)): удалить {what_ru.lower()} {c.slug} "
                    "или заменить на поддерживаемый аналог; до этого — закрыть доступ к его файлам.",
                    f"No fix available ({len(unfixed)} vulnerability(ies)): remove {what_en.lower()} {c.slug} "
                    "or replace it with a maintained alternative; until then, restrict access to its files.",
                )
            )
        if "неактив" in status or "inactive" in status:
            steps.append(
                tr(
                    "Неактивный компонент не нужен сайту: проще удалить его каталог целиком.",
                    "An inactive component is not needed by the site: removing its directory entirely is simplest.",
                )
            )
        state_src = tr(
            "БД приложения: SELECT option_value FROM …options (active_plugins, stylesheet)",
            "Application DB: SELECT option_value FROM …options (active_plugins, stylesheet)",
        )
        return finding(
            self.meta, v,
            title=tr(
                f"{what_ru} WordPress {c.slug} {c.version}: {len(hits)} уязвимост(и) ({status.split(' —')[0]})"
                + ("; уже эксплуатируется (CISA KEV)" if any(j.kev for j in hits) else ""),
                f"WordPress {what_en.lower()} {c.slug} {c.version}: {len(hits)} vulnerability(ies) ({status.split(' —')[0]})"
                + ("; actively exploited (CISA KEV)" if any(j.kev for j in hits) else ""),
            ),
            priority=_best(hits), path=rel, component=c.slug,
            evidence=[
                file_ev(v, rel, f"{c.name}, Version: {c.version}"),
                Evidence(
                    kind="derived" if v.local else "command",
                    source=tr("статус компонента", "component status") if v.local else state_src,
                    excerpt=tr(f"статус: {status}", f"status: {status}"),
                ),
                feed_ev("Wordfence Intelligence, CISA KEV, EPSS", _lines(hits)),
            ],
            scenario=tr(
                "Уязвимость плагина или темы — самый частый путь взлома WordPress: файлы компонента "
                "доступны по прямому URL независимо от того, активен ли он.",
                "Vulnerable plugins and themes are the most common WordPress compromise vector: component "
                "files are reachable by direct URL regardless of whether the component is active.",
            ),
            fix=steps,
            risks=tr(
                "Обновление или удаление компонента может изменить работу сайта: сделайте резервную копию файлов и БД; откат — восстановление каталога компонента и БД из копии.",
                "Updating or removing a component may affect site behavior: back up files and database first; rollback — restore the component directory and database from backup.",
            ),
            verify=(
                tr(
                    f"Повторный аудит: {c.slug} обновлён до {fixed} или удалён.",
                    f"Re-run audit: {c.slug} is updated to {fixed} or removed.",
                )
                if fixed
                else tr(
                    f"Повторный аудит: каталога {v.path(rel).rsplit('/', 1)[0]} нет.",
                    f"Re-run audit: directory {v.path(rel).rsplit('/', 1)[0]} is removed.",
                )
            ),
            refs=[j.vuln.url for j in hits[:5]],
        )  # fmt: skip


@register
class BitrixModules(AppRule):
    meta = RuleMeta(
        id="VER-03", area=Area.VER, title="Модули 1С-Битрикс уязвимы", priority=Priority.P1,
        fp_guards=("модуль не установлен (нет в таблице b_module)",
                   "уязвимость ниже порога значимости: severity medium/low и CVSS < 7"),
        sources=("Vendor Security Advisories",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return bool(app_view(ctx).inventory.bitrix)

    def check(self, v: AppView) -> Iterable[Outcome]:
        kev, _wp, _f = _bundle_parts(v)
        adv_list = (
            v.bundle.bitrix_advisories()
            if v.bundle is not None and hasattr(v.bundle, "bitrix_advisories")
            else bitrix().advisories
        )
        installed = v.state.bx_installed if v.state is not None and v.origin == "server" else None
        for m in v.inventory.bitrix:
            rel = f"bitrix/modules/{m.module}/install/version.php"
            if not m.version:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{v.path(rel)}: версия модуля не прочитана",
                        f"{v.path(rel)}: module version could not be read",
                    ),
                )
                continue
            advs = [a for a in adv_list if a.module == m.module and satisfies(m.version, a.affected)]
            if not advs:
                continue
            if installed is not None and m.module not in installed:
                yield suppressed(
                    self.meta,
                    v,
                    "fp_guard",
                    tr(
                        f"модуль {m.module} не установлен (нет в b_module)",
                        f"module {m.module} is not installed (absent from b_module)",
                    ),
                    rel,
                    m.module,
                )
                continue
            hits, kev_hits = [], []
            for a in advs:
                in_kev = [c for c in a.aliases if kev is not None and kev.get(c)]
                if in_kev or a.severity in ("critical", "high") or (a.cvss or 0) >= SCORE_THRESHOLD:
                    hits.append(a)
                    kev_hits += in_kev
                else:
                    yield suppressed(self.meta, v, "below_threshold",
                                     f"{a.id}: severity {a.severity}, CVSS {a.cvss}", rel, m.module)  # fmt: skip
            if hits:
                yield self._finding(v, m, rel, hits, kev_hits, installed is not None)

    def _finding(self, v: AppView, m: BxModule, rel: str, hits: list, kev_hits: list[str], checked_db: bool):
        fixed = max((a.fixed for a in hits if a.fixed), default=None, key=_vkey)
        lines = "\n".join(
            f"{a.id} ({', '.join(a.aliases) or tr('без CVE', 'no CVE')}): {tr_field(a, 'summary')}; {a.severity}"
            f"{', CVSS ' + str(a.cvss) if a.cvss is not None else ''}; "
            f"{tr('исправлено в', 'fixed in')} {a.fixed or '—'}; {tr('источник', 'source')} {a.source}"
            for a in hits
        )
        inst = (
            tr("модуль установлен (есть в b_module)", "module installed (present in b_module)")
            if checked_db
            else tr("установка модуля по БД не проверялась", "module installation was not verified in DB")
        )
        return finding(
            self.meta, v,
            title=tr(
                f"Модуль Битрикс {m.module} {m.version}: {len(hits)} уязвимост(и)"
                + ("; уже эксплуатируется (CISA KEV)" if kev_hits else ""),
                f"1C-Bitrix module {m.module} {m.version}: {len(hits)} vulnerability(ies)"
                + ("; actively exploited (CISA KEV)" if kev_hits else ""),
            ),
            priority=Priority.P0 if kev_hits else Priority.P1, path=rel, component=m.module,
            evidence=[
                file_ev(v, rel, f"{m.raw[:200]} — {inst}"),
                feed_ev(
                    tr(
                        f"bitrix-advisories.yaml (обновлён {bitrix().updated}), CISA KEV",
                        f"bitrix-advisories.yaml (updated {bitrix().updated}), CISA KEV",
                    ),
                    lines,
                ),
            ],
            scenario=tr(
                "Известная уязвимость модуля установленной версии; описание опубликовано в БДУ ФСТЭК или "
                "бюллетене 1С-Битрикс, сайты на Битрикс сканируют по версиям модулей.",
                "Known vulnerability in the installed module version; details are published in FSTEC BDU or "
                "1C-Bitrix security bulletins, and Bitrix sites are actively scanned by module versions.",
            ),
            fix=[
                tr(
                    f"Установить обновления модуля {m.module} до {fixed or 'исправленной версии'} "
                    "(Настройки → Обновления платформы), перед этим — бэкап.",
                    f"Update module {m.module} to {fixed or 'a patched version'} "
                    "(Settings → Platform Updates), creating a backup first.",
                ),
                tr(
                    "Если лицензия обновлений истекла — продлить или применить временную меру из бюллетеня.",
                    "If the update license has expired, renew it or apply the interim mitigation from the advisory.",
                ),
            ],
            risks=tr(
                "Обновления Битрикс меняют БД: сделайте резервную копию сайта и БД перед установкой; откат — восстановление из копии.",
                "1C-Bitrix updates modify the database: back up site files and database before updating; rollback — restore from backup.",
            ),
            verify=tr(
                f"Повторный аудит: в {v.path(rel)} версия ≥ {fixed or 'исправленной'}.",
                f"Re-run audit: version in {v.path(rel)} ≥ {fixed or 'fixed version'}.",
            ),
            refs=[a.source for a in hits[:5]],
        )  # fmt: skip


# ------------------------------------------------------------------ VER-04: other CMS cores


_OTHER_CMS: tuple[tuple[str, str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    ("drupal", "Drupal", (("core/lib/Drupal.php", re.compile(r"const\s+VERSION\s*=\s*['\"]([^'\"]+)['\"]")),)),
    (
        "joomla",
        "Joomla",
        (
            ("administrator/manifests/files/joomla.xml", re.compile(r"<version>([^<]+)</version>")),
            (
                "libraries/src/Version.php",
                re.compile(r"MAJOR_VERSION\s*=\s*(\d+).*?MINOR_VERSION\s*=\s*(\d+).*?PATCH_VERSION\s*=\s*(\d+)", re.S),
            ),
        ),
    ),
    ("prestashop", "PrestaShop", (("app/AppKernel.php", re.compile(r"const\s+VERSION\s*=\s*['\"]([^'\"]+)['\"]")),)),
    (
        "opencart",
        "OpenCart",
        (("index.php", re.compile(r"define\s*\(\s*['\"]VERSION['\"]\s*,\s*['\"]([^'\"]+)['\"]")),),
    ),
    (
        "modx",
        "MODX",
        (
            ("core/docs/version.inc.php", re.compile(r"\$v\['full_version'\]\s*=\s*['\"]([^'\"]+)['\"]")),
            (
                "core/docs/version.inc.php",
                re.compile(
                    r"\$v\['version'\]\s*=\s*['\"](\d+)['\"].*?\$v\['major_version'\]\s*=\s*['\"](\d+)['\"].*?\$v\['minor_version'\]\s*=\s*['\"](\d+)['\"]",
                    re.S,
                ),
            ),
        ),
    ),
)

_CMS_EOL = frozenset({"drupal", "joomla"})


def _detect_other_cms(v: AppView) -> list[tuple[str, str, str, str]]:
    """Return ``(slug, label, rel_path, version)`` for Drupal, Joomla, Magento, PrestaShop, OpenCart, MODX."""
    found: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    files = set(v.files())
    for slug, label, probes in _OTHER_CMS:
        for rel, rx in probes:
            if slug in seen or rel not in files:
                continue
            text = v.read(rel) or ""
            m = rx.search(text)
            if not m:
                continue
            ver = ".".join(m.groups()) if len(m.groups()) > 1 else m.group(1)
            found.append((slug, label, rel, ver.strip()))
            seen.add(slug)
    # Magento / Adobe Commerce via composer.json or composer.lock
    for rel in ("composer.lock", "composer.json"):
        if "magento" in seen or rel not in files:
            continue
        text = v.read(rel) or ""
        m = re.search(
            r'"magento/(?:product-community-edition|product-enterprise-edition|framework)"\s*:\s*"[^0-9]*(\d+\.\d+(?:\.\d+)*)"',
            text,
        )
        if not m and rel == "composer.lock":
            m = re.search(
                r'"name"\s*:\s*"magento/(?:product-community-edition|framework)"[^}]{0,200}"version"\s*:\s*"v?(\d+\.\d+(?:\.\d+)*)"',
                text,
                re.S,
            )
        if m:
            found.append(("magento", "Magento", rel, m.group(1)))
            seen.add("magento")
    return found


@register
class OtherCmsCores(AppRule):
    meta = RuleMeta(
        id="VER-04", area=Area.VER, title="Ядро CMS (Drupal/Joomla/Magento/PrestaShop/OpenCart/MODX) уязвимо или EOL",
        priority=Priority.P1,
        fp_guards=("версия CMS не попадает в уязвимые диапазоны BroDefender Threat Feed и ветка поддерживается",
                   "уязвимость ниже порога значимости (CVSS < 7 и EPSS < 0.1)"),
        sources=("Vendor Security Advisories",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return bool(_detect_other_cms(app_view(ctx)))

    def check(self, v: AppView) -> Iterable[Outcome]:
        kev, _wp, _f = _bundle_parts(v)
        lookup = getattr(v.bundle, "upstream_product", None)
        for slug, label, rel, ver in _detect_other_cms(v):
            up = upstream.upstream_version(ver)
            if up is None:
                continue
            hits: list[upstream.JudgedUpstream] = []
            if lookup is not None:
                prod, err = lookup(slug)
                if prod is None:
                    yield not_checked(
                        self.meta,
                        tr(
                            f"{label} {ver}: BroDefender Threat Feed недоступен ({err})",
                            f"{label} {ver}: BroDefender Threat Feed unavailable ({err})",
                        ),
                    )
                else:
                    judged = upstream.judge(prod.match(up), up, kev=kev)
                    for j in judged:
                        if j.priority is None:
                            yield suppressed(self.meta, v, "below_threshold", f"{j.vuln.id}: {j.why}", rel, slug)
                    hits = [j for j in judged if j.priority is not None]
            eol_cycle = None
            if slug in _CMS_EOL and v.bundle is not None and hasattr(v.bundle, "eol_for"):
                eol = v.bundle.eol_for(slug)
                if eol is not None:
                    c = eol.cycle_for(up)
                    if c is not None and c.is_eol:
                        eol_cycle = c
            if not hits and eol_cycle is None:
                continue
            kev_ids = sorted({c for j in hits for c in j.kev})
            fixed = max((j.fixed for j in hits if j.fixed), default=None, key=_vkey)
            ev = [file_ev(v, rel, f"{label} {ver}")]
            refs: list[str] = []
            if hits:
                ev.append(feed_ev("BroDefender Threat Feed, KEV, EPSS", upstream.format_lines(hits)))
                refs.extend(j.vuln.url for j in hits[:5])
            if eol_cycle is not None:
                ev.append(
                    feed_ev(
                        "endoflife.date",
                        tr(
                            f"{label} {eol_cycle.name}: EOL с {eol_cycle.eol_from or '—'}",
                            f"{label} {eol_cycle.name}: EOL since {eol_cycle.eol_from or '—'}",
                        ),
                    )
                )
                refs.append(f"https://endoflife.date/{slug}")
            title = tr(
                f"Ядро {label} {ver}: "
                + (
                    f"{len(hits)} уязвимост(и)" + ("; уже эксплуатируется (KEV)" if kev_ids else "")
                    if hits
                    else f"ветка {eol_cycle.name} вне поддержки безопасности (EOL)"  # type: ignore[union-attr]
                ),
                f"{label} core {ver}: "
                + (
                    f"{len(hits)} vulnerability(ies)" + ("; actively exploited (KEV)" if kev_ids else "")
                    if hits
                    else f"branch {eol_cycle.name} is end-of-life (EOL)"  # type: ignore[union-attr]
                ),
            )
            yield finding(
                self.meta, v, title=title,
                priority=Priority.P0 if kev_ids else Priority.P1, path=rel, component=slug,
                evidence=ev,
                scenario=tr(
                    f"Установленная версия {label} имеет публично известные уязвимости или снята с поддержки безопасности.",
                    f"The installed {label} version has publicly known vulnerabilities or is no longer supported with security updates.",
                ),
                fix=[
                    tr(
                        f"Обновите {label} до {fixed or 'актуальной поддерживаемой версии'} после резервного копирования файлов и БД.",
                        f"Update {label} to {fixed or 'a current supported version'} after backing up files and database.",
                    )
                ],
                risks=tr(
                    "Мажорное обновление CMS может требовать обновления модулей/темы; проверьте на staging.",
                    "A major CMS upgrade may require updating modules and themes; test on staging first.",
                ),
                verify=tr(
                    f"Повторный аудит: в {v.path(rel)} актуальная версия {label} без уязвимостей.",
                    f"Re-run audit: {v.path(rel)} runs a current {label} version without known vulnerabilities.",
                ),
                refs=refs[:5],
            )  # fmt: skip
