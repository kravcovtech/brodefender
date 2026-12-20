"""VER-05…VER-08: dependencies by lock files, malicious packages, runtimes, file-processing libraries (plan 5.2).

* Lock files from the server first (С7 п. 6 and 11); a dev dependency counts only if it is installed on the
  server (``vendor/<name>``, ``node_modules/<name>`` next to the lock).
* VER-05 significance — С7 п. 6: KEV; or a fix and (CVSS ≥ 7 or EPSS ≥ 0.1); without a fix only
  CVSS ≥ 9 with EPSS ≥ 0.1 (the task is the advisory's interim measure).
* VER-06: an OSV ``MAL-*`` record — dev dependencies included: install scripts run wherever it was installed.
* VER-07: the interpreter that runs a service, if it is not the distribution's own build (that one is
  supported for the OS lifetime — SRV-05, and its CVEs are SRV-03): upstream end of life.
* VER-08: ImageMagick, Ghostscript, librsvg, libxml2 package vulnerabilities, only when the site uses them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cmp_to_key
from pathlib import PurePosixPath

from brodefender.apps import locks
from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.app.view import AppView, app_view, feed_ev, file_ev, finding, not_checked, suppressed
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.rules.server import vulns
from brodefender.rules.server.facts import ServerFacts, server_facts
from brodefender.rules.server.facts import finding as server_finding
from brodefender.rules.server.facts import suppressed as server_suppressed
from brodefender.vulndata import feeds, osv, upstream
from brodefender.vulndata.fetch import DataUnavailable
from brodefender.vulndata.versions import comparator

SCORE_THRESHOLD = 7.0
CRITICAL = 9.0
EPSS_THRESHOLD = 0.1
FEED = "OSV (Packagist, npm, PyPI, Go, crates.io, RubyGems, GitHub Actions), KEV, EPSS"
UPDATE_HINT = {"Packagist": "composer update {name} --with-dependencies", "npm": "npm install {name}@{fixed}",
               "PyPI": "обновить {name} до {fixed} в requirements/pyproject и пересобрать lock"}  # fmt: skip


def _update_hint(eco: str, name: str, fixed: str) -> str:
    if eco == "PyPI":
        return tr(
            f"обновить {name} до {fixed} в requirements/pyproject и пересобрать lock",
            f"update {name} to {fixed} in requirements/pyproject and regenerate the lock file",
        )
    tmpl = UPDATE_HINT.get(eco)
    if tmpl:
        return tmpl.format(name=name, fixed=fixed)
    return tr(f"обновить {name} до {fixed}", f"update {name} to {fixed}")


@dataclass
class LockDeps:
    lock: locks.LockResult
    prod: list[locks.Dep] = field(default_factory=list)
    dev_installed: list[locks.Dep] = field(default_factory=list)  # dev, but present on the server


@dataclass
class DepAnalysis:
    available: bool
    reason: str | None = None
    locks: list[LockDeps] = field(default_factory=list)
    vulns: dict[osv.Package, list[osv.Vuln]] = field(default_factory=dict)
    epss: dict[str, float] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def _manifest(v: AppView, rel: str) -> str | None:
    name = locks.MANIFEST_FOR[PurePosixPath(rel).name]
    if name is None:
        return None
    folder = str(PurePosixPath(rel).parent)
    return v.read(name if folder == "." else f"{folder}/{name}")


def _is_installed(dep: locks.Dep, installed: dict[str, set[str]] | None) -> bool:
    if not installed:
        return False
    kind = "vendor" if dep.ecosystem == "Packagist" else "node_modules" if dep.ecosystem == "npm" else None
    return kind is not None and dep.name in installed.get(kind, set())


def lock_files(v: AppView) -> list[str]:
    return v.find(locks.LOCK_NAMES)


def analyse(v: AppView) -> DepAnalysis:
    got = v.cache.get("deps")
    if isinstance(got, DepAnalysis):
        return got
    res = _analyse(v)
    v.cache["deps"] = res
    return res


def _analyse(v: AppView) -> DepAnalysis:
    out = DepAnalysis(True)
    for rel in lock_files(v):
        lock = locks.parse(rel, v.read(rel), _manifest(v, rel))
        ld = LockDeps(lock)
        folder = str(PurePosixPath(rel).parent)
        installed = v.installed("" if folder == "." else folder)
        for d in lock.deps:
            if not d.dev:
                ld.prod.append(d)
            elif _is_installed(d, installed):
                ld.dev_installed.append(d)
        out.locks.append(ld)
    for rel in sorted(p for p in v.files() if p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml"))):
        text = v.read(rel)
        if not text:
            continue
        lock = locks.github_actions(rel, text)
        if lock.deps:
            out.locks.append(LockDeps(lock, prod=list(lock.deps)))
    pkgs = sorted({osv.Package(d.ecosystem, d.name, d.version) for ld in out.locks for d in ld.lock.deps},
                  key=lambda p: p.key())  # fmt: skip
    if not pkgs:
        return out
    if v.bundle is None:
        return DepAnalysis(
            False, tr("данные об уязвимостях не загружались", "vulnerability data was not loaded"), out.locks
        )
    try:
        result = v.bundle.osv().query(pkgs)  # type: ignore[attr-defined]
    except DataUnavailable as e:
        return DepAnalysis(False, tr(f"OSV недоступен: {e.reason}", f"OSV unavailable: {e.reason}"), out.locks)
    out.vulns, out.notes = result.vulns, list(result.notes)
    borderline = sorted({c for vs in out.vulns.values() for x in vs
                         if not x.malicious and (x.score or 0) < SCORE_THRESHOLD for c in x.cves})  # fmt: skip
    if borderline:
        try:
            scores, notes = feeds.epss(borderline, v.bundle.fetcher)  # type: ignore[attr-defined]
            out.epss = {c: e.score for c, e in scores.items()}
            out.notes += notes
        except DataUnavailable as e:
            out.notes.append(tr(f"EPSS недоступен: {e.reason}", f"EPSS unavailable: {e.reason}"))
    return out


def _vulns_of(a: DepAnalysis, d: locks.Dep) -> list[osv.Vuln]:
    return a.vulns.get(osv.Package(d.ecosystem, d.name, d.version), [])


def _best_fix(eco: str, fixes: list[str]) -> str | None:
    cmp = comparator(eco)
    best = None
    for f in fixes:
        try:
            if best is None or cmp(f, best) > 0:
                best = f
        except (ValueError, TypeError):
            continue
    return best


def _lines(vs: list[osv.Vuln], kev: dict[str, list[str]]) -> str:
    rows = []
    for x in sorted(vs, key=lambda x: -(x.score or 0))[:15]:
        cves = ", ".join(x.cves[:3]) or x.id
        fix = (
            tr(f"исправлено в {x.fixed}", f"fixed in {x.fixed}")
            if x.fixed
            else tr("исправления нет", "no fix available")
        )
        k = f"; CISA KEV: {', '.join(kev[x.id])}" if kev.get(x.id) else ""
        rows.append(f"{x.id} ({cves}): {x.summary[:120]}; CVSS {x.score if x.score is not None else '—'}; {fix}{k}")
    return "\n".join(rows)


class _AppRule(Rule):
    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        yield from self.check(app_view(ctx))

    def check(self, v: AppView) -> Iterable[Outcome]:  # pragma: no cover - overridden
        return ()


def _lock_applies(ctx: AuditContext) -> bool:
    return bool(lock_files(app_view(ctx)))


@register
class VulnerableDependencies(_AppRule):
    meta = RuleMeta(
        id="VER-05", area=Area.VER, title="Уязвимые зависимости проекта", priority=Priority.P1,
        fp_guards=("dev-зависимость, не установленная на сервере",
                   "нет фикса и не KEV и не (CVSS ≥ 9 при EPSS ≥ 0.1)",
                   "есть фикс, но CVSS < 7 и EPSS < 0.1"),
        sources=("OWASP Supply Chain",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return _lock_applies(ctx)

    def check(self, v: AppView) -> Iterable[Outcome]:
        a = analyse(v)
        kev_feed = getattr(v.bundle, "kev", None)
        for ld in a.locks:
            if ld.lock.error:
                yield not_checked(self.meta, f"{v.path(ld.lock.path)}: {ld.lock.error}")
        if not a.available:
            yield not_checked(self.meta, a.reason or tr("данные недоступны", "data unavailable"))
            return
        for ld in a.locks:
            for d in [*ld.prod, *ld.dev_installed]:
                qualifying: list[osv.Vuln] = []
                kev: dict[str, list[str]] = {}
                interim = False
                low: list[str] = []
                for x in _vulns_of(a, d):
                    if x.malicious:
                        continue
                    in_kev = [c for c in x.cves if kev_feed is not None and kev_feed.get(c)]
                    ep = max((a.epss.get(c, 0.0) for c in x.cves), default=0.0)
                    if in_kev:
                        kev[x.id] = in_kev
                        qualifying.append(x)
                    elif x.fixed and ((x.score or 0) >= SCORE_THRESHOLD or ep >= EPSS_THRESHOLD):
                        qualifying.append(x)
                    elif not x.fixed and (x.score or 0) >= CRITICAL and ep >= EPSS_THRESHOLD:
                        qualifying.append(x)
                        interim = True
                    else:
                        low.append(x.id)
                if low:
                    yield suppressed(
                        self.meta,
                        v,
                        "below_threshold",
                        tr(
                            f"{d.name} {d.version}: {', '.join(low[:10])} — ниже порога С7 п. 6",
                            f"{d.name} {d.version}: {', '.join(low[:10])} — below significance threshold",
                        ),
                        ld.lock.path,
                        d.name,
                    )
                if qualifying:
                    yield self._finding(v, ld, d, qualifying, kev, interim)

    def _finding(self, v: AppView, ld: LockDeps, d: locks.Dep, vs: list[osv.Vuln], kev: dict, interim: bool):
        fixed = _best_fix(d.ecosystem, [x.fixed for x in vs if x.fixed])
        dev_note_ru = " (dev-зависимость, но установлена на сервере)" if d.dev else ""
        dev_note_en = " (dev dependency, but installed on the server)" if d.dev else ""
        steps = []
        if fixed:
            hint = _update_hint(d.ecosystem, d.name, fixed)
            steps.append(
                tr(
                    f"Обновить {d.name} до {fixed} или новее: {hint}.",
                    f"Update {d.name} to {fixed} or newer: {hint}.",
                )
            )
        if interim:
            steps.append(
                tr(
                    "Для уязвимости без исправления — временная мера из advisory (ссылки ниже): "
                    "отключить уязвимую функцию или заменить пакет.",
                    "For the unfixed vulnerability, apply the advisory's interim mitigation (links below): "
                    "disable the vulnerable feature or replace the package.",
                )
            )
        if d.dev:
            steps.append(
                tr(
                    "Деплоить без dev-зависимостей (composer install --no-dev, npm ci --omit=dev).",
                    "Deploy without dev dependencies (composer install --no-dev, npm ci --omit=dev).",
                )
            )
        steps.append(
            tr(
                "Закоммитить обновлённый lock-файл и выкатить его на сервер.",
                "Commit the updated lock file and deploy it to the server.",
            )
        )
        return finding(
            self.meta, v,
            title=tr(
                f"Зависимость {d.name} {d.version} ({d.ecosystem}): {len(vs)} уязвимост(и){dev_note_ru}"
                + ("; уже эксплуатируется (CISA KEV)" if kev else ""),
                f"Dependency {d.name} {d.version} ({d.ecosystem}): {len(vs)} vulnerability(ies){dev_note_en}"
                + ("; actively exploited (CISA KEV)" if kev else ""),
            ),
            priority=Priority.P0 if kev else Priority.P1, path=ld.lock.path, component=d.name,
            evidence=[file_ev(v, ld.lock.path, f"{d.name} {d.version}" + (" (dev)" if d.dev else "")),
                      feed_ev(FEED, _lines(vs, kev))],
            scenario=tr(
                "Известная уязвимость библиотеки, которая выполняется в приложении: атака через функцию, "
                "которую библиотека обслуживает (разбор ввода, шаблоны, загрузка файлов, HTTP).",
                "Known vulnerability in a library executed by the application: exploitation via the "
                "functionality it handles (input parsing, templates, file uploads, HTTP).",
            ),
            fix=steps,
            risks=tr(
                "Новая версия может менять поведение: прогоните тесты и проверьте сайт на staging; откат — вернуть прежний lock-файл (git revert) и переустановить зависимости.",
                "The new version may change behavior: run tests and verify the site on staging; rollback — restore the previous lock file (git revert) and reinstall dependencies.",
            ),
            verify=tr(
                f"Повторный аудит: в {v.path(ld.lock.path)} {d.name} ≥ {fixed or 'версии с исправлением'}.",
                f"Re-run audit: in {v.path(ld.lock.path)}, {d.name} ≥ {fixed or 'fixed version'}.",
            ),
            refs=[f"https://osv.dev/vulnerability/{x.id}" for x in vs[:5]],
        )  # fmt: skip


@register
class MaliciousPackage(_AppRule):
    meta = RuleMeta(
        id="VER-06", area=Area.VER, title="Известно вредоносная версия пакета", priority=Priority.P0,
        fp_guards=("no legitimate analog", "запись OSV MAL-* относится именно к этой версии пакета: "
                   "у вредоносной версии нет легитимного аналога"),
        sources=("OWASP Supply Chain",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        return _lock_applies(ctx)

    def check(self, v: AppView) -> Iterable[Outcome]:
        a = analyse(v)
        if not a.available:
            yield not_checked(self.meta, a.reason or tr("данные недоступны", "data unavailable"))
            return
        for ld in a.locks:
            for d in ld.lock.deps:
                mal = [x for x in _vulns_of(a, d) if x.malicious]
                if not mal:
                    continue
                yield finding(
                    self.meta, v,
                    title=tr(
                        f"Вредоносный пакет {d.name} {d.version} ({d.ecosystem})" + (" — dev" if d.dev else ""),
                        f"Malicious package {d.name} {d.version} ({d.ecosystem})" + (" — dev" if d.dev else ""),
                    ),
                    path=ld.lock.path, component=d.name,
                    evidence=[file_ev(v, ld.lock.path, f"{d.name} {d.version}" + (" (dev)" if d.dev else "")),
                              feed_ev("OSV / OpenSSF Malicious Packages",
                                      "\n".join(f"{x.id}: {x.summary[:200]}" for x in mal))],
                    scenario=tr(
                        "Версия пакета опубликована злоумышленником: код установки и самого пакета "
                        "выполняется на сервере, в CI и на машинах разработчиков — кража секретов, "
                        "закладки. Считать инцидентом.",
                        "This package version was published by an attacker: install scripts and package code "
                        "execute on the server, in CI, and on developer machines — credential theft and backdoors. "
                        "Treat as a security incident.",
                    ),
                    fix=[
                        tr(
                            f"Удалить {d.name} {d.version} из зависимостей и lock-файла, переустановить "
                            "зависимости с чистого кэша.",
                            f"Remove {d.name} {d.version} from dependencies and the lock file, then reinstall "
                            "dependencies from a clean cache.",
                        ),
                        tr(
                            "Сменить секреты, доступные там, где пакет устанавливался (сервер, CI, машины "
                            "разработчиков): ключи API, токены деплоя, SSH-ключи.",
                            "Rotate all secrets accessible wherever the package was installed (server, CI, developer "
                            "machines): API keys, deploy tokens, SSH keys.",
                        ),
                        tr(
                            "Проверить сервер и CI на признаки компрометации (блок «Признаки взлома»).",
                            "Check the server and CI for signs of compromise (see Signs of Compromise section).",
                        ),
                    ],
                    risks=tr(
                        "Код, который импортирует пакет, перестанет работать — найдите замену до удаления. Отката к вредоносной версии нет: если пакет запускался на сервере, считайте сервер скомпрометированным.",
                        "Code importing the package will stop working — find a replacement before removing it. No rollback to a malicious version: if it ran on the server, treat the server as compromised.",
                    ),
                    verify=tr(
                        f"Повторный аудит: {d.name} {d.version} нет в {v.path(ld.lock.path)}.",
                        f"Re-run audit: {d.name} {d.version} is absent from {v.path(ld.lock.path)}.",
                    ),
                    refs=[f"https://osv.dev/vulnerability/{x.id}" for x in mal[:5]],
                )  # fmt: skip


# ------------------------------------------------------------------ VER-07, VER-08 (server state)

SERVER = frozenset({"server"})
_SYSTEM_BIN = ("/usr/bin/", "/bin/", "/usr/libexec/", "/usr/sbin/")


@dataclass(frozen=True)
class Runtime:
    exe: str
    product: str  # nodejs | python
    version: str | None


def runtimes(text: str) -> list[Runtime]:
    out: list[Runtime] = []
    cur: str | None = None
    ver: str | None = None
    for line in [*text.splitlines(), "@@rt "]:
        if line.startswith("@@rt "):
            if cur is not None:
                name = cur.rsplit("/", 1)[-1]
                if name.startswith("node"):
                    out.append(Runtime(cur, "nodejs", ver))
                else:
                    m = re.match(r"python(\d+\.\d+)$", name)
                    out.append(Runtime(cur, "python", ver or (m.group(1) if m else None)))
            cur, ver = line[5:].strip() or None, None
        elif cur is not None and ver is None:
            m = re.match(r"^(?:Python\s+|v)?(\d+\.\d+\.\d+(?:(?:a|b|rc)\d*)?)", line.strip())
            ver = m.group(1) if m else None
    return out


def _packages(sf: ServerFacts) -> dict[str, str]:
    out = {}
    for line in sf.text("packages").splitlines():
        cols = line.split("\t")
        if len(cols) >= 2:
            out[cols[0]] = cols[1]
    return out


def distro_build(rt: Runtime, pkgs: dict[str, str]) -> str | None:
    """The distribution package that provides the interpreter, or None for nvm/pyenv/NodeSource/own builds."""
    if not rt.exe.startswith(_SYSTEM_BIN):
        return None
    if rt.product == "nodejs":
        v = pkgs.get("nodejs")
        return f"nodejs {v}" if v and "nodesource" not in v.lower() else None
    if rt.version is None:
        return None
    parts = rt.version.split(".")
    if len(parts) < 2:
        return None
    x, y = parts[0], parts[1]
    for name in (f"python{x}.{y}", f"python{x}.{y}-minimal", f"python{x}{y}"):
        if name in pkgs:
            return f"{name} {pkgs[name]}"
    v = pkgs.get("python3")
    if v and re.match(rf"^(?:\d+:)?{x}\.{y}\.", v):
        return f"python3 {v}"
    return None


@register
class RuntimeEol(Rule):
    meta = RuleMeta(
        id="VER-07", area=Area.VER, title="Рантайм Node.js или Python уязвим или вне поддержки", priority=Priority.P1,
        fp_guards=("интерпретатор из пакета дистрибутива: поддерживается сроком ОС (SRV-05), CVE — SRV-03",
                   "ветка рантайма поддерживается upstream и версия не попадает в уязвимые диапазоны BroDefender Threat Feed"),
        sources=("OWASP Supply Chain",), needs=SERVER,
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return
        if not sf.ok("runtimes"):
            yield not_checked(
                self.meta,
                tr(
                    f"процессы рантаймов не прочитаны ({sf.status('runtimes')})",
                    f"runtime processes were not read ({sf.status('runtimes')})",
                ),
            )
            return
        rts = runtimes(sf.text("runtimes"))
        if not sf.as_root:
            yield not_checked(
                self.meta,
                tr(
                    "без root видны только процессы своего пользователя — рантаймы других служб не проверены",
                    "without root only current user's processes are visible — "
                    "runtimes of other services were not checked",
                ),
            )
        if not rts:
            return
        b = sf.bundle
        pkgs = _packages(sf)
        for rt in rts:
            distro = distro_build(rt, pkgs)
            if distro:
                yield server_suppressed(
                    self.meta,
                    sf,
                    "fp_guard",
                    tr(f"{rt.exe}: сборка дистрибутива ({distro})", f"{rt.exe}: distribution package build ({distro})"),
                    component=rt.product,
                )
                continue
            label = "Node.js" if rt.product == "nodejs" else "Python"
            if rt.version is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{rt.exe}: версия {label} не определена",
                        f"{rt.exe}: {label} version could not be determined",
                    ),
                )
                continue

            eol = (getattr(b, "eol", None) or {}).get(rt.product)
            cycle = eol.cycle_for(rt.version) if eol is not None else None
            is_eol = bool(cycle and cycle.is_eol)
            if eol is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{label} {rt.version}: данные endoflife.date не загружены",
                        f"{label} {rt.version}: endoflife.date data not loaded",
                    ),
                )
            elif cycle is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{label} {rt.version}: ветка не найдена в endoflife.date",
                        f"{label} {rt.version}: release cycle not found in endoflife.date",
                    ),
                )

            hits: list[upstream.JudgedUpstream] = []
            lookup = getattr(b, "upstream_product", None)
            up = upstream.upstream_version(rt.version)
            has_patch = up is not None and len(up.split(".")) >= 3
            if lookup is not None and has_patch and up is not None:
                ws, ws_err = lookup(rt.product)
                if ws is None:
                    if not is_eol:
                        yield not_checked(
                            self.meta,
                            tr(
                                f"{label} {rt.version}: проверка CVE через BroDefender Threat Feed не выполнена ({ws_err})",
                                f"{label} {rt.version}: CVE check via BroDefender Threat Feed failed ({ws_err})",
                            ),
                        )
                else:
                    judged = upstream.judge(ws.match(up), up, kev=getattr(b, "kev", None))
                    for j in judged:
                        if j.priority is None:
                            yield server_suppressed(
                                self.meta,
                                sf,
                                "trivia",
                                f"{label} {up}: {j.vuln.id} — {j.why}",
                                component=rt.product,
                            )
                    hits = [j for j in judged if j.priority is not None]
            elif lookup is not None and not has_patch and not is_eol:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{label} {rt.version}: patch-версия не получена — сверка CVE через BroDefender Threat Feed пропущена",
                        f"{label} {rt.version}: patch version unavailable — CVE check via BroDefender Threat Feed skipped",
                    ),
                )

            if not is_eol and not hits:
                continue

            kev_ids = sorted({c for j in hits for c in j.kev})
            cmp = upstream.comparator_for(rt.product)
            fixed = max((j.fixed for j in hits if j.fixed), default=None, key=cmp_to_key(cmp))
            ev = [
                Evidence(
                    kind="command",
                    source="readlink /proc/<pid>/exe; --version",
                    excerpt=f"{rt.exe} → {label} {rt.version}",
                ),
            ]
            refs: list[str] = []
            if is_eol and cycle is not None:
                ev.append(
                    feed_ev(
                        "endoflife.date",
                        tr(
                            f"{label} {cycle.name}: поддержка закончилась {cycle.eol_from or '—'}; "
                            f"последняя версия ветки {cycle.latest or '—'}",
                            f"{label} {cycle.name}: end of life since {cycle.eol_from or '—'}; "
                            f"latest in branch {cycle.latest or '—'}",
                        ),
                    )
                )
                refs.append("https://endoflife.date/" + rt.product)
            if hits:
                ev.append(feed_ev("BroDefender Threat Feed (upstream), KEV, EPSS", upstream.format_lines(hits)))
                refs.extend(j.vuln.url for j in hits[:5])

            kev_note_ru = f"; в CISA KEV: {', '.join(kev_ids)}" if kev_ids else ""
            kev_note_en = f"; in CISA KEV: {', '.join(kev_ids)}" if kev_ids else ""
            if is_eol and cycle is not None:
                title = tr(
                    f"{label} {rt.version} ({rt.exe}) вне поддержки с {cycle.eol_from or 'даты в фиде'}"
                    + (f" и {len(hits)} уязвимост(и){kev_note_ru}" if hits else ""),
                    f"{label} {rt.version} ({rt.exe}) end-of-life since {cycle.eol_from or 'feed date'}"
                    + (f" with {len(hits)} vulnerability(ies){kev_note_en}" if hits else ""),
                )
                comp = f"{rt.product} {cycle.name}"
                fix = [
                    tr(
                        f"Перевести службу на поддерживаемую ветку {label} (LTS) и пересобрать зависимости приложения.",
                        f"Upgrade the service to a supported {label} (LTS) branch and rebuild application dependencies.",
                    ),
                    tr(
                        "Проверить совместимость на staging до переключения.",
                        "Verify compatibility on staging before switching.",
                    ),
                ]
                verify = tr(
                    f"Повторный аудит: служба запущена поддерживаемой веткой {label}.",
                    f"Re-run audit: service runs on a supported {label} branch.",
                )
            else:
                title = tr(
                    f"Уязвимый рантайм {label} {rt.version} ({rt.exe}) — {len(hits)} уязвимост(и){kev_note_ru}",
                    f"Vulnerable {label} runtime {rt.version} ({rt.exe}) — {len(hits)} vulnerability(ies){kev_note_en}",
                )
                comp = f"{rt.product} {rt.version}"
                fix = [
                    tr(
                        f"Обновить {label} ({rt.exe}) до {fixed or 'последнего патч-релиза ветки'} и перезапустить службу.",
                        f"Update {label} ({rt.exe}) to {fixed or 'the latest patch release in this branch'} and restart the service.",
                    ),
                ]
                verify = tr(
                    f"Повторный аудит: {label} ≥ {fixed or 'исправленной версии'}.",
                    f"Re-run audit: {label} ≥ {fixed or 'fixed version'}.",
                )

            yield server_finding(
                self.meta, sf,
                title=title,
                priority=Priority.P0 if kev_ids else Priority.P1,
                component=comp,
                evidence=ev,
                scenario=tr(
                    "Сборка не из дистрибутива: "
                    + ("исправления безопасности для ветки больше не выходят, " if is_eol else "")
                    + ("установленная версия подвержена известным уязвимостям рантайма." if hits
                       else "новые уязвимости рантайма остаются открытыми."),
                    "Non-distribution runtime build: "
                    + ("security updates are no longer released for this branch, " if is_eol else "")
                    + ("the installed version has known runtime vulnerabilities." if hits
                       else "new runtime vulnerabilities remain unpatched."),
                ),
                fix=fix,
                risks=tr(
                    "Обновление рантайма может затронуть нативные зависимости: прогоните тесты и проверьте сайт на staging; откат — вернуть прежний пакет рантайма и перезапустить службу.",
                    "Upgrading the runtime may affect native dependencies: run tests and verify the site on staging; rollback — restore the previous runtime package and restart the service.",
                ),
                verify=verify,
                refs=refs,
            )  # fmt: skip


_IMAGE_LIBS = ("imagemagick", "ghostscript", "librsvg", "librsvg2")
_XML_MODULES = {"dom", "xml", "libxml", "simplexml", "xmlreader", "xmlwriter", "soap", "xsl"}
_IMAGE_DEPS = {("PyPI", "wand"), ("PyPI", "pgmagick"), ("npm", "gm"), ("npm", "imagemagick"),
               ("Packagist", "intervention/image")}  # fmt: skip
_XML_DEPS = {("PyPI", "lxml"), ("npm", "libxmljs"), ("npm", "libxmljs2")}


def library_usage(lib: str, modules: set[str] | None, deps: set[tuple[str, str]]) -> tuple[bool | None, str]:
    """Is the library used by the site? (True/False/None = unknown, evidence)."""
    if lib.lower() in _IMAGE_LIBS:
        if modules is not None and modules & {"imagick", "gmagick"}:
            return True, "php-fpm -m: " + ", ".join(sorted(modules & {"imagick", "gmagick"}))
        hit = sorted(n for e, n in deps if (e, n.lower()) in _IMAGE_DEPS)
        if hit:
            return True, tr("зависимость приложения: ", "application dependency: ") + ", ".join(hit)
    else:
        if modules is not None and modules & _XML_MODULES:
            return True, "php-fpm -m: " + ", ".join(sorted(modules & _XML_MODULES))
        hit = sorted(n for e, n in deps if (e, n.lower()) in _XML_DEPS)
        if hit:
            return True, tr("зависимость приложения: ", "application dependency: ") + ", ".join(hit)
    if modules is None:
        return None, tr("модули PHP-FPM не прочитаны", "PHP-FPM modules were not read")
    return False, tr(
        "нет расширения PHP и зависимости приложения, которые её используют",
        "no PHP extension or application dependency uses it",
    )


@register
class FileLibraries(Rule):
    meta = RuleMeta(
        id="VER-08", area=Area.VER, title="Уязвимые библиотеки обработки файлов", priority=Priority.P1,
        fp_guards=("библиотека не используется сайтом: нет imagick/gmagick (ImageMagick, Ghostscript, librsvg) "
                   "или XML-расширений PHP (libxml2) и зависимостей, которые их вызывают",
                   "те же пороги, что у SRV-03: фикс дистрибутива и (CVSS ≥ 7 или EPSS ≥ 0.1) либо KEV"),
        sources=("OWASP Supply Chain",), needs=SERVER,
    )  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return
        a = vulns.analyse(sf)
        if not a.available:
            yield not_checked(self.meta, a.reason or tr("данные недоступны", "data unavailable"))
            return
        issues = a.of("filelib")
        if not issues:
            return
        mods: set[str] | None = None
        for b in sf.fpm:
            if b.modules is not None:
                mods = (mods or set()) | b.modules
        dep_names = {(d.ecosystem, d.name) for ld in analyse(app_view(ctx)).locks for d in ld.lock.deps}
        from brodefender.rules.server.srv import Evidence_feed, _pkg_fix, _vuln_lines

        for issue in issues:
            used, why = library_usage(issue.name, mods, dep_names)
            if used is False:
                yield server_suppressed(self.meta, sf, "fp_guard", f"{issue.name}: {why}", component=issue.name)
                continue
            if used is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{issue.name} {issue.version} уязвим, использование сайтом не определено: {why}",
                        f"{issue.name} {issue.version} is vulnerable, site usage could not be determined: {why}",
                    ),
                )
                continue
            steps, command = _pkg_fix(sf, issue)
            kev_ru = f"; в CISA KEV: {', '.join(issue.kev)}" if issue.kev else ""
            kev_en = f"; in CISA KEV: {', '.join(issue.kev)}" if issue.kev else ""
            yield server_finding(
                self.meta, sf,
                title=tr(
                    f"Библиотека обработки файлов {issue.name} {issue.version}: {len(issue.vulns)} уязвимост(и){kev_ru}",
                    f"File-processing library {issue.name} {issue.version}: {len(issue.vulns)} vulnerability(ies){kev_en}",
                ),
                priority=issue.priority, component=issue.name,
                evidence=[
                    Evidence(kind="command", source="dpkg-query -W / rpm -qa",
                             excerpt=f"{issue.name} {issue.version} ({a.ecosystem})"),
                    Evidence(kind="derived", source=tr("использование сайтом", "site usage"), excerpt=why),
                    Evidence_feed(_vuln_lines(issue)),
                ],
                scenario=tr(
                    "Сайт передаёт загруженные пользователями файлы (картинки, PDF, SVG, XML) библиотеке "
                    "с известной уязвимостью: специально собранный файл даёт выполнение кода или чтение файлов.",
                    "The site passes user-uploaded files (images, PDF, SVG, XML) to a library with a known "
                    "vulnerability: a crafted file can lead to code execution or arbitrary file read.",
                ),
                fix=steps, snippet=command,
                risks=tr(
                    "Обновление в пределах ветки дистрибутива; после него перезапустить PHP-FPM.",
                    "In-branch distribution security update; restart PHP-FPM afterwards.",
                ),
                verify=tr(
                    f"Повторный аудит: {issue.name} ≥ {issue.fixed or 'версии с исправлением'}.",
                    f"Re-run audit: {issue.name} ≥ {issue.fixed or 'fixed version'}.",
                ),
                refs=[x.url for x in issue.vulns[:5]],
            )  # fmt: skip
