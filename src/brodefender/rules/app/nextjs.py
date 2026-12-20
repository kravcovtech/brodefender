"""CODE-12 and WEB-05: Next.js authorisation in middleware only, bypass header through the proxy (plan 5.5).

* CODE-12: App Router; ``middleware.ts`` checks the session for some paths; route handlers and server actions
  under those paths have no session check of their own → P2, P1 when the installed ``next`` has a middleware
  bypass advisory in OSV (the feed decides, no CVE is hard-coded).
* WEB-05 (carried over from stage 4): same advisory, a middleware exists and nginx in front of the app does not
  clear ``x-middleware-subrequest`` → P1 (P0 with KEV).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.app.deps import analyse
from brodefender.rules.app.view import AppView, app_view, finding, not_checked
from brodefender.rules.base import AuditContext, Outcome, Rule, RuleMeta, register
from brodefender.rules.server.facts import finding as server_finding
from brodefender.rules.server.facts import server_facts
from brodefender.rules.server.facts import suppressed as server_suppressed
from brodefender.vulndata import osv

_AUTH_IN_MIDDLEWARE = re.compile(r"cookies|getToken|\bauth\s*\(|session|jwt|verify|withAuth|clerkMiddleware|"
                                 r"authMiddleware|NextResponse\.redirect\([^)]*login", re.I)  # fmt: skip
_SESSION_CHECK = re.compile(r"\b(?:auth|getServerSession|getSession|currentUser|getToken|verifySession|requireAuth|"
                            r"requireUser|requireAdmin|validateRequest|getUser|getCurrentUser|session|jwtVerify|"
                            r"verifyToken|verify|isAuthenticated|checkAuth|authorize|getAuth|cookies)\b")  # fmt: skip
_MATCHER = re.compile(r"matcher\s*:\s*(\[[^\]]*\]|['\"][^'\"]+['\"])", re.S)
_STARTS = re.compile(r"""startsWith\(\s*['"](/[^'"]*)['"]""")
_HANDLER = re.compile(r"(?:^|/)route\.(?:ts|tsx|js|mjs)$")
_BYPASS = (re.compile(r"middleware", re.I), re.compile(r"bypass|authori[sz]", re.I))


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size < 1024 * 1024 else ""
    except OSError:
        return ""


def _app_dir(root: Path) -> Path | None:
    for d in (root / "app", root / "src" / "app"):
        if d.is_dir():
            return d
    return None


def _middleware(root: Path) -> Path | None:
    for base in (root, root / "src"):
        for ext in ("ts", "js", "mjs"):
            p = base / f"middleware.{ext}"
            if p.is_file():
                return p
    return None


def protected_prefixes(text: str) -> tuple[list[str], list[str]]:
    """(protected URL prefixes, excluded first segments of a negative catch-all) from middleware source."""
    prefixes: list[str] = []
    excluded: list[str] = []
    m = _MATCHER.search(text)
    if m:
        for raw in re.findall(r"['\"]([^'\"]+)['\"]", m.group(1)):
            neg = re.match(r"^/\(\(\?!([^)]*)\)\.\*\)$", raw)
            if neg:
                prefixes.append("/")
                excluded += [x.split("/")[0] for x in neg.group(1).split("|") if x]
                continue
            static = re.split(r"[:(\[*]", raw, maxsplit=1)[0].rstrip("/") or "/"
            prefixes.append(static)
    prefixes += [p.rstrip("/") or "/" for p in _STARTS.findall(text)]
    return sorted(set(prefixes)), excluded


def url_of(app: Path, file: Path) -> str:
    parts = [p for p in file.relative_to(app).parent.parts if not (p.startswith("(") and p.endswith(")"))]
    parts = [p for p in parts if not p.startswith("@")]
    return "/" + "/".join(parts)


def _covered(url: str, prefixes: list[str], excluded: list[str]) -> bool:
    first = url.strip("/").split("/", 1)[0]
    for p in prefixes:
        if p == "/":
            if first not in excluded:
                return True
        elif url == p or url.startswith(p + "/"):
            return True
    return False


def bypass_advisories(v: AppView) -> tuple[str | None, list[osv.Vuln], str | None]:
    """(installed next version, OSV records describing a middleware bypass, problem) from the lock files."""
    a = analyse(v)
    for ld in a.locks:
        for d in ld.lock.deps:
            if d.ecosystem == "npm" and d.name == "next" and not d.dev:
                if not a.available:
                    return d.version, [], a.reason
                vs = a.vulns.get(osv.Package("npm", "next", d.version), [])
                return d.version, [x for x in vs if all(r.search(x.summary or "") for r in _BYPASS)], None
    return None, [], tr("next не найден в lock-файлах", "next not found in lock files")


def _kev(v: AppView, vs: list[osv.Vuln]) -> list[str]:
    kev = getattr(v.bundle, "kev", None)
    return sorted({c for x in vs for c in x.cves if kev is not None and kev.get(c)})


@register
class MiddlewareOnlyAuth(Rule):
    meta = RuleMeta(
        id="CODE-12", area=Area.CODE, title="Next.js: авторизация только в middleware", priority=Priority.P2,
        fp_guards=("в route handler или server action есть собственная проверка сессии",
                   "middleware не проверяет сессию или пути защиты не определить статически"),
        sources=("OWASP Web Security",),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        root = Path(ctx.project_path)
        return root.is_dir() and _app_dir(root) is not None and _middleware(root) is not None

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        root = Path(ctx.project_path)
        app, mw = _app_dir(root), _middleware(root)
        assert app is not None and mw is not None  # noqa: S101 — applies() checked
        mw_text = _read(mw)
        if not _AUTH_IN_MIDDLEWARE.search(mw_text):
            return
        prefixes, excluded = protected_prefixes(mw_text)
        if not prefixes:
            yield not_checked(
                self.meta,
                tr(
                    f"{mw.relative_to(root).as_posix()}: защищаемые пути не определить статически",
                    f"{mw.relative_to(root).as_posix()}: protected paths cannot be determined statically",
                ),
            )
            return
        unguarded = []
        for f in sorted(app.rglob("*")):
            if not f.is_file() or f.suffix not in (".ts", ".tsx", ".js", ".mjs", ".jsx"):
                continue
            rel = f.relative_to(root).as_posix()
            text = _read(f)
            is_action = bool(re.match(r"""^\s*['"]use server['"]""", text))
            if not (_HANDLER.search(rel) or is_action):
                continue
            url = url_of(app, f)
            if _covered(url, prefixes, excluded) and not _SESSION_CHECK.search(text):
                unguarded.append((rel, url, "server action" if is_action else "route handler"))
        if not unguarded:
            return
        v = app_view(ctx)
        lv = v if v.local else AppView("local", str(root), None, bundle=v.bundle)
        version, bypass, problem = bypass_advisories(v)
        prio = Priority.P1 if bypass else Priority.P2
        mw_rel = mw.relative_to(root).as_posix()
        ev = [
            Evidence(
                kind="file",
                source=mw_rel,
                excerpt=tr(
                    "защищает: "
                    + ", ".join(prefixes[:8])
                    + (f" (кроме {', '.join(excluded[:8])})" if excluded else ""),
                    "protects: "
                    + ", ".join(prefixes[:8])
                    + (f" (excluding {', '.join(excluded[:8])})" if excluded else ""),
                ),
            ),
            Evidence(
                kind="file",
                source="app/",
                excerpt="\n".join(
                    tr(
                        f"{k}: {r} → {u} — без проверки сессии",
                        f"{k}: {r} → {u} — no session check",
                    )
                    for r, u, k in unguarded[:10]
                ),
            ),
        ]
        if bypass:
            ev.append(
                Evidence(
                    kind="feed",
                    source="OSV",
                    excerpt=f"next {version}: " + "; ".join(f"{x.id} {x.summary[:100]}" for x in bypass[:3]),
                )
            )
        yield finding(
            self.meta, lv,
            title=tr(
                f"Next.js: {len(unguarded)} обработчиков защищены только middleware"
                + (f"; next {version} уязвим к обходу middleware" if bypass else ""),
                f"Next.js: {len(unguarded)} handler(s) protected only by middleware"
                + (f"; next {version} is vulnerable to middleware bypass" if bypass else ""),
            ),
            priority=prio, path=mw_rel, component="nextjs-middleware",
            evidence=ev,
            scenario=tr(
                "Если middleware не сработает (обход заголовком, ошибка в matcher, вызов server action напрямую), "
                "обработчик выполнит действие без проверки, кто его вызвал.",
                "If middleware is bypassed (header bypass, matcher misconfiguration, direct server action call), "
                "the handler executes without verifying the caller's session or permissions.",
            ),
            fix=[
                tr(
                    "В каждом route handler и server action проверять сессию и права сами (auth()/getServerSession) — "
                    "middleware оставить как первую линию.",
                    "Verify session and permissions directly inside every route handler and server action "
                    "(auth()/getServerSession) — keep middleware as defense in depth only.",
                ),
                *(
                    [
                        tr(
                            "Обновить next до версии без обхода middleware.",
                            "Update next to a version that fixes middleware bypass.",
                        )
                    ]
                    if bypass
                    else []
                ),
            ],
            risks=tr(
                "Слишком строгая проверка в обработчике закроет и легитимные запросы — проверьте сценарии входа на staging; откат — git revert.",
                "Overly strict checks in handlers may block legitimate requests — test login flows on staging; rollback — git revert.",
            ),
            verify=tr(
                "Повторный аудит: у обработчиков под защищёнными путями есть собственная проверка сессии.",
                "Re-run audit: handlers under protected paths perform their own session checks.",
            ),
            refs=[f"https://osv.dev/vulnerability/{x.id}" for x in bypass[:3]] or list(self.meta.sources),
        )  # fmt: skip
        if problem and not bypass and version:
            yield not_checked(
                self.meta,
                tr(
                    f"next {version}: уязвимость обхода middleware не проверена ({problem})",
                    f"next {version}: middleware bypass advisory check skipped ({problem})",
                ),
            )


def _clears_header(directives) -> bool:
    for d in directives:
        if d.name == "proxy_set_header" and d.args[:1] and d.args[0].lower() == "x-middleware-subrequest":
            return True
        if d.block and _clears_header(d.block):
            return True
    return False


@register
class NextMiddlewareBypass(Rule):
    meta = RuleMeta(
        id="WEB-05", area=Area.WEB, title="Прокси пропускает заголовок обхода middleware Next.js", priority=Priority.P1,
        fp_guards=("версия next без записи об обходе middleware в фиде",
                   "nginx перед приложением очищает x-middleware-subrequest", "в приложении нет middleware"),
        sources=("OWASP Web Security",), needs=frozenset({"server"}),
    )  # fmt: skip

    def applies(self, ctx: AuditContext) -> bool:
        root = Path(ctx.project_path)
        return (root.is_dir() and _middleware(root) is not None) or bool(
            [s for s in ctx.facts.get("server_stack") or [] if getattr(s, "name", "") == "nextjs"])  # fmt: skip

    def evaluate(self, ctx: AuditContext) -> Iterable[Outcome]:
        sf = server_facts(ctx)
        if sf is None:
            return
        v = app_view(ctx)
        version, bypass, problem = bypass_advisories(v)
        if version is None or problem:
            yield not_checked(self.meta, tr(f"версия next: {problem}", f"next version: {problem}"))
            return
        if not bypass:
            return
        if sf.nginx is None:
            yield not_checked(
                self.meta,
                tr(
                    "конфигурация nginx не прочитана — очищается ли заголовок, не проверено",
                    "nginx configuration was not read — header stripping was not verified",
                ),
            )
            return
        proxies = [s for s in sf.nginx.servers() if _has_proxy(s.block or [])]
        if not proxies:
            yield not_checked(
                self.meta,
                tr(
                    "в nginx нет proxy_pass к приложению — прокси перед Next.js не найден",
                    "no proxy_pass to the app in nginx — proxy in front of Next.js not found",
                ),
            )
            return
        if all(_clears_header(s.block or []) for s in proxies):
            yield server_suppressed(
                self.meta,
                sf,
                "fp_guard",
                tr("nginx очищает x-middleware-subrequest", "nginx strips x-middleware-subrequest"),
                component="next",
            )
            return
        kev = _kev(v, bypass)
        yield server_finding(
            self.meta, sf,
            title=tr(
                f"Next.js {version} уязвим к обходу middleware, nginx пропускает x-middleware-subrequest"
                + ("; уже эксплуатируется (CISA KEV)" if kev else ""),
                f"Next.js {version} is vulnerable to middleware bypass and nginx forwards x-middleware-subrequest"
                + ("; actively exploited (CISA KEV)" if kev else ""),
            ),
            priority=Priority.P0 if kev else Priority.P1, component="next",
            evidence=[
                Evidence(kind="feed", source="OSV, CISA KEV",
                         excerpt="; ".join(f"{x.id} {x.summary[:120]}" for x in bypass[:3])),
                Evidence(
                    kind="config",
                    source="nginx -T",
                    excerpt=tr(
                        f'{len(proxies)} server с proxy_pass без proxy_set_header x-middleware-subrequest ""',
                        f'{len(proxies)} server block(s) with proxy_pass missing proxy_set_header x-middleware-subrequest ""',
                    ),
                ),
            ],
            scenario=tr(
                "Запрос с заголовком x-middleware-subrequest пропускает middleware целиком: защищённые им "
                "страницы и API открываются без входа.",
                "A request carrying the x-middleware-subrequest header bypasses middleware completely, "
                "exposing protected pages and APIs without authentication.",
            ),
            fix=[
                tr(
                    "Обновить next до исправленной версии (см. advisory).",
                    "Update next to a patched version (see advisory).",
                ),
                tr(
                    "До обновления — в nginx перед приложением очищать заголовок.",
                    "Until updated, strip the header in nginx in front of the application.",
                ),
            ],
            snippet='proxy_set_header x-middleware-subrequest "";',
            risks=tr(
                "Очистка заголовка в nginx безопасна для сайта (Next.js использует его только внутри); обновление next проверьте на staging. Откат — убрать строку proxy_set_header и перезагрузить nginx.",
                "Stripping the header in nginx is safe for the site (Next.js only uses it internally); test the next upgrade on staging. Rollback — remove the proxy_set_header line and reload nginx.",
            ),
            verify=tr(
                "Повторный аудит: next обновлён или nginx очищает заголовок.",
                "Re-run audit: next is updated or nginx strips the header.",
            ),
            refs=[f"https://osv.dev/vulnerability/{x.id}" for x in bypass[:3]],
        )  # fmt: skip


def _has_proxy(directives) -> bool:
    return any(d.name == "proxy_pass" or (d.block and _has_proxy(d.block)) for d in directives)


__all__ = ["MiddlewareOnlyAuth", "NextMiddlewareBypass", "protected_prefixes", "url_of"]
