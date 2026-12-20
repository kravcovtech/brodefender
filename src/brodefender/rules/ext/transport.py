"""EXT-08…EXT-14: CORS, session cookies, HTTPS/HSTS, certificate, legacy TLS, CDN bypass, default_server.

Plan task 6.3, catalog section 9. All requests are ordinary GETs; ``Origin`` and ``Host`` headers are the
only things varied. TLS checks are handshakes without application data (:mod:`brodefender.web.tls`).
"""

from __future__ import annotations

import re
import ssl
from collections.abc import Iterable

from brodefender.i18n import tr
from brodefender.models import Area, Evidence, Priority
from brodefender.rules.base import AuditContext, Outcome, RuleMeta, register
from brodefender.rules.ext.common import HTTP, ExtRule, finding, http_ev, not_checked, suppressed
from brodefender.rules.server.facts import server_facts
from brodefender.web.client import Resp
from brodefender.web.site import External, Site, _digest
from brodefender.web.tls import CertResult as CertResult  # re-export for tests

PROBE_ORIGIN = "https://guard-probe.invalid"
LOGIN_PATHS = ("/login", "/wp-login.php", "/bitrix/admin/", "/admin/login/", "/user/login")
SESSION = re.compile(r"^(?:PHPSESSID|laravel_session|[a-z][a-z0-9]*_session|sessionid|connect\.sid|JSESSIONID|"
                     r"ASP\.NET_SessionId|BITRIX_SM_UIDH|BITRIX_SM_UIDL|(?:__Secure-)?next-auth\.session-token|"
                     r"(?:__Secure-)?authjs\.session-token|session)$", re.I)  # fmt: skip
COOKIE_AUTH = re.compile(r"^(?:wordpress_test_cookie|wordpress_logged_in_\w+|wordpress_sec_\w+)$")
_PASSWORD = re.compile(r"<input[^>]+type=[\"']?password", re.I)


def cookies(r: Resp) -> list[tuple[str, dict[str, str]]]:
    """(name, attributes in lower case) of every Set-Cookie of the response."""
    out = []
    for raw in r.header_all("set-cookie"):
        name, _, rest = raw.partition("=")
        attrs = {}
        for part in rest.split(";")[1:]:
            k, _, v = part.strip().partition("=")
            attrs[k.lower()] = v
        out.append((name.strip(), attrs))
    return out


def auth_pages(site: Site) -> list[tuple[str, Resp]]:
    """Home and login pages that really answered (not the soft-404 page)."""
    pages = [("/", site.home)]
    for p in LOGIN_PATHS:
        r = site.get(p)
        if r.status == 200 and not site.soft404(r, p):
            pages.append((p, r))
    return pages


def session_cookies(site: Site) -> list[tuple[str, str, dict[str, str]]]:
    seen = []
    for path, r in auth_pages(site):
        for name, attrs in cookies(r):
            if SESSION.match(name) and (name, path) not in [(n, p) for n, p, _a in seen]:
                seen.append((name, path, attrs))
    return seen


def has_auth(site: Site) -> tuple[bool, str]:
    """Does the site have logins? Session cookie, cookie-auth CMS, or a password form."""
    if s := session_cookies(site):
        return True, tr(f"сессионная cookie {s[0][0]} ({s[0][1]})", f"session cookie {s[0][0]} ({s[0][1]})")
    for path, r in auth_pages(site):
        if any(COOKIE_AUTH.match(n) for n, _a in cookies(r)):
            return True, tr(f"cookie входа CMS ({path})", f"CMS login cookie ({path})")
        if _PASSWORD.search(r.text[:65536]):
            return True, tr(f"форма входа {path}", f"login form at {path}")
    return False, ""


# ------------------------------------------------------------------ EXT-08 CORS


@register
class CorsWithCredentials(ExtRule):
    meta = RuleMeta(
        id="EXT-08", area=Area.EXT, title="CORS с учётными данными для любого Origin", priority=Priority.P1,
        fp_guards=("сайт не использует cookie-аутентификацию (нет сессионной cookie и входа)",
                   "Origin не отражается или нет Access-Control-Allow-Credentials: true"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.probe_sites():
            hits = []
            for path in ("/", "/api/", "/wp-json/"):
                for origin in (PROBE_ORIGIN, "null"):
                    r = site.get(path, {"Origin": origin})
                    acao = (r.header("access-control-allow-origin") or "").strip()
                    if acao == origin and (r.header("access-control-allow-credentials") or "").lower() == "true":
                        hits.append((path, origin, r))
                        break
            if not hits:
                continue
            auth, why = has_auth(site)
            path, origin, r = hits[0]
            if not auth:
                yield suppressed(
                    self.meta, site, r.url, "fp_guard",
                    tr(
                        "Origin отражается, но входа и сессионной cookie на сайте нет",
                        "Origin is reflected, but the site has no login or session cookies",
                    ),
                )  # fmt: skip
                continue
            yield finding(
                self.meta, site,
                title=tr(
                    "Сайт разрешает чтение ответов с cookie пользователя любому чужому сайту (CORS)",
                    "Site allows any third-party origin to read credentialed responses (CORS)",
                ),
                url=r.url,
                evidence=[http_ev(r, f"Origin: {origin} → Access-Control-Allow-Origin: {origin}, "
                                     f"Access-Control-Allow-Credentials: true"),
                          Evidence(kind="derived", source=tr("внешняя проверка", "external probe"),
                                   excerpt=tr(f"вход на сайте: {why}", f"site authentication: {why}"))],
                scenario=tr(
                    "Пользователь сайта заходит на страницу злоумышленника, та делает запрос к сайту с его "
                    "cookie и читает ответ: личные данные, токены, CSRF-токены — захват аккаунта.",
                    "A signed-in user visits an attacker's page, which sends authenticated requests with the user's "
                    "cookies and reads sensitive responses, tokens, or CSRF tokens — leading to account takeover.",
                ),
                fix=[
                    tr(
                        "Отдавайте Access-Control-Allow-Origin только для списка своих доменов, а не эхом из запроса.",
                        "Return Access-Control-Allow-Origin only for an explicit allowlist of trusted origins instead "
                        "of echoing the request Origin.",
                    ),
                    tr(
                        "Не отправляйте Access-Control-Allow-Credentials: true для `null` и неизвестных Origin.",
                        "Do not send Access-Control-Allow-Credentials: true for `null` or unknown origins.",
                    ),
                ],
                snippet='map $http_origin $cors_origin {\n    default "";\n    "https://app.example.com" $http_origin;\n}\n'
                        "add_header Access-Control-Allow-Origin $cors_origin always;",
                risks=tr(
                    "Фронтенды на других доменах перестанут получать ответы, если их нет в списке — добавьте все свои.",
                    "Frontends hosted on other domains will lose access unless explicitly allowlisted — add all legitimate origins.",
                ),
                verify=tr(
                    f"`curl -sI -H 'Origin: {PROBE_ORIGIN}' {r.url} | grep -i access-control` — Origin не отражается.",
                    f"`curl -sI -H 'Origin: {PROBE_ORIGIN}' {r.url} | grep -i access-control` — Origin is not reflected.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-09 session cookies


@register
class SessionCookieFlags(ExtRule):
    meta = RuleMeta(
        id="EXT-09", area=Area.EXT, title="Сессионная cookie без Secure/HttpOnly", priority=Priority.P2,
        fp_guards=("несессионные cookie (аналитика, XSRF-TOKEN, настройки) — «никогда не входят»",
                   "Secure не требуется на сайте без HTTPS (это EXT-10)"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.sites:
            bad = []
            for name, path, attrs in session_cookies(site):
                miss = [f for f, key in (("HttpOnly", "httponly"), ("Secure", "secure"))
                        if key not in attrs and (key != "secure" or site.scheme == "https")]  # fmt: skip
                if miss:
                    bad.append((name, path, miss))
            if not bad:
                continue
            name, path, miss = bad[0]
            yield finding(
                self.meta, site,
                title=tr(
                    f"Сессионная cookie {name} без флага {' и '.join(miss)}",
                    f"Session cookie {name} is missing the {' and '.join(miss)} {'flag' if len(miss) == 1 else 'flags'}",
                ),
                url=site.url(path),
                component=name,
                evidence=[
                    Evidence(
                        kind="http", source=f"GET {site.url(p)}",
                        excerpt=tr(f"Set-Cookie: {n}=… без {', '.join(m)}", f"Set-Cookie: {n}=… missing {', '.join(m)}"),
                    )
                    for n, p, m in bad[:5]
                ],
                scenario=tr(
                    "Без HttpOnly сессию крадёт любой XSS на сайте; без Secure cookie уходит по HTTP при первом "
                    "же незащищённом запросе (открытый Wi-Fi) — захват сессии.",
                    "Without HttpOnly, any XSS can steal the session cookie; without Secure, the cookie is sent in "
                    "cleartext on the first plain HTTP request (e.g., on public Wi-Fi) — enabling session hijacking.",
                ),
                fix=[tr(
                    "Включите флаги в настройках сессии фреймворка: PHP `session.cookie_httponly=1`, "
                    "`session.cookie_secure=1`; Laravel `SESSION_SECURE_COOKIE=true` и `http_only` в config/session.php; "
                    "Django `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_HTTPONLY = True`.",
                    "Enable both flags in framework session settings: PHP `session.cookie_httponly=1`, "
                    "`session.cookie_secure=1`; Laravel `SESSION_SECURE_COOKIE=true` and `http_only` in config/session.php; "
                    "Django `SESSION_COOKIE_SECURE = True`, `SESSION_COOKIE_HTTPONLY = True`.",
                )],
                snippet="php_admin_value[session.cookie_httponly] = 1\nphp_admin_value[session.cookie_secure] = 1",
                risks=tr(
                    "Secure на сайте, который ещё работает по HTTP, сломает вход — сначала переведите сайт на HTTPS.",
                    "Enabling Secure on a site still accessed over plain HTTP will break logins — migrate to HTTPS first.",
                ),
                verify=tr(
                    f"`curl -sI {site.url(path)} | grep -i set-cookie` — у {name} есть HttpOnly и Secure.",
                    f"`curl -sI {site.url(path)} | grep -i set-cookie` — {name} includes HttpOnly and Secure.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-10 HTTPS, HSTS


@register
class HttpsAndHsts(ExtRule):
    meta = RuleMeta(
        id="EXT-10", area=Area.EXT, title="Нет HTTPS или нет HSTS на сайте с авторизацией", priority=Priority.P1,
        fp_guards=("HTTP-порт закрыт или перенаправляет на HTTPS",
                   "HSTS требуется только на сайте с входом (сессия, форма пароля, CMS)"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.sites:
            http = site.client.get(f"http://{site.domain}/")
            if site.scheme == "http":
                yield finding(
                    self.meta, site,
                    title=tr(f"Сайт {site.domain} работает без HTTPS", f"Site {site.domain} is served without HTTPS"),
                    url=site.base + "/",
                    evidence=[http_ev(
                        http,
                        tr("HTTPS (443) не отвечает, сайт отдаётся по HTTP", "HTTPS (443) is not responding; site is served over plain HTTP"),
                    )],
                    scenario=tr(
                        "Пароли, cookie и данные форм идут открытым текстом: их читает и подменяет любой на "
                        "пути (Wi-Fi, провайдер); подмена страниц — внедрение вредоносного кода.",
                        "Passwords, cookies, and form data travel in cleartext and can be read or tampered with "
                        "by any on-path attacker (public Wi-Fi, ISP), enabling malicious script injection.",
                    ),
                    fix=[
                        tr(
                            "Выпустите сертификат (certbot / acme.sh, Let's Encrypt) и включите HTTPS.",
                            "Issue a TLS certificate (certbot / acme.sh, Let's Encrypt) and enable HTTPS.",
                        ),
                        tr("Перенаправьте HTTP на HTTPS (301).", "Redirect HTTP to HTTPS (301)."),
                    ],
                    snippet="server {\n    listen 80;\n    server_name " + site.domain + ";\n    return 301 https://$host$request_uri;\n}",
                    risks=tr(
                        "Проверьте, что ресурсы страниц грузятся по https (смешанный контент).",
                        "Verify page assets load over HTTPS to avoid mixed-content issues.",
                    ),
                    verify=tr(
                        f"`curl -sI http://{site.domain}/` → 301 на https://; `curl -sI https://{site.domain}/` → 200.",
                        f"`curl -sI http://{site.domain}/` → 301 to https://; `curl -sI https://{site.domain}/` → 200.",
                    ),
                )  # fmt: skip
                continue
            if http.status == 200 and not (http.redirect or "").startswith("https://"):
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"HTTP-версия {site.domain} не перенаправляет на HTTPS",
                        f"HTTP version of {site.domain} does not redirect to HTTPS",
                    ),
                    url=f"http://{site.domain}/",
                    evidence=[http_ev(
                        http,
                        tr("ответ 200 по HTTP без перенаправления на https://", "HTTP 200 response without redirecting to https://"),
                    )],
                    scenario=tr(
                        "Пользователь, набравший адрес без https, работает по открытому каналу: cookie и "
                        "пароли перехватываются, страницы подменяются.",
                        "Users typing the address without https:// browse over cleartext, allowing cookies and "
                        "passwords to be intercepted and pages tampered with.",
                    ),
                    fix=[tr(
                        "Добавьте 301-перенаправление с HTTP на HTTPS для всех путей.",
                        "Add a 301 redirect from HTTP to HTTPS for all paths.",
                    )],
                    snippet="server {\n    listen 80;\n    server_name " + site.domain + ";\n    return 301 https://$host$request_uri;\n}",
                    risks=tr(
                        "Нет, если HTTPS уже работает для всех страниц.",
                        "None, provided HTTPS already works for all pages.",
                    ),
                    verify=f"`curl -sI http://{site.domain}/` → 301 Location: https://{site.domain}/.",
                )  # fmt: skip
                continue
            if site.home.header("strict-transport-security"):
                continue
            auth, why = has_auth(site)
            if not auth:
                continue
            yield finding(
                self.meta, site,
                title=tr(f"Нет HSTS на сайте с входом ({site.domain})", f"Missing HSTS header on authenticated site ({site.domain})"),
                url=site.base + "/",
                priority=Priority.P2,
                evidence=[http_ev(site.home, tr("нет заголовка Strict-Transport-Security", "missing Strict-Transport-Security header")),
                          Evidence(kind="derived", source=tr("внешняя проверка", "external probe"),
                                   excerpt=tr(f"вход на сайте: {why}", f"site authentication: {why}"))],
                scenario=tr(
                    "Первый запрос по http:// (ссылка, закладка) перехватывается на пути до перенаправления — "
                    "подмена на поддельную страницу входа (SSL stripping).",
                    "An initial http:// request (from a link or bookmark) can be intercepted before the redirect "
                    "and replaced with a spoofed login page (SSL stripping).",
                ),
                fix=[tr(
                    "Добавьте заголовок HSTS на HTTPS-сервер (начните с небольшого max-age, затем год).",
                    "Add the Strict-Transport-Security header on the HTTPS server (start with a short max-age, then increase to one year).",
                )],
                snippet='add_header Strict-Transport-Security "max-age=31536000" always;',
                risks=tr(
                    "После включения браузеры не откроют сайт по HTTP весь max-age — убедитесь, что HTTPS работает "
                    "на всех поддоменах, если добавляете includeSubDomains.",
                    "Browsers will refuse plain HTTP for the entire max-age duration — ensure HTTPS works on all "
                    "subdomains before adding includeSubDomains.",
                ),
                verify=tr(
                    f"`curl -sI https://{site.domain}/ | grep -i strict-transport` — заголовок есть.",
                    f"`curl -sI https://{site.domain}/ | grep -i strict-transport` — header is present.",
                ),
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-11 certificate

ACME_ISSUERS = re.compile(r"Let's Encrypt|ZeroSSL|Buypass|Google Trust Services|SSL\.com", re.I)
RENEWAL = re.compile(r"certbot|acme\.sh|\blego\b|dehydrated|getssl|acme-client|caddy|traefik|uacme|cert-manager", re.I)
MIN_DAYS = 14


def renewal_signs(ctx: AuditContext) -> tuple[bool | None, str]:
    """(True/False, where) when the server was read; None when it was not."""
    sf = server_facts(ctx)
    if sf is None:
        return None, ""
    for name in ("timers", "cron", "cron_scripts", "user_crontabs", "procs"):
        for line in sf.text(name).splitlines():
            if RENEWAL.search(line):
                return True, f"{name}: {line.strip()[:120]}"
    return False, tr("таймеров и cron с certbot/acme.sh не найдено", "no certbot/acme.sh timers or cron jobs found")


@register
class Certificate(ExtRule):
    meta = RuleMeta(
        id="EXT-11", area=Area.EXT, title="Сертификат", priority=Priority.P1,
        fp_guards=("срок больше 14 дней — «никогда не входят»",
                   "истекает меньше чем через 14 дней, но на сервере настроено автопродление",
                   "ошибки цепочки, кроме «истёк» и «не совпадает имя», — «Охват», не находка"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        for site in ext.sites:
            if site.scheme != "https":
                continue
            c = ext.tls_api.certificate(ext.client, site.domain, cafile=ext.cafile)
            url = site.base + "/"
            ev = Evidence(
                kind="http", source=f"TLS {site.domain}:443",
                excerpt=c.message or (
                    tr(f"действует до {c.not_after:%Y-%m-%d}, издатель {c.issuer}",
                       f"valid until {c.not_after:%Y-%m-%d}, issuer {c.issuer}")
                    if c.not_after else ""
                ),
            )  # fmt: skip
            common = dict(
                fix=[
                    tr(
                        "Перевыпустите сертификат на все имена сайта (certbot / acme.sh) и перезагрузите nginx.",
                        "Reissue the certificate for all site hostnames (certbot / acme.sh) and reload nginx.",
                    ),
                    tr(
                        "Включите автопродление (systemd-таймер certbot или cron acme.sh) и проверьте его "
                        "пробным запуском.",
                        "Enable automatic renewal (certbot systemd timer or acme.sh cron) and verify it with a dry run.",
                    ),
                ],
                snippet="certbot renew --dry-run", risks=tr("Нет.", "None."),
                verify=f"`echo | openssl s_client -connect {site.domain}:443 -servername {site.domain} 2>/dev/null "
                       "| openssl x509 -noout -enddate -subject`",
            )  # fmt: skip
            if c.error:
                yield not_checked(
                    self.meta,
                    tr(f"{site.domain}: TLS не проверен — {c.error}", f"{site.domain}: TLS not checked — {c.error}"),
                )
            elif c.verify_code == 10:
                yield finding(
                    self.meta, site,
                    title=tr(f"Сертификат {site.domain} истёк", f"TLS certificate for {site.domain} has expired"),
                    url=url, priority=Priority.P0, evidence=[ev],
                    scenario=tr(
                        "Браузеры показывают ошибку вместо сайта; пользователи, привыкшие пропускать предупреждение, "
                        "не заметят подмену сертификата злоумышленником.",
                        "Browsers display a security error instead of the site; users trained to click past warnings "
                        "will not notice a real man-in-the-middle certificate swap.",
                    ),
                    **common,
                )  # fmt: skip
            elif c.verify_code == 62:
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"Сертификат не выдан на имя {site.domain}",
                        f"TLS certificate is not issued for {site.domain}",
                    ),
                    url=url, evidence=[ev],
                    scenario=tr(
                        "Браузеры показывают ошибку; пользователи учатся пропускать предупреждения — и пропустят подмену.",
                        "Browsers show a hostname mismatch error; users learn to bypass warnings and will miss a real spoof.",
                    ),
                    **common,
                )  # fmt: skip
            elif not c.verified:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{site.domain}: сертификат не прошёл проверку ({c.message}) — цепочку и доверие проверьте вручную",
                        f"{site.domain}: certificate verification failed ({c.message}) — inspect chain and trust manually",
                    ),
                )  # fmt: skip
            elif c.days_left is not None and c.days_left < MIN_DAYS:
                renew, where = renewal_signs(ctx)
                if renew:
                    yield suppressed(
                        self.meta,
                        site,
                        url,
                        "fp_guard",
                        tr(f"автопродление настроено ({where})", f"auto-renewal configured ({where})"),
                    )
                    continue
                if renew is None and not ACME_ISSUERS.search(c.issuer):
                    yield not_checked(
                        self.meta,
                        tr(
                            f"{site.domain}: сертификат истекает через {c.days_left} дн.; автопродление не проверено — сервер не прочитан",
                            f"{site.domain}: certificate expires in {c.days_left} days; auto-renewal not checked — server was not scanned",
                        ),
                    )  # fmt: skip
                    continue
                why = (
                    where
                    if renew is False
                    else tr(
                        "сертификат ACME продлевается за 30 дней — продление не сработало",
                        "ACME certificates normally renew 30 days before expiry — renewal failed",
                    )
                )
                yield finding(
                    self.meta, site,
                    title=tr(
                        f"Сертификат {site.domain} истекает через {c.days_left} дн., автопродления нет",
                        f"Certificate for {site.domain} expires in {c.days_left} days with no auto-renewal",
                    ),
                    url=url,
                    evidence=[ev, Evidence(kind="derived", source=tr("сервер", "server") if renew is False else tr("издатель", "issuer"),
                                           excerpt=why)],
                    scenario=tr(
                        "Через несколько дней сайт перестанет открываться без ошибки.",
                        "In a few days the site will stop opening without browser security errors.",
                    ),
                    **common,
                )  # fmt: skip


# ------------------------------------------------------------------ EXT-12 legacy TLS


@register
class LegacyTls(ExtRule):
    meta = RuleMeta(
        id="EXT-12", area=Area.EXT, title="Устаревшие протоколы TLS", priority=Priority.P2,
        fp_guards=("TLS 1.1 и шифры TLS 1.2 — «никогда не входят»",
                   "SSLv3 не проверяется: современные библиотеки TLS не умеют его согласовывать — «Охват»"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        seen_ips: set[tuple[str, ...]] = set()
        for site in ext.sites:
            if site.scheme != "https":
                continue
            key = tuple(sorted(ext.resolver(site.domain))) or (site.domain,)
            if key in seen_ips and key != (site.domain,):
                continue  # same address, same TLS configuration
            seen_ips.add(key)
            res = ext.tls_api.accepts(ext.client, site.domain, ssl.TLSVersion.TLSv1)
            if res.accepted is None:
                yield not_checked(
                    self.meta,
                    tr(
                        f"{site.domain}: TLS 1.0 не проверен — {res.note}",
                        f"{site.domain}: TLS 1.0 not checked — {res.note}",
                    ),
                )
                continue
            if not res.accepted:
                continue
            yield finding(
                self.meta, site,
                title=tr(f"{site.domain} принимает TLS 1.0", f"{site.domain} accepts legacy TLS 1.0"),
                url=site.base + "/",
                evidence=[Evidence(kind="http", source=f"TLS 1.0 handshake {site.domain}:443", excerpt=res.note)],
                scenario=tr(
                    "Сервер соглашается на протокол с известными атаками на шифрование (BEAST, понижение "
                    "версии); требования PCI DSS и браузеров его запрещают.",
                    "The server negotiates a deprecated protocol with known cryptographic weaknesses (BEAST, "
                    "downgrade attacks), prohibited by PCI DSS and modern browsers.",
                ),
                fix=[tr(
                    "Оставьте в nginx только TLS 1.2 и 1.3 и перезагрузите nginx.",
                    "Allow only TLS 1.2 and 1.3 in nginx and reload nginx.",
                )],
                snippet="ssl_protocols TLSv1.2 TLSv1.3;",
                risks=tr(
                    "Очень старые клиенты (Android 4.3, Windows XP) перестанут открывать сайт.",
                    "Very old clients (Android 4.3, Windows XP) will no longer be able to connect.",
                ),
                verify=f"`openssl s_client -connect {site.domain}:443 -tls1 </dev/null` → handshake failure.",
            )  # fmt: skip


# ------------------------------------------------------------------ EXT-13 origin behind CDN, EXT-14 default_server

CDN_HEADERS = (("cf-ray", None, "Cloudflare"), ("x-amz-cf-id", None, "CloudFront"), ("x-sucuri-id", None, "Sucuri"),
               ("x-iinfo", None, "Imperva"), ("x-akamai-transformed", None, "Akamai"),
               ("server", re.compile(r"cloudflare|ddos-guard|qrator|ngenix|stormwall|cdnvideo|gcore|sucuri|akamai", re.I), None),
               ("x-served-by", re.compile(r"cache-", re.I), "Fastly"))  # fmt: skip
APP_PORTS = (3000, 3001, 4000, 5000, 5173, 8000, 8080, 8081, 8888)
_GENERIC = re.compile(
    r"welcome to nginx|apache2? (?:ubuntu|debian)? ?default page|test page|it works|^$|403 forbidden|404 not found",
    re.I,
)


def cdn_of(r: Resp) -> str | None:
    for header, pattern, name in CDN_HEADERS:
        v = r.header(header)
        if v and (pattern is None or pattern.search(v)):
            return name or v.split("/")[0]
    return None


def same_site(home: Resp, r: Resp) -> bool:
    """``r`` is the same site as ``home``: same non-generic title, or the same body."""
    if r.status != home.status or r.status != 200:
        return False
    if home.title and not _GENERIC.search(home.title) and r.title == home.title:
        return True
    return bool(home.body) and _digest(home.body, "") == _digest(r.body, "")


def _app_ports(ctx: AuditContext) -> list[int]:
    sf = server_facts(ctx)
    if sf is None:
        return []
    return sorted({x.port for x in sf.public_listeners() if x.port in APP_PORTS})


@register
class OriginBypassesCdn(ExtRule):
    meta = RuleMeta(
        id="EXT-13", area=Area.EXT, title="Origin доступен в обход CDN или WAF", priority=Priority.P1,
        fp_guards=("CDN нет (домен резолвится на IP сервера или нет заголовков CDN)",
                   "прямой IP не отвечает этим сайтом (firewall пропускает только CDN)"),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        ip = ext.server_ip
        if not ip:
            if ext.sites:
                yield not_checked(
                    self.meta,
                    tr(
                        "IP сервера неизвестен — обход CDN не проверен", "server IP is unknown — CDN bypass not checked"
                    ),
                )
            return
        for site in ext.probe_sites():
            cdn = cdn_of(site.home)
            if not cdn or ip in ext.resolver(site.domain):
                continue
            hits = []
            for scheme, port in ((site.scheme, 443 if site.scheme == "https" else 80),
                                 *(("http", p) for p in _app_ports(ctx))):  # fmt: skip
                r = ext.client.get(f"{scheme}://{ip}:{port}/", host=site.domain)
                if same_site(site.home, r):
                    hits.append((port, r, None))
                elif port in APP_PORTS:
                    for name, path, marker in (("Vite dev server", "/@vite/client", r"createHotContext|import\.meta\.hot"),
                                               ("Next.js dev server", "/_next/static/development/_buildManifest.js",
                                                r"self\.__BUILD_MANIFEST\s*=")):  # fmt: skip
                        d = ext.client.get(f"http://{ip}:{port}{path}", host=site.domain)
                        if d.status == 200 and re.search(marker, d.text[:65536]):
                            hits.append((port, d, name))
                            break
            if not hits:
                continue
            dev = next((n for _p, _r, n in hits if n), None)
            port, r, _n = hits[0]
            dev_port = next(p for p, _r, n in hits if n) if dev else None
            yield finding(
                self.meta, site,
                title=tr(
                    f"Сайт {site.domain} открывается напрямую по IP сервера в обход {cdn}",
                    f"Site {site.domain} is directly reachable by server IP, bypassing {cdn}",
                ) + (tr(f" ({dev} на порту {dev_port})", f" ({dev} on port {dev_port})") if dev else ""),
                url=r.url, priority=Priority.P0 if dev else None,
                evidence=[
                    http_ev(site.home, tr(f"ответ через {cdn}", f"response via {cdn}")),
                    *(
                        http_ev(
                            x,
                            tr(
                                f"прямой запрос на {ip}:{p} с Host: {site.domain} — тот же сайт",
                                f"direct request to {ip}:{p} with Host: {site.domain} — same site",
                            ) + (f", {n}" if n else ""),
                        )
                        for p, x, n in hits[:4]
                    ),
                ],
                scenario=tr(
                    f"Атакующий обращается к серверу напрямую и обходит защиту {cdn}: WAF, ограничение "
                    "запросов, защиту от DDoS; реальный IP раскрыт.",
                    f"An attacker connects directly to the origin server and bypasses {cdn} protections (WAF, "
                    "rate limiting, DDoS mitigation); the real origin IP is exposed.",
                ),
                fix=[
                    tr(
                        f"Разрешите входящие на 80/443 только с адресов {cdn} (их список публикует провайдер), "
                        "остальное закройте firewall.",
                        f"Allow inbound traffic to ports 80/443 only from {cdn} IP ranges (published by the provider) "
                        "and block everything else in the firewall.",
                    ),
                    tr(
                        "Порты приложения (3000, 8080…) слушайте только на 127.0.0.1 за nginx; dev-сервер в проде не запускайте.",
                        "Bind application ports (3000, 8080…) to 127.0.0.1 behind nginx only; never run a dev server in production.",
                    ),
                ],
                risks=tr(
                    "Обновляйте список адресов CDN: при его смене сайт станет недоступен.",
                    "Keep the CDN IP allowlist up to date or the site may become unreachable when ranges change.",
                ),
                verify=tr(
                    f"`curl -sk -m 5 -H 'Host: {site.domain}' https://{ip}/` с внешней машины — нет ответа.",
                    f"`curl -sk -m 5 -H 'Host: {site.domain}' https://{ip}/` from an external host — no response.",
                ),
            )  # fmt: skip


@register
class DefaultServer(ExtRule):
    meta = RuleMeta(
        id="EXT-14", area=Area.EXT, title="Неверный default_server", priority=Priority.P2,
        fp_guards=("запрос по IP и с чужим Host получает 444/404/заглушку, а не сайт клиента",),
        sources=("OWASP Transport Security",), needs=HTTP,
    )  # fmt: skip

    def check(self, ctx: AuditContext, ext: External) -> Iterable[Outcome]:
        ip = ext.server_ip
        sites = ext.probe_sites()
        if not ip or not sites:
            return
        probes = [ext.client.get(f"http://{ip}/"), ext.client.get(f"http://{ip}/", host="guard-probe.invalid"),
                  ext.client.get(f"https://{ip}/")]  # fmt: skip
        for site in sites:
            hits = [r for r in probes if same_site(site.home, r)]
            if not hits:
                continue
            r = hits[0]
            yield finding(
                self.meta, site,
                title=tr(
                    f"Запрос по IP или с чужим именем хоста получает сайт {site.domain}",
                    f"Requests by bare IP or arbitrary Host header serve {site.domain}",
                ),
                url=r.url,
                evidence=[
                    http_ev(x, tr("тот же сайт", "same site") + (" (Host: guard-probe.invalid)" if i == 1 else ""))
                    for i, x in enumerate(probes) if x in hits
                ][:3],
                scenario=tr(
                    "Сайт отвечает на любое имя: сканеры по диапазонам IP находят его без домена, чужие "
                    "домены, направленные на этот IP, показывают ваш сайт (поисковый спам, фишинг), "
                    "защита по имени хоста не работает.",
                    "The site answers for any hostname: IP-range scanners discover it without knowing the domain, "
                    "foreign domains pointed to this IP mirror your site (SEO spam, phishing), and host-based controls break.",
                ),
                fix=[
                    tr(
                        "Добавьте отдельный server-блок по умолчанию, который закрывает соединение.",
                        "Add a dedicated default_server block that drops unmatched connections.",
                    ),
                    tr("Уберите `default_server` из блока сайта.", "Remove `default_server` from the site's server block."),
                ],
                snippet="server {\n    listen 80 default_server;\n    listen 443 ssl default_server;\n"
                        "    ssl_reject_handshake on;\n    server_name _;\n    return 444;\n}",
                risks=tr(
                    "Если сайт кто-то открывает по IP (мониторинг), переведите его на домен.",
                    "If anything accesses the site by bare IP (e.g., monitoring), switch it to use the domain name.",
                ),
                verify=tr(
                    f"`curl -s -o /dev/null -w '%{{http_code}}' http://{ip}/` → 000 (соединение закрыто).",
                    f"`curl -s -o /dev/null -w '%{{http_code}}' http://{ip}/` → 000 (connection closed).",
                ),
            )  # fmt: skip
            return
