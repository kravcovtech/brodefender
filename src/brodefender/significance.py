"""Significance policy (spec section 8): the "never in the report" list.

Rules are written not to emit these at all; this filter is the safety net in front of the report. A finding that
matches an item becomes ``Suppressed(reason="trivia")``: counted in the report's last line and kept in
``findings.json`` for rule debugging, never shown. Incidents (IOC) are never filtered.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from brodefender.i18n import tr
from brodefender.models import Finding, Suppressed


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


_AUTH = _rx(
    r"вход|логин|авториз|оплат|личн\w* кабинет|сесси|форм\w* (?:ввода|отправки)"
    r"|login|sign.?in|auth|payment|checkout|account|session|form"
)
_HOT = _rx(
    r"уязвим|cve-|kev|eol|не поддерживается|без поддержки|поддержка .*законч"
    r"|vulnerab|unsupported|end[- ]of[- ]life|not supported"
)
_PANEL = _rx(
    r"панел|админк|доступн\w* из интернета|открыт\w* в интернет"
    r"|panel|admin|exposed to the internet|internet[- ]facing"
)


@dataclass(frozen=True)
class TrivialItem:
    key: str
    label: str  # the spec 8 wording (RU), goes to Suppressed.note
    match: Callable[[str], bool]
    label_en: str = ""  # English wording for Suppressed.note


def _has(p: str, unless: re.Pattern[str] | None = None) -> Callable[[str], bool]:
    rx = _rx(p)
    return lambda text: bool(rx.search(text)) and not (unless and unless.search(text))


NEVER: tuple[TrivialItem, ...] = (
    TrivialItem(
        "headers",
        "заголовки X-XSS-Protection, Referrer-Policy, Permissions-Policy, X-Powered-By, версия в Server",
        _has(
            r"x-xss-protection|referrer-policy|permissions-policy|x-powered-by"
            r"|верси\w* в (?:заголовке )?server|server header version|version in server"
        ),
        "headers X-XSS-Protection, Referrer-Policy, Permissions-Policy, X-Powered-By, version in Server",
    ),
    TrivialItem(
        "dns-meta", "security.txt, DNSSEC, CAA", _has(r"security\.txt|dnssec|\bcaa\b"), "security.txt, DNSSEC, CAA"
    ),
    TrivialItem(
        "tls-ciphers",
        "шифры TLS 1.2 без практической атаки, нет TLS 1.3",
        _has(
            r"шифр\w*.*tls ?1\.2|tls ?1\.2.*шифр|нет tls ?1\.3|tls ?1\.3 не (?:включ|поддерж)|без tls ?1\.3"
            r"|cipher\w*.*tls ?1\.2|tls ?1\.2.*cipher|no tls ?1\.3|tls ?1\.3 not (?:enabled|supported)|without tls ?1\.3"
        ),
        "TLS 1.2 ciphers without a practical attack, missing TLS 1.3",
    ),
    TrivialItem(
        "cert-lifetime",
        "срок сертификата больше 30 дней",
        _has(
            r"сертификат\w* .*(?:больше|более|свыше) (?:3[0-9]|[4-9][0-9]|[1-9][0-9]{2,}) (?:дн|сут)"
            r"|cert(?:ificate)? .*(?:more than|over|longer than) (?:3[0-9]|[4-9][0-9]|[1-9][0-9]{2,}) days?"
        ),
        "certificate validity longer than 30 days",
    ),
    TrivialItem(
        "cookie-flags",
        "флаги несессионных cookie",
        _has(r"несессионн\w* cookie|cookie .*не сессионн|non-session cookie|cookie .*non-session"),
        "non-session cookie flags",
    ),
    TrivialItem(
        "csp",
        "нет CSP на сайте без пользовательского контента и авторизации",
        _has(
            r"(?:нет|отсутству\w*|не задан\w*) (?:заголовк\w* )?(?:csp|content-security-policy)"
            r"|(?:no|missing) (?:csp|content-security-policy)",
            unless=_AUTH,
        ),
        "missing CSP on a site without user content or authentication",
    ),
    TrivialItem(
        "clickjacking",
        "clickjacking на страницах без действий, меняющих состояние",
        _has(r"clickjacking|x-frame-options|frame-ancestors", unless=_AUTH),
        "clickjacking on pages without state-changing actions",
    ),
    TrivialItem(
        "outdated",
        "устаревшая, но поддерживаемая версия без известных уязвимостей",
        _has(
            r"устаревш\w* верси|не последн\w* верси|доступна новая верси"
            r"|outdated version|not the latest version|newer version available",
            unless=_HOT,
        ),
        "outdated but still supported version with no known vulnerabilities",
    ),
    TrivialItem(
        "checklist",
        "рекомендации из чек-листов без сценария (2FA везде без панели в интернете)",
        _has(r"\b2fa\b|двухфактор|two-factor", unless=_PANEL),
        "generic checklist recommendations without an attack scenario (2FA everywhere without an internet-facing panel)",
    ),
)


def trivial(f: Finding) -> TrivialItem | None:
    if f.incident:
        return None
    text = " ".join(filter(None, (f.title, f.location.component)))
    return next((item for item in NEVER if item.match(text)), None)


def apply(findings: list[Finding]) -> tuple[list[Finding], list[Suppressed]]:
    """Split findings into the reportable ones and the "never in the report" ones."""
    kept: list[Finding] = []
    dropped: list[Suppressed] = []
    for f in findings:
        item = trivial(f)
        if item is None:
            kept.append(f)
        else:
            dropped.append(
                Suppressed(
                    rule_id=f.rule_id,
                    reason="trivia",
                    location=f.location,
                    note=tr(f"С8: {item.label}", f"S8: {item.label_en or item.label}"),
                )
            )
    return kept, dropped
