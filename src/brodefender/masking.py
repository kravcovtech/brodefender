"""Secret masking (spec sections 4 and 14).

Two layers:

1. **Known values.** Collectors register every secret value they parse (DB password from a
   config, SSH password from sftp.json, ...). Those values are replaced by exact match
   anywhere in the text, whatever the surrounding format.
2. **Patterns.** Unknown secrets are recognised by token formats (AWS, GitHub, Stripe, JWT,
   private keys, ...) and by ``secret-ish key = value`` assignments in env/ini/yaml/json/php.

Mask format (owner's rule): type, place (kept by the caller) and the first 4 characters;
values shorter than 16 characters show only type and length.

:meth:`Masker.assert_clean` is the fail-closed gate used before anything is written out.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from brodefender.i18n import tr

MIN_PREFIX_LEN = 16
PREFIX_CHARS = 4

# Key names that mark the value as secret. Matched case-insensitively as a whole key or key part.
_SENSITIVE_NAME_RE = (
    r"(?:[A-Za-z0-9_.-]*?(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|auth[_-]?key|credential|salt|app[_-]?key|signing[_-]?key"
    r"|encryption[_-]?key|session[_-]?key|nonce[_-]?key|dsn|webhook)[A-Za-z0-9_.-]*)"
)

# Values that are not secrets even under a secret-ish key.
_NOT_SECRET_VALUE = re.compile(
    r"""^(?:|true|false|null|none|yes|no|on|off|\d{1,4}|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[^%]+%|<[^>]+>)$""",
    re.IGNORECASE,
)


_MASK_TOKEN_RE = re.compile(r"«[a-z0-9_]+, \d+ (?:симв\.|chars)»")
_HIGH_CONFIDENCE_KINDS = frozenset(
    {
        "private_key",
        "private_key_partial",
        "aws_access_key",
        "github_token",
        "gitlab_token",
        "stripe_key",
        "anthropic_key",
        "openai_key",
    }
)


@dataclass(frozen=True)
class _Pattern:
    kind: str
    regex: re.Pattern[str]
    group: str = "val"


def _p(kind: str, pattern: str, flags: int = 0, group: str = "val") -> _Pattern:
    return _Pattern(kind, re.compile(pattern, flags), group)


# Order matters: multi-line and most specific first.
_PATTERNS: tuple[_Pattern, ...] = (
    _p(
        "private_key",
        r"(?P<val>-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]+?"
        r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)",
    ),
    _p(
        "private_key_partial",
        r"(?P<val>-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{20,})",
    ),
    _p(
        "url_credentials",
        r"(?P<scheme>[a-z][a-z0-9+.-]{1,15}://)(?P<user>[^\s:/@'\"]+):(?P<val>[^\s@/'\"]+)@",
        re.I,
    ),
    _p(
        "auth_header",
        r"(?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|token)\s+(?P<val>[^\s'\"]+)",
        re.I,
    ),
    _p("aws_access_key", r"\b(?P<val>(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16})\b"),
    _p("github_token", r"\b(?P<val>(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255}))\b"),
    _p("gitlab_token", r"\b(?P<val>glpat-[A-Za-z0-9_-]{20,})\b"),
    _p("slack_token", r"\b(?P<val>xox[abposr]-[A-Za-z0-9-]{10,})\b"),
    _p("stripe_key", r"\b(?P<val>(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,})\b"),
    _p("anthropic_key", r"\b(?P<val>sk-ant-[A-Za-z0-9_-]{20,})"),
    _p("openai_key", r"\b(?P<val>sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})"),
    _p("google_api_key", r"\b(?P<val>AIza[0-9A-Za-z_-]{35})\b"),
    _p("sendgrid_key", r"\b(?P<val>SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b"),
    _p("yandex_oauth", r"\b(?P<val>y[0-3]_[A-Za-z0-9_-]{30,})\b"),
    _p("telegram_bot_token", r"\b(?P<val>\d{8,10}:[A-Za-z0-9_-]{35})\b"),
    _p("jwt", r"\b(?P<val>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
    _p("laravel_app_key", r"(?P<val>base64:[A-Za-z0-9+/]{32,}={0,2})"),
    # CLI forms: mysql -pSECRET, --password=SECRET, PGPASSWORD=..., MYSQL_PWD=...
    # find/cc options that start with -p are not passwords: -printf, -print0, -prune, -perm, -path, -pthread, -pipe
    _p(
        "cli_password",
        r"(?:^|\s)-p(?!rintf?\b|rint0\b|rune\b|erm\b|ath\b|thread\b|ipe\b)(?P<val>[^\s'\"-][^\s'\"]*)",
        re.M,
    ),
    # PHP: define('DB_PASSWORD', 'x');  'password' => 'x'
    _p(
        "assignment",
        rf"""define\(\s*['"]{_SENSITIVE_NAME_RE}['"]\s*,\s*(?P<q>['"])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)""",
        re.I,
    ),
    _p(
        "assignment",
        rf"""(?P<k>['"]{_SENSITIVE_NAME_RE}['"])\s*=>\s*(?P<q>['"])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)""",
        re.I,
    ),
    # JSON: "password": "x"
    _p("assignment", rf"""(?P<k>"{_SENSITIVE_NAME_RE}")\s*:\s*"(?P<val>(?:\\.|[^"\\])*)\"""", re.I),
    # env / ini / yaml / cli: KEY=value, KEY: value, --key=value (quoted or bare)
    _p(
        "assignment",
        rf"""(?P<k>(?:^|(?<=[\s;,&?{{(]))(?:export\s+|--)?{_SENSITIVE_NAME_RE})[ \t]*(?:=|:(?!//))[ \t]*"""
        r"""(?:(?P<q>['"])(?P<qval>(?:\\.|(?!(?P=q)).)*)(?P=q)|(?P<val>[^\s'"#;,&]+))""",
        re.I | re.M,
    ),
)


@dataclass
class Masker:
    """Per-run masker. Register known secrets as soon as a collector parses them."""

    _known: dict[str, str] = field(default_factory=dict)  # value -> kind

    def add_secret(self, value: str | None, kind: str = "secret") -> None:
        if value and not _NOT_SECRET_VALUE.match(value.strip()) and len(value) >= 3:
            self._known[value] = kind

    @property
    def known_count(self) -> int:
        return len(self._known)

    @staticmethod
    def token(value: str, kind: str) -> str:
        unit = tr("симв.", "chars")
        if len(value) >= MIN_PREFIX_LEN:
            return f"{value[:PREFIX_CHARS]}…«{kind}, {len(value)} {unit}»"
        return f"«{kind}, {len(value)} {unit}»"

    def mask_text(self, text: str) -> str:
        if not text:
            return text
        # 1) known values, longest first so a password containing another one is fully covered
        for value in sorted(self._known, key=len, reverse=True):
            if value in text:
                text = text.replace(value, self.token(value, self._known[value]))
        # 2) patterns
        for pat in _PATTERNS:
            text = pat.regex.sub(_replacer(pat, self), text)
        return text

    def mask_obj(self, obj: Any) -> Any:
        """Recursively mask strings in dicts/lists/tuples (e.g. a model_dump())."""
        if isinstance(obj, str):
            return self.mask_text(obj)
        if isinstance(obj, dict):
            return {k: self.mask_obj(v) for k, v in obj.items()}
        if isinstance(obj, list | tuple):
            return type(obj)(self.mask_obj(v) for v in obj)
        return obj

    def assert_clean(self, text: str, where: str) -> None:
        """Fail closed: refuse to emit text that still contains a known secret or high-confidence token."""
        for value, kind in self._known.items():
            if value in text:
                raise SecretLeakError(f"{where}: known secret of type '{kind}' is still present")
        for pat in _PATTERNS:
            if pat.kind not in _HIGH_CONFIDENCE_KINDS:
                continue
            m = pat.regex.search(text)
            if m is not None:
                val = m.group(pat.group)
                if val and not _NOT_SECRET_VALUE.match(val.strip()) and not _MASK_TOKEN_RE.search(val):
                    raise SecretLeakError(f"{where}: unmasked high-confidence secret of type '{pat.kind}' is present")


class SecretLeakError(RuntimeError):
    """Raised instead of writing output that would leak a registered secret."""


def _replacer(pat: _Pattern, masker: Masker) -> Callable[[re.Match[str]], str]:
    def repl(m: re.Match[str]) -> str:
        group = "qval" if pat.kind == "assignment" and m.groupdict().get("qval") is not None else pat.group
        value = m.group(group)
        if value is None or _NOT_SECRET_VALUE.match(value.strip()) or _MASK_TOKEN_RE.search(value):
            return m.group(0)
        start, end = m.start(group) - m.start(0), m.end(group) - m.start(0)
        whole = m.group(0)
        return whole[:start] + Masker.token(value, pat.kind if pat.kind != "assignment" else "secret") + whole[end:]

    return repl
