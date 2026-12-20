"""Secrets in project files and git history (plan task 5.3, catalog CODE-01…CODE-03).

Detection is format-first: a value counts only when its shape is recognised (cloud, payment, VCS, chat and
AI API keys, private keys, Laravel ``APP_KEY``, DSN passwords) or when a password/secret assignment sits in
a configuration file. False-positive guards (catalog CODE-01): example and template files, placeholder
values, test keys (``sk_test_`` never matches: only ``live`` keys are patterns).

Git is run on the owner's machine with everything that could execute repository-controlled code turned off
(hooks, fsmonitor, external diff, textconv, pager) — the audited repository may belong to a client.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from brodefender.i18n import tr
from brodefender.models import Priority

MAX_FILE = 1024 * 1024
MAX_FILES = 20000
HISTORY_COMMITS = 500
MAX_HISTORY_BYTES = 32 * 1024 * 1024  # cap streamed git log output to avoid OOM on huge repos
GIT_TIMEOUT = 120


@dataclass(frozen=True)
class Kind:
    name: str
    label_ru: str
    label_en: str
    regex: re.Pattern[str]
    priority: Priority
    config_only: bool = False  # generic assignments: only in configuration files

    @property
    def label(self) -> str:
        return tr(self.label_ru, self.label_en)


def _k(name: str, label_ru: str, label_en: str, pattern: str, priority: Priority = Priority.P1, flags: int = 0,
       config_only: bool = False) -> Kind:  # fmt: skip
    return Kind(name, label_ru, label_en, re.compile(pattern, flags), priority, config_only)


P0, P1 = Priority.P0, Priority.P1
# Group "v" is the secret value. Order matters: more specific formats first (overlaps are dropped).
KINDS: tuple[Kind, ...] = (
    _k("private_key", "закрытый ключ (SSH/TLS)", "private key (SSH/TLS)",
       r"(?P<v>-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[A-Za-z0-9+/=\s:,-]{40,}?-----END)", P0),
    _k("aws_access_key", "ключ доступа AWS", "AWS access key", r"\b(?P<v>(?:AKIA|ASIA)[A-Z0-9]{16})\b", P0),
    _k("aws_secret_key", "секретный ключ AWS", "AWS secret key",
       r"(?i)aws_?secret_?(?:access_?)?key['\"]?\s*[=:]\s*['\"]?(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])", P0),
    _k("gcp_service_account", "ключ сервисного аккаунта Google Cloud", "Google Cloud service account key",
       r'"private_key_id"\s*:\s*"(?P<v>[a-f0-9]{40})"', P0),
    _k("stripe_secret", "секретный ключ Stripe (live)", "Stripe secret key (live)", r"\b(?P<v>(?:sk|rk)_live_[A-Za-z0-9]{16,})\b", P0),
    _k("yookassa_secret", "секретный ключ ЮKassa (live)", "YooKassa secret key (live)", r"\b(?P<v>live_[A-Za-z0-9_-]{40,})\b", P0),
    _k("google_api_key", "ключ Google API", "Google API key", r"\b(?P<v>AIza[0-9A-Za-z_-]{35})\b"),
    _k("github_token", "токен GitHub", "GitHub token", r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b"),
    _k("gitlab_token", "токен GitLab", "GitLab token", r"\b(?P<v>glpat-[A-Za-z0-9_-]{20,})\b"),
    _k("slack_token", "токен Slack", "Slack token", r"\b(?P<v>xox[abposr]-[A-Za-z0-9-]{10,})\b"),
    _k("anthropic_key", "ключ Anthropic API", "Anthropic API key", r"\b(?P<v>sk-ant-[A-Za-z0-9_-]{20,})"),
    _k("openai_key", "ключ OpenAI API", "OpenAI API key", r"\b(?P<v>sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,})"),
    _k("sendgrid_key", "ключ SendGrid", "SendGrid key", r"\b(?P<v>SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b"),
    _k("telegram_bot_token", "токен Telegram-бота", "Telegram bot token", r"\b(?P<v>\d{8,10}:AA[A-Za-z0-9_-]{33})\b"),
    _k("yandex_oauth", "OAuth-токен Яндекса", "Yandex OAuth token", r"\b(?P<v>y[0-3]_[A-Za-z0-9_-]{30,})\b"),
    _k("laravel_app_key", "APP_KEY Laravel", "Laravel APP_KEY", r"\bAPP_KEY\s*=\s*['\"]?(?P<v>base64:[A-Za-z0-9+/]{32,}={0,2})"),
    _k("dsn_password", "пароль в строке подключения", "password in connection string",
       r"\b(?:mysql|mariadb|postgres(?:ql)?|pgsql|mongodb(?:\+srv)?|redis|rediss|amqps?|smtps?|ftp)://"
       r"[^\s:/@'\"]+:(?P<v>[^\s@/'\"]{4,})@[^\s/'\"]+", P1, re.I),
    _k("jwt_secret", "секрет подписи JWT", "JWT signing secret",
       r"(?im)^\s*(?:export\s+)?JWT_SECRET(?:_KEY)?\s*[=:]\s*['\"]?(?P<v>[^\s'\"#]{16,})"),
    _k("password_assignment", "пароль в конфигурации", "password in configuration",
       r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|_PASS|_PWD)\s*[=:]\s*['\"]?(?P<v>[^\s'\"#]{6,})",
       config_only=True),
    _k("php_password", "пароль в конфигурации PHP", "password in PHP configuration",
       r"""(?i)(?:define\(\s*['"](?:DB_PASSWORD|DB_PASS)['"]\s*,|['"](?:password|DBPassword)['"]\s*=>|\$DBPassword\s*=)"""
       r"""\s*['"](?P<v>[^'"]{6,})['"]""", config_only=True),
)  # fmt: skip

_PLACEHOLDER = re.compile(
    r"example|sample|placeholder|changeme|change[_-]?me|your[_-]|xxxx|dummy|fake|redacted|<[^>]*>|\$\{|\{\{|%\(|"
    r"\*{3,}|\.\.\.|^(?:test|secret|password|pass|null|none|root|admin|qwerty|12345\d*)$",
    re.I,
)
_REFERENCE = re.compile(r"^(?:env\(|getenv|os\.environ|process\.env|\$_ENV|\$_SERVER|\$[A-Za-z_]|!)", re.I)
_EXAMPLE_FILE = re.compile(r"(?:^|[._-])(?:example|examples|dist|sample|samples|template|tmpl|tpl)(?:[._-]|$)", re.I)
_CONFIG_FILE = re.compile(
    r"(?:^\.env(?:\..+)?$|\.(?:ini|conf|cnf|cfg|ya?ml|toml|properties|json|neon)$|^docker-compose|"
    r"^wp-config\.php$|^\.settings\.php$|^dbconn\.php$|^settings\.py$|^local_settings\.py$|^config\.php$)",
    re.I,
)
_TEXT_SKIP = re.compile(r"\.(?:png|jpe?g|gif|webp|ico|svg|woff2?|ttf|eot|otf|pdf|zip|gz|tgz|bz2|xz|7z|rar|"
                        r"mp[34]|webm|mov|avi|exe|dll|so|dylib|bin|jar|class|pyc|map|min\.js|min\.css|lock)$",
                        re.I)  # fmt: skip
_LOCK_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "composer.lock", "poetry.lock", "uv.lock",
               "Pipfile.lock", "Gemfile.lock", "Cargo.lock", "go.sum"}  # fmt: skip


@dataclass(frozen=True)
class Hit:
    kind: Kind
    value: str
    path: str
    line: int
    excerpt: str  # the line with the value replaced by its mask

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.value)


def fingerprint(value: str) -> str:
    """Stable id of a secret value for de-duplication and finding identity; the value itself is never stored."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def example_file(path: str) -> bool:
    name = PurePosixPath(path).name
    return bool(_EXAMPLE_FILE.search(name)) and name not in (".env",)


def config_file(path: str) -> bool:
    return bool(_CONFIG_FILE.search(PurePosixPath(path).name))


def placeholder(value: str) -> bool:
    v = value.strip().strip("'\"")
    if len(set(v)) <= 2 or _PLACEHOLDER.search(v) or _REFERENCE.match(v):
        return True
    return v.upper().endswith("EXAMPLE")  # AWS documentation keys: AKIAIOSFODNN7EXAMPLE


# CI pipelines that start their own throwaway database container (pilot 9.2: postgres://app:app@localhost in a
# GitHub Actions job). Its password exists only inside the job; a production password in CI uses ${{ secrets.* }}.
_CI_FILE = re.compile(r"(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|"
                      r"bitbucket-pipelines\.ya?ml|\.woodpecker(?:/[^/]+)?\.ya?ml|\.drone\.ya?ml)$")  # fmt: skip
_CI_DB_SERVICE = re.compile(r"^\s*services:\s*$[\s\S]*?^\s*(?:-\s*)?(?:image:\s*|name:\s*)?[\w./-]*"
                            r"(?:postgres|pgvector|postgis|mysql|mariadb|mongo|redis)", re.M | re.I)  # fmt: skip
# keys that initialise the database container itself (not client variables such as PGPASSWORD)
_CI_INIT_KEY = re.compile(
    r"\b(?:POSTGRES|MYSQL|MYSQL_ROOT|MARIADB|MARIADB_ROOT|MONGO_INITDB_ROOT)_PASSWORD\s*[:=]\s*['\"]?([^'\"\s#]+)"
)
_LOCAL_HOST = re.compile(
    r"@(?:localhost|127\.0\.0\.1|\[?::1\]?|postgres|mysql|mariadb|db|database|mongo|redis)(?::\d+)?[/?]", re.I
)


def _ci_throwaway(text: str, m: re.Match[str]) -> bool:
    """The match is the password of the job's own database container: a DSN to the job's localhost, or the value
    the container is initialised with (also when a client variable repeats it)."""
    ls = text.rfind("\n", 0, m.start()) + 1
    le = text.find("\n", m.end())
    line = text[ls : le if le != -1 else len(text)]
    return bool(_LOCAL_HOST.search(line)) or m.group("v") in set(_CI_INIT_KEY.findall(text))


def _mask(value: str, label: str) -> str:
    from brodefender.masking import Masker

    return Masker.token(value, label)


def scan_text(path: str, text: str) -> tuple[list[Hit], list[tuple[str, str]]]:
    """Hits and guarded candidates (path, why) of one file."""
    hits: list[Hit] = []
    guarded: list[tuple[str, str]] = []
    if example_file(path):
        return [], [(path, tr("файл-пример или шаблон", "example or template file"))]
    cfg = config_file(path)
    ci_service_db = bool(_CI_FILE.search(path) and _CI_DB_SERVICE.search(text))
    taken: list[tuple[int, int]] = []
    for kind in KINDS:
        if kind.config_only and not cfg:
            continue
        for m in kind.regex.finditer(text):
            s, e = m.span("v")
            if any(s < te and e > ts for ts, te in taken):
                continue
            value = m.group("v")
            if placeholder(value):
                guarded.append((path, tr(f"значение-заглушка ({kind.name})", f"placeholder value ({kind.name})")))
                continue
            if ci_service_db and kind.name in ("dsn_password", "password_assignment") and _ci_throwaway(text, m):
                guarded.append(
                    (
                        path,
                        tr(f"одноразовая БД CI-сервиса ({kind.name})", f"throwaway CI service database ({kind.name})"),
                    )
                )
                continue
            taken.append((s, e))
            line_no = text.count("\n", 0, s) + 1
            ls = text.rfind("\n", 0, s) + 1
            le = text.find("\n", s)  # the first line only: a multi-line value (PEM body) never reaches evidence
            line = text[ls : le if le != -1 else len(text)]
            first = value.split("\n", 1)[0]
            shown = line.replace(first, _mask(value, kind.name)) if first in line else _mask(value, kind.name)
            hits.append(Hit(kind, value, path, line_no, shown.strip()[:300]))
    return hits, guarded


def scannable(path: str) -> bool:
    name = PurePosixPath(path).name
    return not _TEXT_SKIP.search(name) and name not in _LOCK_NAMES


# ------------------------------------------------------------------ git (no repository-controlled code)

SAFE_GIT = ("git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "core.pager=cat",
            "-c", "diff.external=", "-c", "core.sshCommand=false", "--no-pager")  # fmt: skip


class GitUnavailable(RuntimeError):
    pass


def git(root: Path, *args: str, timeout: int = GIT_TIMEOUT) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_EXTERNAL_DIFF": ""}  # fmt: skip
    env.pop("GIT_DIR", None)
    try:
        r = subprocess.run([*SAFE_GIT, "-C", str(root), *args], capture_output=True, timeout=timeout, env=env,  # noqa: S603
                           check=False, stdin=subprocess.DEVNULL)  # fmt: skip
    except FileNotFoundError as e:
        raise GitUnavailable(tr("git не установлен", "git is not installed")) from e
    except subprocess.TimeoutExpired as e:
        raise GitUnavailable(
            tr(f"git {args[0]}: таймаут {timeout} с", f"git {args[0]}: timed out after {timeout}s")
        ) from e
    if r.returncode != 0:
        msg = r.stderr.decode("utf-8", "replace").strip().splitlines()
        fallback = tr(f"код {r.returncode}", f"exit code {r.returncode}")
        raise GitUnavailable(f"git {args[0]}: {msg[0][:200] if msg else fallback}")
    return r.stdout.decode("utf-8", "replace")


def is_repo(root: Path) -> bool:
    return (root / ".git").exists()


def tracked(root: Path) -> list[str]:
    out = git(root, "ls-files", "-z", "--cached")
    return [p for p in out.split("\0") if p][:MAX_FILES]


def scan_tracked(root: Path) -> tuple[list[Hit], list[tuple[str, str]], set[str]]:
    hits: list[Hit] = []
    guarded: list[tuple[str, str]] = []
    files = tracked(root)
    resolved_root = root.resolve()
    for rel in files:
        if not scannable(rel):
            continue
        p = root / rel
        try:
            if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(resolved_root):
                continue
            if p.stat().st_size > MAX_FILE:
                continue
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        h, g = scan_text(rel, raw.decode("utf-8", "replace"))
        hits += h
        guarded += g
    return hits, guarded, set(files)


@dataclass(frozen=True)
class HistoryHit:
    hit: Hit
    commit: str


def history(root: Path, commits: int = HISTORY_COMMITS, max_bytes: int = MAX_HISTORY_BYTES) -> Iterator[HistoryHit]:
    """Added lines of the last ``commits`` commits on all branches; one hit per (secret, file).

    Streams ``git log`` line-by-line with a byte cap so repositories with huge historical blobs
    cannot exhaust memory.
    """
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_EXTERNAL_DIFF": "",
    }
    env.pop("GIT_DIR", None)
    cmd = [
        *SAFE_GIT,
        "-C",
        str(root),
        "log",
        "--all",
        "-p",
        f"-n{commits}",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--unified=0",
        "--format=@@commit %H",
    ]
    try:
        proc = subprocess.Popen(  # noqa: S603 — SAFE_GIT fixed argv, no shell
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as e:
        raise GitUnavailable(tr("git не установлен", "git is not installed")) from e

    commit, path = "", ""
    seen: set[tuple[str, str]] = set()
    added: list[str] = []
    bytes_read = 0
    capped = False

    def flush() -> Iterator[HistoryHit]:
        if path and added and scannable(path):
            hits, _g = scan_text(path, "\n".join(added))
            for h in hits:
                if (h.fingerprint, path) not in seen:
                    seen.add((h.fingerprint, path))
                    yield HistoryHit(h, commit)

    try:
        assert proc.stdout is not None  # noqa: S101 — stdout=PIPE
        for raw_line in proc.stdout:
            bytes_read += len(raw_line)
            if bytes_read > max_bytes:
                capped = True
                break
            line = raw_line.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("@@commit "):
                yield from flush()
                commit, path, added = line[9:].strip(), "", []
            elif line.startswith("+++ "):
                yield from flush()
                path, added = (line[6:] if line.startswith("+++ b/") else ""), []
            elif line.startswith("+") and not line.startswith("+++"):
                added.append(line[1:])
        yield from flush()
    finally:
        if capped and proc.poll() is None:
            proc.terminate()
        if proc.stdout is not None:
            proc.stdout.close()
        stderr_bytes = b""
        if proc.stderr is not None:
            try:
                stderr_bytes = proc.stderr.read(4096)
            finally:
                proc.stderr.close()
        try:
            rc = proc.wait(timeout=10 if capped else GIT_TIMEOUT)
        except subprocess.TimeoutExpired as e:
            proc.kill()
            proc.wait()
            if not capped:
                raise GitUnavailable(
                    tr(f"git log: таймаут {GIT_TIMEOUT} с", f"git log: timed out after {GIT_TIMEOUT}s")
                ) from e
            rc = 0
    if not capped and rc != 0:
        msg = stderr_bytes.decode("utf-8", "replace").strip().splitlines()
        fallback = tr(f"код {rc}", f"exit code {rc}")
        raise GitUnavailable(f"git log: {msg[0][:200] if msg else fallback}")
