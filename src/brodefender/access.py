"""Server access discovery in a project (plan task 2.3, spec section 5).

Sources, in the order they are reported:
  docs      — CLAUDE.md, README*, docs/**/*.md: ``ssh [-p N] [-i key] user@host``, ``ssh alias``
  sftp.json — .vscode/sftp.json (SFTP extension), single object, list or ``profiles``
  deployer  — deploy.php: host()->set('remote_user'), ->setPort(), ->set('deploy_path')
  scripts   — deploy*.sh, Makefile, CI files: ssh/scp/rsync commands
  env       — .env*: <PREFIX>_HOST with _USER/_PORT/_PATH/_PASSWORD/_KEY of the same prefix
Aliases and bare domains are resolved through ~/.ssh/config (:mod:`brodefender.sshconfig`).

Passwords are kept in :class:`pydantic.SecretStr`, registered in the run's Masker and never
serialized. Placeholders (example.com, <host>, ${VAR}) are ignored.
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, SecretStr

from brodefender.i18n import tr
from brodefender.masking import Masker
from brodefender.sshconfig import SshConfig
from brodefender.stack import FileSource

Env = Literal["prod", "staging", "unknown"]

_PLACEHOLDER_HOST = re.compile(
    r"^(?:|localhost|127\.0\.0\.1|::1|example\.(?:com|org|net)|.*\.example(?:\.com)?|your[-_.].*|my[-_]?server.*"
    r"|server|host|hostname|xxx+.*|.*\$\{.*|<.*>|\{\{.*\}\}|%.*%|0\.0\.0\.0)$",
    re.I,
)
_STAGING = re.compile(r"(?:^|[^a-z])(stag(?:e|ing)?|dev|test|preprod|qa|demo|sandbox)(?:[^a-z]|$)", re.I)
_PROD = re.compile(r"(?:^|[^a-z])(prod(?:uction)?|live|main|master)(?:[^a-z]|$)", re.I)


class Candidate(BaseModel):
    model_config = ConfigDict(frozen=True)

    host: str  # alias from ssh config or hostname/IP
    port: int | None = None
    user: str | None = None
    identity_file: str | None = None
    password: SecretStr | None = None
    web_root: str | None = None
    kind: Literal["ssh", "sftp", "ftp"] = "ssh"
    env: Env = "unknown"
    sources: tuple[str, ...] = ()  # "file:line"
    via_alias: bool = False  # host is a Host entry of ~/.ssh/config

    def key(self) -> tuple[str, int, str]:
        return (self.host.lower(), self.port or 22, (self.user or "").lower())

    def public(self) -> dict:
        """Safe view for reports and tool answers: no password, just whether one exists."""
        d = self.model_dump(exclude={"password"})
        d["has_password"] = self.password is not None
        return d


@dataclass
class Discovery:
    candidates: list[Candidate] = field(default_factory=list)
    sources_checked: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # site directories named in the docs: a target given by hand or in the form gets one when they agree (pilot 10)
    web_root_hints: list[str] = field(default_factory=list)

    def web_root_hint(self, project: str) -> str | None:
        """The docs' site directory: the only one named, or the one named after the project folder
        (pilot 10: CLAUDE.md names the site and a data directory next to it)."""
        hints = list(dict.fromkeys(self.web_root_hints))
        if len(hints) == 1:
            return hints[0]
        name = PurePosixPath(project.replace("\\", "/")).name.lower()
        named = [h for h in hints if PurePosixPath(h).name.lower() == name]
        return named[0] if len(named) == 1 else None


# ---------------------------------------------------------------- helpers


def _real_host(host: str | None) -> bool:
    return bool(host) and not _PLACEHOLDER_HOST.match(host.strip())


_TLD = re.compile(r"\.[a-z]{2,24}(?![a-z0-9.-])", re.I)


def _env_hint(*texts: str | None) -> Env:
    # top-level domains and file extensions say nothing about the environment (shop.test, deploy.dev)
    joined = _TLD.sub("", " ".join(t for t in texts if t))
    if _STAGING.search(joined):
        return "staging"
    if _PROD.search(joined):
        return "prod"
    return "unknown"


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


# Destination of `scp script root@host:/opt/app/bin/` is where a file goes, not the site (pilot 9.2).
_NOT_SITE_DIR = re.compile(
    r"(?:^|/)(?:s?bin|etc|tmp|logs?|backups?|scripts?|systemd|cron\.d|libexec)/?$|^/(?:etc|usr|var/backups|var/log|tmp|root)(?:/|$)"
)


# ...and a certificate or log path from the docs is a file, not the site (pilot 9.2: httpd-cert/…crtca)
_FILE_OR_SERVICE = re.compile(
    r"/(?:httpd-cert|httpd-logs|letsencrypt|ssl|certs?)(?:/|$)|\.(?:crtca|crt|pem|key|csr|log|conf|sh|sql|gz|zip|tar|bak|ya?ml|json|txt|md|php|ini|inc)$",
    re.I,
)


def _site_dir(path: str | None) -> str | None:
    return None if not path or _NOT_SITE_DIR.search(path) or _FILE_OR_SERVICE.search(path) else path


def _web_root_hint(text: str) -> str | None:
    for m in re.finditer(
        r"(/(?:var/www|home/[\w.-]+/(?:www|public_html|htdocs|sites?|domains)|srv|opt/www)[^\s'\"`)<>,;]*)", text
    ):
        path = _site_dir(m.group(1).rstrip("/."))
        if path:
            return path  # the first that is a directory of a site, not a certificate or a log
    return None


# ---------------------------------------------------------------- parsers

_CMD_START = re.compile(r"(?:^|(?<=[\s`'\"(;&|$]))(ssh|scp|rsync|sftp)(?=\s)", re.M)
_SSH_ALIAS = re.compile(r"(?:^|[\s`(])ssh\s+(?P<alias>[A-Za-z][\w.-]*)\s*(?:$|[`)\n])", re.M)
# ssh(1) options that take a value; scp/sftp share most of them
_OPT_WITH_ARG = frozenset("bcDEeFIiJLlmOoPpQRSWw")
_HOSTISH = re.compile(r"^(?:(?P<user>[\w.-]+)@)?(?P<host>[A-Za-z0-9][\w.-]*\.[A-Za-z0-9-]+|\d{1,3}(?:\.\d{1,3}){3})$")
_FILE_EXT = (
    ".php",
    ".js",
    ".json",
    ".sh",
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".tgz",
    ".gz",
    ".zip",
    ".tar",
    ".sql",
    ".log",
)


def _tokens(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _ssh_opts(args: list[str]) -> tuple[dict, list[str]]:
    """Parse ssh/scp/sftp options; returns ({port, key, user}, positional args)."""
    opts: dict = {}
    positional: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            letter, inline = a[1], a[2:]
            if letter in _OPT_WITH_ARG:
                value = inline or (args[i + 1] if i + 1 < len(args) else "")
                i += 1 if inline else 2
                if letter in "pP" and value.isdigit():
                    opts["port"] = int(value)
                elif letter == "i":
                    opts["key"] = value
                elif letter == "l":
                    opts["user"] = value
                elif letter == "o" and value.lower().startswith("port="):
                    num = value.split("=", 1)[1]
                    if num.isdigit():
                        opts["port"] = int(num)
                continue
            i += 1
            continue
        positional.append(a)
        i += 1
    return opts, positional


def _rsync_opts(args: list[str]) -> tuple[dict, list[str]]:
    opts: dict = {}
    positional: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        rsh = None
        if a in ("-e", "--rsh") and i + 1 < len(args):
            rsh, i = args[i + 1], i + 2
        elif a.startswith("--rsh="):
            rsh, i = a.split("=", 1)[1], i + 1
        elif a.startswith("-"):
            i += 1
            continue
        else:
            positional.append(a)
            i += 1
            continue
        inner, _ = _ssh_opts(_tokens(rsh)[1:])
        opts.update(inner)
    return opts, positional


def _parse_command(cmd: str, args: list[str]) -> dict | None:
    """host/user/port/key/path of one ssh-family command line, or None."""
    opts, positional = _rsync_opts(args) if cmd == "rsync" else _ssh_opts(args)
    if cmd == "ssh":
        targets = [(t, "") for t in positional[:1]]
    else:  # scp/rsync: only [user@]host:path is remote; sftp: first positional
        targets = [
            tuple(t.split(":", 1)) for t in positional if ":" in t and not t.startswith(("/", ".")) and "://" not in t
        ]
        if cmd == "sftp" and not targets and positional:
            targets = [(positional[0], "")]
    for hostpart, path in targets:
        m = _HOSTISH.match(hostpart)
        if not m or m.group("host").lower().endswith(_FILE_EXT):
            continue
        return {
            "host": m.group("host"),
            "user": m.group("user") or opts.get("user"),
            "port": opts.get("port"),
            "key": opts.get("key"),
            "path": path or None,
        }
    return None


def _from_commands(text: str, rel: str, src_kind: str) -> list[Candidate]:
    out = []
    for m in _CMD_START.finditer(text):
        line_start = text.rfind("\n", 0, m.start(1)) + 1
        line_end = text.find("\n", m.end())
        line_end = len(text) if line_end < 0 else line_end
        segment = re.split(r"[`|;]|&&", text[m.start(1) : line_end])[0]
        toks = _tokens(segment)
        found = _parse_command(m.group(1), toks[1:]) if toks else None
        if not found or not _real_host(found["host"]):
            continue
        out.append(
            Candidate(
                host=found["host"],
                port=found["port"],
                user=found["user"],
                identity_file=found["key"],
                web_root=_site_dir(found["path"]),
                env=_env_hint(text[line_start:line_end], rel),
                sources=(f"{rel}:{_line_of(text, m.start(1))} ({src_kind})",),
            )
        )
    return out


def parse_docs(text: str, rel: str) -> list[Candidate]:
    found = _from_commands(text, rel, "docs")
    for m in _SSH_ALIAS.finditer(text):
        alias = m.group("alias")
        if alias.lower() in {"to", "into", "and", "the", "or", "keys", "key", "user", "host", "access", "config"}:
            continue
        found.append(
            Candidate(host=alias, env=_env_hint(alias, rel), sources=(f"{rel}:{_line_of(text, m.start())} (docs)",))
        )
    root = _web_root_hint(text)
    if root:
        found = [c if c.web_root else c.model_copy(update={"web_root": root}) for c in found]
    return found


def parse_sftp_json(text: str, rel: str) -> list[Candidate]:
    try:
        data = json.loads(re.sub(r"^\s*//.*$", "", text, flags=re.M))  # tolerate // comments
    except json.JSONDecodeError:
        return []
    entries: list[tuple[str, dict]] = []
    for i, item in enumerate(data if isinstance(data, list) else [data]):
        if not isinstance(item, dict):
            continue
        entries.append((str(item.get("name") or f"#{i}"), item))
        for pname, prof in (item.get("profiles") or {}).items():
            if isinstance(prof, dict):
                entries.append((pname, {**item, **prof}))
    out = []
    for name, e in entries:
        host = e.get("host")
        if not _real_host(host):
            continue
        proto = str(e.get("protocol") or "sftp").lower()
        out.append(
            Candidate(
                host=host,
                port=int(e["port"]) if str(e.get("port", "")).isdigit() else None,
                user=e.get("username"),
                identity_file=e.get("privateKeyPath"),
                password=SecretStr(e["password"]) if e.get("password") else None,
                web_root=e.get("remotePath"),
                kind="ftp" if proto == "ftp" else "sftp",
                env=_env_hint(name, rel),
                sources=(f"{rel} ({name})",),
            )
        )
    return out


_DEPLOYER_HOST = re.compile(r"host\(\s*['\"](?P<host>[^'\"]+)['\"]\s*\)(?P<chain>(?:\s*->\s*\w+\([^;]*?\))*)", re.S)


def parse_deployer(text: str, rel: str) -> list[Candidate]:
    out = []
    for m in _DEPLOYER_HOST.finditer(text):
        chain = m.group("chain")

        def opt(*names: str, chain: str = chain) -> str | None:
            for n in names:
                mm = re.search(rf"->\s*{n}\(\s*['\"]?([^'\")]+)['\"]?\s*\)", chain) or re.search(
                    rf"->\s*set\(\s*['\"]{n}['\"]\s*,\s*['\"]?([^'\")]+)['\"]?\s*\)", chain
                )
                if mm:
                    return mm.group(1)
            return None

        label = m.group("host")
        host = opt("setHostname", "hostname") or label
        if not _real_host(host):
            continue
        port = opt("setPort", "port")
        out.append(
            Candidate(
                host=host,
                port=int(port) if port and port.isdigit() else None,
                user=opt("setRemoteUser", "remote_user", "user"),
                identity_file=opt("setIdentityFile", "identity_file"),
                web_root=opt("setDeployPath", "deploy_path"),
                env=_env_hint(label, opt("stage", "labels") or "", rel),
                sources=(f"{rel}:{_line_of(text, m.start())} (deployer)",),
            )
        )
    return out


_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s#]*))", re.M)
_HOST_KEY = re.compile(r"^(?P<prefix>[A-Z0-9_]*?)_?(?:SSH_HOST|HOST|SERVER|HOSTNAME)$")


def parse_env(text: str, rel: str) -> list[Candidate]:
    values = {m.group(1): next(g for g in m.groups()[1:] if g is not None) for m in _ENV_LINE.finditer(text)}
    out = []
    for key, host in values.items():
        m = _HOST_KEY.match(key)
        if not m or not _real_host(host):
            continue
        prefix = m.group("prefix")
        if not re.search(r"SSH|SFTP|DEPLOY|SERVER|REMOTE|PROD|STAG|LIVE|VPS|HOSTING", key):
            continue  # DB_HOST, REDIS_HOST, MAIL_HOST are not the server to log into

        def get(*suffixes: str, prefix: str = prefix) -> str | None:
            for s in suffixes:
                for k in (f"{prefix}_{s}", f"{prefix}{s}", f"{prefix}_SSH_{s}"):
                    if values.get(k):
                        return values[k]
            return None

        port = get("PORT")
        password = get("PASSWORD", "PASS", "PWD")
        out.append(
            Candidate(
                host=host,
                port=int(port) if port and port.isdigit() else None,
                user=get("USER", "USERNAME", "LOGIN"),
                identity_file=get("KEY", "KEY_PATH", "IDENTITY_FILE", "PRIVATE_KEY_PATH"),
                password=SecretStr(password) if password else None,
                web_root=get("PATH", "DIR", "ROOT", "DEPLOY_PATH"),
                env=_env_hint(key, rel),
                sources=(f"{rel}:{_line_of(text, text.find(key))} (env)",),
            )
        )
    return out


# ---------------------------------------------------------------- orchestration

DOC_NAMES = ("CLAUDE.md", "AGENTS.md", "README.md", "README.rst", "README.txt", "README")
SCRIPT_NAMES = ("Makefile", "Justfile", ".gitlab-ci.yml", "bitbucket-pipelines.yml", "Jenkinsfile")


def _classify(rel: str) -> str | None:
    p = PurePosixPath(rel)
    name = p.name
    if rel == ".vscode/sftp.json":
        return "sftp"
    if name == "deploy.php":
        return "deployer"
    if name.startswith(".env") and not name.endswith((".example", ".dist", ".sample", ".template")):
        return "env"
    if name in DOC_NAMES or (p.parts[:1] == ("docs",) and name.endswith(".md")):
        return "docs"
    if name in SCRIPT_NAMES or re.match(r"deploy.*\.(sh|bash|ps1)$", name) or rel.startswith(".github/workflows/"):
        return "scripts"
    return None


_PARSERS = {
    "sftp": parse_sftp_json,
    "deployer": parse_deployer,
    "env": parse_env,
    "docs": parse_docs,
    "scripts": lambda text, rel: _from_commands(text, rel, "scripts"),
}


def discover(src: FileSource, ssh_config: SshConfig, masker: Masker) -> Discovery:
    result = Discovery()
    raw: list[Candidate] = []
    for rel in sorted(src.files()):
        kind = _classify(rel)
        if not kind:
            continue
        text = src.read_text(rel)
        if text is None:
            continue
        result.sources_checked.append(rel)
        raw += _PARSERS[kind](text, rel)
        if kind == "docs" and (root := _web_root_hint(text)):
            result.web_root_hints.append(root)

    for c in raw:
        if c.password:
            masker.add_secret(c.password.get_secret_value(), f"{c.kind}_password")
    resolved = [_resolve(c, ssh_config, result) for c in raw]
    result.candidates = _merge(c for c in resolved if c is not None)
    return result


def _resolve(c: Candidate, cfg: SshConfig, result: Discovery) -> Candidate | None:
    if "." not in c.host and not re.fullmatch(r"\d+(?:\.\d+){3}", c.host):
        if cfg.has_alias(c.host):
            return c.model_copy(update={"via_alias": True, "env": c.env if c.env != "unknown" else _env_hint(c.host)})
        result.notes.append(
            tr(
                f"алиас «{c.host}» из {c.sources[0]} не найден в ~/.ssh/config",
                f'alias "{c.host}" from {c.sources[0]} not found in ~/.ssh/config',
            )
        )
        return None
    alias = cfg.alias_for(c.host)
    if alias and not c.password and not c.identity_file:
        return c.model_copy(update={"host": alias, "via_alias": True})
    return c


def _merge(cands: Iterable[Candidate]) -> list[Candidate]:
    merged: dict[tuple[str, int, str], Candidate] = {}
    for c in cands:
        k = c.key()
        # same host/port but one candidate lacks a user: fold into the one that has it
        if not c.user:
            same = [m for mk, m in merged.items() if mk[:2] == k[:2]]
            if same:
                k = same[0].key()
        if k not in merged:
            merged[k] = c
            continue
        old = merged[k]
        merged[k] = old.model_copy(
            update={
                "user": old.user or c.user,
                "identity_file": old.identity_file or c.identity_file,
                "password": old.password or c.password,
                "web_root": old.web_root or c.web_root,
                "env": old.env if old.env != "unknown" else c.env,
                "sources": old.sources + tuple(s for s in c.sources if s not in old.sources),
            }
        )
    return list(merged.values())


def local_project_source(path: Path) -> FileSource:
    from brodefender.stack import LocalSource

    return LocalSource(path)
