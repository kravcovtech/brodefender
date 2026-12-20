"""Registry of audit targets: ``~/.brodefender/targets.yaml`` (plan task 2.4, spec section 6).

One record per server of a project. At most one record per project is the ``default``:
the server audited when ``audit`` is called without ``target``. Passwords are never stored
here: a record only remembers which project file held one (``password_source``).

``BRODEFENDER_HOME`` overrides the ``~/.brodefender`` folder (tests, portable installs).
"""

from __future__ import annotations

import contextlib
import os
import re
import uuid
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from brodefender.access import Candidate
from brodefender.i18n import tr

Env = Literal["prod", "staging"]

REGISTRY_VERSION = 1
_STAGING_HOST = re.compile(r"^(?:stag(?:e|ing)|dev|test|preprod|qa|demo|sandbox)[.-]", re.I)


def brodefender_home() -> Path:
    raw = os.environ.get("BRODEFENDER_HOME")
    return Path(raw).expanduser() if raw else Path.home() / ".brodefender"


def project_key(path: str | Path) -> str:
    """Comparable form of a project path: resolved, case-folded where the OS is case-insensitive."""
    return os.path.normcase(str(Path(path).expanduser().resolve()))


class SshTarget(BaseModel):
    host: str  # alias from ~/.ssh/config or hostname/IP
    port: int | None = None
    user: str | None = None
    identity_file: str | None = None
    via_alias: bool = False

    def label(self) -> str:
        user = f"{self.user}@" if self.user and not self.via_alias else ""
        port = f":{self.port}" if self.port and self.port != 22 else ""
        return f"{user}{self.host}{port}"

    def same_as(self, other: SshTarget) -> bool:
        return (self.host.lower(), self.port or 22, (self.user or "").lower()) == (
            other.host.lower(),
            other.port or 22,
            (other.user or "").lower(),
        )


class TargetRecord(BaseModel):
    project: str
    name: str
    env: Env = "prod"
    ssh: SshTarget
    kind: Literal["ssh", "sftp", "ftp"] = "ssh"
    web_root: str | None = None
    web_root_by_user: bool = False  # named by the owner: never replaced by the app directory
    domains: list[str] = Field(default_factory=list)
    owner: str = Field(default_factory=lambda: tr("не указан", "not specified"))
    basis: str
    added: date = Field(default_factory=date.today)
    host_key: str | None = None  # SHA256 fingerprint, set when the key is confirmed (task 2.5)
    password_source: str | None = None  # "file:line" of the project file with the password
    default: bool = False

    def describe(self) -> str:
        root = f", {tr('сайт', 'site')} {self.web_root}" if self.web_root else ""
        return f"{self.name} ({self.env}, {self.ssh.label()}{root})"

    def source_hint(self) -> str:
        """Where the access came from, without the long project path."""
        head, sep, tail = self.basis.partition(": ")
        return tail if sep and head.startswith(("доступ из проекта", "access from project")) else self.basis


def infer_env(c: Candidate) -> Env:
    """Spec 7 p. 10: names in the access source, then domain prefixes; prod by default."""
    if c.env != "unknown":
        return c.env
    return "staging" if _STAGING_HOST.match(c.host) else "prod"


def record_from_candidate(project: str, c: Candidate) -> TargetRecord:
    ssh = SshTarget(host=c.host, port=c.port, user=c.user, identity_file=c.identity_file, via_alias=c.via_alias)
    sources = ", ".join(c.sources) or "?"
    pw = c.sources[0] if c.password is not None and c.sources else None
    return TargetRecord(
        project=str(Path(project).resolve()),
        name=ssh.label(),
        env=infer_env(c),
        ssh=ssh,
        kind=c.kind,
        web_root=c.web_root,
        basis=tr(
            f"доступ из проекта {Path(project).resolve()}: {sources}",
            f"access from project {Path(project).resolve()}: {sources}",
        ),
        password_source=pw,
    )


class Registry(BaseModel):
    version: int = REGISTRY_VERSION
    targets: list[TargetRecord] = Field(default_factory=list)
    no_server: list[str] = Field(default_factory=list)  # projects whose owner said "there is no server"

    def has_no_server(self, project: str | Path) -> bool:
        return project_key(project) in {project_key(p) for p in self.no_server}

    def mark_no_server(self, project: str | Path, value: bool = True) -> None:
        key = project_key(project)
        self.no_server = [p for p in self.no_server if project_key(p) != key]
        if value:
            self.no_server.append(str(Path(project).resolve()))

    @staticmethod
    def path() -> Path:
        return brodefender_home() / "targets.yaml"

    @classmethod
    def load(cls) -> Registry:
        p = cls.path()
        if not p.is_file():
            return cls()
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)

    def save(self) -> Path:
        p = self.path()
        p.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(p.parent, 0o700)
        text = yaml.safe_dump(self.model_dump(mode="json"), allow_unicode=True, sort_keys=False)
        tmp = p.with_name(f"{p.name}.{uuid.uuid4().hex}.tmp")
        header = tr(
            "# BroDefender: цели проверки. Пароли здесь не хранятся.\n",
            "# BroDefender: audit targets. Passwords are never stored here.\n",
        )
        tmp.write_text(header + text, encoding="utf-8")
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(tmp, 0o600)
        tmp.replace(p)
        return p

    def for_project(self, project: str | Path) -> list[TargetRecord]:
        key = project_key(project)
        return [t for t in self.targets if project_key(t.project) == key]

    def default_for(self, project: str | Path) -> TargetRecord | None:
        return next((t for t in self.for_project(project) if t.default), None)

    def find(self, project: str | Path, name: str) -> TargetRecord | None:
        n = name.lower()
        return next((t for t in self.for_project(project) if t.name.lower() == n or t.ssh.host.lower() == n), None)

    def upsert(self, rec: TargetRecord) -> TargetRecord:
        """Insert, or update the record of the same server; keeps owner, added date and host key."""
        key = project_key(rec.project)
        for i, t in enumerate(self.targets):
            if project_key(t.project) == key and t.ssh.same_as(rec.ssh):
                merged = rec.model_copy(
                    update={
                        "owner": t.owner if rec.owner in ("не указан", "not specified") else rec.owner,
                        "added": t.added,
                        "host_key": rec.host_key or t.host_key,
                        "domains": rec.domains or t.domains,
                        "default": rec.default or t.default,
                        "name": t.name,
                        **(
                            {"web_root": t.web_root, "web_root_by_user": True}
                            if t.web_root_by_user and not rec.web_root_by_user
                            else {}
                        ),
                    }
                )
                self.targets[i] = merged
                return merged
        names = {t.name.lower() for t in self.for_project(rec.project)}
        if rec.name.lower() in names:
            rec = rec.model_copy(update={"name": f"{rec.name}-{rec.env}"})
        self.targets.append(rec)
        return rec

    def set_default(self, project: str | Path, name: str) -> None:
        key = project_key(project)
        for i, t in enumerate(self.targets):
            if project_key(t.project) == key:
                self.targets[i] = t.model_copy(update={"default": t.name == name})

    def forget(self, project: str | Path, name: str) -> bool:
        rec = self.find(project, name)
        if rec is None:
            return False
        self.targets.remove(rec)
        return True
