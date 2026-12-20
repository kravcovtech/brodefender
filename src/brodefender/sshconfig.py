"""Minimal reader of OpenSSH client config (~/.ssh/config) for discovery (plan task 2.3).

Only what discovery needs: which ``Host`` aliases exist, and which alias serves a given
hostname. The connection itself always goes through OpenSSH, which applies the full config
(Match blocks, wildcards, Include) — this module never decides connection parameters.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import shlex
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class HostEntry:
    patterns: list[str]
    options: dict[str, str] = field(default_factory=dict)  # lower-case keys, first value wins

    @property
    def concrete(self) -> list[str]:
        return [p for p in self.patterns if not any(ch in p for ch in "*?!")]


@dataclass
class SshConfig:
    entries: list[HostEntry] = field(default_factory=list)
    path: Path | None = None

    @classmethod
    def load(cls, path: Path | None = None) -> SshConfig:
        env = os.environ.get("BRODEFENDER_SSH_CONFIG") or os.environ.get("GUARD_SSH_CONFIG")
        path = path or (Path(env) if env else Path.home() / ".ssh" / "config")
        cfg = cls(path=path)
        if path.is_file():
            cfg._parse(path, depth=0)
        return cfg

    def _parse(self, path: Path, depth: int) -> None:
        if depth > 5:
            return
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        current: HostEntry | None = None
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, _, value = line.replace("=", " ", 1).partition(" ")
            key, value = key.lower(), value.strip()
            if key == "include":
                for pattern in shlex.split(value, posix=False):
                    p = os.path.expanduser(pattern.strip('"'))
                    if not os.path.isabs(p):
                        p = str(Path.home() / ".ssh" / p)
                    for inc in sorted(glob.glob(p)):
                        self._parse(Path(inc), depth + 1)
                continue
            if key == "host":
                current = HostEntry(patterns=value.split())
                self.entries.append(current)
            elif key == "match":
                current = None  # Match blocks are left to OpenSSH
            elif current is not None:
                current.options.setdefault(key, value)

    def has_alias(self, name: str) -> bool:
        return any(name in e.concrete for e in self.entries)

    def alias_for(self, hostname: str) -> str | None:
        """A concrete alias whose name or HostName equals ``hostname`` (case-insensitive)."""
        h = hostname.lower()
        for e in self.entries:
            for alias in e.concrete:
                if alias.lower() == h or e.options.get("hostname", "").lower() == h:
                    return alias
        return None

    def matching(self, name: str) -> list[HostEntry]:
        return [e for e in self.entries if any(fnmatch.fnmatch(name, p) for p in e.patterns if not p.startswith("!"))]
