"""Project stack detection (plan task 2.2).

Works on any :class:`FileSource`: the local project folder now, the server web root later
(the collector provides the same interface). Detection is marker-based and cheap: it reads
only manifest files, never executes project code (spec section 14).
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

SKIP_DIRS = frozenset(
    {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".brodefender", "dist", "build"}
)
MAX_DEPTH = 3
MAX_READ = 512 * 1024


class FileSource(Protocol):
    def files(self) -> Iterable[str]:
        """Relative POSIX paths of files, up to MAX_DEPTH levels, skipping SKIP_DIRS."""

    def read_text(self, rel: str) -> str | None:
        """Text of a small file, or None if missing/unreadable/too large."""


class LocalSource:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._resolved_root = root.resolve()

    def _safe_path(self, p: Path) -> bool:
        if p.is_symlink():
            return False
        try:
            return p.resolve().is_relative_to(self._resolved_root)
        except OSError:
            return False

    def files(self) -> Iterator[str]:
        root = self.root
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            try:
                entries = list(d.iterdir())
            except OSError:
                continue
            for e in entries:
                if e.is_symlink():
                    continue
                if e.is_dir():
                    if depth < MAX_DEPTH and e.name not in SKIP_DIRS:
                        stack.append((e, depth + 1))
                elif e.is_file():
                    yield e.relative_to(root).as_posix()

    def read_text(self, rel: str) -> str | None:
        p = self.root / rel
        if not self._safe_path(p):
            return None
        try:
            if p.stat().st_size > MAX_READ:
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None


@dataclass(frozen=True)
class Stack:
    name: str  # wordpress | bitrix | laravel | symfony | yii | php | django | fastapi | flask | python | nextjs | node
    root: str  # relative folder where the stack lives ("" = project root)
    evidence: str  # file that proved it
    version: str | None = None


def _dirname(rel: str) -> str:
    parent = str(PurePosixPath(rel).parent)
    return "" if parent == "." else parent


def _composer_requires(text: str | None) -> dict[str, str]:
    try:
        data = json.loads(text or "")
    except (json.JSONDecodeError, TypeError):
        return {}
    req = {}
    for key in ("require", "require-dev"):
        if isinstance(data.get(key), dict):
            req.update(data[key])
    return req


def _package_deps(text: str | None) -> dict[str, str]:
    try:
        data = json.loads(text or "")
    except (json.JSONDecodeError, TypeError):
        return {}
    deps = {}
    for key in ("dependencies", "devDependencies"):
        if isinstance(data.get(key), dict):
            deps.update(data[key])
    return deps


_PY_REQ = re.compile(r"^\s*([A-Za-z0-9_.-]+)", re.M)


def _python_deps(src: FileSource, folder: str, names: set[str]) -> set[str]:
    found: set[str] = set()
    for rel in names:
        if _dirname(rel) != folder:
            continue
        text = src.read_text(rel) or ""
        base = PurePosixPath(rel).name
        if base == "pyproject.toml":
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            deps = list(data.get("project", {}).get("dependencies", []))
            deps += list(data.get("tool", {}).get("poetry", {}).get("dependencies", {}).keys())
            found |= {re.split(r"[<>=!~\[; ]", d, maxsplit=1)[0].lower() for d in deps}
        else:
            found |= {m.lower() for m in _PY_REQ.findall(text) if not m.startswith("#")}
    return found


BX_VERSION_FILE = "bitrix/modules/main/classes/general/version.php"
_WP_VERSION = re.compile(r"\$wp_version\s*=\s*'([^']+)'")
_BX_VERSION = re.compile(r"define\(\s*[\"']SM_VERSION[\"']\s*,\s*[\"']([^\"']+)")


def detect(src: FileSource) -> list[Stack]:
    files = set(src.files())
    stacks: list[Stack] = []
    claimed: set[str] = set()  # folders already identified as a CMS/framework

    def add(name: str, root: str, evidence: str, version: str | None = None) -> None:
        stacks.append(Stack(name, root, evidence, version))
        claimed.add(root)

    for rel in sorted(f for f in files if f.endswith("wp-includes/version.php")):
        root = _dirname(_dirname(rel))
        m = _WP_VERSION.search(src.read_text(rel) or "")
        add("wordpress", root, rel, m.group(1) if m else None)
    for rel in sorted(f for f in files if f.endswith("wp-config.php")):
        if _dirname(rel) not in claimed:
            add("wordpress", _dirname(rel), rel)

    bx_markers = ("bitrix/.settings.php", "bitrix/php_interface/dbconn.php", "bitrix/header.php")
    for rel in sorted(f for f in files if f.endswith(bx_markers)):
        root = rel.split("bitrix/")[0].rstrip("/")
        if root in claimed:
            continue
        version_file = f"{root}/{BX_VERSION_FILE}".lstrip("/")  # deeper than MAX_DEPTH: read directly
        m = _BX_VERSION.search(src.read_text(version_file) or "")
        add("bitrix", root, rel, m.group(1) if m else None)

    for rel in sorted(f for f in files if PurePosixPath(f).name == "composer.json"):
        folder = _dirname(rel)
        req = _composer_requires(src.read_text(rel))
        if "laravel/framework" in req or f"{folder}/artisan".lstrip("/") in files:
            add("laravel", folder, rel)
        elif "symfony/framework-bundle" in req:
            add("symfony", folder, rel)
        elif any(k in req for k in ("yiisoft/yii2", "yiisoft/yii", "yiisoft/yii-web", "yiisoft/app")):
            add("yii", folder, rel)
        elif folder not in claimed:
            add("php", folder, rel)

    py_manifests = {f for f in files if PurePosixPath(f).name in {"requirements.txt", "pyproject.toml", "Pipfile"}}
    py_folders = {_dirname(f) for f in py_manifests} | {
        _dirname(f) for f in files if PurePosixPath(f).name == "manage.py"
    }
    for folder in sorted(py_folders):
        deps = _python_deps(src, folder, py_manifests)
        manage = f"{folder}/manage.py".lstrip("/")
        if "django" in deps or manage in files:
            add("django", folder, manage if manage in files else _first_in(py_manifests, folder))
        elif "fastapi" in deps:
            add("fastapi", folder, _first_in(py_manifests, folder))
        elif "flask" in deps:
            add("flask", folder, _first_in(py_manifests, folder))
        else:
            add("python", folder, _first_in(py_manifests, folder))

    for rel in sorted(f for f in files if PurePosixPath(f).name == "package.json"):
        folder = _dirname(rel)
        deps = _package_deps(src.read_text(rel))
        has_next_cfg = any(f"{folder}/next.config.{ext}".lstrip("/") in files for ext in ("js", "mjs", "ts", "cjs"))
        if "next" in deps or has_next_cfg:
            add("nextjs", folder, rel, deps.get("next"))
        elif folder not in claimed:  # a package.json inside a PHP/Python app is just its frontend tooling
            add("node", folder, rel)

    if not stacks and any(f.endswith(".php") for f in files):
        add("php", "", next(f for f in sorted(files) if f.endswith(".php")))
    return stacks


def _first_in(manifests: set[str], folder: str) -> str:
    return next(m for m in sorted(manifests) if _dirname(m) == folder)
