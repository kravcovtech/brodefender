"""Lock files → installed dependency versions, production tree only (plan task 5.2, spec С7 п. 6).

Each parser returns :class:`Dep` with ``dev`` set from the lock file itself where the format records it
(composer ``packages-dev``, npm ``dev``, Pipfile ``develop``, poetry ``category``/``groups``, pnpm ``dev``)
or from a walk of the dependency graph from the manifest's production roots (yarn, pnpm 9, uv, new
poetry). When dev and production cannot be told apart, the lock is reported as unusable — a dev
dependency must never become a finding by accident.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

import yaml

from brodefender.i18n import tr

LOCK_NAMES = (
    "composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
    "uv.lock", "requirements.txt", "go.mod", "Cargo.lock", "Gemfile.lock",
)  # fmt: skip
MANIFEST_FOR = {
    "composer.lock": "composer.json", "package-lock.json": "package.json", "yarn.lock": "package.json",
    "pnpm-lock.yaml": "package.json", "poetry.lock": "pyproject.toml", "Pipfile.lock": "Pipfile",
    "uv.lock": "pyproject.toml", "requirements.txt": None,
    "go.mod": None, "Cargo.lock": "Cargo.toml", "Gemfile.lock": "Gemfile",
}  # fmt: skip
ECOSYSTEM = {
    "composer.lock": "Packagist", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "poetry.lock": "PyPI", "Pipfile.lock": "PyPI", "uv.lock": "PyPI", "requirements.txt": "PyPI",
    "go.mod": "Go", "Cargo.lock": "crates.io", "Gemfile.lock": "RubyGems",
}  # fmt: skip


@dataclass(frozen=True)
class Dep:
    ecosystem: str
    name: str
    version: str
    dev: bool


@dataclass
class LockResult:
    path: str  # relative path of the lock file
    ecosystem: str
    deps: list[Dep] = field(default_factory=list)
    error: str | None = None  # the lock could not be used: why
    skipped: int = 0  # entries without a release version (git, path, dev-branch)


class LockError(ValueError):
    pass


def canonical(ecosystem: str, name: str) -> str:
    """PyPI names compare by PEP 503 normal form; others as is."""
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


_RELEASE = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+.~]?[0-9A-Za-z.\-+]*)?$")


def _release(v: str | None) -> str | None:
    if not v:
        return None
    v = v.strip().lstrip("=").strip()
    if not _RELEASE.match(v):
        return None
    return v[1:] if v[:1] == "v" and v[1:2].isdigit() else v


# ------------------------------------------------------------------ PHP


def composer(text: str, _manifest: str | None) -> tuple[list[Dep], int]:
    data = json.loads(text)
    out, skipped = [], 0
    for key, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(key) or []:
            v = _release(p.get("version"))
            if v is None:
                skipped += 1
                continue
            out.append(Dep("Packagist", p["name"], v, dev))
    return out, skipped


# ------------------------------------------------------------------ npm


def _npm_name(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def package_lock(text: str, _manifest: str | None) -> tuple[list[Dep], int]:
    data = json.loads(text)
    out, skipped = [], 0
    if isinstance(data.get("packages"), dict):
        for key, p in data["packages"].items():
            if not key or p.get("link") or "node_modules/" not in key:
                continue
            v = _release(p.get("version"))
            if v is None:
                skipped += 1
                continue
            out.append(Dep("npm", p.get("name") or _npm_name(key), v, bool(p.get("dev") or p.get("devOptional"))))
        return out, skipped

    def walk(deps: dict) -> None:
        nonlocal skipped
        for name, p in deps.items():
            v = _release(p.get("version"))
            if v is None:
                skipped += 1
            else:
                out.append(Dep("npm", name, v, bool(p.get("dev"))))
            walk(p.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return out, skipped


def _prod_roots(manifest: str | None) -> dict[str, str]:
    """Production roots of package.json: name → range (dependencies, optional, peer)."""
    if manifest is None:
        raise LockError(
            tr(
                "рядом нет package.json — dev-зависимости не отделить",
                "no adjacent package.json — cannot separate dev dependencies",
            )
        )
    data = json.loads(manifest)
    roots: dict[str, str] = {}
    for key in ("peerDependencies", "optionalDependencies", "dependencies"):
        roots.update({k: str(v) for k, v in (data.get(key) or {}).items()})
    return roots


def _walk(roots: set[str], edges: dict[str, set[str]]) -> set[str]:
    seen, todo = set(), list(roots)
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        todo.extend(edges.get(n, ()))
    return seen


_YARN_DESC = re.compile(r'^"?((?:@[^@/"\s]+/)?[^@"\s,]+)@')


def yarn_lock(text: str, manifest: str | None) -> tuple[list[Dep], int]:
    """yarn v1 and berry: entries keyed by descriptors, production = reachable from package.json roots."""
    roots = _prod_roots(manifest)
    entries: list[tuple[set[str], str | None, set[str]]] = []  # (descriptors, version, dependency descriptors)
    cur: tuple[set[str], list, set[str]] | None = None
    in_deps = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0:
            if line.startswith("__metadata"):
                cur = None
                continue
            descs = {d.strip().strip('"') for d in line.rstrip(":").split(",")}
            cur = (descs, [None], set())
            entries.append((cur[0], None, cur[2]))
            in_deps = False
            continue
        if cur is None:
            continue
        if indent == 2:
            in_deps = line.rstrip(":") in ("dependencies", "optionalDependencies")
            m = re.match(r'^version:?\s+"?([^"\s]+)"?$', line)
            if m:
                entries[-1] = (cur[0], m.group(1), cur[2])
            continue
        if indent >= 4 and in_deps:
            m = re.match(r'^"?((?:@[^@/"\s]+/)?[^"\s:]+)"?:?\s+"?([^"]+?)"?$', line)
            if m:
                cur[2].add(f"{m.group(1)}@{m.group(2)}")
    by_desc: dict[str, int] = {}
    for i, (descs, _v, _d) in enumerate(entries):
        for d in descs:
            by_desc[d] = i
            by_desc[d.replace("@npm:", "@", 1)] = i
    edges = {str(i): {str(by_desc[d]) for d in deps if d in by_desc or d.replace("@npm:", "@", 1) in by_desc}
             for i, (_s, _v, deps) in enumerate(entries)}  # fmt: skip
    wanted = {f"{n}@{r}" for n, r in roots.items()} | {f"{n}@npm:{r}" for n, r in roots.items()}
    root_idx = {str(i) for i, (descs, _v, _d) in enumerate(entries) if descs & wanted}
    prod = _walk(root_idx, edges)
    out, skipped = [], 0
    for i, (descs, ver, _d) in enumerate(entries):
        m = next((_YARN_DESC.match(d) for d in sorted(descs) if _YARN_DESC.match(d)), None)
        v = _release(ver)
        if m is None or v is None or any("@workspace:" in d or "@link:" in d or "@patch:" in d for d in descs):
            skipped += 1
            continue
        out.append(Dep("npm", m.group(1), v, str(i) not in prod))
    return out, skipped


def _pnpm_key(key: str) -> tuple[str, str] | None:
    k = key.lstrip("/")
    k = re.sub(r"\(.*\)$", "", k)
    m = re.match(r"^((?:@[^/]+/)?[^@/]+)[@/]([^/@]+)$", k)
    return (m.group(1), m.group(2)) if m else None


def pnpm_lock(text: str, manifest: str | None) -> tuple[list[Dep], int]:
    data = yaml.safe_load(text) or {}
    pkgs = data.get("packages") or {}
    out, skipped = [], 0
    has_dev_flag = any(isinstance(p, dict) and "dev" in p for p in pkgs.values())
    if has_dev_flag:  # lockfile v5/v6
        for key, p in pkgs.items():
            nv = _pnpm_key(key)
            v = _release(nv[1]) if nv else None
            if nv is None or v is None:
                skipped += 1
                continue
            out.append(Dep("npm", nv[0], v, bool(p.get("dev"))))
        return out, skipped
    # lockfile v9: graph from importers through snapshots
    snaps = data.get("snapshots") or pkgs

    def ref(name: str, version: str) -> str:
        return f"{name}@{version}"

    edges: dict[str, set[str]] = {}
    for key, s in snaps.items():
        nv = _pnpm_key(key)
        if nv is None:
            continue
        deps = {**((s or {}).get("dependencies") or {}), **((s or {}).get("optionalDependencies") or {})}
        edges[ref(*nv)] = {ref(n, re.sub(r"\(.*\)$", "", str(v))) for n, v in deps.items()}
    roots: set[str] = set()
    for imp in (data.get("importers") or {}).values():
        for key in ("dependencies", "optionalDependencies"):
            for n, spec in (imp.get(key) or {}).items():
                v = spec.get("version") if isinstance(spec, dict) else spec
                roots.add(ref(n, re.sub(r"\(.*\)$", "", str(v))))
    if not data.get("importers"):
        raise LockError(
            tr(
                "в pnpm-lock.yaml нет importers — dev-зависимости не отделить",
                "no importers in pnpm-lock.yaml — cannot separate dev dependencies",
            )
        )
    prod = _walk(roots, edges)
    for key in pkgs:
        nv = _pnpm_key(key)
        v = _release(nv[1]) if nv else None
        if nv is None or v is None:
            skipped += 1
            continue
        out.append(Dep("npm", nv[0], v, ref(*nv) not in prod))
    return out, skipped


# ------------------------------------------------------------------ Python


def pipfile_lock(text: str, _manifest: str | None) -> tuple[list[Dep], int]:
    data = json.loads(text)
    out, skipped = [], 0
    for key, dev in (("default", False), ("develop", True)):
        for name, p in (data.get(key) or {}).items():
            v = _release((p or {}).get("version"))
            if v is None:
                skipped += 1
                continue
            out.append(Dep("PyPI", name, v, dev))
    return out, skipped


def _py_roots(manifest: str | None) -> set[str]:
    if manifest is None:
        raise LockError(
            tr(
                "рядом нет pyproject.toml — dev-зависимости не отделить",
                "no adjacent pyproject.toml — cannot separate dev dependencies",
            )
        )
    data = tomllib.loads(manifest)
    deps = list(data.get("project", {}).get("dependencies", []))
    for extra in (data.get("project", {}).get("optional-dependencies") or {}).values():
        deps += list(extra)
    poetry = data.get("tool", {}).get("poetry", {})
    deps += [k for k in (poetry.get("dependencies") or {}) if k.lower() != "python"]
    deps += list(((poetry.get("group") or {}).get("main") or {}).get("dependencies", {}).keys())
    return {canonical("PyPI", re.split(r"[<>=!~\[; (]", d.strip(), maxsplit=1)[0]) for d in deps if d.strip()}


def poetry_lock(text: str, manifest: str | None) -> tuple[list[Dep], int]:
    data = tomllib.loads(text)
    pkgs = data.get("package") or []
    out, skipped = [], 0
    marked = all("category" in p or "groups" in p for p in pkgs) and pkgs
    prod: set[str] | None = None
    if not marked:
        edges = {canonical("PyPI", p["name"]): {canonical("PyPI", d) for d in (p.get("dependencies") or {})}
                 for p in pkgs}  # fmt: skip
        prod = _walk(_py_roots(manifest), edges)
    for p in pkgs:
        v = _release(p.get("version"))
        if v is None or (p.get("source") or {}).get("type") in ("git", "directory", "file", "url"):
            skipped += 1
            continue
        if prod is not None:
            dev = canonical("PyPI", p["name"]) not in prod
        elif "groups" in p:
            dev = "main" not in (p.get("groups") or [])
        else:
            dev = p.get("category") != "main"
        out.append(Dep("PyPI", p["name"], v, dev))
    return out, skipped


def uv_lock(text: str, _manifest: str | None) -> tuple[list[Dep], int]:
    data = tomllib.loads(text)
    pkgs = data.get("package") or []
    local = [p for p in pkgs if any(k in (p.get("source") or {}) for k in ("editable", "virtual", "directory"))]
    if not local:
        raise LockError(
            tr(
                "в uv.lock не найден пакет проекта — dev-зависимости не отделить",
                "project package not found in uv.lock — cannot separate dev dependencies",
            )
        )
    edges: dict[str, set[str]] = {}
    for p in pkgs:
        names = {canonical("PyPI", d["name"]) for d in p.get("dependencies") or []}
        for extra in (p.get("optional-dependencies") or {}).values():
            names |= {canonical("PyPI", d["name"]) for d in extra}
        edges[canonical("PyPI", p["name"])] = names
    prod = _walk({canonical("PyPI", p["name"]) for p in local}, edges)
    out, skipped = [], 0
    for p in pkgs:
        if p in local:
            continue
        v = _release(p.get("version"))
        if v is None or "registry" not in (p.get("source") or {}):
            skipped += 1
            continue
        out.append(Dep("PyPI", p["name"], v, canonical("PyPI", p["name"]) not in prod))
    return out, skipped


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][^\s;#,]*)")


def requirements(text: str, _manifest: str | None, dev: bool = False) -> tuple[list[Dep], int]:
    out, skipped = [], 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = _REQ.match(s)
        if m is None:
            skipped += 1  # not pinned: the installed version is unknown
            continue
        out.append(Dep("PyPI", m.group(1), m.group(2), dev))
    return out, skipped


# ------------------------------------------------------------------ Go / Rust / Ruby / GitHub Actions


_GO_REQ = re.compile(r"^\s*([A-Za-z0-9._/-]+)\s+(v\d+\.\d+\.\d+[^\s]*)(.*)$")


def go_mod(text: str, _manifest: str | None) -> tuple[list[Dep], int]:
    """Parse ``go.mod`` require directives into Go OSV dependencies."""
    out: list[Dep] = []
    skipped = 0
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
        elif not in_block:
            continue
        m = _GO_REQ.match(line)
        if not m:
            skipped += 1
            continue
        mod, ver = m.group(1), m.group(2)
        v = _release(ver)
        if v is None:
            skipped += 1
            continue
        out.append(Dep("Go", mod, v, False))
    return out, skipped


def cargo_lock(text: str, manifest: str | None) -> tuple[list[Dep], int]:
    """Parse ``Cargo.lock`` (TOML); excludes dev-only roots when ``Cargo.toml`` is present."""
    data = tomllib.loads(text)
    pkgs = data.get("package") or []
    dev_only: set[str] = set()
    if manifest:
        try:
            mdata = tomllib.loads(manifest)
        except tomllib.TOMLDecodeError:
            mdata = {}
        prod_roots = set((mdata.get("dependencies") or {}).keys())
        dev_roots = set((mdata.get("dev-dependencies") or {}).keys())
        dev_only = dev_roots - prod_roots
    out: list[Dep] = []
    skipped = 0
    for p in pkgs:
        if not isinstance(p, dict) or not p.get("source"):
            continue  # workspace/root crate itself
        name = str(p.get("name") or "")
        v = _release(p.get("version"))
        if not name or v is None:
            skipped += 1
            continue
        out.append(Dep("crates.io", name, v, name in dev_only))
    return out, skipped


_GEM_SPEC = re.compile(r"^    ([A-Za-z0-9_.-]+)\s+\((\d[^)\s]*)\)$")
_GEMFILE_DEV = re.compile(r"group\s+[^#\n]*(?::development|:test).*?^end\b", re.M | re.S)
_GEM_DECL = re.compile(r"""gem\s+["']([A-Za-z0-9_.-]+)["']""")


def gemfile_lock(text: str, manifest: str | None) -> tuple[list[Dep], int]:
    """Parse ``Gemfile.lock`` specs; marks dev/test-only gems when ``Gemfile`` is present."""
    dev_only: set[str] = set()
    if manifest:
        dev_blocks = _GEMFILE_DEV.findall(manifest)
        non_dev = _GEMFILE_DEV.sub("", manifest)
        dev_names = {m.group(1) for blk in dev_blocks for m in _GEM_DECL.finditer(blk)}
        prod_names = {m.group(1) for m in _GEM_DECL.finditer(non_dev)}
        dev_only = dev_names - prod_names
    out: list[Dep] = []
    in_specs = False
    for line in text.splitlines():
        if line == "  specs:":
            in_specs = True
            continue
        if in_specs and line and not line.startswith("    "):
            in_specs = False
        if not in_specs:
            continue
        m = _GEM_SPEC.match(line)
        if m:
            out.append(Dep("RubyGems", m.group(1), m.group(2), m.group(1) in dev_only))
    return out, 0


_GH_USES = re.compile(
    r"""^\s*-?\s*uses:\s*["']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@\s"']+)?@(v?\d+(?:\.\d+)*)["']?""", re.M
)


def github_actions(rel: str, text: str) -> LockResult:
    """Extract version-pinned GitHub Actions (``uses: owner/repo@vX.Y.Z``) for OSV ``GitHub Actions``."""
    res = LockResult(rel, "GitHub Actions")
    seen: set[tuple[str, str]] = set()
    for m in _GH_USES.finditer(text):
        name, ref = m.group(1), m.group(2)
        v = _release(ref)
        if v is None or (name, v) in seen:
            continue
        seen.add((name, v))
        res.deps.append(Dep("GitHub Actions", name, v, False))
    return res


PARSERS: dict[str, Callable[[str, str | None], tuple[list[Dep], int]]] = {
    "composer.lock": composer, "package-lock.json": package_lock, "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock, "poetry.lock": poetry_lock, "Pipfile.lock": pipfile_lock, "uv.lock": uv_lock,
    "requirements.txt": requirements, "go.mod": go_mod, "Cargo.lock": cargo_lock, "Gemfile.lock": gemfile_lock,
}  # fmt: skip


def parse(rel: str, text: str | None, manifest: str | None) -> LockResult:
    name = PurePosixPath(rel).name
    res = LockResult(rel, ECOSYSTEM[name])
    if text is None:
        res.error = tr(
            "файл не прочитан (больше лимита или нет прав)",
            "file could not be read (exceeds size limit or permission denied)",
        )
        return res
    try:
        res.deps, res.skipped = PARSERS[name](text, manifest)
    except LockError as e:
        res.error = str(e)
    except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError, tomllib.TOMLDecodeError) as e:
        res.error = tr(f"формат не разобран ({type(e).__name__})", f"format could not be parsed ({type(e).__name__})")
    return res
