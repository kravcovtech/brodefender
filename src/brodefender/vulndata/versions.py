"""Version comparison by the rules of each ecosystem (plan task 3.1, spec 7 p. 1).

* dpkg (Debian, Ubuntu) — epoch, upstream and revision with ``~`` sorting first;
* rpm (AlmaLinux, Rocky, RHEL) — epoch:version-release with ``rpmvercmp`` segments;
* semver (npm) — prereleases sort before the release;
* PEP 440 (PyPI) — via ``packaging``;
* Composer (Packagist) — numeric parts plus stability (dev < alpha < beta < RC < stable);
* generic dotted numbers (Bitrix modules, WordPress plugins).

A distribution backport (``1.18.0-6ubuntu14.4``) is compared as a whole package version, never
by its upstream part alone.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

Cmp = Callable[[str, str], int]


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


# ------------------------------------------------------------------ dpkg


def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) else 0
            bc = _dpkg_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return _sign(ac - bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return _sign(first_diff)
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    upstream, _, revision = v.rpartition("-")
    if not upstream:
        upstream, revision = revision, ""
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a.strip())
    eb, ub, rb = _dpkg_split(b.strip())
    if ea != eb:
        return _sign(ea - eb)
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


# ------------------------------------------------------------------ rpm


_RPM_SEG = re.compile(r"(\d+|[a-zA-Z]+|~|\^)")


def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    sa = _RPM_SEG.findall(a)
    sb = _RPM_SEG.findall(b)
    i = 0
    while True:
        xa = sa[i] if i < len(sa) else None
        xb = sb[i] if i < len(sb) else None
        # tilde sorts before everything, even the end of the string
        if xa == "~" or xb == "~":
            if xa != "~":
                return 1
            if xb != "~":
                return -1
            i += 1
            continue
        # caret sorts after the end of the string but before any other segment
        if xa == "^" or xb == "^":
            if xa is None:
                return -1
            if xb is None:
                return 1
            if xa != "^":
                return 1
            if xb != "^":
                return -1
            i += 1
            continue
        if xa is None or xb is None:
            return 0 if xa == xb else (1 if xb is None else -1)
        if xa.isdigit() != xb.isdigit():
            return 1 if xa.isdigit() else -1
        if xa.isdigit():
            na, nb = int(xa), int(xb)
            if na != nb:
                return _sign(na - nb)
        elif xa != xb:
            return 1 if xa > xb else -1
        i += 1


def _rpm_split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    version, _, release = v.partition("-")
    return epoch, version, release


def rpm_compare(a: str, b: str) -> int:
    ea, va, ra = _rpm_split(a.strip())
    eb, vb, rb = _rpm_split(b.strip())
    if ea != eb:
        return _sign(ea - eb)
    c = rpmvercmp(va, vb)
    if c or not ra or not rb:  # a version without release matches any release of it
        return c
    return rpmvercmp(ra, rb)


# ------------------------------------------------------------------ semver (npm)


_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _pre_key(pre: str | None) -> tuple:
    if pre is None:
        return (1,)  # a release sorts after all its prereleases
    parts = []
    for p in pre.split("."):
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return (0, tuple(parts))


def semver_compare(a: str, b: str) -> int:
    ma, mb = _SEMVER.match(a.strip()), _SEMVER.match(b.strip())
    if not ma or not mb:
        return generic_compare(a, b)
    ka = (tuple(int(x or 0) for x in ma.groups()[:3]), _pre_key(ma.group(4)))
    kb = (tuple(int(x or 0) for x in mb.groups()[:3]), _pre_key(mb.group(4)))
    return (ka > kb) - (ka < kb)


# ------------------------------------------------------------------ PEP 440


def pep440_compare(a: str, b: str) -> int:
    try:
        va, vb = Version(a), Version(b)
    except InvalidVersion:
        return generic_compare(a, b)
    return (va > vb) - (va < vb)


# ------------------------------------------------------------------ Composer and generic


_STABILITY = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "": 4, "stable": 4, "pl": 5, "p": 5, "patch": 5}
_COMPOSER = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-._]?(dev|alpha|beta|rc|stable|pl|patch|a|b|p)\.?(\d*))?", re.I)


def composer_compare(a: str, b: str) -> int:
    def key(v: str) -> tuple:
        m = _COMPOSER.match(v.strip())
        if not m:
            return ((), -1, 0)
        nums = tuple(int(x) for x in m.group(1).split("."))
        nums = nums + (0,) * (4 - len(nums))
        stab = _STABILITY.get((m.group(2) or "").lower(), 4)
        return (nums, stab, int(m.group(3) or 0))

    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def generic_compare(a: str, b: str) -> int:
    """Dotted numbers; non-numeric tails compared as text (Bitrix modules, WP plugins)."""

    def key(v: str) -> tuple:
        parts = re.findall(r"\d+|[A-Za-z]+", v)
        return tuple((0, int(p), "") if p.isdigit() else (-1, 0, p.lower()) for p in parts)

    ka, kb = key(a), key(b)
    n = max(len(ka), len(kb))
    ka += ((0, 0, ""),) * (n - len(ka))
    kb += ((0, 0, ""),) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def comparator(ecosystem: str) -> Cmp:
    base = ecosystem.split(":", 1)[0]
    return {
        "Debian": dpkg_compare,
        "Ubuntu": dpkg_compare,
        "AlmaLinux": rpm_compare,
        "Rocky Linux": rpm_compare,
        "Red Hat": rpm_compare,
        "Oracle Linux": rpm_compare,
        "Amazon Linux": rpm_compare,
        "Alpine": generic_compare,
        "npm": semver_compare,
        "Go": semver_compare,
        "crates.io": semver_compare,
        "RubyGems": generic_compare,
        "GitHub Actions": semver_compare,
        "PyPI": pep440_compare,
        "Packagist": composer_compare,
    }.get(base, generic_compare)


# ------------------------------------------------------------------ ranges


def satisfies(version: str, spec: str, cmp: Cmp = generic_compare) -> bool:
    """``spec`` like ``">=21.0.0,<21.200.100"`` (used by the reference data files)."""
    for clause in (c.strip() for c in spec.split(",") if c.strip()):
        m = re.match(r"^(<=|>=|<|>|==|=)?\s*(.+)$", clause)
        if not m:
            return False
        op, ref = m.group(1) or "==", m.group(2)
        c = cmp(version, ref)
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0, "=": c == 0}[op]
        if not ok:
            return False
    return True


def osv_affected(version: str, ranges: Iterable[dict], versions: Iterable[str], cmp: Cmp) -> bool:
    """OSV evaluation for ECOSYSTEM/SEMVER ranges (GIT ranges are ignored) and explicit versions."""
    if any(cmp(version, v) == 0 for v in versions):
        return True
    for rng in ranges:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        affected = False
        for kind, ref in _sorted_events(rng.get("events", []), cmp):
            if kind == "introduced" and (ref == "0" or cmp(version, ref) >= 0):
                affected = True
            elif (kind == "fixed" and cmp(version, ref) >= 0) or (kind == "last_affected" and cmp(version, ref) > 0):
                affected = False
        if affected:
            return True
    return False


def osv_fixed_for(version: str, ranges: Iterable[dict], cmp: Cmp) -> str | None:
    """The first ``fixed`` version above ``version`` in the range that affects it."""
    best: str | None = None
    for rng in ranges:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        for kind, ref in _sorted_events(rng.get("events", []), cmp):
            if kind == "fixed" and cmp(version, ref) < 0:
                if best is None or cmp(ref, best) < 0:
                    best = ref
                break
    return best


def _sorted_events(events: list[dict], cmp: Cmp) -> list[tuple[str, str]]:
    flat = [(k, v) for e in events for k, v in e.items() if k in ("introduced", "fixed", "last_affected")]

    def order(x: tuple[str, str], y: tuple[str, str]) -> int:
        if x[1] == "0" and y[1] != "0":
            return -1
        if y[1] == "0" and x[1] != "0":
            return 1
        return cmp(x[1], y[1])

    return sorted(flat, key=cmp_to_key(order))
