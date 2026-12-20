"""Mechanical public-release hygiene guard for BroDefender.

Ensures no removed third-party feeds, legacy internal brand identifiers, or private research
document codes leak into shipped source code, reference data, tests, or IDE plugin bundles.
Optional private terms can be passed locally via ``BRODEFENDER_PRIVATE_DENYLIST`` (comma-separated)
or an untracked ``.brodefender-hygiene.local`` file (one term per line).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("removed third-party personal feed", re.compile(r"\bwebsec(?:\.in)?\b", re.I)),
    ("legacy package/CLI name", re.compile(r"\b(?:guard_mcp|guard-mcp|guard-audit|guard_home)\b")),
    ("legacy env variable", re.compile(r"\bGUARD_(?:HOME|OFFLINE|WEBSEC_URL)\b")),
    ("legacy finding prefix", re.compile(r"\bGRD-[A-Z]+-\d{2}\b")),
    ("legacy schema domain", re.compile(r"guard\.local")),
    ("old brand name (pre-rename)", re.compile(r"\bbrodefend\b", re.I)),
    ("internal document code in rule sources", re.compile(r'sources=\([^)]*"(?:CAT|MET|MOD|SPEC|ВНЕ)\b')),
)

SCAN_ROOTS = ("src", "tests", "plugins", "skills", "feeds_builder")
TEXT_SUFFIXES = {".py", ".yaml", ".yml", ".json", ".md", ".toml", ".sh", ".ps1"}


def _extra_private_patterns() -> list[tuple[str, re.Pattern[str]]]:
    terms: list[str] = []
    env_raw = os.environ.get("BRODEFENDER_PRIVATE_DENYLIST", "")
    terms.extend(t.strip() for t in env_raw.split(",") if t.strip())
    local_file = ROOT / ".brodefender-hygiene.local"
    if local_file.is_file():
        terms.extend(
            ln.strip()
            for ln in local_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        )
    return [(f"local private term ({t[:2]}…)", re.compile(rf"\b{re.escape(t)}\b", re.I)) for t in terms]


def _iter_files() -> list[Path]:
    out: list[Path] = []
    this = Path(__file__).resolve()
    for base in SCAN_ROOTS:
        d = ROOT / base
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*")):
            if not p.is_file() or p.resolve() == this:
                continue
            if "__pycache__" in p.parts or ".brodefender" in p.parts or p.suffix.lower() not in TEXT_SUFFIXES:
                continue
            out.append(p)
    return out


def test_no_private_or_legacy_traces() -> None:
    patterns = [*FORBIDDEN_PATTERNS, *_extra_private_patterns()]
    hits: list[str] = []
    for p in _iter_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            for label, rx in patterns:
                if rx.search(line):
                    hits.append(f"{p.relative_to(ROOT).as_posix()}:{n} ({label})")
    assert not hits, "public hygiene violations:\n" + "\n".join(hits[:40])
