"""Mechanical guard for LESSONS «Правки кода с regex-экранированием»: a shell heredoc turns `\\t`, `\\b`, `\\n`
inside Python strings into real control characters. Ruff does not see them; this test does."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # every control character except tab and newline


def test_no_control_characters_in_python_sources() -> None:
    bad = []
    for p in sorted([*ROOT.glob("src/**/*.py"), *ROOT.glob("tests/**/*.py")]):
        for n, line in enumerate(p.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n"), 1):
            # leading tabs are recorded tool output (nft indents with tabs); a tab mid-line is a lost "\t"
            if CONTROL.search(line) or "\t" in line.lstrip("\t"):
                bad.append(f"{p.relative_to(ROOT)}:{n}")
    assert not bad, "real control characters (heredoc ate a backslash?): " + ", ".join(bad)
