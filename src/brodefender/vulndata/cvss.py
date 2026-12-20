"""CVSS v3.x base score from a vector string (FIRST CVSS v3.1 specification, section 7).

OSV gives vectors, not scores. CVSS v4 vectors need FIRST's lookup tables and are not scored
here; callers fall back to the distribution's own rating (:func:`rating_score`).
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def base_score(vector: str) -> float | None:
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        pr = (_PR_C if changed else _PR_U)[m["PR"]]
        expl = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10)) if changed else _roundup(min(impact + expl, 10))


# Distribution ratings when no v3 vector is given (Ubuntu priority, Debian urgency, Red Hat/Alma severity).
_RATING = {
    "critical": 9.0,
    "high": 7.5,
    "important": 7.5,
    "medium": 5.0,
    "moderate": 5.0,
    "low": 3.0,
    "negligible": 1.0,
    "unimportant": 0.0,
}


def rating_score(rating: str | None) -> float | None:
    return _RATING.get((rating or "").strip().lower())
