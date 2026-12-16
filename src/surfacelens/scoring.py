"""Turn findings into a 0-100 score and a letter grade.

The model is deliberately simple and explainable: every finding costs a fixed
number of points by severity, and repeated findings of the same severity cost
less each time so one noisy category cannot sink the whole score.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from .models import Finding, Severity

PENALTY = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def score(findings: Iterable[Finding]) -> int:
    seen: Counter[Severity] = Counter()
    total = 0.0
    for f in sorted(findings, key=lambda f: -f.severity):
        # 1st finding of a severity costs 100 %, the 2nd 70 %, the 3rd 49 %...
        total += PENALTY[f.severity] * (0.7 ** seen[f.severity])
        seen[f.severity] += 1
    return max(0, round(100 - total))


def grade(value: int) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
        if value >= threshold:
            return letter
    return "F"
