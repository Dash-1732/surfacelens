"""Human-readable terminal output with optional ANSI colours."""

from __future__ import annotations

import os
import sys

from ..models import ScanResult, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"


def use_color(stream=sys.stdout) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ


def render_console(results: list[ScanResult], color: bool | None = None) -> str:
    color = use_color() if color is None else color

    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    lines: list[str] = []
    for res in results:
        lines.append(
            c(BOLD, f"\n{res.target}")
            + f"  score {res.score}/100  grade {res.grade}"
            + c(DIM, f"  ({res.duration_s:.1f}s, {len(res.checks_run)} checks)")
        )
        if res.profile:
            lines.append(c(DIM, f"  profile: {res.profile}"))
        if not res.findings and not res.errors:
            lines.append("  No issues found.")
        for f in res.sorted_findings():
            tag = c(COLORS[f.severity], f"{str(f.severity).upper():<8}")
            lines.append(f"  {tag} {f.title}")
            if f.evidence:
                lines.append(c(DIM, f"           {f.evidence[:160]}"))
            if f.remediation:
                lines.append(f"           fix: {f.remediation}")
        for f, reason in res.not_applicable:
            lines.append(c(DIM, f"  n/a      {f.title} ({reason})"))
        for e in res.errors:
            lines.append(c(DIM, f"  error    [{e.check}] {e.message}"))
        counts = res.counts()
        lines.append(c(DIM, "  " + ", ".join(f"{n} {k}" for k, n in reversed(counts.items()) if n)))
    return "\n".join(lines) + "\n"
