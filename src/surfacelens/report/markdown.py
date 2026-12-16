"""Markdown report, handy for tickets and pull requests."""

from __future__ import annotations

from ..models import ScanResult


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(results: list[ScanResult]) -> str:
    out: list[str] = ["# SurfaceLens report", ""]
    for res in results:
        out += [
            f"## {res.target}",
            "",
            f"**Score {res.score}/100 (grade {res.grade})** · {res.started_at} · {res.duration_s:.1f}s",
            "",
            f"Profile: {res.profile}" if res.profile else "",
            "",
        ]
        if res.findings:
            out += ["| Severity | Finding | Evidence | Fix |", "|---|---|---|---|"]
            for f in res.sorted_findings():
                out.append(
                    f"| {str(f.severity).upper()} | {_cell(f.title)} | `{_cell(f.evidence[:120])}` "
                    f"| {_cell(f.remediation)} |"
                )
        else:
            out.append("No issues found.")
        if res.not_applicable:
            out += ["", "Not applicable to this profile:", ""]
            out += [f"- {_cell(f.title)} ({_cell(reason)})" for f, reason in res.not_applicable]
        for e in res.errors:
            out.append(f"\n> Check `{e.check}` failed: {_cell(e.message)}")
        out.append("")
    return "\n".join(out)
