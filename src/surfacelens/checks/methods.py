"""Dangerous HTTP methods (active)."""

from __future__ import annotations

from ..models import Finding, Severity
from . import Context, check

MARKER = "X-SurfaceLens-Trace"


@check("methods", active=True, description="TRACE method enabled (cross-site tracing)")
def run(ctx: Context) -> list[Finding]:
    r = ctx.http.request("TRACE", ctx.target.url, headers={MARKER: "1"})
    if r.status == 200 and MARKER.lower() in r.text.lower():
        return [
            Finding(
                id="methods.trace",
                title="TRACE method is enabled",
                severity=Severity.LOW,
                description="TRACE echoes request headers back, which can expose cookies or auth headers to scripts.",
                remediation="Disable TRACE at the web server (e.g. TraceEnable off).",
                evidence=f"TRACE {ctx.target.url} -> 200 with echoed headers",
                cwe=693,
            )
        ]
    return []
