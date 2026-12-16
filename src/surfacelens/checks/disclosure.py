"""Information disclosure through response headers."""

from __future__ import annotations

import re

from ..models import Finding, Severity
from . import Context, check

VERSION = re.compile(r"\d+\.\d+")
LEAKY = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")


@check("disclosure", description="Software versions leaked in headers")
def run(ctx: Context) -> list[Finding]:
    leaks = [f"{h}: {v}" for h in LEAKY if (v := ctx.home.header(h)) and (VERSION.search(v) or h != "Server")]
    if not leaks:
        return []
    return [
        Finding(
            id="disclosure.version_headers",
            title="Server software and versions are disclosed",
            severity=Severity.LOW,
            description="Exact versions let attackers match the stack against known CVEs in seconds.",
            remediation="Remove or genericise these headers at the web server or reverse proxy.",
            evidence="; ".join(leaks),
            cwe=200,
        )
    ]
