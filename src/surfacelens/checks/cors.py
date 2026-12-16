"""CORS misconfiguration (active): reflected or null origins with credentials."""

from __future__ import annotations

from ..models import Finding, Severity
from . import Context, check

EVIL = "https://surfacelens-probe.example"


@check("cors", active=True, description="Cross-origin resource sharing policy")
def run(ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    for origin, label in ((EVIL, "an arbitrary origin"), ("null", "the 'null' origin")):
        r = ctx.http.get(ctx.target.url, headers={"Origin": origin})
        allowed = r.header("Access-Control-Allow-Origin")
        creds = (r.header("Access-Control-Allow-Credentials") or "").lower() == "true"
        if allowed != origin:
            continue
        findings.append(
            Finding(
                id=f"cors.reflects_{'null' if origin == 'null' else 'origin'}",
                title=f"CORS trusts {label}" + (" with credentials" if creds else ""),
                severity=Severity.HIGH if creds else Severity.LOW,
                description=(
                    "Any website can read authenticated responses from this origin on behalf of a logged-in visitor."
                    if creds
                    else "Any website can read responses from this origin."
                ),
                remediation="Allow-list exact trusted origins; never reflect the Origin header or accept 'null'.",
                evidence=f"Origin: {origin} -> Access-Control-Allow-Origin: {allowed}; credentials={creds}",
                references=("https://portswigger.net/web-security/cors",),
                cwe=942,
            )
        )
    return findings
