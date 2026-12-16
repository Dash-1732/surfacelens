"""security.txt (RFC 9116): a way for researchers to report vulnerabilities."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Finding, Severity
from . import Context, check


def evaluate_security_txt(status: int, body: str, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    if status != 200 or "contact:" not in body.lower():
        return [
            Finding(
                id="securitytxt.missing",
                title="No security.txt",
                severity=Severity.INFO,
                description="Researchers who find a flaw have no published way to report it.",
                remediation="Publish /.well-known/security.txt with Contact and Expires fields (RFC 9116).",
                references=("https://securitytxt.org/",),
            )
        ]
    m = re.search(r"^\s*expires:\s*(\S+)", body, re.I | re.M)
    if not m:
        return [
            Finding(
                id="securitytxt.no_expires",
                title="security.txt has no Expires field",
                severity=Severity.INFO,
                description="Expires is required by RFC 9116.",
                remediation="Add an Expires date less than a year ahead.",
            )
        ]
    try:
        expires = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
    except ValueError:
        return []
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires < now:
        return [
            Finding(
                id="securitytxt.expired",
                title="security.txt has expired",
                severity=Severity.LOW,
                description="An expired file signals the contact may be stale.",
                remediation="Update the Expires field and check the contact still works.",
                evidence=m.group(0).strip(),
            )
        ]
    return []


@check("securitytxt", description="RFC 9116 security.txt")
def run(ctx: Context) -> list[Finding]:
    r = ctx.http.get(f"{ctx.target.origin}/.well-known/security.txt")
    return evaluate_security_txt(r.status, r.text)
