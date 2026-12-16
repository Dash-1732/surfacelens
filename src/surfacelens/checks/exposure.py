"""Sensitive files left on the web root (active).

Every probe is confirmed with a content signature, and a random path is
requested first so that "soft 404" servers (200 for everything) do not produce
false positives.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

from ..models import Finding, Measurement, Severity
from . import Context, check


@dataclass(frozen=True)
class Probe:
    path: str
    signature: re.Pattern[str]
    title: str
    severity: Severity
    impact: str
    cwe: int = 538


PROBES = (
    Probe(
        "/.git/HEAD",
        re.compile(r"^ref: refs/heads/", re.M),
        "Git repository exposed",
        Severity.HIGH,
        "The full source code and its history (often with secrets) can be downloaded.",
        527,
    ),
    Probe(
        "/.env",
        re.compile(r"^[A-Z][A-Z0-9_]{2,}=", re.M),
        "Environment file (.env) exposed",
        Severity.CRITICAL,
        "Database passwords, API keys and signing secrets are readable by anyone.",
        538,
    ),
    Probe(
        "/.DS_Store",
        re.compile("Bud1"),
        ".DS_Store file exposed",
        Severity.LOW,
        "Leaks the names of files and folders in the directory.",
        538,
    ),
    Probe(
        "/server-status",
        re.compile(r"Apache Server Status", re.I),
        "Apache server-status is public",
        Severity.MEDIUM,
        "Shows live requests, client IPs and internal URLs.",
        200,
    ),
    Probe(
        "/phpinfo.php",
        re.compile(r"phpinfo\(\)|PHP Version", re.I),
        "phpinfo() page exposed",
        Severity.MEDIUM,
        "Reveals configuration, paths, loaded modules and environment variables.",
        200,
    ),
    Probe(
        "/backup.zip",
        re.compile("^PK\x03\x04"),
        "Backup archive downloadable",
        Severity.HIGH,
        "Backups usually contain source code, configuration and database dumps.",
        530,
    ),
    Probe(
        "/.svn/entries",
        re.compile(
            r"\A(?:8|9|10|12)\s*\n\s*\n?dir\n|\A(?:11|12)\s*\Z|\ASQLite format 3\x00"
        ),  # entries format, or wc.db
        "Subversion metadata exposed",
        Severity.HIGH,
        "Source code and history can be reconstructed.",
        527,
    ),
)


@check("exposure", active=True, description="Exposed .git, .env, backups, status pages")
def run(ctx: Context) -> list[Finding]:
    base = ctx.target.origin
    canary = ctx.http.get(f"{base}/{secrets.token_hex(8)}.txt")
    soft_404 = canary.status == 200
    findings: list[Finding] = []
    for probe in PROBES:
        r = ctx.http.get(base + probe.path)
        if r.status != 200 or not probe.signature.search(r.body.decode("latin-1")):
            continue
        # a catch-all page that echoes the path differs from the canary by a few bytes only
        if soft_404 and (r.body == canary.body or abs(len(r.body) - len(canary.body)) <= len(probe.path) + 16):
            continue
        findings.append(
            Finding(
                id=f"exposure{probe.path.replace('/', '.').replace('..', '.')}",
                title=probe.title,
                severity=probe.severity,
                description=probe.impact,
                remediation=f"Remove {probe.path} from the web root and block dot-files at the server.",
                evidence=f"GET {probe.path} -> 200, content matches",
                cwe=probe.cwe,
            )
        )
    ctx.measure(
        Measurement(
            id="exposure.files",
            label="Sensitive files exposed",
            value=len(findings),
            display=f"{len(findings)} / {len(PROBES)}",
            ref_text="0",
            status="ok" if not findings else "bad",
            scale=(0, len(PROBES)),
            ref=(0, 0),
        )
    )
    return findings
