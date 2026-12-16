"""HTTP security headers, with a real Content-Security-Policy analysis."""

from __future__ import annotations

import re

from ..models import Finding, Severity
from . import Context, check

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
HSTS_MIN_AGE = 15_552_000  # 180 days


def parse_csp(value: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            policy.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return policy


def analyse_csp(value: str) -> list[Finding]:
    p = parse_csp(value)
    out: list[Finding] = []
    script = p.get("script-src") or p.get("default-src")

    def add(fid: str, title: str, sev: Severity, desc: str, fix: str) -> None:
        out.append(Finding(id=f"headers.csp.{fid}", title=title, severity=sev, description=desc,
                           remediation=fix, evidence=value[:300], references=("https://csp-evaluator.withgoogle.com/",),
                           cwe=1021 if fid == "frame" else 79))

    if script is None:
        add("no_script_policy", "CSP does not restrict scripts", Severity.MEDIUM,
            "Neither script-src nor default-src is set, so the policy offers no XSS protection.",
            "Add default-src 'self' (or a strict script-src with nonces).")
    else:
        nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        if "'unsafe-inline'" in script and not nonce_or_hash:
            add("unsafe_inline", "CSP allows inline scripts ('unsafe-inline')", Severity.MEDIUM,
                "Inline script execution defeats the main purpose of CSP against XSS.",
                "Move inline scripts to files, or use nonces/hashes with 'strict-dynamic'.")
        if "'unsafe-eval'" in script:
            add("unsafe_eval", "CSP allows eval ('unsafe-eval')", Severity.LOW,
                "eval() and similar sinks turn injected strings into code.", "Remove 'unsafe-eval'.")
        wild = [s for s in script if s in ("*", "http:", "https:", "data:")]
        if wild:
            add("wildcard_source", f"CSP allows scripts from {', '.join(wild)}", Severity.MEDIUM,
                "A scheme or wildcard source lets any host serve scripts to the page.",
                "List exact origins or use nonces.")
    if "object-src" not in p and "'none'" not in (p.get("default-src") or []):
        add("object_src", "CSP does not set object-src", Severity.LOW,
            "Plugins (<object>, <embed>) can bypass script restrictions.", "Add object-src 'none'.")
    if "base-uri" not in p:
        add("base_uri", "CSP does not set base-uri", Severity.LOW,
            "An injected <base> tag can redirect relative script URLs.", "Add base-uri 'none' or 'self'.")
    return out


def analyse_hsts(value: str | None, is_https: bool) -> list[Finding]:
    if not is_https:
        return []
    if value is None:
        return [Finding(
            id="headers.hsts.missing", title="Strict-Transport-Security is missing", severity=Severity.MEDIUM,
            description="Without HSTS, the first request can be downgraded to HTTP and intercepted (SSL stripping).",
            remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains",
            references=(OWASP_HEADERS,), cwe=319,
        )]
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    age = int(m.group(1)) if m else 0
    if age < HSTS_MIN_AGE:
        return [Finding(
            id="headers.hsts.short", title=f"HSTS max-age is short ({age} s)", severity=Severity.LOW,
            description="A short max-age leaves a wide window for downgrade attacks.",
            remediation="Use max-age of at least 15552000 (180 days), ideally 31536000.", evidence=value,
        )]
    return []


@check("headers", description="Security headers (HSTS, CSP, framing, MIME sniffing, referrer, permissions)")
def run(ctx: Context) -> list[Finding]:
    r = ctx.home
    findings = analyse_hsts(r.header("Strict-Transport-Security"), ctx.target.scheme == "https")

    csp = r.header("Content-Security-Policy")
    if csp is None:
        ro = r.header("Content-Security-Policy-Report-Only")
        findings.append(Finding(
            id="headers.csp.missing", title="Content-Security-Policy is missing" + (" (report-only)" if ro else ""),
            severity=Severity.MEDIUM,
            description="CSP is the main browser-side defence against XSS and data injection.",
            remediation="Start with default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'.",
            references=(OWASP_HEADERS,), cwe=79,
        ))
    else:
        findings += analyse_csp(csp)

    frame_ok = "frame-ancestors" in parse_csp(csp or "") or (r.header("X-Frame-Options") or "").upper() in (
        "DENY", "SAMEORIGIN")
    if not frame_ok:
        findings.append(Finding(
            id="headers.clickjacking", title="Page can be framed by any site (clickjacking)", severity=Severity.MEDIUM,
            description="Neither CSP frame-ancestors nor X-Frame-Options restricts framing.",
            remediation="Add frame-ancestors 'none' to the CSP (or X-Frame-Options: DENY).", cwe=1021,
        ))
    if (r.header("X-Content-Type-Options") or "").lower() != "nosniff":
        findings.append(Finding(
            id="headers.nosniff.missing", title="X-Content-Type-Options: nosniff is missing", severity=Severity.LOW,
            description="Browsers may MIME-sniff responses and execute uploaded content as script.",
            remediation="Send X-Content-Type-Options: nosniff.", cwe=430,
        ))
    if r.header("Referrer-Policy") is None:
        findings.append(Finding(
            id="headers.referrer.missing", title="Referrer-Policy is missing", severity=Severity.LOW,
            description="Full URLs, including tokens in query strings, can leak to third parties.",
            remediation="Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).", cwe=200,
        ))
    if r.header("Permissions-Policy") is None:
        findings.append(Finding(
            id="headers.permissions.missing", title="Permissions-Policy is missing", severity=Severity.INFO,
            description="Powerful browser features (camera, geolocation...) are not explicitly disabled.",
            remediation="Send Permissions-Policy: camera=(), microphone=(), geolocation=()",
        ))
    return findings
