"""Cookie flags: Secure, HttpOnly, SameSite, prefixes."""

from __future__ import annotations

import re

from ..models import Finding, Measurement, Severity
from . import Context, check

SESSION_HINT = re.compile(r"sess|sid|auth|token|jwt|login|remember", re.I)
CSRF_HINT = re.compile(r"csrf|xsrf", re.I)


def parse_set_cookie(header: str) -> tuple[str, dict[str, str]]:
    name, _, rest = header.partition("=")
    attrs: dict[str, str] = {}
    for part in rest.split(";")[1:]:
        key, _, value = part.strip().partition("=")
        if key:
            attrs[key.lower()] = value.strip()
    return name.strip(), attrs


def evaluate_cookie(header: str, is_https: bool) -> list[Finding]:
    name, attrs = parse_set_cookie(header)
    if not name:
        return []
    # CSRF tokens (XSRF-TOKEN, csrftoken) are meant to be read by scripts: never ask for HttpOnly on them
    sensitive = bool(SESSION_HINT.search(name)) and not CSRF_HINT.search(name)
    bump = 1 if sensitive else 0
    out: list[Finding] = []

    def add(fid: str, title: str, base: Severity, desc: str, fix: str, cwe: int) -> None:
        sev = Severity(min(Severity.HIGH, base + bump))
        out.append(
            Finding(
                id=f"cookies.{fid}",
                title=f"Cookie '{name}' {title}",
                severity=sev,
                description=desc,
                remediation=fix,
                evidence=header[:200],
                cwe=cwe,
            )
        )

    if is_https and "secure" not in attrs:
        add(
            "no_secure",
            "lacks the Secure flag",
            Severity.LOW,
            "The cookie can be sent over plain HTTP and intercepted.",
            "Add the Secure attribute.",
            614,
        )
    if "httponly" not in attrs and sensitive:
        add(
            "no_httponly",
            "lacks the HttpOnly flag",
            Severity.LOW,
            "Scripts can read the cookie, so an XSS can steal the session.",
            "Add the HttpOnly attribute.",
            1004,
        )
    samesite = attrs.get("samesite", "").lower()
    if samesite not in ("lax", "strict", "none"):
        add(
            "no_samesite",
            "has no SameSite attribute",
            Severity.INFO,
            "Browsers default to Lax, but explicit is safer and consistent across clients.",
            "Add SameSite=Lax (or Strict for session cookies).",
            1275,
        )
    elif samesite == "none" and "secure" not in attrs:
        add(
            "samesite_none_insecure",
            "uses SameSite=None without Secure",
            Severity.LOW,
            "Browsers reject this combination and cross-site use breaks.",
            "Add Secure or drop SameSite=None.",
            1275,
        )
    if name.startswith("__Host-") and (attrs.get("path") != "/" or "domain" in attrs or "secure" not in attrs):
        add(
            "bad_host_prefix",
            "breaks the __Host- prefix rules",
            Severity.LOW,
            "__Host- cookies must be Secure, Path=/ and have no Domain.",
            "Fix the attributes.",
            784,
        )
    return out


@check("cookies", description="Cookie attributes (Secure, HttpOnly, SameSite, prefixes)")
def run(ctx: Context) -> list[Finding]:
    https = ctx.target.scheme == "https"
    findings: list[Finding] = []
    headers = ctx.home.header_all("Set-Cookie")
    weak = 0
    for header in headers:
        issues = [f for f in evaluate_cookie(header, https) if f.severity > Severity.INFO]
        weak += bool(issues)
        findings += evaluate_cookie(header, https)
    if headers:
        ctx.measure(
            Measurement(
                id="cookies.weak",
                label="Cookies missing protections",
                value=weak,
                display=f"{weak} / {len(headers)}",
                ref_text="0",
                status="ok" if weak == 0 else "warn",
                scale=(0, len(headers)),
                ref=(0, 0),
            )
        )
    return findings
