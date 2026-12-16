"""HTTP to HTTPS redirection."""

from __future__ import annotations

from urllib.parse import urlsplit

from ..models import Finding, Severity
from . import Context, check


@check("transport", description="Plain-HTTP entry point redirects to HTTPS")
def run(ctx: Context) -> list[Finding]:
    t = ctx.target
    if t.scheme != "https":
        return []
    try:
        r = ctx.http.get(f"http://{t.host}/")
    except OSError:
        return []  # port 80 closed: nothing to downgrade to
    location = r.header("Location") or ""
    if r.status in (301, 302, 303, 307, 308) and urlsplit(location).scheme == "https":
        if r.status in (302, 303, 307):
            return [
                Finding(
                    id="transport.redirect_temporary",
                    title=f"HTTP redirects to HTTPS with a temporary {r.status}",
                    severity=Severity.INFO,
                    description="A permanent redirect (301/308) is cached by browsers and avoids a plain-HTTP hop.",
                    remediation="Use 301 or 308 for the HTTP to HTTPS redirect.",
                    evidence=f"{r.status} -> {location}",
                )
            ]
        return []
    return [
        Finding(
            id="transport.no_https_redirect",
            title="HTTP is served without redirecting to HTTPS",
            severity=Severity.MEDIUM,
            description="Visitors who type the bare domain stay on an unencrypted connection.",
            remediation="Redirect every HTTP request to HTTPS with a 301, then enable HSTS.",
            evidence=f"GET http://{t.host}/ -> {r.status} {location}".strip(),
            cwe=319,
        )
    ]
