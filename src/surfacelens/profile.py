"""Site profiling: judge findings in the context of what the owner can change.

A site on a shared platform subdomain (``*.pages.dev``, ``*.github.io``...) does
not control its DNS zone or TLS termination, so penalising it for a missing
DMARC record or TLS 1.0 support is noise. A page with a login form, on the
other hand, makes framing and script-injection issues more serious.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from .models import Finding, Severity

# suffix -> provider. Only platforms that hand out subdomains on a shared parent.
PLATFORMS = {
    "pages.dev": "Cloudflare Pages",
    "workers.dev": "Cloudflare Workers",
    "github.io": "GitHub Pages",
    "gitlab.io": "GitLab Pages",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
    "web.app": "Firebase Hosting",
    "firebaseapp.com": "Firebase Hosting",
    "herokuapp.com": "Heroku",
    "onrender.com": "Render",
    "fly.dev": "Fly.io",
    "azurewebsites.net": "Azure App Service",
    "azurestaticapps.net": "Azure Static Web Apps",
    "cloudfront.net": "Amazon CloudFront",
    "surge.sh": "Surge",
    "wixsite.com": "Wix",
    "wordpress.com": "WordPress.com",
}

# What a tenant of a shared platform cannot change.
PLATFORM_MANAGED = ("dns.", "tls.protocol.", "transport.")

PASSWORD_INPUT = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)
FORM = re.compile(r"<form\b", re.I)
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|login", re.I)
# Findings that matter more when the page handles credentials.
LOGIN_SENSITIVE = ("headers.csp.", "headers.clickjacking", "headers.hsts.missing")


@dataclass(frozen=True)
class Profile:
    platform: str | None  # provider name when hosted on a shared platform subdomain
    kind: str  # "static" | "application"
    has_login: bool
    has_forms: bool

    @property
    def summary(self) -> str:
        kind = (
            "web application with a login form"
            if self.has_login
            else ("web application" if self.kind == "application" else "static site")
        )
        return f"{kind} on {self.platform}" if self.platform else kind


@dataclass(frozen=True)
class NotApplicable:
    finding: Finding
    reason: str


def detect_platform(host: str) -> str | None:
    for suffix, name in PLATFORMS.items():
        if host.endswith("." + suffix):
            return name
    return None


def build_profile(host: str, html: str, set_cookies: list[str]) -> Profile:
    has_login = bool(PASSWORD_INPUT.search(html))
    has_forms = bool(FORM.search(html))
    sessionish = any(SESSION_COOKIE.search(c.split("=", 1)[0]) for c in set_cookies)
    kind = "application" if (has_login or has_forms or sessionish) else "static"
    return Profile(platform=detect_platform(host), kind=kind, has_login=has_login, has_forms=has_forms)


def apply_profile(findings: list[Finding], profile: Profile) -> tuple[list[Finding], list[NotApplicable]]:
    kept: list[Finding] = []
    skipped: list[NotApplicable] = []
    for f in findings:
        if profile.platform and f.id.startswith(PLATFORM_MANAGED):
            skipped.append(NotApplicable(f, f"managed by {profile.platform}, not by the site owner"))
            continue
        if profile.has_login and f.id.startswith(LOGIN_SENSITIVE) and f.severity < Severity.HIGH:
            f = replace(
                f,
                severity=Severity(f.severity + 1),
                description=f.description + " Raised one level: this page contains a login form.",
            )
        kept.append(f)
    return kept, skipped
