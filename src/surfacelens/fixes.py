"""Ready-to-paste fixes: the response headers a scan says are missing, written for each web server,
plus a Content-Security-Policy built from the resources the page actually loads."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from .models import Finding

HSTS = "max-age=31536000; includeSubDomains"
SRC = re.compile(r"<(script|img|iframe|source|video|audio)[^>]+src=[\"']([^\"']+)", re.I)
LINK = re.compile(r"<link[^>]+>", re.I)
HREF = re.compile(r"href=[\"']([^\"']+)", re.I)
REL = re.compile(r"rel=[\"']([^\"']+)", re.I)
FORM = re.compile(r"<form[^>]+action=[\"']([^\"']+)", re.I)
# inline JavaScript only: a script with a nonce, or a data block (JSON-LD, templates), needs no 'unsafe-inline'
INLINE_SCRIPT = re.compile(
    r"<script(?![^>]*\b(?:src|nonce)=)(?![^>]*\btype=[\"']?(?!text/javascript|module)[\w/+.-]+)[^>]*>\s*\S", re.I
)
CSP_BASELINE = {"object-src": "'none'", "base-uri": "'self'", "frame-ancestors": "'none'"}


def strengthen_csp(existing: str) -> str:
    """Keep the site's own policy and only add the hardening directives it lacks."""
    present = {p.strip().split(" ", 1)[0].lower() for p in existing.split(";") if p.strip()}
    added = [f"{d} {v}" for d, v in CSP_BASELINE.items() if d not in present]
    return "; ".join([existing.strip().rstrip(";")] + added) if added else existing.strip()


INLINE_STYLE = re.compile(r"<style[\s>]|\sstyle=[\"']", re.I)
CONNECT_HINT = re.compile(r"(?:fetch|axios\.\w+|XMLHttpRequest[^;]*open)\(\s*[\"'](https?://[^\"'/]+)", re.I)
DIRECTIVE_OF = {
    "script": "script-src",
    "img": "img-src",
    "iframe": "frame-src",
    "source": "media-src",
    "video": "media-src",
    "audio": "media-src",
}


def _origin(url: str, page: str) -> str | None:
    full = urljoin(page, url)
    parts = urlsplit(full)
    if parts.scheme not in ("http", "https"):
        return "data:" if full.startswith("data:") else None
    return f"{parts.scheme}://{parts.netloc}"


def suggest_csp(html: str, page_url: str) -> str:
    """A starting CSP that allows what the page loads today and nothing else."""
    own = _origin(page_url, page_url)
    sources: dict[str, set[str]] = {
        d: set() for d in ("script-src", "style-src", "img-src", "font-src", "connect-src", "frame-src", "media-src")
    }

    def allow(directive: str, origin: str | None) -> None:
        if origin:
            sources[directive].add("'self'" if origin == own else origin)

    for tag, url in SRC.findall(html):
        allow(DIRECTIVE_OF[tag.lower()], _origin(url, page_url))
    for link in LINK.findall(html):
        href, rel = HREF.search(link), (REL.search(link) or [None, ""])[1].lower()
        if not href:
            continue
        if "stylesheet" in rel:
            allow("style-src", _origin(href.group(1), page_url))
        elif "preload" in rel and "font" in link.lower():
            allow("font-src", _origin(href.group(1), page_url))
    if any("fonts.googleapis.com" in s for s in sources["style-src"]):
        sources["font-src"].add("https://fonts.gstatic.com")
    for origin in CONNECT_HINT.findall(html):
        allow("connect-src", origin)
    if INLINE_SCRIPT.search(html):
        sources["script-src"].add("'unsafe-inline'")  # flagged in the notes: move inline scripts to files
    if INLINE_STYLE.search(html):
        sources["style-src"].add("'unsafe-inline'")
    forms = {o for o in (_origin(a, page_url) for a in FORM.findall(html)) if o}
    parts = ["default-src 'self'"]
    for d, vals in sources.items():
        vals.discard("'self'")
        if vals:
            parts.append(f"{d} 'self' " + " ".join(sorted(vals)))
    parts += [
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'" + "".join(f" {o}" for o in sorted(forms - {own})),
        "frame-ancestors 'none'",
    ]
    if page_url.startswith("https://"):
        parts.append("upgrade-insecure-requests")
    return "; ".join(parts)


def needed_headers(findings: list[Finding], csp: str) -> list[tuple[str, str]]:
    ids = {f.id for f in findings}
    out = []
    if ids & {"headers.hsts.missing", "headers.hsts.short"}:
        out.append(("Strict-Transport-Security", HSTS))
    if any(i.startswith("headers.csp.") for i in ids):
        out.append(("Content-Security-Policy", csp))
    if "headers.clickjacking" in ids:
        out.append(("X-Frame-Options", "DENY"))
    if "headers.nosniff.missing" in ids:
        out.append(("X-Content-Type-Options", "nosniff"))
    if "headers.referrer.missing" in ids:
        out.append(("Referrer-Policy", "strict-origin-when-cross-origin"))
    if "headers.permissions.missing" in ids:
        out.append(("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"))
    return out


COOKIE_FLAG = {"cookies.no_secure": "Secure", "cookies.no_httponly": "HttpOnly", "cookies.no_samesite": "SameSite=Lax"}
COOKIE_NAME = re.compile(r"^Cookie '([^']+)'")


def cookie_flags(findings: list[Finding]) -> dict[str, list[str]]:
    """{cookie name: missing flags}, only for the cookies and flags the scan reported."""
    out: dict[str, list[str]] = {}
    for f in findings:
        m = COOKIE_NAME.match(f.title)
        if f.id in COOKIE_FLAG and m and re.fullmatch(r"[\w.\-]+", m[1]):
            out.setdefault(m[1], []).append(COOKIE_FLAG[f.id])
    return out


def _q(v: str, quote: str = '"') -> str:
    return v.replace(quote, "\\" + quote)


def render(findings: list[Finding], csp: str, host: str, existing_csp: str = "") -> dict:
    """Snippets per server. Empty dict when the scan found nothing these servers can fix."""
    ids = {f.id for f in findings}
    if existing_csp:  # never replace a policy the site already has with a broader one built from scratch
        csp = strengthen_csp(existing_csp)
    headers = needed_headers(findings, csp)
    hide_version = "disclosure.version_headers" in ids
    redirect = "transport.no_https_redirect" in ids or "transport.redirect_temporary" in ids
    cookies = cookie_flags(findings)
    if not (headers or hide_version or redirect or cookies):
        return {}

    nginx = []
    if redirect:
        nginx += [
            "# HTTP -> HTTPS, permanent",
            "server {",
            "    listen 80;",
            f"    server_name {host};",
            "    return 301 https://$host$request_uri;",
            "}",
            "",
        ]
    nginx += ["# inside the HTTPS server { } block"]
    nginx += [f'add_header {n} "{_q(v)}" always;' for n, v in headers]
    if hide_version:
        nginx += ["server_tokens off;", "fastcgi_hide_header X-Powered-By;", "proxy_hide_header X-Powered-By;"]
    if cookies:
        nginx += ["# cookies named by the scan only (nginx 1.19.3+, proxied applications)"]
        nginx += [f"proxy_cookie_flags {name} {' '.join(f.lower() for f in flags)};" for name, flags in cookies.items()]

    apache = ["# .htaccess or <VirtualHost *:443> (needs mod_headers)", "<IfModule mod_headers.c>"]
    apache += [f'    Header always set {n} "{_q(v)}"' for n, v in headers]
    if hide_version:
        apache += ["    Header always unset X-Powered-By"]
    for name, flags in cookies.items():
        apache += [f'    Header always edit Set-Cookie "^({re.escape(name)}=.*)$" "$1; {"; ".join(flags)}"']
    apache += ["</IfModule>"]
    if hide_version:
        apache += ["# in the main server config (not .htaccess):", "ServerTokens Prod", "ServerSignature Off"]
    if redirect:
        apache += [
            "",
            "<VirtualHost *:80>",
            f"    ServerName {host}",
            f"    Redirect permanent / https://{host}/",
            "</VirtualHost>",
        ]

    iis = ['<?xml version="1.0" encoding="UTF-8"?>', "<configuration>", "  <system.webServer>"]
    if headers or hide_version:
        iis += ["    <httpProtocol>", "      <customHeaders>"]
        if hide_version:
            iis += ['        <remove name="X-Powered-By" />']
        iis += [f'        <add name="{n}" value="{_q(v)}" />' for n, v in headers]
        iis += ["      </customHeaders>", "    </httpProtocol>"]
    if hide_version:
        iis += ['    <security><requestFiltering removeServerHeader="true" /></security>']
    if redirect:
        iis += [
            "    <rewrite><rules>",
            '      <rule name="HTTPS" stopProcessing="true">',
            '        <match url="(.*)" />',
            '        <conditions><add input="{HTTPS}" pattern="off" /></conditions>',
            '        <action type="Redirect" url="https://{HTTP_HOST}/{R:1}" redirectType="Permanent" />',
            "      </rule>",
            "    </rules></rewrite>  <!-- needs the URL Rewrite module -->",
        ]
    iis += ["  </system.webServer>", "</configuration>"]
    if cookies:
        # httpCookies applies to every cookie: only require HttpOnly when every flagged cookie needs it
        all_httponly = all("HttpOnly" in f for f in cookies.values())
        iis.insert(
            2,
            f'  <system.web><httpCookies requireSSL="true" httpOnlyCookies="{str(all_httponly).lower()}" '
            'sameSite="Lax" /></system.web>',
        )

    cf = ["# Cloudflare Pages / Netlify: file _headers at the root of the published folder", "/*"]
    cf += [f"  {n}: {v}" for n, v in headers]
    if redirect:
        cf += ["", "# Cloudflare dashboard > SSL/TLS > Edge Certificates > Always Use HTTPS: On"]
    if hide_version or cookies:
        cf += ["# Other Cloudflare sites: Rules > Transform Rules > Modify Response Header"]

    caddy = [f"{host} {{", "    header {"]
    caddy += [f'        {n} "{_q(v)}"' for n, v in headers]
    if hide_version:
        caddy += ["        -Server", "        -X-Powered-By"]
    caddy += ["    }", "}", "# Caddy redirects HTTP to HTTPS automatically"]

    notes = []
    if "'unsafe-inline'" in csp:
        notes.append("inline")
    return {
        "headers": [{"name": n, "value": v} for n, v in headers],
        "csp": csp,
        "notes": notes,
        "servers": {
            "nginx": "\n".join(nginx),
            "apache": "\n".join(apache),
            "iis": "\n".join(iis),
            "cloudflare": "\n".join(cf),
            "caddy": "\n".join(caddy),
        },
    }


def detect_server(server_header: str, platform: str | None) -> str:
    s = (server_header or "").lower()
    if platform and any(p in platform.lower() for p in ("cloudflare", "netlify")):
        return "cloudflare"
    for key in ("nginx", "apache", "iis", "caddy", "cloudflare"):
        if key in s or (key == "iis" and "microsoft" in s):
            return key
    return "nginx"
