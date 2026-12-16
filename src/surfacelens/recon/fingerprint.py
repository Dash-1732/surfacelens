"""Technology fingerprinting from a single page response (passive).

Rules look at headers, cookie names, the generator meta tag and script URLs. Each
match records its evidence so the result can be checked by a human.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from ..http import Response


@dataclass(frozen=True)
class Technology:
    name: str
    category: str
    version: str = ""
    evidence: str = ""
    ecosystem: str = ""  # OSV ecosystem when the version can be checked for CVEs (e.g. "npm")
    package: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# (name, category, where, pattern with optional version group, ecosystem, package)
HEADER_RULES = [
    ("nginx", "web server", "server", r"nginx(?:/([\d.]+))?", "", ""),
    ("Apache HTTP Server", "web server", "server", r"apache(?:/([\d.]+))?", "", ""),
    ("Microsoft IIS", "web server", "server", r"microsoft-iis(?:/([\d.]+))?", "", ""),
    ("LiteSpeed", "web server", "server", r"litespeed", "", ""),
    ("Caddy", "web server", "server", r"caddy", "", ""),
    ("Cloudflare", "CDN", "server", r"cloudflare", "", ""),
    ("PHP", "language", "x-powered-by", r"php(?:/([\d.]+))?", "", ""),
    ("ASP.NET", "framework", "x-powered-by", r"asp\.net", "", ""),
    ("Express", "framework", "x-powered-by", r"express", "", ""),
    ("Next.js", "framework", "x-powered-by", r"next\.js(?: ([\d.]+))?", "", ""),
    ("ASP.NET", "framework", "x-aspnet-version", r"([\d.]+)", "", ""),
    ("Vercel", "hosting", "server", r"vercel", "", ""),
    ("Netlify", "hosting", "server", r"netlify", "", ""),
    ("Amazon CloudFront", "CDN", "via", r"cloudfront", "", ""),
    ("Varnish", "cache", "via", r"varnish", "", ""),
]
COOKIE_RULES = [
    ("PHP", "language", r"^PHPSESSID$"),
    ("Java servlet", "language", r"^JSESSIONID$"),
    ("ASP.NET", "framework", r"^ASP\.NET_SessionId$|^\.AspNetCore\."),
    ("Laravel", "framework", r"^laravel_session$"),
    ("Django", "framework", r"^csrftoken$|^sessionid$"),
    ("WordPress", "CMS", r"^wordpress_|^wp-settings"),
    ("Shopify", "e-commerce", r"^_shopify_"),
    ("WooCommerce", "e-commerce", r"^woocommerce_"),
]
HTML_RULES = [
    ("WordPress", "CMS", r"/wp-content/|/wp-includes/"),
    ("Drupal", "CMS", r"Drupal\.settings|/sites/default/files/"),
    ("Joomla", "CMS", r"/media/jui/|Joomla!"),
    ("Shopify", "e-commerce", r"cdn\.shopify\.com"),
    ("Wix", "site builder", r"static\.wixstatic\.com"),
    ("Squarespace", "site builder", r"static1\.squarespace\.com"),
    ("Google Tag Manager", "analytics", r"googletagmanager\.com/gtm\.js"),
    ("Google Analytics", "analytics", r"google-analytics\.com/|gtag\("),
    ("React", "JavaScript framework", r"data-reactroot|__NEXT_DATA__|react-dom"),
    ("Vue.js", "JavaScript framework", r"data-v-[0-9a-f]{6,}|vue(?:\.min)?\.js"),
    ("Angular", "JavaScript framework", r"ng-version=\"([\d.]+)\""),
]
# JavaScript libraries whose version is usually in the file name: name-1.2.3(.min).js
JS_LIBS = {
    "jquery": ("jQuery", "jquery"),
    "bootstrap": ("Bootstrap", "bootstrap"),
    "angular": ("AngularJS", "angular"),
    "lodash": ("Lodash", "lodash"),
    "moment": ("Moment.js", "moment"),
    "vue": ("Vue.js", "vue"),
    "react": ("React", "react"),
    "handlebars": ("Handlebars", "handlebars"),
    "underscore": ("Underscore.js", "underscore"),
    "dompurify": ("DOMPurify", "dompurify"),
}
SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
JS_VERSION = re.compile(r"/(?:([a-z.\-]+?)[-.@/]v?(\d+\.\d+(?:\.\d+)?))(?:[./-][^/]*)?\.js(?:\?|$)", re.I)
WP_VER = re.compile(r"/([a-z.\-]+?)(?:\.min)?\.js\?(?:[^\"']*&)?ver=(\d+\.\d+(?:\.\d+)?)", re.I)
GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)


def fingerprint(resp: Response) -> list[Technology]:
    found: dict[tuple[str, str], Technology] = {}

    def add(t: Technology) -> None:
        # a versioned sighting replaces an unversioned one of the same technology
        if t.version:
            found.pop((t.name, ""), None)
            found.setdefault((t.name, t.version), t)
        elif not any(n == t.name for n, _ in found):
            found[(t.name, "")] = t

    for name, cat, header, pat, eco, pkg in HEADER_RULES:
        value = resp.header(header) or ""
        m = re.search(pat, value, re.I)
        if m:
            add(Technology(name, cat, (m.group(1) or "") if m.groups() else "", f"{header}: {value}", eco, pkg))
    for cookie in resp.header_all("Set-Cookie"):
        cname = cookie.split("=", 1)[0].strip()
        for name, cat, pat in COOKIE_RULES:
            if re.search(pat, cname):
                add(Technology(name, cat, "", f"cookie {cname}"))
    html = resp.text
    for name, cat, pat in HTML_RULES:
        m = re.search(pat, html)
        if m:
            add(Technology(name, cat, (m.group(1) if m.groups() else "") or "", f"markup: {m.group(0)[:60]}"))
    g = GENERATOR.search(html)
    if g:
        parts = g.group(1).strip().rsplit(" ", 1)
        version = parts[1] if len(parts) == 2 and re.match(r"^\d[\d.]*$", parts[1]) else ""
        add(Technology(parts[0] if version else g.group(1).strip(), "CMS", version, f"generator: {g.group(1)[:60]}"))
    for src in SCRIPT_SRC.findall(html):
        m = JS_VERSION.search(src)
        q = WP_VER.search(src)
        if m:
            lib, version = m.group(1).lower().rstrip(".-").replace(".min", ""), m.group(2)
        elif q:  # WordPress style: /jquery.min.js?ver=3.6.0
            lib, version = q.group(1).lower().replace(".min", ""), q.group(2)
        else:
            continue
        if lib in JS_LIBS:
            label, pkg = JS_LIBS[lib]
            add(Technology(label, "JavaScript library", version, f"script: {src[-80:]}", "npm", pkg))
    return sorted(found.values(), key=lambda t: (t.category, t.name))
