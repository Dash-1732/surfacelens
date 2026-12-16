"""Ready-to-paste fixes: CSP built from the page, snippets per server."""

from __future__ import annotations

import unittest

from surfacelens.fixes import detect_server, render, suggest_csp
from surfacelens.models import Finding, Severity


def f(fid: str) -> Finding:
    return Finding(id=fid, title=fid, severity=Severity.LOW, description="")


class CspTests(unittest.TestCase):
    def test_policy_lists_only_loaded_origins(self):
        html = (
            '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">'
            '<link rel="stylesheet" href="/app.css"><script src="/app.js"></script>'
            '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
            '<img src="https://cdn.shop.io/a.png"><img src="data:image/png;base64,AA">'
            '<form action="https://pay.example/checkout"></form>'
        )
        csp = suggest_csp(html, "https://shop.io/")
        self.assertIn("script-src 'self' https://www.googletagmanager.com", csp)
        self.assertIn("style-src 'self' https://fonts.googleapis.com", csp)
        self.assertIn("font-src 'self' https://fonts.gstatic.com", csp)
        self.assertIn("img-src 'self' data: https://cdn.shop.io", csp)
        self.assertIn("form-action 'self' https://pay.example", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("'unsafe-inline'", suggest_csp("<script>alert(1)</script>", "https://a.io/"))


class CspSafetyTests(unittest.TestCase):
    def test_existing_policy_is_strengthened_not_replaced(self):
        strict = "script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'"
        out = render(
            [f("headers.csp.base_uri")], "default-src 'self'; script-src 'self' 'unsafe-inline'", "a.io", strict
        )
        self.assertEqual(out["csp"], strict + "; base-uri 'self'; frame-ancestors 'none'")
        self.assertNotIn("unsafe-inline", out["servers"]["nginx"])

    def test_nonce_and_data_scripts_are_not_inline_js(self):
        html = '<script nonce="abc">go()</script><script type="application/ld+json">{"a":1}</script>'
        self.assertNotIn("unsafe-inline", suggest_csp(html, "https://a.io/"))
        self.assertIn("unsafe-inline", suggest_csp('<script type="module">go()</script>', "https://a.io/"))


class RenderTests(unittest.TestCase):
    def test_snippets_follow_findings(self):
        out = render(
            [
                f("headers.hsts.missing"),
                f("headers.csp.missing"),
                f("disclosure.version_headers"),
                f("transport.no_https_redirect"),
            ],
            "default-src 'self'",
            "a.io",
        )
        self.assertEqual([h["name"] for h in out["headers"]], ["Strict-Transport-Security", "Content-Security-Policy"])
        s = out["servers"]
        self.assertIn('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', s["nginx"])
        self.assertIn("server_tokens off;", s["nginx"])
        self.assertIn("return 301 https://$host$request_uri;", s["nginx"])
        self.assertIn("Header always set Content-Security-Policy \"default-src 'self'\"", s["apache"])
        self.assertIn('<add name="Strict-Transport-Security"', s["iis"])
        self.assertIn("  Content-Security-Policy: default-src 'self'", s["cloudflare"])
        self.assertEqual(render([f("dns.caa.missing")], "x", "a.io"), {})

    def test_cookie_snippets_only_touch_flagged_cookies(self):
        def c(fid, name):
            return Finding(id=fid, title=f"Cookie '{name}' x", severity=Severity.LOW, description="")

        out = render(
            [
                c("cookies.no_samesite", "XSRF-TOKEN"),
                c("cookies.no_httponly", "sessionid"),
                c("cookies.no_secure", "sessionid"),
            ],
            "x",
            "a.io",
        )
        nginx = out["servers"]["nginx"]
        self.assertIn("proxy_cookie_flags XSRF-TOKEN samesite=lax;", nginx)
        self.assertIn("proxy_cookie_flags sessionid httponly secure;", nginx)
        self.assertNotIn("~", nginx)
        self.assertIn('httpOnlyCookies="false"', out["servers"]["iis"])

    def test_csrf_cookie_never_asked_for_httponly(self):
        from surfacelens.checks.cookies import evaluate_cookie

        ids = {f.id for f in evaluate_cookie("XSRF-TOKEN=abc; Path=/; Secure; SameSite=Lax", True)}
        self.assertNotIn("cookies.no_httponly", ids)

    def test_server_detection(self):
        self.assertEqual(detect_server("nginx/1.18.0", None), "nginx")
        self.assertEqual(detect_server("Microsoft-IIS/10.0", None), "iis")
        self.assertEqual(detect_server("cloudflare", "Cloudflare Pages"), "cloudflare")


if __name__ == "__main__":
    unittest.main()
