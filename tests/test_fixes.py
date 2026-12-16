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

    def test_server_detection(self):
        self.assertEqual(detect_server("nginx/1.18.0", None), "nginx")
        self.assertEqual(detect_server("Microsoft-IIS/10.0", None), "iis")
        self.assertEqual(detect_server("cloudflare", "Cloudflare Pages"), "cloudflare")


if __name__ == "__main__":
    unittest.main()
