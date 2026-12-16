"""Site profiling and context-aware scoring."""

from __future__ import annotations

import unittest

from surfacelens.models import Finding, Severity
from surfacelens.profile import apply_profile, build_profile, detect_platform


def f(fid: str, sev: Severity = Severity.MEDIUM) -> Finding:
    return Finding(fid, fid, sev, "d")


class ProfileTests(unittest.TestCase):
    def test_platform_detection(self):
        self.assertEqual(detect_platform("me.pages.dev"), "Cloudflare Pages")
        self.assertEqual(detect_platform("me.github.io"), "GitHub Pages")
        self.assertIsNone(detect_platform("pages.dev.evil.com"))
        self.assertIsNone(detect_platform("example.com"))

    def test_site_kind(self):
        self.assertEqual(build_profile("a.io", "<h1>hi</h1>", []).kind, "static")
        login = build_profile("a.io", '<form><input type="password" name=p></form>', [])
        self.assertTrue(login.has_login)
        self.assertEqual(login.summary, "web application with a login form")
        self.assertEqual(build_profile("a.io", "", ["sessionid=1; Path=/"]).kind, "application")

    def test_platform_managed_findings_are_not_scored(self):
        profile = build_profile("me.pages.dev", "", [])
        kept, skipped = apply_profile([f("dns.dmarc.missing"), f("headers.csp.missing")], profile)
        self.assertEqual([x.id for x in kept], ["headers.csp.missing"])
        self.assertEqual(skipped[0].finding.id, "dns.dmarc.missing")
        self.assertIn("Cloudflare Pages", skipped[0].reason)

    def test_own_domain_keeps_dns_findings(self):
        kept, skipped = apply_profile([f("dns.dmarc.missing")], build_profile("example.com", "", []))
        self.assertEqual(len(kept), 1)
        self.assertEqual(skipped, [])

    def test_login_page_raises_relevant_findings(self):
        profile = build_profile("a.io", '<input type="password">', [])
        kept, _ = apply_profile([f("headers.clickjacking"), f("headers.referrer.missing", Severity.LOW)], profile)
        sev = {x.id: x.severity for x in kept}
        self.assertEqual(sev["headers.clickjacking"], Severity.HIGH)
        self.assertEqual(sev["headers.referrer.missing"], Severity.LOW)


if __name__ == "__main__":
    unittest.main()
