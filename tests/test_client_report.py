"""Client report: translation, control mapping, escaping, sections."""

from __future__ import annotations

import unittest

from surfacelens.report.client import mapping, render_client


def scan():
    return {
        "target": "https://shop.io/",
        "grade": "D",
        "score": 52,
        "counts": {"high": 1, "low": 1},
        "findings": [
            {
                "id": "exposure.env",
                "title": ".env exposed",
                "severity": "high",
                "description": "d",
                "remediation": "r",
                "evidence": "<script>x</script>",
            },
            {"id": "headers.nosniff.missing", "title": "X", "severity": "low", "description": "", "remediation": ""},
        ],
    }


class ClientReportTests(unittest.TestCase):
    def test_mapping(self):
        self.assertEqual(mapping("recon.vuln.jquery", "fr")[1], "A06 Vulnerable and Outdated Components")
        self.assertTrue(mapping("tls.cert.expired", "en")[0].startswith("A.8.24 Use of cryptography"))
        self.assertEqual(mapping("unknown.x", "fr"), ("—", "—"))

    def test_render_is_escaped_translated_and_complete(self):
        html = render_client([scan()], [], "fr", "Client <b>")
        self.assertNotIn("<script>x</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Client &lt;b&gt;", html)
        for part in ("Synthèse", "Plan d'action", "Immédiatement", "A.8.12", "OWASP Top 10 (2021)"):
            self.assertIn(part, html)
        self.assertIn("Attack-surface assessment", render_client([scan()], [], "en"))


if __name__ == "__main__":
    unittest.main()
