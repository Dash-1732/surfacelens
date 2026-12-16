"""End-to-end scan of the local vulnerable lab server, plus report rendering."""

from __future__ import annotations

import json
import unittest

from lab_server import start
from surfacelens.cli import main
from surfacelens.report import RENDERERS
from surfacelens.scanner import ScanOptions, scan
from surfacelens.target import TargetError


class LabScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}/"
        cls.result = scan(cls.url, ScanOptions(active=True, allow_private=True, skip=("dns", "securitytxt")))
        cls.ids = {f.id for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_detects_lab_weaknesses(self):
        expected = {
            "tls.not_used",
            "headers.csp.missing",
            "headers.clickjacking",
            "disclosure.version_headers",
            "exposure.git.HEAD",
            "exposure.env",
            "cors.reflects_origin",
            "methods.trace",
        }
        self.assertTrue(expected <= self.ids, expected - self.ids)

    def test_no_false_positive_on_missing_files(self):
        self.assertNotIn("exposure.DS_Store", self.ids)
        self.assertNotIn("exposure.server-status", self.ids)

    def test_no_check_crashed(self):
        self.assertEqual(self.result.errors, [])
        self.assertLess(self.result.score, 50)

    def test_every_renderer_produces_output(self):
        for name, render in RENDERERS.items():
            out = render([self.result])
            self.assertTrue(out.strip(), name)
        sarif = json.loads(RENDERERS["sarif"]([self.result]))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])

    def test_html_report_escapes_evidence(self):
        from surfacelens.models import Finding, ScanResult, Severity

        evil = ScanResult(
            "https://a.io/", "now", 0.1, findings=[Finding("x", "<script>alert(1)</script>", Severity.LOW, "d")]
        )
        html = RENDERERS["html"]([evil])
        self.assertNotIn("<script>alert(1)", html)
        self.assertIn("&lt;script&gt;", html)


class ScopeTests(unittest.TestCase):
    def test_private_target_refused_by_default(self):
        with self.assertRaises(TargetError):
            scan("http://127.0.0.1:1/")

    def test_passive_mode_skips_active_checks(self):
        server = start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            res = scan(url, ScanOptions(allow_private=True, skip=("dns", "securitytxt")))
            self.assertNotIn("exposure", res.checks_run)
            self.assertFalse(any(f.id.startswith("exposure") for f in res.findings))
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_fail_on_exit_code(self):
        server = start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            code = main(
                [
                    url,
                    "--allow-private",
                    "--skip",
                    "dns,securitytxt",
                    "-f",
                    "json",
                    "-o",
                    "NUL" if __import__("os").name == "nt" else "/dev/null",
                    "--fail-on",
                    "medium",
                ]
            )
            self.assertEqual(code, 1)
        finally:
            server.shutdown()
            server.server_close()


class ScopeGateTests(unittest.TestCase):
    def test_active_scan_outside_scope_is_refused(self):
        from surfacelens.projects import ScopeError

        server = start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/"
            with self.assertRaises(ScopeError):
                scan(url, ScanOptions(active=True, allow_private=True, scope=["example.com"]))
            ok = scan(
                url, ScanOptions(active=True, allow_private=True, scope=["127.0.0.1"], skip=("dns", "securitytxt"))
            )
            self.assertIn("exposure", ok.checks_run)
            passive = scan(url, ScanOptions(allow_private=True, scope=[], skip=("dns", "securitytxt")))
            self.assertNotIn("exposure", passive.checks_run)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
