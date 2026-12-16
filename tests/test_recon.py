"""Reconnaissance: CT parsing, fingerprinting, port scan against the local lab."""

from __future__ import annotations

import unittest

from lab_server import start

from surfacelens.http import Response
from surfacelens.recon.engine import port_findings, run_recon
from surfacelens.recon.fingerprint import fingerprint
from surfacelens.recon.ports import OpenPort, scan_host
from surfacelens.recon.subdomains import Host, names_from_ct


class CtTests(unittest.TestCase):
    def test_names_cleaned_and_scoped(self):
        entries = [{"name_value": "*.Example.com\nwww.example.com"}, {"name_value": "api.example.com"},
                   {"name_value": "evil-example.com\nexample.com.attacker.io"}, {"name_value": "bad_name.example.com"}]
        self.assertEqual(names_from_ct(entries, "example.com"), ["example.com", "api.example.com", "www.example.com"])


class FingerprintTests(unittest.TestCase):
    def test_headers_cookies_markup_and_js_versions(self):
        html = ('<meta name="generator" content="WordPress 6.4.2">'
                '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                '<script src="https://cdnjs.cloudflare.com/ajax/libs/lodash/4.17.15/lodash.min.js"></script>'
                '<script src="/js/bootstrap-4.3.1.min.js"></script>')
        r = Response("https://a.io/", 200, [("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/7.4.3"),
                                            ("Set-Cookie", "PHPSESSID=1; path=/")], html.encode())
        techs = {(t.name, t.version) for t in fingerprint(r)}
        for expected in [("nginx", "1.18.0"), ("PHP", "7.4.3"), ("WordPress", "6.4.2"), ("jQuery", "3.7.1"),
                         ("Lodash", "4.17.15"), ("Bootstrap", "4.3.1")]:
            self.assertIn(expected, techs)
        self.assertNotIn(("PHP", ""), techs)  # versioned sighting replaces the cookie-only one
        js = [t for t in fingerprint(r) if t.name == "jQuery"][0]
        self.assertEqual((js.ecosystem, js.package), ("npm", "jquery"))


class PortTests(unittest.TestCase):
    def test_scan_finds_lab_port_and_banner(self):
        server = start()
        port = server.server_address[1]
        try:
            found = scan_host("127.0.0.1", [port, 1])
            self.assertEqual([p.port for p in found], [port])
        finally:
            server.shutdown()
            server.server_close()

    def test_dangerous_ports_become_findings(self):
        f = port_findings([OpenPort("a.io", 3389, "RDP", "note", dangerous=True), OpenPort("a.io", 443, "HTTPS", "")])
        self.assertEqual([x.id for x in f], ["recon.port.3389"])


class EngineTests(unittest.TestCase):
    def test_port_scan_gated_by_scope(self):
        fake = lambda domain, dns: [Host(domain, ["93.184.216.34"], resolves=True)]  # noqa: E731
        res = run_recon("example.com", scope=["other.io"], steps=("subdomains", "ports"), discover_fn=fake)
        self.assertEqual(res.port_scan, "skipped")
        self.assertEqual(res.ports, [])


if __name__ == "__main__":
    unittest.main()
