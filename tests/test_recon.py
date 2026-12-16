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
        entries = [
            {"name_value": "*.Example.com\nwww.example.com"},
            {"name_value": "api.example.com"},
            {"name_value": "evil-example.com\nexample.com.attacker.io"},
            {"name_value": "bad_name.example.com"},
        ]
        self.assertEqual(names_from_ct(entries, "example.com"), ["example.com", "api.example.com", "www.example.com"])


class FingerprintTests(unittest.TestCase):
    def test_headers_cookies_markup_and_js_versions(self):
        html = (
            '<meta name="generator" content="WordPress 6.4.2">'
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
            '<script src="https://cdnjs.cloudflare.com/ajax/libs/lodash/4.17.15/lodash.min.js"></script>'
            '<script src="/js/bootstrap-4.3.1.min.js"></script>'
        )
        r = Response(
            "https://a.io/",
            200,
            [("Server", "nginx/1.18.0"), ("X-Powered-By", "PHP/7.4.3"), ("Set-Cookie", "PHPSESSID=1; path=/")],
            html.encode(),
        )
        techs = {(t.name, t.version) for t in fingerprint(r)}
        for expected in [
            ("nginx", "1.18.0"),
            ("PHP", "7.4.3"),
            ("WordPress", "6.4.2"),
            ("jQuery", "3.7.1"),
            ("Lodash", "4.17.15"),
            ("Bootstrap", "4.3.1"),
        ]:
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


class VulnTests(unittest.TestCase):
    def test_osv_results_mapped_to_hosts_and_grouped(self):
        from surfacelens.recon.fingerprint import Technology
        from surfacelens.recon.vulns import check_osv, check_php, vuln_findings

        jq = Technology("jQuery", "JavaScript library", "3.4.1", "", "npm", "jquery")
        techs = {"a.io": [jq], "b.a.io": [jq], "c.a.io": [Technology("PHP", "language", "7.2.1")]}
        post = lambda url, body: {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]}]}  # noqa: E731
        raw = {
            "GHSA-1": {
                "id": "GHSA-1",
                "aliases": ["CVE-2020-11022"],
                "summary": "XSS",
                "database_specific": {"severity": "MODERATE"},
                "affected": [
                    {"package": {"name": "jquery"}, "ranges": [{"events": [{"introduced": "1.2"}, {"fixed": "3.5.0"}]}]}
                ],
            },
            "GHSA-2": {"id": "GHSA-2", "summary": "Proto", "database_specific": {"severity": "HIGH"}, "affected": []},
        }
        vulns = check_osv(techs, post=post, get=lambda url: raw[url.rsplit("/", 1)[1]])
        self.assertEqual(len(vulns), 4)  # two vulns on two hosts, one OSV query
        vulns += check_php(techs)
        f = {x.title: x for x in vuln_findings(vulns)}
        jqf = f["jQuery 3.4.1 has 2 known vulnerabilities on a.io"]
        self.assertEqual((jqf.severity.name, jqf.remediation), ("HIGH", "Upgrade jQuery to 3.5.0 or later."))
        self.assertIn("CVE-2020-11022", jqf.evidence)
        self.assertIn("PHP 7.2.1 has 1 known vulnerability on c.a.io", f)


class FakeDns:
    """Minimal DoH stand-in: {(name, type): records}; unknown names are NXDOMAIN."""

    def __init__(self, zone):
        self.zone = zone

    def query(self, name, rtype):
        from surfacelens.dns import DnsAnswer

        recs = self.zone.get((name, rtype))
        known = any(n == name for n, _ in self.zone)
        return DnsAnswer(recs or [], False, 0 if known else 3)


class MailTests(unittest.TestCase):
    def test_audit_flags_lookups_reports_and_mta_sts(self):
        from surfacelens.recon.mail import audit_mail

        incs = " ".join(f"include:s{i}.io" for i in range(11))
        zone = {
            ("a.io", "MX"): ["10 mx.a.io."],
            ("a.io", "TXT"): [f"v=spf1 {incs} -all"],
            ("_dmarc.a.io", "TXT"): ["v=DMARC1; p=reject; pct=50"],
            ("google._domainkey.a.io", "TXT"): ["v=DKIM1; k=rsa; p=MIIB"],
        }
        zone.update({(f"s{i}.io", "TXT"): ["v=spf1 ip4:1.2.3.4 -all"] for i in range(11)})
        report, findings = audit_mail("a.io", FakeDns(zone))
        ids = {f.id for f in findings}
        self.assertEqual(report["spf"]["lookups"], 11)
        self.assertEqual(report["dkim"], ["google"])
        self.assertTrue(
            {"mail.spf.too_many_lookups", "mail.dmarc.no_reports", "mail.dmarc.partial", "mail.mta_sts.missing"} <= ids
        )
        self.assertNotIn("mail.dkim.not_found", ids)
        self.assertEqual(report["score"], {"passed": 3, "total": 5})


class FixedVersionTests(unittest.TestCase):
    def test_range_containing_the_version_wins(self):
        from surfacelens.recon.vulns import fixed_version

        raw = {
            "affected": [
                {
                    "package": {"name": "x"},
                    "ranges": [
                        {"events": [{"introduced": "3.0.0"}, {"fixed": "3.4.1"}]},
                        {"events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]},
                    ],
                }
            ]
        }
        self.assertEqual(fixed_version(raw, "x", "4.17.10"), "4.17.21")
        self.assertEqual(fixed_version(raw, "x", "3.1"), "3.4.1")


class ScopeBreadthTests(unittest.TestCase):
    def test_public_suffix_wildcards_refused(self):
        from surfacelens.projects import normalise_pattern

        for bad in ("*.com", "*.co.ma", "*.fr"):
            with self.assertRaises(ValueError):
                normalise_pattern(bad)
        self.assertEqual(normalise_pattern("*.example.co.ma"), "*.example.co.ma")
        self.assertEqual(normalise_pattern("*.example.com"), "*.example.com")


class StableKeyTests(unittest.TestCase):
    def test_counts_in_titles_do_not_make_new_findings(self):
        from surfacelens.monitor import diff_scans

        a = {
            "findings": [
                {"id": "tls.cert.expiring", "title": "TLS certificate expires in 15 days", "severity": "medium"}
            ],
            "grade": "B",
        }
        b = {
            "findings": [
                {"id": "tls.cert.expiring", "title": "TLS certificate expires in 14 days", "severity": "medium"}
            ],
            "grade": "B",
        }
        d = diff_scans(a, b)
        self.assertEqual((d["new"], d["fixed"]), ([], []))


class DmarcInheritanceTests(unittest.TestCase):
    def test_subdomain_inherits_parent_policy(self):
        from surfacelens.checks.dns_mail import dmarc_lookup, dmarc_policy

        dns = FakeDns({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]})
        recs, inherited = dmarc_lookup(dns, "shop.example.com")
        self.assertTrue(inherited)
        self.assertEqual(dmarc_policy(recs, subdomain=True), "reject")
        self.assertEqual(dmarc_lookup(FakeDns({}), "shop.example.com"), ([], False))
        sp = FakeDns({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
        self.assertEqual(dmarc_policy(dmarc_lookup(sp, "a.example.com")[0], subdomain=True), "none")


class TyposquatTests(unittest.TestCase):
    def test_permutations_and_registered_lookalikes(self):
        from surfacelens.recon.typosquat import find_lookalikes, lookalike_findings, permutations, split_domain

        self.assertEqual(split_domain("shop.example.co.ma"), ("example", "co.ma"))
        p = permutations("example.com")
        for cand in ("exmple.com", "exaple.com", "examlpe.com", "examp1e.com", "example.net", "example-login.com"):
            self.assertIn(cand, p)
        self.assertNotIn("example.com", p)
        zone = {
            ("exmple.com", "A"): ["1.2.3.4"],
            ("exmple.com", "MX"): ["10 mx.exmple.com."],
            ("example.net", "A"): ["5.6.7.8"],
        }
        found = find_lookalikes("example.com", FakeDns(zone))
        self.assertEqual(sorted(x.domain for x in found), ["example.net", "exmple.com"])
        f = lookalike_findings("example.com", found)[0]
        self.assertEqual(f.severity.name, "MEDIUM")
        self.assertTrue(f.evidence.startswith("exmple.com"))


if __name__ == "__main__":
    unittest.main()
