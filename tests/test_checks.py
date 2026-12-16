"""Unit tests for the pure evaluation functions (no network)."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from surfacelens.checks.cookies import evaluate_cookie
from surfacelens.checks.dns_mail import downgrade_if_no_mail, evaluate_dmarc, evaluate_spf
from surfacelens.checks.headers import analyse_csp, analyse_hsts, parse_csp
from surfacelens.checks.securitytxt import evaluate_security_txt
from surfacelens.checks.tls import evaluate_certificate
from surfacelens.models import Severity
from surfacelens.scoring import grade, score
from surfacelens.target import TargetError, is_public_ip, parse_target


def ids(findings):
    return {f.id for f in findings}


class CspTests(unittest.TestCase):
    def test_parse_keeps_first_directive(self):
        self.assertEqual(parse_csp("script-src 'self'; script-src *")["script-src"], ["'self'"])

    def test_strict_policy_is_clean(self):
        policy = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        self.assertEqual(analyse_csp(policy), [])

    def test_unsafe_inline_flagged_unless_nonce(self):
        self.assertIn("headers.csp.unsafe_inline", ids(analyse_csp("script-src 'self' 'unsafe-inline'")))
        nonce = "script-src 'nonce-r4nd0m' 'unsafe-inline'; object-src 'none'; base-uri 'none'"
        self.assertNotIn("headers.csp.unsafe_inline", ids(analyse_csp(nonce)))

    def test_wildcard_and_missing_script_policy(self):
        self.assertIn("headers.csp.wildcard_source", ids(analyse_csp("script-src https:")))
        self.assertIn("headers.csp.no_script_policy", ids(analyse_csp("img-src 'self'")))


class HstsTests(unittest.TestCase):
    def test_missing_short_and_good(self):
        self.assertEqual(ids(analyse_hsts(None, True)), {"headers.hsts.missing"})
        self.assertEqual(ids(analyse_hsts("max-age=300", True)), {"headers.hsts.short"})
        self.assertEqual(analyse_hsts("max-age=31536000; includeSubDomains", True), [])
        self.assertEqual(analyse_hsts(None, False), [])


class CookieTests(unittest.TestCase):
    def test_session_cookie_without_flags_is_escalated(self):
        found = {f.id: f for f in evaluate_cookie("sessionid=x; Path=/", is_https=True)}
        self.assertEqual(found["cookies.no_secure"].severity, Severity.MEDIUM)
        self.assertIn("cookies.no_httponly", found)

    def test_well_configured_cookie(self):
        self.assertEqual(evaluate_cookie("__Host-sid=x; Path=/; Secure; HttpOnly; SameSite=Lax", True), [])

    def test_bad_host_prefix(self):
        self.assertIn("cookies.bad_host_prefix", ids(evaluate_cookie("__Host-a=1; Secure; SameSite=Lax", True)))


class MailTests(unittest.TestCase):
    def test_spf_variants(self):
        self.assertEqual(ids(evaluate_spf([], "a.io")), {"dns.spf.missing"})
        self.assertEqual(ids(evaluate_spf(["v=spf1 +all"], "a.io")), {"dns.spf.pass_all"})
        self.assertEqual(ids(evaluate_spf(["v=spf1 -all", "v=spf1 ~all"], "a.io")), {"dns.spf.multiple"})
        self.assertEqual(ids(evaluate_spf(["v=spf1 include:_spf.google.com ?all"], "a.io")), {"dns.spf.weak_all"})
        self.assertEqual(evaluate_spf(["v=spf1 include:_spf.google.com -all"], "a.io"), [])

    def test_dmarc_variants(self):
        self.assertEqual(ids(evaluate_dmarc([], "a.io")), {"dns.dmarc.missing"})
        self.assertEqual(ids(evaluate_dmarc(["v=DMARC1; p=none"], "a.io")), {"dns.dmarc.monitor_only"})
        self.assertEqual(evaluate_dmarc(["v=DMARC1; p=reject; rua=mailto:d@a.io"], "a.io"), [])

    def test_no_mx_lowers_severity(self):
        lowered = downgrade_if_no_mail(evaluate_spf([], "a.io"), has_mx=False)
        self.assertEqual(lowered[0].severity, Severity.LOW)


class TlsTests(unittest.TestCase):
    def cert(self, days: int) -> dict:
        when = datetime.now(timezone.utc) + timedelta(days=days)
        return {"notAfter": when.strftime("%b %d %H:%M:%S %Y GMT")}

    def test_expiry(self):
        self.assertEqual(ids(evaluate_certificate(self.cert(-3))), {"tls.cert.expired"})
        self.assertEqual(ids(evaluate_certificate(self.cert(5))), {"tls.cert.expiring"})
        self.assertEqual(evaluate_certificate(self.cert(90)), [])


class SecurityTxtTests(unittest.TestCase):
    def test_states(self):
        self.assertEqual(ids(evaluate_security_txt(404, "")), {"securitytxt.missing"})
        self.assertEqual(
            ids(evaluate_security_txt(200, "Contact: mailto:a@b.c\nExpires: 2001-01-01T00:00:00Z")),
            {"securitytxt.expired"},
        )
        self.assertEqual(evaluate_security_txt(200, "Contact: mailto:a@b.c\nExpires: 2999-01-01T00:00:00Z"), [])


class TargetTests(unittest.TestCase):
    def test_parsing(self):
        t = parse_target("Example.COM")
        self.assertEqual((t.scheme, t.host, t.port, t.url), ("https", "example.com", 443, "https://example.com/"))
        self.assertEqual(parse_target("http://a.io:8080/x").origin, "http://a.io:8080")

    def test_rejections(self):
        for bad in ("", "ftp://a.io", "https://user:pw@a.io", "https://"):
            with self.assertRaises(TargetError, msg=bad):
                parse_target(bad)

    def test_private_ranges(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"):
            self.assertFalse(is_public_ip(ip), ip)
        self.assertTrue(is_public_ip("1.1.1.1"))


class ScoringTests(unittest.TestCase):
    def test_bounds_and_grades(self):
        self.assertEqual(score([]), 100)
        self.assertEqual(grade(100), "A")
        self.assertEqual(grade(0), "F")

    def test_repeated_findings_have_diminishing_cost(self):
        from surfacelens.models import Finding

        one = [Finding("x.1", "t", Severity.MEDIUM, "d")]
        three = one + [Finding("x.2", "t", Severity.MEDIUM, "d"), Finding("x.3", "t", Severity.MEDIUM, "d")]
        self.assertLess(100 - score(three), 3 * (100 - score(one)))


if __name__ == "__main__":
    unittest.main()
