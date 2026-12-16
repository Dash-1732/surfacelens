"""Email security audit of a domain: MX, SPF (with lookup count), DMARC, DKIM, MTA-STS, TLS-RPT, BIMI."""

from __future__ import annotations

from ..checks.dns_mail import downgrade_if_no_mail, evaluate_dmarc, evaluate_spf
from ..dns import DnsError, DohResolver
from ..http import HttpClient
from ..models import Finding, Severity

# Selectors used by the common senders (Google, Microsoft 365, Mailchimp, SendGrid, Amazon SES, Zoho...).
# shortcut: DKIM selectors cannot be listed, so absence on this list is reported as "not found", never as missing.
DKIM_SELECTORS = (
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "k2",
    "k3",
    "mail",
    "dkim",
    "s1",
    "s2",
    "smtp",
    "mxvault",
    "zoho",
    "zmail",
    "mandrill",
    "mailjet",
    "sendgrid",
    "amazonses",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "fm1",
    "fm2",
    "fm3",
    "mailgun",
    "everlytickey1",
    "cm",
    "ovh",
    "key1",
)
SPF_LOOKUP_LIMIT = 10


def _txt(dns: DohResolver, name: str) -> list[str]:
    try:
        return dns.query(name, "TXT").records
    except DnsError:
        return []


def spf_lookups(dns: DohResolver, domain: str, depth: int = 0, seen: set[str] | None = None) -> int:
    """DNS lookups an SPF evaluation needs (RFC 7208 caps them at 10)."""
    seen = seen if seen is not None else set()
    if depth > 6 or domain in seen:
        return 0
    seen.add(domain)
    record = next((r for r in _txt(dns, domain) if r.lower().startswith("v=spf1")), "")
    count = 0
    for term in record.lower().split()[1:]:
        term = term.lstrip("+-~?")
        if term.startswith(("include:", "redirect=")):
            count += 1 + spf_lookups(dns, term.split(":", 1)[-1].split("=", 1)[-1], depth + 1, seen)
        elif term in ("a", "mx", "ptr") or term.startswith(("a:", "mx:", "ptr:", "exists:", "a/", "mx/")):
            count += 1
    return count


def parse_tags(record: str) -> dict[str, str]:
    return {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in record.split(";")) if k.strip()}


def audit_mail(domain: str, dns: DohResolver, http: HttpClient | None = None) -> tuple[dict, list[Finding]]:
    http = http or HttpClient(timeout=8)
    mx = sorted(dns.query(domain, "MX").records)
    txt = _txt(dns, domain)
    spf = next((r for r in txt if r.lower().startswith("v=spf1")), "")
    dmarc = next((r for r in _txt(dns, f"_dmarc.{domain}") if r.lower().replace(" ", "").startswith("v=dmarc1")), "")
    findings = downgrade_if_no_mail(
        evaluate_spf(txt, domain) + evaluate_dmarc([dmarc] if dmarc else [], domain), bool(mx)
    )
    report: dict = {"mx": mx, "spf": {"record": spf}, "dmarc": {"record": dmarc}}

    if spf:
        n = spf_lookups(dns, domain)
        report["spf"]["lookups"] = n
        if n > SPF_LOOKUP_LIMIT:
            findings.append(
                Finding(
                    id="mail.spf.too_many_lookups",
                    title=f"SPF needs {n} DNS lookups (limit is 10)",
                    severity=Severity.MEDIUM,
                    description="Past 10 lookups receivers return a permanent error and SPF stops protecting the domain.",
                    remediation="Remove unused include: entries or flatten them into ip4:/ip6: ranges.",
                    evidence=spf,
                )
            )
    if dmarc:
        tags = parse_tags(dmarc)
        report["dmarc"].update(policy=tags.get("p", "none"), rua=tags.get("rua", ""), pct=tags.get("pct", "100"))
        if not tags.get("rua"):
            findings.append(
                Finding(
                    id="mail.dmarc.no_reports",
                    title="DMARC sends no aggregate reports (no rua)",
                    severity=Severity.LOW,
                    description="Without reports you cannot see who sends mail in your name, legitimately or not.",
                    remediation="Add rua=mailto:dmarc@your-domain to the DMARC record.",
                    evidence=dmarc,
                )
            )
        if tags.get("pct", "100") != "100" and tags.get("p", "none") != "none":
            findings.append(
                Finding(
                    id="mail.dmarc.partial",
                    title=f"DMARC policy only applies to {tags['pct']}% of messages",
                    severity=Severity.LOW,
                    description="The remaining messages that fail authentication are delivered normally.",
                    remediation="Raise pct to 100 once reports confirm legitimate senders pass.",
                    evidence=dmarc,
                )
            )

    dkim = [
        s
        for s in DKIM_SELECTORS
        if any("p=" in r.lower() or "v=dkim1" in r.lower() for r in _txt(dns, f"{s}._domainkey.{domain}"))
    ]
    report["dkim"] = dkim
    if mx and not dkim:
        findings.append(
            Finding(
                id="mail.dkim.not_found",
                title="No DKIM key found on the usual selectors",
                severity=Severity.INFO,
                description="DKIM signs outgoing mail. Its selector name is chosen by the sender, so a key may exist "
                "under an unusual name: check the headers of a real message (DKIM-Signature: s=...).",
                remediation="Enable DKIM signing at your mail provider and publish its public key.",
            )
        )

    sts = next((r for r in _txt(dns, f"_mta-sts.{domain}") if r.lower().startswith("v=stsv1")), "")
    mode = ""
    if sts:
        try:
            body = http.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt").text
            mode = next((ln.split(":", 1)[1].strip() for ln in body.splitlines() if ln.lower().startswith("mode:")), "")
        except OSError:
            mode = "unreachable"
    report["mta_sts"] = {"record": sts, "mode": mode}
    if mx and not sts:
        findings.append(
            Finding(
                id="mail.mta_sts.missing",
                title="No MTA-STS policy",
                severity=Severity.LOW,
                description="Mail sent to this domain can be downgraded to unencrypted SMTP by an attacker on the path.",
                remediation=f"Publish _mta-sts.{domain} TXT 'v=STSv1; id=1' and serve a policy at "
                f"https://mta-sts.{domain}/.well-known/mta-sts.txt (start with mode: testing).",
            )
        )
    elif sts and mode in ("", "unreachable"):
        findings.append(
            Finding(
                id="mail.mta_sts.broken",
                title="MTA-STS record published but the policy file is unreachable",
                severity=Severity.LOW,
                description="Senders ignore MTA-STS when the policy cannot be fetched.",
                remediation=f"Serve the policy at https://mta-sts.{domain}/.well-known/mta-sts.txt with a valid certificate.",
            )
        )
    report["tls_rpt"] = next((r for r in _txt(dns, f"_smtp._tls.{domain}") if r.lower().startswith("v=tlsrptv1")), "")
    report["bimi"] = next((r for r in _txt(dns, f"default._bimi.{domain}") if r.lower().startswith("v=bimi1")), "")

    controls = [
        bool(spf),
        bool(dmarc) and report["dmarc"].get("policy") in ("quarantine", "reject"),
        bool(dkim),
        bool(sts) and mode == "enforce",
        bool(report["tls_rpt"]),
    ]
    report["score"] = {"passed": sum(controls), "total": len(controls)}
    return report, findings
