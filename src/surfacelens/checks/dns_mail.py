"""DNS hygiene: SPF, DMARC, DNSSEC and CAA (email spoofing and mis-issuance)."""

from __future__ import annotations

from dataclasses import replace

from ..models import Finding, Measurement, Severity
from . import Context, check

MAIL_REFS = ("https://www.cisa.gov/sites/default/files/publications/emailauthentication.pdf",)


def evaluate_spf(records: list[str], domain: str) -> list[Finding]:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return [
            Finding(
                id="dns.spf.missing",
                title="No SPF record",
                severity=Severity.MEDIUM,
                description=f"Anyone can send email claiming to be @{domain}.",
                remediation="Publish v=spf1 with your senders and end it with -all (or ~all while testing). "
                "A domain that sends no mail should publish 'v=spf1 -all'.",
                references=MAIL_REFS,
                cwe=290,
            )
        ]
    if len(spf) > 1:
        return [
            Finding(
                id="dns.spf.multiple",
                title="Several SPF records",
                severity=Severity.MEDIUM,
                description="RFC 7208 makes multiple SPF records a permanent error: SPF is ignored.",
                remediation="Merge them into a single v=spf1 record.",
                evidence=" | ".join(spf),
            )
        ]
    record = spf[0].lower()
    if record.rstrip().endswith("+all") or " +all" in record:
        return [
            Finding(
                id="dns.spf.pass_all",
                title="SPF authorises the whole Internet (+all)",
                severity=Severity.HIGH,
                description="'+all' makes every sender legitimate, which is worse than no SPF.",
                remediation="End the record with -all.",
                evidence=spf[0],
                cwe=290,
            )
        ]
    if not any(record.rstrip().endswith(q) for q in ("-all", "~all")) and "redirect=" not in record:
        return [
            Finding(
                id="dns.spf.weak_all",
                title="SPF does not end with -all or ~all",
                severity=Severity.LOW,
                description="Without a failing default ('?all' or none) receivers treat unknown senders as neutral.",
                remediation="End the record with -all.",
                evidence=spf[0],
            )
        ]
    return []


def evaluate_dmarc(records: list[str], domain: str) -> list[Finding]:
    dmarc = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        return [
            Finding(
                id="dns.dmarc.missing",
                title="No DMARC policy",
                severity=Severity.MEDIUM,
                description=f"Receivers are not told to reject spoofed mail from @{domain}, and you get no reports.",
                remediation="Publish _dmarc TXT 'v=DMARC1; p=quarantine; rua=mailto:...' then move to p=reject.",
                references=MAIL_REFS,
                cwe=290,
            )
        ]
    tags = {
        k.strip().lower(): v.strip().lower()
        for k, _, v in (part.partition("=") for part in dmarc[0].split(";"))
        if k.strip()
    }
    if tags.get("p", "none") == "none":
        return [
            Finding(
                id="dns.dmarc.monitor_only",
                title="DMARC policy is p=none (monitoring only)",
                severity=Severity.LOW,
                description="Spoofed messages are still delivered; the policy only produces reports.",
                remediation="Once reports are clean, move to p=quarantine then p=reject.",
                evidence=dmarc[0],
            )
        ]
    return []


def downgrade_if_no_mail(findings: list[Finding], has_mx: bool) -> list[Finding]:
    """A domain without MX still deserves anti-spoofing records, but the risk is lower."""
    if has_mx:
        return findings
    out = []
    for f in findings:
        if f.id in ("dns.spf.missing", "dns.dmarc.missing"):
            f = replace(
                f,
                severity=Severity.LOW,
                remediation=f.remediation + " This domain has no MX record: 'v=spf1 -all' and "
                "'v=DMARC1; p=reject' are enough.",
            )
        out.append(f)
    return out


def dmarc_lookup(dns, domain: str) -> tuple[list[str], bool]:
    """DMARC records for *domain*, falling back to its parent domains like receivers do.

    Returns (records, inherited). shortcut: walks up to two labels without a public-suffix list,
    so a three-label suffix (a.b.co.ma) stops one level early.
    """
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        if i and len(labels) - i < 2:
            break
        recs = [
            r for r in dns.query(f"_dmarc.{name}", "TXT").records if r.lower().replace(" ", "").startswith("v=dmarc1")
        ]
        if recs:
            return recs, i > 0
    return [], False


def dmarc_policy(records: list[str], subdomain: bool = False) -> str:
    if not records:
        return "missing"
    tags = {k.strip().lower(): v.strip().lower() for k, _, v in (p.partition("=") for p in records[0].split(";"))}
    return (tags.get("sp") if subdomain and tags.get("sp") else tags.get("p")) or "none"


@check("dns", description="SPF, DMARC, DNSSEC and CAA records")
def run(ctx: Context) -> list[Finding]:
    domain = ctx.target.registrable_domain
    if all(c.isdigit() or c == "." for c in domain):
        return []
    txt = ctx.dns.query(domain, "TXT").records
    dmarc_txt, inherited = dmarc_lookup(ctx.dns, domain)
    findings = evaluate_spf(txt, domain)
    effective = dmarc_policy(dmarc_txt, subdomain=inherited)  # a subdomain is governed by the parent's sp=
    # judge the policy that actually applies to this host (sp= for an inherited record)
    findings += evaluate_dmarc([f"v=DMARC1; p={effective}"] if inherited else dmarc_txt, domain)
    if inherited and effective in ("quarantine", "reject"):
        # the organisational domain's DMARC already rejects spoofed mail from this subdomain (RFC 7489 6.6.3)
        findings = [f for f in findings if f.id != "dns.spf.missing"]
    spf = next((r.lower() for r in txt if r.lower().startswith("v=spf1")), "")
    spf_level = 2 if spf.rstrip().endswith("-all") else 1 if spf.rstrip().endswith("~all") else 0
    ctx.measure(
        Measurement(
            id="dns.spf",
            label="SPF default policy",
            value=spf_level,
            display={2: "-all", 1: "~all", 0: "missing" if not spf else "weak"}[spf_level],
            ref_text="-all (strict)",
            status="ok" if spf_level == 2 else "warn" if spf_level == 1 else "bad",
            scale=(0, 2),
            ref=(2, 2),
        )
    )
    dm = bool(dmarc_txt)
    policy = effective
    level = {"reject": 2, "quarantine": 1}.get(policy, 0)
    ctx.measure(
        Measurement(
            id="dns.dmarc",
            label="DMARC policy",
            value=level,
            display=(f"sp={policy}" if inherited else f"p={policy}") if dm else "missing",
            ref_text="p=reject",
            status="ok" if level == 2 else "warn" if level == 1 else "bad",
            scale=(0, 2),
            ref=(2, 2),
        )
    )
    findings = downgrade_if_no_mail(findings, bool(ctx.dns.query(domain, "MX").records))
    a = ctx.dns.query(domain, "A")
    if not a.authenticated:
        findings.append(
            Finding(
                id="dns.dnssec.unsigned",
                title="DNSSEC is not enabled (or does not validate)",
                severity=Severity.INFO,
                description="Answers for this domain cannot be cryptographically verified by resolvers.",
                remediation="Sign the zone at your DNS provider and publish the DS record at the registrar.",
            )
        )
    if not ctx.dns.query(domain, "CAA").records:
        findings.append(
            Finding(
                id="dns.caa.missing",
                title="No CAA record",
                severity=Severity.INFO,
                description="Any certificate authority may issue certificates for this domain.",
                remediation='Publish CAA records naming your CA, e.g. 0 issue "letsencrypt.org".',
            )
        )
    return findings
