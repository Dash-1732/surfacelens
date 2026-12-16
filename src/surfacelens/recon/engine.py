"""Domain-wide reconnaissance run: inventory hosts, fingerprint them, scan their ports.

Passive steps (CT logs, DNS, one page per live web host) always run. The port scan
is active and only covers hosts inside the authorised scope.
"""

from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..checks import follow_same_site
from ..dns import DnsError, DohResolver
from ..http import HttpClient
from ..models import Finding, Severity
from ..profile import detect_platform
from ..projects import host_in_scope
from ..target import TargetError, is_public_ip, parse_target
from .fingerprint import Technology, fingerprint
from .mail import audit_mail
from .ports import OpenPort, scan_host
from .subdomains import Host, discover, resolve
from .typosquat import find_lookalikes, lookalike_findings
from .vulns import check_osv, check_php, vuln_findings

STEPS = ("subdomains", "tech", "vulns", "mail", "typos", "ports")
MAX_WEB_HOSTS = 25


def _public(addr: str) -> bool:
    try:
        return is_public_ip(addr)
    except ValueError:
        return True


MAX_PORT_HOSTS = 15


@dataclass
class ReconResult:
    domain: str
    started_at: str
    duration_s: float = 0.0
    hosts: list[Host] = field(default_factory=list)
    technologies: dict[str, list[Technology]] = field(default_factory=dict)  # host -> techs
    ports: list[OpenPort] = field(default_factory=list)
    port_scan: str = "skipped"  # done | skipped (not in scope) | partial
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)  # later steps add sections (vulns, email, typos)

    def to_dict(self) -> dict:
        return {
            "kind": "recon",
            "domain": self.domain,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 2),
            "hosts": [h.to_dict() for h in self.hosts],
            "technologies": {h: [t.to_dict() for t in ts] for h, ts in self.technologies.items()},
            "ports": [p.to_dict() for p in self.ports],
            "port_scan": self.port_scan,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: (-f.severity, f.id))],
            "errors": self.errors,
            **self.extra,
        }


def port_findings(ports: list[OpenPort], addresses: dict[str, list[str]] | None = None) -> list[Finding]:
    out = []
    for p in ports:
        if p.dangerous:
            addrs = (addresses or {}).get(p.host) or [p.host]
            where = "from the Internet" if any(_public(a) for a in addrs) else "on the network"
            out.append(
                Finding(
                    id=f"recon.port.{p.port}",
                    title=f"{p.service} (port {p.port}) is reachable {where} on {p.host}",
                    severity=Severity.HIGH if p.port in (23, 445, 3389, 6379, 9200, 27017) else Severity.MEDIUM,
                    description=p.note,
                    evidence=f"{p.host}:{p.port} open" + (f" - {p.banner}" if p.banner else ""),
                    remediation="Close the port at the firewall or restrict it to a VPN / allow-list of addresses.",
                    cwe=284,
                )
            )
    return out


def run_recon(
    domain: str,
    *,
    scope: list[str] | None,
    dns: DohResolver | None = None,
    http: HttpClient | None = None,
    progress=None,
    steps: tuple[str, ...] = STEPS,
    discover_fn=discover,
) -> ReconResult:
    """``scope``: hosts authorised for the active port scan (None disables the gate, as on the CLI)."""
    t0 = time.monotonic()
    target = parse_target(domain)
    domain = target.host
    dns = dns or DohResolver()
    # without an injected client, web requests only reach public addresses (rebinding guard); a private
    # host is contacted only when the user put it in an authorised scope
    public_http = http or HttpClient(timeout=8, public_only=True)
    lab_http = http or HttpClient(timeout=8)

    def client_for(h: Host):
        private = any(not _public(a) for a in h.addresses)
        if not private:
            return public_http
        return lab_http if scope is not None and host_in_scope(h.name, scope) else None

    http = public_http
    res = ReconResult(domain=domain, started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    say = progress or (lambda *_: None)

    say("subdomains", 0, 6)
    try:
        ipaddress.ip_address(domain)
        steps = tuple(s for s in steps if s != "subdomains")
        is_ip = True
    except ValueError:
        is_ip = False
    try:
        if is_ip:
            res.hosts = [Host(domain, [domain], resolves=True)]
        else:
            res.hosts = discover_fn(domain, dns) if "subdomains" in steps else resolve([domain], dns)
    except Exception as exc:  # crt.sh is often slow; keep going with the apex
        res.errors.append(f"subdomains: {type(exc).__name__}: {exc}")
        res.hosts = resolve([domain], dns)
    live = [h for h in res.hosts if h.resolves]

    say("tech", 1, 6)
    if "tech" in steps:

        def fp(h: Host) -> tuple[str, list[Technology]]:
            client = client_for(h)
            if client is None:  # resolves to a private address outside any authorised scope
                return h.name, []
            if h.name == domain and target.port not in (80, 443):  # an explicit port was given
                try:
                    return h.name, fingerprint(follow_same_site(client, target.origin + "/"))
                except OSError:
                    pass
            for scheme in ("https", "http"):
                try:
                    return h.name, fingerprint(follow_same_site(client, f"{scheme}://{h.name}/"))
                except OSError:
                    continue
            return h.name, []

        with ThreadPoolExecutor(max_workers=8) as pool:
            res.technologies = {name: techs for name, techs in pool.map(fp, live[:MAX_WEB_HOSTS]) if techs}

    say("vulns", 2, 6)
    if "vulns" in steps and res.technologies:
        vulns = check_php(res.technologies)
        try:
            vulns += check_osv(res.technologies)
        except (OSError, ValueError) as exc:  # network error or a non-JSON answer (rate limit page)
            res.errors.append(f"vulns: OSV unreachable ({exc})")
        res.extra["vulns"] = [v.to_dict() for v in vulns]
        res.findings += vuln_findings(vulns)

    platform = None if is_ip else detect_platform(domain)
    if platform:  # mail and lookalikes belong to the platform's domain, not to this tenant
        res.extra["platform"] = platform
    say("mail", 3, 6)
    if "mail" in steps and not is_ip and not platform:
        try:
            report, mail_findings = audit_mail(domain, dns, http)
            res.extra["mail"] = report
            res.findings += mail_findings
        except (OSError, DnsError) as exc:
            res.errors.append(f"mail: {exc}")

    say("typos", 4, 6)
    if "typos" in steps and not is_ip and not platform:
        found = find_lookalikes(domain, dns)
        res.extra["lookalikes"] = [x.to_dict() for x in found]
        res.findings += lookalike_findings(domain, found)

    say("ports", 5, 6)
    if "ports" in steps:
        allowed = [h for h in live if scope is None or host_in_scope(h.name, scope)]
        allowed = [
            h for h in allowed if not h.addresses or all(is_public_ip(a) or scope is not None for a in h.addresses)
        ]
        if allowed:
            scanned = allowed[:MAX_PORT_HOSTS]
            res.port_scan = "done" if len(scanned) == len(live) else "partial"
            for h in scanned:
                try:
                    res.ports += scan_host(h.name, address=h.addresses[0] if h.addresses else None)
                except (OSError, TargetError) as exc:
                    res.errors.append(f"ports {h.name}: {exc}")
            res.findings += port_findings(res.ports, {h.name: h.addresses for h in res.hosts})
    say("done", 6, 6)
    res.duration_s = time.monotonic() - t0
    return res
