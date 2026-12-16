"""Lookalike domains (typosquatting): generate likely typos of a domain and see which are registered.

A registered lookalike with a mail server is the classic setup for phishing a company's
customers or staff. Only public DNS is queried.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from ..dns import DnsError, DohResolver
from ..models import Finding, Severity

MAX_CANDIDATES = 160
KEYBOARD = {  # AZERTY and QWERTY neighbours share most keys; QWERTY rows are used
    "q": "wa",
    "w": "qes",
    "e": "wrd",
    "r": "etf",
    "t": "ryg",
    "y": "tuh",
    "u": "yij",
    "i": "uok",
    "o": "ipl",
    "p": "ol",
    "a": "qsz",
    "s": "adw",
    "d": "sfe",
    "f": "dgr",
    "g": "fht",
    "h": "gjy",
    "j": "hku",
    "k": "jli",
    "l": "kop",
    "z": "asx",
    "x": "zsc",
    "c": "xvd",
    "v": "cbf",
    "b": "vng",
    "n": "bmh",
    "m": "nj",
}
HOMOGLYPHS = {
    "o": ["0"],
    "l": ["1", "i"],
    "i": ["1", "l"],
    "m": ["rn"],
    "w": ["vv"],
    "e": ["3"],
    "a": ["4"],
    "s": ["5"],
}
TLDS = ("com", "net", "org", "co", "io", "info", "biz", "app", "online", "site", "xyz", "fr", "ma", "eu", "shop")


@dataclass
class Lookalike:
    domain: str
    kind: str
    addresses: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def split_domain(domain: str) -> tuple[str, str]:
    """('example', 'com'); two-label suffixes like co.uk or co.ma are kept together."""
    parts = domain.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "gouv"):
        return ".".join(parts[:-2]).split(".")[-1], ".".join(parts[-2:])
    return parts[-2] if len(parts) >= 2 else parts[0], parts[-1] if len(parts) >= 2 else ""


def permutations(domain: str) -> dict[str, str]:
    name, tld = split_domain(domain)
    out: dict[str, str] = {}

    def add(n: str, kind: str, t: str = tld) -> None:
        cand = f"{n}.{t}"
        if n and (n != name or t != tld) and n.strip("-") == n and cand != domain:
            out.setdefault(cand, kind)

    for i in range(len(name)):
        add(name[:i] + name[i + 1 :], "omission")
        add(name[:i] + name[i] + name[i:], "repetition")
        if i < len(name) - 1:
            add(name[:i] + name[i + 1] + name[i] + name[i + 2 :], "transposition")
        for k in KEYBOARD.get(name[i], ""):
            add(name[:i] + k + name[i + 1 :], "keyboard")
        for g in HOMOGLYPHS.get(name[i], []):
            add(name[:i] + g + name[i + 1 :], "homoglyph")
        if 0 < i < len(name):
            add(name[:i] + "-" + name[i:], "hyphenation")
    for t in TLDS:
        add(name, "other TLD", t)
    for word in ("secure", "login", "support", "app", "mail"):
        add(f"{name}-{word}", "added word")
    return dict(list(out.items())[:MAX_CANDIDATES])


def find_lookalikes(domain: str, dns: DohResolver, workers: int = 16) -> list[Lookalike]:
    def probe(item: tuple[str, str]) -> Lookalike | None:
        cand, kind = item
        try:
            a = dns.query(cand, "A")
            if a.status == 3:  # NXDOMAIN: not registered
                return None
            mx = dns.query(cand, "MX").records
        except DnsError:
            return None
        if not a.records and not mx:
            return None
        return Lookalike(cand, kind, [r for r in a.records if r.count(".") == 3], sorted(mx))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return [x for x in pool.map(probe, permutations(domain).items()) if x]


def lookalike_findings(domain: str, found: list[Lookalike]) -> list[Finding]:
    if not found:
        return []
    with_mail = [x for x in found if x.mx]
    return [
        Finding(
            id="recon.typosquat",
            title=f"{len(found)} lookalike domains of {domain} are registered"
            + (f", {len(with_mail)} with a mail server" if with_mail else ""),
            severity=Severity.MEDIUM if with_mail else Severity.LOW,
            description="Lookalike domains are used to phish customers and staff. Some may be yours or harmless: "
            "check who owns each one.",
            evidence=", ".join(x.domain for x in (with_mail + [x for x in found if not x.mx])[:12]),
            remediation="Register the most dangerous variants yourself, watch the others, and report abusive ones "
            "to the registrar. DMARC at p=reject stops exact-domain spoofing, not lookalikes.",
        )
    ]
