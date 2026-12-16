"""Passive subdomain discovery from Certificate Transparency (crt.sh), resolved over DoH.

Every publicly trusted certificate is logged; the names in those certificates are a
reliable inventory of hosts a company has put online, including forgotten ones.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from ..dns import DnsError, DohResolver
from ..http import USER_AGENT

CRT_URL = "https://crt.sh/?q={q}&output=json"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names"
MAX_HOSTS = 300
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


@dataclass
class Host:
    name: str
    addresses: list[str] = field(default_factory=list)
    cname: str = ""
    resolves: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def names_from_ct(entries: list[dict], domain: str) -> list[str]:
    """Clean the ``name_value`` fields of crt.sh entries down to hosts under *domain*."""
    domain = domain.lower().rstrip(".")
    names: set[str] = set()
    for e in entries:
        for raw in str(e.get("name_value", "")).splitlines():
            n = raw.strip().lower().rstrip(".")
            if n.startswith("*."):
                n = n[2:]
            if (n == domain or n.endswith("." + domain)) and NAME.match(n):
                names.add(n)
    return sorted(names, key=lambda n: (n.count("."), n))[:MAX_HOSTS]


def fetch_ct(domain: str, timeout: float = 25.0) -> list[dict]:
    req = Request(CRT_URL.format(q=quote(f"%.{domain}")), headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoint)
            return json.loads(r.read().decode("utf-8", "replace") or "[]")
    except HTTPError as exc:
        if exc.code == 404:  # crt.sh answers 404 when no certificate matches
            return []
        raise


def fetch_certspotter(domain: str, timeout: float = 20.0) -> list[dict]:
    """Fallback CT source (free tier, no key); returned in crt.sh's shape."""
    req = Request(CERTSPOTTER_URL.format(d=quote(domain)), headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoint)
        data = json.loads(r.read().decode("utf-8", "replace") or "[]")
    return [{"name_value": "\n".join(i.get("dns_names", []))} for i in data]


def fetch_any(domain: str) -> list[dict]:
    """crt.sh is the most complete source but often overloaded; fall back to Cert Spotter."""
    try:
        return fetch_ct(domain)
    except OSError:
        return fetch_certspotter(domain)


def resolve(names: list[str], dns: DohResolver, workers: int = 12) -> list[Host]:
    def one(name: str) -> Host:
        h = Host(name=name)
        try:
            cname = dns.query(name, "CNAME").records
            h.cname = cname[0].rstrip(".") if cname else ""
            h.addresses = [a for a in dns.query(name, "A").records if a.count(".") == 3]
            h.resolves = bool(h.addresses or h.cname)
        except DnsError:
            pass
        return h

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, names))


def discover(domain: str, dns: DohResolver, fetch=fetch_any) -> list[Host]:
    names = names_from_ct(fetch(domain), domain)
    if domain not in names:
        names.insert(0, domain)
    return resolve(names, dns)
