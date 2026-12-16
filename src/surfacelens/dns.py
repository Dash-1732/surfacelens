"""DNS lookups over HTTPS (RFC 8484 JSON flavour).

Using DoH keeps the tool dependency-free and gives us the resolver's DNSSEC
validation result (the ``AD`` flag) for free.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlencode
from urllib.request import Request, urlopen

RESOLVERS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")


@dataclass
class DnsAnswer:
    records: list[str]
    authenticated: bool  # resolver validated the DNSSEC chain
    status: int  # 0 = NOERROR, 3 = NXDOMAIN


class DnsError(RuntimeError):
    pass


class DohResolver:
    def __init__(self, timeout: float = 8.0, resolvers: tuple[str, ...] = RESOLVERS) -> None:
        self.timeout = timeout
        self.resolvers = resolvers
        self._cache: dict[tuple[str, str], DnsAnswer] = {}

    def query(self, name: str, rtype: str) -> DnsAnswer:
        key = (name.lower(), rtype.upper())
        if key in self._cache:
            return self._cache[key]
        last: Exception | None = None
        for base in self.resolvers:
            url = f"{base}?{urlencode({'name': name, 'type': rtype, 'do': '1'})}"
            try:
                with urlopen(Request(url, headers={"Accept": "application/dns-json"}), timeout=self.timeout) as r:
                    data = json.load(r)
            except (OSError, ValueError) as exc:
                last = exc
                continue
            records = [_clean(a.get("data", "")) for a in data.get("Answer", []) if a.get("type") == _TYPES[rtype]]
            answer = DnsAnswer(records=records, authenticated=bool(data.get("AD")), status=int(data.get("Status", 2)))
            self._cache[key] = answer
            return answer
        raise DnsError(f"all DoH resolvers failed for {name} {rtype}: {last}")


_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257, "DS": 43}


def _clean(data: str) -> str:
    # TXT data comes quoted and possibly split in 255-byte chunks: "v=spf1 " "include:..."
    if data.startswith('"'):
        return "".join(chunk for chunk in data.split('"')[1::2])
    return data
