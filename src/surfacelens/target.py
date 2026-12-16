"""Target parsing and scope guard.

Scanning internal addresses from a shared runner is a classic SSRF pivot, so
private, loopback and link-local ranges are refused unless explicitly allowed.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


class TargetError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int

    @property
    def origin(self) -> str:
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}{port}"

    @property
    def registrable_domain(self) -> str:
        # Good enough for SPF/DMARC lookups without a public-suffix list:
        # strip a leading "www." only, never guess deeper.
        return self.host[4:] if self.host.startswith("www.") else self.host


def parse_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise TargetError("empty target")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise TargetError(f"unsupported scheme: {parts.scheme}")
    if not parts.hostname:
        raise TargetError(f"no host in {raw!r}")
    if parts.username or parts.password:
        raise TargetError("credentials in the URL are not accepted")
    host = parts.hostname.lower().rstrip(".")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise TargetError(str(exc)) from None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    t = Target(url="", scheme=parts.scheme, host=host, port=port)
    return Target(url=t.origin + path, scheme=t.scheme, host=host, port=port)


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return addr.is_global and not addr.is_multicast


def ensure_public(target: Target, resolve=socket.getaddrinfo) -> None:
    """Raise TargetError if the host is, or resolves to, a non-public address."""
    try:
        infos = resolve(target.host, target.port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetError(f"cannot resolve {target.host}: {exc}") from None
    for info in infos:
        ip = info[4][0]
        if not is_public_ip(ip):
            raise TargetError(
                f"{target.host} resolves to {ip}, which is not a public address "
                "(use --allow-private for your own lab)"
            )
