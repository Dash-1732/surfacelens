"""Minimal HTTP client on top of the standard library.

SurfaceLens has no runtime dependencies. The client never follows redirects on
its own (checks need to see them), caps body size, and keeps duplicate headers
such as ``Set-Cookie``.
"""

from __future__ import annotations

import http.client
import ipaddress
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import __version__

USER_AGENT = f"SurfaceLens/{__version__} (+https://github.com/Dash-1732/surfacelens)"
MAX_BODY = 512 * 1024


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    return addr.is_global and not addr.is_multicast


class HttpClient:
    def __init__(self, timeout: float = 10.0, verify_tls: bool = False, public_only: bool = False) -> None:
        self.timeout = timeout
        # public_only: refuse a connection that lands on a private address, checked on the socket itself
        # so a DNS answer that changes between the scope check and the request (rebinding) cannot slip through
        self.public_only = public_only
        # Certificate problems are reported by the TLS check; here we still want
        # to read the page, so verification is relaxed unless asked otherwise.
        self._ctx = ssl.create_default_context()
        if not verify_tls:
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE

    def request(self, method: str, url: str, headers: dict[str, str] | None = None) -> Response:
        parts = urlsplit(url)
        conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": self.timeout}
        if parts.scheme == "https":
            kwargs["context"] = self._ctx
        conn = conn_cls(parts.hostname, parts.port, **kwargs)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.connect()
            if self.public_only:
                peer = conn.sock.getpeername()[0]
                if not _is_public(peer):
                    raise OSError(f"{parts.hostname} connected to {peer}, which is not a public address")
            conn.request(method, path, headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})})
            resp = conn.getresponse()
            body = resp.read(MAX_BODY) if method != "HEAD" else b""
            return Response(url=url, status=resp.status, headers=resp.getheaders(), body=body)
        except http.client.HTTPException as exc:  # malformed or cut-off response: treat like a network error
            raise OSError(f"invalid HTTP response from {parts.hostname}: {type(exc).__name__}") from exc
        finally:
            conn.close()

    def get(self, url: str, headers: dict[str, str] | None = None) -> Response:
        return self.request("GET", url, headers)
