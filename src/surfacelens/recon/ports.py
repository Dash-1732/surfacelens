"""TCP connect scan of common service ports, with light banner grabbing (active).

Connect scans complete the TCP handshake like any client, need no privileges and
are what a firewall log will show; they are still intrusive, so callers must
check the authorised scope first.
"""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

# port -> (service, risk note). The note explains why an open port matters.
COMMON_PORTS = {
    21: ("FTP", "Clear-text file transfer; credentials travel unencrypted."),
    22: ("SSH", "Remote administration; must use keys and be rate-limited."),
    23: ("Telnet", "Clear-text remote shell; should never be exposed."),
    25: ("SMTP", "Mail transfer; expected only on mail servers."),
    53: ("DNS", "Name server; open resolvers are abused for amplification."),
    80: ("HTTP", "Web, unencrypted."),
    110: ("POP3", "Mail retrieval, often clear text."),
    143: ("IMAP", "Mail retrieval, often clear text."),
    443: ("HTTPS", "Web over TLS."),
    445: ("SMB", "Windows file sharing; a frequent ransomware entry point."),
    465: ("SMTPS", "Mail submission over TLS."),
    587: ("SMTP submission", "Mail submission."),
    993: ("IMAPS", "Mail retrieval over TLS."),
    995: ("POP3S", "Mail retrieval over TLS."),
    1433: ("Microsoft SQL Server", "Database exposed to the Internet."),
    1521: ("Oracle DB", "Database exposed to the Internet."),
    2082: ("cPanel", "Hosting control panel."),
    2083: ("cPanel (TLS)", "Hosting control panel."),
    3000: ("Development server", "Often a forgotten development service."),
    3306: ("MySQL", "Database exposed to the Internet."),
    3389: ("RDP", "Windows remote desktop; heavily brute-forced."),
    5432: ("PostgreSQL", "Database exposed to the Internet."),
    5900: ("VNC", "Remote desktop, often weakly protected."),
    6379: ("Redis", "In-memory store, often without authentication."),
    8080: ("HTTP alternate", "Secondary web service or admin panel."),
    8443: ("HTTPS alternate", "Secondary web service or admin panel."),
    9200: ("Elasticsearch", "Search index, often without authentication."),
    27017: ("MongoDB", "Database, often without authentication."),
}
DANGEROUS = {21, 23, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
TLS_PORTS = {443, 465, 993, 995, 8443, 2083}


@dataclass
class OpenPort:
    host: str
    port: int
    service: str
    note: str
    banner: str = ""
    dangerous: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def grab_banner(sock: socket.socket, host: str, port: int, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        if port in (80, 8080, 443, 8443, 3000):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = sock.recv(1024).decode("latin-1", "replace")
            server = next(
                (line.split(":", 1)[1].strip() for line in data.splitlines() if line.lower().startswith("server:")), ""
            )
            if server:
                return server[:120]
            return data.splitlines()[0][:80] if data else ""
        data = sock.recv(256)  # SSH, FTP, SMTP, POP3, IMAP greet first
        return data.decode("latin-1", "replace").strip().splitlines()[0][:120] if data else ""
    except (OSError, ssl.SSLError, IndexError):
        return ""


def scan_host(
    host: str, ports: list[int] | None = None, timeout: float = 1.2, workers: int = 32, address: str | None = None
) -> list[OpenPort]:
    """``address``: connect to this already-checked IP instead of resolving *host* again (rebinding guard)."""
    ports = ports or sorted(COMMON_PORTS)

    def probe(port: int) -> OpenPort | None:
        try:
            sock = socket.create_connection((address or host, port), timeout=timeout)
        except OSError:
            return None
        try:
            banner = grab_banner(sock, host, port, timeout)
        finally:
            sock.close()
        service, note = COMMON_PORTS.get(port, ("unknown", ""))
        return OpenPort(host, port, service, note, banner, port in DANGEROUS)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return [p for p in pool.map(probe, ports) if p]
