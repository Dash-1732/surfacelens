"""TLS: certificate validity, expiry and legacy protocol support."""

from __future__ import annotations

import socket
import ssl
import threading
from datetime import datetime, timezone

from ..http import _is_public
from ..models import Finding, Measurement, Severity
from . import Context, check

EXPIRY_WARN_DAYS = 21


PUBLIC_ONLY = threading.local()  # set per scan thread from ctx.http.public_only


def _connect(host: str, port: int, ctx: ssl.SSLContext, timeout: float) -> ssl.SSLSocket:
    sock = socket.create_connection((host, port), timeout=timeout)
    if getattr(PUBLIC_ONLY, "on", False) and not _is_public(sock.getpeername()[0]):
        sock.close()  # the name now points to a private address (DNS rebinding): do not handshake with it
        raise OSError(f"{host} connected to a non-public address")
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


def _supports(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True/False if the server accepts *version*; None if this client cannot test it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(host, port, ctx, timeout):
            return True
    except ssl.SSLError as exc:
        # Our own OpenSSL build refusing the old protocol says nothing about the server.
        return None if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper() else False
    except OSError:
        return False


def evaluate_certificate(cert: dict, now: datetime | None = None) -> list[Finding]:
    """Pure function over ``SSLSocket.getpeercert()`` output, easy to unit-test."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (not_after - now).days
    if days < 0:
        findings.append(
            Finding(
                id="tls.cert.expired",
                title="TLS certificate has expired",
                severity=Severity.CRITICAL,
                description=f"The certificate expired on {not_after:%Y-%m-%d}. Browsers block the site.",
                remediation="Renew the certificate and automate renewal (e.g. ACME / Let's Encrypt).",
                evidence=f"notAfter={cert['notAfter']}",
                cwe=298,
            )
        )
    elif days < EXPIRY_WARN_DAYS:
        findings.append(
            Finding(
                id="tls.cert.expiring",
                title=f"TLS certificate expires in {days} days",
                severity=Severity.MEDIUM,
                description="Short remaining validity usually means automated renewal is broken.",
                remediation="Check the renewal job and its alerting.",
                evidence=f"notAfter={cert['notAfter']}",
            )
        )
    return findings


@check("tls", description="Certificate validity, expiry, protocol versions")
def run(ctx: Context) -> list[Finding]:
    PUBLIC_ONLY.on = getattr(ctx.http, "public_only", False)
    t = ctx.target
    if t.scheme != "https":
        return [
            Finding(
                id="tls.not_used",
                title="Site is served over plain HTTP",
                severity=Severity.HIGH,
                description="Traffic, cookies and credentials travel unencrypted.",
                remediation="Serve the site over HTTPS and redirect HTTP to HTTPS.",
                cwe=319,
            )
        ]
    timeout = ctx.http.timeout
    findings: list[Finding] = []
    strict = ssl.create_default_context()
    try:
        with _connect(t.host, t.port, strict, timeout) as s:
            version = s.version() or "unknown"
            cert = s.getpeercert()
            findings += evaluate_certificate(cert)
        days = (
            datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
            - datetime.now(timezone.utc)
        ).days
        ctx.measure(
            Measurement(
                id="tls.cert_days",
                label="Certificate validity left",
                value=days,
                display=f"{days} d",
                ref_text=f"≥ {EXPIRY_WARN_DAYS} d",
                status="ok" if days >= EXPIRY_WARN_DAYS else ("warn" if days >= 0 else "bad"),
                scale=(0, 365),
                ref=(EXPIRY_WARN_DAYS, 365),
                unit="days",
            )
        )
        rank = {"TLSv1.3": 3, "TLSv1.2": 2, "TLSv1.1": 1, "TLSv1": 0}.get(version, 0)
        ctx.measure(
            Measurement(
                id="tls.protocol_version",
                label="Negotiated TLS version",
                value=rank,
                display=version.replace("v", " "),
                ref_text="TLS 1.2 or 1.3",
                status="ok" if rank >= 2 else "bad",
                scale=(0, 3),
                ref=(2, 3),
            )
        )
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or str(exc)
        expired = "expired" in reason.lower()
        findings.append(
            Finding(
                id="tls.cert.expired" if expired else "tls.cert.invalid",
                title="TLS certificate has expired" if expired else "TLS certificate is not trusted",
                severity=Severity.CRITICAL,
                description=f"Certificate validation failed: {reason}.",
                remediation="Install a certificate from a public CA that matches the hostname, with the full chain.",
                evidence=reason,
                cwe=295,
            )
        )
        return findings
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"TLS handshake failed: {exc}") from exc

    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(
            Finding(
                id="tls.protocol.negotiated_legacy",
                title=f"Server negotiates {version}",
                severity=Severity.HIGH,
                description="A modern client was downgraded to a deprecated protocol.",
                remediation="Disable TLS 1.0/1.1; offer TLS 1.2 and 1.3 only.",
                evidence=version,
                cwe=327,
            )
        )
    for legacy in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        if _supports(t.host, t.port, legacy, timeout):
            name = "TLS 1.0" if legacy is ssl.TLSVersion.TLSv1 else "TLS 1.1"
            findings.append(
                Finding(
                    id=f"tls.protocol.{name.replace(' ', '').replace('.', '_').lower()}",
                    title=f"{name} is still accepted",
                    severity=Severity.MEDIUM,
                    description=f"{name} is deprecated (RFC 8996) and weakens the security of every connection.",
                    remediation="Disable TLS 1.0 and 1.1 on the server or load balancer.",
                    references=("https://datatracker.ietf.org/doc/html/rfc8996",),
                    cwe=327,
                )
            )
    if version != "TLSv1.3" and _supports(t.host, t.port, ssl.TLSVersion.TLSv1_3, timeout) is False:
        findings.append(
            Finding(
                id="tls.protocol.no_tls13",
                title="TLS 1.3 is not supported",
                severity=Severity.LOW,
                description="TLS 1.3 removes legacy ciphers and speeds up the handshake.",
                remediation="Enable TLS 1.3 alongside TLS 1.2.",
            )
        )
    return findings
