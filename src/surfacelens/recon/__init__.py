"""Reconnaissance: map what a domain exposes beyond one page.

- ``subdomains``: passive discovery from Certificate Transparency logs, resolved over DoH;
- ``fingerprint``: technologies and versions seen in headers, cookies and markup (passive);
- ``ports``: TCP connect scan of common service ports with banner grabbing (active,
  authorised scope only).
"""
