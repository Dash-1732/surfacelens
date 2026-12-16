# Security policy

## Reporting a vulnerability

Please report vulnerabilities in SurfaceLens privately through
[GitHub security advisories](https://github.com/Dash-1732/surfacelens/security/advisories/new)
rather than public issues. You will get an answer within 7 days.

## Responsible use

SurfaceLens sends requests to the targets you give it. Passive checks behave like
a normal browser visit; `--active` adds probes for exposed files, CORS and TRACE.
Only scan systems you own or have written permission to test.

## Design safeguards

- No runtime dependencies (standard library only), so no third-party supply chain.
- Private, loopback and link-local targets are refused unless `--allow-private` is
  given, which prevents the tool from being used as an SSRF pivot on shared runners.
- The local web UI listens on 127.0.0.1 only, checks the Host header (DNS rebinding)
  and requires a per-process CSRF token on every scan.
- HTML reports escape all target-controlled data and ship a restrictive CSP.
