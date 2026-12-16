# Changelog

## Unreleased

- Desktop app: `surfacelens app` opens one window and reuses it; Windows package built with
  PyInstaller, installed per user.
- Client projects with an authorised scope; active checks outside it are refused server-side.
- Domain audit: Certificate Transparency subdomains, technology fingerprinting, OSV
  vulnerabilities, port scan within scope, email audit, lookalike domains.
- Attack-surface map.
- Ready-to-paste fixes for Nginx, Apache, IIS, Cloudflare Pages / Netlify and Caddy, with a CSP
  built from the page; DNS records to publish.
- Monitoring with before/after comparison, Windows notifications and Telegram alerts.
- Client PDF report with ISO/IEC 27001:2022 and OWASP Top 10 (2021) mapping.

## 0.1.0 - 2026-12-16

First public release.

- Passive checks: TLS, security headers with CSP analysis, cookies, HTTP to HTTPS redirect,
  version disclosure, SPF/DMARC/DNSSEC/CAA, security.txt.
- Active checks (opt-in): exposed files with soft-404 detection, CORS, TRACE.
- Reports: console, JSON, Markdown, HTML, SARIF 2.1.0; `--fail-on` exit codes.
- Local web interface (`surfacelens ui`).
- Scope guard against private and metadata addresses.
- Site profiling: shared-platform findings marked not applicable, login pages scored stricter.
