# Changelog

## 0.1.0 - 2026-12-16

First public release.

- Passive checks: TLS, security headers with CSP analysis, cookies, HTTP to HTTPS redirect,
  version disclosure, SPF/DMARC/DNSSEC/CAA, security.txt.
- Active checks (opt-in): exposed files with soft-404 detection, CORS, TRACE.
- Reports: console, JSON, Markdown, HTML, SARIF 2.1.0; `--fail-on` exit codes.
- Local web interface (`surfacelens ui`).
- Scope guard against private and metadata addresses.
- Site profiling: shared-platform findings marked not applicable, login pages scored stricter.
