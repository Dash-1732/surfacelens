# SurfaceLens

[![ci](https://github.com/Dash-1732/surfacelens/actions/workflows/ci.yml/badge.svg)](https://github.com/Dash-1732/surfacelens/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

**Attack-surface scanner for websites.** One command tells you what a site exposes to the
Internet and how to fix it: TLS, security headers (with a real CSP analysis), cookies,
email spoofing protection (SPF/DMARC), DNSSEC/CAA, exposed `.git`/`.env`/backups, CORS
and dangerous HTTP methods.

```text
$ surfacelens http://127.0.0.1:8088 --active --allow-private   # bundled lab server

http://127.0.0.1:8088/  score 0/100  grade F  (0.1s, 8 checks)
  CRITICAL Environment file (.env) exposed
           GET /.env -> 200, content matches
           fix: Remove /.env from the web root and block dot-files at the server.
  HIGH     CORS trusts the 'null' origin with credentials
           Origin: null -> Access-Control-Allow-Origin: null; credentials=True
           fix: Allow-list exact trusted origins; never reflect the Origin header or accept 'null'.
  HIGH     CORS trusts an arbitrary origin with credentials
           Origin: https://surfacelens-probe.example -> Access-Control-Allow-Origin: https://surfacelens-probe.example; credentials=True
           fix: Allow-list exact trusted origins; never reflect the Origin header or accept 'null'.
  HIGH     Git repository exposed
           GET /.git/HEAD -> 200, content matches
  ...
```

![SurfaceLens web interface](docs/ui.png)

## Why

Most "header checkers" stop at *present / missing*. SurfaceLens is built like an internal
security tool:

- **Findings an engineer can act on**: stable IDs, severity, evidence, remediation, CWE and
  references for every result.
- **No false positives by design**: exposed-file probes are confirmed by content signatures
  and compared against a random-path canary to defeat "soft 404" servers; the CSP analyser
  understands nonces, hashes and `strict-dynamic`.
- **Fits a pipeline**: JSON, Markdown, HTML and **SARIF 2.1.0** (GitHub code scanning)
  output, and `--fail-on high` exit codes for CI gates.
- **Safe by default**: passive mode behaves like a normal visit; probing needs `--active`;
  private and cloud-metadata addresses are refused unless you run your own lab.
- **Zero runtime dependencies**: standard library only, DNS over HTTPS for DNSSEC-validated
  lookups. Nothing to audit in the supply chain but the code itself.

## Install

```bash
pip install git+https://github.com/Dash-1732/surfacelens
# or
docker build -t surfacelens . && docker run --rm surfacelens example.com
```

## Use

```bash
surfacelens example.com                       # passive scan, readable output
surfacelens example.com --active              # + exposed files, CORS, TRACE
surfacelens ui                                # local web interface on 127.0.0.1:8765
surfacelens -i sites.txt -f html -o report.html
surfacelens example.com -f sarif -o surfacelens.sarif --fail-on high
surfacelens --list-checks
```

| Check | Mode | What it looks for |
|---|---|---|
| `tls` | passive | untrusted or expiring certificate, TLS 1.0/1.1 still accepted, no TLS 1.3 |
| `headers` | passive | HSTS, CSP quality (`unsafe-inline`, wildcards, `object-src`, `base-uri`), clickjacking, nosniff, Referrer-Policy, Permissions-Policy |
| `cookies` | passive | `Secure`, `HttpOnly`, `SameSite`, `__Host-` prefix rules; stricter on session cookies |
| `transport` | passive | HTTP entry point redirects to HTTPS, permanently |
| `disclosure` | passive | software versions in `Server`, `X-Powered-By`... |
| `dns` | passive | SPF (`+all`, duplicates, weak default), DMARC policy, DNSSEC, CAA |
| `securitytxt` | passive | RFC 9116 `security.txt` present and not expired |
| `exposure` | active | `.git`, `.env`, `.svn`, backups, `phpinfo`, `server-status` |
| `cors` | active | reflected and `null` origins, with or without credentials |
| `methods` | active | `TRACE` enabled |

### In GitHub Actions

```yaml
- run: pip install git+https://github.com/Dash-1732/surfacelens
- run: surfacelens ${{ vars.SITE_URL }} -f sarif -o surfacelens.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: surfacelens.sarif
```

## Scoring

Each finding costs points by severity (critical 40, high 20, medium 8, low 3, info 0);
repeats of the same severity cost 30 % less each time, so one noisy category cannot sink
the score. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, E ≥ 35, F below.

### Context-aware results

Before scoring, SurfaceLens profiles the site and judges each finding against what the
owner can actually change:

- **Shared platform subdomains** (`*.pages.dev`, `*.github.io`, `*.netlify.app`,
  `*.vercel.app` and others): DNS records, TLS protocol settings and the HTTP redirect are
  run by the provider. Those findings are listed as *not applicable* with the reason and
  left out of the score.
- **Pages with a login form**: CSP, clickjacking and HSTS findings are raised one level,
  because they now protect credentials.
- **Domains without MX records**: missing SPF/DMARC stays reported but drops to low, with
  the two records a non-sending domain needs.

```text
https://example.pages.dev/  score 100/100  grade A
  profile: static site on Cloudflare Pages
  No issues found.
  n/a      No DMARC policy (managed by Cloudflare Pages, not by the site owner)
```

A high score means the **exposed surface** is clean. It does not test application logic
(authentication, injections in forms, business rules): that is the job of a penetration test.

## Try it safely

The repository ships a deliberately misconfigured server for demos and tests:

```bash
python tests/lab_server.py                                   # http://127.0.0.1:8088
surfacelens http://127.0.0.1:8088 --active --allow-private   # grade F, 14 findings
```

## Development

```bash
pip install -e .
PYTHONPATH=tests python -m unittest discover -s tests -v
ruff check .
```

The test suite covers every evaluator with unit tests and runs a full active scan against the
lab server, including report rendering and HTML escaping. CI runs it on Linux and Windows,
Python 3.10 to 3.13.

Architecture in one paragraph: `target.py` parses input and enforces scope, `http.py` and
`dns.py` are small standard-library clients, each check in `checks/` is a function registered
with `@check(name, active=...)` that returns `Finding` objects, `scanner.py` runs them in a
thread pool with per-check error isolation, and `report/` turns results into each format.

## Responsible use

Only scan systems you own or are authorised to test. See [SECURITY.md](SECURITY.md).

## License

MIT
