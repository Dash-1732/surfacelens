"""Command-line interface.

surfacelens example.com                  quick passive scan
surfacelens example.com --active         add light active probes
surfacelens -i sites.txt -f html -o report.html
surfacelens ui                           local web interface
"""

from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .checks import load_all
from .models import ScanResult, Severity
from .report import RENDERERS
from .scanner import ScanOptions, scan
from .target import TargetError

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="surfacelens",
        description="Scan the public attack surface of websites: TLS, headers, cookies, DNS/email, exposed files.",
        epilog="Only scan systems you own or are authorised to test.",
    )
    p.add_argument("targets", nargs="*", help="domains or URLs (use 'ui' alone to start the web interface)")
    p.add_argument("-i", "--input", type=Path, help="file with one target per line")
    p.add_argument("-a", "--active", action="store_true", help="enable active probes (exposed files, CORS, TRACE)")
    p.add_argument("-f", "--format", choices=sorted(RENDERERS), default="console")
    p.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    p.add_argument("--only", default="", help="comma-separated checks to run")
    p.add_argument("--skip", default="", help="comma-separated checks to skip")
    p.add_argument(
        "--fail-on",
        default="",
        metavar="SEVERITY",
        help="exit with code 1 if a finding is at least this severe (for CI)",
    )
    p.add_argument("--timeout", type=float, default=10.0, help="network timeout in seconds (default 10)")
    p.add_argument("--allow-private", action="store_true", help="allow private/loopback targets (your own lab)")
    p.add_argument("--list-checks", action="store_true", help="list available checks and exit")
    p.add_argument("--port", type=int, default=8765, help="port for 'ui' (default 8765)")
    p.add_argument("--no-open", action="store_true", help="with 'ui': do not open a window")
    p.add_argument("--version", action="version", version=f"surfacelens {__version__}")
    return p


def _split(value: str) -> tuple[str, ...]:
    return tuple(v.strip() for v in value.split(",") if v.strip())


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_checks:
        for c in sorted(load_all().values(), key=lambda c: (c.active, c.name)):
            print(f"{c.name:<12} {'active ' if c.active else 'passive'}  {c.description}")
        return EXIT_OK

    if args.targets == ["monitor"]:  # headless pass for the Windows scheduled task
        from .monitor import run_due
        from .ui import App, already_running

        if already_running(args.port):  # the open app runs monitors itself and owns the history files
            return EXIT_OK
        app = App(allow_private=True)
        print(f"{run_due(app, app.monitors)} monitor(s) run")
        return EXIT_OK
    if args.targets in (["ui"], ["app"]):
        from .ui import serve

        serve(
            port=args.port,
            allow_private=args.allow_private,
            open_browser=not args.no_open,
            app_mode=args.targets == ["app"],
        )
        return EXIT_OK

    targets = list(args.targets)
    if args.input:
        targets += [
            line.strip()
            for line in args.input.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
    if not targets:
        build_parser().print_usage(sys.stderr)
        print("surfacelens: error: give at least one target (or 'ui')", file=sys.stderr)
        return EXIT_USAGE

    try:
        fail_on = Severity.parse(args.fail_on) if args.fail_on else None
        opts = ScanOptions(
            active=args.active,
            only=_split(args.only),
            skip=_split(args.skip),
            timeout=args.timeout,
            allow_private=args.allow_private,
        )
    except ValueError as exc:
        print(f"surfacelens: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    def run(t: str) -> ScanResult | None:
        try:
            return scan(t, opts)
        except (TargetError, ValueError) as exc:
            print(f"surfacelens: {t}: {exc}", file=sys.stderr)
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = [r for r in pool.map(run, targets) if r is not None]
    if not results:
        return EXIT_USAGE

    report = RENDERERS[args.format](results)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    if fail_on is not None and any(f.severity >= fail_on for r in results for f in r.findings):
        return EXIT_FINDINGS
    return EXIT_OK
