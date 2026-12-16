"""Scan orchestration: run selected checks concurrently and collect results."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from .checks import Check, Context, load_all
from .dns import DohResolver
from .fixes import detect_server, render, suggest_csp
from .http import HttpClient
from .models import CheckError, ScanResult
from .profile import apply_profile, build_profile
from .projects import ScopeError, host_in_scope
from .target import Target, TargetError, ensure_public, parse_target


@dataclass
class ScanOptions:
    active: bool = False
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()
    timeout: float = 10.0
    allow_private: bool = False
    workers: int = 6
    # Hosts authorised for active tests. None = no gate (CLI, where --active is the
    # user's own explicit claim); a list = active checks only on matching hosts.
    scope: list[str] | None = None


def select_checks(opts: ScanOptions) -> list[Check]:
    registry = load_all()
    unknown = [n for n in (*opts.only, *opts.skip) if n not in registry]
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(unknown)} (available: {', '.join(sorted(registry))})")
    chosen = [c for c in registry.values() if (not opts.only or c.name in opts.only) and c.name not in opts.skip]
    return [c for c in chosen if opts.active or not c.active]


def scan(
    raw_target: str,
    opts: ScanOptions | None = None,
    *,
    http: HttpClient | None = None,
    dns: DohResolver | None = None,
    on_progress=None,
) -> ScanResult:
    """Run a scan. ``on_progress(check_name, done, total)`` is called as each check finishes."""
    opts = opts or ScanOptions()
    target: Target = parse_target(raw_target)
    # a public target stays public for every request (rebinding guard), even when private labs are allowed
    public_only = True
    try:
        ensure_public(target)
    except TargetError:
        if not opts.allow_private:
            raise
        public_only = False
    if opts.active and opts.scope is not None and not host_in_scope(target.host, opts.scope):
        raise ScopeError(f"{target.host} is not in an authorised scope: active checks refused")
    checks = select_checks(opts)
    ctx = Context(
        target=target,
        http=http or HttpClient(timeout=opts.timeout, public_only=public_only),
        dns=dns or DohResolver(opts.timeout),
    )

    started = time.monotonic()
    result = ScanResult(
        target=target.url,
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        duration_s=0.0,
        checks_run=[c.name for c in checks],
    )
    try:
        _ = ctx.home  # fail fast and warm the shared cache before fanning out
    except OSError as exc:
        result.errors.append(CheckError("connect", f"cannot reach {target.url}: {exc}"))
        result.duration_s = time.monotonic() - started
        return result

    def run_one(c: Check):
        try:
            return c.fn(ctx), None
        except Exception as exc:  # one broken check must never kill the scan
            return [], CheckError(c.name, f"{type(exc).__name__}: {exc}")

    raw = []
    with ThreadPoolExecutor(max_workers=opts.workers) as pool:
        for done, (check, (findings, error)) in enumerate(zip(checks, pool.map(run_one, checks), strict=True), 1):
            raw.extend(findings)
            if error:
                result.errors.append(error)
            if on_progress:
                on_progress(check.name, done, len(checks))

    profile = build_profile(target.host, ctx.home.text, ctx.home.header_all("Set-Cookie"))
    result.profile = profile.summary
    result.findings, skipped = apply_profile(raw, profile)
    result.not_applicable = [(n.finding, n.reason) for n in skipped]
    managed = profile.platform is not None
    order = ["tls", "headers", "cookies", "exposure", "dns"]
    result.measurements = sorted(
        (
            replace(
                m,
                status=m.status if m.status == "ok" else "na",
                ref_text=f"{m.ref_text} (managed by {profile.platform})",
            )
            if managed and m.id.startswith(("dns.", "tls.protocol"))
            else m
            for m in ctx.measurements
        ),
        key=lambda m: (order.index(m.id.split(".")[0]) if m.id.split(".")[0] in order else 99, m.id),
    )
    fx = render(
        result.findings,
        suggest_csp(ctx.home.text, ctx.home.url),
        target.host,
        existing_csp=ctx.home.header("Content-Security-Policy") or "",
    )
    if fx:
        fx["server"] = detect_server(ctx.home.header("Server") or "", profile.platform)
        result.fixes = fx
    result.duration_s = time.monotonic() - started
    return result
