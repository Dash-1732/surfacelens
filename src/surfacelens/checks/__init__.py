"""Check registry.

A check is a plain function ``(ctx) -> list[Finding]`` registered with
:func:`check`. ``active=True`` marks checks that send requests beyond a normal
page visit (probing paths, forged headers); they only run with ``--active``.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import urljoin, urlsplit

from ..dns import DohResolver
from ..http import HttpClient, Response
from ..models import Finding, Measurement
from ..target import Target


@dataclass
class Context:
    target: Target
    http: HttpClient
    dns: DohResolver
    measurements: list[Measurement] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def measure(self, m: Measurement) -> None:
        with self._lock:
            self.measurements.append(m)

    @cached_property
    def home(self) -> Response:
        """The target page, fetched once and shared by passive checks.

        Same-site redirects (http -> https, apex <-> www, path changes) are followed, a few hops at
        most, so the checks judge the page visitors actually get and not an empty redirect.
        """
        return follow_same_site(self.http, self.target.url)


MAX_HOPS = 4


def same_site(a: str, b: str) -> bool:
    a, b = a.lower().removeprefix("www."), b.lower().removeprefix("www.")
    return a == b


def follow_same_site(http: HttpClient, url: str) -> Response:
    resp = http.get(url)
    for _ in range(MAX_HOPS):
        location = resp.header("Location")
        if resp.status not in (301, 302, 303, 307, 308) or not location:
            break
        nxt = urljoin(resp.url, location)
        parts = urlsplit(nxt)
        if parts.scheme not in ("http", "https") or not same_site(parts.hostname or "", urlsplit(url).hostname or ""):
            break
        resp = http.get(nxt)
    return resp


CheckFn = Callable[[Context], list[Finding]]


@dataclass(frozen=True)
class Check:
    name: str
    fn: CheckFn
    active: bool
    description: str


REGISTRY: dict[str, Check] = {}


def check(name: str, *, active: bool = False, description: str = "") -> Callable[[CheckFn], CheckFn]:
    def deco(fn: CheckFn) -> CheckFn:
        REGISTRY[name] = Check(name=name, fn=fn, active=active, description=description or (fn.__doc__ or "").strip())
        return fn

    return deco


def load_all() -> dict[str, Check]:
    from . import cookies, cors, disclosure, dns_mail, exposure, headers, methods, securitytxt, tls, transport  # noqa: F401

    return REGISTRY
