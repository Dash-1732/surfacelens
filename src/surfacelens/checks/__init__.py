"""Check registry.

A check is a plain function ``(ctx) -> list[Finding]`` registered with
:func:`check`. ``active=True`` marks checks that send requests beyond a normal
page visit (probing paths, forged headers); they only run with ``--active``.
"""

from __future__ import annotations

from collections.abc import Callable
import threading
from dataclasses import dataclass, field
from functools import cached_property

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
        """The target page itself, fetched once and shared by passive checks."""
        return self.http.get(self.target.url)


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
