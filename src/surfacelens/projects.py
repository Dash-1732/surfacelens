"""Client projects and the authorised scope that gates active testing.

A project groups the sites of one client. Its *scope* lists the hosts the
owner has written permission to test actively (``example.com`` matches the
host itself, ``*.example.com`` matches every subdomain but not the apex).
Passive checks never need a scope; anything that probes does.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(os.environ.get("SURFACELENS_HOME") or Path.home() / ".surfacelens")
PATTERN = re.compile(r"^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9-]{1,63}$|^\d{1,3}(\.\d{1,3}){3}$")


SECOND_LEVEL = {"co", "com", "net", "org", "ac", "gov", "gouv", "edu", "nom", "ltd", "plc"}


def quarantine(path: Path) -> None:
    """Keep an unreadable data file aside instead of letting the next save overwrite it."""
    with contextlib.suppress(OSError):
        path.replace(path.with_name(f"{path.stem}.corrupt-{int(time.time())}{path.suffix}"))


class ScopeError(PermissionError):
    """Raised when an active test targets a host outside every authorised scope."""


def normalise_pattern(raw: str) -> str:
    p = raw.strip().lower().rstrip(".")
    p = re.sub(r"^[a-z]+://", "", p).split("/")[0].split(":")[0]
    if not p or not PATTERN.match(p):
        raise ValueError(f"invalid scope entry: {raw!r} (use example.com or *.example.com)")
    if p.startswith("*."):
        labels = p[2:].split(".")
        # *.com or *.co.ma would authorise active tests on a whole public suffix
        if len(labels) < 2 or (len(labels) == 2 and labels[0] in SECOND_LEVEL):
            raise ValueError(f"scope too broad: {raw!r} (name a domain you are authorised for, e.g. *.example.com)")
    return p


def host_in_scope(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*."):
            if host.endswith(p[1:]) and host != p[2:]:
                return True
        elif host == p:
            return True
    return False


@dataclass
class Project:
    name: str
    client: str = ""
    sites: list[str] = field(default_factory=list)
    scope: list[str] = field(default_factory=list)
    authorization: str = ""  # free text: contract reference, date, signer
    authorized: bool = False  # the user confirmed holding written permission
    notes: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def active_scope(self) -> list[str]:
        return self.scope if self.authorized else []


class ProjectStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or DATA_DIR / "projects.json"
        self.lock = threading.Lock()
        try:
            self.items = [Project(**p) for p in json.loads(self.path.read_text(encoding="utf-8"))]
        except (OSError, ValueError, TypeError):
            self.items = []
            if self.path.exists():
                quarantine(self.path)  # never overwrite recorded authorisations with an empty list

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(p) for p in self.items], ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)  # atomic: a crash never leaves a half-written file

    def list(self) -> list[Project]:
        return list(self.items)

    def get(self, pid: str) -> Project | None:
        return next((p for p in self.items if p.id == pid), None)

    def upsert(self, data: dict) -> Project:
        name = str(data.get("name", "")).strip()[:120]
        if not name:
            raise ValueError("a project needs a name")
        scope = [normalise_pattern(s) for s in data.get("scope", []) if str(s).strip()]
        sites = [str(s).strip()[:300] for s in data.get("sites", []) if str(s).strip()][:200]
        authorized = bool(data.get("authorized")) and bool(scope)
        fields = dict(
            name=name,
            client=str(data.get("client", "")).strip()[:120],
            sites=sites,
            scope=scope,
            authorization=str(data.get("authorization", "")).strip()[:300],
            authorized=authorized,
            notes=str(data.get("notes", "")).strip()[:2000],
        )
        with self.lock:
            existing = self.get(str(data.get("id", "")))
            if existing:
                for k, v in fields.items():
                    setattr(existing, k, v)
                project = existing
            else:
                project = Project(**fields)
                self.items.append(project)
            self._save()
        return project

    def delete(self, pid: str) -> None:
        with self.lock:
            self.items = [p for p in self.items if p.id != pid]
            self._save()

    def authorising_project(self, host: str) -> Project | None:
        """The first project whose confirmed scope covers *host*, if any."""
        return next((p for p in self.items if host_in_scope(host, p.active_scope())), None)
