"""Monitoring: scheduled scans and domain audits, before/after comparison, alerts.

Monitors live in ~/.surfacelens/monitors.json. ``run_due`` runs the ones that are due; the
desktop app calls it every minute while open, and ``surfacelens monitor`` runs it headless
(for the Windows scheduled task the user can enable from the app).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from .projects import DATA_DIR, host_in_scope, quarantine

MONITORS_FILE = "monitors.json"
SETTINGS_FILE = "settings.json"
TASK_NAME = "SurfaceLens-Surveillance"
SEVERE = ("critical", "high")


@dataclass
class Monitor:
    target: str
    kind: str = "scan"  # scan | recon
    every_hours: int = 24
    project: str = ""
    active: bool = False  # active checks (only honoured inside the authorised scope)
    enabled: bool = True
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])
    last_run: str = ""
    last_result: str = ""
    last_change: dict = field(default_factory=dict)

    def due(self, now: datetime) -> bool:
        if not self.enabled:
            return False
        if not self.last_run:
            return True
        return now - datetime.fromisoformat(self.last_run) >= timedelta(hours=self.every_hours)


def _now() -> datetime:
    return datetime.now(timezone.utc)


class MonitorStore:
    def __init__(self, base: Path | None = None) -> None:
        self.base = base or DATA_DIR
        self.path = self.base / MONITORS_FILE
        self.lock = threading.Lock()
        self.items: list[Monitor] = []
        self.events: list[dict] = []
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self.items = [Monitor(**m) for m in data.get("monitors", [])]
                self.events = data.get("events", [])
            except (OSError, ValueError, TypeError, AttributeError):
                self.items, self.events = [], []
                quarantine(self.path)

    def save(self) -> None:
        self.base.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps({"monitors": [asdict(m) for m in self.items], "events": self.events[:200]}, indent=1),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)

    def upsert(self, data: dict) -> Monitor:
        with self.lock:
            kind = "recon" if data.get("kind") == "recon" else "scan"
            hours = int(data.get("every_hours") or 24)
            if hours not in (1, 6, 12, 24, 168):
                raise ValueError("frequency must be 1, 6, 12, 24 or 168 hours")
            target = str(data.get("target", "")).strip()[:300]
            if not target:
                raise ValueError("empty target")
            existing = next((m for m in self.items if m.id == data.get("id")), None)
            m = existing or Monitor(target=target)
            m.target, m.kind, m.every_hours = target, kind, hours
            m.project, m.active = str(data.get("project", ""))[:20], bool(data.get("active"))
            m.enabled = bool(data.get("enabled", True))
            if not existing:
                self.items.append(m)
            self.save()
            return m

    def delete(self, mid: str) -> None:
        with self.lock:
            self.items = [m for m in self.items if m.id != mid]
            self.save()


# ---------- comparison ----------


def _key(f: dict) -> str:
    """Identity of a finding across runs: its id plus the quoted name it is about (a cookie, a host),
    never the numbers in the title, which change on their own (days left, CVE counts)."""
    quoted = re.findall(r"'([^']+)'", f.get("title", ""))
    hosts = re.findall(r" on (\S+)$", f.get("title", ""))
    return "|".join([f["id"], *quoted, *hosts])


def diff_scans(old: dict, new: dict) -> dict:
    o, n = {_key(f): f for f in old.get("findings", [])}, {_key(f): f for f in new.get("findings", [])}
    return {
        "kind": "scan",
        "target": new.get("target", ""),
        "since": old.get("started_at", ""),
        "grade": [old.get("grade"), new.get("grade")],
        "score": [old.get("score"), new.get("score")],
        "new": [n[k] for k in n if k not in o],
        "fixed": [o[k] for k in o if k not in n],
    }


def diff_recon(old: dict, new: dict) -> dict:
    def names(d, key, fn):
        return {fn(x) for x in d.get(key, []) or []}

    out = {"kind": "recon", "target": new.get("domain", ""), "since": old.get("started_at", "")}
    for key, fn in (
        ("hosts", lambda h: h["name"]),
        ("ports", lambda p: f"{p['host']}:{p['port']}"),
        ("lookalikes", lambda x: x["domain"]),
        ("vulns", lambda v: f"{v['host']} {v['technology']} {v.get('cve') or v['id']}"),
    ):
        a, b = names(old, key, fn), names(new, key, fn)
        out[key] = {"new": sorted(b - a), "gone": sorted(a - b)}
    o, n = {_key(f): f for f in old.get("findings", [])}, {_key(f): f for f in new.get("findings", [])}
    out["new"] = [n[k] for k in n if k not in o]
    out["fixed"] = [o[k] for k in o if k not in n]
    return out


def is_change(d: dict) -> bool:
    if d["new"] or d["fixed"]:
        return True
    if d["kind"] == "scan":
        return d["grade"][0] != d["grade"][1]
    return any(d[k]["new"] or d[k]["gone"] for k in ("hosts", "ports", "lookalikes", "vulns"))


def is_alert(d: dict) -> bool:
    """Worth interrupting the user: a new serious finding, a worse grade, a new open port or lookalike."""
    if any(f.get("severity") in SEVERE for f in d["new"]):
        return True
    if d["kind"] == "scan":
        g = d["grade"]
        return bool(g[0] and g[1] and g[1] > g[0])  # letters: "C" > "B" means worse
    return bool(d["ports"]["new"] or d["lookalikes"]["new"])


def stats(d: dict) -> dict:
    """Counts behind a change, so the interface can word it in the reader's language."""
    out = {"new": len(d["new"]), "fixed": len(d["fixed"]), "grade": d.get("grade")}
    if d["kind"] == "recon":
        out.update({k: len(d[k]["new"]) for k in ("hosts", "ports", "lookalikes")})
    return out


def summary(d: dict, lang: str = "fr") -> str:
    fr = lang == "fr"
    parts = []
    if d["kind"] == "scan" and d["grade"][0] != d["grade"][1]:
        parts.append(f"{'note' if fr else 'grade'} {d['grade'][0]} → {d['grade'][1]}")

    def n(count: int, one_fr: str, many_fr: str, one_en: str, many_en: str) -> str:
        return f"{count} " + ((one_fr if count == 1 else many_fr) if fr else (one_en if count == 1 else many_en))

    if d["new"]:
        parts.append(n(len(d["new"]), "nouveau problème", "nouveaux problèmes", "new issue", "new issues"))
    if d["fixed"]:
        parts.append(n(len(d["fixed"]), "problème corrigé", "problèmes corrigés", "issue fixed", "issues fixed"))
    if d["kind"] == "recon":
        for key, labels in (
            ("hosts", ("nouvel hôte", "nouveaux hôtes", "new host", "new hosts")),
            ("ports", ("nouveau port ouvert", "nouveaux ports ouverts", "new open port", "new open ports")),
            (
                "lookalikes",
                (
                    "nouveau domaine imitateur",
                    "nouveaux domaines imitateurs",
                    "new lookalike domain",
                    "new lookalike domains",
                ),
            ),
        ):
            if d[key]["new"]:
                parts.append(n(len(d[key]["new"]), *labels))
    return ", ".join(parts) or ("aucun changement" if fr else "no change")


# ---------- alerts ----------


def load_settings(base: Path | None = None) -> dict:
    p = (base or DATA_DIR) / SETTINGS_FILE
    try:
        data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_settings(data: dict, base: Path | None = None) -> dict:
    base = base or DATA_DIR
    base.mkdir(parents=True, exist_ok=True)
    clean = {
        "windows": bool(data.get("windows", True)),
        "telegram_token": str(data.get("telegram_token", "")).strip()[:120],
        "telegram_chat": str(data.get("telegram_chat", "")).strip()[:40],
        "lang": "en" if data.get("lang") == "en" else "fr",
    }
    tmp = base / (SETTINGS_FILE + ".tmp")
    tmp.write_text(json.dumps(clean, indent=1), encoding="utf-8")
    os.replace(tmp, base / SETTINGS_FILE)  # the scheduler may read it at the same moment
    return clean


def notify_windows(title: str, body: str) -> bool:
    """Native toast through PowerShell's WinRT bridge; no extra module needed."""
    if sys.platform != "win32":
        return False
    # title and body reach PowerShell as environment variables, never inside the script text, so a
    # monitored target cannot inject commands (PowerShell also treats curly quotes as quote characters)
    env = {**os.environ, "SL_TOAST_TITLE": title[:200], "SL_TOAST_BODY": body[:400]}
    script = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] > $null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] > $null;"
        "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
        "$x.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text/><text/></binding></visual></toast>');"
        "$t = $x.GetElementsByTagName('text');"
        "$null = $t.Item(0).AppendChild($x.CreateTextNode($env:SL_TOAST_TITLE));"
        "$null = $t.Item(1).AppendChild($x.CreateTextNode($env:SL_TOAST_BODY));"
        "$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))"
    )
    try:
        subprocess.run(  # noqa: S603 (fixed program, our own script)
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],  # noqa: S607 (system PowerShell)
            check=True,
            timeout=20,
            env=env,
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def notify_telegram(token: str, chat: str, text: str, timeout: float = 10) -> bool:
    if not token or not chat:
        return False
    body = f"chat_id={quote(chat)}&text={quote(text)}".encode()
    req = Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https endpoint)
            return json.load(r).get("ok", False)
    except (OSError, ValueError):
        return False


def send_alert(text_title: str, text: str, settings: dict) -> list[str]:
    sent = []
    if settings.get("windows", True) and notify_windows(text_title, text):
        sent.append("windows")
    if notify_telegram(settings.get("telegram_token", ""), settings.get("telegram_chat", ""), f"{text_title}\n{text}"):
        sent.append("telegram")
    return sent


# ---------- running ----------


def run_monitor(m: Monitor, app, store: MonitorStore) -> dict | None:
    """Run one monitor through the app's stores; returns the diff against the previous run."""
    from .recon.engine import STEPS, run_recon
    from .scanner import ScanOptions, scan

    scope = app.scope()
    if m.kind == "recon":
        # the port scan is the active part of an audit: it follows the monitor's "active checks" choice
        steps = STEPS if m.active else tuple(s for s in STEPS if s != "ports")
        res = run_recon(m.target, scope=scope, steps=steps)
        hist = app.recon
        prev = next((i for i in hist.items if i.get("domain") == res.domain), None)
    else:
        # unattended runs reach a private address only when the user put it in an authorised scope
        host = urlsplit(m.target if "://" in m.target else f"https://{m.target}").hostname or ""
        private_ok = app.allow_private and host_in_scope(host, scope)
        res = scan(m.target, ScanOptions(active=m.active, allow_private=private_ok, scope=scope))
        if res.errors and res.errors[0].check == "connect":
            raise OSError(res.errors[0].message)
        hist = app.store
        # compare like with like: an active scan sees findings a passive one cannot
        prev = next(
            (
                i
                for i in hist.items
                if i.get("target") == res.target and set(i.get("checks_run", [])) == set(res.checks_run)
            ),
            None,
        )
    rid = hist.add(res, m.project, auto=True)
    new = hist.get(rid)
    d = (diff_recon if m.kind == "recon" else diff_scans)(prev, new) if prev else None
    with store.lock:
        m.last_run, m.last_result = _now().isoformat(timespec="seconds"), rid
        m.last_change = {
            "summary": summary(d) if d else "",
            "stats": stats(d) if d else None,
            "changed": bool(d and is_change(d)),
            "alert": bool(d and is_alert(d)),
        }
        if d and is_change(d):
            store.events.insert(
                0,
                {
                    "at": m.last_run,
                    "monitor": m.id,
                    "target": m.target,
                    "kind": m.kind,
                    "result": rid,
                    "previous": prev["id"],
                    "diff": d,
                    "alert": is_alert(d),
                },
            )
        store.save()
    if d and is_alert(d):
        settings = load_settings(store.base)
        lang = settings.get("lang", "fr")
        send_alert(f"SurfaceLens · {m.target}", summary(d, lang), settings)
    return d


def run_due(app, store: MonitorStore, now: datetime | None = None) -> int:
    now = now or _now()
    ran = 0
    for m in [m for m in store.items if m.due(now)]:
        try:
            run_monitor(m, app, store)
        except Exception as exc:  # one broken target must not stop the others
            with store.lock:
                m.last_run = _now().isoformat(timespec="seconds")
                m.last_change = {"summary": "", "error": f"{type(exc).__name__}: {exc}"[:300]}
                store.save()
        ran += 1
    return ran


# ---------- Windows scheduled task (created only when the user clicks the button) ----------


def task_command() -> list[str]:
    exe = Path(sys.executable)
    pyw = exe.with_name("pythonw.exe") if exe.with_name("pythonw.exe").exists() else exe
    if getattr(sys, "frozen", False):
        return [str(exe), "monitor"]
    launcher = Path(__file__).resolve().parents[2] / "SurfaceLens.pyw"
    if launcher.exists():  # source checkout
        return [str(pyw), str(launcher), "monitor"]
    return [str(pyw), "-m", "surfacelens", "monitor"]  # pip install


def task_status() -> bool:
    if sys.platform != "win32":
        return False
    r = subprocess.run(  # noqa: S603 (fixed arguments)
        ["schtasks", "/Query", "/TN", TASK_NAME],  # noqa: S607 (Windows system tool)
        capture_output=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return r.returncode == 0


def task_set(enabled: bool) -> bool:
    if sys.platform != "win32":
        return False
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if enabled:
        cmd = " ".join(f'"{c}"' for c in task_command())
        args = ["schtasks", "/Create", "/F", "/SC", "HOURLY", "/TN", TASK_NAME, "/TR", cmd]
    else:
        args = ["schtasks", "/Delete", "/F", "/TN", TASK_NAME]
    return subprocess.run(args, capture_output=True, creationflags=flags).returncode == 0  # noqa: S603 (fixed arguments)
