"""Local desktop interface: a single-page app served on 127.0.0.1.

Security choices for a tool that makes outbound requests on demand:
- bound to 127.0.0.1 only, never exposed to the network;
- every state-changing call carries a per-process random token (CSRF), so another
  tab or site cannot drive scans through your browser;
- the Host header must be the loopback address (DNS-rebinding defence);
- static assets are served from the package with a strict CSP (no inline script);
- the usual scope guard still refuses private targets unless --allow-private.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from . import __version__
from .checks import load_all
from .models import ScanResult
from .monitor import MonitorStore, diff_scans, load_settings, run_due, save_settings, send_alert, task_set, task_status
from .projects import DATA_DIR, ProjectStore, ScopeError
from .report import RENDERERS
from .scanner import ScanOptions, scan
from .target import TargetError, parse_target

WEB = Path(__file__).parent / "web"
HISTORY_FILE = DATA_DIR / "history.json"
HISTORY_MAX = 50
AUTO_PER_TARGET = 20
TOKEN = secrets.token_urlsafe(24)
IDLE_EXIT_S = 180
MAX_POST = 256 * 1024
LAST_SEEN = [time.monotonic()]

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STATIC = {
    "/app.js": "application/javascript",
    "/projects.js": "application/javascript",
    "/report.js": "application/javascript",
    "/recon.js": "application/javascript",
    "/vulns.js": "application/javascript",
    "/mail.js": "application/javascript",
    "/map.js": "application/javascript",
    "/fixes.js": "application/javascript",
    "/monitor.js": "application/javascript",
    "/app.css": "text/css",
    "/fr.json": "application/json",
}
EXPORTS = {
    "html": ("text/html", "html"),
    "json": ("application/json", "json"),
    "md": ("text/markdown", "md"),
    "sarif": ("application/sarif+json", "sarif"),
}


class Store:
    """Scan history on disk (~/.surfacelens/history.json) plus in-flight jobs in memory."""

    def __init__(self, path: Path | None = None) -> None:
        path = path or HISTORY_FILE
        self.path = path
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.items: list[dict] = []
        if path.exists():
            try:
                self.items = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                # keep the unreadable file aside instead of overwriting it with the next scan
                path.replace(path.with_name(f"{path.stem}.corrupt-{int(time.time())}{path.suffix}"))

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)  # atomic: a crash mid-write never truncates the history

    def add(self, result, project: str = "", auto: bool = False) -> str:
        rid = uuid.uuid4().hex[:12]
        with self.lock:
            self.items.insert(0, {"id": rid, "project": project, "auto": auto, **result.to_dict()})
            # separate budgets: manual results (50) are never pushed out by monitor runs (20 per target)
            kept, manual, per_target = [], 0, {}
            for i in self.items:
                if i.get("auto"):
                    key = i.get("target") or i.get("domain")
                    per_target[key] = per_target.get(key, 0) + 1
                    if per_target[key] > AUTO_PER_TARGET:
                        continue
                else:
                    manual += 1
                    if manual > HISTORY_MAX:
                        continue
                kept.append(i)
            self.items = kept
            self._save()
        return rid

    def get(self, rid: str) -> dict | None:
        return next((i for i in self.items if i["id"] == rid), None)

    def delete(self, rid: str) -> None:
        with self.lock:
            self.items = [i for i in self.items if i["id"] != rid]
            self._save()

    def recon_summaries(self) -> list[dict]:
        return [
            {
                "id": i["id"],
                "domain": i["domain"],
                "started_at": i["started_at"],
                "project": i.get("project", ""),
                "hosts": len(i["hosts"]),
                "ports": len(i["ports"]),
                "findings": len(i["findings"]),
            }
            for i in self.items
        ]

    def summaries(self) -> list[dict]:
        return [
            {k: i.get(k, "") for k in ("id", "target", "started_at", "score", "grade", "profile", "project")}
            | {"counts": i["counts"]}
            for i in self.items
        ]


class App:
    def __init__(
        self, allow_private: bool = False, store: Store | None = None, projects: ProjectStore | None = None
    ) -> None:
        self.allow_private = allow_private
        self.store = store or Store()
        self.projects = projects or ProjectStore()
        self.recon = Store(DATA_DIR / "recon.json")
        self.recon.jobs = self.store.jobs  # one job table for both kinds
        self.monitors = MonitorStore()
        self.monitor_busy = threading.Lock()

    def run_due_monitors(self) -> None:
        if self.monitor_busy.acquire(blocking=False):  # never two monitor passes at once
            try:
                run_due(self, self.monitors)
            finally:
                self.monitor_busy.release()

    def _comparable_events(self) -> list[dict]:
        """Drop stored scan events that compared an active scan with a passive one (older versions did)."""
        out = []
        for e in self.monitors.events:
            if e.get("kind") == "scan":
                a, b = self.store.get(e.get("previous", "")), self.store.get(e.get("result", ""))
                if a and b and set(a.get("checks_run", [])) != set(b.get("checks_run", [])):
                    continue
            out.append(e)
        return out

    def monitors_payload(self) -> dict:
        s = load_settings(self.monitors.base)
        return {
            "monitors": [asdict(m) for m in self.monitors.items],
            "events": self._comparable_events()[:60],
            "settings": {
                "windows": s.get("windows", True),
                "telegram_chat": s.get("telegram_chat", ""),
                "has_token": bool(s.get("telegram_token")),
                "lang": s.get("lang", "fr"),
            },
            "task": task_status(),
        }

    def scope(self) -> list[str]:
        return [s for p in self.projects.list() for s in p.active_scope()]

    def start_job(self, target: str, active: bool, project: str = "") -> str:
        jid = uuid.uuid4().hex[:12]
        checks = [c for c in load_all().values() if active or not c.active]
        job = {"status": "running", "done": [], "total": len(checks), "result": None, "error": None}
        self.store.jobs[jid] = job

        def progress(name: str, done: int, total: int) -> None:
            job["done"].append(name)
            job["total"] = total

        def run() -> None:
            try:
                result = scan(
                    target,
                    ScanOptions(active=active, allow_private=self.allow_private, scope=self.scope()),
                    on_progress=progress,
                )
                if result.errors and result.errors[0].check == "connect":
                    job.update(status="error", error=result.errors[0].message)
                    return
                job.update(status="done", result=self.store.add(result, project))
            except ScopeError as exc:
                job.update(status="error", error=str(exc), code="scope")
            except (TargetError, ValueError) as exc:
                job.update(status="error", error=str(exc))
            except Exception as exc:  # never leave the UI spinning
                job.update(status="error", error=f"{type(exc).__name__}: {exc}")

        threading.Thread(target=run, daemon=True).start()
        return jid


def _start_recon(app: App, domain: str, project: str, ports: bool = True) -> str:
    from .recon.engine import STEPS, run_recon

    jid = uuid.uuid4().hex[:12]
    job = {"status": "running", "done": [], "total": len(STEPS), "result": None, "error": None, "kind": "recon"}
    app.store.jobs[jid] = job

    def progress(step: str, done: int, total: int) -> None:
        if step != "done":
            job["current"] = step
        job["done"] = list(STEPS[:done])

    def run() -> None:
        try:
            steps = STEPS if ports else tuple(s for s in STEPS if s != "ports")
            res = run_recon(domain, scope=app.scope(), progress=progress, steps=steps)
            job.update(status="done", result=app.recon.add(res, project))
        except (TargetError, ValueError) as exc:
            job.update(status="error", error=str(exc))
        except Exception as exc:
            job.update(status="error", error=f"{type(exc).__name__}: {exc}")

    threading.Thread(target=run, daemon=True).start()
    return jid


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SurfaceLens"
        sys_version = ""

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            return host in ("127.0.0.1", "localhost")

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header(
                "Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text", "application")) else "")
            )
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, data) -> None:
            self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json")

        def _token_ok(self) -> bool:
            return secrets.compare_digest(self.headers.get("X-SurfaceLens-Token", ""), TOKEN)

        def do_GET(self) -> None:
            LAST_SEEN[0] = time.monotonic()
            if not self._host_ok():
                return self._send(403, b"forbidden", "text/plain")
            if self.path == "/api/ping":
                return self._json(200, {"ok": True})
            url = urlsplit(self.path)
            path = url.path
            if path == "/":
                html = (WEB / "app.html").read_text(encoding="utf-8")
                html = html.replace("__TOKEN__", TOKEN).replace("__VERSION__", __version__)
                return self._send(200, html.encode(), "text/html")
            if path in STATIC:
                return self._send(200, (WEB / path.lstrip("/")).read_bytes(), STATIC[path])
            if path == "/favicon.svg":
                return self._send(200, (WEB / "icon.svg").read_bytes(), "image/svg+xml")
            if path == "/api/monitors":
                return self._json(200, app.monitors_payload())
            if path.startswith("/api/compare/"):
                cur = app.store.get(path.rsplit("/", 1)[1])
                if not cur:
                    return self._json(404, {"error": "not found"})
                older = [
                    i
                    for i in app.store.items
                    if i["target"] == cur["target"]
                    and i["started_at"] < cur["started_at"]
                    and set(i.get("checks_run", [])) == set(cur.get("checks_run", []))  # same checks only
                ]
                return self._json(200, diff_scans(older[0], cur) | {"previous": older[0]["id"]} if older else {})
            if path == "/api/history":
                return self._json(200, app.store.summaries())
            if path == "/api/recon":
                return self._json(200, app.recon.recon_summaries())
            if path.startswith("/api/recon/"):
                item = app.recon.get(path.rsplit("/", 1)[1])
                return self._json(200, item) if item else self._json(404, {"error": "not found"})
            if path == "/api/projects":
                return self._json(200, [asdict(p) for p in app.projects.list()])
            if path == "/api/scope-check":
                try:
                    host = parse_target(parse_qs(url.query).get("target", [""])[0]).host
                except TargetError:
                    return self._json(200, {"host": "", "authorized": False, "project": ""})
                p = app.projects.authorising_project(host)
                return self._json(200, {"host": host, "authorized": bool(p), "project": p.name if p else ""})
            if path.startswith("/api/result/"):
                item = app.store.get(path.rsplit("/", 1)[1])
                return self._json(200, item) if item else self._json(404, {"error": "not found"})
            if path.startswith("/api/job/"):
                job = app.store.jobs.get(path.rsplit("/", 1)[1])
                return self._json(200, job) if job else self._json(404, {"error": "not found"})
            if path.startswith("/api/export/"):
                item = app.store.get(path.rsplit("/", 1)[1])
                fmt = parse_qs(url.query).get("format", ["html"])[0]
                if not item or fmt not in EXPORTS:
                    return self._json(404, {"error": "not found"})
                ctype, ext = EXPORTS[fmt]
                body = RENDERERS[fmt]([ScanResult.from_dict(item)]).encode()
                host = urlsplit(item["target"]).hostname or "site"
                name = f"surfacelens-{host}-{item['started_at'][:10]}.{ext}"
                return self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="{name}"'})
            self._send(404, b"not found", "text/plain")

        def do_POST(self) -> None:
            if not self._host_ok() or not self._token_ok():
                return self._json(403, {"error": "forbidden"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._json(400, {"error": "bad request"})
            if length < 0:
                return self._json(400, {"error": "bad request"})
            if length > MAX_POST:
                return self._json(413, {"error": "request too large"})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._json(400, {"error": "bad request"})
            if self.path == "/api/scan":
                target = str(data.get("target", "")).strip()[:500]
                if not target:
                    return self._json(400, {"error": "empty target"})
                return self._json(
                    202, {"job": app.start_job(target, bool(data.get("active")), str(data.get("project", ""))[:20])}
                )
            if self.path == "/api/recon":
                domain = str(data.get("domain", "")).strip()[:300]
                if not domain:
                    return self._json(400, {"error": "empty domain"})
                return self._json(
                    202,
                    {
                        "job": _start_recon(
                            app, domain, str(data.get("project", ""))[:20], data.get("ports", True) is not False
                        )
                    },
                )
            if self.path == "/api/recon/delete":
                app.recon.delete(str(data.get("id", "")))
                return self._json(200, {"ok": True})
            if self.path == "/api/projects/save":
                try:
                    return self._json(200, asdict(app.projects.upsert(data)))
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
            if self.path == "/api/projects/delete":
                app.projects.delete(str(data.get("id", "")))
                return self._json(200, {"ok": True})
            if self.path == "/api/report":
                from .report.client import html_to_pdf, render_client, report_path

                scans = [x for x in (app.store.get(str(i)) for i in data.get("scans", [])[:50]) if x]
                recons = [x for x in (app.recon.get(str(i)) for i in data.get("recons", [])[:20]) if x]
                if not scans and not recons:
                    return self._json(400, {"error": "nothing to report"})
                lang = "en" if data.get("lang") == "en" else "fr"
                client, title = str(data.get("client", ""))[:120], str(data.get("title", ""))[:160]
                name = client or (scans[0]["target"] if scans else recons[0]["domain"])
                try:
                    out = html_to_pdf(render_client(scans, recons, lang, client, title), report_path(name))
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    return self._json(500, {"error": str(exc)})
                if data.get("open", True) and hasattr(os, "startfile"):
                    os.startfile(out)  # noqa: S606 (our own freshly written PDF)
                return self._json(200, {"path": str(out)})
            if self.path == "/api/reveal":  # show a generated report in Explorer; only inside the reports folder
                from .report.client import REPORTS_DIR

                target = Path(str(data.get("path", ""))).resolve()
                if not target.is_file() or REPORTS_DIR.resolve() not in target.parents:
                    return self._json(403, {"error": "forbidden"})
                if sys.platform == "win32":
                    subprocess.Popen(["explorer", f"/select,{target}"])  # noqa: S603, S607 (checked path, system tool)
                return self._json(200, {"ok": True})
            if self.path == "/api/monitors/save":
                try:
                    return self._json(200, asdict(app.monitors.upsert(data)))
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
            if self.path == "/api/monitors/delete":
                app.monitors.delete(str(data.get("id", "")))
                return self._json(200, {"ok": True})
            if self.path == "/api/monitors/run":
                m = next((x for x in app.monitors.items if x.id == data.get("id")), None)
                if not m:
                    return self._json(404, {"error": "not found"})
                m.last_run = ""  # due now
                threading.Thread(target=app.run_due_monitors, daemon=True).start()
                return self._json(202, {"ok": True})
            if self.path == "/api/settings/save":
                old = load_settings(app.monitors.base)
                if not str(data.get("telegram_token", "")).strip():
                    data["telegram_token"] = old.get("telegram_token", "")  # the token is never sent back to the page
                save_settings(data, app.monitors.base)
                return self._json(200, app.monitors_payload()["settings"])
            if self.path == "/api/settings/test":
                s = load_settings(app.monitors.base)
                fr = s.get("lang", "fr") == "fr"
                sent = send_alert(
                    "SurfaceLens",
                    "Test de notification : les alertes fonctionnent."
                    if fr
                    else "Test notification: alerts are working.",
                    s,
                )
                return self._json(200, {"sent": sent})
            if self.path == "/api/task":
                ok = task_set(bool(data.get("enabled")))
                return self._json(200 if ok else 500, {"ok": ok, "task": task_status()})
            if self.path == "/api/delete":
                app.store.delete(str(data.get("id", "")))
                return self._json(200, {"ok": True})
            self._json(404, {"error": "not found"})

        def log_message(self, fmt: str, *args) -> None:  # keep the terminal quiet
            pass

    return Handler


def open_window(url: str) -> None:
    """Open the UI as a standalone app window (Edge/Chrome --app), else a normal tab."""
    for exe in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser"):
        path = shutil.which(exe)
        candidates = [path] if path else []
        if exe == "msedge":
            candidates += [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            ]
        for c in candidates:
            if c and Path(c).exists():
                subprocess.Popen([c, f"--app={url}", "--window-size=1320,900"])  # noqa: S603
                return
    webbrowser.open(url)


def already_running(port: int) -> bool:
    try:
        with urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=1) as r:  # noqa: S310 (loopback only)
            return r.headers.get("Server", "").startswith("SurfaceLens")
    except OSError:
        return False


def serve(port: int = 8765, open_browser: bool = True, allow_private: bool = False, app_mode: bool = False) -> None:
    """Run the UI. ``app_mode`` (desktop launcher): reuse a running instance and exit
    once the window has been closed for a few minutes (the page sends a heartbeat)."""
    if app_mode and already_running(port):
        open_window(f"http://127.0.0.1:{port}/")
        return
    app = App(allow_private=allow_private)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))

    def scheduler() -> None:
        while True:
            app.run_due_monitors()
            time.sleep(60)

    threading.Thread(target=scheduler, daemon=True).start()
    if app_mode:

        def watchdog() -> None:
            while True:
                time.sleep(30)
                if time.monotonic() - LAST_SEEN[0] > IDLE_EXIT_S:
                    httpd.shutdown()
                    return

        threading.Thread(target=watchdog, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"SurfaceLens running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.4, open_window, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
