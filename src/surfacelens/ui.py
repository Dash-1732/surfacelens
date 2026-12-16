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
import secrets
import shutil
import subprocess
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .checks import load_all
from .models import ScanResult
from .report import RENDERERS
from .scanner import ScanOptions, scan
from .target import TargetError

WEB = Path(__file__).parent / "web"
HISTORY_FILE = Path.home() / ".surfacelens" / "history.json"
HISTORY_MAX = 50
TOKEN = secrets.token_urlsafe(24)

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
STATIC = {"/app.js": "application/javascript", "/app.css": "text/css", "/fr.json": "application/json"}
EXPORTS = {"html": ("text/html", "html"), "json": ("application/json", "json"), "md": ("text/markdown", "md"),
           "sarif": ("application/sarif+json", "sarif")}


class Store:
    """Scan history on disk (~/.surfacelens/history.json) plus in-flight jobs in memory."""

    def __init__(self, path: Path = HISTORY_FILE) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        try:
            self.items: list[dict] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.items = []

    def add(self, result: ScanResult) -> str:
        rid = uuid.uuid4().hex[:12]
        with self.lock:
            self.items.insert(0, {"id": rid, **result.to_dict()})
            del self.items[HISTORY_MAX:]
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.items, ensure_ascii=False), encoding="utf-8")
        return rid

    def get(self, rid: str) -> dict | None:
        return next((i for i in self.items if i["id"] == rid), None)

    def delete(self, rid: str) -> None:
        with self.lock:
            self.items = [i for i in self.items if i["id"] != rid]
            self.path.write_text(json.dumps(self.items, ensure_ascii=False), encoding="utf-8")

    def summaries(self) -> list[dict]:
        return [{k: i[k] for k in ("id", "target", "started_at", "score", "grade", "profile")} | {"counts": i["counts"]}
                for i in self.items]


class App:
    def __init__(self, allow_private: bool = False, store: Store | None = None) -> None:
        self.allow_private = allow_private
        self.store = store or Store()

    def start_job(self, target: str, active: bool) -> str:
        jid = uuid.uuid4().hex[:12]
        checks = [c for c in load_all().values() if active or not c.active]
        job = {"status": "running", "done": [], "total": len(checks), "result": None, "error": None}
        self.store.jobs[jid] = job

        def progress(name: str, done: int, total: int) -> None:
            job["done"].append(name)
            job["total"] = total

        def run() -> None:
            try:
                result = scan(target, ScanOptions(active=active, allow_private=self.allow_private),
                              on_progress=progress)
                if result.errors and result.errors[0].check == "connect":
                    job.update(status="error", error=result.errors[0].message)
                    return
                job.update(status="done", result=self.store.add(result))
            except (TargetError, ValueError) as exc:
                job.update(status="error", error=str(exc))
            except Exception as exc:  # never leave the UI spinning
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
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text", "application"))
                                                    else ""))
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
            if not self._host_ok():
                return self._send(403, b"forbidden", "text/plain")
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
            if path == "/api/history":
                return self._json(200, app.store.summaries())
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
            length = min(int(self.headers.get("Content-Length") or 0), 8192)
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._json(400, {"error": "bad request"})
            if self.path == "/api/scan":
                target = str(data.get("target", "")).strip()[:500]
                if not target:
                    return self._json(400, {"error": "empty target"})
                return self._json(202, {"job": app.start_job(target, bool(data.get("active")))})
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
            candidates += [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                           r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
        for c in candidates:
            if c and Path(c).exists():
                subprocess.Popen([c, f"--app={url}", "--window-size=1320,900"])  # noqa: S603
                return
    webbrowser.open(url)


def serve(port: int = 8765, open_browser: bool = True, allow_private: bool = False) -> None:
    app = App(allow_private=allow_private)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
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
