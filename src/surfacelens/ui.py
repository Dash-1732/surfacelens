"""Local one-page interface: type a site, get the report.

Security choices for a tool that makes outbound requests on demand:
- bound to 127.0.0.1 only, never exposed to the network;
- every form carries a per-process random token (CSRF), so another tab or site
  cannot drive scans through your browser;
- the Host header must be the loopback address (DNS-rebinding defence);
- the usual scope guard still refuses private targets.
"""

from __future__ import annotations

import secrets
import threading
import webbrowser
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .models import ScanResult
from .report.html import STYLE, render_result
from .scanner import ScanOptions, scan
from .target import TargetError

TOKEN = secrets.token_urlsafe(24)
ALLOW_PRIVATE = False

FORM_STYLE = """
form{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0 6px}
input[type=text]{flex:1 1 320px;padding:12px 14px;border-radius:10px;border:1px solid var(--line);
background:#0b0d11;color:var(--ink);font:15px ui-monospace,monospace}
button{padding:12px 18px;border-radius:10px;border:0;background:var(--ok);color:#06140d;font-weight:700;cursor:pointer}
label.opt{display:flex;gap:8px;align-items:center;color:var(--dim);font-size:13px;width:100%}
.notice{color:var(--medium);font-size:13px}
"""


def page(content: str = "", value: str = "", active: bool = False) -> str:
    checked = " checked" if active else ""
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; "
        "form-action 'self'\"><title>SurfaceLens</title>"
        f"<style>{STYLE}{FORM_STYLE}</style></head><body><main>"
        "<h1>SurfaceLens</h1><div class=\"meta\">Scan the public attack surface of a website.</div>"
        f'<form method="post" action="/scan"><input type="hidden" name="token" value="{TOKEN}">'
        f'<input type="text" name="target" placeholder="example.com" value="{escape(value)}" required autofocus>'
        "<button type=\"submit\">Scan</button>"
        f'<label class="opt"><input type="checkbox" name="active" value="1"{checked}> Active checks '
        "(probe exposed files, CORS, TRACE) — only on sites you are authorised to test</label></form>"
        f"{content}</main></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "SurfaceLens-UI"

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _send(self, code: int, html: str) -> None:
        data = html.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._send(403, "forbidden")
        self._send(200, page())

    def do_POST(self) -> None:
        if not self._host_ok() or self.path != "/scan":
            return self._send(403, "forbidden")
        length = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if not secrets.compare_digest(form.get("token", [""])[0], TOKEN):
            return self._send(403, page('<p class="notice">Session expired, reload the page.</p>'))
        target = form.get("target", [""])[0].strip()
        active = form.get("active", [""])[0] == "1"
        try:
            result: ScanResult = scan(target, ScanOptions(active=active, allow_private=ALLOW_PRIVATE))
            content = render_result(result)
        except (TargetError, ValueError) as exc:
            content = f'<p class="notice">{escape(str(exc))}</p>'
        self._send(200, page(content, target, active))

    def log_message(self, fmt: str, *args) -> None:  # keep the terminal quiet
        pass


def serve(port: int = 8765, open_browser: bool = True, allow_private: bool = False) -> None:
    global ALLOW_PRIVATE
    ALLOW_PRIVATE = allow_private
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"SurfaceLens UI running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
