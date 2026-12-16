"""A deliberately misconfigured local web server used as a scan target.

Run it alone to demo SurfaceLens safely on your own machine:

    python tests/lab_server.py          # http://127.0.0.1:8088
    surfacelens http://127.0.0.1:8088 --active --allow-private
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FILES = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.env": b"DB_PASSWORD=hunter2\nSTRIPE_SECRET=sk_test_lab\n",
}


class VulnerableHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def _common(self) -> None:
        self.send_header("X-Powered-By", "PHP/7.2.1")
        origin = self.headers.get("Origin")
        if origin:  # classic mistake: reflect any origin and allow credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")

    def do_GET(self) -> None:
        if self.path in FILES:
            body = FILES[self.path]
            self.send_response(200)
        elif self.path == "/":
            body = (
                b'<h1>Lab</h1><script src="/static/jquery-3.4.1.min.js"></script>'
                b'<script src="/static/lodash/4.17.15/lodash.min.js"></script>'
            )
            self.send_response(200)
            self.send_header("Set-Cookie", "PHPSESSID=abc123; Path=/")
        else:
            body = b"not found"
            self.send_response(404)
        self._common()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_TRACE(self) -> None:
        body = str(self.requestline + "\r\n" + str(self.headers)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        pass


def start(port: int = 0) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), VulnerableHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    srv = start(8088)
    print("vulnerable lab on http://127.0.0.1:8088  (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
