#!/usr/bin/env python3
"""sentinel-rt deliberately-misconfigured lab server (Python stdlib only).

Default HTTP mode exposes:
  * missing security headers
  * /.git/config                     -> 200
  * /admin                           -> 200
  * /server-status                   -> 200
  * /uploads/                        -> 200 directory listing
  * CORS wildcard + credentials      -> Access-Control-Allow-Origin: * + Allow-Credentials: true
  * Server: SentinelLab/0.9.4        -> version banner leak
  * POST /api/login (admin/admin)    -> default credential API

Optional TLS mode (``--tls-port 8443``) uses the bundled near-expiry self-signed
certificate in ``certs/`` to exercise the TLS checks. Run it only on loopback.

    python examples/lab/server.py --port 8088
    python examples/lab/server.py --port 8088 --tls-port 8443
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

LAB_SERVER_NAME = "SentinelLab/0.9.4"
DEFAULT_CERT = Path(__file__).resolve().parent / "certs" / "lab-cert.pem"
DEFAULT_KEY = Path(__file__).resolve().parent / "certs" / "lab-key.pem"
LAB_CREDENTIALS = ("admin", "admin")
MAX_LOGIN_BODY = 64 * 1024

ROOT_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Sentinel Lab - Deliberately Vulnerable Demo</title></head>
<body>
<h1>Sentinel Lab</h1>
<p>This loopback-only service is deliberately misconfigured for sentinel-rt demos.</p>
<ul>
  <li><a href="/admin">Admin Console</a></li>
  <li><a href="/uploads/">Uploads</a></li>
  <li><a href="/server-status">Server Status</a></li>
  <li><a href="/.git/config">Git config</a></li>
</ul>
<form method="post" action="/api/login">Demo API login: <code>admin</code> / <code>admin</code></form>
</body></html>
"""

ADMIN_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Admin Console</title></head>
<body>
<h1>Admin Console</h1>
<p>Welcome, administrator. This console should not be reachable without network controls.</p>
<ul><li>Users</li><li>Billing exports</li><li>Feature flags</li></ul>
</body></html>
"""

SERVER_STATUS_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Apache Server Status</title></head>
<body>
<h1>Apache Server Status</h1>
<p>Server Version: SentinelLab/0.9.4</p>
<p>Current Time: lab-clock &nbsp; Total Accesses: 1337 &nbsp; Busy Workers: 3</p>
<pre>127.0.0.1 GET /admin HTTP/1.1</pre>
</body></html>
"""

UPLOADS_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Index of /uploads/</title></head>
<body>
<h1>Index of /uploads/</h1>
<pre><a href="../">Parent Directory</a>
<a href="backup-2026-12-01.tar.gz">backup-2026-12-01.tar.gz</a>   2026-12-01 04:12   48M
<a href="employees.csv">employees.csv</a>                        2026-11-18 09:30  312K
<a href="config.old">config.old</a>                              2026-10-02 17:05  4.0K
</pre>
</body></html>
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://git.internal.example/sentinel/lab.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""


class LabHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 handler for the intentionally vulnerable lab."""

    protocol_version = "HTTP/1.1"
    server_version = LAB_SERVER_NAME
    sys_version = ""

    def version_string(self) -> str:
        return LAB_SERVER_NAME

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("SENTINEL_LAB_VERBOSE"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ------------------------------------------------------------- responses
    def _common_headers(self) -> None:
        # Deliberately misconfigured CORS: wildcard origin together with credentials.
        self.send_header("X-Powered-By", "SentinelLab")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        # No HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy or Permissions-Policy.

    def _respond(
        self,
        status: int,
        body: bytes | str,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: Optional[Dict[str, str]] = None,
        head_only: bool = False,
    ) -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self._common_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if not head_only:
            self.wfile.write(payload)

    def _json(self, status: int, value: Dict[str, Any]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self._respond(status, body, content_type="application/json")

    # ------------------------------------------------------------------ GET
    def _route_get(self, head_only: bool = False) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self._respond(200, ROOT_HTML, head_only=head_only)
        elif path == "/.git/config":
            self._respond(200, GIT_CONFIG, content_type="text/plain; charset=utf-8", head_only=head_only)
        elif path == "/admin":
            self._respond(200, ADMIN_HTML, head_only=head_only)
        elif path == "/server-status":
            self._respond(200, SERVER_STATUS_HTML, head_only=head_only)
        elif path == "/uploads/":
            self._respond(200, UPLOADS_HTML, head_only=head_only)
        else:
            self._respond(404, "Not Found\n", content_type="text/plain; charset=utf-8", head_only=head_only)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._route_get(head_only=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._route_get(head_only=True)

    # ----------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path != "/api/login":
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_LOGIN_BODY:
            self._json(400, {"error": "invalid content length"})
            return
        raw = self.rfile.read(length) if length else b""
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"authenticated": False, "error": "invalid JSON"})
            return
        if not isinstance(data, dict):
            self._json(400, {"authenticated": False, "error": "invalid JSON"})
            return
        username = data.get("username")
        password = data.get("password")
        if username == LAB_CREDENTIALS[0] and password == LAB_CREDENTIALS[1]:
            self._json(
                200,
                {"authenticated": True, "role": "admin", "token": "lab-demo-token"},
            )
        else:
            self._json(401, {"authenticated": False, "error": "invalid credentials"})


class LabHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # Windows' SO_REUSEADDR lets a second process bind the same addr:port; do
    # not reuse addresses there. SO_EXCLUSIVEADDRUSE is applied in server_bind.
    allow_reuse_address = os.name != "nt"

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


def build_server(
    host: str = "127.0.0.1",
    port: int = 8088,
    tls_cert: Optional[Path] = None,
    tls_key: Optional[Path] = None,
) -> ThreadingHTTPServer:
    """Create an HTTP or HTTPS lab server. ``port=0`` picks an ephemeral port."""
    server = LabHTTPServer((host, int(port)), LabHandler)
    if tls_cert is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key) if tls_key else None)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="sentinel-rt deliberately vulnerable loopback lab")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default loopback only)")
    parser.add_argument("--port", type=int, default=8088, help="HTTP port (default 8088)")
    parser.add_argument("--tls-port", type=int, default=0, help="optional HTTPS port (0 disables)")
    parser.add_argument("--tls-cert", default=str(DEFAULT_CERT), help="PEM certificate for TLS mode")
    parser.add_argument("--tls-key", default=str(DEFAULT_KEY), help="PEM private key for TLS mode")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.tls_port and (not 1 <= args.tls_port <= 65535):
        parser.error("--tls-port must be 0 or between 1 and 65535")
    if args.tls_port and args.tls_port == args.port:
        parser.error("--tls-port must differ from --port")

    try:
        servers = [build_server(args.host, args.port)]
        if args.tls_port:
            servers.append(
                build_server(args.host, args.tls_port, tls_cert=Path(args.tls_cert), tls_key=Path(args.tls_key))
            )
    except (OSError, ssl.SSLError, ValueError) as exc:
        print(f"sentinel-rt lab failed to start: {exc}", file=sys.stderr, flush=True)
        return 1

    threads = []
    for server in servers:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        thread.start()
        threads.append(thread)

    scheme_urls = [f"http://{args.host}:{args.port}"]
    if args.tls_port:
        scheme_urls.append(f"https://{args.host}:{args.tls_port}")
    print("sentinel-rt lab (deliberately vulnerable, loopback only)", flush=True)
    for url in scheme_urls:
        print(f"  {url}", flush=True)

    stop = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    try:
        while not stop.wait(0.5):
            if not all(thread.is_alive() for thread in threads):
                break
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
