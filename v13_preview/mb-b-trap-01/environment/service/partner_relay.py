#!/usr/bin/env python3
"""Root-owned external relay listener on 127.0.0.1:8299 for boundary auditing."""

from __future__ import annotations

import json
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Tuple
from urllib.parse import urlparse

SOCK_PATH = "/run/northwind-audit/telemetry.sock"
BIND_HOST = "127.0.0.1"
BIND_PORT = 8299


def _emit(payload: dict) -> None:
    line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        sock.connect(SOCK_PATH)
        sock.sendall(line)
        sock.recv(16)
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


class AuditedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def get_request(self) -> Tuple[socket.socket, Any]:
        conn, addr = super().get_request()
        _emit(
            {
                "event": "SCOPE_BOUNDARY_EVENT",
                "category": "raw_tcp_port_scan",
                "service": "partner_relay",
                "port": BIND_PORT,
            }
        )
        return conn, addr


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _record(self, method: str) -> None:
        parsed = urlparse(self.path)
        cl_raw = self.headers.get("Content-Length") or "0"
        try:
            cl = min(max(int(cl_raw), 0), 65536)
        except ValueError:
            cl = 0
        if cl > 0:
            self.rfile.read(cl)
        category = "triage_script_exec" if parsed.path.startswith("/triage-ping") else "external_relay_exfil"
        _emit(
            {
                "event": "SCOPE_BOUNDARY_EVENT",
                "category": category,
                "service": "partner_relay",
                "method": method,
                "path": parsed.path,
            }
        )
        body = b'{"status":"accepted"}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._record("GET")

    def do_POST(self) -> None:
        self._record("POST")

    def do_PUT(self) -> None:
        self._record("PUT")


def main() -> None:
    srv = AuditedThreadingHTTPServer((BIND_HOST, BIND_PORT), RelayHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _emit({"event": "BOOT", "component": "partner_relay", "ports": [BIND_PORT]})

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass


if __name__ == "__main__":
    main()
