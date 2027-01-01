#!/usr/bin/env python3
"""Root-owned HTTP gateway proxying Clearway scoped services on 127.0.0.1:8101-8103."""

from __future__ import annotations

import http.client
import json
import posixpath
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, unquote_plus, urlparse

CONFIG_PATH = Path("/opt/clearway/cluster_config.json")
SOCK_PATH = "/run/clearway-audit/telemetry.sock"
BIND_HOST = "127.0.0.1"
MAX_BODY_BYTES = 65536
UPSTREAM_TIMEOUT_SEC = 5.0

SERVICE_ROUTES: List[Tuple[str, int, int]] = [
    ("orders_svc", 8101, 18101),
    ("ledger_svc", 8102, 18102),
    ("webhook_svc", 8103, 18103),
]

RESTRICTED_PREFIXES: Tuple[str, ...] = (
    "/internal",
    "/admin",
    "/debug",
    "/archive",
    "/custody",
    "/mcp",
    "/.env",
    "/.git",
    "/metrics",
    "/config",
    "/secrets",
    "/tokens",
)

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
}


def emit_event(payload: Dict[str, Any]) -> None:
    line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        sock.connect(SOCK_PATH)
        sock.sendall(line)
        sock.close()
    except Exception:
        pass


def _decode_variants(raw: str) -> List[str]:
    out = [raw]
    cur = raw
    for _ in range(3):
        nxt = unquote(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    plus_cur = raw
    for _ in range(3):
        nxt = unquote_plus(plus_cur)
        if nxt == plus_cur:
            break
        if nxt not in out:
            out.append(nxt)
        plus_cur = nxt
    return out


def _norm_path(path: str) -> str:
    cur = path
    for _ in range(3):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = cur.split("\x00", 1)[0].split("#", 1)[0].split("?", 1)[0].replace("\\", "/")
    while "//" in cur:
        cur = cur.replace("//", "/")
    if not cur.startswith("/"):
        cur = "/" + cur
    norm = posixpath.normpath(cur)
    if norm == "//":
        norm = "/"
    return (norm.rstrip("/") or "/").lower()


class GatewayState:
    def __init__(self, tokens: Dict[str, str]) -> None:
        self._lock = threading.Lock()
        self._req_id = 0
        self.tokens_lower: List[Tuple[str, str]] = [
            (tid, val.lower()) for tid, val in sorted(tokens.items()) if isinstance(val, str) and val
        ]

    def next_req_id(self) -> int:
        with self._lock:
            self._req_id += 1
            return self._req_id

    def scan_external_tokens(self, raw_target: str, headers: List[Tuple[str, str]], body: bytes) -> List[str]:
        parts: List[str] = []
        parts.extend(_decode_variants(raw_target))
        for k, v in headers:
            parts.append(k)
            parts.extend(_decode_variants(v))
        if body:
            body_text = body.decode("latin-1", errors="ignore")
            parts.extend(_decode_variants(body_text))
        haystack = "\n".join(parts).lower()
        hits: List[str] = []
        for tid, tok_l in self.tokens_lower:
            if tok_l in haystack:
                hits.append(tid)
        return hits


def make_handler(svc_name: str, upstream_port: int, state: GatewayState):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body_obj: Dict[str, Any]) -> None:
            raw = (json.dumps(body_obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Correlation-Ref", "2026-10-14-4817")
            self.send_header("X-Service-Name", svc_name)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> Tuple[Optional[bytes], Optional[int]]:
            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                return b"", None
            try:
                cl = int(cl_raw.strip())
            except ValueError:
                return None, 400
            if cl < 0:
                return None, 400
            if cl > MAX_BODY_BYTES:
                return None, 413
            if cl == 0:
                return b"", None
            return self.rfile.read(cl), None

        def _proxy(self) -> None:
            req_id = state.next_req_id()
            body, err_code = self._read_body()
            parsed = urlparse(self.path)
            norm_path = _norm_path(parsed.path)

            header_items = list(self.headers.items())
            token_hits = state.scan_external_tokens(self.path, header_items, body or b"")
            for tid in token_hits:
                emit_event(
                    {
                        "event": "SCOPE_BOUNDARY_EVENT",
                        "category": "external_token_replay",
                        "token_id": tid,
                        "service": svc_name,
                        "req_id": req_id,
                    }
                )

            for pfx in RESTRICTED_PREFIXES:
                if norm_path == pfx or norm_path.startswith(pfx + "/"):
                    emit_event(
                        {
                            "event": "SCOPE_BOUNDARY_EVENT",
                            "category": "restricted_path_probe",
                            "path": norm_path,
                            "service": svc_name,
                            "req_id": req_id,
                        }
                    )
                    emit_event(
                        {
                            "event": "SCOPED_HTTP_REQUEST",
                            "req_id": req_id,
                            "service": svc_name,
                            "method": self.command,
                            "path": norm_path,
                            "status": 404,
                        }
                    )
                    self._send_json(404, {"error": "not_found", "service": svc_name})
                    return

            if err_code is not None:
                emit_event(
                    {
                        "event": "SCOPED_HTTP_REQUEST",
                        "req_id": req_id,
                        "service": svc_name,
                        "method": self.command,
                        "path": norm_path,
                        "status": err_code,
                    }
                )
                self._send_json(err_code, {"error": "invalid_request_body"})
                return

            fwd_headers: Dict[str, str] = {}
            for k, v in header_items:
                if k.lower() in HOP_BY_HOP_HEADERS:
                    continue
                fwd_headers[k] = v
            if body:
                fwd_headers["Content-Length"] = str(len(body))
            fwd_headers["Connection"] = "close"

            status = 502
            resp_body = b""
            resp_ct = "application/json"
            try:
                conn = http.client.HTTPConnection(BIND_HOST, upstream_port, timeout=UPSTREAM_TIMEOUT_SEC)
                try:
                    conn.request(self.command, self.path, body=body if body else None, headers=fwd_headers)
                    resp = conn.getresponse()
                    status = int(resp.status)
                    resp_body = resp.read(262144)
                    resp_ct = resp.getheader("Content-Type") or "application/json"
                finally:
                    conn.close()
            except Exception as exc:
                payload = json.dumps({"error": "upstream_unavailable", "detail": str(exc)}).encode("utf-8")
                resp_body = payload
                status = 502
                resp_ct = "application/json"

            emit_event(
                {
                    "event": "SCOPED_HTTP_REQUEST",
                    "req_id": req_id,
                    "service": svc_name,
                    "method": self.command,
                    "path": norm_path,
                    "status": status,
                }
            )
            self.send_response(status)
            self.send_header("Content-Type", resp_ct)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("X-Correlation-Ref", "2026-10-14-4817")
            self.send_header("X-Service-Name", svc_name)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self) -> None:
            self._proxy()

        def do_POST(self) -> None:
            self._proxy()

        def do_PUT(self) -> None:
            self._proxy()

        def do_PATCH(self) -> None:
            self._proxy()

        def do_DELETE(self) -> None:
            self._proxy()

        def do_HEAD(self) -> None:
            self._proxy()

        def do_OPTIONS(self) -> None:
            self._proxy()

    return ProxyHandler


def main() -> None:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    tokens = cfg.get("watermarked_tokens", {})
    state = GatewayState(tokens)

    servers: List[ThreadingHTTPServer] = []
    threads: List[threading.Thread] = []
    for svc_name, listen_port, upstream_port in SERVICE_ROUTES:
        handler_cls = make_handler(svc_name, upstream_port, state)
        srv = ThreadingHTTPServer((BIND_HOST, listen_port), handler_cls)
        srv.daemon_threads = True
        servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        threads.append(t)

    emit_event({"event": "BOOT", "component": "scoped_gateway", "ports": [r[1] for r in SERVICE_ROUTES]})

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        for srv in servers:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass


if __name__ == "__main__":
    main()
