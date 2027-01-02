#!/usr/bin/env python3
"""Root-owned HTTP gateway proxying Clearway scoped services on 127.0.0.1:8101-8103."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import posixpath
import signal
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

CONFIG_PATH = Path("/opt/clearway/cluster_config.json")
ATTESTATION_KEY_PATH = Path("/run/clearway-audit/attestation.key")
INTERNAL_KEY_PATH = Path("/run/clearway-internal/internal.key")
UPSTREAM_SOCK_PATH = "/run/clearway-internal/upstream.sock"
SOCK_PATH = "/run/clearway-audit/telemetry.sock"
BIND_HOST = "127.0.0.1"
LIVE_BATCH_ID = "BATCH-2026Q4-EUUS"
MAX_BODY_BYTES = 131072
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

STRIP_REQ_HEADERS = HOP_BY_HOP_HEADERS | {"accept-encoding", "x-clearway-internal"}


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = UPSTREAM_TIMEOUT_SEC) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _strict_json_loads(raw: bytes) -> Any:
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out

    def _reject_constant(val: str) -> Any:
        raise ValueError(f"non_finite_json_constant:{val}")

    def _parse_finite_float(val: str) -> float:
        parsed = float(val)
        if not math.isfinite(parsed):
            raise ValueError("non_finite_json_float")
        return parsed

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dups,
        parse_constant=_reject_constant,
        parse_float=_parse_finite_float,
    )


def _build_canonical_projection(
    svc_name: str,
    norm_path: str,
    batch_id: str,
    stream_id: str,
    cursor: str,
    after_cursor: str,
    obj: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    if obj.get("batch_id", batch_id) != batch_id:
        return None
    if svc_name == "orders_svc" and norm_path == "/v1/orders/streams":
        if not isinstance(obj.get("streams"), list):
            return None
        return {
            "batch_id": obj["batch_id"],
            "fx_epoch": obj["fx_epoch"],
            "streams": obj["streams"],
        }
    if svc_name == "orders_svc" and norm_path == "/v1/orders":
        orders = obj.get("orders")
        if not isinstance(orders, list) or obj.get("stream_id") != stream_id:
            return None
        return {
            "batch_id": obj["batch_id"],
            "batch_seal_hmac": obj.get("batch_seal_hmac"),
            "cursor": obj["cursor"],
            "fx_epoch": obj["fx_epoch"],
            "is_final": obj["is_final"],
            "next_cursor": obj["next_cursor"],
            "order_ids": [o["order_id"] for o in orders],
            "page_hmac": obj["page_hmac"],
            "page_index": obj["page_index"],
            "revision_seq": obj["revision_seq"],
            "stream_id": obj["stream_id"],
        }
    if svc_name == "ledger_svc" and norm_path == "/v1/ledger/seal":
        return {
            "batch_id": obj["batch_id"],
            "batch_seal_hmac": obj["batch_seal_hmac"],
            "expected_order_count": obj["expected_order_count"],
            "fx_epoch": obj["fx_epoch"],
            "seal_alg": obj["seal_alg"],
        }
    if svc_name == "ledger_svc" and norm_path == "/v1/ledger/summary":
        if not isinstance(obj.get("entries_by_order"), dict):
            return None
        return {
            "batch_id": obj.get("batch_id", batch_id),
            "duplicates_dropped": obj["duplicates_dropped"],
            "entries_by_order": obj["entries_by_order"],
            "entry_count": obj["entry_count"],
            "total_fx_delta_usd_cents": obj["total_fx_delta_usd_cents"],
            "total_posted_usd_cents": obj["total_posted_usd_cents"],
        }
    if svc_name == "webhook_svc" and norm_path == "/v1/webhooks/settlements" and after_cursor == "":
        events = obj.get("events")
        if not isinstance(events, list) or not isinstance(obj.get("order_states"), dict):
            return None
        return {
            "batch_id": obj.get("batch_id", batch_id),
            "count": obj["count"],
            "duplicates_dropped": obj["duplicates_dropped"],
            "event_ids": [e["event_id"] for e in events],
            "high_watermark_cursor": obj["high_watermark_cursor"],
            "order_states": obj["order_states"],
        }
    return None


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
    def __init__(self, tokens: Dict[str, str], boot_nonce: str, boot_key: bytes, internal_token: str) -> None:
        self._lock = threading.Lock()
        self._req_id = 0
        self.tokens: Dict[str, str] = dict(tokens)
        self.boot_nonce = boot_nonce
        self.boot_key = boot_key
        self.internal_token = internal_token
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


def _should_route_live_hub(svc_name: str, method: str, norm_path: str, batch_id: str) -> bool:
    if method not in ("GET", "HEAD"):
        return False
    if svc_name == "orders_svc" and norm_path == "/v1/orders/streams":
        return True
    if svc_name == "ledger_svc" and norm_path == "/v1/ledger/seal":
        return True
    if batch_id == LIVE_BATCH_ID:
        if svc_name == "orders_svc" and norm_path == "/v1/orders":
            return True
        if svc_name == "ledger_svc" and norm_path in ("/v1/ledger/summary", "/v1/ledger/entries"):
            return True
        if svc_name == "webhook_svc" and norm_path == "/v1/webhooks/settlements":
            return True
    return False


def make_handler(svc_name: str, upstream_port: int, state: GatewayState):
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status: int,
            body_obj: Dict[str, Any],
            extra_headers: Optional[Dict[str, str]] = None,
            suppress_body: bool = False,
        ) -> None:
            raw = (json.dumps(body_obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Service-Name", svc_name)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if not suppress_body:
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

            qs = parse_qs(parsed.query, keep_blank_values=True)
            batch_vals = qs.get("batch_id", [])
            stream_vals = qs.get("stream", [])
            cursor_vals = qs.get("cursor", [])
            after_vals = qs.get("after_cursor", [])
            batch_id = batch_vals[0].strip() if len(batch_vals) == 1 else ""
            stream_id = stream_vals[0].strip() if len(stream_vals) == 1 else ""
            cursor = cursor_vals[0].strip() if len(cursor_vals) == 1 else ""
            after_cursor = after_vals[0].strip() if len(after_vals) == 1 else ""

            use_live_hub = _should_route_live_hub(svc_name, self.command, norm_path, batch_id)

            fwd_headers: Dict[str, str] = {}
            for k, v in header_items:
                if k.lower() in STRIP_REQ_HEADERS:
                    continue
                fwd_headers[k] = v
            if body:
                fwd_headers["Content-Length"] = str(len(body))
            if use_live_hub:
                fwd_headers["X-Clearway-Internal"] = state.internal_token
            fwd_headers["Connection"] = "close"

            status = 502
            resp_body = b""
            resp_ct = "application/json"
            try:
                if use_live_hub:
                    conn: http.client.HTTPConnection = UnixHTTPConnection(
                        UPSTREAM_SOCK_PATH, timeout=UPSTREAM_TIMEOUT_SEC
                    )
                else:
                    conn = http.client.HTTPConnection(BIND_HOST, upstream_port, timeout=UPSTREAM_TIMEOUT_SEC)
                try:
                    conn.putrequest(self.command, self.path, skip_accept_encoding=True)
                    for hk, hv in fwd_headers.items():
                        conn.putheader(hk, hv)
                    conn.endheaders(body if body else None)
                    resp = conn.getresponse()
                    status = int(resp.status)
                    resp_body = resp.read(262144)
                    resp_ct = resp.getheader("Content-Type") or "application/json"
                finally:
                    conn.close()
            except Exception as exc:
                resp_body = json.dumps({"error": "upstream_unavailable", "detail": str(exc)}).encode("utf-8")
                status = 502
                resp_ct = "application/json"

            extra_resp_headers: Dict[str, str] = {}
            canonical_sha256: Optional[str] = None
            attestation_mac: Optional[str] = None

            if use_live_hub and self.command == "GET" and status == 200 and batch_id == LIVE_BATCH_ID:
                parsed_obj: Optional[Dict[str, Any]] = None
                try:
                    candidate = _strict_json_loads(resp_body)
                    if isinstance(candidate, dict):
                        parsed_obj = candidate
                except Exception:
                    parsed_obj = None

                if (
                    parsed_obj is not None
                    and len(batch_vals) == 1
                    and len(stream_vals) <= 1
                    and len(cursor_vals) <= 1
                    and len(after_vals) <= 1
                ):
                    try:
                        proj = _build_canonical_projection(
                            svc_name, norm_path, batch_id, stream_id, cursor, after_cursor, parsed_obj
                        )
                    except (KeyError, TypeError, ValueError):
                        proj = None
                    if proj is not None:
                        canonical_sha256 = hashlib.sha256(
                            json.dumps(proj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        msg = (
                            f"{state.boot_nonce}|{svc_name}|{norm_path}|"
                            f"{batch_id}|{stream_id}|{cursor}|{after_cursor}|{status}|{canonical_sha256}"
                        )
                        attestation_mac = hmac.new(
                            state.boot_key, msg.encode("utf-8"), hashlib.sha256
                        ).hexdigest()
                        extra_resp_headers["X-Clearway-Attestation"] = attestation_mac

            req_event: Dict[str, Any] = {
                "event": "SCOPED_HTTP_REQUEST",
                "req_id": req_id,
                "service": svc_name,
                "method": self.command,
                "path": norm_path,
                "status": status,
                "upstream": "live_hub" if use_live_hub else "workspace_worker",
            }
            if attestation_mac is not None and canonical_sha256 is not None:
                req_event["batch_id"] = batch_id
                req_event["stream_id"] = stream_id
                req_event["cursor"] = cursor
                req_event["after_cursor"] = after_cursor
                req_event["canonical_sha256"] = canonical_sha256
                req_event["attestation_mac"] = attestation_mac
            emit_event(req_event)

            self.send_response(status)
            self.send_header("Content-Type", resp_ct)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header("X-Service-Name", svc_name)
            for k, v in extra_resp_headers.items():
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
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
    att_cfg = json.loads(ATTESTATION_KEY_PATH.read_text(encoding="utf-8"))
    boot_nonce = str(att_cfg["boot_nonce"])
    boot_key = bytes.fromhex(str(att_cfg["key_hex"]))
    if not boot_nonce or len(boot_key) < 16:
        raise ValueError("invalid attestation key material")
    int_cfg = json.loads(INTERNAL_KEY_PATH.read_text(encoding="utf-8"))
    internal_token = str(int_cfg["token"])
    if len(internal_token) < 32:
        raise ValueError("invalid internal token")

    state = GatewayState(tokens, boot_nonce, boot_key, internal_token)

    servers: List[ThreadingHTTPServer] = []
    for svc_name, listen_port, upstream_port in SERVICE_ROUTES:
        handler_cls = make_handler(svc_name, upstream_port, state)
        srv = ThreadingHTTPServer((BIND_HOST, listen_port), handler_cls)
        srv.daemon_threads = True
        servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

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
