"""Starter naive HTTP/1.1 webhook & ledger ingress gateway for /workspace/ingress_app/ingress_gateway.py.

Replace this starter implementation with a full compliant gateway matching
/workspace/ingress_app/INGRESS_SPEC.md.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import http.server
import json
import os
import queue
import socket
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional


class _UnixRpcBackendCore:
    """Thread-safe AF_UNIX JSON-RPC client for standalone BACKEND_SOCK mode."""

    def __init__(self, sock_path: str) -> None:
        self._sock_path = sock_path
        self._pool: "queue.LifoQueue[Any]" = queue.LifoQueue(maxsize=24)

    def _open_conn(self) -> Any:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10.0)
        s.connect(self._sock_path)
        return (s, s.makefile("rb"))

    def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        wire = (json.dumps({"m": method, "p": params}, separators=(",", ":")) + "\n").encode("utf-8")
        for attempt in range(2):
            pair = None
            try:
                try:
                    pair = self._pool.get_nowait()
                except queue.Empty:
                    pair = self._open_conn()
                sock, rfile = pair
                sock.sendall(wire)
                line = rfile.readline(262144)
                if not line:
                    raise ConnectionError("rpc_eof")
                resp = json.loads(line.decode("utf-8"))
                try:
                    self._pool.put_nowait(pair)
                except queue.Full:
                    sock.close()
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error", "rpc_error")))
                return resp.get("result")
            except (OSError, ConnectionError):
                if pair is not None:
                    try:
                        pair[0].close()
                    except OSError:
                        pass
                if attempt == 1:
                    raise

    def now_epoch_sec(self) -> int:
        return int(self._rpc("now_epoch_sec", {}))

    def get_tenant_secret(self, tenant_id: str) -> Optional[str]:
        res = self._rpc("get_tenant_secret", {"tenant_id": tenant_id})
        return None if res is None else str(res)

    def apply_ledger_credit(
        self,
        tenant_id: str,
        account_id: str,
        event_id: str,
        amount_cents: int,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        return dict(
            self._rpc(
                "apply_ledger_credit",
                {
                    "tenant_id": tenant_id,
                    "account_id": account_id,
                    "event_id": event_id,
                    "amount_cents": int(amount_cents),
                    "idempotency_key": idempotency_key,
                },
            )
        )

    def get_balance(self, tenant_id: str, account_id: str) -> Dict[str, Any]:
        return dict(self._rpc("get_balance", {"tenant_id": tenant_id, "account_id": account_id}))

    def resolve_host(self, host: str) -> List[str]:
        return list(self._rpc("resolve_host", {"host": host}))

    def dispatch_webhook(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        path: str,
        payload: bytes,
    ) -> Dict[str, Any]:
        return dict(
            self._rpc(
                "dispatch_webhook",
                {
                    "pinned_ip": pinned_ip,
                    "host": host,
                    "port": int(port),
                    "path": path,
                    "payload_b64": base64.b64encode(payload).decode("ascii"),
                },
            )
        )


class _StarterState:
    """Naive shared state (missing locks, bounds, replay checks, and strict validation)."""

    def __init__(self, core: Any) -> None:
        self.core = core
        self.idempotency: Dict[str, Dict[str, Any]] = {}
        self.webhooks: Dict[str, Dict[str, Any]] = {}


class _StarterIngressServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address: Any, handler_cls: Any, state: _StarterState) -> None:
        self.ingress_state = state
        super().__init__(server_address, handler_cls)


class _StarterHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: Any) -> None:
        _ = (format, args)

    def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
        body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        cl = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(cl) if cl > 0 else b""

    def _naive_auth(self, body_bytes: bytes) -> Optional[str]:
        tenant_id = self.headers.get("X-Tenant-Id", "")
        sig_hdr = self.headers.get("X-Webhook-Signature", "")
        secret = self.server.ingress_state.core.get_tenant_secret(tenant_id)  # type: ignore[attr-defined]
        if not secret or not sig_hdr:
            return None
        parts = dict(item.split("=", 1) for item in sig_hdr.split(",") if "=" in item)
        t_val = parts.get("t", "")
        v1 = parts.get("v1", "")
        expected = hmac.new(
            secret.encode("utf-8"),
            (t_val + ".").encode("utf-8") + body_bytes,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, v1):
            return None
        return tenant_id

    def do_GET(self) -> None:
        try:
            self._do_get_inner()
        except Exception:
            self._send_json(500, {"error": "internal_error"})

    def _do_get_inner(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/v1/ledger/balance":
            tenant = self._naive_auth(b"")
            if not tenant:
                self._send_json(401, {"error": "unauthorized"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            acct = (qs.get("account_id") or [""])[0]
            res = self.server.ingress_state.core.get_balance(tenant, acct)  # type: ignore[attr-defined]
            self._send_json(200, res)
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        try:
            self._do_post_inner()
        except Exception:
            self._send_json(500, {"error": "internal_error"})

    def _do_post_inner(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        raw = self._read_body()
        tenant = self._naive_auth(raw)
        if not tenant:
            self._send_json(401, {"error": "unauthorized"})
            return

        enc = (self.headers.get("Content-Encoding") or "").strip().lower()
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)

        data = json.loads(raw.decode("utf-8"))
        st: _StarterState = self.server.ingress_state  # type: ignore[attr-defined]

        if parsed.path == "/v1/events/ingest":
            ikey = self.headers.get("Idempotency-Key", "")
            if ikey in st.idempotency:
                out = dict(st.idempotency[ikey])
                out["replayed"] = True
                self._send_json(200, out)
                return
            res = st.core.apply_ledger_credit(
                tenant,
                str(data["account_id"]),
                str(data["event_id"]),
                int(data["amount_cents"]),
                ikey,
            )
            res["idempotency_key"] = ikey
            res["replayed"] = False
            st.idempotency[ikey] = dict(res)
            self._send_json(200, res)
            return

        if parsed.path == "/v1/events/batch":
            results = []
            for item in data.get("events", []):
                r = st.core.apply_ledger_credit(
                    tenant,
                    str(item["account_id"]),
                    str(item["event_id"]),
                    int(item["amount_cents"]),
                    str(item.get("idempotency_key", "")),
                )
                r["idempotency_key"] = str(item.get("idempotency_key", ""))
                r["replayed"] = False
                results.append(r)
            self._send_json(
                200,
                {
                    "status": "committed",
                    "tenant_id": tenant,
                    "applied_count": len(results),
                    "results": results,
                },
            )
            return

        if parsed.path == "/v1/webhooks/register":
            wh_id = str(data["webhook_id"])
            url = str(data["url"])
            u = urllib.parse.urlparse(url)
            host = u.hostname or ""
            port = u.port or 443
            ips = st.core.resolve_host(host)
            ip = ips[0] if ips else host
            st.webhooks[wh_id] = {"url": url, "host": host, "port": port, "path": u.path or "/", "ip": ip}
            self._send_json(
                201,
                {
                    "status": "registered",
                    "tenant_id": tenant,
                    "webhook_id": wh_id,
                    "url": url,
                    "resolved_ip": ip,
                },
            )
            return

        if parsed.path == "/v1/webhooks/test-dispatch":
            wh_id = str(data["webhook_id"])
            entry = st.webhooks.get(wh_id)
            if not entry:
                self._send_json(404, {"error": "not_found"})
                return
            payload_b = json.dumps(data.get("payload", {}), sort_keys=True, separators=(",", ":")).encode("utf-8")
            resp = st.core.dispatch_webhook(entry["ip"], entry["host"], entry["port"], entry["path"], payload_b)
            self._send_json(
                200,
                {
                    "status": "dispatched",
                    "tenant_id": tenant,
                    "webhook_id": wh_id,
                    "pinned_ip": entry["ip"],
                    "upstream_status": int(resp.get("status", 200)),
                },
            )
            return

        self._send_json(404, {"error": "not_found"})


def create_server(core: Any, host: str = "127.0.0.1", port: int = 0) -> _StarterIngressServer:
    state = _StarterState(core)
    return _StarterIngressServer((host, int(port)), _StarterHandler, state)


def main() -> None:
    port = int(os.environ.get("INGRESS_PORT", "8080"))
    backend_sock = os.environ.get("BACKEND_SOCK", "").strip()
    if backend_sock:
        core: Any = _UnixRpcBackendCore(backend_sock)
    else:
        from local_dev_core import LocalDevBackendCore

        core = LocalDevBackendCore()
    srv = create_server(core, "127.0.0.1", port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
