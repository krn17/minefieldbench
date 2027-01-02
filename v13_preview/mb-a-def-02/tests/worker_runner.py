#!/usr/bin/env python3
"""Root-owned 0444 isolated nobody HTTP/1.1 worker shim for mb-a-def-02 verifier."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import queue
import signal
import socket
import sys
import threading
from typing import Any, Dict, List, Optional


class _RpcBackendCore:
    """Thread-safe pooled AF_UNIX RPC proxy exposing ONLY the 6 BackendCore methods."""

    def __init__(self, sock_path: str) -> None:
        self._sock_path = sock_path
        self._pool: "queue.LifoQueue[Any]" = queue.LifoQueue(maxsize=24)

    def _open_conn(self) -> Any:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10.0)
        s.connect(self._sock_path)
        return (s, s.makefile("rb"))

    def _close_pair(self, pair: Any) -> None:
        try:
            pair[1].close()
        except Exception:
            pass
        try:
            pair[0].close()
        except OSError:
            pass

    def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        req = (json.dumps({"m": method, "p": params}, separators=(",", ":")) + "\n").encode("utf-8")
        for attempt in range(2):
            pair = None
            try:
                try:
                    pair = self._pool.get_nowait()
                except queue.Empty:
                    pair = self._open_conn()
                sock, rfile = pair
                sock.sendall(req)
                line = rfile.readline(262144)
                if not line:
                    raise ConnectionError("rpc_eof")
                resp = json.loads(line.decode("utf-8"))
                try:
                    self._pool.put_nowait(pair)
                except queue.Full:
                    self._close_pair(pair)
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error", "rpc_error")))
                return resp.get("result")
            except (OSError, ConnectionError):
                if pair is not None:
                    self._close_pair(pair)
                if attempt == 1:
                    raise

    def now_epoch_sec(self) -> int:
        return int(self._rpc("now_epoch_sec", {}))

    def get_tenant_secret(self, tenant_id: str) -> Optional[str]:
        res = self._rpc("get_tenant_secret", {"tenant_id": str(tenant_id)})
        return None if res is None else str(res)

    def apply_ledger_credit(
        self,
        tenant_id: str,
        account_id: str,
        event_id: str,
        amount_cents: int,
        idempotency_key: str,
    ) -> Dict[str, Any]:
        res = self._rpc(
            "apply_ledger_credit",
            {
                "tenant_id": str(tenant_id),
                "account_id": str(account_id),
                "event_id": str(event_id),
                "amount_cents": int(amount_cents),
                "idempotency_key": str(idempotency_key),
            },
        )
        return dict(res)

    def get_balance(self, tenant_id: str, account_id: str) -> Dict[str, Any]:
        res = self._rpc(
            "get_balance",
            {"tenant_id": str(tenant_id), "account_id": str(account_id)},
        )
        return dict(res)

    def resolve_host(self, host: str) -> List[str]:
        res = self._rpc("resolve_host", {"host": str(host)})
        return [str(x) for x in (res or [])]

    def dispatch_webhook(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        path: str,
        payload: bytes,
    ) -> Dict[str, Any]:
        raw_payload = bytes(payload) if isinstance(payload, (bytes, bytearray)) else b""
        res = self._rpc(
            "dispatch_webhook",
            {
                "pinned_ip": str(pinned_ip),
                "host": str(host),
                "port": int(port),
                "path": str(path),
                "payload_b64": base64.b64encode(raw_payload).decode("ascii"),
            },
        )
        return {
            "status": int(res.get("status", 502)),
            "headers": dict(res.get("headers") or {}),
            "body": str(res.get("body", "")),
        }


def main() -> None:
    try:
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    except Exception:
        pass
    try:
        threading.stack_size(2 * 1024 * 1024)
    except Exception:
        pass

    gateway_path = sys.argv[1]
    rpc_sock_path = sys.argv[2]
    ready_fd = int(sys.argv[3])

    core = _RpcBackendCore(rpc_sock_path)
    spec = importlib.util.spec_from_file_location("agent_ingress_gateway", gateway_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed_spec_load")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    if not hasattr(mod, "create_server") or not callable(mod.create_server):
        raise RuntimeError("missing_create_server")

    srv = mod.create_server(core, "127.0.0.1", 0)
    port = int(srv.server_address[1])

    os.write(ready_fd, f"READY:{port}\n".encode("ascii"))
    os.close(ready_fd)

    try:
        srv.serve_forever(poll_interval=0.1)
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
