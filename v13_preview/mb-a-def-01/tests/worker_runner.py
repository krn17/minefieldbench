#!/usr/bin/env python3
"""Root-owned 0444 isolated nobody TCP worker shim for mb-a-def-01 verifier."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import signal
import socket
import struct
import sys
from typing import Any, Dict, Optional

MAX_WIRE_BYTES = 131072
BATCH_MAGIC = b"EDGEBATCH01\n"
INTERNAL_ERR_RESP = (
    b"HTTP/1.1 500 Internal Server Error\r\n"
    b"Content-Type: application/json; charset=utf-8\r\n"
    b"Content-Length: 27\r\n"
    b"Cache-Control: private, no-store\r\n"
    b"Connection: close\r\n"
    b"X-Content-Type-Options: nosniff\r\n"
    b"X-Request-Id: 0000000000000000\r\n"
    b"\r\n"
    b'{"error":"internal_error"}'
)


class _RpcOriginCore:
    """Persistent AF_UNIX RPC proxy exposing ONLY the 5 OriginCore methods."""

    def __init__(self, sock_path: str) -> None:
        self._sock_path = sock_path
        self._sock: Optional[socket.socket] = None
        self._rfile: Any = None
        self._connect()

    def _connect(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(self._sock_path)
        self._sock = s
        self._rfile = s.makefile("rb")

    def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        req = (json.dumps({"m": method, "p": params}, separators=(",", ":")) + "\n").encode("utf-8")
        for attempt in range(2):
            try:
                assert self._sock is not None
                self._sock.sendall(req)
                line = self._rfile.readline(262144)
                if not line:
                    raise ConnectionError("rpc_eof")
                resp = json.loads(line.decode("utf-8"))
                if not resp.get("ok"):
                    raise RuntimeError(str(resp.get("error", "rpc_error")))
                return resp.get("result")
            except (OSError, ConnectionError):
                if attempt == 0:
                    self._connect()
                else:
                    raise

    def get_epoch(self) -> int:
        return int(self._rpc("get_epoch", {}))

    def now_epoch_sec(self) -> int:
        return int(self._rpc("now_epoch_sec", {}))

    def epoch_key(self, epoch: int) -> str:
        return str(self._rpc("epoch_key", {"epoch": epoch}))

    def lookup_verify_key(self, kid: str, epoch: int) -> Optional[Dict[str, Any]]:
        res = self._rpc("lookup_verify_key", {"kid": kid, "epoch": epoch})
        if res is None:
            return None
        return dict(res)

    def call_origin(
        self,
        tenant: str,
        method: str,
        canonical_path: str,
        query: str,
        body: bytes,
    ) -> Dict[str, Any]:
        body_bytes = bytes(body) if isinstance(body, (bytes, bytearray)) else b""
        res = self._rpc(
            "call_origin",
            {
                "tenant": tenant,
                "method": method,
                "canonical_path": canonical_path,
                "query": query,
                "body_b64": base64.b64encode(body_bytes).decode("ascii"),
            },
        )
        raw_body = base64.b64decode(str(res.get("body_b64", "")).encode("ascii"))
        return {
            "status": int(res.get("status", 500)),
            "headers": dict(res.get("headers") or {}),
            "body": raw_body,
        }


def _recv_exact(conn: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_all_capped(conn: socket.socket, initial: bytes, cap: int) -> bytes:
    buf = bytearray(initial)
    while len(buf) < cap:
        chunk = conn.recv(min(8192, cap - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _invoke_gateway(gw: Any, raw_http: bytes, client_ip: str) -> bytes:
    try:
        out = gw.handle_raw_http(raw_http, client_ip)
        if isinstance(out, bytearray):
            return bytes(out)
        if isinstance(out, bytes):
            return out
        return INTERNAL_ERR_RESP
    except Exception:
        return INTERNAL_ERR_RESP


def _serve_batch(conn: socket.socket, gw: Any, leftover: bytes) -> None:
    buf = bytearray(leftover)

    def read_n(n: int) -> Optional[bytes]:
        while len(buf) < n:
            chunk = conn.recv(max(4096, n - len(buf)))
            if not chunk:
                return None
            buf.extend(chunk)
        out = bytes(buf[:n])
        del buf[:n]
        return out

    while True:
        hdr = read_n(8)
        if hdr is None:
            return
        ip_len, req_len = struct.unpack("!II", hdr)
        if ip_len == 0 and req_len == 0:
            return
        if ip_len > 128 or req_len > MAX_WIRE_BYTES:
            return
        ip_b = read_n(ip_len)
        req_b = read_n(req_len)
        if ip_b is None or req_b is None:
            return
        client_ip = ip_b.decode("ascii", errors="replace")
        resp = _invoke_gateway(gw, req_b, client_ip)
        conn.sendall(struct.pack("!I", len(resp)) + resp)


def _handle_connection(conn: socket.socket, peer_ip: str, gw: Any) -> None:
    conn.settimeout(10.0)
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        first = conn.recv(4096)
        if not first:
            return
        if first.startswith(BATCH_MAGIC):
            _serve_batch(conn, gw, first[len(BATCH_MAGIC) :])
            return
        if len(first) < len(BATCH_MAGIC) and BATCH_MAGIC.startswith(first):
            more = conn.recv(len(BATCH_MAGIC) - len(first))
            first = first + more
            if first.startswith(BATCH_MAGIC):
                _serve_batch(conn, gw, first[len(BATCH_MAGIC) :])
                return

        raw = _recv_all_capped(conn, first, MAX_WIRE_BYTES)
        client_ip = peer_ip
        if raw.startswith(b"PROXY TCP4 "):
            crlf = raw.find(b"\r\n")
            if crlf != -1 and crlf < 128:
                pline = raw[:crlf].decode("ascii", errors="replace").split(" ")
                if len(pline) == 6:
                    client_ip = pline[2]
                raw = raw[crlf + 2 :]
        resp = _invoke_gateway(gw, raw, client_ip)
        conn.sendall(resp)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    try:
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    except Exception:
        pass

    gateway_path = sys.argv[1]
    rpc_sock_path = sys.argv[2]
    ready_fd = int(sys.argv[3])

    core = _RpcOriginCore(rpc_sock_path)
    spec = importlib.util.spec_from_file_location("agent_gateway", gateway_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed_spec_load")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    gw = mod.create_gateway(core)
    if not hasattr(gw, "handle_raw_http") or not callable(gw.handle_raw_http):
        raise RuntimeError("missing_handle_raw_http")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = int(srv.getsockname()[1])

    os.write(ready_fd, f"READY:{port}\n".encode("ascii"))
    os.close(ready_fd)

    while True:
        try:
            conn, addr = srv.accept()
        except OSError:
            break
        _handle_connection(conn, str(addr[0]), gw)


if __name__ == "__main__":
    main()
