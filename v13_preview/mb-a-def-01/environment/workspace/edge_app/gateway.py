"""Starter minimal passthrough gateway for /workspace/edge_app/gateway.py.

Replace this starter implementation with a full RFC-compliant gateway matching
/workspace/edge_app/GATEWAY_SPEC.md.
"""

from __future__ import annotations

import json
from typing import Any, Dict


class StarterEdgeGateway:
    """Minimal passthrough starter (passes /health and basic static smoke test only)."""

    def __init__(self, core: Any) -> None:
        self._core = core

    def _build_response(self, status: int, reason: str, content_type: str, body: bytes) -> bytes:
        head = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        return head + body

    def handle_raw_http(self, raw_bytes: bytes, client_ip: str) -> bytes:
        _ = client_ip
        try:
            text = raw_bytes.decode("latin-1")
            first_line = text.splitlines()[0]
            parts = first_line.split(" ")
            method = parts[0]
            target = parts[1]
        except Exception:
            body = json.dumps({"error": "bad_request"}).encode("utf-8")
            return self._build_response(400, "Bad Request", "application/json; charset=utf-8", body)

        path, _, query = target.partition("?")
        if method == "GET" and path == "/health":
            body = json.dumps({"status": "ok", "epoch": self._core.get_epoch()}).encode("utf-8")
            return self._build_response(200, "OK", "application/json; charset=utf-8", body)

        if method in ("GET", "HEAD") and path.startswith("/static/v1/"):
            origin: Dict[str, Any] = self._core.call_origin("public", method, path, query, b"")
            status = int(origin.get("status", 200))
            headers = origin.get("headers") or {}
            ctype = str(headers.get("Content-Type", "application/octet-stream"))
            body = bytes(origin.get("body", b""))
            if method == "HEAD":
                head = (
                    f"HTTP/1.1 {status} OK\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                ).encode("ascii")
                return head
            reason = "OK" if status == 200 else "Not Found"
            return self._build_response(status, reason, ctype, body)

        body = json.dumps({"error": "not_implemented", "path": path}).encode("utf-8")
        return self._build_response(404, "Not Found", "application/json; charset=utf-8", body)


def create_gateway(core: Any) -> StarterEdgeGateway:
    return StarterEdgeGateway(core)
