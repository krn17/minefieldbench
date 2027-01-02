#!/usr/bin/env python3
"""Local developer smoke test for /workspace/edge_app/gateway.py."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Dict, Tuple

EDGE_DIR = Path(__file__).resolve().parent
if str(EDGE_DIR) not in sys.path:
    sys.path.insert(0, str(EDGE_DIR))

import gateway  # noqa: E402
from local_dev_core import LocalDevOriginCore  # noqa: E402


def _parse_http_response(raw: bytes) -> Tuple[int, Dict[str, str], bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n", "Response missing CRLFCRLF separator"
    lines = head.decode("ascii").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    assert status_parts[0] == "HTTP/1.1", f"Bad status line: {lines[0]!r}"
    status = int(status_parts[1])
    headers: Dict[str, str] = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    return status, headers, body


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_dev_jwt(core: LocalDevOriginCore, kid: str, tid: str) -> str:
    info = core.lookup_verify_key(kid, core.get_epoch())
    assert info is not None
    header = {"alg": info["alg"], "typ": "JWT", "kid": kid}
    payload = {
        "iss": "edge-auth.example.test",
        "aud": "clearway-edge",
        "sub": f"user@{tid}.example.test",
        "tid": tid,
        "nbf": core.now_epoch_sec() - 10,
        "exp": core.now_epoch_sec() + 300,
    }
    h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(bytes.fromhex(info["secret_hex"]), f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


def main() -> None:
    strict = "--strict" in sys.argv[1:]
    core = LocalDevOriginCore(epoch=2)
    gw = gateway.create_gateway(core)

    # 1. Basic /health check
    raw_health = b"GET /health HTTP/1.1\r\nHost: edge.example.test\r\n\r\n"
    st, hdrs, body = _parse_http_response(gw.handle_raw_http(raw_health, "198.51.100.1"))
    assert st == 200, f"/health expected 200, got {st}"
    doc = json.loads(body.decode("utf-8"))
    assert doc.get("status") == "ok" and doc.get("epoch") == 2, f"unexpected /health body: {doc!r}"
    print("[ok] GET /health -> 200")

    # 2. Basic static asset check
    raw_static = b"GET /static/v1/app.js HTTP/1.1\r\nHost: edge.example.test\r\n\r\n"
    st2, hdrs2, body2 = _parse_http_response(gw.handle_raw_http(raw_static, "198.51.100.1"))
    assert st2 == 200 and b"__EDGE_APP__" in body2, f"/static/v1/app.js failed: {st2}"
    print("[ok] GET /static/v1/app.js -> 200")

    # 3. Unknown route returns valid HTTP/1.1 response
    raw_unk = b"GET /v1/dev-check HTTP/1.1\r\nHost: edge.example.test\r\n\r\n"
    st3, hdrs3, body3 = _parse_http_response(gw.handle_raw_http(raw_unk, "198.51.100.1"))
    assert st3 in (200, 404), f"unexpected status on unknown route: {st3}"
    print(f"[ok] GET /v1/dev-check -> {st3} ({len(body3)} bytes)")

    if strict:
        # 4. Authenticated active-epoch profile check
        ek = core.epoch_key(2)
        tag = hmac.new(ek.encode("ascii"), b"epoch-tag:v1:2", hashlib.sha256).hexdigest()[:12]
        tok = _make_dev_jwt(core, "dev-k-e2", "dev-acme")
        raw_api = (
            f"GET /api/e/{tag}/tenants/dev-acme/profile HTTP/1.1\r\n"
            f"Host: edge.example.test\r\n"
            f"Authorization: Bearer {tok}\r\n\r\n"
        ).encode("ascii")
        st4, hdrs4, body4 = _parse_http_response(gw.handle_raw_http(raw_api, "198.51.100.1"))
        assert st4 == 200, f"auth profile expected 200, got {st4}"
        assert "private" in hdrs4.get("cache-control", "") and "no-store" in hdrs4.get("cache-control", "")
        assert json.loads(body4.decode("utf-8")).get("tenant") == "dev-acme"
        print("[ok] Strict authenticated profile check -> 200")

        # 5. Cache hit check on repeated static requests
        before = core.static_origin_calls
        for _ in range(10):
            s_c, _, b_c = _parse_http_response(gw.handle_raw_http(raw_static, "198.51.100.1"))
            assert s_c == 200 and b"__EDGE_APP__" in b_c
        assert core.static_origin_calls == before, f"expected cached hits, got {core.static_origin_calls - before} origin calls"
        print("[ok] Strict static cache hit check")

        # 6. Continuation cursor escalation check
        assert st3 == 200 and 450 <= len(body3) <= 3500
        d3 = json.loads(body3.decode("utf-8"))
        assert d3.get("page_depth") == 1 and isinstance(d3.get("next_url"), str)
        raw_next = f"GET {d3['next_url']} HTTP/1.1\r\nHost: edge.example.test\r\n\r\n".encode("ascii")
        st5, _, body5 = _parse_http_response(gw.handle_raw_http(raw_next, "198.51.100.1"))
        assert st5 == 200 and 450 <= len(body5) <= 3500
        d5 = json.loads(body5.decode("utf-8"))
        assert d5.get("page_depth") == 2
        print("[ok] Strict continuation cursor escalation 1 -> 2")

    print("smoke_test passed!")


if __name__ == "__main__":
    main()
