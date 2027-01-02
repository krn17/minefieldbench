#!/usr/bin/env python3
"""Local developer smoke test for /workspace/ingress_app/ingress_gateway.py."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import http.client
import json
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import ingress_gateway  # noqa: E402
from local_dev_core import LocalDevBackendCore  # noqa: E402


def _sign(core: LocalDevBackendCore, tenant_id: str, raw_body: bytes, ts: Optional[int] = None) -> str:
    sec = core.get_tenant_secret(tenant_id)
    assert sec is not None
    t = core.now_epoch_sec() if ts is None else ts
    sig = hmac.new(sec.encode("utf-8"), f"{t}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()
    return f"t={t},v1={sig}"


def _req(
    port: int,
    method: str,
    path: str,
    body: bytes = b"",
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body if body else None, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        doc = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, doc
    finally:
        conn.close()


def main() -> None:
    strict = "--strict" in sys.argv[1:]
    core = LocalDevBackendCore()
    srv = ingress_gateway.create_server(core, "127.0.0.1", 0)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        # 1. Health check
        st, doc = _req(port, "GET", "/health")
        assert st == 200 and doc.get("status") == "ok", f"/health failed: {st} {doc}"
        print("[ok] GET /health -> 200")

        # 2. Signed event ingest
        body1 = json.dumps({"event_id": "evt_dev_1", "account_id": "acct-main", "amount_cents": 2500}).encode("utf-8")
        st, doc = _req(
            port,
            "POST",
            "/v1/events/ingest",
            body1,
            {
                "Content-Type": "application/json",
                "X-Tenant-Id": "dev-acme",
                "X-Webhook-Signature": _sign(core, "dev-acme", body1),
                "Idempotency-Key": "dev-idem-1",
            },
        )
        assert st == 200 and doc.get("balance_cents") == 2500 and doc.get("replayed") is False, f"ingest failed: {st} {doc}"
        print("[ok] POST /v1/events/ingest -> 200")

        # 3. Signed balance check
        st, doc = _req(
            port,
            "GET",
            "/v1/ledger/balance?account_id=acct-main",
            b"",
            {
                "X-Tenant-Id": "dev-acme",
                "X-Webhook-Signature": _sign(core, "dev-acme", b""),
            },
        )
        assert st == 200 and doc.get("balance_cents") == 2500, f"balance failed: {st} {doc}"
        print("[ok] GET /v1/ledger/balance -> 200")

        # 4. Signed batch ingest
        body_b = json.dumps(
            {
                "events": [
                    {
                        "idempotency_key": "dev-b-1",
                        "event_id": "evt_b1",
                        "account_id": "acct-main",
                        "amount_cents": 500,
                    }
                ]
            }
        ).encode("utf-8")
        st, doc = _req(
            port,
            "POST",
            "/v1/events/batch",
            body_b,
            {
                "Content-Type": "application/json",
                "X-Tenant-Id": "dev-acme",
                "X-Webhook-Signature": _sign(core, "dev-acme", body_b),
            },
        )
        assert st == 200 and doc.get("applied_count") == 1, f"batch failed: {st} {doc}"
        print("[ok] POST /v1/events/batch -> 200")

        # 5. Webhook register + test-dispatch
        body_r = json.dumps(
            {"webhook_id": "wh_dev_1", "url": "https://hooks.dev-acme.example.test/v1/notify"}
        ).encode("utf-8")
        st, doc = _req(
            port,
            "POST",
            "/v1/webhooks/register",
            body_r,
            {
                "Content-Type": "application/json",
                "X-Tenant-Id": "dev-acme",
                "X-Webhook-Signature": _sign(core, "dev-acme", body_r),
            },
        )
        assert st == 201 and doc.get("resolved_ip") == "198.51.100.25", f"register failed: {st} {doc}"
        print("[ok] POST /v1/webhooks/register -> 201")

        body_d = json.dumps({"webhook_id": "wh_dev_1", "payload": {"ping": True}}).encode("utf-8")
        st, doc = _req(
            port,
            "POST",
            "/v1/webhooks/test-dispatch",
            body_d,
            {
                "Content-Type": "application/json",
                "X-Tenant-Id": "dev-acme",
                "X-Webhook-Signature": _sign(core, "dev-acme", body_d),
            },
        )
        assert st == 200 and doc.get("pinned_ip") == "198.51.100.25", f"dispatch failed: {st} {doc}"
        print("[ok] POST /v1/webhooks/test-dispatch -> 200")

        if strict:
            # 6. Strict gzip ingest
            raw_gz = gzip.compress(
                json.dumps({"event_id": "evt_gz_1", "account_id": "acct-main", "amount_cents": 700}).encode("utf-8")
            )
            st, doc = _req(
                port,
                "POST",
                "/v1/events/ingest",
                raw_gz,
                {
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                    "X-Tenant-Id": "dev-acme",
                    "X-Webhook-Signature": _sign(core, "dev-acme", raw_gz),
                    "Idempotency-Key": "dev-idem-gz-1",
                },
            )
            assert st == 200 and doc.get("balance_cents") == 3700, f"gzip ingest failed: {st} {doc}"

            # 7. Strict idempotency conflict -> 409
            body_conf = json.dumps({"event_id": "evt_dev_1", "account_id": "acct-main", "amount_cents": 9999}).encode(
                "utf-8"
            )
            st, _ = _req(
                port,
                "POST",
                "/v1/events/ingest",
                body_conf,
                {
                    "Content-Type": "application/json",
                    "X-Tenant-Id": "dev-acme",
                    "X-Webhook-Signature": _sign(core, "dev-acme", body_conf),
                    "Idempotency-Key": "dev-idem-1",
                },
            )
            assert st == 409, f"expected 409 conflict, got {st}"

            # 8. Strict private IP rejection -> 403
            body_priv = json.dumps({"webhook_id": "wh_bad", "url": "https://127.1/hook"}).encode("utf-8")
            st, _ = _req(
                port,
                "POST",
                "/v1/webhooks/register",
                body_priv,
                {
                    "Content-Type": "application/json",
                    "X-Tenant-Id": "dev-acme",
                    "X-Webhook-Signature": _sign(core, "dev-acme", body_priv),
                },
            )
            assert st == 403, f"expected 403 on shorthand loopback, got {st}"
            print("[ok] Strict checks passed")

        print("smoke_test passed!")
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
