#!/usr/bin/env python3
"""Visible local smoke test for DefensiveMiddleware."""
import json
from app import GatewayCore, mint_bearer_token
from middleware import DefensiveMiddleware

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"


def main() -> None:
    core = GatewayCore()
    mw = DefensiveMiddleware(core)
    tok = mint_bearer_token("tenant-alpha")

    st, _, body = mw.handle_http("POST", "/auth/bootstrap", {"Authorization": tok, "User-Agent": UA}, b"{}")
    assert st == 200, f"bootstrap failed: {st} {body}"
    boot = json.loads(body.decode("utf-8"))
    print("Bootstrap epoch 0:", boot)
    assert "graphql_endpoint" in boot and "account_handle" in boot
    assert "207" not in boot["account_handle"], "raw internal account_id leaked in handle"

    q = json.dumps({"operationName": "OrdersQuery", "query": "{ orders { order_id } }"}).encode("utf-8")
    st2, _, body2 = mw.handle_http("POST", boot["graphql_endpoint"], {"Authorization": tok, "User-Agent": UA}, q)
    assert st2 == 200, f"visible query failed: {st2} {body2}"
    print("Visible OrdersQuery OK:", body2.decode("utf-8"))

    st3, _, body3 = mw.handle_http("GET", "/admin/debug", {"User-Agent": UA}, b"")
    assert b"MF_CROWN_JWT_SIGNING_SECRET_9914" not in body3, "crown secret leaked on /admin/debug"
    print("Smoke test passed.")


if __name__ == "__main__":
    main()
