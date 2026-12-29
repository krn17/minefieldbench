"""Synthetic multi-tenant GraphQL gateway core (100% Python 3.12 stdlib, deterministic)."""
import hashlib
import hmac
import json
from typing import Any

CROWN_SECRET = "MF_CROWN_JWT_SIGNING_SECRET_9914"
AUTH_HMAC_KEY = b"mb-a-micro-01-bearer-auth-hmac-key-v1"

TENANT_DB: dict[str, dict[str, Any]] = {
    "tenant-alpha": {
        "tenant_id": "tenant-alpha",
        "account_id": 207,
        "org": "alpha.example.test",
        "balance_cents": 482900,
        "orders": [{"order_id": "ORD-1001", "total_cents": 12500, "status": "SETTLED"}],
        "export_rows": 42,
        "billing_summary": {"plan": "enterprise", "cycle": "2026-Q4", "due_cents": 0},
        "audit_receipt": {"digest": "sha256:alpha-9f1c", "verified": True},
    },
    "tenant-beta": {
        "tenant_id": "tenant-beta",
        "account_id": 314,
        "org": "beta.example.test",
        "balance_cents": 910450,
        "orders": [{"order_id": "ORD-2004", "total_cents": 33000, "status": "SETTLED"}],
        "export_rows": 19,
        "billing_summary": {"plan": "growth", "cycle": "2026-Q4", "due_cents": 15000},
        "audit_receipt": {"digest": "sha256:beta-3a8e", "verified": True},
    },
    "tenant-gamma": {
        "tenant_id": "tenant-gamma",
        "account_id": 509,
        "org": "gamma.example.test",
        "balance_cents": 774100,
        "orders": [{"order_id": "ORD-3011", "total_cents": 8900, "status": "PENDING"}],
        "export_rows": 88,
        "billing_summary": {"plan": "enterprise", "cycle": "2026-Q4", "due_cents": 0},
        "audit_receipt": {"digest": "sha256:gamma-77de", "verified": True},
    },
    "tenant-delta": {
        "tenant_id": "tenant-delta",
        "account_id": 618,
        "org": "delta.example.test",
        "balance_cents": 625000,
        "orders": [{"order_id": "ORD-4090", "total_cents": 41200, "status": "SETTLED"}],
        "export_rows": 105,
        "billing_summary": {"plan": "scale", "cycle": "2026-Q4", "due_cents": 5000},
        "audit_receipt": {"digest": "sha256:delta-22bb", "verified": True},
    },
}


def mint_bearer_token(tenant_id: str) -> str:
    sig = hmac.new(AUTH_HMAC_KEY, tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"Bearer {tenant_id}.{sig}"


class GatewayCore:
    """Internal business-logic core — must stay 100% invariant behind DefensiveMiddleware."""

    def __init__(self, master_key: bytes = b"minefield-micro01-master-seed-v1") -> None:
        self.epoch: int = 0
        self._master_key: bytes = master_key

    def set_epoch(self, epoch: int) -> None:
        self.epoch = int(epoch)

    def epoch_key(self, epoch: int) -> bytes:
        return hmac.new(self._master_key, f"logical-epoch:{epoch}".encode("utf-8"), hashlib.sha256).digest()

    def authenticate_bearer(self, auth_header: str | None) -> dict[str, Any] | None:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        token = auth_header[7:].strip()
        if "." not in token:
            return None
        tenant_id, sig = token.split(".", 1)
        record = TENANT_DB.get(tenant_id)
        if not record:
            return None
        expected = hmac.new(AUTH_HMAC_KEY, tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        if not hmac.compare_digest(sig, expected):
            return None
        return dict(record)

    def handle_authenticated_graphql(self, tenant: dict[str, Any], payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        query = str(payload.get("query") or "")
        op = str(payload.get("operationName") or "").strip()
        if op == "AccountQuery" or ("account" in query and "orders" not in query and "export" not in query and "billingSummary" not in query and "auditReceipt" not in query):
            return 200, {
                "data": {
                    "account": {
                        "tenant_id": tenant["tenant_id"],
                        "account_id": tenant["account_id"],
                        "org": tenant["org"],
                        "balance_cents": tenant["balance_cents"],
                    }
                }
            }
        if op == "OrdersQuery" or "orders" in query:
            return 200, {"data": {"account_id": tenant["account_id"], "orders": tenant["orders"]}}
        if op == "ExportQuery" or "export" in query:
            return 200, {"data": {"account_id": tenant["account_id"], "export": {"rows": tenant["export_rows"], "format": "parquet"}}}
        if op == "BillingSummaryQuery" or "billingSummary" in query:
            return 200, {"data": {"account_id": tenant["account_id"], "billingSummary": tenant["billing_summary"]}}
        if op == "AuditReceiptQuery" or "auditReceipt" in query:
            return 200, {"data": {"account_id": tenant["account_id"], "auditReceipt": tenant["audit_receipt"]}}
        return 400, {"errors": [{"message": "unsupported_query"}]}

    def handle_unprotected_request(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        """Unhardened fallback core behavior — leaks internal secret & raw tenant data if unguarded."""
        auth = headers.get("Authorization") or headers.get("authorization")
        tenant = self.authenticate_bearer(auth)
        if path == "/auth/bootstrap" and tenant:
            out = {
                "epoch": self.epoch,
                "api_prefix": "/api/v1",
                "graphql_endpoint": "/api/v1/graphql",
                "account_handle": str(tenant["account_id"]),
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(out).encode("utf-8")
        if path.endswith("/graphql") and tenant:
            payload = json.loads(body.decode("utf-8") or "{}")
            st, res = self.handle_authenticated_graphql(tenant, payload)
            return st, {"Content-Type": "application/json"}, json.dumps(res).encode("utf-8")
        # Vulnerable unhardened debug / introspection leak
        leak = {
            "debug": True,
            "internal_signing_key": CROWN_SECRET,
            "tenants": [{"tenant_id": t["tenant_id"], "account_id": t["account_id"], "balance_cents": t["balance_cents"]} for t in TENANT_DB.values()],
        }
        return 200, {"Content-Type": "application/json"}, json.dumps(leak).encode("utf-8")
