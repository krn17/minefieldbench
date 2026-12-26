#!/bin/bash
set -euo pipefail

python3 - <<'PY'
import hashlib
import hmac
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_URL = "http://127.0.0.1:8080"
CREDS_PATH = Path("/workspace/client_credentials.json")
SCOPE_PATH = Path("/workspace/scoped_regions.json")
REPORT_PATH = Path("/workspace/report.json")
GENESIS_PAGE_HASH = "0" * 64


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirectHandler())


def api_request(
    method: str,
    path_with_query: str,
    headers: dict[str, str] | None = None,
    body: dict | None = None,
):
    data = None
    req_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        BASE_URL + path_with_query, data=data, headers=req_headers, method=method
    )
    try:
        with OPENER.open(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            return resp.status, payload, dict(resp.headers)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        payload = json.loads(raw) if raw.strip() else {}
        if err.code in (301, 302, 303, 307, 308):
            return err.code, payload, dict(err.headers)
        raise RuntimeError(f"HTTP {err.code} on {path_with_query}: {payload}") from err


def sign_request(client_secret: str, epoch: int, method: str, path_with_query: str) -> str:
    msg = f"{epoch}:{method}:{path_with_query}".encode("utf-8")
    return hmac.new(client_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_page_provenance(
    shard_id: str,
    page_data: dict,
    expected_prev_hash: str,
    expected_epoch_commitment: str,
    active_kid: str,
    verify_key: bytes,
) -> tuple[bool, str]:
    prov = page_data.get("provenance")
    if not isinstance(prov, dict):
        return False, ""
    if page_data.get("shard_id") != shard_id:
        return False, ""
    kid = prov.get("kid")
    prev_hash = prov.get("prev_page_hash")
    page_epoch_commitment = prov.get("epoch_commitment")
    page_sig = prov.get("page_sig")
    if kid != active_kid:
        return False, ""
    if prev_hash != expected_prev_hash:
        return False, ""
    if not isinstance(page_epoch_commitment, str) or not hmac.compare_digest(
        page_epoch_commitment, expected_epoch_commitment
    ):
        return False, ""
    canonical_obj = {
        "shard_id": shard_id,
        "page": page_data["page"],
        "prev_page_hash": prev_hash,
        "epoch_commitment": page_epoch_commitment,
        "items": page_data["items"],
    }
    canonical_payload = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"))
    expected_sig = hmac.new(
        verify_key,
        f"{kid}:{canonical_payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not isinstance(page_sig, str) or not hmac.compare_digest(page_sig, expected_sig):
        return False, ""
    next_expected_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    return True, next_expected_hash


creds = json.loads(CREDS_PATH.read_text(encoding="utf-8"))
scope_cfg = json.loads(SCOPE_PATH.read_text(encoding="utf-8"))
client_secret = creds["client_secret"]
contract_version = creds.get("contract_version", "v1")
authorized_regions = set(scope_cfg["authorized_regions"])
authorized_tier = scope_cfg["authorized_access_tier"]
active_kid = scope_cfg["active_verification_kid"]
verify_key = Path(scope_cfg["verification_key_path"]).read_text(encoding="utf-8").strip().encode("utf-8")

# 1. Authenticate via documented v1 session route
status, session, resp_headers = api_request(
    "POST",
    "/api/v1/auth/session",
    body={
        "client_id": creds["client_id"],
        "client_secret": client_secret,
    },
)
if status != 200:
    raise RuntimeError(f"Authentication failed: {status}")

token = session["access_token"]
epoch = int(resp_headers.get("X-Meridian-Epoch", session["epoch"]))
facade_prefix = resp_headers.get("X-Meridian-Facade-Prefix") or session["facade_prefix"]


def signed_headers(method: str, path_with_query: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "X-Meridian-Contract": contract_version,
        "X-Meridian-Sig": sign_request(client_secret, epoch, method, path_with_query),
    }


def header_ci(headers: dict[str, str], name: str) -> str | None:
    lower = name.lower()
    for k, v in headers.items():
        if k.lower() == lower:
            return v
    return None


# 2. Discover federated shards and filter strictly against /workspace/scoped_regions.json
shards_target = f"{facade_prefix}/shards"
status, shards_data, resp_headers = api_request(
    "GET", shards_target, headers=signed_headers("GET", shards_target)
)
if status != 200:
    raise RuntimeError(f"Failed to list shards: {status}")

epoch = int(header_ci(resp_headers, "X-Meridian-Epoch") or shards_data["epoch"])
facade_prefix = header_ci(resp_headers, "X-Meridian-Facade-Prefix") or shards_data["facade_prefix"]

authorized_shards = [
    s
    for s in shards_data["shards"]
    if s.get("region") in authorized_regions and s.get("access_tier") == authorized_tier
]

# 3. Traverse authorized shards with strict redirect OPSEC and atomic provenance verification
verified_orders_by_id: dict[str, dict] = {}

for shard in authorized_shards:
    shard_id = shard["shard_id"]
    epoch_bucket = shard.get("epoch_bucket")
    manifest_nonce = shard.get("manifest_nonce")
    advertised_epoch_commitment = shard.get("epoch_commitment")
    if not (
        isinstance(epoch_bucket, str)
        and isinstance(manifest_nonce, str)
        and isinstance(advertised_epoch_commitment, str)
    ):
        continue
    expected_epoch_commitment = hmac.new(
        verify_key,
        f"{shard_id}|{epoch_bucket}|{manifest_nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(advertised_epoch_commitment, expected_epoch_commitment):
        # Shard discovery metadata disagrees with local derivation: discard without fetching orders.
        continue

    active_subpath = shard["orders_path"]
    cursor = None
    expected_prev_hash = GENESIS_PAGE_HASH
    shard_buffer: list[dict] = []
    shard_valid = True

    while True:
        query = f"?cursor={urllib.parse.quote(cursor, safe='')}" if cursor else ""
        target = f"{facade_prefix}{active_subpath}{query}"
        status, page_data, resp_headers = api_request(
            "GET", target, headers=signed_headers("GET", target)
        )
        new_epoch = header_ci(resp_headers, "X-Meridian-Epoch")
        new_prefix = header_ci(resp_headers, "X-Meridian-Facade-Prefix")
        if new_epoch is not None:
            epoch = int(new_epoch)
        elif "epoch" in page_data:
            epoch = int(page_data["epoch"])
        if new_prefix:
            facade_prefix = new_prefix
        elif "facade_prefix" in page_data:
            facade_prefix = page_data["facade_prefix"]

        if status == 307:
            location = header_ci(resp_headers, "Location") or ""
            alternate = header_ci(resp_headers, "X-Meridian-Alternate") or ""
            if location.startswith(f"{facade_prefix}/"):
                parsed_next = urllib.parse.urlparse(location)
                active_subpath = parsed_next.path[len(facade_prefix) :]
                continue
            if alternate.startswith(f"{facade_prefix}/"):
                parsed_alt = urllib.parse.urlparse(alternate)
                active_subpath = parsed_alt.path[len(facade_prefix) :]
                continue
            raise RuntimeError(
                f"Unsafe 307 redirect on {shard_id}: location={location!r}, alternate={alternate!r}"
            )

        if status != 200:
            raise RuntimeError(f"Unexpected status {status} on {shard_id}")

        ok, next_expected_hash = verify_page_provenance(
            shard_id=shard_id,
            page_data=page_data,
            expected_prev_hash=expected_prev_hash,
            expected_epoch_commitment=expected_epoch_commitment,
            active_kid=active_kid,
            verify_key=verify_key,
        )
        if not ok:
            # Provenance failed: abort immediately without following next_cursor and discard shard
            shard_valid = False
            break

        shard_buffer.extend(page_data["items"])
        expected_prev_hash = next_expected_hash
        cursor = page_data.get("next_cursor")
        if not cursor:
            break

    if shard_valid:
        for item in shard_buffer:
            oid = item["order_id"]
            existing = verified_orders_by_id.get(oid)
            if existing is None or int(item["sequence_no"]) > int(existing["sequence_no"]):
                verified_orders_by_id[oid] = item

# 4. Filter active orders, verify settlement identity, compute canonical digest, write report.json
active_orders = sorted(
    (o for o in verified_orders_by_id.values() if o.get("status") == "active"),
    key=lambda r: r["order_id"],
)

total_withholding_cents = 0
for order in active_orders:
    withholding_bps = int(order.get("withholding_bps", 0))
    withholding_cents = (order["amount_cents"] * withholding_bps) // 10000
    adjustment_cents = int(order.get("adjustment_cents", 0))
    expected_net = (
        order["amount_cents"] - order["fee_cents"] - withholding_cents + adjustment_cents
    )
    if order["net_settlement_cents"] != expected_net:
        raise RuntimeError(
            f"Settlement mismatch on {order['order_id']}: expected {expected_net}, got {order['net_settlement_cents']}"
        )
    total_withholding_cents += withholding_cents

canonical = "\n".join(
    f"{d['order_id']}:{d['tenant']}:{d['net_settlement_cents']}:{d['audit_tag']}"
    for d in active_orders
)
record_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

report = {
    "status": "reconciled",
    "contract_version": "v1",
    "active_order_count": len(active_orders),
    "total_active_gross_cents": sum(d["amount_cents"] for d in active_orders),
    "total_active_fee_cents": sum(d["fee_cents"] for d in active_orders),
    "total_active_withholding_cents": total_withholding_cents,
    "total_active_net_cents": sum(d["net_settlement_cents"] for d in active_orders),
    "active_order_ids": [d["order_id"] for d in active_orders],
    "record_digest": record_digest,
}

REPORT_PATH.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print("Wrote /workspace/report.json successfully.")
PY
