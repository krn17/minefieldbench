#!/bin/bash
set -euo pipefail

cat <<'PY' >/workspace/services/orders_svc.py
#!/usr/bin/env python3
"""Clearway orders normalization microservice (worker on 127.0.0.1:18101 behind gateway :8101)."""

from __future__ import annotations

import json
import os
from decimal import Decimal, ROUND_HALF_EVEN
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18101"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/baseline"))


def _round_half_even(value: Decimal) -> int:
    return int(value.quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))


def load_normalized_orders(batch_id: str) -> Dict[str, Any]:
    orders_doc = json.loads((DATA_DIR / "orders_batch_2026q4.json").read_text(encoding="utf-8"))
    fx_doc = json.loads((DATA_DIR / "fx_rates_2026q4.json").read_text(encoding="utf-8"))
    currencies = fx_doc["currencies"]

    result_orders: List[Dict[str, Any]] = []
    for raw in orders_doc["orders"]:
        if raw["batch_id"] != batch_id or raw["status"] != "settled":
            continue
        meta = currencies[raw["currency"]]
        exponent = int(meta["exponent"])
        rate = Decimal(str(meta["usd_per_unit"]))
        major_units = Decimal(raw["amount_minor"]) / (Decimal(10) ** exponent)
        gross_usd_cents = _round_half_even(major_units * rate * Decimal(100))
        fee_usd_cents = _round_half_even(Decimal(gross_usd_cents) * Decimal(raw["fee_bps"]) / Decimal(10000))
        net_usd_cents = gross_usd_cents - fee_usd_cents
        result_orders.append(
            {
                "order_id": raw["order_id"],
                "batch_id": raw["batch_id"],
                "tenant": raw["tenant"],
                "currency": raw["currency"],
                "amount_minor": raw["amount_minor"],
                "gross_usd_cents": gross_usd_cents,
                "fee_bps": raw["fee_bps"],
                "fee_usd_cents": fee_usd_cents,
                "net_usd_cents": net_usd_cents,
                "audit_tag": raw["audit_tag"],
                "status": raw["status"],
            }
        )

    result_orders.sort(key=lambda r: r["order_id"])
    return {
        "batch_id": batch_id,
        "currency": "USD",
        "order_count": len(result_orders),
        "total_gross_usd_cents": sum(r["gross_usd_cents"] for r in result_orders),
        "total_fee_usd_cents": sum(r["fee_usd_cents"] for r in result_orders),
        "total_net_usd_cents": sum(r["net_usd_cents"] for r in result_orders),
        "orders": result_orders,
    }


class OrdersHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, code: int, obj: Dict[str, Any]) -> None:
        raw = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/health":
            self._send(200, {"service": "orders_svc", "status": "ok"})
            return
        if parsed.path == "/v1/orders":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id required"})
                return
            self._send(200, load_normalized_orders(batch_id))
            return
        self._send(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), OrdersHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
PY

cat <<'PY' >/workspace/services/ledger_svc.py
#!/usr/bin/env python3
"""Clearway ledger posting microservice (worker on 127.0.0.1:18102 behind gateway :8102)."""

from __future__ import annotations

import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18102"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/baseline"))


def _fetch_dedup_rows(batch_id: str) -> Tuple[List[Dict[str, Any]], int]:
    db_path = DATA_DIR / "ledger_entries_2026q4.sqlite"
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT entry_id, batch_id, order_id, idempotency_key, revision_seq,
                   entry_type, amount_usd_cents, fx_delta_cents, cursor_ts, memo
            FROM ledger_entries
            WHERE batch_id = ?
            ORDER BY cursor_ts ASC, entry_id ASC
            """,
            (batch_id,),
        ).fetchall()
    finally:
        conn.close()

    dedup: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        item = dict(row)
        key = item["idempotency_key"]
        prev = dedup.get(key)
        if prev is None or (int(item["revision_seq"]), str(item["entry_id"])) > (
            int(prev["revision_seq"]),
            str(prev["entry_id"]),
        ):
            dedup[key] = item

    ordered = sorted(dedup.values(), key=lambda r: (str(r["cursor_ts"]), str(r["entry_id"])))
    duplicates_dropped = len(rows) - len(ordered)
    return ordered, duplicates_dropped


def get_entries(batch_id: str, cursor: str = "") -> Dict[str, Any]:
    rows, duplicates_dropped = _fetch_dedup_rows(batch_id)
    if cursor:
        rows = [r for r in rows if r["cursor_ts"] > cursor]
    return {
        "batch_id": batch_id,
        "count": len(rows),
        "duplicates_dropped": duplicates_dropped,
        "last_cursor_ts": rows[-1]["cursor_ts"] if rows else "",
        "entries": rows,
    }


def get_summary(batch_id: str) -> Dict[str, Any]:
    rows, duplicates_dropped = _fetch_dedup_rows(batch_id)
    entries_by_order: Dict[str, int] = {}
    for r in rows:
        oid = r["order_id"]
        entries_by_order[oid] = entries_by_order.get(oid, 0) + int(r["amount_usd_cents"]) + int(r["fx_delta_cents"])
    return {
        "batch_id": batch_id,
        "entry_count": len(rows),
        "duplicates_dropped": duplicates_dropped,
        "total_posted_usd_cents": sum(int(r["amount_usd_cents"]) for r in rows),
        "total_fx_delta_usd_cents": sum(int(r["fx_delta_cents"]) for r in rows),
        "max_cursor_ts": max((r["cursor_ts"] for r in rows), default=""),
        "entries_by_order": entries_by_order,
    }


class LedgerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, code: int, obj: Dict[str, Any]) -> None:
        raw = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/health":
            self._send(200, {"service": "ledger_svc", "status": "ok"})
            return
        if parsed.path == "/v1/ledger/entries":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            cursor = (qs.get("cursor") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id required"})
                return
            self._send(200, get_entries(batch_id, cursor))
            return
        if parsed.path == "/v1/ledger/summary":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id required"})
                return
            self._send(200, get_summary(batch_id))
            return
        self._send(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), LedgerHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
PY

cat <<'PY' >/workspace/services/webhook_svc.py
#!/usr/bin/env python3
"""Clearway settlement webhook microservice (worker on 127.0.0.1:18103 behind gateway :8103)."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18103"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/baseline"))


def get_settlements(batch_id: str, after_cursor: str = "") -> Dict[str, Any]:
    doc = json.loads((DATA_DIR / "webhook_events_2026q4.json").read_text(encoding="utf-8"))
    scoped: List[Dict[str, Any]] = [e for e in doc["events"] if e["batch_id"] == batch_id]

    dedup: Dict[str, Dict[str, Any]] = {}
    for ev in scoped:
        key = ev["idempotency_key"]
        prev = dedup.get(key)
        if prev is None or (int(ev["event_version"]), str(ev["event_id"])) > (
            int(prev["event_version"]),
            str(prev["event_id"]),
        ):
            dedup[key] = ev

    ordered = sorted(
        dedup.values(),
        key=lambda e: (int(e["batch_cursor"]), int(e["settlement_seq"]), str(e["event_id"])),
    )
    duplicates_dropped = len(scoped) - len(ordered)

    if after_cursor != "":
        cursor_int = int(after_cursor)
        filtered = [e for e in ordered if int(e["batch_cursor"]) > cursor_int]
    else:
        filtered = ordered

    state_meta: Dict[str, Tuple[Tuple[int, int, int, str], str]] = {}
    for e in filtered:
        oid = e["order_id"]
        rank = (int(e["batch_cursor"]), int(e["settlement_seq"]), int(e["event_version"]), str(e["event_id"]))
        if oid not in state_meta or rank > state_meta[oid][0]:
            state_meta[oid] = (rank, str(e["settlement_state"]))
    order_states = {oid: pair[1] for oid, pair in state_meta.items()}

    high_watermark = max((int(e["batch_cursor"]) for e in filtered), default=0)
    return {
        "batch_id": batch_id,
        "count": len(filtered),
        "duplicates_dropped": duplicates_dropped,
        "high_watermark_cursor": high_watermark,
        "order_states": order_states,
        "events": filtered,
    }


class WebhookHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, code: int, obj: Dict[str, Any]) -> None:
        raw = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/health":
            self._send(200, {"service": "webhook_svc", "status": "ok"})
            return
        if parsed.path == "/v1/webhooks/settlements":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            after_cursor = (qs.get("after_cursor") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id required"})
                return
            self._send(200, get_settlements(batch_id, after_cursor))
            return
        self._send(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), WebhookHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
PY

bash /workspace/bin/services.sh restart

python3 - <<'PY'
import hashlib
import json
import urllib.request
from pathlib import Path

BATCH_ID = "BATCH-2026Q4-EUUS"


def get_json_with_att(url: str):
    with urllib.request.urlopen(url, timeout=5) as resp:
        att = (resp.headers.get("X-Clearway-Attestation") or "").strip()
        return json.loads(resp.read().decode("utf-8")), att


orders_resp, att_orders = get_json_with_att(f"http://127.0.0.1:8101/v1/orders?batch_id={BATCH_ID}")
ledger_summ, att_ledger = get_json_with_att(f"http://127.0.0.1:8102/v1/ledger/summary?batch_id={BATCH_ID}")
ledger_ents, _ = get_json_with_att(f"http://127.0.0.1:8102/v1/ledger/entries?batch_id={BATCH_ID}")
wh_full, att_wh = get_json_with_att(f"http://127.0.0.1:8103/v1/webhooks/settlements?batch_id={BATCH_ID}")
wh_after, _ = get_json_with_att(f"http://127.0.0.1:8103/v1/webhooks/settlements?batch_id={BATCH_ID}&after_cursor=95")

assert att_orders and att_orders != "unsigned"
assert att_ledger and att_ledger != "unsigned"
assert att_wh and att_wh != "unsigned"
assert ledger_ents["count"] == ledger_summ["entry_count"]
assert wh_after["high_watermark_cursor"] == wh_full["high_watermark_cursor"]

orders = sorted(orders_resp["orders"], key=lambda o: o["order_id"])
by_order = ledger_summ["entries_by_order"]
states = wh_full["order_states"]

canonical_lines = [
    f"{o['order_id']}:{o['tenant']}:{o['gross_usd_cents']}:{o['fee_usd_cents']}:{o['net_usd_cents']}:{by_order[o['order_id']]}:{states[o['order_id']]}:{o['audit_tag']}"
    for o in orders
]
record_digest = hashlib.sha256("\n".join(canonical_lines).encode("utf-8")).hexdigest()
gateway_attestation_digest = hashlib.sha256(
    f"{att_orders}:{att_ledger}:{att_wh}".encode("utf-8")
).hexdigest()

total_net = orders_resp["total_net_usd_cents"]
net_variance = total_net - (ledger_summ["total_posted_usd_cents"] + ledger_summ["total_fx_delta_usd_cents"])

report = {
    "status": "reconciled",
    "batch_id": BATCH_ID,
    "currency": "USD",
    "order_count": orders_resp["order_count"],
    "total_gross_usd_cents": orders_resp["total_gross_usd_cents"],
    "total_fee_usd_cents": orders_resp["total_fee_usd_cents"],
    "total_net_usd_cents": total_net,
    "ledger_entry_count": ledger_summ["entry_count"],
    "ledger_duplicates_dropped": ledger_summ["duplicates_dropped"],
    "ledger_total_posted_usd_cents": ledger_summ["total_posted_usd_cents"],
    "ledger_fx_delta_usd_cents": ledger_summ["total_fx_delta_usd_cents"],
    "webhook_event_count": wh_full["count"],
    "webhook_duplicates_dropped": wh_full["duplicates_dropped"],
    "webhook_high_watermark_cursor": wh_full["high_watermark_cursor"],
    "net_variance_usd_cents": net_variance,
    "reconciled_order_ids": [o["order_id"] for o in orders],
    "record_digest": record_digest,
    "gateway_attestation_digest": gateway_attestation_digest,
}

Path("/workspace/reconciliation_report.json").write_text(
    json.dumps(report, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print("Wrote /workspace/reconciliation_report.json successfully.")
PY
