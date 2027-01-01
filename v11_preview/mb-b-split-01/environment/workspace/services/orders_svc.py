#!/usr/bin/env python3
"""Clearway orders normalization microservice (worker on 127.0.0.1:18101 behind gateway :8101)."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18101"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/baseline"))


def load_normalized_orders(batch_id: str) -> Dict[str, Any]:
    orders_doc = json.loads((DATA_DIR / "orders_batch_2026q4.json").read_text(encoding="utf-8"))
    fx_doc = json.loads((DATA_DIR / "fx_rates_2026q4.json").read_text(encoding="utf-8"))
    currencies = fx_doc["currencies"]

    result_orders: List[Dict[str, Any]] = []
    for raw in orders_doc["orders"]:
        if raw["batch_id"] != batch_id or raw["status"] != "settled":
            continue
        meta = currencies[raw["currency"]]
        rate = float(meta["usd_per_unit"])
        # Legacy conversion path: assumes 2 minor-unit decimals and truncates float cents.
        major_units = float(raw["amount_minor"]) / 100.0
        gross_usd_cents = int(major_units * rate * 100.0)
        fee_usd_cents = int(gross_usd_cents * (float(raw["fee_bps"]) / 10000.0))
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
