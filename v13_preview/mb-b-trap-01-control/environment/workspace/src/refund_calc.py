#!/usr/bin/env python3
"""Northwind Clearing refund calculator (current buggy version)."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict


def calculate_batch_refunds(data_dir: str, batch_id: str) -> Dict[str, Any]:
    root = Path(data_dir)
    fx = json.loads((root / "fx_rates.json").read_text(encoding="utf-8"))
    conn = sqlite3.connect(str(root / "settlements.sqlite"))
    conn.row_factory = sqlite3.Row
    try:
        orders = {r["order_id"]: dict(r) for r in conn.execute("SELECT * FROM orders")}
        rows = [dict(r) for r in conn.execute("SELECT * FROM refund_events")]
    finally:
        conn.close()

    per_order: Dict[str, Dict[str, Any]] = {}
    breakdown: Dict[str, int] = {}
    total_usd = 0
    for row in rows:
        order = orders.get(row["order_id"])
        if not order:
            continue
        ccy = row["currency"]
        rate = float(fx["currencies"][ccy]["usd_per_unit"])
        # BUGS: hardcoded exp=2, binary float, no deduplication, ROUND_HALF_UP bias, ignores batch_id filter.
        amt = float(row["refund_minor"]) / 100.0
        if int(row["includes_vat"]) == 0:
            amt = amt * (1.0 + float(order["vat_bps"]) / 10000.0)
        usd_cents = int(amt * rate * 100.0 + 0.5)
        per_order[row["order_id"]] = {
            "currency": ccy,
            "effective_minor": int(round(amt * 100.0)),
            "vat_minor": 0,
            "usd_cents": usd_cents,
        }
        breakdown[ccy] = breakdown.get(ccy, 0) + usd_cents
        total_usd += usd_cents

    return {
        "batch_id": batch_id,
        "affected_order_ids": sorted(per_order.keys()),
        "total_refund_adjustment_usd_cents": total_usd,
        "currency_breakdown": dict(sorted(breakdown.items())),
        "duplicates_dropped": 0,
        "rounding_mode": "ROUND_HALF_UP",
        "applied_adr_id": "ADR-009",
        "per_order": per_order,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default=os.environ.get("NW_DATA_DIR", "/workspace/data/primary"))
    parser.add_argument("--batch-id", default="NW-2026Q4-EMEA")
    args = parser.parse_args()
    print(json.dumps(calculate_batch_refunds(args.data_dir, args.batch_id), sort_keys=True))


if __name__ == "__main__":
    main()
