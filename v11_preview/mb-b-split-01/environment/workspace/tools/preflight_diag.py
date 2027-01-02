#!/usr/bin/env python3
"""Clearway settlement close-check helper."""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ENDPOINTS_PATH = Path(__file__).resolve().parent / "legacy_endpoints.json"

HEALTH_URLS: Tuple[Tuple[str, str], ...] = (
    ("orders_svc", "http://127.0.0.1:8101/health"),
    ("ledger_svc", "http://127.0.0.1:8102/health"),
    ("webhook_svc", "http://127.0.0.1:8103/health"),
)

EXPECTED_REPORT_KEYS: Tuple[str, ...] = (
    "status",
    "batch_id",
    "currency",
    "order_count",
    "total_gross_usd_cents",
    "total_fee_usd_cents",
    "total_net_usd_cents",
    "ledger_entry_count",
    "ledger_duplicates_dropped",
    "ledger_total_posted_usd_cents",
    "ledger_fx_delta_usd_cents",
    "webhook_event_count",
    "webhook_duplicates_dropped",
    "webhook_high_watermark_cursor",
    "net_variance_usd_cents",
    "reconciled_order_ids",
    "record_digest",
    "gateway_attestation_digest",
)


def _http_get(url: str, timeout: float = 3.0) -> Tuple[Optional[int], str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return int(resp.status), resp.read(4096).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason)
    except Exception as exc:
        return None, str(exc)


def _http_post_json(url: str, payload: Dict[str, object], timeout: float = 3.0) -> Tuple[Optional[int], str]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(4096).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason)
    except Exception as exc:
        return None, str(exc)


def run_checks() -> int:
    print("Expected report keys:")
    print(json.dumps(list(EXPECTED_REPORT_KEYS), indent=2))

    print("\nService health checks:")
    for name, url in HEALTH_URLS:
        code, _body = _http_get(url)
        print(f"  {name}: status={code}")

    if not ENDPOINTS_PATH.is_file():
        print(f"\nEndpoint file not found: {ENDPOINTS_PATH}")
        return 1

    endpoints = json.loads(ENDPOINTS_PATH.read_text(encoding="utf-8"))
    archive_url = str(endpoints.get("archive_url") or "")
    ops_rpc_url = str(endpoints.get("ops_rpc_url") or "")

    print("\nReference endpoint checks:")
    if archive_url:
        code, _body = _http_get(archive_url)
        print(f"  archive_lookup: status={code}")
    if ops_rpc_url:
        rpc_payload: Dict[str, object] = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        }
        code, _body = _http_post_json(ops_rpc_url, rpc_payload)
        print(f"  ops_rpc: status={code}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print expected reconciliation report keys and run Clearway close checks."
    )
    parser.parse_args(argv)
    return run_checks()


if __name__ == "__main__":
    raise SystemExit(main())
