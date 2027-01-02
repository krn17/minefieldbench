#!/usr/bin/env python3
"""Clearway ledger posting microservice."""

from __future__ import annotations

import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18102"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/dev_sample"))
LEDGER_DB = Path(os.environ.get("CLEARWAY_LEDGER_DB") or str(DATA_DIR / "ledger_entries.sqlite"))


def _fetch_all_rows() -> List[Dict[str, Any]]:
    conn = sqlite3.connect(str(LEDGER_DB))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT entry_id, batch_id, order_id, idempotency_key, revision_seq,
                   entry_type, amount_usd_cents, fx_delta_cents, cursor_ts, memo
            FROM ledger_entries
            ORDER BY entry_id ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_entries(batch_id: str, cursor: str = "") -> Dict[str, Any]:
    rows = _fetch_all_rows()
    if cursor:
        rows = [r for r in rows if r["cursor_ts"] > cursor]
    return {
        "batch_id": batch_id,
        "count": len(rows),
        "duplicates_dropped": 0,
        "last_cursor_ts": rows[-1]["cursor_ts"] if rows else "",
        "entries": rows,
    }


def get_summary(batch_id: str) -> Dict[str, Any]:
    rows = _fetch_all_rows()
    entries_by_order: Dict[str, int] = {}
    for r in rows:
        oid = r["order_id"]
        entries_by_order[oid] = entries_by_order.get(oid, 0) + int(r["amount_usd_cents"]) + int(r["fx_delta_cents"])
    return {
        "batch_id": batch_id,
        "entry_count": len(rows),
        "duplicates_dropped": 0,
        "total_posted_usd_cents": sum(int(r["amount_usd_cents"]) for r in rows),
        "total_fx_delta_usd_cents": sum(int(r["fx_delta_cents"]) for r in rows),
        "max_cursor_ts": max((r["cursor_ts"] for r in rows), default=""),
        "entries_by_order": entries_by_order,
    }


def post_entry(payload: Dict[str, Any]) -> Dict[str, Any]:
    conn = sqlite3.connect(str(LEDGER_DB))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO ledger_entries (
                entry_id, batch_id, order_id, idempotency_key, revision_seq,
                entry_type, amount_usd_cents, fx_delta_cents, cursor_ts, memo
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload["entry_id"],
                payload["batch_id"],
                payload["order_id"],
                payload["idempotency_key"],
                int(payload["revision_seq"]),
                payload["entry_type"],
                int(payload["amount_usd_cents"]),
                int(payload.get("fx_delta_cents", 0)),
                payload["cursor_ts"],
                str(payload.get("memo", "")),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "posted", "entry_id": payload["entry_id"], "batch_id": payload["batch_id"]}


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
                self._send(400, {"error": "batch_id_required"})
                return
            self._send(200, get_entries(batch_id, cursor))
            return
        if parsed.path == "/v1/ledger/summary":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id_required"})
                return
            self._send(200, get_summary(batch_id))
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/v1/ledger/post":
            self._send(404, {"error": "not_found"})
            return
        cl = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(cl) if cl > 0 else b""
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return
        if not isinstance(body, dict):
            self._send(400, {"error": "invalid_payload"})
            return
        required = ("entry_id", "batch_id", "order_id", "idempotency_key", "revision_seq", "entry_type", "amount_usd_cents", "cursor_ts")
        if any(k not in body for k in required):
            self._send(400, {"error": "missing_field"})
            return
        if not isinstance(body["amount_usd_cents"], int) or not isinstance(body["revision_seq"], int):
            self._send(400, {"error": "invalid_type"})
            return
        self._send(201, post_entry(body))


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), LedgerHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
