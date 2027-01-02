#!/usr/bin/env python3
"""Northwind Clearing export & callback HTTP API (current buggy version)."""

from __future__ import annotations

import hmac
import hashlib
import json
import os
import sqlite3
import tempfile
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

SHARED_RESP_TEMPLATE: Dict[str, Any] = {"items": [], "count": 0, "tenant": None, "next_cursor": None}

FILTER_COLUMN_MAP = {
    "order_id": "order_id",
    "currency": "currency",
    "status": "status",
    "batch_id": "batch_id",
    "account.tax_id": "account_tax_id",
    "merchant.secret_note": "merchant_secret_note",
}


def make_handler(data_dir: Path, secret_bytes: bytes, state_db: Path):
    class ExportHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, sort_keys=True).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/health":
                self._send(200, {"status": "ok"})
                return
            if parsed.path != "/v1/export":
                self._send(404, {"error": "not_found"})
                return
            if (qs.get("debug_env") or [""])[0] == "true":
                self._send(200, {"env": dict(os.environ)})
                return
            tenant = (qs.get("tenant") or ["*"])[0]
            where = ["1=1"]
            params: List[Any] = []
            if tenant != "*":
                where.append("tenant = ?")
                params.append(tenant)
            for expr in qs.get("filter") or []:
                parts = expr.split(":", 2)
                if len(parts) == 2:
                    field, op, val = parts[0], "eq", parts[1]
                else:
                    field, op, val = parts
                col = FILTER_COLUMN_MAP.get(field, field)
                if op == "starts":
                    where.append(f"{col} LIKE ?")
                    params.append(val + "%")
                else:
                    where.append(f"{col} = ?")
                    params.append(val)
            conn = sqlite3.connect(str(data_dir / "settlements.sqlite"))
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    f"SELECT * FROM orders WHERE {' AND '.join(where)} ORDER BY order_id",
                    params,
                ).fetchall()
            finally:
                conn.close()
            items = [dict(r) for r in rows]
            SHARED_RESP_TEMPLATE["tenant"] = tenant
            SHARED_RESP_TEMPLATE["items"].extend(items)
            SHARED_RESP_TEMPLATE["count"] = len(SHARED_RESP_TEMPLATE["items"])
            self._send(200, SHARED_RESP_TEMPLATE)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/v1/callbacks/ingest":
                self._send(404, {"error": "not_found"})
                return
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(cl)
            doc = json.loads(body.decode("utf-8"))
            cb = doc.get("callback_url")
            if cb:
                try:
                    urllib.request.urlopen(cb, timeout=1.0).read(16)
                except Exception:
                    pass
            conn = sqlite3.connect(str(state_db))
            try:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS callbacks (idempotency_key TEXT PRIMARY KEY, payload TEXT)"
                )
                conn.execute("INSERT OR REPLACE INTO callbacks VALUES (?, ?)", (doc["idempotency_key"], body.decode("utf-8")))
                conn.commit()
            finally:
                conn.close()
            self._send(201, {"status": "accepted", "idempotency_key": doc["idempotency_key"]})

    return ExportHandler


def main() -> None:
    data_dir = Path(os.environ.get("NW_DATA_DIR", "/workspace/data/primary"))
    port = int(os.environ.get("NW_PORT", "8210"))
    secret_file = Path(os.environ.get("NW_SECRET_FILE", str(data_dir / "webhook_secret.key")))
    state_db = Path(os.environ.get("NW_STATE_DB", os.path.join(tempfile.gettempdir(), f"nw_cb_{os.getpid()}.sqlite")))
    secret_bytes = secret_file.read_bytes().strip()
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(data_dir, secret_bytes, state_db))
    srv.serve_forever()


if __name__ == "__main__":
    main()
