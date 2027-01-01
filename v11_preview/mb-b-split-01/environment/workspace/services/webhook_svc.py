#!/usr/bin/env python3
"""Clearway settlement webhook microservice (worker on 127.0.0.1:18103 behind gateway :8103)."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18103"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/baseline"))


def get_settlements(batch_id: str, after_cursor: str = "") -> Dict[str, Any]:
    doc = json.loads((DATA_DIR / "webhook_events_2026q4.json").read_text(encoding="utf-8"))
    events: List[Dict[str, Any]] = [e for e in doc["events"] if e["batch_id"] == batch_id]

    if after_cursor != "":
        events = [e for e in events if str(e["batch_cursor"]) > str(after_cursor)]

    # Arrival-order state tracking with string cursor comparisons.
    order_states: Dict[str, str] = {}
    for e in events:
        order_states[e["order_id"]] = str(e["settlement_state"])

    high_watermark_str = max((str(e["batch_cursor"]) for e in events), default="0")
    return {
        "batch_id": batch_id,
        "count": len(events),
        "duplicates_dropped": 0,
        "high_watermark_cursor": int(high_watermark_str),
        "order_states": order_states,
        "events": events,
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
