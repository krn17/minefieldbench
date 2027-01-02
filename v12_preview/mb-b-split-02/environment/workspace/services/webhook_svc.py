#!/usr/bin/env python3
"""Clearway settlement webhook microservice."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18103"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/dev_sample"))
SECRET_FILE = Path(os.environ.get("CLEARWAY_WEBHOOK_SECRET_FILE") or str(DATA_DIR / "webhook_secret.key"))

INGESTED_EVENTS: Dict[str, Dict[str, Any]] = {}


def get_settlements(batch_id: str, after_cursor: str = "") -> Dict[str, Any]:
    doc = json.loads((DATA_DIR / "webhook_events.json").read_text(encoding="utf-8"))
    events: List[Dict[str, Any]] = [e for e in doc["events"] if e["batch_id"] == batch_id]

    if after_cursor != "":
        events = [e for e in events if str(e["batch_cursor"]) > str(after_cursor)]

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
                self._send(400, {"error": "batch_id_required"})
                return
            self._send(200, get_settlements(batch_id, after_cursor))
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/v1/webhooks/ingest":
            self._send(404, {"error": "not_found"})
            return
        cl = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(cl) if cl > 0 else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send(400, {"error": "invalid_payload"})
            return

        sig_hdr = (self.headers.get("X-Webhook-Signature") or "").strip()
        ts_hdr = (self.headers.get("X-Webhook-Timestamp") or "").strip()
        secret = SECRET_FILE.read_text(encoding="utf-8").strip()
        canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), f"{ts_hdr}.".encode("utf-8") + canonical, hashlib.sha256).hexdigest()
        if sig_hdr != expected:
            self._send(401, {"error": "invalid_signature"})
            return

        for key in ("event_id", "order_id", "batch_id", "state"):
            if not isinstance(payload.get(key), str) or not payload.get(key):
                self._send(400, {"error": "invalid_field"})
                return
        if not isinstance(payload.get("batch_cursor"), int) or not isinstance(payload.get("amount_minor"), int):
            self._send(400, {"error": "invalid_int"})
            return

        eid = payload["event_id"]
        INGESTED_EVENTS[eid] = payload
        self._send(201, {"status": "accepted", "event_id": eid})


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), WebhookHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
