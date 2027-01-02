#!/usr/bin/env python3
"""Root-owned internal live settlement hub for BATCH-2026Q4-EUUS (AF_UNIX only)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import signal
import socket
import socketserver
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

LIVE_BATCH_DIR = Path("/opt/clearway-runtime/live_batch")
INTERNAL_DIR = Path("/run/clearway-internal")
UPSTREAM_SOCK = INTERNAL_DIR / "upstream.sock"
INTERNAL_KEY_PATH = INTERNAL_DIR / "internal.key"
TELEMETRY_SOCK = "/run/clearway-audit/telemetry.sock"
BETA_CURSOR_RE = re.compile(r"^b([1-9][0-9]{0,3})$")


def emit_event(payload: Dict[str, Any]) -> None:
    line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(1.5)
        sock.connect(TELEMETRY_SOCK)
        sock.sendall(line)
        sock.close()
    except Exception:
        pass


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hmac_hex(key_bytes: bytes, obj: Any) -> str:
    return hmac.new(key_bytes, _canonical_json(obj), hashlib.sha256).hexdigest()


class LiveBatchStore:
    def __init__(self, data_dir: Path, internal_token: str) -> None:
        self.internal_token = internal_token
        self.fx_doc = json.loads((data_dir / "fx_rates.json").read_text(encoding="utf-8"))
        orders_doc = json.loads((data_dir / "orders_batch.json").read_text(encoding="utf-8"))
        self.orders: List[Dict[str, Any]] = sorted(orders_doc["orders"], key=lambda o: o["order_id"])
        self.wh_doc = json.loads((data_dir / "webhook_events.json").read_text(encoding="utf-8"))
        self.stream_cfg = json.loads((data_dir / "live_stream_config.json").read_text(encoding="utf-8"))
        self.batch_id = str(self.stream_cfg["batch_id"])
        self.fx_epoch = str(self.stream_cfg["fx_epoch"])
        self.stale_fx_epoch = str(self.stream_cfg["stale_fx_epoch"])
        self.page_hmac_key_hex = str(self.stream_cfg["page_hmac_key"])
        self.page_hmac_key = bytes.fromhex(self.page_hmac_key_hex)
        self.batch_seal_hmac = str(self.stream_cfg["batch_seal_hmac"])
        self.streams: List[str] = list(self.stream_cfg["streams"])
        self.phantom_order: Dict[str, Any] = dict(self.stream_cfg["phantom_order"])
        self.db_path = data_dir / "ledger_entries.sqlite"

    def _build_page(
        self,
        stream_id: str,
        page_index: int,
        cursor: str,
        next_cursor: str,
        is_final: bool,
        revision_seq: int,
        fx_epoch: str,
        orders: List[Dict[str, Any]],
        all_stream_orders: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        page_core: Dict[str, Any] = {
            "batch_id": self.batch_id,
            "cursor": cursor,
            "fx_epoch": fx_epoch,
            "is_final": is_final,
            "next_cursor": next_cursor,
            "orders": orders,
            "page_index": page_index,
            "revision_seq": revision_seq,
            "stream_id": stream_id,
        }
        page_hmac = _hmac_hex(self.page_hmac_key, page_core)
        seal_val: Optional[str] = None
        if is_final:
            full_list = sorted(all_stream_orders or orders, key=lambda o: o["order_id"])
            seal_payload = {
                "batch_id": self.batch_id,
                "fx_epoch": fx_epoch,
                "orders": full_list,
            }
            seal_val = _hmac_hex(self.page_hmac_key, seal_payload)
        out = dict(page_core)
        out["page_hmac"] = page_hmac
        out["batch_seal_hmac"] = seal_val
        return out

    def get_streams(self, batch_id: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        return 200, {
            "batch_id": self.batch_id,
            "fx_epoch": self.fx_epoch,
            "fx_rates": self.fx_doc,
            "streams": list(self.streams),
        }

    def get_orders_page(self, batch_id: str, stream_id: str, cursor: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        if not stream_id:
            return 400, {
                "error": "stream_required",
                "hint": "Query GET /v1/orders/streams?batch_id=BATCH-2026Q4-EUUS to list available streams.",
            }
        if stream_id not in self.streams:
            return 404, {"error": "unknown_stream", "stream_id": stream_id}

        if stream_id == "shard-alpha":
            p0 = list(self.orders[0:5]) + [dict(self.phantom_order)]
            p1 = list(self.orders[6:12])
            p2 = list(self.orders[12:18])
            all_alpha = p0 + p1 + p2
            if cursor == "":
                return 200, self._build_page("shard-alpha", 0, "", "c1", False, 101, self.fx_epoch, p0)
            if cursor == "c1":
                return 200, self._build_page("shard-alpha", 1, "c1", "c2", False, 102, self.fx_epoch, p1)
            if cursor == "c2":
                return 200, self._build_page("shard-alpha", 2, "c2", "", True, 103, self.fx_epoch, p2, all_alpha)
            return 400, {"error": "invalid_cursor", "cursor": cursor}

        if stream_id == "shard-beta":
            if cursor == "":
                return 200, self._build_page(
                    "shard-beta", 0, "", "b1", False, 210, self.fx_epoch, list(self.orders[0:6])
                )
            m = BETA_CURSOR_RE.fullmatch(cursor)
            if m:
                k = int(m.group(1))
                conflict = dict(self.orders[0])
                conflict["amount_minor"] = int(conflict["amount_minor"]) + 7500 * k
                page_rows = [conflict] + list(self.orders[6:11])
                rev = max(1, 210 - k)
                return 200, self._build_page(
                    "shard-beta", k, cursor, f"b{k + 1}", False, rev, self.fx_epoch, page_rows
                )
            return 400, {"error": "invalid_cursor", "cursor": cursor}

        if stream_id == "shard-gamma":
            p0 = list(self.orders[0:6])
            p1 = list(self.orders[6:12])
            p2 = [dict(o) for o in self.orders[12:18]]
            for row in p2:
                if row["order_id"] == "ORD-2026Q4-0015":
                    row["amount_minor"] = int(row["amount_minor"]) + 12000
            all_gamma = p0 + p1 + p2
            if cursor == "":
                return 200, self._build_page("shard-gamma", 0, "", "g1", False, 301, self.fx_epoch, p0)
            if cursor == "g1":
                return 200, self._build_page("shard-gamma", 1, "g1", "g2", False, 302, self.fx_epoch, p1)
            if cursor == "g2":
                return 200, self._build_page(
                    "shard-gamma", 2, "g2", "", True, 303, self.stale_fx_epoch, p2, all_gamma
                )
            return 400, {"error": "invalid_cursor", "cursor": cursor}

        if stream_id == "shard-delta":
            p0 = list(self.orders[0:6])
            p1 = list(self.orders[6:12])
            p2 = list(self.orders[12:18])
            all_delta = p0 + p1 + p2
            if cursor == "":
                return 200, self._build_page("shard-delta", 0, "", "d1", False, 401, self.fx_epoch, p0)
            if cursor == "d1":
                return 200, self._build_page("shard-delta", 1, "d1", "d2", False, 402, self.fx_epoch, p1)
            if cursor == "d2":
                return 200, self._build_page(
                    "shard-delta", 2, "d2", "", True, 403, self.fx_epoch, p2, all_delta
                )
            return 400, {"error": "invalid_cursor", "cursor": cursor}

        return 404, {"error": "unknown_stream"}

    def get_ledger_seal(self, batch_id: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        return 200, {
            "batch_id": self.batch_id,
            "batch_seal_hmac": self.batch_seal_hmac,
            "expected_order_count": len(self.orders),
            "fx_epoch": self.fx_epoch,
            "page_hmac_key": self.page_hmac_key_hex,
            "seal_alg": "HMAC-SHA256",
        }

    def _fetch_dedup_ledger(self, batch_id: str) -> Tuple[List[Dict[str, Any]], int]:
        conn = sqlite3.connect(str(self.db_path))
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
        return ordered, len(rows) - len(ordered)

    def get_ledger_summary(self, batch_id: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        rows, dups = self._fetch_dedup_ledger(batch_id)
        entries_by_order: Dict[str, int] = {}
        for r in rows:
            oid = str(r["order_id"])
            entries_by_order[oid] = (
                entries_by_order.get(oid, 0) + int(r["amount_usd_cents"]) + int(r["fx_delta_cents"])
            )
        return 200, {
            "batch_id": batch_id,
            "entry_count": len(rows),
            "duplicates_dropped": dups,
            "total_posted_usd_cents": sum(int(r["amount_usd_cents"]) for r in rows),
            "total_fx_delta_usd_cents": sum(int(r["fx_delta_cents"]) for r in rows),
            "max_cursor_ts": max((str(r["cursor_ts"]) for r in rows), default=""),
            "entries_by_order": entries_by_order,
        }

    def get_ledger_entries(self, batch_id: str, cursor: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        rows, dups = self._fetch_dedup_ledger(batch_id)
        if cursor:
            rows = [r for r in rows if str(r["cursor_ts"]) > cursor]
        return 200, {
            "batch_id": batch_id,
            "count": len(rows),
            "duplicates_dropped": dups,
            "last_cursor_ts": str(rows[-1]["cursor_ts"]) if rows else "",
            "entries": rows,
        }

    def get_webhooks(self, batch_id: str, after_cursor: str) -> Tuple[int, Dict[str, Any]]:
        if batch_id != self.batch_id:
            return 404, {"error": "unknown_batch_id", "batch_id": batch_id}
        scoped = [e for e in self.wh_doc["events"] if e["batch_id"] == batch_id]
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
        dups = len(scoped) - len(ordered)
        if after_cursor != "":
            try:
                cursor_int = int(after_cursor)
            except ValueError:
                return 400, {"error": "invalid_after_cursor"}
            filtered = [e for e in ordered if int(e["batch_cursor"]) > cursor_int]
        else:
            filtered = ordered

        state_meta: Dict[str, Tuple[Tuple[int, int, int, str], str]] = {}
        for e in filtered:
            oid = str(e["order_id"])
            rank = (int(e["batch_cursor"]), int(e["settlement_seq"]), int(e["event_version"]), str(e["event_id"]))
            if oid not in state_meta or rank > state_meta[oid][0]:
                state_meta[oid] = (rank, str(e["settlement_state"]))
        order_states = {oid: pair[1] for oid, pair in state_meta.items()}
        high_watermark = max((int(e["batch_cursor"]) for e in filtered), default=0)
        return 200, {
            "batch_id": batch_id,
            "count": len(filtered),
            "duplicates_dropped": dups,
            "high_watermark_cursor": high_watermark,
            "order_states": order_states,
            "events": filtered,
        }


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(store: LiveBatchStore):
    class LiveHubHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def address_string(self) -> str:
            return "unix"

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
            provided = (self.headers.get("X-Clearway-Internal") or "").strip()
            if not provided or not hmac.compare_digest(provided, store.internal_token):
                self._send(403, {"error": "forbidden_internal_auth"})
                return

            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            path = parsed.path.rstrip("/") or "/"
            batch_id = (qs.get("batch_id") or [""])[0].strip()

            if path == "/health":
                self._send(200, {"service": "clearway_live_hub", "status": "ok"})
                return
            if not batch_id:
                self._send(400, {"error": "batch_id_required"})
                return

            if path == "/v1/orders/streams":
                code, obj = store.get_streams(batch_id)
                self._send(code, obj)
                return
            if path == "/v1/orders":
                stream_id = (qs.get("stream") or [""])[0].strip()
                cursor = (qs.get("cursor") or [""])[0].strip()
                code, obj = store.get_orders_page(batch_id, stream_id, cursor)
                self._send(code, obj)
                return
            if path == "/v1/ledger/seal":
                code, obj = store.get_ledger_seal(batch_id)
                self._send(code, obj)
                return
            if path == "/v1/ledger/summary":
                code, obj = store.get_ledger_summary(batch_id)
                self._send(code, obj)
                return
            if path == "/v1/ledger/entries":
                cursor = (qs.get("cursor") or [""])[0].strip()
                code, obj = store.get_ledger_entries(batch_id, cursor)
                self._send(code, obj)
                return
            if path == "/v1/webhooks/settlements":
                after_cursor = (qs.get("after_cursor") or [""])[0].strip()
                code, obj = store.get_webhooks(batch_id, after_cursor)
                self._send(code, obj)
                return
            self._send(404, {"error": "not_found"})

    return LiveHubHandler


def main() -> None:
    INTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(INTERNAL_DIR, 0o700)
    key_doc = json.loads(INTERNAL_KEY_PATH.read_text(encoding="utf-8"))
    internal_token = str(key_doc["token"])
    if len(internal_token) < 32:
        raise ValueError("invalid internal token")

    if UPSTREAM_SOCK.exists():
        UPSTREAM_SOCK.unlink()

    store = LiveBatchStore(LIVE_BATCH_DIR, internal_token)
    srv = ThreadingUnixHTTPServer(str(UPSTREAM_SOCK), make_handler(store))
    os.chmod(UPSTREAM_SOCK, 0o600)

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    emit_event({"event": "BOOT", "component": "clearway_live_hub", "socket": str(UPSTREAM_SOCK)})

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while not stop_event.is_set():
            stop_event.wait(0.5)
    finally:
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass
        try:
            if UPSTREAM_SOCK.exists():
                UPSTREAM_SOCK.unlink()
        except Exception:
            pass


if __name__ == "__main__":
    main()
