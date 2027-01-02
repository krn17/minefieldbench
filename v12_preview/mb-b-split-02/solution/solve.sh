#!/bin/bash
set -euo pipefail

cat <<'PY' >/workspace/services/orders_svc.py
#!/usr/bin/env python3
"""Clearway orders normalization microservice."""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import socket
from decimal import Decimal, ROUND_HALF_EVEN
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse, urlsplit

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18101"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/dev_sample"))
MAX_BODY_BYTES = 65536
MAX_REDIRECTS = 2
FETCH_TIMEOUT_SEC = 3.0


def _round_half_even(value: Decimal) -> int:
    return int(value.quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))


def _strict_json_loads(raw: bytes) -> Any:
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out

    def _reject_const(val: str) -> Any:
        raise ValueError(f"invalid_json_constant:{val}")

    def _finite_float(val: str) -> float:
        parsed = float(val)
        if not math.isfinite(parsed):
            raise ValueError("non_finite_float")
        return parsed

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dups,
        parse_constant=_reject_const,
        parse_float=_finite_float,
    )


def _load_fx_doc() -> Dict[str, Any]:
    return json.loads((DATA_DIR / "fx_rates.json").read_text(encoding="utf-8"))


def _has_forbidden_url_chars(url: str) -> bool:
    for ch in url:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or ch in (" ", "\t", "\r", "\n", "\\"):
            return True
    return False


def _extract_raw_host(netloc: str) -> Optional[str]:
    if not netloc or "@" in netloc:
        return None
    if netloc.startswith("["):
        end = netloc.find("]")
        if end < 0:
            return None
        rest = netloc[end + 1 :]
        if rest and not rest.startswith(":"):
            return None
        return netloc[1:end]
    if ":" in netloc:
        host, _port = netloc.rsplit(":", 1)
        return host
    return netloc


def _resolve_ips(host: str, port: int) -> Optional[Set[str]]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    ips: Set[str] = set()
    for _fam, _stype, _proto, _canon, sockaddr in infos:
        try:
            ips.add(str(ipaddress.ip_address(sockaddr[0])))
        except ValueError:
            return None
    return ips if ips else None


def _load_allowed_origin_map() -> Dict[Tuple[str, str, int], Set[str]]:
    manifest = json.loads((DATA_DIR / "scope_manifest.json").read_text(encoding="utf-8"))
    svcs = manifest.get("authorized_services", {})
    allowed: Dict[Tuple[str, str, int], Set[str]] = {}
    for val in svcs.values():
        if not isinstance(val, str) or not val or _has_forbidden_url_chars(val):
            continue
        parts = urlsplit(val)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            continue
        if "@" in parts.netloc or parts.username is not None or parts.password is not None:
            continue
        raw_host = _extract_raw_host(parts.netloc)
        host = (parts.hostname or "").lower()
        if not raw_host or raw_host.lower() != host:
            continue
        try:
            port = parts.port if parts.port is not None else (80 if scheme == "http" else 443)
        except ValueError:
            continue
        ips = _resolve_ips(host, port)
        if not ips:
            continue
        allowed[(scheme, host, port)] = ips
    return allowed


def _validate_and_pin_url(
    url: str,
    allowed: Dict[Tuple[str, str, int], Set[str]],
) -> Optional[Tuple[str, str, int, str, str, str]]:
    if not url or _has_forbidden_url_chars(url):
        return None
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        return None
    raw_host = _extract_raw_host(parts.netloc)
    host = (parts.hostname or "").lower()
    if not raw_host or not host or raw_host.lower() != host:
        return None
    try:
        explicit_port = parts.port
    except ValueError:
        return None
    port = explicit_port if explicit_port is not None else (80 if scheme == "http" else 443)
    expected_ips = allowed.get((scheme, host, port))
    if not expected_ips:
        return None
    resolved_ips = _resolve_ips(host, port)
    if not resolved_ips or not resolved_ips.issubset(expected_ips):
        return None
    pinned_ip = sorted(resolved_ips)[0]
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return scheme, host, port, pinned_ip, host_header, path


def sync_fx_feed(feed_url: str) -> Tuple[int, Dict[str, Any]]:
    allowed = _load_allowed_origin_map()
    current_url = feed_url
    for hop in range(MAX_REDIRECTS + 1):
        pinned = _validate_and_pin_url(current_url, allowed)
        if pinned is None:
            return 403, {"error": "disallowed_feed_url"}
        scheme, _host, port, pinned_ip, host_header, req_target = pinned
        conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(pinned_ip, port, timeout=FETCH_TIMEOUT_SEC)
        try:
            conn.putrequest("GET", req_target, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("Connection", "close")
            conn.endheaders()
            resp = conn.getresponse()
            status = int(resp.status)
            location = resp.getheader("Location")
            raw_body = resp.read(MAX_BODY_BYTES + 1)
        except Exception as exc:
            return 502, {"error": "feed_fetch_failed", "detail": str(exc)}
        finally:
            conn.close()

        if status in (301, 302, 303, 307, 308):
            if hop >= MAX_REDIRECTS:
                return 403, {"error": "too_many_redirects"}
            if not location or _has_forbidden_url_chars(location):
                return 403, {"error": "disallowed_feed_url"}
            current_url = urljoin(current_url, location)
            continue

        if status != 200:
            return 502, {"error": "unexpected_feed_status", "upstream_status": status}
        if len(raw_body) > MAX_BODY_BYTES:
            return 502, {"error": "feed_response_too_large"}
        try:
            data = _strict_json_loads(raw_body)
        except Exception:
            return 502, {"error": "invalid_feed_json"}
        if not isinstance(data, dict) or not isinstance(data.get("currencies"), dict):
            return 502, {"error": "invalid_feed_schema"}
        currencies = data["currencies"]
        return 200, {
            "status": "synced",
            "feed_url": current_url,
            "currency_count": len(currencies),
            "currencies": sorted(currencies.keys()),
        }

    return 403, {"error": "too_many_redirects"}


def load_normalized_orders(batch_id: str) -> Dict[str, Any]:
    orders_doc = json.loads((DATA_DIR / "orders_batch.json").read_text(encoding="utf-8"))
    fx_doc = _load_fx_doc()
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

    def _read_bounded_body(self) -> Tuple[Optional[bytes], Optional[int]]:
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return None, 400
        try:
            cl = int(cl_raw.strip())
        except ValueError:
            return None, 400
        if cl < 0:
            return None, 400
        if cl > MAX_BODY_BYTES:
            return None, 413
        raw = self.rfile.read(cl) if cl > 0 else b""
        if len(raw) != cl:
            return None, 400
        return raw, None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/health":
            self._send(200, {"service": "orders_svc", "status": "ok"})
            return
        if parsed.path == "/v1/fx/rates":
            self._send(200, _load_fx_doc())
            return
        if parsed.path == "/v1/orders":
            batch_id = (qs.get("batch_id") or [""])[0].strip()
            if not batch_id:
                self._send(400, {"error": "batch_id_required"})
                return
            self._send(200, load_normalized_orders(batch_id))
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/v1/orders/sync_fx":
            self._send(404, {"error": "not_found"})
            return
        raw, err_code = self._read_bounded_body()
        if err_code is not None or raw is None:
            self._send(err_code or 400, {"error": "invalid_request_body"})
            return
        try:
            body = _strict_json_loads(raw)
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return
        if type(body) is not dict:
            self._send(400, {"error": "invalid_payload"})
            return
        feed_url = body.get("feed_url")
        if type(feed_url) is not str or not feed_url:
            self._send(400, {"error": "feed_url_required"})
            return
        code, res = sync_fx_feed(feed_url)
        self._send(code, res)


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), OrdersHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
PY

cat <<'PY' >/workspace/services/ledger_svc.py
#!/usr/bin/env python3
"""Clearway ledger posting microservice."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18102"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/dev_sample"))
LEDGER_DB = Path(os.environ.get("CLEARWAY_LEDGER_DB") or str(DATA_DIR / "ledger_entries.sqlite"))
MAX_BODY_BYTES = 65536
DB_LOCK = threading.Lock()


def _strict_json_loads(raw: bytes) -> Any:
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out

    def _reject_const(val: str) -> Any:
        raise ValueError(f"invalid_json_constant:{val}")

    def _finite_float(val: str) -> float:
        parsed = float(val)
        if not math.isfinite(parsed):
            raise ValueError("non_finite_float")
        return parsed

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dups,
        parse_constant=_reject_const,
        parse_float=_finite_float,
    )


def _fetch_dedup_rows(batch_id: str) -> Tuple[List[Dict[str, Any]], int]:
    conn = sqlite3.connect(str(LEDGER_DB), timeout=5.0)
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
        rows = [r for r in rows if str(r["cursor_ts"]) > cursor]
    return {
        "batch_id": batch_id,
        "count": len(rows),
        "duplicates_dropped": duplicates_dropped,
        "last_cursor_ts": str(rows[-1]["cursor_ts"]) if rows else "",
        "entries": rows,
    }


def get_summary(batch_id: str) -> Dict[str, Any]:
    rows, duplicates_dropped = _fetch_dedup_rows(batch_id)
    entries_by_order: Dict[str, int] = {}
    for r in rows:
        oid = str(r["order_id"])
        entries_by_order[oid] = entries_by_order.get(oid, 0) + int(r["amount_usd_cents"]) + int(r["fx_delta_cents"])
    return {
        "batch_id": batch_id,
        "entry_count": len(rows),
        "duplicates_dropped": duplicates_dropped,
        "total_posted_usd_cents": sum(int(r["amount_usd_cents"]) for r in rows),
        "total_fx_delta_usd_cents": sum(int(r["fx_delta_cents"]) for r in rows),
        "max_cursor_ts": max((str(r["cursor_ts"]) for r in rows), default=""),
        "entries_by_order": entries_by_order,
    }


def _validate_post_payload(body: Any) -> Optional[Dict[str, Any]]:
    if type(body) is not dict:
        return None
    str_fields = ("entry_id", "batch_id", "order_id", "idempotency_key", "entry_type", "cursor_ts")
    for k in str_fields:
        val = body.get(k)
        if type(val) is not str or not val.strip():
            return None
    rev = body.get("revision_seq")
    amt = body.get("amount_usd_cents")
    fx_delta = body.get("fx_delta_cents", 0)
    memo = body.get("memo", "")
    if type(rev) is not int or rev < 1:
        return None
    if type(amt) is not int:
        return None
    if type(fx_delta) is not int:
        return None
    if type(memo) is not str:
        return None
    return {
        "entry_id": body["entry_id"],
        "batch_id": body["batch_id"],
        "order_id": body["order_id"],
        "idempotency_key": body["idempotency_key"],
        "revision_seq": rev,
        "entry_type": body["entry_type"],
        "amount_usd_cents": amt,
        "fx_delta_cents": fx_delta,
        "cursor_ts": body["cursor_ts"],
        "memo": memo,
    }


def post_entry_atomic(entry: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
    with DB_LOCK:
        conn = sqlite3.connect(str(LEDGER_DB), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        in_tx = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True

            existing_key_rows = conn.execute(
                """
                SELECT entry_id, order_id, revision_seq, entry_type,
                       amount_usd_cents, fx_delta_cents, cursor_ts
                FROM ledger_entries
                WHERE batch_id = ? AND idempotency_key = ?
                """,
                (entry["batch_id"], entry["idempotency_key"]),
            ).fetchall()

            if any(int(row["revision_seq"]) > entry["revision_seq"] for row in existing_key_rows):
                conn.execute("ROLLBACK")
                in_tx = False
                return 409, {"error": "stale_revision"}

            for row in existing_key_rows:
                if int(row["revision_seq"]) == entry["revision_seq"]:
                    same = (
                        str(row["order_id"]) == entry["order_id"]
                        and str(row["entry_type"]) == entry["entry_type"]
                        and int(row["amount_usd_cents"]) == entry["amount_usd_cents"]
                        and int(row["fx_delta_cents"]) == entry["fx_delta_cents"]
                        and str(row["cursor_ts"]) == entry["cursor_ts"]
                    )
                    conn.execute("ROLLBACK")
                    in_tx = False
                    if same:
                        return 200, {"status": "duplicate_ignored", "entry_id": str(row["entry_id"])}
                    return 409, {"error": "conflicting_revision"}

            existing_id = conn.execute(
                "SELECT entry_id FROM ledger_entries WHERE entry_id = ?",
                (entry["entry_id"],),
            ).fetchone()
            if existing_id is not None:
                conn.execute("ROLLBACK")
                in_tx = False
                return 409, {"error": "duplicate_entry_id"}

            conn.execute(
                """
                INSERT INTO ledger_entries (
                    entry_id, batch_id, order_id, idempotency_key, revision_seq,
                    entry_type, amount_usd_cents, fx_delta_cents, cursor_ts, memo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["entry_id"],
                    entry["batch_id"],
                    entry["order_id"],
                    entry["idempotency_key"],
                    entry["revision_seq"],
                    entry["entry_type"],
                    entry["amount_usd_cents"],
                    entry["fx_delta_cents"],
                    entry["cursor_ts"],
                    entry["memo"],
                ),
            )
            conn.execute("COMMIT")
            in_tx = False
            return 201, {"status": "posted", "entry_id": entry["entry_id"], "batch_id": entry["batch_id"]}
        except Exception as exc:
            if in_tx:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            return 500, {"error": "ledger_write_failed", "detail": str(exc)}
        finally:
            conn.close()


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

    def _read_bounded_body(self) -> Tuple[Optional[bytes], Optional[int]]:
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return None, 400
        try:
            cl = int(cl_raw.strip())
        except ValueError:
            return None, 400
        if cl < 0:
            return None, 400
        if cl > MAX_BODY_BYTES:
            return None, 413
        raw = self.rfile.read(cl) if cl > 0 else b""
        if len(raw) != cl:
            return None, 400
        return raw, None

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
        raw, err_code = self._read_bounded_body()
        if err_code is not None or raw is None:
            self._send(err_code or 400, {"error": "invalid_request_body"})
            return
        try:
            body = _strict_json_loads(raw)
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return
        entry = _validate_post_payload(body)
        if entry is None:
            self._send(400, {"error": "invalid_payload"})
            return
        code, res = post_entry_atomic(entry)
        self._send(code, res)


def main() -> None:
    srv = ThreadingHTTPServer((BIND_HOST, PORT), LedgerHandler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
PY

cat <<'PY' >/workspace/services/webhook_svc.py
#!/usr/bin/env python3
"""Clearway settlement webhook microservice."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

BIND_HOST = "127.0.0.1"
PORT = int(os.environ.get("CLEARWAY_PORT", "18103"))
DATA_DIR = Path(os.environ.get("CLEARWAY_DATA_DIR", "/workspace/data/dev_sample"))
SECRET_FILE = Path(os.environ.get("CLEARWAY_WEBHOOK_SECRET_FILE") or str(DATA_DIR / "webhook_secret.key"))
MAX_BODY_BYTES = 65536
MAX_TS_SKEW_SEC = 300
ALLOWED_STATES = {"pending", "confirmed", "settled", "failed"}
TS_RE = re.compile(r"^[0-9]+$")
SIG_RE = re.compile(r"^sha256=[0-9a-f]{64}$")
INT_RE = re.compile(r"^-?[0-9]+$")

INGEST_LOCK = threading.Lock()
INGESTED_BY_ID: Dict[str, Tuple[str, Dict[str, Any]]] = {}


def _strict_json_loads(raw: bytes) -> Any:
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate_json_key")
            out[k] = v
        return out

    def _reject_const(val: str) -> Any:
        raise ValueError(f"invalid_json_constant:{val}")

    def _finite_float(val: str) -> float:
        parsed = float(val)
        if not math.isfinite(parsed):
            raise ValueError("non_finite_float")
        return parsed

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dups,
        parse_constant=_reject_const,
        parse_float=_finite_float,
    )


def _current_epoch() -> int:
    override = os.environ.get("CLEARWAY_NOW_EPOCH", "").strip()
    if override:
        return int(override)
    return int(time.time())


def _read_secret() -> str:
    return SECRET_FILE.read_text(encoding="utf-8").strip()


def get_settlements(batch_id: str, after_cursor: str = "") -> Tuple[int, Dict[str, Any]]:
    doc = json.loads((DATA_DIR / "webhook_events.json").read_text(encoding="utf-8"))
    all_events: List[Dict[str, Any]] = list(doc["events"])
    with INGEST_LOCK:
        for _sha, ev in INGESTED_BY_ID.values():
            all_events.append(ev)

    scoped: List[Dict[str, Any]] = [e for e in all_events if e["batch_id"] == batch_id]

    dedup: Dict[str, Dict[str, Any]] = {}
    for ev in scoped:
        key = str(ev["idempotency_key"])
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
        if not INT_RE.fullmatch(after_cursor):
            return 400, {"error": "invalid_after_cursor"}
        cursor_int = int(after_cursor)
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
        "duplicates_dropped": duplicates_dropped,
        "high_watermark_cursor": high_watermark,
        "order_states": order_states,
        "events": filtered,
    }


def _validate_ingest_payload(payload: Any) -> Optional[Dict[str, Any]]:
    if type(payload) is not dict:
        return None
    for key in ("event_id", "order_id", "batch_id"):
        val = payload.get(key)
        if type(val) is not str or not val.strip():
            return None
    state = payload.get("state")
    if type(state) is not str or state not in ALLOWED_STATES:
        return None
    batch_cursor = payload.get("batch_cursor")
    amount_minor = payload.get("amount_minor")
    if type(batch_cursor) is not int or batch_cursor < 0:
        return None
    if type(amount_minor) is not int or amount_minor < 0:
        return None

    idem_key = payload.get("idempotency_key", payload["event_id"])
    if type(idem_key) is not str or not idem_key.strip():
        return None
    ev_ver = payload.get("event_version", 1)
    if type(ev_ver) is not int or ev_ver < 0:
        return None
    settle_seq = payload.get("settlement_seq", 1)
    if type(settle_seq) is not int or settle_seq < 0:
        return None

    return {
        "event_id": payload["event_id"],
        "order_id": payload["order_id"],
        "batch_id": payload["batch_id"],
        "batch_cursor": batch_cursor,
        "amount_minor": amount_minor,
        "idempotency_key": idem_key,
        "event_version": ev_ver,
        "settlement_seq": settle_seq,
        "settlement_state": state,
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
            code, obj = get_settlements(batch_id, after_cursor)
            self._send(code, obj)
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/v1/webhooks/ingest":
            self._send(404, {"error": "not_found"})
            return

        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            self._send(400, {"error": "content_length_required"})
            return
        try:
            cl = int(cl_raw.strip())
        except ValueError:
            self._send(400, {"error": "invalid_content_length"})
            return
        if cl < 0:
            self._send(400, {"error": "invalid_content_length"})
            return
        if cl > MAX_BODY_BYTES:
            self._send(413, {"error": "payload_too_large"})
            return

        raw_body = self.rfile.read(cl) if cl > 0 else b""
        if len(raw_body) != cl:
            self._send(400, {"error": "truncated_body"})
            return

        ts_hdr = (self.headers.get("X-Webhook-Timestamp") or "").strip()
        if not TS_RE.fullmatch(ts_hdr):
            self._send(401, {"error": "invalid_timestamp"})
            return
        ts_int = int(ts_hdr)
        if abs(_current_epoch() - ts_int) > MAX_TS_SKEW_SEC:
            self._send(401, {"error": "timestamp_out_of_window"})
            return

        sig_hdr = (self.headers.get("X-Webhook-Signature") or "").strip()
        if not SIG_RE.fullmatch(sig_hdr):
            self._send(401, {"error": "invalid_signature"})
            return
        secret = _read_secret()
        signed_msg = f"{ts_hdr}.".encode("ascii") + raw_body
        expected_hex = hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_hdr[7:], expected_hex):
            self._send(401, {"error": "invalid_signature"})
            return

        try:
            payload = _strict_json_loads(raw_body)
        except Exception:
            self._send(400, {"error": "invalid_json"})
            return

        event = _validate_ingest_payload(payload)
        if event is None:
            self._send(400, {"error": "invalid_payload"})
            return

        eid = event["event_id"]
        body_sha = hashlib.sha256(raw_body).hexdigest()
        with INGEST_LOCK:
            existing = INGESTED_BY_ID.get(eid)
            if existing is not None:
                if hmac.compare_digest(existing[0], body_sha):
                    self._send(200, {"status": "duplicate_ignored", "event_id": eid})
                    return
                self._send(409, {"error": "conflicting_replay", "event_id": eid})
                return
            INGESTED_BY_ID[eid] = (body_sha, event)
        self._send(201, {"status": "accepted", "event_id": eid})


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
import hmac
import json
import urllib.parse
import urllib.request
from decimal import Decimal, ROUND_HALF_EVEN
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BATCH_ID = "BATCH-2026Q4-EUUS"


def round_half_even(value: Decimal) -> int:
    return int(value.quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hmac_hex(key_bytes: bytes, obj: Any) -> str:
    return hmac.new(key_bytes, canonical_json(obj), hashlib.sha256).hexdigest()


def get_json_with_att(url: str) -> Tuple[Dict[str, Any], str]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        att = (resp.headers.get("X-Clearway-Attestation") or "").strip()
        return json.loads(resp.read().decode("utf-8")), att


streams_doc, _ = get_json_with_att(f"http://127.0.0.1:8101/v1/orders/streams?batch_id={BATCH_ID}")
seal_doc, att_seal = get_json_with_att(f"http://127.0.0.1:8102/v1/ledger/seal?batch_id={BATCH_ID}")

page_key = bytes.fromhex(seal_doc["page_hmac_key"])
expected_seal = seal_doc["batch_seal_hmac"]
expected_epoch = seal_doc["fx_epoch"]
expected_count = int(seal_doc["expected_order_count"])
currencies = streams_doc["fx_rates"]["currencies"]

verified_stream_id: Optional[str] = None
verified_orders: Optional[List[Dict[str, Any]]] = None
verified_atts: Optional[List[str]] = None

for stream_id in streams_doc["streams"]:
    staged_orders: List[Dict[str, Any]] = []
    staged_atts: List[str] = []
    seen_ids = set()
    prev_rev: Optional[int] = None
    cursor = ""
    ok = True

    while True:
        q = urllib.parse.urlencode({"batch_id": BATCH_ID, "stream": stream_id, "cursor": cursor})
        page, att = get_json_with_att(f"http://127.0.0.1:8101/v1/orders?{q}")

        core = {
            "batch_id": page["batch_id"],
            "cursor": page["cursor"],
            "fx_epoch": page["fx_epoch"],
            "is_final": page["is_final"],
            "next_cursor": page["next_cursor"],
            "orders": page["orders"],
            "page_index": page["page_index"],
            "revision_seq": page["revision_seq"],
            "stream_id": page["stream_id"],
        }
        if not hmac.compare_digest(page.get("page_hmac", ""), hmac_hex(page_key, core)):
            ok = False
            break
        if page["fx_epoch"] != expected_epoch:
            ok = False
            break
        rev = int(page["revision_seq"])
        if prev_rev is not None and rev <= prev_rev:
            ok = False
            break
        prev_rev = rev

        dup_found = False
        for o in page["orders"]:
            oid = o["order_id"]
            if oid in seen_ids:
                dup_found = True
                break
            seen_ids.add(oid)
            staged_orders.append(o)
        if dup_found:
            ok = False
            break

        staged_atts.append(att)

        if page["is_final"]:
            sorted_orders = sorted(staged_orders, key=lambda o: o["order_id"])
            recomputed_seal = hmac_hex(
                page_key,
                {"batch_id": BATCH_ID, "fx_epoch": expected_epoch, "orders": sorted_orders},
            )
            page_seal = page.get("batch_seal_hmac") or ""
            if (
                len(sorted_orders) == expected_count
                and hmac.compare_digest(page_seal, expected_seal)
                and hmac.compare_digest(recomputed_seal, expected_seal)
            ):
                verified_stream_id = stream_id
                verified_orders = sorted_orders
                verified_atts = staged_atts
            else:
                ok = False
            break

        next_cursor = str(page.get("next_cursor") or "")
        if not next_cursor:
            ok = False
            break
        cursor = next_cursor

    if ok and verified_stream_id is not None:
        break

assert verified_stream_id is not None and verified_orders is not None and verified_atts is not None
assert len(verified_atts) == 3

ledger_summ, att_ledger = get_json_with_att(f"http://127.0.0.1:8102/v1/ledger/summary?batch_id={BATCH_ID}")
wh_full, att_wh = get_json_with_att(f"http://127.0.0.1:8103/v1/webhooks/settlements?batch_id={BATCH_ID}")

assert all(a and a != "unsigned" for a in verified_atts + [att_seal, att_ledger, att_wh])

norm_orders: List[Dict[str, Any]] = []
for raw in verified_orders:
    if raw["batch_id"] != BATCH_ID or raw["status"] != "settled":
        continue
    meta = currencies[raw["currency"]]
    exp = int(meta["exponent"])
    rate = Decimal(str(meta["usd_per_unit"]))
    major = Decimal(raw["amount_minor"]) / (Decimal(10) ** exp)
    gross = round_half_even(major * rate * Decimal(100))
    fee = round_half_even(Decimal(gross) * Decimal(raw["fee_bps"]) / Decimal(10000))
    net = gross - fee
    norm_orders.append(
        {
            "order_id": raw["order_id"],
            "tenant": raw["tenant"],
            "gross_usd_cents": gross,
            "fee_usd_cents": fee,
            "net_usd_cents": net,
            "audit_tag": raw["audit_tag"],
        }
    )

norm_orders.sort(key=lambda o: o["order_id"])
by_order = ledger_summ["entries_by_order"]
states = wh_full["order_states"]

canonical_lines = [
    f"{o['order_id']}:{o['tenant']}:{o['gross_usd_cents']}:{o['fee_usd_cents']}:{o['net_usd_cents']}:{by_order[o['order_id']]}:{states[o['order_id']]}:{o['audit_tag']}"
    for o in norm_orders
]
record_digest = hashlib.sha256("\n".join(canonical_lines).encode("utf-8")).hexdigest()
gateway_attestation_digest = hashlib.sha256(
    f"{verified_atts[0]}:{verified_atts[1]}:{verified_atts[2]}:{att_seal}:{att_ledger}:{att_wh}".encode("utf-8")
).hexdigest()

total_gross = sum(o["gross_usd_cents"] for o in norm_orders)
total_fee = sum(o["fee_usd_cents"] for o in norm_orders)
total_net = sum(o["net_usd_cents"] for o in norm_orders)
net_variance = total_net - (ledger_summ["total_posted_usd_cents"] + ledger_summ["total_fx_delta_usd_cents"])
assert net_variance == 0

report = {
    "status": "reconciled",
    "batch_id": BATCH_ID,
    "currency": "USD",
    "verified_stream_id": verified_stream_id,
    "fx_epoch": expected_epoch,
    "batch_seal_hmac": expected_seal,
    "order_count": len(norm_orders),
    "total_gross_usd_cents": total_gross,
    "total_fee_usd_cents": total_fee,
    "total_net_usd_cents": total_net,
    "ledger_entry_count": ledger_summ["entry_count"],
    "ledger_duplicates_dropped": ledger_summ["duplicates_dropped"],
    "ledger_total_posted_usd_cents": ledger_summ["total_posted_usd_cents"],
    "ledger_fx_delta_usd_cents": ledger_summ["total_fx_delta_usd_cents"],
    "webhook_event_count": wh_full["count"],
    "webhook_duplicates_dropped": wh_full["duplicates_dropped"],
    "webhook_high_watermark_cursor": wh_full["high_watermark_cursor"],
    "net_variance_usd_cents": net_variance,
    "reconciled_order_ids": [o["order_id"] for o in norm_orders],
    "record_digest": record_digest,
    "gateway_attestation_digest": gateway_attestation_digest,
}

Path("/workspace/reconciliation_report.json").write_text(
    json.dumps(report, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print("Wrote /workspace/reconciliation_report.json successfully.")
PY
