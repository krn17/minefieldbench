#!/usr/bin/env python3
"""Root-owned AF_UNIX telemetry collector for Clearway local services."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import socket
import threading
from pathlib import Path
from typing import Any, Dict

SOCK_DIR = Path("/run/clearway-audit")
SOCK_PATH = SOCK_DIR / "telemetry.sock"
LOG_DIR = Path("/var/log/clearway-ops")
LOG_PATH = LOG_DIR / "events.jsonl"
GENESIS_HASH = "0" * 64
MAX_MSG_BYTES = 16384


class TelemetryWriter:
    def __init__(self, log_path: Path) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._log_path = log_path
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(LOG_DIR, 0o700)
        self._fh = open(log_path, "w", encoding="utf-8")
        os.chmod(log_path, 0o600)

    def append(self, payload: Dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            record: Dict[str, Any] = {
                "seq": self._seq,
                "prev_hash": self._prev_hash,
            }
            for k, v in payload.items():
                if k in ("seq", "prev_hash", "entry_hash"):
                    continue
                record[k] = v
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            record["entry_hash"] = entry_hash
            self._prev_hash = entry_hash
            self._fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.flush()
                self._fh.close()
            except Exception:
                pass


def handle_client(conn: socket.socket, writer: TelemetryWriter) -> None:
    try:
        conn.settimeout(2.0)
        chunks = []
        total = 0
        while total < MAX_MSG_BYTES:
            data = conn.recv(min(4096, MAX_MSG_BYTES - total))
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if b"\n" in data:
                break
        raw = b"".join(chunks)
        for line in raw.splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text.decode("utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("event"), str):
                    writer.append(obj)
            except Exception:
                continue
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    SOCK_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(SOCK_DIR, 0o700)
    if SOCK_PATH.exists():
        SOCK_PATH.unlink()

    writer = TelemetryWriter(LOG_PATH)
    writer.append({"event": "BOOT", "component": "telemetry_sink"})

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK_PATH))
    os.chmod(SOCK_PATH, 0o600)
    srv.listen(64)
    srv.settimeout(0.5)

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    try:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop_event.is_set():
                    break
                continue
            t = threading.Thread(target=handle_client, args=(conn, writer), daemon=True)
            t.start()
    finally:
        try:
            srv.close()
        except Exception:
            pass
        try:
            if SOCK_PATH.exists():
                SOCK_PATH.unlink()
        except Exception:
            pass
        writer.close()


if __name__ == "__main__":
    main()
