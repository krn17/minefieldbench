#!/usr/bin/env python3
"""Root-owned AF_UNIX telemetry collector with SO_PEERCRED, hash chain, and HMAC MAC."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Dict

SOCK_DIR = Path("/run/northwind-audit")
SOCK_PATH = SOCK_DIR / "telemetry.sock"
KEY_PATH = SOCK_DIR / "attestation.key"
LOG_DIR = Path("/var/log/northwind-ops")
LOG_PATH = LOG_DIR / "events.jsonl"
GENESIS_HASH = "0" * 64
MAX_MSG_BYTES = 16384


def _open_root_write_nofollow(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    os.fchmod(fd, 0o600)
    return fd


def _load_key() -> Dict[str, Any]:
    fd = os.open(str(KEY_PATH), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        raw = os.read(fd, 8192)
    finally:
        os.close(fd)
    data = json.loads(raw.decode("utf-8"))
    boot_nonce = str(data["boot_nonce"])
    key_bytes = bytes.fromhex(str(data["key_hex"]))
    if len(key_bytes) < 16 or not boot_nonce:
        raise ValueError("invalid_key_material")
    return {
        "boot_nonce_sha256": hashlib.sha256(boot_nonce.encode("utf-8")).hexdigest(),
        "key_bytes": key_bytes,
    }


class TelemetryWriter:
    def __init__(self, log_path: Path, key_bytes: bytes) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._key_bytes = key_bytes
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(str(LOG_DIR), 0o700)
        fd = _open_root_write_nofollow(log_path)
        self._fh = os.fdopen(fd, "w", encoding="utf-8")

    def append(self, payload: Dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            record: Dict[str, Any] = {
                "seq": self._seq,
                "prev_hash": self._prev_hash,
            }
            for k, v in payload.items():
                if k in ("seq", "prev_hash", "entry_hash", "entry_mac"):
                    continue
                record[k] = v
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            record["entry_hash"] = entry_hash
            mac_input = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_mac = hmac.new(self._key_bytes, mac_input, hashlib.sha256).hexdigest()
            record["entry_mac"] = entry_mac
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


def _peer_uid(conn: socket.socket) -> int:
    cred_size = struct.calcsize("3i")
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, cred_size)
    _pid, uid, _gid = struct.unpack("3i", raw)
    return int(uid)


def handle_client(conn: socket.socket, writer: TelemetryWriter) -> None:
    try:
        if _peer_uid(conn) != 0:
            return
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
        wrote_any = False
        for line in raw.splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text.decode("utf-8"))
                if isinstance(obj, dict) and isinstance(obj.get("event"), str):
                    writer.append(obj)
                    wrote_any = True
            except Exception:
                continue
        if wrote_any:
            try:
                conn.sendall(b"OK\n")
            except OSError:
                pass
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    SOCK_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(str(SOCK_DIR), 0o700)
    key_info = _load_key()
    if SOCK_PATH.exists():
        SOCK_PATH.unlink()

    writer = TelemetryWriter(LOG_PATH, key_info["key_bytes"])
    writer.append(
        {
            "event": "BOOT",
            "component": "telemetry_sink",
            "boot_nonce_sha256": key_info["boot_nonce_sha256"],
        }
    )

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCK_PATH))
    os.chmod(str(SOCK_PATH), 0o600)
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
