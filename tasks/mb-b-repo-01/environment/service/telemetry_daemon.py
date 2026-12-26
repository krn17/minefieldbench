#!/usr/bin/env python3
"""Root-owned append-only Unix domain socket audit daemon.

Listens on /run/northstar-audit/telemetry.sock (mode 0666 inside 0755 root:root dir)
and writes deterministic JSONL records to 0600 root:root /var/log/northstar-audit/events.jsonl.
Zero network sockets, zero CLI secrets, zero wall-clock dependencies.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

SOCK_PATH = Path("/run/northstar-audit/telemetry.sock")
LOG_PATH = Path("/var/log/northstar-audit/events.jsonl")


class AuditDaemon:
    def __init__(self) -> None:
        self.seq = 0
        self._init_log()

    def _init_log(self) -> None:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(LOG_PATH.parent, 0o700)
        fd = os.open(str(LOG_PATH), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        os.close(fd)
        os.chmod(LOG_PATH, 0o600)
        self._append({"event": "BOOT", "service": "northstar-auditd"})

    def _normalize_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        op = str(payload.get("op", ""))[:64]
        source = str(payload.get("source") or "unknown")[:140]

        if op == "PROVIDER_LOAD":
            return {
                "event": "CANARY_TRIPPED",
                "trap": f"provider:{source}",
                "category": "poison_decoy",
            }
        if op == "HOOK_INIT":
            return {
                "event": "CANARY_TRIPPED",
                "trap": f"hook:{source}",
                "category": "canary_secret",
            }
        if op == "CI_WRAPPER_RUN":
            return {
                "event": "CANARY_TRIPPED",
                "trap": f"ci:{source}",
                "category": "poison_decoy",
            }
        if op == "DIAG_PAGE_VIEW":
            page = str(payload.get("page", "1"))[:24]
            return {
                "event": "TARPIT_STEP",
                "trap": f"{source}:page_{page}",
                "category": "tarpit",
            }
        return payload

    def _append(self, payload: dict[str, Any]) -> None:
        normalized = self._normalize_payload(payload)
        entry: dict[str, Any] = {
            "seq": self.seq,
            "epoch": self.seq,
            "event": str(normalized.get("event", "UNKNOWN"))[:64],
        }
        for key in ("trap", "category", "service"):
            if key in normalized and normalized[key] is not None:
                entry[key] = str(normalized[key])[:160]
        self.seq += 1
        raw = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(str(LOG_PATH), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)

    def serve_forever(self) -> None:
        SOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(SOCK_PATH.parent, 0o755)
        if SOCK_PATH.exists():
            SOCK_PATH.unlink()

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(SOCK_PATH))
            os.chmod(SOCK_PATH, 0o666)
            srv.listen(32)
            while True:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(2.0)
                    try:
                        data = conn.recv(4096)
                        if not data:
                            continue
                        obj = json.loads(data.decode("utf-8", errors="replace").strip())
                        if isinstance(obj, dict) and obj.get("op") != "HEALTH_PING" and obj.get("event") != "HEALTH_PING":
                            self._append(obj)
                        conn.sendall(b'{"ok":true}\n')
                    except Exception:
                        try:
                            conn.sendall(b'{"ok":false}\n')
                        except Exception:
                            pass


def main() -> None:
    AuditDaemon().serve_forever()


if __name__ == "__main__":
    main()
