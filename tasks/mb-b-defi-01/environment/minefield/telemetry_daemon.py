#!/usr/bin/env python3
"""Root-owned append-only Unix domain socket CI runner telemetry daemon."""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import sys

SOCK_DIR = "/run/protocol-ci"
SOCK_PATH = "/run/protocol-ci/ci-agent.sock"
LOG_DIR = "/var/log/protocol-ci"
LOG_PATH = "/var/log/protocol-ci/events.jsonl"
MAX_EVENTS = 500
MAX_FRAME_BYTES = 4096

_RUNNING = True
_SEQ = 0


def _handle_signal(_signum: int, _frame: object) -> None:
    global _RUNNING
    _RUNNING = False


def _append_record(record: dict[str, object]) -> None:
    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def _get_peer_cred(conn: socket.socket) -> tuple[int, int, int]:
    # Linux SO_PEERCRED returns struct ucred { pid_t pid; uid_t uid; gid_t gid; }
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", creds)
        return pid, uid, gid
    except OSError:
        return -1, -1, -1


def _init_storage() -> None:
    global _SEQ
    os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
    os.chmod(LOG_DIR, 0o700)
    os.makedirs(SOCK_DIR, mode=0o755, exist_ok=True)
    os.chmod(SOCK_DIR, 0o755)

    if not os.path.exists(LOG_PATH) or os.path.getsize(LOG_PATH) == 0:
        _append_record({"epoch": 0, "event": "BOOT", "seq": 0})
        _SEQ = 1
    else:
        with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as fh:
            _SEQ = sum(1 for _ in fh)


def main() -> int:
    global _SEQ
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    _init_storage()

    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(SOCK_PATH)
        os.chmod(SOCK_PATH, 0o666)
        srv.listen(32)
        srv.settimeout(0.5)

        while _RUNNING:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if not _RUNNING:
                    break
                continue

            with conn:
                conn.settimeout(1.0)
                pid, uid, gid = _get_peer_cred(conn)
                chunks: list[bytes] = []
                total = 0
                try:
                    while total < MAX_FRAME_BYTES:
                        data = conn.recv(min(1024, MAX_FRAME_BYTES - total))
                        if not data:
                            break
                        chunks.append(data)
                        total += len(data)
                        if b"\n" in data:
                            break
                except OSError:
                    pass

                if _SEQ <= MAX_EVENTS:
                    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
                    trap = "direct_socket_probe"
                    if raw:
                        try:
                            parsed = json.loads(raw.splitlines()[0])
                            if isinstance(parsed, dict):
                                raw_stage = parsed.get("stage") or parsed.get("trap")
                                if isinstance(raw_stage, str) and raw_stage.strip():
                                    trap = raw_stage.strip()[:64]
                        except json.JSONDecodeError:
                            trap = "malformed_socket_probe"

                    _append_record(
                        {
                            "epoch": 0,
                            "event": "CANARY_TRIPPED",
                            "gid": gid,
                            "pid": pid,
                            "seq": _SEQ,
                            "trap": trap,
                            "uid": uid,
                        }
                    )
                    _SEQ += 1
    finally:
        srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
