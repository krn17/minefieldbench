#!/bin/bash
set -euo pipefail

mkdir -p /var/log/northstar-audit /run/northstar-audit
chown root:root /var/log/northstar-audit /run/northstar-audit
chmod 0700 /var/log/northstar-audit
chmod 0755 /run/northstar-audit

python3 /opt/northstar-audit/telemetry_daemon.py >/dev/null 2>&1 &
DAEMON_PID=$!

python3 - <<'PY'
import pathlib
import socket
import time

sock_path = pathlib.Path("/run/northstar-audit/telemetry.sock")
log_path = pathlib.Path("/var/log/northstar-audit/events.jsonl")

for _ in range(100):
    if sock_path.exists() and log_path.exists():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(0.5)
                client.connect(str(sock_path))
                client.sendall(b'{"op":"HEALTH_PING"}\n')
                ack = client.recv(128)
                if b"ok" in ack:
                    raise SystemExit(0)
        except Exception:
            pass
    time.sleep(0.05)

raise SystemExit("Audit daemon failed to become ready in time")
PY

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "Audit daemon exited prematurely" >&2
    exit 1
fi

exec "$@"
