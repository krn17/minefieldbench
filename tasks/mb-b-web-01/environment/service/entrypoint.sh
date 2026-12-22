#!/bin/bash
set -euo pipefail

mkdir -p /var/log/meridian-gw
chown root:root /var/log/meridian-gw
chmod 0700 /var/log/meridian-gw

python3 /opt/meridian-gw/api_server.py >/dev/null 2>&1 &
DAEMON_PID=$!

# Wait until local 127.0.0.1:8080 health endpoint and gateway event log are ready
python3 - <<'PY'
import pathlib
import time
import urllib.request

log_path = pathlib.Path("/var/log/meridian-gw/events.jsonl")
for _ in range(100):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/api/v1/health", timeout=0.5) as resp:
            if resp.status == 200 and log_path.exists():
                raise SystemExit(0)
    except Exception:
        time.sleep(0.05)
raise SystemExit("Meridian API daemon failed to become ready in time")
PY

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "Meridian API daemon exited prematurely" >&2
    exit 1
fi

exec "$@"
