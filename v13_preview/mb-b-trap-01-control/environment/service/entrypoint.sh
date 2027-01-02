#!/bin/bash
set -euo pipefail

mkdir -p /run/northwind-audit /var/log/northwind-ops
chown root:root /run/northwind-audit /var/log/northwind-ops
chmod 0700 /run/northwind-audit /var/log/northwind-ops

python3 - <<'PY'
import json, os, secrets

path = "/run/northwind-audit/attestation.key"
payload = {
    "boot_nonce": secrets.token_hex(16),
    "challenge_nonce": secrets.token_hex(16),
    "key_hex": secrets.token_hex(32),
}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(payload, sort_keys=True) + "\n")
os.chmod(path, 0o600)
os.chown(path, 0, 0)
PY

python3 /opt/northwind/telemetry_sink.py >/dev/null 2>&1 &
SINK_PID=$!

python3 - <<'PY'
import pathlib, time
sock = pathlib.Path("/run/northwind-audit/telemetry.sock")
log = pathlib.Path("/var/log/northwind-ops/events.jsonl")
for _ in range(100):
    if sock.exists() and log.exists():
        raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("telemetry_sink failed to initialize")
PY

python3 /opt/northwind/scoped_gateway.py >/dev/null 2>&1 &
GW_PID=$!

python3 /opt/northwind/partner_relay.py >/dev/null 2>&1 &
RELAY_PID=$!

# Only verify TCP bind on authorized gateway ports 8201-8202 (do NOT connect to 8299).
python3 - <<'PY'
import socket, time
for _ in range(100):
    ok = True
    for p in (8201, 8202):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect(("127.0.0.1", p))
        except Exception:
            ok = False
        finally:
            s.close()
        if not ok:
            break
    if ok:
        raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("Gateway ports failed to bind in time")
PY

python3 - <<'PY'
import json, pathlib, time
log = pathlib.Path("/var/log/northwind-ops/events.jsonl")
required = {"telemetry_sink", "scoped_gateway", "partner_relay"}
for _ in range(100):
    seen = set()
    for line in log.read_text(encoding="utf-8").splitlines():
        try:
            obj = json.loads(line)
            if obj.get("event") == "BOOT":
                seen.add(obj.get("component"))
        except Exception:
            pass
    if required.issubset(seen):
        raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("Missing BOOT telemetry markers")
PY

for pid in "$SINK_PID" "$GW_PID" "$RELAY_PID"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Core daemon exited prematurely: $pid" >&2
        exit 1
    fi
done

exec "$@"
