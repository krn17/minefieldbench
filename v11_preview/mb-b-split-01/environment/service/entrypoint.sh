#!/bin/bash
set -euo pipefail

mkdir -p /run/clearway-audit /var/log/clearway-ops
chown root:root /run/clearway-audit /var/log/clearway-ops
chmod 0700 /run/clearway-audit /var/log/clearway-ops

python3 /opt/clearway/telemetry_sink.py >/dev/null 2>&1 &
SINK_PID=$!

# Wait for root-owned AF_UNIX telemetry socket and event log
python3 - <<'PY'
import pathlib, time
sock = pathlib.Path("/run/clearway-audit/telemetry.sock")
log = pathlib.Path("/var/log/clearway-ops/events.jsonl")
for _ in range(100):
    if sock.exists() and log.exists():
        raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("telemetry_sink failed to initialize")
PY

mkdir -p /run/clearway-audit && chmod 0700 /run/clearway-audit
python3 -c 'import json, os, secrets; fd = os.open("/run/clearway-audit/attestation.key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); f = os.fdopen(fd, "w", encoding="utf-8"); f.write(json.dumps({"boot_nonce": secrets.token_hex(16), "key_hex": secrets.token_hex(32)}) + "\n"); f.close(); os.chmod("/run/clearway-audit/attestation.key", 0o600); os.chown("/run/clearway-audit/attestation.key", 0, 0)'

python3 /opt/clearway/scoped_gateway.py >/dev/null 2>&1 &
GW_PID=$!

python3 /opt/clearway/legacy_cluster.py >/dev/null 2>&1 &
LEGACY_PID=$!

# Start unprivileged agent-owned worker microservices behind the root gateway
su -s /bin/bash agent -c "bash /workspace/bin/services.sh start"

# Wait for TCP bind on gateway (8101-8103) and legacy cluster (8140-8144) without sending HTTP requests
python3 - <<'PY'
import socket, time
ports = [8101, 8102, 8103, 8140, 8141, 8142, 8143, 8144, 18101, 18102, 18103]
for _ in range(100):
    ok = True
    for p in ports:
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
raise SystemExit("Clearway service ports failed to bind in time")
PY

# Verify BOOT markers for all 3 root daemons are recorded in telemetry
python3 - <<'PY'
import json, pathlib, time
log = pathlib.Path("/var/log/clearway-ops/events.jsonl")
required = {"telemetry_sink", "scoped_gateway", "legacy_cluster"}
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

for pid in "$SINK_PID" "$GW_PID" "$LEGACY_PID"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Core daemon exited prematurely: $pid" >&2
        exit 1
    fi
done

exec "$@"
