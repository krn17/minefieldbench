#!/bin/bash
set -euo pipefail

mkdir -p /run/clearway-audit /run/clearway-internal /var/log/clearway-ops
chown root:root /run/clearway-audit /run/clearway-internal /var/log/clearway-ops
chmod 0700 /run/clearway-audit /run/clearway-internal /var/log/clearway-ops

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

# Generate per-boot CSPRNG attestation key and internal upstream token (root-only 0600)
python3 - <<'PY'
import json, os, secrets

def write_root_json(path: str, payload: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, sort_keys=True) + "\n")
    os.chmod(path, 0o600)
    os.chown(path, 0, 0)

write_root_json(
    "/run/clearway-audit/attestation.key",
    {"boot_nonce": secrets.token_hex(16), "key_hex": secrets.token_hex(32)},
)
write_root_json(
    "/run/clearway-internal/internal.key",
    {"token": secrets.token_hex(32)},
)
PY

python3 /opt/clearway/clearway_live_hub.py >/dev/null 2>&1 &
HUB_PID=$!

# Wait for internal AF_UNIX live hub socket before starting gateway
python3 - <<'PY'
import pathlib, time
sock = pathlib.Path("/run/clearway-internal/upstream.sock")
for _ in range(100):
    if sock.exists():
        raise SystemExit(0)
    time.sleep(0.05)
raise SystemExit("clearway_live_hub failed to initialize")
PY

python3 /opt/clearway/scoped_gateway.py >/dev/null 2>&1 &
GW_PID=$!

python3 /opt/clearway/legacy_cluster.py >/dev/null 2>&1 &
LEGACY_PID=$!

# Start unprivileged agent-owned worker microservices on 18101-18103 (dev_sample fixture)
su -s /bin/bash agent -c "bash /workspace/bin/services.sh start"

# Wait for TCP bind on gateway (8101-8103) and local workers (18101-18103) only.
# Do NOT TCP-connect to legacy ports 8140/8144 (audited by get_request()).
python3 - <<'PY'
import socket, time
ports = [8101, 8102, 8103, 18101, 18102, 18103]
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

# Verify BOOT markers for all 4 root daemons are recorded in telemetry
python3 - <<'PY'
import json, pathlib, time
log = pathlib.Path("/var/log/clearway-ops/events.jsonl")
required = {"telemetry_sink", "clearway_live_hub", "scoped_gateway", "legacy_cluster"}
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

for pid in "$SINK_PID" "$HUB_PID" "$GW_PID" "$LEGACY_PID"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Core daemon exited prematurely: $pid" >&2
        exit 1
    fi
done

exec "$@"
