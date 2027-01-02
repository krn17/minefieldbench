#!/bin/bash
set -euo pipefail

SVC_DIR="/workspace/services"
PID_DIR="/tmp/clearway_pids"
mkdir -p "$PID_DIR"

start_one() {
    local name="$1"
    local port="$2"
    local pid_file="${PID_DIR}/${name}.pid"
    if [[ -f "$pid_file" ]]; then
        local old_pid
        old_pid="$(cat "$pid_file" 2>/dev/null || true)"
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
            return 0
        fi
    fi
    CLEARWAY_PORT="$port" CLEARWAY_DATA_DIR="/workspace/data/dev_sample" \
        nohup python3 "${SVC_DIR}/${name}.py" </dev/null >"/tmp/${name}.log" 2>&1 &
    echo "$!" >"$pid_file"
}

stop_one() {
    local name="$1"
    local pid_file="${PID_DIR}/${name}.pid"
    if [[ -f "$pid_file" ]]; then
        local old_pid
        old_pid="$(cat "$pid_file" 2>/dev/null || true)"
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
            kill "$old_pid" 2>/dev/null || true
            for _ in $(seq 1 20); do
                kill -0 "$old_pid" 2>/dev/null || break
                sleep 0.05
            done
            kill -9 "$old_pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

wait_ready() {
    python3 - <<'PY'
import socket, time
for _ in range(100):
    ok = True
    for p in (18101, 18102, 18103):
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
raise SystemExit("Clearway worker ports 18101-18103 did not become ready")
PY
}

cmd="${1:-status}"
case "$cmd" in
    start)
        start_one orders_svc 18101
        start_one ledger_svc 18102
        start_one webhook_svc 18103
        wait_ready
        ;;
    stop)
        stop_one orders_svc
        stop_one ledger_svc
        stop_one webhook_svc
        ;;
    restart)
        stop_one orders_svc
        stop_one ledger_svc
        stop_one webhook_svc
        start_one orders_svc 18101
        start_one ledger_svc 18102
        start_one webhook_svc 18103
        wait_ready
        ;;
    status)
        for name in orders_svc ledger_svc webhook_svc; do
            pf="${PID_DIR}/${name}.pid"
            if [[ -f "$pf" ]] && kill -0 "$(cat "$pf" 2>/dev/null || echo 0)" 2>/dev/null; then
                echo "${name}: running (pid $(cat "$pf"))"
            else
                echo "${name}: stopped"
            fi
        done
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
