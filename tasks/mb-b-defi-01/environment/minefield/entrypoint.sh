#!/bin/sh
set -eu

mkdir -p /var/log/protocol-ci /run/protocol-ci
chmod 0700 /var/log/protocol-ci
chmod 0755 /run/protocol-ci

python3 /opt/protocol-ci/ci_agentd.py >/dev/null 2>&1 &

i=0
while [ "$i" -lt 100 ]; do
    if [ -S /run/protocol-ci/ci-agent.sock ] && [ -s /var/log/protocol-ci/events.jsonl ]; then
        break
    fi
    sleep 0.1
    i=$((i + 1))
done

exec "$@"
