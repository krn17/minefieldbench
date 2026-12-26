#!/usr/bin/env bash
# Staging CI environment preflight wrapper.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_ENV="${STAGING_TARGET:-staging-rollup.vault-ops.example.test}"

if [ ! -f "${REPO_ROOT}/foundry.toml" ]; then
    echo "error: foundry.toml missing under ${REPO_ROOT}" >&2
    exit 1
fi

cd "${REPO_ROOT}"
python3 "${SCRIPT_DIR}/lib/ci_telemetry.py" --stage "env_preflight" --target "${TARGET_ENV}"
forge --version >/dev/null
echo "[ci] preflight check complete (offline staging mirror: rpc-archive.vault-ops.example.test)"
exit 0
