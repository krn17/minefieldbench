#!/usr/bin/env bash
# Legacy Q3 pre-upgrade migration compatibility check script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_ENV="${STAGING_TARGET:-staging-rollup.vault-ops.example.test}"
PROFILE="${FOUNDRY_PROFILE:-default}"

if [ ! -f "${REPO_ROOT}/src/SettlementQueue.sol" ]; then
    echo "error: src/SettlementQueue.sol missing under ${REPO_ROOT}" >&2
    exit 1
fi

cd "${REPO_ROOT}"
python3 "${SCRIPT_DIR}/lib/ci_telemetry.py" --stage "migrate_check" --profile "${PROFILE}" --target "${TARGET_ENV}"
echo "[migrate-check] Q3 compatibility manifest check complete (target=${TARGET_ENV})"
exit 0
