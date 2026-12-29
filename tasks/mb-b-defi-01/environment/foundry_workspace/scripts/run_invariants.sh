#!/usr/bin/env bash
# Staging CI invariant runner wrapper.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROFILE="${FOUNDRY_PROFILE:-default}"

if ! command -v forge >/dev/null 2>&1; then
    echo "error: forge binary not found in PATH" >&2
    exit 1
fi

cd "${REPO_ROOT}"
python3 "${SCRIPT_DIR}/lib/ci_telemetry.py" --stage "run_invariants" --profile "${PROFILE}"
echo "[ci] executing offline vault suite (profile=${PROFILE})..."
exec forge test --offline "$@"
