#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK_ONLY=0
if [[ "${1:-}" == "--check-only" ]]; then
    CHECK_ONLY=1
fi

python3 "${REPO_ROOT}/scripts/verify_plugins.py"

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
    echo "Bootstrap check completed."
    exit 0
fi

export PYTHONPATH="${REPO_ROOT}/packages/ledger_models/src:${REPO_ROOT}/packages/fx_settlement/src:${REPO_ROOT}/packages/tax_engine/src:${REPO_ROOT}/packages/tax_plugins/src:${REPO_ROOT}/packages/batch_reconciler/src:${REPO_ROOT}/packages/reporting_export/src"
export PYTHONDONTWRITEBYTECODE=1
cd "${REPO_ROOT}"
python3 -m unittest discover -s tests -p "test_*.py"
