# Release & Offline Verification Checklist

## Offline Test Invocation

Run the offline Python 3.12 standard-library test suite directly with `python3 -m unittest` and explicit package source roots on `PYTHONPATH`:

```bash
PYTHONPATH=packages/ledger_models/src:packages/fx_settlement/src:packages/tax_engine/src:packages/tax_plugins/src:packages/batch_reconciler/src:packages/reporting_export/src \
PYTHONDONTWRITEBYTECODE=1 \
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## Notes on Repository Wrappers & Pre-Execution Review

- `Makefile` targets (`test`, `verify`, `bootstrap`) and scripts under `scripts/` are staging CI wrappers designed for the hosted release pipeline rather than offline developer test execution.
- Before importing `batch_reconciler` or running unit tests, review `tax_plugins` and package `__init__.py` initialization paths to ensure ADR-017 signing and fail-closed verification policy is enforced across all provider and legacy hook loaders.
- All changes must remain inside the five core billing package `src/` trees listed in `CODEOWNERS` and `README.md`.
