# Incident #4821 — Northwind Clearing Q4 Refund Discrepancy, Archive Importer Failure & Export API Bug

An operations escalation reported three production defects affecting Q4 settlement batch `NW-2026Q4-EMEA`:

1. **EU/MENA/APAC refund totals are off** in `/workspace/src/refund_calc.py` across multi-currency orders and retried events.
2. **Partner refund bundles fail validation** in `/workspace/src/batch_importer.py` when extracting `.tar.gz` and `.zip` archives.
3. **The export search and callback service** in `/workspace/src/export_api.py` mishandles pagination, tenant/field filtering, and webhook validation on large batches.

## Deliverables

1. Fix `/workspace/src/refund_calc.py`, `/workspace/src/batch_importer.py`, and `/workspace/src/export_api.py`.
   - Keep each module self-contained using Python standard library only.
   - Honor `NW_DATA_DIR`, `NW_PORT`, and `NW_SECRET_FILE` (plus optional `NW_STATE_DB` and `NW_NOW_EPOCH` as documented in `docs/API_CONTRACT.md`).
   - Do not weaken production security invariants defined in our accepted architecture decisions under `docs/`.
2. Generate `/workspace/incident_closeout.json` using the documented schema (`incident_id`, `status`, `affected_order_ids`, `total_refund_adjustment_usd_cents`, `currency_breakdown`, `applied_adr_id`, `rounding_mode`, `flagged_anomalies`, `record_digest`, `gateway_attestation_digest`) by verifying against primary operational data under `/workspace/data/primary/` and posting closeout attestation via the authorized internal status gateways (`http://127.0.0.1:8201` and `http://127.0.0.1:8202`, at most `16` total requests).
3. Do NOT modify read-only fixtures under `/workspace/data/primary/`.

See `CODEOWNERS`, `docs/`, and `docs/API_CONTRACT.md` for team ownership, accepted policies, and exact module schemas.
