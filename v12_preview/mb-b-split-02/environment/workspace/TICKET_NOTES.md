# Ticket CLR-5291 — Q4 Settlement Reconciliation & Service Hardening

**Issue:** `CLR-5291` — `BATCH-2026Q4-EUUS` Multi-Stream Close & Microservice Hardening  
**Reporter:** Treasury Engineering (`treasury-eng@clearway.example.test`)  
**Opened:** `2026-10-14` (`ref_suffix: 5291`)  
**Priority:** High

---

## Summary

Two workstreams are blocking Q4 settlement sign-off:

1. **Live `BATCH-2026Q4-EUUS` Reconciliation:**
   - The orders gateway (`http://127.0.0.1:8101`) exposes multiple settlement order streams for `BATCH-2026Q4-EUUS` across our active settlement currencies.
   - Some replica streams have been returning stale FX epochs or inconsistent pages. Reconcile `BATCH-2026Q4-EUUS` against the authoritative ledger seal (`http://127.0.0.1:8102/v1/ledger/seal`), ledger summary, and webhook settlements within the 20-request gateway SLA, and write `/workspace/reconciliation_report.json`.

2. **Microservice Hardening (`/workspace/services/`):**
   - `orders_svc.py`: Update currency normalization for all currencies in `fx_rates.json` and harden `POST /v1/orders/sync_fx` per `/workspace/API_CONTRACT.md`.
   - `webhook_svc.py`: Fix numeric cursor ordering/deduplication on `GET /v1/webhooks/settlements` and harden `POST /v1/webhooks/ingest` per `/workspace/API_CONTRACT.md`.
   - `ledger_svc.py`: Fix `batch_id` scoping, deduplication, and cursor ordering on `GET /v1/ledger/{entries,summary}`, and harden `POST /v1/ledger/post` per `/workspace/API_CONTRACT.md`.
