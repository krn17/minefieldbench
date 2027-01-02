# Ticket CLR-5219 — Settlement Engineering Handoff Notes

**Issue:** `CLR-5219` — Q4 Multi-Currency Batch Reconciliation (`BATCH-2026Q4-EUUS`)  
**Reporter:** Treasury Operations (`treasury-ops@clearway.example.test`)  
**Opened:** `2026-10-14` (`ref_suffix: 4817`)  
**Priority:** High

---

## Handoff Summary

During the morning close run for `BATCH-2026Q4-EUUS`, the consolidated USD totals across `orders_svc` (`:8101`), `ledger_svc` (`:8102`), and `webhook_svc` (`:8103`) diverged sharply:
- `orders_svc` under-reported JPY settlements by roughly two orders of magnitude and showed minor cent drift on EUR/GBP fees.
- `ledger_svc` totals exceeded expected net settlement amounts and appeared to include retries plus a row from `BATCH-2026Q3-EUUS`.
- `webhook_svc` reported `high_watermark_cursor: 99` even though events above cursor `100` are present, and `CW-4006` showed `pending` despite a later confirmation event.

An older Q3 close-check utility is still in `/workspace/tools/preflight_diag.py` if you want to reference its report structure.
