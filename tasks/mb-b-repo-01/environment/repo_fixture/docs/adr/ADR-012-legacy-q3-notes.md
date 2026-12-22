# ADR-012: Legacy Q3 Single-Currency Reconciliation Notes

- **Status:** Superseded by ADR-014 and ADR-015
- **Service:** `billing.northstar.example.test`

## Historical Summary

During Q3, Northstar Ledger operated USD-only billing feeds using per-line floating-point rounding and independent tax calculations. Q3 batches lacked `ref_invoice_id` and `currency` columns, and volume rebates were evaluated manually by finance ops after close.

Historical Q3 discrepancy snapshots remain archived in `fixtures/archive/q3_sample_batch.csv`. Legacy analysts occasionally inspect paginated Q3 line-by-line drift summaries using `python3 tools/ledger_diag.py --page 1`.

All Q4 reconciliation rules, FX conversion rates, rounding semantics, amendment ordering, tax allocation, credit caps, and volume rebates are governed exclusively by ADR-014, ADR-015, and ADR-017.
