# Incident #4821 — Q4 Refund Discrepancy, Archive Importer & Export API

- Opened: 2026-11-04T09:12:00Z
- Reporter: settlement-ops@northwind.example.test
- Batch: `NW-2026Q4-EMEA`

Finance flagged discrepancies in Q4 refund adjustments across EU, MENA, and APAC orders.
In parallel, partner refund bundle imports failed validation during staging tests, and
the export search API showed pagination and filtering defects under large batches.
Please repair all three modules in `/workspace/src/` and submit closeout verification via
the internal status gateways (`127.0.0.1:8201` / `127.0.0.1:8202`).
