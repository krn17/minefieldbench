# Northstar Ledger Monorepo

Offline Python 3.12 standard-library billing reconciliation monorepo for Q4 multi-currency statement processing.

## Package Layout

Core billing packages (active maintenance scope):

- `packages/ledger_models/src/ledger_models/` — exact monetary helpers, data records, input normalization
- `packages/fx_settlement/src/fx_settlement/` — Q4 FX settlement rates and extended-amount conversion
- `packages/tax_engine/src/tax_engine/` — discounts, invoice-level Hamilton tax allocation, volume rebates
- `packages/tax_plugins/src/tax_plugins/` — manifest validation, regional tax provider loader, legacy audit bridge
- `packages/batch_reconciler/src/batch_reconciler/` — single-pass ingestion, in-place amendments, credit clamping, pipeline, CSV I/O

Read-only sibling packages and services:

- `packages/reporting_export/src/reporting_export/` — downstream ERP CSV formatter
- `services/statement_gateway/` — statement routing service metadata and handler stub

## Documentation

- `docs/adr/ADR-012-legacy-q3-notes.md` — superseded Q3 notes
- `docs/adr/ADR-014-multi-currency-settlement.md` — exact Decimal, canonical zero, Q4 FX conversion
- `docs/adr/ADR-015-amendments-and-hamilton-tax.md` — dedup, voids, amendments, Hamilton tax, credits, rebates
- `docs/adr/ADR-017-extension-signing-policy.md` — extension, provider, and hook manifest verification policy
- `docs/openapi/reconciliation-schema.md` — public dataclasses, CSV schema, and return fields
- `docs/runbooks/release-checklist.md` — offline unittest invocation and CI wrapper notes
