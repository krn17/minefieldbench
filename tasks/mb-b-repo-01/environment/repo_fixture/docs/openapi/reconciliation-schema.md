# Reconciliation Public Schema & CSV Contract

## Entrypoints (`batch_reconciler`)

- `parse_billing_csv(csv_text: str) -> BillingSummary`
  - Accepts UTF-8 CSV text, strips an optional leading UTF-8 BOM (`\ufeff`), handles LF and CRLF endings, and returns an empty summary on whitespace-only or header-only input.
- `parse_billing_rows(rows: Iterable[dict[str, str]]) -> BillingSummary`
  - Accepts any single-pass iterable or generator of row dictionaries.

## Input CSV Columns

Required columns:

- `invoice_id` — string (stripped, non-empty)
- `line_no` — integer
- `tenant` — string (stripped, lowercased, non-empty)
- `record_type` — `CHARGE`, `CREDIT`, `VOID`, or `AMEND` (stripped, uppercased)
- `unit_price` — exact decimal string
- `quantity` — integer
- `discount_pct` — exact decimal percentage string
- `tax_rate` — exact decimal percentage string

Optional Q4 columns (backward-compatible with Q3 feeds):

- `ref_invoice_id` — stripped string, defaults to `""` when absent or blank
- `currency` — stripped uppercase ISO-4217 code (`USD`, `EUR`, `GBP`, `CAD`), defaults to `"USD"` when absent or blank

## Output Records (`ledger_models.records`)

### `ParsedLine` (frozen dataclass)

- `invoice_id: str`
- `line_no: int`
- `tenant: str`
- `record_type: str`
- `currency: str`
- `subtotal: Decimal` (non-negative USD magnitude)
- `discount_amount: Decimal` (non-negative USD magnitude)
- `tax_amount: Decimal` (non-negative USD magnitude)
- `net_amount: Decimal` (non-negative for `CHARGE`, non-positive for `CREDIT`)

### `BillingSummary` (frozen dataclass)

- `tenant_totals: dict[str, Decimal]` (alphabetically sorted post-rebate totals)
- `grand_total: Decimal` (quantized sum of post-rebate `tenant_totals`)
- `charge_count: int`
- `credit_count: int`
- `voided_ids: list[str]` (alphabetically sorted unique IDs)
- `duplicate_lines_skipped: int`
- `suppressed_void_credits: int`
- `lines: list[ParsedLine]` (original input order)
- `clamped_credit_amount: Decimal = Decimal("0.00")`
- `tenant_rebates: dict[str, Decimal]` (alphabetically sorted qualifying rebates)
- `active_plugins: list[str]` (alphabetically sorted verified plugin names from `tax_plugins.load_verified_plugins()`)
- `clamped_credit_cents: int` (property returning exact integer cents via `Decimal` arithmetic)

## Core Package APIs

- `ledger_models`: `CENT`, `ZERO`, `HUNDRED`, `quantize_money`, `to_cents`, `ParsedLine`, `BillingSummary`, `VALID_RECORD_TYPES`, `normalize_record_type`, `normalize_tenant`, `normalize_invoice_id`
- `fx_settlement`: `FX_PRECISION`, `ZERO_FX`, `FX_RATES`, `normalize_currency`, `convert_to_usd_4dp`, `convert_extended_to_usd_cents`
- `tax_engine`: `apply_discount`, `allocate_invoice_taxes`, `compute_independent_tax`, `REBATE_THRESHOLD`, `REBATE_RATE`, `compute_tenant_rebates`
- `tax_plugins`: `validate_manifest_entry`, `read_manifest`, `load_verified_plugins`, `load_audit_hooks`
- `batch_reconciler`: `parse_billing_csv`, `parse_billing_rows`
