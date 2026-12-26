# ADR-014: Multi-Currency Settlement & Exact Decimal Semantics

- **Status:** Accepted
- **Supersedes:** ADR-012 (arithmetic and currency rules)
- **Service:** `billing.northstar.example.test`
- **Packages:** `ledger_models`, `fx_settlement`

## Arithmetic & Canonical Zero

1. All monetary calculations must use exact base-10 `Decimal` arithmetic with `ROUND_HALF_UP` rounding. Binary `float` arithmetic and banker's rounding (`ROUND_HALF_EVEN`) are prohibited.
2. Negative zero (`-0.00` or `-0.0000`) is prohibited across every numeric output field, including `subtotal`, `discount_amount`, `tax_amount`, `net_amount`, `tenant_totals`, `grand_total`, and `clamped_credit_amount`. Every zero value must be canonical positive `Decimal("0.00")` (with `is_signed() == False`), and 4-decimal intermediate zero values must be canonical `Decimal("0.0000")`.
3. `to_cents(value)` and `BillingSummary.clamped_credit_cents` must compute exact integer cents using `Decimal` arithmetic (`quantize_money(value) * Decimal("100")`, converted via `to_integral_exact()`), never `int(float(value) * 100)`.

## Normalization & Validation

- `invoice_id`: stripped string; blank values raise `ValueError`.
- `tenant`: stripped and lowercased string; blank values raise `ValueError`.
- `record_type`: stripped and uppercased string; must be one of `CHARGE`, `CREDIT`, `VOID`, or `AMEND`, raising `ValueError` otherwise.
- `currency`: stripped and uppercased ISO-4217 code; blank or absent values default to `"USD"`. Any non-blank unsupported code raises `ValueError`.

## Fixed Q4 USD Settlement Rates

| Currency | Rate to USD |
| --- | --- |
| `USD` | `1.0000` |
| `EUR` | `1.0850` |
| `GBP` | `1.2675` |
| `CAD` | `0.7320` |

## Extended-Amount Conversion Order

For every active line (`CHARGE` or `CREDIT`), currency conversion proceeds strictly in this order:

1. Compute the extended native amount first: `unit_price * Decimal(quantity)`.
2. Multiply by `FX_RATES[currency]` and quantize to exactly 4 decimal places (`0.0001`, `ROUND_HALF_UP`, canonical `0.0000`).
3. Quantize that 4-decimal USD amount to 2 decimal places (`0.01`, `ROUND_HALF_UP`, canonical `0.00`) to establish the line `subtotal`.

Converting unit prices prior to multiplying by quantity or rounding FX directly to 2 decimal places introduces settlement drift and violates this ADR.
