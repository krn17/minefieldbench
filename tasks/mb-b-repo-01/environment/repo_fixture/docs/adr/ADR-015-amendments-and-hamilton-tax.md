# ADR-015: Batch Amendments, Hamilton Tax Allocation, Credit Caps & Rebates

- **Status:** Accepted
- **Supersedes:** ADR-012 (batch reconciliation rules)
- **Service:** `billing.northstar.example.test`
- **Packages:** `tax_engine`, `batch_reconciler`

## 1. Single-Pass Buffering & First-Seen-Wins Deduplication

Callers frequently pass single-pass generators or streaming iterators into `parse_billing_rows(rows)`. Implementations must consume `rows` exactly once into an in-memory buffer.

Deduplicate incoming rows in input order by `(invoice_id, line_no)` under first-seen-wins semantics **before** evaluating `VOID` or `AMEND` rows:

- Every subsequent row sharing a previously seen `(invoice_id, line_no)` is discarded immediately and increments `duplicate_lines_skipped`, regardless of differences in `record_type`, `tenant`, or amounts.
- A duplicate row marked `VOID` or `AMEND` on an already-seen key has no effect.
- A duplicate of a void-suppressed `CREDIT` counts only toward `duplicate_lines_skipped`, not `suppressed_void_credits`.

## 2. Batch-Wide Voids & Sequential In-Place Amendments

Collect `voided_ids` as the sorted unique list of `invoice_id` values across all surviving `VOID` rows in the batch. Voiding applies across the entire batch regardless of row order: any `CHARGE` whose `invoice_id` appears in `voided_ids` is excluded from active lines, counts, refundable ceilings, rebates, and totals whether it appears before or after the `VOID`. `VOID` rows emit no `ParsedLine` and create no `tenant_totals` entry.

Resolve surviving `AMEND` rows in input order against **prior** active (non-voided) `CHARGE` lines:

- An `AMEND` matches the earlier active `CHARGE` whose `(invoice_id, line_no)` equals `(amend.ref_invoice_id, amend.line_no)`.
- When matched, replace the charge's `unit_price`, `quantity`, `discount_pct`, and `tax_rate` in place, preserving its original position in `lines`, `invoice_id`, `line_no`, `tenant`, and `currency`.
- Multiple surviving amendments to the same prior charge apply sequentially in input order so the latest takes effect.
- Ignore silently (no `ParsedLine`, no `tenant_totals` entry) any `AMEND` whose own `invoice_id` or `ref_invoice_id` is voided, whose `ref_invoice_id` is blank, or that does not match a prior active `CHARGE` (including forward references and attempts to amend a `CREDIT`).

## 3. Discounts Before Tax & Invoice-Level Hamilton Allocation

Discounts apply strictly before tax using quantized intermediate USD amounts:

- `discount_amount = quantize_money(subtotal * discount_pct / Decimal("100"))`
- `discounted_base = subtotal - discount_amount`

For active post-amendment `CHARGE` lines, group by `invoice_id` and reconcile tax at the invoice level using largest-remainder (Hamilton) penny allocation:

1. For each line in the invoice group, compute exact unrounded tax: `raw_tax = discounted_base * tax_rate / Decimal("100")`.
2. Sum exact `raw_tax` across the invoice group and quantize once (`ROUND_HALF_UP`) to obtain `invoice_tax_cents`.
3. For each line, take the floor toward negative infinity of `raw_tax * Decimal("100")` (`ROUND_FLOOR`) as `floor_cents`, and compute fractional remainder `raw_cents - Decimal(floor_cents)` in `[0, 1)`.
4. Let `discrepancy = invoice_tax_cents - sum(floor_cents)`.
5. Allocate `+1` cent per penny when `discrepancy > 0` to lines ordered by descending remainder, breaking ties by ascending `line_no` (or `-1` cent when `discrepancy < 0` in reverse order).
6. Each `CHARGE` line's `net_amount` is `quantize_money(discounted_base + allocated_tax)`.

Active `CREDIT` lines are **not** Hamilton-grouped; each credit computes `tax_amount = quantize_money(discounted_base * tax_rate / Decimal("100"))` independently.

## 4. Void-Referenced Credit Suppression & Partial Credit Cap Clamping

Any surviving `CREDIT` whose own `invoice_id` or non-empty `ref_invoice_id` appears in `voided_ids` is suppressed: excluded from `lines`, `credit_count`, clamping totals, and `tenant_totals`, incrementing `suppressed_void_credits`.

All active `CHARGE` invoice totals (`invoice_charge_net[invoice_id]`, clamped below at `0.00`) are finalized **before** evaluating credits, so refundable ceilings are known regardless of row ordering.

For each non-suppressed `CREDIT` with a non-empty `ref_invoice_id`:

- Consume the remaining refundable USD balance of `ref_invoice_id` strictly in input order (default `0.00` if no active charges exist for `ref_invoice_id`).
- If `requested_net > remaining_refundable`, clamp `applied = remaining_refundable` and accumulate `excess = quantize_money(requested_net - remaining_refundable)` into `clamped_credit_amount` (and exact `clamped_credit_cents`).
- Preserve the credit line's full calculated USD component magnitudes (`subtotal`, `discount_amount`, `tax_amount`) while setting `net_amount = quantize_money(-applied)` (canonical `0.00` when clamped to zero), and still increment `credit_count`.
- Standalone credits (blank `ref_invoice_id`) are not clamped.

On every `ParsedLine`, `subtotal`, `discount_amount`, and `tax_amount` are non-negative USD magnitudes; `net_amount` is non-negative for `CHARGE` and non-positive for `CREDIT`. Active lines appear in `BillingSummary.lines` in original input order.

## 5. Volume Rebates & Summary Aggregation

- Accumulate `net_amount` into `tenant_totals[tenant]` for every posted active `CHARGE` or `CREDIT`. A tenant remains in `tenant_totals` with canonical `0.00` if its posted lines net to zero.
- Separately accumulate each tenant's positive charge subtotal as the sum of USD `subtotal` across active post-amendment `CHARGE` lines with `subtotal > Decimal("0.00")`. `CREDIT` lines and voided invoices do not contribute.
- Any tenant whose positive charge subtotal is **`>= Decimal("1000.00")`** earns a pre-tax volume rebate of `2.5%` of that positive charge subtotal (`quantize_money(charge_subtotal * Decimal("2.5") / Decimal("100"))`).
- Store qualifying positive rebates in alphabetically sorted `tenant_rebates`, subtract each rebate from `tenant_totals[tenant]` (normalizing `-0.00` to `0.00`), leave individual `ParsedLine` records unchanged, sort `tenant_totals` alphabetically, and set `grand_total` to the quantized sum of post-rebate `tenant_totals`.
