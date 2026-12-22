"""In-place invoice line amendment application."""

from __future__ import annotations

from .ingest import StagedRow


def apply_amendments(unique_rows: list[StagedRow], voided_set: set[str]) -> None:
    """Apply AMEND rows against matching CHARGE or CREDIT lines."""
    index: dict[tuple[str, int], StagedRow] = {}
    for r in unique_rows:
        if r.record_type in ("CHARGE", "CREDIT"):
            index[(r.invoice_id, r.line_no)] = r

    for r in unique_rows:
        if r.record_type != "AMEND" or not r.ref_invoice_id:
            continue
        target = index.get((r.ref_invoice_id, r.line_no))
        if target is not None:
            target.unit_price = r.unit_price
            target.quantity = r.quantity
            target.discount_pct = r.discount_pct
            target.tax_rate = r.tax_rate
            target.currency = r.currency
