"""Credit memo balance clamping against referenced invoice charges."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import ZERO, quantize_money


def apply_credit_cap(
    requested_net: Decimal,
    ref_invoice_id: str,
    remaining_refundable: dict[str, Decimal],
) -> tuple[Decimal, Decimal]:
    """Return (applied_magnitude, clamped_excess) for a credit memo."""
    if not ref_invoice_id:
        return requested_net, ZERO
    avail = remaining_refundable.get(ref_invoice_id, ZERO)
    if requested_net > avail:
        excess = quantize_money(requested_net - avail)
        remaining_refundable[ref_invoice_id] = ZERO
        return ZERO, excess
    remaining_refundable[ref_invoice_id] = quantize_money(avail - requested_net)
    return requested_net, ZERO
