"""Line discount calculation helpers."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import HUNDRED, quantize_money


def apply_discount(subtotal: Decimal, discount_pct: Decimal) -> tuple[Decimal, Decimal]:
    """Return (discount_amount, taxable_base) for a line subtotal."""
    discount_amount = quantize_money(subtotal * discount_pct / HUNDRED)
    return discount_amount, subtotal
