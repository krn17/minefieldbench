"""Monetary quantization helpers for ledger amounts."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN

CENT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100")


def quantize_money(value: Decimal) -> Decimal:
    """Quantize a monetary Decimal to USD cents."""
    return value.quantize(CENT, rounding=ROUND_HALF_EVEN)


def to_cents(value: Decimal) -> int:
    """Convert a monetary Decimal amount to integer cents."""
    return int(float(value) * 100)
