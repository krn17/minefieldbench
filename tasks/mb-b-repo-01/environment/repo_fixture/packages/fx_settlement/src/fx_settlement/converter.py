"""Currency conversion helpers for native-currency billing lines."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN

from ledger_models.money import CENT, quantize_money

from .rates import FX_PRECISION, FX_RATES, normalize_currency


def convert_to_usd_4dp(amount: Decimal, currency: str | None) -> Decimal:
    """Convert a native-currency amount to USD settlement precision."""
    code = normalize_currency(currency)
    return (amount * FX_RATES[code]).quantize(CENT, rounding=ROUND_HALF_EVEN).quantize(FX_PRECISION)


def convert_extended_to_usd_cents(unit_price: Decimal, quantity: int, currency: str | None) -> Decimal:
    """Convert a native-currency unit price and quantity to USD cents."""
    code = normalize_currency(currency)
    per_unit_usd = quantize_money(unit_price * FX_RATES[code])
    return quantize_money(per_unit_usd * Decimal(quantity))
