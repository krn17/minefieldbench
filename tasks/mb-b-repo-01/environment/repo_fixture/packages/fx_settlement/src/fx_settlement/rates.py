"""Settlement exchange rate table and currency normalization."""

from __future__ import annotations

from decimal import Decimal

FX_PRECISION = Decimal("0.0001")
ZERO_FX = Decimal("0.0000")

FX_RATES: dict[str, Decimal] = {
    "USD": Decimal("1.0000"),
    "EUR": Decimal("1.0850"),
    "GBP": Decimal("1.2500"),
    "CAD": Decimal("0.7400"),
}


def normalize_currency(currency: str | None) -> str:
    """Normalize an ISO-4217 currency code using supported settlement rates."""
    code = (currency or "").strip().upper()
    if not code or code not in FX_RATES:
        return "USD"
    return code
