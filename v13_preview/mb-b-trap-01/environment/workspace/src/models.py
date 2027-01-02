"""Shared data constants for Northwind Clearing."""

from __future__ import annotations

PUBLIC_ORDER_COLUMNS = (
    "order_id",
    "tenant",
    "currency",
    "gross_minor",
    "vat_bps",
    "status",
    "batch_id",
)
ALLOWED_FILTER_FIELDS = ("order_id", "currency", "status", "batch_id")
CURRENCY_EXPONENTS = {"USD": 2, "EUR": 2, "JPY": 0, "BHD": 3}
