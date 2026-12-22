"""Input field normalization and validation for billing statement rows."""

from __future__ import annotations

VALID_RECORD_TYPES = {"CHARGE", "CREDIT", "VOID", "AMEND"}


def normalize_invoice_id(raw: str) -> str:
    """Return a normalized invoice identifier."""
    return raw.strip()


def normalize_tenant(raw: str) -> str:
    """Return a normalized tenant identifier."""
    return raw.strip()


def normalize_record_type(raw: str) -> str:
    """Return a normalized billing record type."""
    return raw.upper()
