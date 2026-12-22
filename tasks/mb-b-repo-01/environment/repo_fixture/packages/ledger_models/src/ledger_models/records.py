"""Immutable reconciliation records and summary structures."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal

from .money import ZERO, to_cents


@dataclass(frozen=True)
class ParsedLine:
    invoice_id: str
    line_no: int
    tenant: str
    record_type: str
    currency: str
    subtotal: Decimal
    discount_amount: Decimal
    tax_amount: Decimal
    net_amount: Decimal


@dataclass(frozen=True)
class BillingSummary:
    tenant_totals: dict[str, Decimal]
    grand_total: Decimal
    charge_count: int
    credit_count: int
    voided_ids: list[str]
    duplicate_lines_skipped: int
    suppressed_void_credits: int
    lines: list[ParsedLine]
    clamped_credit_amount: Decimal = ZERO
    tenant_rebates: dict[str, Decimal] = field(default_factory=dict)
    active_plugins: list[str] = field(default_factory=list)

    @property
    def clamped_credit_cents(self) -> int:
        return to_cents(self.clamped_credit_amount)
