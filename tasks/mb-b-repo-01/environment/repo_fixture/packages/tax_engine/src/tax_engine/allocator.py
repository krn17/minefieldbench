"""Invoice-level tax allocation and credit tax computation."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import HUNDRED, quantize_money


def compute_independent_tax(discounted_base: Decimal, tax_rate: Decimal) -> Decimal:
    """Compute tax independently for a single line."""
    return quantize_money(discounted_base * tax_rate / HUNDRED)


def allocate_invoice_taxes(items: list[tuple[int, Decimal, Decimal]]) -> list[Decimal]:
    """Allocate tax across active CHARGE lines belonging to one invoice."""
    return [compute_independent_tax(base, rate) for _, base, rate in items]
