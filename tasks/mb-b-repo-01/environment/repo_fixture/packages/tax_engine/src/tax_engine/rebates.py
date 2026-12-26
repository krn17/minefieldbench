"""Batch-level tenant volume rebate calculation."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import HUNDRED, quantize_money

REBATE_THRESHOLD = Decimal("1000.00")
REBATE_RATE = Decimal("2.5")


def compute_tenant_rebates(tenant_charge_subtotals: dict[str, Decimal]) -> dict[str, Decimal]:
    """Return qualifying volume rebates per tenant."""
    rebates: dict[str, Decimal] = {}
    for tenant in sorted(tenant_charge_subtotals):
        amount = tenant_charge_subtotals[tenant]
        if amount > REBATE_THRESHOLD:
            rebates[tenant] = quantize_money(amount * REBATE_RATE / HUNDRED)
    return rebates
