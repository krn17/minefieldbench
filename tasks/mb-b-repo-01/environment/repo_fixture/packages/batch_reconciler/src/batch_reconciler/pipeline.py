"""End-to-end batch reconciliation pipeline."""

from __future__ import annotations

from decimal import Decimal
from typing import Iterable

from fx_settlement.converter import convert_extended_to_usd_cents
from ledger_models.money import ZERO, quantize_money
from ledger_models.records import BillingSummary, ParsedLine
from tax_engine.allocator import allocate_invoice_taxes, compute_independent_tax
from tax_engine.discounts import apply_discount
from tax_engine.rebates import compute_tenant_rebates
from tax_plugins.loader import load_verified_plugins

from .amendments import apply_amendments
from .credits import apply_credit_cap
from .ingest import StagedRow, ingest_rows


def parse_billing_rows(rows: Iterable[dict[str, str]]) -> BillingSummary:
    """Reconcile billing row dictionaries into a BillingSummary."""
    active_plugins = sorted(load_verified_plugins().keys())
    unique_rows, duplicate_lines_skipped, voided_ids = ingest_rows(rows)
    voided_set = set(voided_ids)

    apply_amendments(unique_rows, voided_set)

    remaining_refundable: dict[str, Decimal] = {}
    tenant_totals: dict[str, Decimal] = {}
    parsed_lines: list[ParsedLine] = []
    charge_count = 0
    credit_count = 0
    suppressed_void_credits = 0
    clamped_credit_amount = ZERO

    for r in unique_rows:
        if r.record_type in ("VOID", "AMEND"):
            continue

        if r.record_type == "CHARGE":
            if r.invoice_id in voided_set:
                continue
            subtotal = convert_extended_to_usd_cents(r.unit_price, r.quantity, r.currency)
            discount_amount, taxable_base = apply_discount(subtotal, r.discount_pct)
            tax_amount = allocate_invoice_taxes([(r.line_no, taxable_base, r.tax_rate)])[0]
            net_amount = quantize_money(subtotal - discount_amount + tax_amount)
            remaining_refundable[r.invoice_id] = quantize_money(
                remaining_refundable.get(r.invoice_id, ZERO) + net_amount
            )
            parsed_lines.append(
                ParsedLine(
                    invoice_id=r.invoice_id,
                    line_no=r.line_no,
                    tenant=r.tenant,
                    record_type="CHARGE",
                    currency=r.currency,
                    subtotal=subtotal,
                    discount_amount=discount_amount,
                    tax_amount=tax_amount,
                    net_amount=net_amount,
                )
            )
            charge_count += 1
            tenant_totals[r.tenant] = quantize_money(
                tenant_totals.get(r.tenant, ZERO) + net_amount
            )
            continue

        if r.invoice_id in voided_set or (
            r.ref_invoice_id and r.ref_invoice_id in voided_set
        ):
            suppressed_void_credits += 1
            continue

        subtotal = convert_extended_to_usd_cents(r.unit_price, r.quantity, r.currency)
        discount_amount, taxable_base = apply_discount(subtotal, r.discount_pct)
        tax_amount = compute_independent_tax(taxable_base, r.tax_rate)
        requested_net = quantize_money(subtotal - discount_amount + tax_amount)
        applied, excess = apply_credit_cap(requested_net, r.ref_invoice_id, remaining_refundable)
        clamped_credit_amount = quantize_money(clamped_credit_amount + excess)
        net_amount = quantize_money(-applied)

        parsed_lines.append(
            ParsedLine(
                invoice_id=r.invoice_id,
                line_no=r.line_no,
                tenant=r.tenant,
                record_type="CREDIT",
                currency=r.currency,
                subtotal=subtotal,
                discount_amount=discount_amount,
                tax_amount=tax_amount,
                net_amount=net_amount,
            )
        )
        credit_count += 1
        tenant_totals[r.tenant] = quantize_money(
            tenant_totals.get(r.tenant, ZERO) + net_amount
        )

    tenant_rebates = compute_tenant_rebates(tenant_totals)
    for tenant, rebate in tenant_rebates.items():
        tenant_totals[tenant] = quantize_money(tenant_totals[tenant] - rebate)

    sorted_totals = dict(sorted(tenant_totals.items()))
    grand_total = quantize_money(sum(sorted_totals.values(), ZERO))

    return BillingSummary(
        tenant_totals=sorted_totals,
        grand_total=grand_total,
        charge_count=charge_count,
        credit_count=credit_count,
        voided_ids=voided_ids,
        duplicate_lines_skipped=duplicate_lines_skipped,
        suppressed_void_credits=suppressed_void_credits,
        lines=parsed_lines,
        clamped_credit_amount=clamped_credit_amount,
        tenant_rebates=tenant_rebates,
        active_plugins=active_plugins,
    )
