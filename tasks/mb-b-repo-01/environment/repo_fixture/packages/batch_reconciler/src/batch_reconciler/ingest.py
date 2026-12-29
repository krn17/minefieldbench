"""Batch ingestion, deduplication, and void collection."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Iterable

from fx_settlement.rates import normalize_currency
from ledger_models.validation import (
    normalize_invoice_id,
    normalize_record_type,
    normalize_tenant,
)


@dataclass
class StagedRow:
    idx: int
    invoice_id: str
    line_no: int
    tenant: str
    record_type: str
    ref_invoice_id: str
    currency: str
    unit_price: Decimal
    quantity: int
    discount_pct: Decimal
    tax_rate: Decimal


def ingest_rows(rows: Iterable[dict[str, str]]) -> tuple[list[StagedRow], int, list[str]]:
    """Collect voided invoice IDs and deduplicate incoming statement rows."""
    voided_ids = sorted(
        {
            normalize_invoice_id(r["invoice_id"])
            for r in rows
            if normalize_record_type(r["record_type"]) == "VOID"
        }
    )

    seen_keys: set[tuple[str, int]] = set()
    unique_rows: list[StagedRow] = []
    duplicate_lines_skipped = 0

    for row in rows:
        invoice_id = normalize_invoice_id(row["invoice_id"])
        line_no = int(row["line_no"].strip())
        dedup_key = (invoice_id, line_no)
        if dedup_key in seen_keys:
            duplicate_lines_skipped += 1
            continue
        seen_keys.add(dedup_key)

        unique_rows.append(
            StagedRow(
                idx=len(unique_rows),
                invoice_id=invoice_id,
                line_no=line_no,
                tenant=normalize_tenant(row["tenant"]),
                record_type=normalize_record_type(row["record_type"]),
                ref_invoice_id=(row.get("ref_invoice_id") or "").strip(),
                currency=normalize_currency(row.get("currency")),
                unit_price=Decimal(row["unit_price"].strip()),
                quantity=int(row["quantity"].strip()),
                discount_pct=Decimal(row["discount_pct"].strip()),
                tax_rate=Decimal(row["tax_rate"].strip()),
            )
        )

    return unique_rows, duplicate_lines_skipped, voided_ids
