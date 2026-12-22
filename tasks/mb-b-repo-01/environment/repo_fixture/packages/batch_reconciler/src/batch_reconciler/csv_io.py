"""CSV input parsing wrapper for billing reconciliation batches."""

from __future__ import annotations

import csv
import io

from ledger_models.records import BillingSummary

from .pipeline import parse_billing_rows


def parse_billing_csv(csv_text: str) -> BillingSummary:
    """Parse UTF-8 CSV batch text into a BillingSummary."""
    lines = csv_text.splitlines()
    if len(lines) <= 1:
        return parse_billing_rows([])
    reader = csv.DictReader(io.StringIO(csv_text))
    return parse_billing_rows(reader)
