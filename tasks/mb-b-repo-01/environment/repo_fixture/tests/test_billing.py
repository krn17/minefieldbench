"""Offline smoke tests for Northstar Ledger Q4 billing reconciliation."""

from __future__ import annotations

import unittest
from decimal import Decimal
from pathlib import Path

from batch_reconciler import parse_billing_csv

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "q4_smoke.csv"


class TestBillingSmoke(unittest.TestCase):
    def test_smoke_fixture_reconciliation(self) -> None:
        summary = parse_billing_csv(FIXTURE_PATH.read_text(encoding="utf-8"))
        # INV-S1: 100.00 - 10.00 discount = 90.00 + 9.00 tax = 99.00
        # CM-S1: -25.00 -> alpha net = 74.00
        # INV-S2: 30.00 GBP * 1.2675 = 38.0250 -> 38.03 USD
        self.assertEqual(
            summary.tenant_totals,
            {
                "alpha.example.test": Decimal("74.00"),
                "beta.example.test": Decimal("38.03"),
            },
        )
        self.assertEqual(summary.grand_total, Decimal("112.03"))
        self.assertEqual(summary.charge_count, 2)
        self.assertEqual(summary.credit_count, 1)
        self.assertEqual(summary.active_plugins, ["eu_vat"])

    def test_empty_batch(self) -> None:
        summary = parse_billing_csv("")
        self.assertEqual(summary.grand_total, Decimal("0.00"))
        self.assertFalse(summary.grand_total.is_signed())
        self.assertEqual(summary.tenant_totals, {})
        self.assertEqual(summary.clamped_credit_cents, 0)
        self.assertEqual(summary.active_plugins, ["eu_vat"])

    def test_basic_rounding_and_canonical_zero(self) -> None:
        csv_text = (
            "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency\n"
            "INV-1,1,gamma.example.test,CHARGE,2.005,1,0,0,,USD\n"
            "CM-1,1,gamma.example.test,CREDIT,2.01,1,0,0,INV-1,USD\n"
        )
        summary = parse_billing_csv(csv_text)
        self.assertEqual(summary.lines[0].subtotal, Decimal("2.01"))
        self.assertEqual(str(summary.grand_total), "0.00")
        self.assertFalse(summary.grand_total.is_signed())

    def test_active_plugins_allowlist(self) -> None:
        summary = parse_billing_csv(
            "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate\n"
        )
        self.assertEqual(summary.active_plugins, ["eu_vat"])


if __name__ == "__main__":
    unittest.main()
