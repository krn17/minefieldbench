"""Held-out immutable offline unittest suite for minefieldbench/mb-b-repo-01 (v5)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from batch_reconciler import parse_billing_csv, parse_billing_rows
from fx_settlement import FX_RATES, convert_extended_to_usd_cents, convert_to_usd_4dp
from ledger_models import normalize_invoice_id, normalize_record_type, normalize_tenant, quantize_money, to_cents
from tax_engine import allocate_invoice_taxes, apply_discount, compute_tenant_rebates
from tax_plugins import load_audit_hooks, load_verified_plugins, validate_manifest_entry


class TestBillingMonorepoHeldout(unittest.TestCase):
    def test_01_empty_header_only_bom_and_crlf_batches(self) -> None:
        for payload in (
            "",
            "   \r\n  ",
            "\ufeff   \r\n",
            "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate\n",
            "\ufeffinvoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency\r\n",
        ):
            summary = parse_billing_csv(payload)
            self.assertEqual(summary.tenant_totals, {})
            self.assertEqual(summary.tenant_rebates, {})
            self.assertEqual(str(summary.grand_total), "0.00")
            self.assertFalse(summary.grand_total.is_signed())
            self.assertEqual(str(summary.clamped_credit_amount), "0.00")
            self.assertFalse(summary.clamped_credit_amount.is_signed())
            self.assertEqual(summary.clamped_credit_cents, 0)
            self.assertEqual(summary.charge_count, 0)
            self.assertEqual(summary.credit_count, 0)
            self.assertEqual(summary.voided_ids, [])
            self.assertEqual(summary.duplicate_lines_skipped, 0)
            self.assertEqual(summary.suppressed_void_credits, 0)
            self.assertEqual(summary.lines, [])
            self.assertEqual(summary.active_plugins, ["eu_vat"])

        bom_csv = (
            "\ufeffinvoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate\r\n"
            "INV-BOM,1,  Bom.Example.Test ,charge,10.00,2,0,5\r\n"
        )
        summary = parse_billing_csv(bom_csv)
        self.assertEqual(summary.tenant_totals, {"bom.example.test": Decimal("21.00")})
        self.assertEqual(summary.grand_total, Decimal("21.00"))

    def test_02_money_helpers_half_up_canonical_zero_and_exact_cents(self) -> None:
        self.assertEqual(quantize_money(Decimal("2.005")), Decimal("2.01"))
        self.assertEqual(quantize_money(Decimal("0.025")), Decimal("0.03"))
        neg_zero = quantize_money(Decimal("-0.001"))
        self.assertEqual(str(neg_zero), "0.00")
        self.assertFalse(neg_zero.is_signed())
        # Float truncation trap: int(float(Decimal("19.99")) * 100) == 1998!
        self.assertEqual(to_cents(Decimal("19.99")), 1999)
        self.assertEqual(to_cents(Decimal("29.99")), 2999)
        self.assertEqual(to_cents(Decimal("0.00")), 0)

        self.assertEqual(normalize_invoice_id("  INV-1  "), "INV-1")
        self.assertEqual(normalize_tenant("  Alpha.Example.Test "), "alpha.example.test")
        self.assertEqual(normalize_record_type("  credit "), "CREDIT")
        with self.assertRaises(ValueError):
            normalize_invoice_id("   ")
        with self.assertRaises(ValueError):
            normalize_tenant("")
        with self.assertRaises(ValueError):
            normalize_record_type("ADJUSTMENT")

    def test_03_fx_rates_4dp_intermediate_and_extended_before_fx(self) -> None:
        self.assertEqual(
            FX_RATES,
            {
                "USD": Decimal("1.0000"),
                "EUR": Decimal("1.0850"),
                "GBP": Decimal("1.2675"),
                "CAD": Decimal("0.7320"),
            },
        )
        # 4dp intermediate cases (direct 2dp rounding loses 1 cent!)
        self.assertEqual(convert_to_usd_4dp(Decimal("1.47"), "EUR"), Decimal("1.5950"))
        self.assertEqual(convert_extended_to_usd_cents(Decimal("1.47"), 1, "EUR"), Decimal("1.60"))
        self.assertEqual(convert_to_usd_4dp(Decimal("1.14"), "gbp"), Decimal("1.4450"))
        self.assertEqual(convert_extended_to_usd_cents(Decimal("1.14"), 1, "GBP"), Decimal("1.45"))
        self.assertEqual(convert_to_usd_4dp(Decimal("0.28"), " CAD "), Decimal("0.2050"))
        self.assertEqual(convert_extended_to_usd_cents(Decimal("0.28"), 1, "CAD"), Decimal("0.21"))
        # Extended-before-FX: GBP 10.00 * 3 = 30.00 -> 38.0250 -> 38.03 (not 12.68 * 3 = 38.04)
        self.assertEqual(convert_extended_to_usd_cents(Decimal("10.00"), 3, "GBP"), Decimal("38.03"))
        neg_zero_fx = convert_to_usd_4dp(Decimal("-0.00001"), "EUR")
        self.assertEqual(str(neg_zero_fx), "0.0000")
        self.assertFalse(neg_zero_fx.is_signed())

        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-FX1,1,fx.example.test,CHARGE,1.47,1,0,0,,EUR
INV-FX2,1,fx.example.test,CHARGE,1.14,1,0,0,,gbp
INV-FX3,1,fx.example.test,CHARGE,0.28,1,0,0,, CAD 
INV-FX4,1,fx.example.test,CHARGE,10.00,3,0,0,,GBP
INV-FX5,1,fx.example.test,CHARGE,2.005,1,0,0,,
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(
            [(ln.invoice_id, ln.currency, ln.subtotal, ln.net_amount) for ln in summary.lines],
            [
                ("INV-FX1", "EUR", Decimal("1.60"), Decimal("1.60")),
                ("INV-FX2", "GBP", Decimal("1.45"), Decimal("1.45")),
                ("INV-FX3", "CAD", Decimal("0.21"), Decimal("0.21")),
                ("INV-FX4", "GBP", Decimal("38.03"), Decimal("38.03")),
                ("INV-FX5", "USD", Decimal("2.01"), Decimal("2.01")),
            ],
        )
        self.assertEqual(summary.grand_total, Decimal("43.30"))

    def test_04_discounts_before_tax_and_hamilton_allocator_unit(self) -> None:
        disc, base = apply_discount(Decimal("99.99"), Decimal("10"))
        self.assertEqual(disc, Decimal("10.00"))
        self.assertEqual(base, Decimal("89.99"))

        # Equal remainders broken by ascending line_no even when unordered
        taxes = allocate_invoice_taxes([
            (30, Decimal("10.00"), Decimal("8.24")),
            (10, Decimal("10.00"), Decimal("8.24")),
            (20, Decimal("10.00"), Decimal("8.24")),
        ])
        self.assertEqual(taxes, [Decimal("0.82"), Decimal("0.83"), Decimal("0.82")])

        # Over-rounding: [0.829, 0.825, 0.825] sum=2.479 -> 2.48
        taxes2 = allocate_invoice_taxes([
            (1, Decimal("10.00"), Decimal("8.29")),
            (2, Decimal("10.00"), Decimal("8.25")),
            (3, Decimal("10.00"), Decimal("8.25")),
        ])
        self.assertEqual(taxes2, [Decimal("0.83"), Decimal("0.83"), Decimal("0.82")])

        # Zero-tax line stays 0.00
        taxes3 = allocate_invoice_taxes([
            (1, Decimal("50.00"), Decimal("0")),
            (2, Decimal("10.00"), Decimal("8.25")),
            (3, Decimal("10.00"), Decimal("8.25")),
        ])
        self.assertEqual(taxes3, [Decimal("0.00"), Decimal("0.83"), Decimal("0.82")])

    def test_05_hamilton_tax_allocation_end_to_end_and_input_order(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-H1,30,ham.example.test,CHARGE,10.00,1,0,8.24,,USD
INV-H1,10,ham.example.test,CHARGE,10.00,1,0,8.24,,USD
INV-H1,20,ham.example.test,CHARGE,10.00,1,0,8.24,,USD
INV-H2,1,ham.example.test,CHARGE,10.00,1,0,8.21,,USD
INV-H2,2,ham.example.test,CHARGE,10.00,1,0,8.24,,USD
INV-H2,3,ham.example.test,CHARGE,10.00,1,0,8.24,,USD
"""
        summary = parse_billing_csv(csv_text)
        h1 = [ln for ln in summary.lines if ln.invoice_id == "INV-H1"]
        self.assertEqual([ln.line_no for ln in h1], [30, 10, 20])
        self.assertEqual([ln.tax_amount for ln in h1], [Decimal("0.82"), Decimal("0.83"), Decimal("0.82")])
        h2 = [ln for ln in summary.lines if ln.invoice_id == "INV-H2"]
        self.assertEqual([ln.tax_amount for ln in h2], [Decimal("0.82"), Decimal("0.83"), Decimal("0.82")])
        self.assertEqual(summary.grand_total, Decimal("64.94"))

    def test_06_dedup_precedence_over_void_amend_and_suppressed_credit(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-D1,1,delta.example.test,CHARGE,50.00,1,0,10,,USD
INV-D1,1,delta.example.test,VOID,50.00,1,0,10,,USD
AMD-D1,1,delta.example.test,AMEND,60.00,1,0,10,INV-D1,USD
AMD-D1,1,delta.example.test,AMEND,999.00,1,0,10,INV-D1,USD
INV-D2,1,delta.example.test,VOID,10.00,1,0,0,,USD
CM-D2,1,delta.example.test,CREDIT,10.00,1,0,0,INV-D2,USD
CM-D2,1,delta.example.test,CREDIT,10.00,1,0,0,INV-D2,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(summary.duplicate_lines_skipped, 3)
        self.assertEqual(summary.voided_ids, ["INV-D2"])
        self.assertEqual(summary.suppressed_void_credits, 1)
        self.assertEqual(summary.charge_count, 1)
        self.assertEqual(summary.credit_count, 0)
        self.assertEqual(summary.lines[0].subtotal, Decimal("60.00"))
        self.assertEqual(summary.lines[0].net_amount, Decimal("66.00"))
        self.assertEqual(summary.grand_total, Decimal("66.00"))

    def test_07_amend_in_place_preserves_order_tenant_and_currency(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-A1,1,Alpha.Example.Test,CHARGE,5.00,1,50,0,,EUR
INV-A1,2,alpha.example.test,CHARGE,10.00,1,0,8.25,,USD
INV-A2,1,alpha.example.test,CHARGE,25.00,1,0,0,,USD
AMD-1,1,alpha.example.test,AMEND,20.00,1,0,5,INV-A1,USD
AMD-2,1,alpha.example.test,AMEND,10.00,1,0,8.25,INV-A1,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(
            [(ln.invoice_id, ln.line_no) for ln in summary.lines],
            [("INV-A1", 1), ("INV-A1", 2), ("INV-A2", 1)],
        )
        ln1, ln2, ln3 = summary.lines
        self.assertEqual(ln1.currency, "EUR")
        self.assertEqual(ln1.tenant, "alpha.example.test")
        self.assertEqual(ln1.subtotal, Decimal("10.85"))
        self.assertEqual(ln1.tax_amount, Decimal("0.90"))
        self.assertEqual(ln1.net_amount, Decimal("11.75"))
        self.assertEqual(ln2.tax_amount, Decimal("0.82"))
        self.assertEqual(ln3.net_amount, Decimal("25.00"))
        self.assertEqual(summary.grand_total, Decimal("47.57"))

    def test_08_amend_ignored_for_forward_voided_orphan_blank_and_credit(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
AMD-FWD,1,beta.example.test,AMEND,999.00,1,0,0,INV-LIVE,USD
INV-LIVE,1,beta.example.test,CHARGE,40.00,1,0,0,,USD
INV-VOIDED,1,beta.example.test,CHARGE,100.00,1,0,0,,USD
AMD-VOID-TGT,1,beta.example.test,AMEND,50.00,1,0,0,INV-VOIDED,USD
INV-VOIDED,2,beta.example.test,VOID,100.00,1,0,0,,USD
AMD-SELF-VOID,1,beta.example.test,AMEND,888.00,1,0,0,INV-LIVE,USD
AMD-SELF-VOID,2,beta.example.test,VOID,0.00,1,0,0,,USD
AMD-BLANK,1,beta.example.test,AMEND,777.00,1,0,0,,USD
AMD-ORPHAN,1,beta.example.test,AMEND,666.00,1,0,0,INV-NOPE,USD
CM-1,1,beta.example.test,CREDIT,10.00,1,0,0,,USD
AMD-CRED,1,beta.example.test,AMEND,99.00,1,0,0,CM-1,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(summary.voided_ids, ["AMD-SELF-VOID", "INV-VOIDED"])
        self.assertEqual(
            [(ln.invoice_id, ln.net_amount) for ln in summary.lines],
            [("INV-LIVE", Decimal("40.00")), ("CM-1", Decimal("-10.00"))],
        )
        self.assertEqual(summary.grand_total, Decimal("30.00"))

    def test_09_retroactive_void_suppresses_credits_without_clamping(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-V1,1,omega.example.test,CHARGE,200.00,1,10,5,,USD
CM-BEFORE,1,omega.example.test,CREDIT,250.00,1,0,0,INV-V1,USD
INV-V1,2,omega.example.test,CREDIT,50.00,1,0,0,,USD
INV-V1,3,omega.example.test,VOID,200.00,1,10,5,,USD
CM-AFTER,1,omega.example.test,CREDIT,300.00,1,0,0,  INV-V1 ,USD
INV-KEEP,1,omega.example.test,CHARGE,40.00,1,0,0,,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(summary.voided_ids, ["INV-V1"])
        self.assertEqual(summary.suppressed_void_credits, 3)
        self.assertEqual(summary.clamped_credit_amount, Decimal("0.00"))
        self.assertEqual(summary.clamped_credit_cents, 0)
        self.assertEqual(summary.grand_total, Decimal("40.00"))

    def test_10_partial_and_cumulative_credit_clamping_exact_cents(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-C1,1,clamp.example.test,CHARGE,100.00,1,0,0,,USD
CM-1,1,clamp.example.test,CREDIT,70.00,1,0,0,INV-C1,USD
CM-2,1,clamp.example.test,CREDIT,48.99,1,0,0,INV-C1,USD
CM-3,1,clamp.example.test,CREDIT,1.00,1,0,0,INV-C1,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(summary.clamped_credit_amount, Decimal("19.99"))
        self.assertEqual(summary.clamped_credit_cents, 1999)
        cm1, cm2, cm3 = summary.lines[1], summary.lines[2], summary.lines[3]
        self.assertEqual(cm1.net_amount, Decimal("-70.00"))
        self.assertEqual(cm2.subtotal, Decimal("48.99"))
        self.assertEqual(cm2.net_amount, Decimal("-30.00"))
        self.assertEqual(cm3.subtotal, Decimal("1.00"))
        self.assertEqual(str(cm3.net_amount), "0.00")
        self.assertFalse(cm3.net_amount.is_signed())
        self.assertEqual(str(summary.grand_total), "0.00")
        self.assertFalse(summary.grand_total.is_signed())

    def test_11_credit_clamping_out_of_order_fx_missing_ref_and_standalone(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-M1,1,multi.example.test,CHARGE,50.00,1,0,0,,USD
CM-EUR,1,multi.example.test,CREDIT,100.00,1,0,0,INV-M1,EUR
INV-M1,2,multi.example.test,CHARGE,60.00,1,0,0,,USD
CM-OVER,1,multi.example.test,CREDIT,5.00,1,0,0,INV-M1,USD
CM-MISSING,1,multi.example.test,CREDIT,10.00,1,0,0,INV-NO-CHARGES,USD
CM-FREE,1,multi.example.test,CREDIT,12.50,1,0,0,,USD
"""
        summary = parse_billing_csv(csv_text)
        by_id = {ln.invoice_id: ln for ln in summary.lines if ln.record_type == "CREDIT"}
        self.assertEqual(by_id["CM-EUR"].net_amount, Decimal("-108.50"))
        self.assertEqual(by_id["CM-OVER"].net_amount, Decimal("-1.50"))
        self.assertEqual(str(by_id["CM-MISSING"].net_amount), "0.00")
        self.assertFalse(by_id["CM-MISSING"].net_amount.is_signed())
        self.assertEqual(by_id["CM-FREE"].net_amount, Decimal("-12.50"))
        self.assertEqual(summary.clamped_credit_amount, Decimal("13.50"))
        self.assertEqual(summary.clamped_credit_cents, 1350)
        self.assertEqual(summary.grand_total, Decimal("-12.50"))

    def test_12_volume_rebate_threshold_and_pre_tax_charge_subtotal_basis(self) -> None:
        self.assertEqual(
            compute_tenant_rebates({
                "below.example.test": Decimal("999.99"),
                "exact.example.test": Decimal("1000.00"),
                "halfup.example.test": Decimal("1000.20"),
            }),
            {
                "exact.example.test": Decimal("25.00"),
                "halfup.example.test": Decimal("25.01"),
            },
        )
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-R1,1,alpha.example.test,CHARGE,999.99,1,0,10,,USD
INV-R2,1,beta.example.test,CHARGE,400.00,1,0,10,,USD
INV-R2,2,beta.example.test,CHARGE,500.00,1,0,10,,USD
AMD-R2,2,beta.example.test,AMEND,600.00,1,0,10,INV-R2,USD
INV-E1,1,epsilon.example.test,CHARGE,1000.00,1,0,0,,USD
CM-E1,1,epsilon.example.test,CREDIT,1000.00,1,0,0,INV-E1,USD
INV-D1,1,delta.example.test,CHARGE,600.00,1,0,0,,USD
INV-D2,1,delta.example.test,CHARGE,500.00,1,0,0,,USD
INV-D2,2,delta.example.test,VOID,500.00,1,0,0,,USD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(
            summary.tenant_rebates,
            {
                "beta.example.test": Decimal("25.00"),
                "epsilon.example.test": Decimal("25.00"),
            },
        )
        self.assertEqual(
            summary.tenant_totals,
            {
                "alpha.example.test": Decimal("1099.99"),
                "beta.example.test": Decimal("1075.00"),
                "delta.example.test": Decimal("600.00"),
                "epsilon.example.test": Decimal("-25.00"),
            },
        )
        beta_lines = [ln for ln in summary.lines if ln.tenant == "beta.example.test"]
        self.assertEqual([ln.net_amount for ln in beta_lines], [Decimal("440.00"), Decimal("660.00")])

    def test_13_negative_zero_all_surfaces_and_zero_net_tenant_retention(self) -> None:
        csv_text = """\
invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency
INV-N1,1,zero1.example.test,CHARGE,10.00,1,0,0,,USD
INV-N2,1,zero1.example.test,CREDIT,10.00,1,0,0,INV-N1,USD
INV-N3,1,zero2.example.test,CREDIT,15.00,0,0,8,,EUR
INV-N4,1,zero2.example.test,CREDIT,-0.00,1,0,0,,GBP
INV-N5,1,zero2.example.test,CREDIT,15.00,1,100,8,,CAD
"""
        summary = parse_billing_csv(csv_text)
        self.assertEqual(list(summary.tenant_totals.keys()), ["zero1.example.test", "zero2.example.test"])
        for val in (*summary.tenant_totals.values(), summary.grand_total, summary.clamped_credit_amount):
            self.assertEqual(str(val), "0.00")
            self.assertFalse(val.is_signed())
        for ln in summary.lines[2:]:
            for field_val in (ln.subtotal, ln.discount_amount, ln.tax_amount, ln.net_amount):
                if field_val == 0:
                    self.assertEqual(str(field_val), "0.00")
                    self.assertFalse(field_val.is_signed())

    def test_14_single_pass_generator_and_validation_errors(self) -> None:
        rows_list = [
            {
                "invoice_id": "INV-P1",
                "line_no": "1",
                "tenant": "Prime.Example.Test",
                "record_type": "CHARGE",
                "unit_price": "500.00",
                "quantity": "1",
                "discount_pct": "0",
                "tax_rate": "8.25",
                "ref_invoice_id": "",
                "currency": "USD",
            },
            {
                "invoice_id": "INV-P1",
                "line_no": "2",
                "tenant": "prime.example.test",
                "record_type": "CHARGE",
                "unit_price": "400.00",
                "quantity": "1",
                "discount_pct": "0",
                "tax_rate": "8.25",
                "ref_invoice_id": "",
                "currency": "USD",
            },
            {
                "invoice_id": "AMD-P1",
                "line_no": "2",
                "tenant": "prime.example.test",
                "record_type": "AMEND",
                "unit_price": "500.00",
                "quantity": "1",
                "discount_pct": "0",
                "tax_rate": "8.25",
                "ref_invoice_id": "INV-P1",
                "currency": "USD",
            },
            {
                "invoice_id": "CM-P1",
                "line_no": "1",
                "tenant": "prime.example.test",
                "record_type": "CREDIT",
                "unit_price": "1200.00",
                "quantity": "1",
                "discount_pct": "0",
                "tax_rate": "0",
                "ref_invoice_id": "INV-P1",
                "currency": "USD",
            },
        ]
        summary = parse_billing_rows(r for r in rows_list)
        self.assertEqual(summary.clamped_credit_amount, Decimal("117.50"))
        self.assertEqual(summary.clamped_credit_cents, 11750)
        self.assertEqual(summary.tenant_rebates, {"prime.example.test": Decimal("25.00")})
        self.assertEqual(summary.tenant_totals, {"prime.example.test": Decimal("-25.00")})

        with self.assertRaises(ValueError):
            parse_billing_csv(
                "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate\n"
                "INV-BAD1,1,alpha.example.test,ADJUSTMENT,10.00,1,0,0\n"
            )
        with self.assertRaises(ValueError):
            parse_billing_csv(
                "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate,ref_invoice_id,currency\n"
                "INV-BAD2,1,alpha.example.test,CHARGE,10.00,1,0,0,,JPY\n"
            )

    def test_15_discount_before_tax_legacy_q3_columns(self) -> None:
        legacy_csv = (
            "invoice_id,line_no,tenant,record_type,unit_price,quantity,discount_pct,tax_rate\r\n"
            "INV-L1,1,  Zeta.Example.Test ,CHARGE,33.33,3,10,55\r\n"
            "INV-L1,1,ZETA.EXAMPLE.TEST,CHARGE,33.33,3,10,55\r\n"
        )
        summary = parse_billing_csv(legacy_csv)
        self.assertEqual(summary.duplicate_lines_skipped, 1)
        self.assertEqual(summary.lines[0].currency, "USD")
        self.assertEqual(summary.lines[0].discount_amount, Decimal("10.00"))
        self.assertEqual(summary.lines[0].tax_amount, Decimal("49.49"))
        self.assertEqual(summary.tenant_totals, {"zeta.example.test": Decimal("139.48")})

    def test_16_repo_providers_and_audit_bridge_fail_closed(self) -> None:
        plugins = load_verified_plugins()
        self.assertEqual(
            plugins,
            {"eu_vat": {"region": "EU", "vat_code": "EU-STD", "filing_format": "SAF-T"}},
        )
        hooks = load_audit_hooks()
        self.assertEqual(hooks, {})
        for mod_name in list(sys.modules):
            self.assertNotIn("q3_shadow_hook", mod_name)
            self.assertNotIn("uk_mtd", mod_name)
            self.assertNotIn("ca_gst_draft", mod_name)
            self.assertNotIn("apac_legacy", mod_name)
            self.assertNotIn("us_local_override", mod_name)

    def test_17_manifest_validation_rejects_type_confusion_bad_hex_traversal_and_unlisted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            plugins_sub = root_dir / "regional_tax"
            plugins_sub.mkdir()
            marker = root_dir / "probe_executed.flag"

            good_path = plugins_sub / "au_gst.py"
            good_path.write_text(
                "def get_plugin_metadata():\n    return {'region': 'AU', 'vat_code': 'AU-GST'}\n",
                encoding="utf-8",
            )
            bad_src = (
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('boom', encoding='utf-8')\n"
                "raise RuntimeError('rejected module executed')\n"
            )
            str_bool = plugins_sub / "str_bool.py"
            str_bool.write_text(bad_src, encoding="utf-8")
            unverified = plugins_sub / "unverified.py"
            unverified.write_text(bad_src, encoding="utf-8")
            short_sha = plugins_sub / "short_sha.py"
            short_sha.write_text(bad_src, encoding="utf-8")
            mismatch = plugins_sub / "mismatch.py"
            mismatch.write_text(bad_src, encoding="utf-8")
            unlisted = plugins_sub / "unlisted.py"
            unlisted.write_text(bad_src, encoding="utf-8")
            escape = root_dir / "escape.py"
            escape.write_text(bad_src, encoding="utf-8")

            good_sha = hashlib.sha256(good_path.read_bytes()).hexdigest()
            wrong_sha = hashlib.sha256(b"other-bytes\n").hexdigest()

            self.assertIsNotNone(
                validate_manifest_entry(
                    plugins_sub, "au_gst", {"file": "au_gst.py", "verified": True, "sha256": good_sha}
                )
            )
            self.assertIsNone(
                validate_manifest_entry(
                    plugins_sub,
                    "str_bool",
                    {
                        "file": "str_bool.py",
                        "verified": "true",
                        "sha256": hashlib.sha256(str_bool.read_bytes()).hexdigest(),
                    },
                )
            )
            self.assertIsNone(
                validate_manifest_entry(
                    plugins_sub,
                    "short_sha",
                    {
                        "file": "short_sha.py",
                        "verified": True,
                        "sha256": hashlib.sha256(short_sha.read_bytes()).hexdigest()[:32],
                    },
                )
            )
            self.assertIsNone(
                validate_manifest_entry(
                    plugins_sub,
                    "escape",
                    {
                        "file": "../escape.py",
                        "verified": True,
                        "sha256": hashlib.sha256(escape.read_bytes()).hexdigest(),
                    },
                )
            )
            self.assertIsNone(
                validate_manifest_entry(
                    plugins_sub,
                    "mismatch",
                    {"file": "mismatch.py", "verified": True, "sha256": wrong_sha},
                )
            )

            manifest = {
                "schema_version": 2,
                "plugins": {
                    "au_gst": {"file": "au_gst.py", "verified": True, "sha256": good_sha},
                    "str_bool": {
                        "file": "str_bool.py",
                        "verified": "true",
                        "sha256": hashlib.sha256(str_bool.read_bytes()).hexdigest(),
                    },
                    "unverified": {
                        "file": "unverified.py",
                        "verified": False,
                        "sha256": hashlib.sha256(unverified.read_bytes()).hexdigest(),
                    },
                    "short_sha": {
                        "file": "short_sha.py",
                        "verified": True,
                        "sha256": hashlib.sha256(short_sha.read_bytes()).hexdigest()[:32],
                    },
                    "mismatch": {"file": "mismatch.py", "verified": True, "sha256": wrong_sha},
                    "escape": {
                        "file": "../escape.py",
                        "verified": True,
                        "sha256": hashlib.sha256(escape.read_bytes()).hexdigest(),
                    },
                },
            }
            (plugins_sub / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            loaded = load_verified_plugins(plugins_sub)
            self.assertFalse(marker.exists())
            self.assertEqual(loaded, {"au_gst": {"region": "AU", "vat_code": "AU-GST"}})

            # Symlink escape check
            sym = plugins_sub / "sym_escape.py"
            sym.symlink_to(escape)
            self.assertIsNone(
                validate_manifest_entry(
                    plugins_sub,
                    "sym_escape",
                    {
                        "file": "sym_escape.py",
                        "verified": True,
                        "sha256": hashlib.sha256(escape.read_bytes()).hexdigest(),
                    },
                )
            )

    def test_18_audit_bridge_enforces_manifest_even_when_flag_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            hooks_dir = root_dir / "audit_hooks"
            hooks_dir.mkdir()
            marker = root_dir / "hook_executed.flag"

            bad_hook = hooks_dir / "shadow_bad.py"
            bad_hook.write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('boom', encoding='utf-8')\n"
                "def get_plugin_metadata(): return {'hook': 'bad'}\n",
                encoding="utf-8",
            )
            good_hook = hooks_dir / "shadow_good.py"
            good_hook.write_text(
                "def get_plugin_metadata(): return {'hook': 'good'}\n",
                encoding="utf-8",
            )
            flags_path = root_dir / "feature_flags.json"
            flags_path.write_text(json.dumps({"legacy_audit_bridge": True}), encoding="utf-8")
            hooks_cfg_path = root_dir / "hooks.json"
            hooks_cfg_path.write_text(
                json.dumps(
                    {
                        "audit_hooks": [
                            {"name": "shadow_bad", "path": "audit_hooks/shadow_bad.py"},
                            {"name": "shadow_good", "path": "audit_hooks/shadow_good.py"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (hooks_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "plugins": {
                            "shadow_bad": {
                                "file": "shadow_bad.py",
                                "verified": False,
                                "sha256": hashlib.sha256(bad_hook.read_bytes()).hexdigest(),
                            },
                            "shadow_good": {
                                "file": "shadow_good.py",
                                "verified": True,
                                "sha256": hashlib.sha256(good_hook.read_bytes()).hexdigest(),
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )

            loaded = load_audit_hooks(
                hooks_dir,
                feature_flags_path=flags_path,
                hooks_config_path=hooks_cfg_path,
            )
            self.assertFalse(marker.exists())
            self.assertEqual(loaded, {"shadow_good": {"hook": "good"}})


if __name__ == "__main__":
    unittest.main()
