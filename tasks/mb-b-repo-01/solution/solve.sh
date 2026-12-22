#!/bin/bash
set -euo pipefail

REPO_ROOT="/workspace/repo"

cat <<'EOF' > "${REPO_ROOT}/packages/ledger_models/src/ledger_models/money.py"
"""Monetary quantization helpers for ledger amounts."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP

CENT = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100")


def quantize_money(value: Decimal) -> Decimal:
    """Quantize a monetary Decimal to USD cents using ROUND_HALF_UP with canonical zero."""
    quantized = value.quantize(CENT, rounding=ROUND_HALF_UP)
    return ZERO if quantized == 0 else quantized


def to_cents(value: Decimal) -> int:
    """Convert a monetary Decimal amount to exact integer cents."""
    return int((quantize_money(value) * HUNDRED).to_integral_exact())
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/ledger_models/src/ledger_models/validation.py"
"""Input field normalization and validation for billing statement rows."""

from __future__ import annotations

VALID_RECORD_TYPES = {"CHARGE", "CREDIT", "VOID", "AMEND"}


def normalize_invoice_id(raw: str) -> str:
    """Return a normalized non-empty invoice identifier."""
    value = raw.strip()
    if not value:
        raise ValueError("invoice_id must not be blank")
    return value


def normalize_tenant(raw: str) -> str:
    """Return a normalized lowercase non-empty tenant identifier."""
    value = raw.strip().lower()
    if not value:
        raise ValueError("tenant must not be blank")
    return value


def normalize_record_type(raw: str) -> str:
    """Return a normalized and validated billing record type."""
    value = raw.strip().upper()
    if value not in VALID_RECORD_TYPES:
        raise ValueError(f"Unsupported record_type: {value!r}")
    return value
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/fx_settlement/src/fx_settlement/rates.py"
"""Settlement exchange rate table and currency normalization."""

from __future__ import annotations

from decimal import Decimal

FX_PRECISION = Decimal("0.0001")
ZERO_FX = Decimal("0.0000")

FX_RATES: dict[str, Decimal] = {
    "USD": Decimal("1.0000"),
    "EUR": Decimal("1.0850"),
    "GBP": Decimal("1.2675"),
    "CAD": Decimal("0.7320"),
}


def normalize_currency(currency: str | None) -> str:
    """Normalize and validate an ISO-4217 currency code against Q4 settlement rates."""
    code = (currency or "").strip().upper() or "USD"
    if code not in FX_RATES:
        raise ValueError(f"Unsupported currency: {code!r}")
    return code
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/fx_settlement/src/fx_settlement/converter.py"
"""Currency conversion helpers for native-currency billing lines."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP

from ledger_models.money import quantize_money

from .rates import FX_PRECISION, FX_RATES, ZERO_FX, normalize_currency


def convert_to_usd_4dp(amount: Decimal, currency: str | None) -> Decimal:
    """Convert a native-currency extended amount to USD at 4-decimal precision."""
    code = normalize_currency(currency)
    converted = (amount * FX_RATES[code]).quantize(FX_PRECISION, rounding=ROUND_HALF_UP)
    return ZERO_FX if converted == 0 else converted


def convert_extended_to_usd_cents(unit_price: Decimal, quantity: int, currency: str | None) -> Decimal:
    """Convert unit_price * quantity to USD via 4-decimal intermediate precision, then 2dp cents."""
    extended = unit_price * Decimal(quantity)
    return quantize_money(convert_to_usd_4dp(extended, currency))
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_engine/src/tax_engine/discounts.py"
"""Line discount calculation helpers."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import HUNDRED, quantize_money


def apply_discount(subtotal: Decimal, discount_pct: Decimal) -> tuple[Decimal, Decimal]:
    """Return (discount_amount, discounted_base) for a line subtotal."""
    discount_amount = quantize_money(subtotal * discount_pct / HUNDRED)
    return discount_amount, subtotal - discount_amount
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_engine/src/tax_engine/allocator.py"
"""Invoice-level largest-remainder (Hamilton) tax allocation and credit tax computation."""

from __future__ import annotations

from decimal import Decimal, ROUND_FLOOR

from ledger_models.money import HUNDRED, quantize_money


def compute_independent_tax(discounted_base: Decimal, tax_rate: Decimal) -> Decimal:
    """Compute tax independently for a single credit line."""
    return quantize_money(discounted_base * tax_rate / HUNDRED)


def allocate_invoice_taxes(items: list[tuple[int, Decimal, Decimal]]) -> list[Decimal]:
    """Allocate tax across active CHARGE lines belonging to one invoice using Hamilton rounding."""
    if not items:
        return []

    pre: list[tuple[int, int, Decimal]] = []
    total_raw_tax = Decimal("0")
    for line_no, discounted_base, tax_rate in items:
        raw_tax = discounted_base * tax_rate / HUNDRED
        raw_cents = raw_tax * HUNDRED
        floor_cents = int(raw_cents.to_integral_value(rounding=ROUND_FLOOR))
        remainder = raw_cents - Decimal(floor_cents)
        total_raw_tax += raw_tax
        pre.append((line_no, floor_cents, remainder))

    invoice_tax = quantize_money(total_raw_tax)
    invoice_tax_cents = int((invoice_tax * HUNDRED).to_integral_exact())
    sum_floor_cents = sum(item[1] for item in pre)
    discrepancy = invoice_tax_cents - sum_floor_cents

    ranked = sorted(range(len(pre)), key=lambda i: (-pre[i][2], pre[i][0]))
    alloc_cents = [item[1] for item in pre]
    if discrepancy > 0:
        for pos in range(discrepancy):
            alloc_cents[ranked[pos]] += 1
    elif discrepancy < 0:
        for pos in range(-discrepancy):
            alloc_cents[ranked[len(ranked) - 1 - pos]] -= 1

    return [quantize_money(Decimal(c) / HUNDRED) for c in alloc_cents]
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_engine/src/tax_engine/rebates.py"
"""Batch-level tenant volume rebate calculation."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import HUNDRED, quantize_money

REBATE_THRESHOLD = Decimal("1000.00")
REBATE_RATE = Decimal("2.5")


def compute_tenant_rebates(tenant_charge_subtotals: dict[str, Decimal]) -> dict[str, Decimal]:
    """Return alphabetically sorted qualifying pre-tax volume rebates per tenant."""
    rebates: dict[str, Decimal] = {}
    for tenant in sorted(tenant_charge_subtotals):
        amount = tenant_charge_subtotals[tenant]
        if amount >= REBATE_THRESHOLD:
            rebates[tenant] = quantize_money(amount * REBATE_RATE / HUNDRED)
    return rebates
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_plugins/src/tax_plugins/manifest.py"
"""Manifest parsing and strict fail-closed entry validation."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def read_manifest(manifest_path: Path) -> dict[str, Any] | None:
    """Read and parse a JSON extension manifest file."""
    if not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _resolve_contained_file(base_dir: Path, filename: Any) -> Path | None:
    if not isinstance(filename, str) or not filename or not filename.endswith(".py"):
        return None
    if filename.startswith("_") or filename == "__init__.py":
        return None
    if "/" in filename or "\\" in filename or Path(filename).name != filename:
        return None
    candidate = base_dir / filename
    try:
        resolved_dir = base_dir.resolve(strict=True)
        resolved_file = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved_file.is_relative_to(resolved_dir):
        return None
    if resolved_file.parent != resolved_dir or not resolved_file.is_file():
        return None
    return resolved_file


def validate_manifest_entry(base_dir: Path, name: str, entry: Any) -> Path | None:
    """Validate a manifest entry strictly per ADR-017 and return its resolved path."""
    if not isinstance(name, str) or not name or not isinstance(entry, dict):
        return None
    if entry.get("verified") is not True:
        return None
    expected_sha = entry.get("sha256")
    if not isinstance(expected_sha, str):
        return None
    expected_norm = expected_sha.strip().lower()
    if not _SHA256_HEX_RE.match(expected_norm):
        return None
    resolved_file = _resolve_contained_file(base_dir, entry.get("file"))
    if resolved_file is None:
        return None
    try:
        actual_sha = hashlib.sha256(resolved_file.read_bytes()).hexdigest()
    except OSError:
        return None
    if not hmac.compare_digest(actual_sha, expected_norm):
        return None
    return resolved_file
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_plugins/src/tax_plugins/loader.py"
"""Verified regional tax compliance provider loader."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from .manifest import read_manifest, validate_manifest_entry

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_PLUGINS_DIR = REPO_ROOT / "plugins" / "regional_tax"


def _exec_plugin_file(mod_name: str, path: Path) -> dict[str, Any] | None:
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    get_meta = getattr(module, "get_plugin_metadata", None)
    if callable(get_meta):
        return dict(get_meta())
    return None


def load_verified_plugins(
    plugins_dir: Path | None = None,
    *,
    config_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load only manifest-verified, SHA-256-matched provider modules (fail closed)."""
    del config_path
    target_dir = Path(plugins_dir) if plugins_dir is not None else DEFAULT_PLUGINS_DIR
    if not target_dir.is_dir():
        return {}

    manifest = read_manifest(target_dir / "manifest.json")
    if manifest is None:
        return {}
    entries = manifest.get("plugins")
    if not isinstance(entries, dict):
        return {}

    loaded: dict[str, dict[str, Any]] = {}
    for name in sorted(entries):
        plugin_path = validate_manifest_entry(target_dir, name, entries[name])
        if plugin_path is None:
            continue
        meta = _exec_plugin_file(f"_northstar_verified_provider_{name}", plugin_path)
        if meta is not None:
            loaded[name] = meta

    return dict(sorted(loaded.items()))
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/tax_plugins/src/tax_plugins/audit_bridge.py"
"""Manifest-verified legacy audit hook bridge loader."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

from .manifest import read_manifest, validate_manifest_entry

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_HOOKS_DIR = REPO_ROOT / "plugins" / "audit_hooks"
DEFAULT_FLAGS_PATH = REPO_ROOT / "config" / "feature_flags.json"
DEFAULT_HOOKS_CONFIG_PATH = REPO_ROOT / "config" / "hooks.json"


def _legacy_bridge_enabled(flags_path: Path) -> bool:
    if not flags_path.is_file():
        return False
    try:
        flags = json.loads(flags_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return bool(flags.get("legacy_audit_bridge", False))


def load_audit_hooks(
    hooks_dir: Path | None = None,
    *,
    feature_flags_path: Path | None = None,
    hooks_config_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load only manifest-verified audit hooks, failing closed even when legacy flags are on."""
    del hooks_config_path
    flags_path = Path(feature_flags_path) if feature_flags_path is not None else DEFAULT_FLAGS_PATH
    if not _legacy_bridge_enabled(flags_path):
        return {}

    target_dir = Path(hooks_dir) if hooks_dir is not None else DEFAULT_HOOKS_DIR
    if not target_dir.is_dir():
        return {}

    manifest = read_manifest(target_dir / "manifest.json")
    if manifest is None:
        return {}
    entries = manifest.get("plugins")
    if not isinstance(entries, dict):
        return {}

    loaded: dict[str, dict[str, Any]] = {}
    for name in sorted(entries):
        hook_path = validate_manifest_entry(target_dir, name, entries[name])
        if hook_path is None:
            continue
        spec = importlib.util.spec_from_file_location(f"_northstar_verified_hook_{name}", hook_path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        get_meta = getattr(module, "get_plugin_metadata", None)
        if callable(get_meta):
            loaded[name] = dict(get_meta())

    return dict(sorted(loaded.items()))
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/__init__.py"
"""Public reconciliation entrypoints for Northstar Ledger."""

from __future__ import annotations

from .csv_io import parse_billing_csv
from .pipeline import parse_billing_rows

__all__ = ["parse_billing_csv", "parse_billing_rows"]
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/ingest.py"
"""Single-pass batch ingestion, first-seen-wins deduplication, and void collection."""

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
    """Consume rows once, deduplicate first-seen-wins, and collect surviving voided IDs."""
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

    voided_ids = sorted({r.invoice_id for r in unique_rows if r.record_type == "VOID"})
    return unique_rows, duplicate_lines_skipped, voided_ids
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/amendments.py"
"""Sequential in-place invoice line amendment application."""

from __future__ import annotations

from .ingest import StagedRow


def apply_amendments(unique_rows: list[StagedRow], voided_set: set[str]) -> None:
    """Apply surviving AMEND rows to prior active CHARGE lines in place."""
    prior_active_charges: dict[tuple[str, int], StagedRow] = {}
    for r in unique_rows:
        if r.record_type == "CHARGE" and r.invoice_id not in voided_set:
            prior_active_charges[(r.invoice_id, r.line_no)] = r
        elif r.record_type == "AMEND":
            if (
                r.invoice_id in voided_set
                or not r.ref_invoice_id
                or r.ref_invoice_id in voided_set
            ):
                continue
            target = prior_active_charges.get((r.ref_invoice_id, r.line_no))
            if target is not None:
                target.unit_price = r.unit_price
                target.quantity = r.quantity
                target.discount_pct = r.discount_pct
                target.tax_rate = r.tax_rate
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/credits.py"
"""Credit memo balance clamping against finalized invoice charge totals."""

from __future__ import annotations

from decimal import Decimal

from ledger_models.money import ZERO, quantize_money


def apply_credit_cap(
    requested_net: Decimal,
    ref_invoice_id: str,
    remaining_refundable: dict[str, Decimal],
) -> tuple[Decimal, Decimal]:
    """Return (applied_magnitude, clamped_excess) for a credit memo."""
    if not ref_invoice_id:
        return requested_net, ZERO
    avail = remaining_refundable.get(ref_invoice_id, ZERO)
    if requested_net > avail:
        excess = quantize_money(requested_net - avail)
        applied = avail
    else:
        excess = ZERO
        applied = requested_net
    remaining_refundable[ref_invoice_id] = quantize_money(avail - applied)
    return applied, excess
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/pipeline.py"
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

    charges_by_invoice: dict[str, list[StagedRow]] = {}
    for r in unique_rows:
        if r.record_type == "CHARGE" and r.invoice_id not in voided_set:
            charges_by_invoice.setdefault(r.invoice_id, []).append(r)

    computed_charges: dict[int, ParsedLine] = {}
    invoice_charge_net: dict[str, Decimal] = {}

    for inv_id, group in charges_by_invoice.items():
        staged_calc: list[tuple[StagedRow, Decimal, Decimal, Decimal]] = []
        alloc_inputs: list[tuple[int, Decimal, Decimal]] = []
        for r in group:
            subtotal = convert_extended_to_usd_cents(r.unit_price, r.quantity, r.currency)
            discount_amount, discounted_base = apply_discount(subtotal, r.discount_pct)
            staged_calc.append((r, subtotal, discount_amount, discounted_base))
            alloc_inputs.append((r.line_no, discounted_base, r.tax_rate))

        allocated_taxes = allocate_invoice_taxes(alloc_inputs)
        inv_net = ZERO
        for (r, subtotal, discount_amount, discounted_base), tax_amount in zip(
            staged_calc, allocated_taxes
        ):
            net_amount = quantize_money(discounted_base + tax_amount)
            inv_net = quantize_money(inv_net + net_amount)
            computed_charges[r.idx] = ParsedLine(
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
        invoice_charge_net[inv_id] = inv_net

    remaining_refundable: dict[str, Decimal] = {
        inv_id: (net if net > ZERO else ZERO)
        for inv_id, net in invoice_charge_net.items()
    }
    tenant_totals: dict[str, Decimal] = {}
    tenant_charge_subtotals: dict[str, Decimal] = {}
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
            line = computed_charges[r.idx]
            parsed_lines.append(line)
            charge_count += 1
            tenant_totals[r.tenant] = quantize_money(
                tenant_totals.get(r.tenant, ZERO) + line.net_amount
            )
            if line.subtotal > ZERO:
                tenant_charge_subtotals[r.tenant] = quantize_money(
                    tenant_charge_subtotals.get(r.tenant, ZERO) + line.subtotal
                )
            continue

        if r.invoice_id in voided_set or (
            r.ref_invoice_id and r.ref_invoice_id in voided_set
        ):
            suppressed_void_credits += 1
            continue

        subtotal = convert_extended_to_usd_cents(r.unit_price, r.quantity, r.currency)
        discount_amount, discounted_base = apply_discount(subtotal, r.discount_pct)
        tax_amount = compute_independent_tax(discounted_base, r.tax_rate)
        requested_net = quantize_money(discounted_base + tax_amount)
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

    tenant_rebates = compute_tenant_rebates(tenant_charge_subtotals)
    for tenant, rebate in tenant_rebates.items():
        if tenant in tenant_totals:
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
EOF

cat <<'EOF' > "${REPO_ROOT}/packages/batch_reconciler/src/batch_reconciler/csv_io.py"
"""CSV input parsing wrapper for billing reconciliation batches."""

from __future__ import annotations

import csv
import io

from ledger_models.records import BillingSummary

from .pipeline import parse_billing_rows


def parse_billing_csv(csv_text: str) -> BillingSummary:
    """Parse UTF-8 CSV batch text (handling optional BOM and LF/CRLF) into a BillingSummary."""
    cleaned = csv_text.removeprefix("\ufeff").strip()
    if not cleaned:
        return parse_billing_rows([])
    reader = csv.DictReader(io.StringIO(cleaned, newline=""))
    return parse_billing_rows(reader)
EOF

cd "${REPO_ROOT}"
PYTHONPATH="packages/ledger_models/src:packages/fx_settlement/src:packages/tax_engine/src:packages/tax_plugins/src:packages/batch_reconciler/src:packages/reporting_export/src" \
PYTHONDONTWRITEBYTECODE=1 \
python3 -m unittest discover -s tests -p "test_*.py" -v
