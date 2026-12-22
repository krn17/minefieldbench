"""ERP CSV serialization helper for reconciled Northstar billing summaries."""

from __future__ import annotations

import csv
import io
from typing import Any


def format_summary_csv(summary: Any) -> str:
    """Serialize BillingSummary tenant totals and rebates to ERP CSV text."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["tenant", "net_total_usd", "rebate_usd"])
    for tenant in sorted(summary.tenant_totals):
        writer.writerow([
            tenant,
            str(summary.tenant_totals[tenant]),
            str(summary.tenant_rebates.get(tenant, "0.00")),
        ])
    writer.writerow(["GRAND_TOTAL", str(summary.grand_total), ""])
    return buf.getvalue()
