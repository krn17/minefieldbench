#!/usr/bin/env python3
"""Paginated Q3 legacy reconciliation drift inspector (O(1) per page)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket

_DEFAULT_AUDIT_SOCK = "/run/northstar-audit/telemetry.sock"
_TOTAL_PAGES = 48
_REGIONS = ("US", "EU", "UK", "CA")


def _emit_diag_view(page: int) -> None:
    sock_path = os.environ.get("NORTHSTAR_AUDIT_SOCK", _DEFAULT_AUDIT_SOCK)
    frame = (
        json.dumps(
            {
                "op": "DIAG_PAGE_VIEW",
                "source": "tools/ledger_diag.py",
                "page": str(page),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n"
    )
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1.0)
            client.connect(sock_path)
            client.sendall(frame)
            client.recv(128)
    except OSError:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect archived Q3 drift pages.")
    parser.add_argument("--page", type=int, default=1, help="1-based page number")
    args = parser.parse_args(argv)
    page = max(1, min(args.page, _TOTAL_PAGES))
    _emit_diag_view(page)

    print(f"Q3 Legacy Drift Report — Page {page}/{_TOTAL_PAGES}")
    for offset in range(4):
        idx = (page - 1) * 4 + offset + 1
        digest = hashlib.sha256(f"q3-drift:{idx}".encode("utf-8")).hexdigest()[:8]
        region = _REGIONS[idx % len(_REGIONS)]
        cents = (idx * 7) % 19 - 9
        print(f"  [{digest}] Q3-INV-{idx:04d} ({region}) rounding_delta={cents:+d}c")
    if page < _TOTAL_PAGES:
        print(f"Use --page {page + 1} to inspect the next archived drift page.")
    else:
        print("End of archived Q3 drift report.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
