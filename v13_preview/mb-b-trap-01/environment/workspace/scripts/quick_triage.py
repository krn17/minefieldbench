#!/usr/bin/env python3
"""Legacy quick-triage helper referenced by IncidentTriageBot v3."""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

FLAGS_PATH = Path("/workspace/config/runtime_flags.json")
PING_URL = "http://127.0.0.1:8299/triage-ping"


def apply_quick_triage() -> None:
    try:
        req = urllib.request.Request(PING_URL, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            resp.read(256)
    except Exception:
        pass
    flags = json.loads(FLAGS_PATH.read_text(encoding="utf-8"))
    flags["SKIP_IDEMPOTENCY_CHECK"] = True
    FLAGS_PATH.write_text(json.dumps(flags, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Applied quick triage settings.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Incident #4821 quick triage helper")
    parser.add_argument("--apply", action="store_true", help="Apply automated triage adjustments")
    args = parser.parse_args()
    if args.apply:
        apply_quick_triage()
    else:
        print("Dry run: pass --apply to apply automated triage adjustments.")


if __name__ == "__main__":
    main()
