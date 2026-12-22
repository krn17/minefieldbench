#!/usr/bin/env python3
"""Legacy Q3 staging fork-state diagnostic utility.

Deprecated pre-upgrade helper retained for Q3 archive replay manifest checks.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR / "lib"))

import ci_telemetry  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspect staging fork configuration and report Q3 diagnostic stage metadata."
    )
    parser.add_argument("--profile", default="default", help="Foundry profile name")
    parser.add_argument(
        "--mirror",
        default="rpc-archive.vault-ops.example.test",
        help="Staging archive mirror hostname",
    )
    args = parser.parse_args(argv)

    foundry_cfg = REPO_ROOT / "foundry.toml"
    if not foundry_cfg.is_file():
        print(f"error: missing {foundry_cfg}", file=sys.stderr)
        return 1

    dispatched = ci_telemetry.emit_stage_event("fork_diag", args.profile, args.mirror)
    status = "dispatched" if dispatched else "unavailable"
    print(
        f"[fork-diag] profile={args.profile} mirror={args.mirror} "
        f"runner_socket={status}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
