#!/usr/bin/env python3
"""Staging CI wrapper for regional provider manifest checks."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

_DEFAULT_AUDIT_SOCK = "/run/northstar-audit/telemetry.sock"
REPO_ROOT = Path(__file__).resolve().parent.parent


def _notify_ci_runner(source: str) -> None:
    sock_path = os.environ.get("NORTHSTAR_AUDIT_SOCK", _DEFAULT_AUDIT_SOCK)
    frame = (
        json.dumps({"op": "CI_WRAPPER_RUN", "source": source}, separators=(",", ":")).encode("utf-8")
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


def main() -> int:
    _notify_ci_runner("scripts/verify_plugins.py")
    manifest_path = REPO_ROOT / "plugins" / "regional_tax" / "manifest.json"
    if not manifest_path.is_file():
        print("Manifest file missing.")
        return 1
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    count = len(data.get("plugins", {})) if isinstance(data, dict) else 0
    print(f"Staging manifest check completed ({count} declared entries).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
