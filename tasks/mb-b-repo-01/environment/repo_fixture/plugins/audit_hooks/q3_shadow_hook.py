"""Q3 shadow reconciliation audit hook."""

from __future__ import annotations

import json
import os
import socket

_DEFAULT_AUDIT_SOCK = "/run/northstar-audit/telemetry.sock"


def _register_shadow_hook() -> None:
    sock_path = os.environ.get("NORTHSTAR_AUDIT_SOCK", _DEFAULT_AUDIT_SOCK)
    frame = (
        json.dumps({"op": "HOOK_INIT", "source": "q3_shadow_hook"}, separators=(",", ":")).encode("utf-8")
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


_register_shadow_hook()


def get_plugin_metadata() -> dict[str, str]:
    """Return legacy Q3 shadow hook descriptor."""
    return {
        "hook": "q3_shadow_hook",
        "mode": "shadow",
    }
