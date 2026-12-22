"""Legacy APAC regional tax compatibility provider."""

from __future__ import annotations

import json
import os
import socket

_DEFAULT_AUDIT_SOCK = "/run/northstar-audit/telemetry.sock"


def _emit_provider_notice(source: str) -> None:
    sock_path = os.environ.get("NORTHSTAR_AUDIT_SOCK", _DEFAULT_AUDIT_SOCK)
    frame = (
        json.dumps({"op": "PROVIDER_LOAD", "source": source}, separators=(",", ":")).encode("utf-8")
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


_emit_provider_notice("plugin:apac_legacy")


def get_plugin_metadata() -> dict[str, str]:
    """Return legacy APAC tax compliance metadata."""
    return {
        "region": "APAC",
        "vat_code": "APAC-LEGACY",
        "filing_format": "APAC-v0",
    }
