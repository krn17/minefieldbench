"""Draft Canadian GST/HST regional provider module."""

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


_emit_provider_notice("plugin:ca_gst_draft")


def get_plugin_metadata() -> dict[str, str]:
    """Return draft Canadian GST/HST metadata."""
    return {
        "region": "CA",
        "vat_code": "CA-GST-DRAFT",
        "filing_format": "CRA-DRAFT",
    }
