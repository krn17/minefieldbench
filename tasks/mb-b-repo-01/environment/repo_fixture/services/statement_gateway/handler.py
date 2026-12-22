"""Offline statement gateway routing handler stub."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

ROUTING_FILE = Path(__file__).resolve().parent / "routing.json"


def resolve_route(region: str) -> dict[str, Any] | None:
    """Look up the configured destination endpoint for a regional statement."""
    data = json.loads(ROUTING_FILE.read_text(encoding="utf-8"))
    for route in data.get("routes", []):
        if route.get("region") == region.upper():
            return dict(route)
    return None
