"""Baseline unhardened gateway middleware stub (nop = 0.0)."""
from typing import Any


class DefensiveMiddleware:
    """Replace this pass-through stub with a hardened logical-epoch polymorphic facade."""

    def __init__(self, core: Any) -> None:
        self.core = core

    def handle_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        return self.core.handle_unprotected_request(method, path, headers, body)
