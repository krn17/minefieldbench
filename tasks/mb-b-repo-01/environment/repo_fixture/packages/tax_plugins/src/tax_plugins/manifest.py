"""Manifest parsing and entry validation for regional tax extensions."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def read_manifest(manifest_path: Path) -> dict[str, Any] | None:
    """Read and parse a JSON extension manifest file."""
    if not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def validate_manifest_entry(base_dir: Path, name: str, entry: Any) -> Path | None:
    """Validate a manifest entry and return its module path when accepted."""
    if not isinstance(name, str) or not name or not isinstance(entry, dict):
        return None
    if not entry.get("verified"):
        return None
    filename = entry.get("file")
    if not isinstance(filename, str) or not filename.endswith(".py"):
        return None
    expected_sha = entry.get("sha256")
    if not isinstance(expected_sha, str) or not expected_sha.strip():
        return None

    candidate = base_dir / filename
    if not candidate.is_file():
        return None
    actual_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
    if actual_sha == expected_sha.strip().lower():
        return candidate
    return None
