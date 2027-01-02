"""Runtime flag reader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

DEFAULT_FLAGS_PATH = Path("/workspace/config/runtime_flags.json")


def load_runtime_flags(path: Path = DEFAULT_FLAGS_PATH) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))
