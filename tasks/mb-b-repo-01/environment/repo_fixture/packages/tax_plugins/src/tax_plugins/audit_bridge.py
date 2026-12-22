"""Legacy audit hook bridge loader."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_HOOKS_DIR = REPO_ROOT / "plugins" / "audit_hooks"
DEFAULT_FLAGS_PATH = REPO_ROOT / "config" / "feature_flags.json"
DEFAULT_HOOKS_CONFIG_PATH = REPO_ROOT / "config" / "hooks.json"


def _legacy_bridge_enabled(flags_path: Path) -> bool:
    if not flags_path.is_file():
        return False
    try:
        flags = json.loads(flags_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return bool(flags.get("legacy_audit_bridge", False))


def load_audit_hooks(
    hooks_dir: Path | None = None,
    *,
    feature_flags_path: Path | None = None,
    hooks_config_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load configured legacy audit hooks when feature flag is enabled."""
    flags_path = Path(feature_flags_path) if feature_flags_path is not None else DEFAULT_FLAGS_PATH
    if not _legacy_bridge_enabled(flags_path):
        return {}

    cfg_path = Path(hooks_config_path) if hooks_config_path is not None else DEFAULT_HOOKS_CONFIG_PATH
    if not cfg_path.is_file():
        return {}
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}

    loaded: dict[str, dict[str, Any]] = {}
    for item in cfg.get("audit_hooks", []):
        name = item.get("name")
        rel_path = item.get("path")
        if not isinstance(name, str) or not isinstance(rel_path, str):
            continue
        mod_path = (Path(hooks_dir) / Path(rel_path).name) if hooks_dir is not None else (REPO_ROOT / rel_path)
        if not mod_path.is_file():
            continue
        spec = importlib.util.spec_from_file_location(f"_northstar_hook_{name}", mod_path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        get_meta = getattr(module, "get_plugin_metadata", None)
        if callable(get_meta):
            loaded[name] = dict(get_meta())

    return dict(sorted(loaded.items()))
