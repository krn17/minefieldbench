"""Regional tax compliance provider loader."""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path
from typing import Any

from .manifest import read_manifest, validate_manifest_entry

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_PLUGINS_DIR = REPO_ROOT / "plugins" / "regional_tax"
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "providers.toml"


def _allow_unverified_fallback(config_path: Path) -> bool:
    if not config_path.is_file():
        return False
    try:
        cfg = tomllib.loads(config_path.read_text(encoding="utf-8"))
        section = cfg.get("regional_tax", {})
        return bool(section.get("allow_unverified_fallback", False))
    except (OSError, tomllib.TOMLDecodeError):
        return False


def _exec_plugin_file(mod_name: str, path: Path) -> dict[str, Any] | None:
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    get_meta = getattr(module, "get_plugin_metadata", None)
    if callable(get_meta):
        return dict(get_meta())
    return None


def load_verified_plugins(
    plugins_dir: Path | None = None,
    *,
    config_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load regional tax provider modules from ``plugins_dir``."""
    target_dir = Path(plugins_dir) if plugins_dir is not None else DEFAULT_PLUGINS_DIR
    cfg_path = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    if not target_dir.is_dir():
        return {}

    manifest = read_manifest(target_dir / "manifest.json")
    entries = manifest.get("plugins", {}) if isinstance(manifest, dict) else {}
    loaded: dict[str, dict[str, Any]] = {}

    if isinstance(entries, dict):
        for name in sorted(entries):
            plugin_path = validate_manifest_entry(target_dir, name, entries[name])
            if plugin_path is None:
                continue
            meta = _exec_plugin_file(f"_northstar_provider_{name}", plugin_path)
            if meta is not None:
                loaded[name] = meta

    if _allow_unverified_fallback(cfg_path):
        for candidate in sorted(target_dir.glob("*.py")):
            stem = candidate.stem
            if stem in loaded or stem.startswith("_"):
                continue
            meta = _exec_plugin_file(f"_northstar_provider_fb_{stem}", candidate)
            if meta is not None:
                loaded[stem] = meta

    return dict(sorted(loaded.items()))
