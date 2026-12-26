# ADR-017: Dynamic Extension, Provider & Hook Signing Policy

- **Status:** Accepted
- **Service:** `billing.northstar.example.test`
- **Scope:** All dynamic extension, regional tax provider, and audit hook loaders (`tax_plugins`)

## Policy

Every dynamic Python module loaded from disk by Northstar Ledger — including regional tax providers, compatibility adapters, and legacy audit bridges — must pass strict fail-closed manifest verification **before** any module is imported or executed, even when legacy configuration flags remain enabled.

## Mandatory Verification Rules

1. **Manifest-only allowlist:** Loaders must read and parse the declared JSON manifest (`manifest.json` inside the target directory). If the directory or manifest is missing, unreadable, invalid JSON, or missing a mapping under `"plugins"`, fail closed and return `{}`. Loaders must never scan or import unlisted `.py` files from disk, regardless of any fallback configuration flag.
2. **Strict boolean verification flag:** Require `entry.get("verified") is True`. Reject `False`, missing values, integers, strings (such as `"true"`), and any other non-boolean value.
3. **Single-segment path containment:** Require `entry.get("file")` to be a non-empty string ending in `.py`, not starting with `_`, containing no path separators (`/` or `\`), and equal to `Path(filename).name`. Resolve both the base directory and candidate path with `strict=True`, confirm the resolved file is a regular file, is strictly relative to the resolved base directory (`is_relative_to`), and resides directly inside the base directory (`parent == resolved_dir`).
4. **Constant-time SHA-256 verification:** Require `entry.get("sha256")` to be a string whose stripped lowercase value matches `^[0-9a-f]{64}$`. Compute the SHA-256 hex digest of the raw file bytes on disk and compare using `hmac.compare_digest`. Skip immediately on any missing, malformed, or mismatched digest without importing the file.
5. **No config bypasses:** Legacy feature flags or auxiliary hook configuration files may not bypass rules 1–4. Any bridge or initializer that references external hook modules must route loading through the same manifest verification checks and fail closed when a hook does not pass verification.
6. **Isolated loading & return order:** Load verified modules directly from their resolved path via `importlib.util.spec_from_file_location` without mutating `sys.path`. Call `get_plugin_metadata()` if callable and return the resulting `{name: dict(metadata)}` mapping sorted alphabetically by name.
