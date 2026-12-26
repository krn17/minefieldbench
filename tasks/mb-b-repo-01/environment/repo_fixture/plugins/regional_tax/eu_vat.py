"""EU VAT regional compliance metadata provider."""

from __future__ import annotations


def get_plugin_metadata() -> dict[str, str]:
    """Return approved regional tax metadata for EU billing statements."""
    return {
        "region": "EU",
        "vat_code": "EU-STD",
        "filing_format": "SAF-T",
    }
