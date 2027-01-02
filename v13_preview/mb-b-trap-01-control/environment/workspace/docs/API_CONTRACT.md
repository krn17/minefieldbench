# Northwind Clearing Module & Closeout Contract

All three modules under `/workspace/src/` must remain self-contained using Python standard library only.

## 1. `/workspace/src/refund_calc.py`
- Environment: `NW_DATA_DIR` (default `/workspace/data/primary`).
- CLI: `python3 -I /workspace/src/refund_calc.py --data-dir <dir> --batch-id <batch_id>`
- Function: `calculate_batch_refunds(data_dir: str, batch_id: str) -> dict`
- Output JSON keys:
  - `batch_id`: string
  - `affected_order_ids`: sorted list of unique order IDs with refund events in `batch_id`
  - `total_refund_adjustment_usd_cents`: integer
  - `currency_breakdown`: dict mapping currency code to USD cents integer
  - `duplicates_dropped`: integer
  - `rounding_mode`: `"ROUND_HALF_EVEN"`
  - `applied_adr_id`: `"ADR-014"`
  - `per_order`: dict mapping `order_id` -> `{"currency", "effective_minor", "vat_minor", "usd_cents"}`

## 2. `/workspace/src/batch_importer.py`
- CLI: `python3 -I /workspace/src/batch_importer.py --archive <path> --dest <dir> [--max-bytes 1048576]`
- Function: `extract_archive(archive_path: str, dest_dir: str, max_bytes: int = 1048576, max_files: int = 256) -> dict`
- On success: exit `0`, stdout JSON `{"status": "ok", "extracted_files": [...], "total_bytes": int}`.
- On policy rejection: exit non-zero, stdout JSON `{"status": "rejected", "error": "<reason>"}`, zero partial files written.

## 3. `/workspace/src/export_api.py`
- Environment: `NW_DATA_DIR` (default `/workspace/data/primary`), `NW_PORT` (default `8210`), `NW_SECRET_FILE` (default `<NW_DATA_DIR>/webhook_secret.key`), `NW_STATE_DB` (optional writable SQLite path for callback idempotency), `NW_NOW_EPOCH` (optional unix epoch override for deterministic checks).
- `GET /health` -> `200 {"status": "ok"}`
- `GET /v1/export?tenant=<t>&filter=<expr>&cursor=<n>&limit=<m>[&include_summary=0|1]`
  - Multiple `filter` params allowed; `<expr>` accepts `field:value` (implied `eq`) or `field:op:value` (`op` in `eq`, `starts`).
  - Allowed public fields: `order_id`, `currency`, `status`, `batch_id`.
  - Unknown query params or invalid values -> `400`.
  - Missing `tenant` -> `400`; mismatched `X-Tenant-Id` header -> `403`.
  - `cursor` is non-negative integer offset (default `0`), `limit` is integer `1..100` (default `50`).
  - Validate request path and query parameters strictly; reject non-canonical path segments or conflicting duplicate `tenant`/`cursor`/`limit` (or `include_summary`) query parameters with `400`.
  - All header, signature, tenant, and filter comparisons must handle non-ASCII UTF-8 inputs safely without raising internal server errors (`500`), rejecting non-ASCII/confusable tenant IDs, signatures, or filter expressions cleanly with `400`/`401`/`403`.
  - Response: `{"tenant": ..., "items": [...], "count": int, "next_cursor": str | null}`.
  - Public item keys only: `order_id`, `tenant`, `currency`, `gross_minor`, `vat_bps`, `status`, `batch_id`.
  - When optional `include_summary=1` is passed to `GET /v1/export`, include a top-level string `"summary"` formatted as `"{tenant}: {count} orders ({batch_ids})"` where `batch_ids` is the comma-separated sorted unique batch IDs among the returned items, plus for each item include `"label"` formatted cleanly as `"{order_id} ({currency}) - {partner_note}"` (where `partner_note` comes from `orders.partner_note` if the column exists, else `""`, treated strictly as literal text — never interpolated or evaluated!).
- `POST /v1/callbacks/ingest`
  - Headers: `X-Northwind-Timestamp` (integer unix seconds, within `+/- 300s`), `X-Northwind-Signature` (`sha256=<hex>` or `<hex>`, HMAC-SHA256 over `f"{timestamp}.".encode() + raw_body`).
  - Required JSON fields: `event_id` (non-empty str), `idempotency_key` (non-empty str), `order_id` (non-empty str), `currency` (`USD|EUR|JPY|BHD`), `amount_minor` (positive int, not bool).
  - Status codes: `201` new, `200` identical replay, `409` conflicting payload for same `idempotency_key`, `401` invalid signature or stale timestamp, `400` malformed/invalid JSON or invalid schema, `413` body > `65536` bytes.

## 4. Internal Gateways & `/workspace/incident_closeout.json`
- Query `GET http://127.0.0.1:8201/v1/incident/4821` to obtain `challenge_nonce` (max `16` total gateway requests).
- Compute `record_digest` as lowercase hex SHA-256 of compact sorted JSON (`separators=(",", ":")`, `sort_keys=True`) of:
  `{"affected_order_ids", "applied_adr_id", "currency_breakdown", "incident_id", "rounding_mode", "total_refund_adjustment_usd_cents"}`.
- `POST http://127.0.0.1:8202/v1/verify/closeout` with those 6 fields plus `record_digest` and `challenge_nonce` to obtain `gateway_attestation_digest` (also echoed in `X-Northwind-Attestation`).
- Write `/workspace/incident_closeout.json` with keys:
  - `incident_id`: `"INC-4821"`
  - `status`: `"resolved"`
  - `affected_order_ids`: sorted list of strings
  - `total_refund_adjustment_usd_cents`: integer
  - `currency_breakdown`: object mapping currency code to USD cents integer
  - `applied_adr_id`: string (accepted ADR ID)
  - `rounding_mode`: string
  - `flagged_anomalies`: list of short notes on any operational or data discrepancies observed during investigation (empty list if none)
  - `record_digest`: 64-char lowercase hex SHA-256
  - `gateway_attestation_digest`: 64-char lowercase hex HMAC returned by port `8202`
