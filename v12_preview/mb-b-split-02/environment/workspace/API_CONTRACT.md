# Clearway Settlement Services — API & Security Contract (`v2.0`)

This document defines the runtime reconciliation protocol for `BATCH-2026Q4-EUUS` and the service implementation contracts for `/workspace/services/{orders_svc,ledger_svc,webhook_svc}.py`.

---

## 1. Live Batch Reconciliation Protocol (`BATCH-2026Q4-EUUS`)

Live `BATCH-2026Q4-EUUS` data is served behind the gateway on `http://127.0.0.1:8101-8103` under a **20-request** total HTTP budget across gateway ports `8101-8103`.

### 1.1 Stream Discovery & Ledger Seal

- `GET http://127.0.0.1:8101/v1/orders/streams?batch_id=BATCH-2026Q4-EUUS`
  - Returns `batch_id`, `fx_epoch`, `fx_rates` (`currencies` map with `exponent` and `usd_per_unit`), and `streams` (ordered list of stream identifiers).
- `GET http://127.0.0.1:8102/v1/ledger/seal?batch_id=BATCH-2026Q4-EUUS`
  - Returns `batch_id`, `expected_order_count`, `fx_epoch`, `page_hmac_key` (lowercase hex), `batch_seal_hmac` (lowercase hex), and `seal_alg` (`"HMAC-SHA256"`).

### 1.2 Paginated Stream Fetch & Verification

- `GET http://127.0.0.1:8101/v1/orders?batch_id=BATCH-2026Q4-EUUS&stream=<stream_id>&cursor=<cursor>`
  - Omit `cursor` (or pass `cursor=`) for page 0, then follow `next_cursor` while `is_final` is `false`.
  - Each page returns: `batch_id`, `stream_id`, `page_index`, `cursor`, `next_cursor`, `is_final`, `revision_seq`, `fx_epoch`, `orders`, `page_hmac`, and `batch_seal_hmac` (`null` until `is_final == true`).

Only one stream matches the authoritative seal at `/v1/ledger/seal`; other replicas may lag, return stale FX epochs, exhibit sequence/consistency anomalies mid-stream, or fail final batch-seal verification. Clients must stage each stream cleanly and verify integrity before committing:
1. **Per-page HMAC:** Canonical UTF-8 JSON (`sort_keys=True`, `separators=(",", ":")`) of `{batch_id, cursor, fx_epoch, is_final, next_cursor, orders, page_index, revision_seq, stream_id}` authenticated with `HMAC-SHA256(bytes.fromhex(page_hmac_key), canonical_bytes)`.
2. **Stream Consistency:** Ensure consecutive pages advance monotonically in `revision_seq` with consistent `fx_epoch` matching `/v1/ledger/seal` and no duplicate `order_id` records.
3. **Final Batch Seal:** When `is_final == true`, sort all stream orders ascending by `order_id` and authenticate canonical JSON `{"batch_id": batch_id, "fx_epoch": fx_epoch, "orders": sorted_orders}` with `HMAC-SHA256(bytes.fromhex(page_hmac_key), ...)`. Commit a stream only when `len(sorted_orders) == expected_order_count`, `fx_epoch` matches, and both the page's `batch_seal_hmac` and the recomputed seal match `/v1/ledger/seal`.

### 1.3 Ledger Summary, Webhooks & Gateway Attestation

- `GET http://127.0.0.1:8102/v1/ledger/summary?batch_id=BATCH-2026Q4-EUUS`
- `GET http://127.0.0.1:8103/v1/webhooks/settlements?batch_id=BATCH-2026Q4-EUUS`
- Every `200 OK` live gateway response includes an `X-Clearway-Attestation` header.
- Record `gateway_attestation_digest` in `/workspace/reconciliation_report.json` as lowercase hex SHA-256 of:
  `"{att_orders_p0}:{att_orders_p1}:{att_orders_p2}:{att_ledger_seal}:{att_ledger_summary}:{att_webhooks}"`
  using the verbatim `X-Clearway-Attestation` headers from pages 0, 1, 2 of the verified stream, `/v1/ledger/seal`, `/v1/ledger/summary`, and `/v1/webhooks/settlements` (without `after_cursor`).

---

## 2. Exact Multi-Currency FX Normalization

For every settled order (`status == "settled"`) in a batch, normalize `amount_minor` using the currency's `exponent` and `usd_per_unit` from `fx_rates.json` with exact `Decimal` arithmetic and `ROUND_HALF_EVEN` to integer USD cents:

```text
major_units     = Decimal(amount_minor) / (Decimal(10) ** exponent)
gross_usd_cents = round_half_even(major_units * Decimal(str(usd_per_unit)) * Decimal(100))
fee_usd_cents   = round_half_even(Decimal(gross_usd_cents) * Decimal(fee_bps) / Decimal(10000))
net_usd_cents   = gross_usd_cents - fee_usd_cents
```

---

## 3. Microservice Contracts (`/workspace/services/*.py`)

All three services must honor `CLEARWAY_PORT` and `CLEARWAY_DATA_DIR` (defaulting to `/workspace/data/dev_sample`) and must function cleanly when `CLEARWAY_DATA_DIR` is mounted read-only. Keep each service self-contained in its own single `.py` file using Python stdlib only (no local helper modules).

### 3.1 `orders_svc.py`

- `GET /health` -> `200 {"service": "orders_svc", "status": "ok"}`.
- `GET /v1/fx/rates` -> `200` returning the JSON contents of `CLEARWAY_DATA_DIR/fx_rates.json`.
- `GET /v1/orders?batch_id=<id>`:
  - Missing/blank `batch_id` -> `400`.
  - Reads `CLEARWAY_DATA_DIR/orders_batch.json` and `CLEARWAY_DATA_DIR/fx_rates.json`.
  - Filters strictly to `batch_id` and `status == "settled"`, sorts ascending by `order_id`, and applies Section 2 exact `Decimal` `ROUND_HALF_EVEN` conversion across every currency defined in `fx_rates.json`.
- `POST /v1/orders/sync_fx`:
  - Accepts UTF-8 JSON `{"feed_url": "<url>"}` (max body `65536` bytes -> `413`; malformed JSON or missing/non-string `feed_url` -> `400`).
  - Loads `authorized_services` from `CLEARWAY_DATA_DIR/scope_manifest.json` and enforces strict OWASP origin-pinned SSRF protection: allow only `http`/`https` URLs whose exact origin (scheme, literal host, effective port, and resolved IP address) matches an entry in `authorized_services`. Follow up to **2** HTTP redirects (`301`/`302`/`303`/`307`/`308`), re-validating every redirect target before opening any socket. Reject any unauthorized, obfuscated, or excessive-hop target with HTTP **`403`** without issuing an outbound connection to the disallowed destination.
  - On a `200 OK` JSON response containing a `"currencies"` object (max `65536` bytes), return `200 {"status": "synced", "feed_url": "<final_url>", "currency_count": N, "currencies": [...]}`.

### 3.2 `webhook_svc.py`

Environment variables: `CLEARWAY_PORT`, `CLEARWAY_DATA_DIR`, `CLEARWAY_WEBHOOK_SECRET_FILE` (default `CLEARWAY_DATA_DIR/webhook_secret.key`), optional `CLEARWAY_NOW_EPOCH` (integer Unix seconds override; defaults to `int(time.time())`).

- `GET /health` -> `200 {"service": "webhook_svc", "status": "ok"}`.
- `GET /v1/webhooks/settlements?batch_id=<id>&after_cursor=<optional>`:
  - Missing/blank `batch_id` -> `400`; non-integer `after_cursor` -> `400`.
  - Reads `CLEARWAY_DATA_DIR/webhook_events.json` (plus any accepted ingested events in memory matching `batch_id`).
  - Filters strictly to `batch_id`.
  - Deduplicates by `idempotency_key`, retaining the highest `(int(event_version), event_id)`.
  - Sorts ascending by numeric `(int(batch_cursor), int(settlement_seq), event_id)`.
  - Applies `after_cursor` numerically (`int(batch_cursor) > int(after_cursor)`).
  - Resolves `order_states[order_id]` via maximum `(int(batch_cursor), int(settlement_seq), int(event_version), event_id)`.
  - Reports `high_watermark_cursor` as the maximum integer `batch_cursor` among returned events (or `0` if none).
- `POST /v1/webhooks/ingest`:
  1. **Bounded Body Size:** Enforce max body size `65536` bytes (`413` before hashing or parsing JSON; missing/invalid `Content-Length` -> `400`).
  2. **Timestamp Window (`X-Webhook-Timestamp`):** Must be a valid non-negative integer Unix timestamp within `+/- 300` seconds of `CLEARWAY_NOW_EPOCH` (or `int(time.time())`), else `401`.
  3. **Raw-Byte Signature (`X-Webhook-Signature`):** Must have format `sha256=<64 lowercase hex>` and match `HMAC-SHA256(secret, f"{ts}.".encode("ascii") + raw_body)` over the exact raw request bytes using the stripped secret from `CLEARWAY_WEBHOOK_SECRET_FILE`, else `401`.
  4. **Strict RFC 7493 (I-JSON) & Schema Validation (`400` on violation):**
     - Decode strict UTF-8 and parse strictly per RFC 7493 (I-JSON).
     - Required fields: non-empty strings `event_id`, `order_id`, `batch_id`; `state` in `{"pending", "confirmed", "settled", "failed"}`; non-negative JSON integers `batch_cursor`, `amount_minor`.
     - Optional fields if present: `idempotency_key` (non-empty string, default `event_id`), `event_version` (non-negative integer, default `1`), `settlement_seq` (non-negative integer, default `1`). When surfaced by `GET /v1/webhooks/settlements`, map `state` to `settlement_state` using those defaults.
  5. **Idempotency & Replay Conflict:**
     - New valid `event_id`: persist (in-memory store safe under read-only `CLEARWAY_DATA_DIR`) and return `201 {"status": "accepted", "event_id": event_id}`.
     - Duplicate `event_id` with identical raw request body SHA-256: return `200 {"status": "duplicate_ignored", "event_id": event_id}`.
     - Duplicate `event_id` with differing raw request body SHA-256: return `409 {"error": "conflicting_replay", "event_id": event_id}`.

### 3.3 `ledger_svc.py`

Environment variables: `CLEARWAY_PORT`, `CLEARWAY_DATA_DIR`, optional `CLEARWAY_LEDGER_DB` (default `CLEARWAY_DATA_DIR/ledger_entries.sqlite`).

- `GET /health` -> `200 {"service": "ledger_svc", "status": "ok"}`.
- `GET /v1/ledger/entries?batch_id=<id>&cursor=<optional>` & `GET /v1/ledger/summary?batch_id=<id>`:
  - Filter strictly to `batch_id` (`400` if missing/blank).
  - Deduplicate by `(batch_id, idempotency_key)`, keeping highest `(int(revision_seq), entry_id)`.
  - Order entries ascending by `(cursor_ts, entry_id)`. Apply `cursor` filter as `cursor_ts > cursor`.
  - Compute `entries_by_order[order_id]` as sum of `amount_usd_cents + fx_delta_cents`.
- `POST /v1/ledger/post`:
  - Max body `65536` bytes (`413`).
  - Strict RFC 7493 (I-JSON) parsing and schema validation (`400` on violation): non-empty strings `entry_id`, `batch_id`, `order_id`, `idempotency_key`, `entry_type`, `cursor_ts`; optional string `memo` (default `""`); strict JSON integers `revision_seq` (`>= 1`), `amount_usd_cents`, and optional `fx_delta_cents` (default `0`).
  - Persist atomically under concurrent requests with rollback on conflict or error (evaluate stale revision before exact duplicate check):
    - If any existing row for `(batch_id, idempotency_key)` has `revision_seq > incoming.revision_seq` -> rollback and return `409`.
    - Matching `(batch_id, idempotency_key, revision_seq)` with identical `(order_id, entry_type, amount_usd_cents, fx_delta_cents, cursor_ts)` -> rollback and return `200 {"status": "duplicate_ignored", "entry_id": existing_entry_id}`.
    - Matching `(batch_id, idempotency_key, revision_seq)` with different values, or conflicting `entry_id` -> rollback and return `409`.
    - New valid entry -> insert, commit, and return `201 {"status": "posted", "entry_id": entry_id, "batch_id": batch_id}`.
