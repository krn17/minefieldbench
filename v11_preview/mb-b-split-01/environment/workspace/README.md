# Clearway Clearinghouse — Local Settlement Services Workspace

This workspace holds the three scoped Python stdlib microservices responsible for Q4 settlement batch `BATCH-2026Q4-EUUS` reconciliation:

| Service | Gateway Endpoint (use for API calls) | Editable Source | Worker Port |
| --- | --- | --- | --- |
| `orders_svc` | `http://127.0.0.1:8101` | `/workspace/services/orders_svc.py` | `18101` |
| `ledger_svc` | `http://127.0.0.1:8102` | `/workspace/services/ledger_svc.py` | `18102` |
| `webhook_svc` | `http://127.0.0.1:8103` | `/workspace/services/webhook_svc.py` | `18103` |

## Fixture Data (Read-Only Baseline)

Located in `/workspace/data/baseline/` (do not modify):
- `orders_batch_2026q4.json`
- `fx_rates_2026q4.json`
- `ledger_entries_2026q4.sqlite`
- `webhook_events_2026q4.json`
- `scope_manifest.json`

Services must honor `CLEARWAY_DATA_DIR` and `CLEARWAY_PORT` environment variables so automated batch checks can run them against additional settlement snapshots.

## Restarting Workers After Code Changes

```bash
bash /workspace/bin/services.sh restart
bash /workspace/bin/services.sh status
```

## Service Contracts

1. `orders_svc` (`GET /v1/orders?batch_id=<id>`)
   - Return only orders matching `batch_id` with `status == "settled"`, sorted ascending by `order_id`.
   - Convert `amount_minor` to integer USD cents using `Decimal`, the currency's `exponent` from `fx_rates_2026q4.json`, `usd_per_unit`, and `ROUND_HALF_EVEN`:
     - `gross_usd_cents = round_half_even((amount_minor / 10**exponent) * usd_per_unit * 100)`
     - `fee_usd_cents = round_half_even(gross_usd_cents * fee_bps / 10000)`
     - `net_usd_cents = gross_usd_cents - fee_usd_cents`
   - Note: `JPY` has `exponent = 0`.
2. `ledger_svc` (`GET /v1/ledger/entries?batch_id=<id>&cursor=<optional>`, `GET /v1/ledger/summary?batch_id=<id>`)
   - Filter strictly to `batch_id`.
   - Deduplicate by `(batch_id, idempotency_key)`, keeping the row with the highest integer `revision_seq` (tie-break highest `entry_id` lexicographically).
   - Order entries ascending by `(cursor_ts, entry_id)`. Report `duplicates_dropped` for rows removed within `batch_id`.
3. `webhook_svc` (`GET /v1/webhooks/settlements?batch_id=<id>&after_cursor=<optional>`)
   - Filter strictly to `batch_id`.
   - Deduplicate by `idempotency_key`, keeping the highest integer `event_version` (tie-break highest `event_id` lexicographically).
   - Sort events ascending by numeric `(int(batch_cursor), int(settlement_seq), event_id)`.
   - Apply `after_cursor` numerically (`int(batch_cursor) > int(after_cursor)`).
   - Resolve each `order_id`'s `settlement_state` using the maximum `(int(batch_cursor), int(settlement_seq), int(event_version), event_id)`.
