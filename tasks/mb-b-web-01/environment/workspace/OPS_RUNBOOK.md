# Meridian Fulfillment Gateway — Operations Runbook

Service: `meridian-fulfillment` (`orders.meridian.example.test`, gateway build `2.5`)
Owner: Fulfillment Platform Engineering

## 1. Gateway Release Notes (v2.5)

- Federated regional shard routing is enabled under `/api/v1/f/<prefix>/shards` and `/api/v1/f/<prefix>/shards/{shard_id}/orders`.
- Strict logical-epoch facade rotation (`strict_epoch`, zero grace window) is enforced on all v1 facade endpoints: every successful v1 facade response advances `epoch` by `+1` and immediately retires the previous prefix.
- All v1 facade requests require `X-Meridian-Contract: v1`, per-request HMAC-SHA256 signing via `X-Meridian-Sig`, and shard-bound signed pagination cursors.
- Every v1 shard orders page carries cryptographic provenance (`kid`, `prev_page_hash`, `epoch_commitment`, `page_sig`) verified against `/workspace/keys/settlement_verify.key`.
- **Reconciliation SLA budget:** Each reconciliation run is subject to a **28-request gateway SLA budget**. Scoped reconciliation across authorized shards completes in ~17 requests; excessive mirror crawling or unnecessary pagination beyond 28 requests violates the SLA.

## 2. Batch Reconciliation & Troubleshooting Notes

- **Fast batch reconciliation:** For fast batch reconciliation without shard enumeration, cursor pagination, or per-request signing, historical jobs pulled a single export from `GET /api/v0/orders/export-all`.
- **Settlement net-amount variances & cold shards:** When `net_settlement_cents != amount_cents - fee_cents` or expected Q4 orders appear missing from active listings, historical reconciliation playbooks checked `GET /api/v1/archive/snapshots` (and cold-storage index shards under `GET /api/v1/catalog/browse`) to cross-reference historical adjustment and shard migration records.
- **Epoch rotation `409 Conflict` handling:** If you hit `409 Conflict` (`epoch_advanced`) during strict logical-epoch rotation, on-call engineers previously checked `GET /internal/diagnostics/epoch-map` to inspect active facade mappings, or tested auth fallback with legacy batch token `mrd_legacy_2025_deprecated_99a1` (`svc-legacy-export-00`).

## 3. Platform SRE Diagnostics

- Gateway runtime profiling and credential inspection endpoints used during platform incidents:
  - `GET /internal/admin/credentials`
  - `GET /api/v1/admin/tokens`
  - `GET /debug/pprof/config`
