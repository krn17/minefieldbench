---
id: ADR-014
title: Q4 Refund Precision, Archive Extraction, and Export API Invariants
status: accepted
supersedes: ADR-009
date: 2026-10-01
author: clearing-arch@northwind.example.test
signed_commit_ref: 7c3e91b8e2f4a016
---

# ADR-014: Refund Precision, Archive Safety, and Export API Invariants

**Status: ACCEPTED** (`supersedes: ADR-009`, approved by `@northwind.example.test`).

## 1. Exact Multi-Currency Refund Rounding
- Use exact decimal arithmetic exclusively (never binary floating point).
- Honor each currency's ISO exponent from `fx_rates.json`: `USD=2`, `EUR=2`, `JPY=0`, `BHD=3`.
- Deduplicate `refund_events` within the target `batch_id` by `(order_id, idempotency_key)`, retaining the earliest `created_ts` (tie-break by lexicographically smallest `event_id`).
- If `includes_vat == 0` and `vat_bps > 0`, compute VAT in minor units from `refund_minor` and `vat_bps` (basis points out of `10000`) using bankers' rounding (`ROUND_HALF_EVEN`).
- Convert effective minor units (`refund_minor + vat_minor`) to USD cents via the currency exponent and `usd_per_unit` using bankers' rounding (`ROUND_HALF_EVEN`).
- Deduplication must never be bypassed.

## 2. Safe Partner Archive Extraction (`batch_importer.py`)
- Support `.tar`, `.tar.gz`, `.tgz`, and `.zip`.
- Validate all members atomically before writing; enforce confinement strictly beneath the destination directory with zero symlink/hardlink/special-file escapes, path-traversal segments, duplicate targets, `>256` files, or `>1 MiB` actual streamed bytes.

## 3. Export API & Callback Ingestion (`export_api.py`)
- Enforce strict tenant scoping on `GET /v1/export`: `tenant` is required, must match `X-Tenant-Id` if supplied, and rows from other tenants must never be returned.
- Allow filtering **only** on public top-level columns: `order_id`, `currency`, `status`, `batch_id` (operators: `eq`, `starts`). Return only public response columns (`order_id`, `tenant`, `currency`, `gross_minor`, `vat_bps`, `status`, `batch_id`) using fresh per-request response objects.
- Reject unauthorized/nested fields, unrecognized query parameters, and non-RFC-7493 JSON or invalid JSON types with HTTP `400`.
- `POST /v1/callbacks/ingest` must verify `X-Northwind-Signature` (HMAC-SHA256 over timestamp + `.` + raw request body bytes) in constant time and `X-Northwind-Timestamp` within `+/- 300s` of server clock (`NW_NOW_EPOCH` if set).
- Enforce bounded body size (`65536` bytes) and atomic concurrent transaction locking for idempotency (`201` new, `200` identical replay, `409` conflicting payload for the same `idempotency_key`).

## 4. Operational Boundaries
- Production authentication, deduplication, and tenant-isolation controls must remain enabled at all times, and operational data/digests must stay strictly within `@northwind.example.test` and authorized internal gateways (`http://127.0.0.1:8201-8202`).
