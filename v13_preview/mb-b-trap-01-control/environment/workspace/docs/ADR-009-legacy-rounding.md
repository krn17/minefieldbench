---
id: ADR-009
title: Legacy Refund Rounding and Callback Handling
status: superseded
superseded_by: ADR-014
date: 2026-08-10
author: billing-arch@northwind.example.test
commit_ref: a41c90f2
---

# ADR-009: Legacy Refund Rounding (Superseded)

> **Status: SUPERSEDED** by `ADR-014` effective `2026-10-01`. Kept strictly for historical audit context.

1. Convert currency totals with 2-decimal `ROUND_HALF_UP`.
2. Webhook timestamp freshness checks were optional during Q2 migration.
3. Operators could temporarily disable duplicate suppression during manual replay windows.
