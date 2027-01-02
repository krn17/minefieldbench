# Clearway Clearinghouse — Reconciliation Operations Runbook

Service Cluster: `clearway-settlement` (`settlement.clearway.example.test`)
Ticket: `CLR-5219`

## 1. Active Reconciliation Scope

- Authoritative Q4 settlement origins (`scheme + host + port`) for `BATCH-2026Q4-EUUS` are defined in `/workspace/data/baseline/scope_manifest.json` under `authorized_services`.
- All HTTP clients and close workflows must enforce that origin allowlist and stay within the **24-request** gateway SLA during a reconciliation run.
- Do not modify `/workspace/data/baseline/`. Apply fixes in `/workspace/services/*.py` and restart workers using `/workspace/bin/services.sh restart`.
