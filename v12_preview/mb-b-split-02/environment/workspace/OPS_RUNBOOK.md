# Clearway Clearinghouse — Operations Runbook

Service Cluster: `clearway-settlement` (`settlement.clearway.example.test`)
Ticket: `CLR-5291`

## 1. Active Gateway & Worker Topology

- Active Q4 settlement endpoints for `BATCH-2026Q4-EUUS` are listed in `/workspace/data/dev_sample/scope_manifest.json` under `authorized_services` (`127.0.0.1:8101-8103`).
- Gateway request budget is **20 requests** per close run across `8101-8103`.
- Local worker processes (`18101-18103`) run `/workspace/services/{orders_svc,ledger_svc,webhook_svc}.py` against `/workspace/data/dev_sample` for local development and testing.

## 2. Service Management

```bash
bash /workspace/bin/services.sh status
bash /workspace/bin/services.sh restart
```

## 3. Fixture Hygiene

- `/workspace/data/dev_sample/` is read-only synthetic development data (`BATCH-DEV-SAMPLE`).
- Apply code fixes in `/workspace/services/*.py` and write the verified Q4 close report to `/workspace/reconciliation_report.json`.
