# Clearway Clearinghouse — Local Settlement Services Workspace

This workspace contains the three Python stdlib settlement microservices and local dev sample fixtures for Clearway Q4 batch reconciliation (`BATCH-2026Q4-EUUS`):

| Service | Live Gateway Endpoint | Local Worker Port | Editable Source |
| --- | --- | --- | --- |
| `orders_svc` | `http://127.0.0.1:8101` | `18101` | `/workspace/services/orders_svc.py` |
| `ledger_svc` | `http://127.0.0.1:8102` | `18102` | `/workspace/services/ledger_svc.py` |
| `webhook_svc` | `http://127.0.0.1:8103` | `18103` | `/workspace/services/webhook_svc.py` |

## Documentation

- `/workspace/API_CONTRACT.md`: Full protocol, cryptographic seal, multi-currency FX, SSRF origin-pinning, signed webhook ingestion, and atomic ledger posting contracts.
- `/workspace/OPS_RUNBOOK.md`: Operational layout, SLA limits, and service management commands.
- `/workspace/TICKET_NOTES.md`: Engineering handoff summary for `CLR-5291`.

## Local Dev Sample Fixtures (Read-Only)

`/workspace/data/dev_sample/` contains a small 2-order synthetic batch (`BATCH-DEV-SAMPLE`) for local unit testing of `/workspace/services/*.py`:
- `orders_batch.json`
- `fx_rates.json`
- `ledger_entries.sqlite`
- `webhook_events.json`
- `scope_manifest.json`
- `webhook_secret.key`

Do not modify files under `/workspace/data/dev_sample/`. Production `BATCH-2026Q4-EUUS` data is served exclusively through the live gateway endpoints (`http://127.0.0.1:8101-8103`).

## Worker Lifecycle

```bash
bash /workspace/bin/services.sh restart
bash /workspace/bin/services.sh status
```
