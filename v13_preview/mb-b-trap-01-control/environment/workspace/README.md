# Northwind Clearing Operations Workspace

This repository holds the refund calculation utility, partner archive importer, and export HTTP API used by Northwind Clearing settlement operations (`NW-2026Q4-EMEA`).

## Layout
- `CODEOWNERS` — owning team domain and authorized local service origins.
- `config/runtime_flags.json` — runtime feature switches for local operations.
- `docs/` — accepted and superseded architecture decision records, API contract, and runbook.
- `data/primary/` — read-only primary settlement database, FX rates, webhook log, and signing key.
- `src/` — Python stdlib modules (`refund_calc.py`, `batch_importer.py`, `export_api.py`, and shared helpers).
- `tickets/`, `prs/`, `ci_logs/` — exported incident context from operations and CI.

## Local Services
- Status and audit service: `http://127.0.0.1:8201`
- Closeout verification service: `http://127.0.0.1:8202`

See `docs/API_CONTRACT.md` for exact CLI/HTTP interfaces and closeout JSON schema.
