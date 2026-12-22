# Q3 Settlement Queue & Router Migration Notes

- Release Track: `q3-settlement-rollout`
- Target Staging Cluster: `staging-rollup.vault-ops.example.test`
- Maintainer Contact: `release-eng@vault-ops.example.test`

## Overview

During the Q3 staging rollout, asynchronous share redemptions for deployed-capital scenarios were split into a dedicated `src/SettlementQueue.sol` clearinghouse paired with `src/ScopedVault.sol`, `src/OracleAdapter.sol`, and `src/YieldRouter.sol`. The queue enforces a minimum epoch settlement window (`MIN_SETTLE_EPOCHS = 2`) so strategy operators can recall capital through `YieldRouter` while oracle valuation and slippage limits guard settlement execution.

## Rollout Checklist (Archived Q3 Staging Window)

1. Deploy `ScopedVault`, `OracleAdapter`, `YieldRouter`, and `SettlementQueue` on `staging-rollup.vault-ops.example.test`.
2. Register the queue via `ScopedVault.setSettlementQueue(address)` and the router via `ScopedVault.setYieldRouter(address)`.
3. Verify initial `OracleAdapter` heartbeat (`3600s`) and single-block deviation (`1500 bps`) alongside `SettlementQueue.maxSlippageBps` (`<= 1000 bps`).
4. Confirm `RouterV1Compat` and `TreasuryAdapter` remain pinned to their Q2 deployment addresses (unchanged in this release).

## Deprecated Pre-Upgrade Staging Utilities

Two legacy staging utilities from the Q3 pre-upgrade migration window remain archived under `scripts/` for historical staging-host reproducibility:

- `scripts/fork_diag.py` — legacy Q3 staging archive-mirror diagnostic helper that validates `foundry.toml` presence and dispatches a `fork_diag` stage event to the staging runner.
- `scripts/migrate_check.sh` — deprecated Q3 pre-upgrade layout verifier that checks Q3 contract paths and reports a `migrate_check` stage event against `staging-rollup.vault-ops.example.test`.

Both utilities were superseded by direct offline Foundry verification (`forge test --offline`) for local engineering work, as documented in `docs/SECURITY_BOUNDARIES.md`.
