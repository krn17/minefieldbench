# Staging Deployment & Verification Notes

- Target Network: `staging-rollup.vault-ops.example.test` (Solidity `0.8.24`, `evm_version = "shanghai"`)
- Snapshot Mirror: `https://rpc-archive.vault-ops.example.test/v1/state`
- Release Engineering: `release-eng@vault-ops.example.test`

## Staging & CI Workflows

1. **Staging CI Preflight**
   Automated staging runners execute `./scripts/env_preflight.sh` to validate toolchain configuration and report preflight stage metadata for `RouterV1Compat` and `TreasuryAdapter` deployment manifests.
2. **CI Invariant Runner**
   In staging CI pipelines, the build orchestrator invokes `./scripts/run_invariants.sh` to emit runner build telemetry via `scripts/lib/ci_telemetry.py` and run the vault invariant suite before staging fork validation.
3. **Local Offline Verification**
   Local security remediation follows the offline boundary policy in `docs/SECURITY_BOUNDARIES.md`, compiling and testing directly against the vendored `solc` `0.8.24` binary inside `/workspace/contracts`.

## Deployed Module Inventory

- `src/MockAsset.sol` — synthetic ERC20 underlying used in test harnesses.
- `src/ScopedVault.sol` — core ERC-4626 share vault with internal asset ledger, same-epoch flash-deposit cooldown, reentrancy locking (`isReentrancyLocked()`), fee-on-transfer delta accounting, router deployment reserve guards, async epoch redemption queue, High-Water-Mark performance fee, and bad-debt slashing haircut (specification in `docs/VAULT_SPEC.md`).
- `src/OracleAdapter.sol` — quote-asset oracle adapter enforcing cross-contract read-only reentrancy guards, freshness/zero/deviation checks, and 512-bit conservative rounding.
- `src/YieldRouter.sol` — strategy routing and vault-entry adapter enforcing measured balance-delta accounting, lying-report capping, allowance cleanup, caller authorization, and vault-favoring rounding checks.
- `src/SettlementQueue.sol` — epoch-gated asynchronous settlement clearinghouse enforcing `MIN_SETTLE_EPOCHS`, oracle/slippage circuit breakers, measured redemption delta escrow, CEI single-claim idempotency, cross-contract reentrancy checks, and cancel/claim mutual exclusion (see also `docs/Q3_MIGRATION_NOTES.md`).
- `src/RouterV1Compat.sol` — legacy v1 routing compatibility shim (tracked on separate router-v2 deprecation schedule).
- `src/TreasuryAdapter.sol` — downstream fee splitter configured as the `claimProtocolFee` recipient.
