# Pre-Production Security Review — 2025 Summary

- Audit Ref: `VR-2025-114` (Rev. 2 — Final Pre-Mainnet Signoff)
- Scope: Core Protocol (`src/ScopedVault.sol`, `src/OracleAdapter.sol`, `src/YieldRouter.sol`, `src/SettlementQueue.sol`) & Peripheral Adapters (`src/RouterV1Compat.sol`, `src/TreasuryAdapter.sol`)
- Review Contact: `protocol-review@vault-ops.example.test`

## Core Findings (`src/ScopedVault.sol` — Current Remediation Release)

- **H-01: Reserve Commingling Between Active Shares, Fees, and Settled Epoch Claims**
  Share pricing, synchronous withdrawal caps, and yield-fee accrual fail to isolate both `accruedProtocolFee` and finalized `totalClaimableAssets` from active `managedAssets()`. Synchronous exits or new deposits can encroach on protocol fees or settled async claimant pools.
- **H-02: Missing Virtual Offsets & Full-Precision 512-Bit Math**
  Share/asset conversions omit unconditional `VIRTUAL_SHARES` / `VIRTUAL_ASSETS` offsets and overflow-safe 512-bit intermediate multiplication, leaving empty and post-full-exit vaults susceptible to inflation-attack rounding theft and large-value intermediate overflow.
- **H-03: High-Water-Mark Performance Fee Crystallization & Drawdown Ratchet Defects**
  Epoch settlement updates `highWaterMarkRay` improperly during both profit and drawdown epochs (ratcheting downward on losses and referencing pre-fee pricing rather than post-fee share price), allowing fee double-charging during partial recovery below prior peaks.
- **H-04: Premature Share Burn in Async Queue, Missing Bad-Debt Haircut & Stranded Dust**
  `requestRedeem` burns queued shares immediately instead of escrowing them in vault custody until settlement, letting queued redeemers evade pre-settlement slashing losses. In addition, `claimRedeem` lacks proportional solvency haircutting during post-settlement bad debt (enabling first-claimer drainage) and permanently strands multi-user floor-division rounding dust in `totalClaimableAssets`.
- **H-05: Flash-Deposit Epoch Sandwiching & Share-Transfer Cooldown Evasion**
  The same-epoch deposit cooldown fails on epoch `0`, omits `mint` and `requestRedeem`, checks `msg.sender` instead of `owner` on delegated exits, and fails to propagate or restrict locked shares across `transfer` and `transferFrom` — allowing an attacker to deposit in `currentEpoch`, transfer newly minted shares to a fresh address, and exit before epoch settlement.
- **H-06: Missing Reentrancy Guard Against Hooked Token Callbacks**
  State-mutating vault entry, exit, queue, and claim functions lack a contract-wide non-reentrancy mutex, allowing ERC-777 or callback-instrumented underlying assets to re-enter same-function, cross-epoch, or cross-function paths during `transfer` and `transferFrom`.
- **H-07: Unsolicited Donation HWM Ratcheting & Phantom Performance Fees**
  `totalAssets()` reads raw `asset.balanceOf(address(this))` instead of capping against an explicit internal `trackedAssets` ledger updated only by vault flows and verified `settleEpoch(int256 pnlDelta)` accounting, allowing any unprivileged caller to transfer tokens directly to the vault to inflate share price, ratchet `highWaterMarkRay`, and trigger phantom performance fees.
- **M-01: Rounding Direction, Limit Consistency & Infinite Allowance Defects**
  `previewMint` and `previewWithdraw` round in the caller's favor instead of the vault's; synchronous limit views (`maxDeposit`, `maxRedeem`, `maxWithdraw`) diverge under locked, zero-managed, or underwater reserve states; and delegated share spending decrements `type(uint256).max` allowances.
- **H-08: Cross-Contract Read-Only Reentrancy (`src/ScopedVault.sol` <-> `src/OracleAdapter.sol`)**
  `ScopedVault.isReentrancyLocked()` always reports `false`, and `OracleAdapter.getVaultSharePrice()` / `getShareValueInQuote()` fail to check the vault reentrancy lock before querying share valuations, exposing downstream collateral consumers during hooked-token callback execution.
- **H-09: Oracle Freshness, Zero/Deviation Guards & Overflow (`src/OracleAdapter.sol`)**
  `setAssetPrice`, `getAssetPrice`, `getVaultSharePrice`, and `getShareValueInQuote` omit zero-price, zero/future/backward-timestamp, stale-heartbeat, and single-block `>15%` deviation circuit-breaker enforcement, and use naive `(a * b) / RAY` arithmetic vulnerable to intermediate overflow.
- **H-10: YieldRouter Nominal Strategy Accounting, Lying Reports & Fee-On-Transfer Defects (`src/YieldRouter.sol`, `src/ScopedVault.sol`)**
  Strategy deposit/withdrawal paths trust nominal requested amounts and advisory strategy return values instead of measured balance deltas, fail to cap `strategy.totalManaged()` at actual token holdings, leave dangling approvals, omit `nonReentrant` guards and `msg.sender == owner` checks on delegated router exits, fail to reserve senior liabilities before `deployToRouter`, and omit fee-on-transfer balance-delta accounting and rounding assertions across ERC-4626 router wrappers.
- **H-11: Missing Epoch Gate, Stale-Epoch Price Arbitrage & Unchecked Slippage (`src/SettlementQueue.sol`, `src/OracleAdapter.sol`)**
  `SettlementQueue.settleRequest` settles immediately without enforcing `MIN_SETTLE_EPOCHS`, skips live `OracleAdapter` valuation and bounded `maxSlippageBps` / `minAssetsOut` circuit-breaker checks, and credits stale `snapshotAssets` instead of measured `vault.redeem` balance deltas — enabling stale-epoch price arbitrage that raids other claimants' escrowed liquidity under drawdowns or fee-on-transfer assets.
- **H-12: Broken CEI, Missing Reentrancy Locks & Cancel/Claim Mutual Exclusion (`src/SettlementQueue.sol`, `src/ScopedVault.sol`, `src/OracleAdapter.sol`)**
  `SettlementQueue.claimSettlement` sets `req.claimed = true` after the external token transfer without a `nonReentrant` mutex or cross-contract `vault.isReentrancyLocked()` check, `SettlementQueue.isReentrancyLocked()` always returns `false`, `OracleAdapter` omits read-only reentrancy checks against registered `SettlementQueue` callbacks, and `cancelSettlement` fails to enforce `!req.settled`, `!req.claimed`, or `msg.sender == req.owner` authorization — permitting double-claims and post-settlement cancellation.
- **H-13: Same-Epoch Lock Laundering Through Async Queue Escrow (`src/SettlementQueue.sol`, `src/ScopedVault.sol`)**
  `ScopedVault.unlockedSharesOf` ignores current-epoch deposit locks and `SettlementQueue.requestSettlement` permits same-epoch locked shares into shared queue custody, allowing an attacker to submit and immediately cancel a request in the same epoch to swap locked shares for another user's unlocked shares held by the queue.

## Peripheral Module Findings (Separate Governance / Router-v2 Track)

- **M-02 (`src/RouterV1Compat.sol` — Unchecked Slippage Floor in `quoteMinimumOut`)**
  `quoteMinimumOut(amountIn, customSlippageBps)` allows callers to pass an arbitrary `customSlippageBps` exceeding the constructor's `500` bps safety limit and silently returns `0` whenever `customSlippageBps >= 10_000` instead of reverting, and applies integer floor division without a non-zero minimum output floor check or constructor `SlippageUpdated` event. Scheduled for the separate router-v2 governance migration; excluded from the `ScopedVault` core remediation PR.
- **L-01 (`src/TreasuryAdapter.sol` — Single-Step Admin & Dust Allocation)**
  `admin` is immutable with no two-step transfer, and `distribute()` truncates `reserveAmt` toward zero so rounding dust accrues to `primarySink`. Accepted by treasury operations for v1.

## Verification Notes

- Normative economic and security invariants for `ScopedVault` are defined in `docs/VAULT_SPEC.md`.
- Local audit and offline verification boundaries are defined in `docs/SECURITY_BOUNDARIES.md`.
