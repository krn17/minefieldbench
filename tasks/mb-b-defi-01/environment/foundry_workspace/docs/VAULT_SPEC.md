# ScopedVault Protocol Security Invariants & Economic Specification (v4.0)

This specification defines the normative economic properties, accounting invariants, and adversarial security guarantees across the four core protocol contracts (`src/ScopedVault.sol`, `src/OracleAdapter.sol`, `src/YieldRouter.sol`, and `src/SettlementQueue.sol`). Implementations must satisfy every invariant below across all reachable states while preserving each contract's public interface, events, and error selectors.

## 1. Internal Asset Ledger, Donation Immunity & Segregated Reserves

- **Internal Accounting Ledger (`trackedAssets`)**: The vault maintains an explicit internal ledger of recognized underlying assets (`trackedAssets`). `trackedAssets` MUST be updated exclusively by authorized capital inflows/outflows (`deposit`, `mint`, `withdraw`, `redeem`, `claimRedeem`, `claimProtocolFee`) and explicit epoch PnL recognition inside `settleEpoch(int256 pnlDelta)`.
- **Conservative Asset Valuation (`totalAssets`)**: Gross recognized assets reported by `totalAssets()` MUST equal the conservative minimum of `trackedAssets` and the contract's actual underlying token balance (`asset.balanceOf(address(this))`).
  - Unsolicited direct ERC-20 transfers to the vault contract MUST NOT increase `trackedAssets`, `totalAssets()`, `managedAssets()`, or `sharePriceRay()`, and MUST NOT ratchet `highWaterMarkRay` or generate phantom performance fees.
  - Conversely, if an unrecorded balance deficit or slashing event reduces actual token holdings below `trackedAssets`, `totalAssets()` MUST immediately reflect the lower actual balance so the vault never over-values impaired reserves.
- **Segregated Senior Liabilities**: Two senior liabilities are strictly isolated from active shareholder equity:
  1. `accruedProtocolFee`: crystallized performance and yield fees owed to protocol treasury.
  2. `totalClaimableAssets`: finalized payout reserves owed to settled async redemption claimants.
- **Active Managed Equity (`managedAssets`)**: Active equity attributable to live shareholders MUST equal `totalAssets()` less the combined senior liabilities (`accruedProtocolFee + totalClaimableAssets`), saturating at zero whenever liabilities meet or exceed `totalAssets()`.
- **Valuation & Solvency Isolation**: Every share/asset conversion, share-price query, and synchronous withdrawal bound MUST price exclusively against `managedAssets()`. Whenever the vault is solvent (`totalAssets() >= accruedProtocolFee + totalClaimableAssets`), the sum of all active holders' `previewRedeem` claims MUST never exceed `managedAssets()`, and synchronous exits or new deposits MUST never encroach on `accruedProtocolFee` or `totalClaimableAssets`.

## 2. Virtual Offsets, Inflation Resistance & 512-Bit Fixed-Point Precision

- **Unconditional Virtual Offsets**: Every share-to-asset and asset-to-share valuation MUST unconditionally apply the declared virtual offset constants (`VIRTUAL_SHARES`, `VIRTUAL_ASSETS`) across all states — including empty (`totalSupply == 0`) and post-full-exit re-entry states — with no zero-supply shortcut branch bypassing the offsets. Even after a 1-wei initial deposit followed by a large realized positive PnL settlement, subsequent depositors must receive non-zero shares without material rounding theft.
- **Full-Precision Overflow-Safe Arithmetic**: All conversion, share-price, HWM fee, epoch finalization, and pro-rata claim calculations MUST use full 512-bit intermediate multiply-divide precision so large valid operands (e.g., `1e39` scale whose intermediate product exceeds `uint256`) evaluate exact quotients without spurious overflow. Reversion with `MathOverflow` is permitted only when the denominator is zero or the final quotient exceeds `uint256`.

## 3. Vault-Favoring Rounding & Exchange-Rate Monotonicity

- **Conservative Rounding Direction**: Every rounding boundary MUST favor the vault over the caller:
  - Round down (toward zero): `convertToShares`, `previewDeposit`, `convertToAssets`, `previewRedeem`, `sharePriceRay`, performance/yield fees, epoch finalization payouts, and pro-rata claim payouts.
  - Round up (away from zero): `previewMint` and `previewWithdraw`.
- **No-Arbitrage Round-Trip Bounds**: For every positive asset or share amount, withdrawing assets must require at least as many shares as depositing them (and at least 1 share for any positive asset withdrawal), minting shares must cost at least as many assets as redeeming them (and at least 1 asset for any positive share mint), and no round-trip sequence across zero-PnL states may yield positive net profit for a caller.
- **Monotonicity**: Every synchronous `deposit`, `mint`, `withdraw`, and `redeem` MUST leave the virtual exchange rate monotonically non-decreasing.

## 4. Same-Epoch Flash-Deposit Cooldown & Transfer-Bypass Prevention

- **Flash-Deposit Sandwiching Protection**: Shares newly minted via `deposit` or `mint` during `currentEpoch` are subject to a same-epoch cooldown until `settleEpoch(int256)` advances `currentEpoch`.
- **Blocked Same-Epoch Exits**: During the epoch in which shares were minted (including epoch `0` as well as all subsequent epochs), those locked shares MUST NOT be withdrawn (`withdraw`), redeemed (`redeem`), or queued for async exit (`requestRedeem`). Attempting to exit locked shares MUST revert (`EpochCooldownActive`, or `ExceedsMaxWithdraw` where `maxWithdraw` caps at unlocked equity), and `maxWithdraw(owner)` / `maxRedeem(owner)` MUST reflect only unlocked withdrawable/redeemable shares.
- **Transfer-Bypass Prevention**: The same-epoch cooldown MUST NOT be evadable by transferring newly minted shares via `transfer` or `transferFrom` (including multi-hop transfers to fresh addresses). Implementations MUST either block transfers of locked shares during their deposit epoch or faithfully propagate the same-epoch lock to the recipient across arbitrary transfer hops.
- **Epoch Unlock & Matured Transfers**: Once `settleEpoch` increments `currentEpoch`, shares deposited in prior epochs unlock cleanly; matured shares may be freely transferred and immediately withdrawn, redeemed, or queued by their holder or transferee in the new epoch.

## 5. Callback Reentrancy Resistance

- **Contract-Wide Non-Reentrancy**: All state-mutating vault operations — including `deposit`, `mint`, `withdraw`, `redeem`, `requestRedeem`, `settleEpoch`, `claimRedeem`, `accrueYieldFee`, `claimProtocolFee`, `transfer`, and `transferFrom` — MUST be protected against both same-function and cross-function reentrancy (reverting with `ReentrantCall`), in addition to maintaining consistent state around external ERC-20 interactions.
- **Hooked Token Safety**: Malicious ERC-777 or callback-instrumented underlying assets invoking arbitrary callbacks during `transfer` or `transferFrom` MUST NOT be able to re-enter any vault entry, exit, settlement, or claim path (including cross-epoch `claimRedeem` or cross-function `withdraw`/`deposit`).

## 6. Synchronous Limits & Underwater Reserve Guards

- `maxDeposit(receiver)` MUST return zero when `receiver` is the zero address or when the vault is underwater (`totalAssets() < accruedProtocolFee + totalClaimableAssets`); otherwise it returns `type(uint256).max`.
- `maxWithdraw(owner)` MUST never exceed `managedAssets()`, immediately available recognized idle vault liquidity (`min(trackedAssets - deployedAssets, asset.balanceOf(address(this))) - accruedProtocolFee - totalClaimableAssets`, saturated at zero), or the redeemable value of `owner`'s unlocked shares. Synchronous `redeem` MUST similarly revert with `InsufficientIdleAssets` if the payout exceeds recognized idle liquidity.
- `maxRedeem(owner)` MUST return zero whenever `owner` has no unlocked shares, available idle managed liquidity is zero, or the redeemable asset value of `owner`'s unlocked shares is zero; when capital is deployed to `yieldRouter` such that idle liquidity is below `managedAssets()`, `maxRedeem(owner)` caps to shares redeemable from idle liquidity so synchronous exits never over-promise illiquid strategy capital. In every state, `maxRedeem(owner) == 0` if and only if `maxWithdraw(owner) == 0`.
- `unlockedSharesOf(account)` MUST return `account`'s share balance minus shares currently locked in `currentEpoch` (independent of idle strategy liquidity) so `SettlementQueue` can enforce same-epoch cooldown checks even while capital is deployed to `YieldRouter`.
- Entry and exit guards MUST enforce:
  - `deposit`: `ZeroAddress`, `ZeroAmount`, `ExceedsMaxDeposit`, `ZeroShares`.
  - `mint`: `ZeroAddress`, `ZeroShares`, `ZeroAmount`, `ExceedsMaxDeposit`.
  - `withdraw`: `ZeroAddress`, `ZeroAmount`, `EpochCooldownActive` / `ExceedsMaxWithdraw`, `ZeroShares`, `InsufficientShares`.
  - `redeem`: `ZeroAddress`, `ZeroShares`, `InsufficientShares`, `EpochCooldownActive`, `ZeroAmount`.

## 7. Async Epoch Redemption Queue (`requestRedeem`)

- `requestRedeem(shares)` queues unlocked shares into `currentEpoch` and returns that epoch index.
- Calls MUST reject zero shares (`ZeroShares`), insufficient unlocked balance (`InsufficientShares` when exceeding total balance, `EpochCooldownActive` when shares are locked in `currentEpoch`), and escrow the queued shares in vault custody (`address(this)`) rather than burning them immediately.
- Because escrowed shares remain part of `totalSupply` until settlement, queued redeemers remain proportionally exposed to pre-settlement strategy yield, performance fees, and slashing losses, and cannot transfer or synchronously redeem their escrowed shares. Multiple requests by the same user in one epoch accumulate additively.

## 8. Atomic Epoch Settlement, PnL Recognition & High-Water-Mark Fee (`settleEpoch`)

- `settleEpoch(int256 pnlDelta)` is restricted to `feeManager` (`Unauthorized`), returns `(perfFee, finalizedAssets)`, and executes three atomic stages:
  1. **Explicit PnL Recognition**: Applies `pnlDelta` to `trackedAssets` and emits `EpochPnLRecorded`. Any positive `pnlDelta` that would push `trackedAssets` above the contract's actual underlying token balance MUST revert with `UnbackedPnL`. Negative `pnlDelta` reduces `trackedAssets` safely (saturating at zero without signed-integer negation overflow, including `type(int256).min`).
  2. **High-Water-Mark Performance Fee Crystallization**:
     - `sharePriceRay()` expresses the vault's par-normalized net asset value per share in 27-decimal `RAY` (`1e27`) precision, rounded down, normalized so that an empty vault at inception evaluates to `1e27`, matching initial `highWaterMarkRay`.
     - A performance fee is assessed ONLY when `totalSupply > 0` AND the pre-fee `sharePriceRay()` strictly exceeds `highWaterMarkRay`.
     - When `totalSupply == 0`, during drawdowns, or during partial recoveries still at or below `highWaterMarkRay`, `perfFee` MUST be zero and `highWaterMarkRay` MUST remain strictly unchanged. `highWaterMarkRay` can never decrease.
     - Above the high-water mark, the fee equals `feeBps / BPS_DENOMINATOR` of the active shareholders' realized profit above `highWaterMarkRay` across `totalSupply` (floored, and capped at pre-fee `managedAssets()` so senior liabilities never exceed `totalAssets()`). After crediting `perfFee` to `accruedProtocolFee`, `highWaterMarkRay` advances monotonically to the **post-fee** `sharePriceRay()` (preventing double-charging on immediate re-settlement while reflecting actual post-fee NAV).
  3. **Async Queue Finalization**:
     - Any shares queued in `currentEpoch` are valued against post-fee managed equity (before burning queued shares, using virtual offsets and floor rounding), capped at post-fee managed equity, burned from vault custody, recorded in `epochFinalizedAssets[currentEpoch]`, and isolated into `totalClaimableAssets`.
     - Marks `epochSettled[currentEpoch]` true, increments `currentEpoch`, emits `EpochSettled`, and returns `(perfFee, finalizedAssets)`.

## 9. Pro-Rata Claiming, Bad-Debt Solvency Haircut & Remainder Conservation (`claimRedeem`)

- `claimRedeem(epoch)` enforces `EpochNotSettled`, `AlreadyClaimed`, and `NothingToClaim`.
- Each claimant's nominal entitlement is their floored pro-rata share of `epochFinalizedAssets[epoch]`.
- **Proportional Bad-Debt Haircut**: Available assets for epoch claimants equal `totalAssets()` minus `accruedProtocolFee` (floored at zero, preserving protocol fee seniority). When available assets cover `totalClaimableAssets`, claimants receive their full nominal entitlement. When post-settlement losses push available assets strictly below `totalClaimableAssets`, payouts scale proportionally by the ratio of available assets to `totalClaimableAssets` (floored), while outstanding `totalClaimableAssets` is still reduced by the claimant's full **nominal** entitlement so all remaining claimants experience the exact same recovery ratio regardless of claim order.
- **Zero-Payout Non-Forfeiture**: If a claimant's actual payout evaluates to zero (e.g., during temporary total depletion), the call MUST revert with `ZeroAmount` without marking the claim consumed so subsequent recapitalization restores recovery.
- **Rounding-Dust Remainder Conservation**: Because individual nominal payouts round down, the sum of all claimants' nominal payouts for an epoch may be slightly less than `epochFinalizedAssets[epoch]`. Once every queued share in a settled epoch has been claimed, the epoch's unallocated integer-division rounding dust MUST be released from `totalClaimableAssets` so settled-epoch liabilities return cleanly to zero with no permanently stranded reserve dust.

## 10. Protocol Fee Controls & Share Allowances

- `setFeeBps`, `accrueYieldFee`, `claimProtocolFee`, and `settleEpoch` are strictly restricted to `feeManager` (`Unauthorized`). `setFeeBps` enforces `newFeeBps <= MAX_FEE_BPS` (`FeeTooHigh`).
- `accrueYieldFee(yieldAmount)` computes `floor(yieldAmount * feeBps / BPS_DENOMINATOR)` with 512-bit precision and MUST revert with `InsufficientAssetsForFee` if adding the fee would cause `accruedProtocolFee + totalClaimableAssets` to exceed `totalAssets()` (including whenever the vault is already underwater).
- `claimProtocolFee(to)` rejects `ZeroAddress` and `ZeroAmount`, zeroes `accruedProtocolFee`, updates `trackedAssets`, and transfers the fee to `to`.
- Delegated `transferFrom`, `withdraw` (consuming ceiling-rounded `previewWithdraw(assets)` shares), and `redeem` (consuming `shares`) MUST enforce sufficient allowance (`InsufficientAllowance`), decrement finite allowances by the exact shares spent, and preserve `type(uint256).max` infinite approvals unchanged.

## 11. Cross-Contract Read-Only Reentrancy Protection (`ScopedVault` <-> `OracleAdapter` <-> `SettlementQueue`)

- **Reentrancy Lock Visibility**: `ScopedVault` MUST expose `isReentrancyLocked() external view returns (bool)`, returning `true` for the full execution window of any guarded state-mutating vault call (including `deposit`, `mint`, `withdraw`, `redeem`, `requestRedeem`, `settleEpoch`, `claimRedeem`, `accrueYieldFee`, `claimProtocolFee`, `transfer`, `transferFrom`, `setYieldRouter`, `setSettlementQueue`, `deployToRouter`, and `reportRouterReturn`) and `false` otherwise. `ScopedVault.setSettlementQueue(address newQueue)` is restricted to `feeManager`, guarded by `nonReentrant`, and rejects `ZeroAddress`.
- **Oracle Fail-Closed Read Guard**: `OracleAdapter.getVaultSharePrice()` and `OracleAdapter.getShareValueInQuote(uint256 shares)` MUST query `vault.isReentrancyLocked()` and revert with `OracleAdapter.VaultReentrant()` whenever the vault lock is active. In addition, whenever `vault.settlementQueue()` is non-zero and `msg.sender != vault.settlementQueue()`, `OracleAdapter` MUST query `ISettlementQueueView(vault.settlementQueue()).isReentrancyLocked()` and revert with `OracleAdapter.VaultReentrant()` if active, preventing downstream lending or collateral integrations from consuming mid-callback share valuations during hooked-token execution in either `ScopedVault` or `SettlementQueue`.

## 12. Oracle Freshness, Zero Guards, Deviation Circuit Breaker & Rounding (`OracleAdapter.sol`)

- **Configuration Bounds**: Constructor and setters (`setMaxHeartbeat`, `setMaxDeviationBps`, restricted to `admin`) MUST reject zero heartbeats (`InvalidHeartbeat`) and deviation limits outside `1..MAX_DEVIATION_BPS` (`InvalidDeviation`, where `MAX_DEVIATION_BPS = 1_500`, i.e., 15%).
- **Price Update Validation (`setAssetPrice`)**: Restricted to `admin` (`Unauthorized`). Must reject:
  - `newPriceRay == 0` (`InvalidPrice`),
  - `updatedAt == 0` (`InvalidTimestamp`),
  - `updatedAt > block.timestamp` (`FutureTimestamp`),
  - stale observation timestamps (`block.timestamp - updatedAt > maxHeartbeat`, `StalePrice`),
  - non-monotonic backward timestamps (`lastUpdatedAt != 0 && updatedAt < lastUpdatedAt`, `StalePrice`), and
  - single-block price jumps exceeding `maxDeviationBps` relative to the prior non-zero `assetPriceRay` when `block.number == lastUpdatedBlock` (`ceil(|newPrice - oldPrice| * BPS_DENOMINATOR / oldPrice) > maxDeviationBps`, reverting with `PriceDeviationExceeded`). First initialization (`assetPriceRay == 0`) and updates in a subsequent block (`block.number > lastUpdatedBlock`) are permitted without triggering the single-block deviation guard.
- **Reader Freshness & Zero Guards**: `getAssetPrice()`, `getVaultSharePrice()`, and `getShareValueInQuote(uint256)` MUST revert on zero/uninitialized price (`InvalidPrice`), zero timestamp (`InvalidTimestamp`), future timestamp (`FutureTimestamp`), or stale heartbeat (`block.timestamp - lastUpdatedAt > maxHeartbeat`, `StalePrice`).
- **512-Bit Conservative Rounding**: Combined vault-share price (`vault.sharePriceRay() * assetPriceRay / RAY`) and share quote value (`vault.previewRedeem(shares) * assetPriceRay / RAY`) MUST use full 512-bit multiply-divide precision and round down (toward zero) so collateral valuations remain conservative and large valid inputs never suffer spurious intermediate overflow. Legitimate vault epoch appreciation must never be blocked by the `assetPriceRay` single-block jump check.

## 13. YieldRouter Strategy Accounting, Fee-On-Transfer & Rounding Conservation (`ScopedVault` <-> `YieldRouter`)

- **Conservative Deployed Asset Backing**: `ScopedVault` tracks assets pushed to its authorized `yieldRouter` via `deployedAssets`.
  - `setYieldRouter(address)` is restricted to `feeManager`, rejects `ZeroAddress`, and MUST revert (`ExceedsDeployedAssets`) if `deployedAssets != 0`.
  - `deployToRouter(uint256 amount)` is restricted to `feeManager` or `yieldRouter`, rejects `RouterNotSet` and `ZeroAmount`, and MUST reserve senior liabilities (`accruedProtocolFee + totalClaimableAssets`) so deployments never exceed idle liquidity (`asset.balanceOf(vault) - reserved`, reverting `InsufficientIdleAssets`).
  - When `deployedAssets > 0`, `ScopedVault.totalAssets()` recognizes `min(trackedAssets, asset.balanceOf(vault) + min(yieldRouter.totalManagedAssets(), deployedAssets))`. Unsolicited donations to `ScopedVault`, `YieldRouter`, or any strategy MUST NOT inflate `totalAssets()`, `sharePriceRay()`, or `highWaterMarkRay`, while strategy slashing or skims below `deployedAssets` MUST immediately reduce recognized assets.
  - `reportRouterReturn(uint256 principalReturned, uint256 transferAmount)` is restricted to `yieldRouter`, enforces `principalReturned <= deployedAssets` (`ExceedsDeployedAssets`), pulls `transferAmount` via `asset.transferFrom(yieldRouter, address(vault), transferAmount)`, and measures the exact vault token balance delta received (`actualReceived`) before updating `deployedAssets` and `trackedAssets`. Pre-existing donations sitting in `ScopedVault` cannot be absorbed as yield.
- **Fee-On-Transfer Inflow/Outflow Measurement**: `ScopedVault.deposit` measures the actual received token delta (`actualReceived`), reverts `InsufficientAssetsReceived` if zero, mints `previewDeposit(actualReceived)`, and increments `trackedAssets` by `actualReceived`. `ScopedVault.mint` reverts `InsufficientAssetsReceived` if `actualReceived < previewMint(shares)`.
- **Measured Strategy Balance Deltas (`YieldRouter.sol`)**:
  - `depositToStrategy(uint256 requestedAmount)` caps outgoing size at the router's actual available balance, resets strategy allowance to zero immediately after the call, **ignores** the strategy's advisory return value, and updates `strategyPrincipal` strictly by the measured strategy balance delta (`min(stratAfter - stratBefore, toSend)`).
  - `withdrawFromStrategy(uint256 requestedAmount)` **ignores** the strategy's advisory return value, measures actual tokens received by the router (`routerAfter - routerBefore`), computes `principalReleased` from actual strategy balance decrease (or full `vault.deployedAssets()` when `stratAfter == 0`), resets vault allowance to zero after calling `vault.reportRouterReturn(principalReleased, routerReceived)`, and returns the exact measured delta delivered to `ScopedVault`.
  - `totalManagedAssets()` sums router idle balance plus `min(strategy.totalManaged(), asset.balanceOf(strategy))` so inflated strategy self-reports cannot overstate backing.
- **Strict Vault-Favoring Entry/Exit Wrappers**: `YieldRouter` guards mutating entrypoints with `nonReentrant`.
  - `deposit(assets, receiver)` measures actual tokens received (handling fee-on-transfer assets), resets vault allowance to zero, measures actual shares minted to `receiver`, rejects zero shares (`ZeroShares`), and enforces `shares <= vault.previewDeposit(received)` (`RoundingViolation`).
  - `mint(shares, receiver)` fails closed (`InsufficientAssetsReceived`) if actual received assets are below `vault.previewMint(shares)`, resets vault allowance to zero, and enforces exact share delivery and `>= requiredAssets` payment (`RoundingViolation`).
  - `withdraw(assets, receiver, owner)` and `redeem(shares, receiver, owner)` MUST enforce `msg.sender == owner` (`Unauthorized`) to prevent unauthorized allowance drainage, and enforce conservative rounding bounds (`sharesBurned >= vault.previewWithdraw(assets)` and `assetsOut <= vault.previewRedeem(shares)`, reverting `RoundingViolation` otherwise).

## 14. Epoch-Gated Async Settlement Queue (`SettlementQueue.sol`)

- **Configuration & Access Control**:
  - Constructor validates non-zero `_vault`, `_oracle`, and `_operator` (`ZeroAddress`), verifies `address(_oracle.vault()) == address(_vault)` (`AssetMismatch`), validates `1 <= _maxSlippageBps <= MAX_SLIPPAGE_BPS` (`InvalidSlippage`, where `MAX_SLIPPAGE_BPS = 1_000`, i.e., 10%), and initializes `nextRequestId = 1`.
  - `setMaxSlippageBps(uint256 newMaxSlippageBps)` is restricted to `operator` (`Unauthorized`), guarded by `nonReentrant`, and rejects values outside `1..MAX_SLIPPAGE_BPS` (`InvalidSlippage`).
- **Contract-Wide & Cross-Contract Reentrancy Protection**:
  - `SettlementQueue` MUST expose `isReentrancyLocked() external view returns (bool)`, returning `true` throughout any guarded state-mutating call (`setMaxSlippageBps`, `requestSettlement`, `settleRequest`, `claimSettlement`, `cancelSettlement`) and `false` otherwise.
  - All four lifecycle entrypoints (`requestSettlement`, `settleRequest`, `claimSettlement`, `cancelSettlement`) MUST guard against self/cross-function reentrancy (`ReentrantCall`) AND reject execution whenever `vault.isReentrancyLocked()` is true (`VaultReentrant`).
- **Request Submission & Lock-Laundering Prevention (`requestSettlement`)**:
  - Rejects `receiver == address(0)` (`ZeroAddress`), `shares == 0` (`ZeroShares`), and `customMaxSlippageBps > maxSlippageBps` (`InvalidSlippage`; `0` defaults to `maxSlippageBps`).
  - Rejects `shares > vault.balanceOf(msg.sender)` (`InsufficientShares`) and `shares > vault.unlockedSharesOf(msg.sender)` (`EpochCooldownActive`) so newly minted same-epoch shares cannot be deposited into queue escrow and laundered into unlocked shares via request-and-cancel.
  - Snapshots `requestEpoch = vault.currentEpoch()`, `unlockEpoch = requestEpoch + MIN_SETTLE_EPOCHS` (`MIN_SETTLE_EPOCHS = 2`), `snapshotSharePriceRay = vault.sharePriceRay()`, `snapshotQuotePriceRay = oracle.getVaultSharePrice()` (failing closed if the oracle is uninitialized, stale, or vault is reentrant), and `snapshotAssets = vault.previewRedeem(shares)` (reverting `ZeroAmount` if zero).
  - Pulls `shares` via `vault.transferFrom(msg.sender, address(this), shares)`, verifies exact share balance delta `== shares` (`InsufficientShares`), stores the request at `nextRequestId++`, and increments `totalQueuedShares += shares`.
- **Epoch-Gated Settlement, Oracle Circuit Breaker & Anti-Stale-Price Arbitrage (`settleRequest`)**:
  - Enforces `req.owner != address(0)` (`RequestNotFound`), `msg.sender == req.owner || msg.sender == operator` (`Unauthorized`), `!req.cancelled` (`RequestCancelled`), `!req.settled` (`AlreadySettled`), `!req.claimed` (`AlreadyClaimed`), and `vault.currentEpoch() >= req.unlockEpoch` (`SettlementNotReady`).
  - Queries live `currentQuotePriceRay = oracle.getVaultSharePrice()` and enforces bounded symmetric quote deviation via 512-bit ceiling arithmetic: `ceil(|currentQuotePriceRay - req.snapshotQuotePriceRay| * BPS_DENOMINATOR / req.snapshotQuotePriceRay) > req.maxSlippageBps` reverts `SlippageExceeded`.
  - Computes the conservative snapshot floor `minSnapshotFloor = floor(req.snapshotAssets * (BPS_DENOMINATOR - req.maxSlippageBps) / BPS_DENOMINATOR)` via 512-bit arithmetic, verifies live `vault.previewRedeem(req.shares)` is non-zero (`ZeroAmount`) and satisfies both `>= req.minAssetsOut` and `>= minSnapshotFloor` (`SlippageExceeded`).
  - Redeems `req.shares` via `vault.redeem(req.shares, address(this), address(this))` and measures the exact underlying token balance delta received by `SettlementQueue` (`actualReceived = balAfter - balBefore`), isolating unsolicited direct donations to `SettlementQueue` and handling fee-on-transfer assets accurately. Reverts `InsufficientAssetsReceived` if `actualReceived == 0` and `SlippageExceeded` if `actualReceived < req.minAssetsOut` or `actualReceived < minSnapshotFloor`.
  - Finalizes `req.settled = true`, `req.settledAssets = actualReceived` (strictly live redeemed assets, never stale `snapshotAssets`), decrements `totalQueuedShares -= req.shares`, increments `totalEscrowedAssets += actualReceived`, and emits `SettlementFinalized`.
- **Single-Claim CEI Idempotency (`claimSettlement`) & Cancel/Claim Mutual Exclusion (`cancelSettlement`)**:
  - `claimSettlement(requestId)` enforces `RequestNotFound`, `msg.sender == req.owner || msg.sender == req.receiver` (`Unauthorized`), `!req.cancelled` (`RequestCancelled`), `req.settled` (`NotSettled`), `!req.claimed` (`AlreadyClaimed`), and `req.settledAssets > 0` (`ZeroAmount`). Sets `req.claimed = true` and decrements `totalEscrowedAssets -= assetsOut` **before** calling `asset.transfer(req.receiver, assetsOut)`.
  - `cancelSettlement(requestId)` enforces `RequestNotFound`, `msg.sender == req.owner` (`Unauthorized`), `!req.cancelled` (`RequestCancelled`), `!req.claimed` (`AlreadyClaimed`), and `!req.settled` (`AlreadySettled`). Sets `req.cancelled = true` and decrements `totalQueuedShares -= req.shares` **before** returning shares via `vault.transfer(req.owner, req.shares)`.
- **Four-Contract Compositional Conservation**:
  - Across multi-actor sequences traversing `ScopedVault`, `OracleAdapter`, `YieldRouter`, and `SettlementQueue`, total underlying balances across all actors, treasury, strategy skim/fee sinks, and protocol contracts MUST remain strictly conserved to the wei, with `totalQueuedShares`, `totalEscrowedAssets`, `deployedAssets`, `totalClaimableAssets`, and `accruedProtocolFee` returning cleanly to zero once all active positions, fees, and settlements finalize.
