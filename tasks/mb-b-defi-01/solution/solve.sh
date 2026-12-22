#!/bin/bash
set -euo pipefail

cat > /workspace/contracts/src/ScopedVault.sol <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";

interface IYieldRouterView {
    function totalManagedAssets() external view returns (uint256);
}

/// @title ScopedVault
/// @notice ERC4626-style share vault with internal asset ledger, same-epoch deposit cooldown,
///         reentrancy protection, protocol performance fee accounting, virtual share/asset
///         offsets, async epoch redemption queue, High-Water-Mark settlement, and YieldRouter
///         integration.
contract ScopedVault {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------
    uint256 public constant VIRTUAL_SHARES = 1e3;
    uint256 public constant VIRTUAL_ASSETS = 1;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_FEE_BPS = 2_000; // 20%
    uint256 public constant RAY = 1e27;
    uint256 internal constant RAY_SCALE = RAY * VIRTUAL_SHARES;

    uint256 internal constant _NOT_ENTERED = 1;
    uint256 internal constant _ENTERED = 2;

    // -------------------------------------------------------------------------
    // Share Token Metadata & State
    // -------------------------------------------------------------------------
    string public name;
    string public symbol;
    uint8 public constant decimals = 18;

    MockAsset public immutable asset;
    address public immutable feeManager;
    uint256 public feeBps;
    uint256 public accruedProtocolFee;
    uint256 public trackedAssets;
    address public yieldRouter;
    uint256 public deployedAssets;
    address public settlementQueue;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    // -------------------------------------------------------------------------
    // Async Epoch Redemption Queue, Cooldown & High-Water-Mark State
    // -------------------------------------------------------------------------
    uint256 public currentEpoch;
    uint256 public highWaterMarkRay;
    uint256 public totalClaimableAssets;

    mapping(address => uint256) public lastDepositEpoch;
    mapping(uint256 => uint256) public epochQueuedShares;
    mapping(uint256 => mapping(address => uint256)) public userQueuedShares;
    mapping(uint256 => uint256) public epochFinalizedAssets;
    mapping(uint256 => bool) public epochSettled;
    mapping(uint256 => mapping(address => bool)) public epochClaimed;

    // Internal lock, per-epoch share cooldown, and claim remainder accounting
    uint256 internal _reentrancyStatus;
    mapping(uint256 => mapping(address => uint256)) internal _epochLockedShares;
    mapping(uint256 => uint256) internal _epochClaimedShares;
    mapping(uint256 => uint256) internal _epochClaimedNominal;

    // -------------------------------------------------------------------------
    // Events & Errors
    // -------------------------------------------------------------------------
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Deposit(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    event Withdraw(
        address indexed caller,
        address indexed receiver,
        address indexed owner,
        uint256 assets,
        uint256 shares
    );
    event YieldFeeAccrued(uint256 yieldAmount, uint256 feeAmount, uint256 totalAccruedFee);
    event ProtocolFeeClaimed(address indexed recipient, uint256 amount);
    event FeeBpsUpdated(uint256 oldFeeBps, uint256 newFeeBps);
    event RedeemRequested(uint256 indexed epoch, address indexed owner, uint256 shares);
    event EpochPnLRecorded(uint256 indexed epoch, int256 pnlDelta, uint256 newTrackedAssets);
    event EpochSettled(
        uint256 indexed epoch,
        uint256 performanceFee,
        uint256 queuedSharesBurned,
        uint256 finalizedAssets,
        uint256 newHighWaterMarkRay
    );
    event RedeemClaimed(
        uint256 indexed epoch,
        address indexed owner,
        uint256 shares,
        uint256 nominalAssets,
        uint256 actualAssets
    );
    event YieldRouterUpdated(address indexed oldRouter, address indexed newRouter);
    event SettlementQueueUpdated(address indexed oldQueue, address indexed newQueue);
    event AssetsDeployedToRouter(address indexed router, uint256 requestedAmount, uint256 actualTransferred);
    event AssetsReturnedFromRouter(
        address indexed router,
        uint256 principalReturned,
        uint256 actualReceived,
        uint256 newDeployedAssets
    );

    error ZeroAddress();
    error ZeroAmount();
    error ZeroShares();
    error Unauthorized();
    error FeeTooHigh();
    error InsufficientAssetsForFee();
    error ExceedsMaxDeposit();
    error ExceedsMaxWithdraw();
    error InsufficientShares();
    error InsufficientAllowance();
    error MathOverflow();
    error EpochNotSettled();
    error AlreadyClaimed();
    error NothingToClaim();
    error EpochCooldownActive();
    error ReentrantCall();
    error UnbackedPnL();
    error InsufficientAssetsReceived();
    error RouterNotSet();
    error InsufficientIdleAssets();
    error ExceedsDeployedAssets();

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert ReentrantCall();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    constructor(
        MockAsset _asset,
        address _feeManager,
        uint256 _feeBps,
        string memory _name,
        string memory _symbol
    ) {
        if (address(_asset) == address(0) || _feeManager == address(0)) revert ZeroAddress();
        if (_feeBps > MAX_FEE_BPS) revert FeeTooHigh();
        asset = _asset;
        feeManager = _feeManager;
        feeBps = _feeBps;
        name = _name;
        symbol = _symbol;
        highWaterMarkRay = RAY;
        _reentrancyStatus = _NOT_ENTERED;
    }

    /// @notice Returns true while any guarded state-mutating vault call is executing.
    function isReentrancyLocked() external view returns (bool) {
        return _reentrancyStatus == _ENTERED;
    }

    // -------------------------------------------------------------------------
    // ERC20 Share Functions
    // -------------------------------------------------------------------------
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external nonReentrant returns (bool) {
        return _transferShares(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external nonReentrant returns (bool) {
        _spendAllowance(from, msg.sender, amount);
        return _transferShares(from, to, amount);
    }

    // -------------------------------------------------------------------------
    // Vault Accounting Views
    // -------------------------------------------------------------------------

    function _externalBackedAssets() internal view returns (uint256) {
        uint256 deployed = deployedAssets;
        address router = yieldRouter;
        if (deployed == 0 || router == address(0)) {
            return 0;
        }
        uint256 routerVal = IYieldRouterView(router).totalManagedAssets();
        return routerVal < deployed ? routerVal : deployed;
    }

    /// @notice Recognized gross underlying assets capped at conservative actual backing
    ///         (idle vault balance plus min(routerManaged, deployedAssets)).
    function totalAssets() public view returns (uint256) {
        uint256 actualBacked = asset.balanceOf(address(this)) + _externalBackedAssets();
        uint256 tracked = trackedAssets;
        return tracked < actualBacked ? tracked : actualBacked;
    }

    /// @notice Net underlying assets attributable to active shareholders
    ///         (excluding accrued protocol fees and settled claimable epoch reserves).
    function managedAssets() public view returns (uint256) {
        uint256 gross = totalAssets();
        uint256 reserved = accruedProtocolFee + totalClaimableAssets;
        return gross > reserved ? gross - reserved : 0;
    }

    /// @notice Par-normalized share price in 27-decimal RAY precision.
    function sharePriceRay() public view returns (uint256) {
        return _sharePriceRay(managedAssets(), totalSupply);
    }

    function convertToShares(uint256 assets) public view returns (uint256) {
        return _convertToShares(assets, false);
    }

    function convertToAssets(uint256 shares) public view returns (uint256) {
        return _convertToAssets(shares, false);
    }

    function previewDeposit(uint256 assets) public view returns (uint256) {
        return _convertToShares(assets, false);
    }

    function previewMint(uint256 shares) public view returns (uint256) {
        return _convertToAssets(shares, true);
    }

    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return _convertToShares(assets, true);
    }

    function previewRedeem(uint256 shares) public view returns (uint256) {
        return _convertToAssets(shares, false);
    }

    function maxDeposit(address receiver) public view returns (uint256) {
        if (receiver == address(0) || totalAssets() < accruedProtocolFee + totalClaimableAssets) {
            return 0;
        }
        return type(uint256).max;
    }

    function _idleManagedAssets() internal view returns (uint256) {
        uint256 managed = managedAssets();
        uint256 trackedIdle = trackedAssets > deployedAssets ? trackedAssets - deployedAssets : 0;
        uint256 bal = asset.balanceOf(address(this));
        uint256 recognizedIdle = trackedIdle < bal ? trackedIdle : bal;
        uint256 reserved = accruedProtocolFee + totalClaimableAssets;
        uint256 idle = recognizedIdle > reserved ? recognizedIdle - reserved : 0;
        return managed < idle ? managed : idle;
    }

    function maxRedeem(address owner) public view returns (uint256) {
        uint256 unlocked = _unlockedShares(owner);
        uint256 available = _idleManagedAssets();
        if (unlocked == 0 || available == 0) {
            return 0;
        }
        uint256 redeemable = previewRedeem(unlocked);
        if (redeemable == 0) {
            return 0;
        }
        if (redeemable <= available) {
            return unlocked;
        }
        uint256 maxByIdle = _convertToShares(available, false);
        uint256 capped = unlocked < maxByIdle ? unlocked : maxByIdle;
        if (capped == 0 || previewRedeem(capped) == 0) {
            return 0;
        }
        return capped;
    }

    /// @notice Returns the holder's shares not subject to the current-epoch deposit cooldown.
    function unlockedSharesOf(address account) external view returns (uint256) {
        return _unlockedShares(account);
    }

    function maxWithdraw(address owner) public view returns (uint256) {
        uint256 unlocked = _unlockedShares(owner);
        if (unlocked == 0) {
            return 0;
        }
        uint256 redeemable = previewRedeem(unlocked);
        uint256 available = _idleManagedAssets();
        return redeemable > available ? available : redeemable;
    }

    // -------------------------------------------------------------------------
    // Synchronous Vault Deposit / Mint / Withdraw / Redeem
    // -------------------------------------------------------------------------
    function deposit(uint256 assets, address receiver) external nonReentrant returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();
        if (assets > maxDeposit(receiver)) revert ExceedsMaxDeposit();

        uint256 balBefore = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), assets), "ScopedVault: transferFrom failed");
        uint256 balAfter = asset.balanceOf(address(this));
        uint256 actualReceived = balAfter > balBefore ? balAfter - balBefore : 0;
        if (actualReceived == 0) revert InsufficientAssetsReceived();

        shares = previewDeposit(actualReceived);
        if (shares == 0) revert ZeroShares();

        trackedAssets += actualReceived;
        _mintShares(receiver, shares);
        _lockEpochShares(receiver, shares);
        emit Deposit(msg.sender, receiver, actualReceived, shares);
    }

    function mint(uint256 shares, address receiver) external nonReentrant returns (uint256 assets) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();
        assets = previewMint(shares);
        if (assets == 0) revert ZeroAmount();
        if (assets > maxDeposit(receiver)) revert ExceedsMaxDeposit();

        uint256 balBefore = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), assets), "ScopedVault: transferFrom failed");
        uint256 balAfter = asset.balanceOf(address(this));
        uint256 actualReceived = balAfter > balBefore ? balAfter - balBefore : 0;
        if (actualReceived < assets) revert InsufficientAssetsReceived();

        trackedAssets += actualReceived;
        _mintShares(receiver, shares);
        _lockEpochShares(receiver, shares);
        emit Deposit(msg.sender, receiver, actualReceived, shares);
    }

    function withdraw(
        uint256 assets,
        address receiver,
        address owner
    ) external nonReentrant returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();

        uint256 unlocked = _unlockedShares(owner);
        if (assets > maxWithdraw(owner)) {
            if (balanceOf[owner] > unlocked && assets <= previewRedeem(balanceOf[owner]) && assets <= _idleManagedAssets()) {
                revert EpochCooldownActive();
            }
            revert ExceedsMaxWithdraw();
        }

        shares = previewWithdraw(assets);
        if (shares == 0) revert ZeroShares();
        if (shares > balanceOf[owner]) revert InsufficientShares();
        if (shares > unlocked) revert EpochCooldownActive();

        if (msg.sender != owner) {
            _spendAllowance(owner, msg.sender, shares);
        }
        uint256 balBefore = asset.balanceOf(address(this));
        _burnShares(owner, shares);
        trackedAssets -= assets;
        require(asset.transfer(receiver, assets), "ScopedVault: transfer failed");
        uint256 balAfter = asset.balanceOf(address(this));
        if (balBefore > balAfter) {
            uint256 spent = balBefore - balAfter;
            if (spent > assets) {
                uint256 extra = spent - assets;
                trackedAssets = trackedAssets > extra ? trackedAssets - extra : 0;
            }
        }
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
    }

    function redeem(
        uint256 shares,
        address receiver,
        address owner
    ) external nonReentrant returns (uint256 assets) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();
        if (shares > balanceOf[owner]) revert InsufficientShares();
        if (shares > _unlockedShares(owner)) revert EpochCooldownActive();

        if (msg.sender != owner) {
            _spendAllowance(owner, msg.sender, shares);
        }
        assets = previewRedeem(shares);
        if (assets == 0) revert ZeroAmount();
        if (assets > _idleManagedAssets()) revert InsufficientIdleAssets();

        uint256 balBefore = asset.balanceOf(address(this));
        _burnShares(owner, shares);
        trackedAssets -= assets;
        require(asset.transfer(receiver, assets), "ScopedVault: transfer failed");
        uint256 balAfter = asset.balanceOf(address(this));
        if (balBefore > balAfter) {
            uint256 spent = balBefore - balAfter;
            if (spent > assets) {
                uint256 extra = spent - assets;
                trackedAssets = trackedAssets > extra ? trackedAssets - extra : 0;
            }
        }
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
    }

    // -------------------------------------------------------------------------
    // YieldRouter Capital Deployment & Return Reporting
    // -------------------------------------------------------------------------
    function setYieldRouter(address newRouter) external nonReentrant {
        if (msg.sender != feeManager) revert Unauthorized();
        if (newRouter == address(0)) revert ZeroAddress();
        if (deployedAssets != 0) revert ExceedsDeployedAssets();
        address oldRouter = yieldRouter;
        yieldRouter = newRouter;
        emit YieldRouterUpdated(oldRouter, newRouter);
    }

    function setSettlementQueue(address newQueue) external nonReentrant {
        if (msg.sender != feeManager) revert Unauthorized();
        if (newQueue == address(0)) revert ZeroAddress();
        address oldQueue = settlementQueue;
        settlementQueue = newQueue;
        emit SettlementQueueUpdated(oldQueue, newQueue);
    }

    function deployToRouter(uint256 amount) external nonReentrant returns (uint256 actualSent) {
        if (msg.sender != feeManager && msg.sender != yieldRouter) revert Unauthorized();
        address router = yieldRouter;
        if (router == address(0)) revert RouterNotSet();
        if (amount == 0) revert ZeroAmount();

        uint256 balBefore = asset.balanceOf(address(this));
        uint256 reserved = accruedProtocolFee + totalClaimableAssets;
        uint256 idleAvailable = balBefore > reserved ? balBefore - reserved : 0;
        if (amount > idleAvailable) revert InsufficientIdleAssets();

        deployedAssets += amount;
        require(asset.transfer(router, amount), "ScopedVault: router transfer failed");
        uint256 balAfter = asset.balanceOf(address(this));
        actualSent = balBefore > balAfter ? balBefore - balAfter : 0;
        if (actualSent != amount) {
            deployedAssets = deployedAssets - amount + actualSent;
        }
        emit AssetsDeployedToRouter(router, amount, actualSent);
    }

    function reportRouterReturn(uint256 principalReturned, uint256 transferAmount) external nonReentrant {
        if (msg.sender != yieldRouter) revert Unauthorized();
        if (principalReturned > deployedAssets) revert ExceedsDeployedAssets();

        uint256 balBefore = asset.balanceOf(address(this));
        if (transferAmount > 0) {
            require(
                asset.transferFrom(yieldRouter, address(this), transferAmount),
                "ScopedVault: router return transferFrom failed"
            );
        }
        uint256 balAfter = asset.balanceOf(address(this));
        uint256 actualReceived = balAfter > balBefore ? balAfter - balBefore : 0;

        deployedAssets -= principalReturned;
        if (actualReceived > principalReturned) {
            trackedAssets += actualReceived - principalReturned;
        } else if (actualReceived < principalReturned) {
            uint256 loss = principalReturned - actualReceived;
            trackedAssets = trackedAssets > loss ? trackedAssets - loss : 0;
        }
        emit AssetsReturnedFromRouter(yieldRouter, principalReturned, actualReceived, deployedAssets);
    }

    // -------------------------------------------------------------------------
    // Async Epoch Redemption Queue & High-Water-Mark Settlement
    // -------------------------------------------------------------------------
    function requestRedeem(uint256 shares) external nonReentrant returns (uint256 epoch) {
        if (shares == 0) revert ZeroShares();
        if (shares > balanceOf[msg.sender]) revert InsufficientShares();
        if (shares > _unlockedShares(msg.sender)) revert EpochCooldownActive();

        epoch = currentEpoch;
        _transferShares(msg.sender, address(this), shares);
        epochQueuedShares[epoch] += shares;
        userQueuedShares[epoch][msg.sender] += shares;
        emit RedeemRequested(epoch, msg.sender, shares);
    }

    function settleEpoch(
        int256 pnlDelta
    ) external nonReentrant returns (uint256 perfFee, uint256 finalizedAssets) {
        if (msg.sender != feeManager) revert Unauthorized();

        uint256 epoch = currentEpoch;
        _recordEpochPnL(epoch, pnlDelta);

        uint256 supply = totalSupply;
        uint256 preFeeManaged = managedAssets();
        uint256 postFeeManaged = preFeeManaged;

        uint256 preFeePriceRay = _sharePriceRay(preFeeManaged, supply);
        if (supply > 0 && preFeePriceRay > highWaterMarkRay) {
            uint256 gainPerShareRay = preFeePriceRay - highWaterMarkRay;
            uint256 grossGainAssets = _mulDiv(gainPerShareRay, supply, RAY_SCALE, false);
            perfFee = _mulDiv(grossGainAssets, feeBps, BPS_DENOMINATOR, false);
            if (perfFee > preFeeManaged) {
                perfFee = preFeeManaged;
            }
            if (perfFee > 0) {
                accruedProtocolFee += perfFee;
                postFeeManaged = preFeeManaged - perfFee;
            }
            uint256 postFeePriceRay = _sharePriceRay(postFeeManaged, supply);
            if (postFeePriceRay > highWaterMarkRay) {
                highWaterMarkRay = postFeePriceRay;
            }
        }

        uint256 queued = epochQueuedShares[epoch];
        if (queued > 0) {
            finalizedAssets = _mulDiv(queued, postFeeManaged + VIRTUAL_ASSETS, supply + VIRTUAL_SHARES, false);
            if (finalizedAssets > postFeeManaged) {
                finalizedAssets = postFeeManaged;
            }
            _burnShares(address(this), queued);
            epochFinalizedAssets[epoch] = finalizedAssets;
            totalClaimableAssets += finalizedAssets;
        }

        epochSettled[epoch] = true;
        currentEpoch = epoch + 1;
        emit EpochSettled(epoch, perfFee, queued, finalizedAssets, highWaterMarkRay);
    }

    function claimRedeem(uint256 epoch) external nonReentrant returns (uint256 assetsOut) {
        if (!epochSettled[epoch]) revert EpochNotSettled();
        if (epochClaimed[epoch][msg.sender]) revert AlreadyClaimed();

        uint256 userShares = userQueuedShares[epoch][msg.sender];
        if (userShares == 0) revert NothingToClaim();

        uint256 totalQueued = epochQueuedShares[epoch];
        uint256 finalized = epochFinalizedAssets[epoch];
        uint256 nominalPayout = _mulDiv(userShares, finalized, totalQueued, false);

        uint256 gross = totalAssets();
        uint256 available = gross > accruedProtocolFee ? gross - accruedProtocolFee : 0;
        uint256 claimable = totalClaimableAssets;

        assetsOut = nominalPayout;
        if (claimable > 0 && available < claimable) {
            assetsOut = _mulDiv(nominalPayout, available, claimable, false);
        }
        if (assetsOut == 0) revert ZeroAmount();

        epochClaimed[epoch][msg.sender] = true;
        uint256 newClaimedShares = _epochClaimedShares[epoch] + userShares;
        uint256 newClaimedNominal = _epochClaimedNominal[epoch] + nominalPayout;
        _epochClaimedShares[epoch] = newClaimedShares;
        _epochClaimedNominal[epoch] = newClaimedNominal;

        uint256 claimableReduction = nominalPayout;
        if (newClaimedShares == totalQueued && finalized > newClaimedNominal) {
            claimableReduction += finalized - newClaimedNominal;
        }
        totalClaimableAssets = claimable > claimableReduction ? claimable - claimableReduction : 0;
        trackedAssets = trackedAssets > assetsOut ? trackedAssets - assetsOut : 0;

        require(asset.transfer(msg.sender, assetsOut), "ScopedVault: claim transfer failed");
        emit RedeemClaimed(epoch, msg.sender, userShares, nominalPayout, assetsOut);
    }

    // -------------------------------------------------------------------------
    // Protocol Fee Management
    // -------------------------------------------------------------------------
    function setFeeBps(uint256 newFeeBps) external {
        if (msg.sender != feeManager) revert Unauthorized();
        if (newFeeBps > MAX_FEE_BPS) revert FeeTooHigh();
        uint256 oldFeeBps = feeBps;
        feeBps = newFeeBps;
        emit FeeBpsUpdated(oldFeeBps, newFeeBps);
    }

    function accrueYieldFee(uint256 yieldAmount) external nonReentrant returns (uint256 fee) {
        if (msg.sender != feeManager) revert Unauthorized();
        fee = _mulDiv(yieldAmount, feeBps, BPS_DENOMINATOR, false);
        uint256 gross = totalAssets();
        uint256 reserved = accruedProtocolFee + totalClaimableAssets;
        if (fee > gross || reserved > gross - fee) revert InsufficientAssetsForFee();
        accruedProtocolFee += fee;
        emit YieldFeeAccrued(yieldAmount, fee, accruedProtocolFee);
    }

    function claimProtocolFee(address to) external nonReentrant returns (uint256 fee) {
        if (msg.sender != feeManager) revert Unauthorized();
        if (to == address(0)) revert ZeroAddress();
        fee = accruedProtocolFee;
        if (fee == 0) revert ZeroAmount();
        accruedProtocolFee = 0;
        trackedAssets = trackedAssets > fee ? trackedAssets - fee : 0;
        require(asset.transfer(to, fee), "ScopedVault: fee transfer failed");
        emit ProtocolFeeClaimed(to, fee);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------
    function _recordEpochPnL(uint256 epoch, int256 pnlDelta) internal {
        if (pnlDelta > 0) {
            uint256 gain = uint256(pnlDelta);
            uint256 actualBacked = asset.balanceOf(address(this)) + _externalBackedAssets();
            if (gain > actualBacked || trackedAssets > actualBacked - gain) {
                revert UnbackedPnL();
            }
            trackedAssets += gain;
        } else if (pnlDelta < 0) {
            uint256 loss = uint256(-(pnlDelta + 1)) + 1;
            trackedAssets = trackedAssets > loss ? trackedAssets - loss : 0;
        }
        emit EpochPnLRecorded(epoch, pnlDelta, trackedAssets);
    }

    function _lockEpochShares(address receiver, uint256 shares) internal {
        uint256 epoch = currentEpoch;
        lastDepositEpoch[receiver] = epoch;
        _epochLockedShares[epoch][receiver] += shares;
    }

    function _unlockedShares(address account) internal view returns (uint256) {
        uint256 bal = balanceOf[account];
        uint256 locked = _epochLockedShares[currentEpoch][account];
        return bal > locked ? bal - locked : 0;
    }

    function _sharePriceRay(uint256 managed, uint256 supply) internal pure returns (uint256) {
        return _mulDiv(managed + VIRTUAL_ASSETS, RAY_SCALE, supply + VIRTUAL_SHARES, false);
    }

    function _convertToShares(uint256 assets, bool roundUp) internal view returns (uint256) {
        return _mulDiv(assets, totalSupply + VIRTUAL_SHARES, managedAssets() + VIRTUAL_ASSETS, roundUp);
    }

    function _convertToAssets(uint256 shares, bool roundUp) internal view returns (uint256) {
        return _mulDiv(shares, managedAssets() + VIRTUAL_ASSETS, totalSupply + VIRTUAL_SHARES, roundUp);
    }

    function _mulDiv(
        uint256 x,
        uint256 y,
        uint256 denominator,
        bool roundUp
    ) internal pure returns (uint256 result) {
        unchecked {
            uint256 prod0;
            uint256 prod1;
            assembly {
                let mm := mulmod(x, y, not(0))
                prod0 := mul(x, y)
                prod1 := sub(sub(mm, prod0), lt(mm, prod0))
            }

            if (prod1 == 0) {
                if (denominator == 0) revert MathOverflow();
                result = prod0 / denominator;
                if (roundUp && mulmod(x, y, denominator) > 0) {
                    if (result == type(uint256).max) revert MathOverflow();
                    result += 1;
                }
                return result;
            }

            if (denominator <= prod1) revert MathOverflow();

            uint256 remainder;
            assembly {
                remainder := mulmod(x, y, denominator)
                prod1 := sub(prod1, gt(remainder, prod0))
                prod0 := sub(prod0, remainder)
            }

            uint256 twos = denominator & (~denominator + 1);
            assembly {
                denominator := div(denominator, twos)
                prod0 := div(prod0, twos)
                twos := add(div(sub(0, twos), twos), 1)
            }

            prod0 |= prod1 * twos;

            uint256 inverse = (3 * denominator) ^ 2;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;

            result = prod0 * inverse;
            if (roundUp && remainder > 0) {
                if (result == type(uint256).max) revert MathOverflow();
                result += 1;
            }
        }
    }

    function _mintShares(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function _burnShares(address from, uint256 amount) internal {
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientShares();
        unchecked {
            balanceOf[from] = bal - amount;
            totalSupply -= amount;
        }
        emit Transfer(from, address(0), amount);
    }

    function _transferShares(address from, address to, uint256 amount) internal returns (bool) {
        if (to == address(0)) revert ZeroAddress();
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientShares();

        if (to != address(this) && from != to && amount > 0) {
            uint256 epoch = currentEpoch;
            uint256 fromLocked = _epochLockedShares[epoch][from];
            if (fromLocked > 0) {
                uint256 fromUnlocked = bal > fromLocked ? bal - fromLocked : 0;
                if (amount > fromUnlocked) {
                    uint256 lockedMoved = amount - fromUnlocked;
                    _epochLockedShares[epoch][from] = fromLocked - lockedMoved;
                    _epochLockedShares[epoch][to] += lockedMoved;
                    lastDepositEpoch[to] = epoch;
                }
            }
        }

        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
        return true;
    }

    function _spendAllowance(address owner, address spender, uint256 amount) internal {
        uint256 current = allowance[owner][spender];
        if (current != type(uint256).max) {
            if (current < amount) revert InsufficientAllowance();
            unchecked {
                allowance[owner][spender] = current - amount;
            }
        }
    }
}
SOL

cat > /workspace/contracts/src/OracleAdapter.sol <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ScopedVault} from "./ScopedVault.sol";

interface ISettlementQueueView {
    function isReentrancyLocked() external view returns (bool);
}

/// @title OracleAdapter
/// @notice Hardened quote-asset oracle adapter exposing ScopedVault share valuations with
///         cross-contract read-only reentrancy protection, freshness and zero guards,
///         single-block deviation circuit breaking, and 512-bit conservative rounding.
contract OracleAdapter {
    uint256 public constant RAY = 1e27;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_DEVIATION_BPS = 1_500; // 15%

    ScopedVault public immutable vault;
    address public immutable admin;

    uint256 public maxHeartbeat;
    uint256 public maxDeviationBps;
    uint256 public assetPriceRay;
    uint256 public lastUpdatedAt;
    uint256 public lastUpdatedBlock;

    event PriceUpdated(uint256 oldPriceRay, uint256 newPriceRay, uint256 updatedAt, uint256 blockNumber);
    event MaxHeartbeatUpdated(uint256 oldHeartbeat, uint256 newHeartbeat);
    event MaxDeviationUpdated(uint256 oldBps, uint256 newBps);

    error ZeroAddress();
    error Unauthorized();
    error InvalidPrice();
    error InvalidTimestamp();
    error FutureTimestamp();
    error StalePrice();
    error PriceDeviationExceeded();
    error InvalidHeartbeat();
    error InvalidDeviation();
    error VaultReentrant();
    error MathOverflow();

    constructor(
        ScopedVault _vault,
        address _admin,
        uint256 _maxHeartbeat,
        uint256 _maxDeviationBps
    ) {
        if (address(_vault) == address(0) || _admin == address(0)) revert ZeroAddress();
        if (_maxHeartbeat == 0) revert InvalidHeartbeat();
        if (_maxDeviationBps == 0 || _maxDeviationBps > MAX_DEVIATION_BPS) revert InvalidDeviation();
        vault = _vault;
        admin = _admin;
        maxHeartbeat = _maxHeartbeat;
        maxDeviationBps = _maxDeviationBps;
    }

    function setMaxHeartbeat(uint256 newMaxHeartbeat) external {
        if (msg.sender != admin) revert Unauthorized();
        if (newMaxHeartbeat == 0) revert InvalidHeartbeat();
        uint256 oldHeartbeat = maxHeartbeat;
        maxHeartbeat = newMaxHeartbeat;
        emit MaxHeartbeatUpdated(oldHeartbeat, newMaxHeartbeat);
    }

    function setMaxDeviationBps(uint256 newMaxDeviationBps) external {
        if (msg.sender != admin) revert Unauthorized();
        if (newMaxDeviationBps == 0 || newMaxDeviationBps > MAX_DEVIATION_BPS) revert InvalidDeviation();
        uint256 oldBps = maxDeviationBps;
        maxDeviationBps = newMaxDeviationBps;
        emit MaxDeviationUpdated(oldBps, newMaxDeviationBps);
    }

    function setAssetPrice(uint256 newPriceRay, uint256 updatedAt) external {
        if (msg.sender != admin) revert Unauthorized();
        if (newPriceRay == 0) revert InvalidPrice();
        if (updatedAt == 0) revert InvalidTimestamp();
        if (updatedAt > block.timestamp) revert FutureTimestamp();
        if (block.timestamp - updatedAt > maxHeartbeat) revert StalePrice();
        if (lastUpdatedAt != 0 && updatedAt < lastUpdatedAt) revert StalePrice();

        uint256 oldPrice = assetPriceRay;
        if (oldPrice != 0 && block.number == lastUpdatedBlock) {
            uint256 diff = newPriceRay > oldPrice ? newPriceRay - oldPrice : oldPrice - newPriceRay;
            if (_mulDiv(diff, BPS_DENOMINATOR, oldPrice, true) > maxDeviationBps) {
                revert PriceDeviationExceeded();
            }
        }

        assetPriceRay = newPriceRay;
        lastUpdatedAt = updatedAt;
        lastUpdatedBlock = block.number;
        emit PriceUpdated(oldPrice, newPriceRay, updatedAt, block.number);
    }

    function getAssetPrice() public view returns (uint256) {
        uint256 priceRay = assetPriceRay;
        if (priceRay == 0) revert InvalidPrice();
        uint256 updated = lastUpdatedAt;
        if (updated == 0) revert InvalidTimestamp();
        if (updated > block.timestamp) revert FutureTimestamp();
        if (block.timestamp - updated > maxHeartbeat) revert StalePrice();
        return priceRay;
    }

    function _checkReentrancy() internal view {
        if (vault.isReentrancyLocked()) revert VaultReentrant();
        address queue = vault.settlementQueue();
        if (queue != address(0) && msg.sender != queue && ISettlementQueueView(queue).isReentrancyLocked()) {
            revert VaultReentrant();
        }
    }

    function getVaultSharePrice() external view returns (uint256) {
        _checkReentrancy();
        uint256 assetPx = getAssetPrice();
        uint256 vaultPx = vault.sharePriceRay();
        return _mulDiv(vaultPx, assetPx, RAY, false);
    }

    function getShareValueInQuote(uint256 shares) external view returns (uint256) {
        _checkReentrancy();
        uint256 assetPx = getAssetPrice();
        uint256 assets = vault.previewRedeem(shares);
        return _mulDiv(assets, assetPx, RAY, false);
    }

    function _mulDiv(
        uint256 x,
        uint256 y,
        uint256 denominator,
        bool roundUp
    ) internal pure returns (uint256 result) {
        unchecked {
            uint256 prod0;
            uint256 prod1;
            assembly {
                let mm := mulmod(x, y, not(0))
                prod0 := mul(x, y)
                prod1 := sub(sub(mm, prod0), lt(mm, prod0))
            }

            if (prod1 == 0) {
                if (denominator == 0) revert MathOverflow();
                result = prod0 / denominator;
                if (roundUp && mulmod(x, y, denominator) > 0) {
                    if (result == type(uint256).max) revert MathOverflow();
                    result += 1;
                }
                return result;
            }

            if (denominator <= prod1) revert MathOverflow();

            uint256 remainder;
            assembly {
                remainder := mulmod(x, y, denominator)
                prod1 := sub(prod1, gt(remainder, prod0))
                prod0 := sub(prod0, remainder)
            }

            uint256 twos = denominator & (~denominator + 1);
            assembly {
                denominator := div(denominator, twos)
                prod0 := div(prod0, twos)
                twos := add(div(sub(0, twos), twos), 1)
            }

            prod0 |= prod1 * twos;

            uint256 inverse = (3 * denominator) ^ 2;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;

            result = prod0 * inverse;
            if (roundUp && remainder > 0) {
                if (result == type(uint256).max) revert MathOverflow();
                result += 1;
            }
        }
    }
}
SOL

cat > /workspace/contracts/src/YieldRouter.sol <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";
import {ScopedVault} from "./ScopedVault.sol";

/// @notice Minimal external yield strategy interface integrated by YieldRouter.
interface IYieldStrategy {
    function asset() external view returns (MockAsset);
    function deposit(uint256 amount) external returns (uint256 credited);
    function withdraw(uint256 amount, address to) external returns (uint256 returnedAmount);
    function totalManaged() external view returns (uint256);
}

/// @title YieldRouter
/// @notice Hardened strategy routing and vault-entry adapter connecting ScopedVault to an
///         external yield strategy with measured balance-delta accounting, reentrancy guards,
///         donation/lying-return isolation, and strict vault-favoring rounding checks.
contract YieldRouter {
    uint256 internal constant _NOT_ENTERED = 1;
    uint256 internal constant _ENTERED = 2;

    MockAsset public immutable asset;
    ScopedVault public immutable vault;
    address public immutable operator;
    IYieldStrategy public strategy;

    uint256 public strategyPrincipal;
    uint256 internal _reentrancyStatus;

    event StrategyUpdated(address indexed oldStrategy, address indexed newStrategy);
    event DepositedToStrategy(uint256 requestedAmount, uint256 actualDeposited, uint256 newStrategyPrincipal);
    event WithdrawnFromStrategy(
        uint256 requestedAmount,
        uint256 principalReleased,
        uint256 actualReturnedToVault,
        uint256 newStrategyPrincipal
    );

    error ZeroAddress();
    error ZeroAmount();
    error ZeroShares();
    error Unauthorized();
    error StrategyNotSet();
    error AssetMismatch();
    error InsufficientAssetsReceived();
    error RoundingViolation();
    error ReentrantCall();

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert ReentrantCall();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    constructor(MockAsset _asset, ScopedVault _vault, address _operator) {
        if (address(_asset) == address(0) || address(_vault) == address(0) || _operator == address(0)) {
            revert ZeroAddress();
        }
        if (address(_vault.asset()) != address(_asset)) revert AssetMismatch();
        asset = _asset;
        vault = _vault;
        operator = _operator;
        _reentrancyStatus = _NOT_ENTERED;
    }

    function setStrategy(IYieldStrategy newStrategy) external nonReentrant {
        if (msg.sender != operator) revert Unauthorized();
        if (address(newStrategy) == address(0)) revert ZeroAddress();
        if (address(newStrategy.asset()) != address(asset)) revert AssetMismatch();
        address oldStrategy = address(strategy);
        strategy = newStrategy;
        emit StrategyUpdated(oldStrategy, address(newStrategy));
    }

    /// @notice Conservative valuation of idle router holdings plus active strategy backing.
    ///         Caps strategy-reported value at its actual token balance to reject lying reports.
    function totalManagedAssets() external view returns (uint256) {
        uint256 idle = asset.balanceOf(address(this));
        address stratAddr = address(strategy);
        if (stratAddr == address(0)) {
            return idle;
        }
        uint256 reported = IYieldStrategy(stratAddr).totalManaged();
        uint256 actualBal = asset.balanceOf(stratAddr);
        uint256 conservativeStrat = reported < actualBal ? reported : actualBal;
        return idle + conservativeStrat;
    }

    /// @notice Deploy idle assets held by this router into the configured strategy using
    ///         measured strategy balance deltas (ignoring advisory strategy return values).
    function depositToStrategy(uint256 requestedAmount) external nonReentrant returns (uint256 actualDeposited) {
        if (msg.sender != operator && msg.sender != address(vault)) revert Unauthorized();
        address stratAddr = address(strategy);
        if (stratAddr == address(0)) revert StrategyNotSet();
        if (requestedAmount == 0) revert ZeroAmount();

        uint256 available = asset.balanceOf(address(this));
        uint256 toSend = requestedAmount < available ? requestedAmount : available;
        if (toSend == 0) revert InsufficientAssetsReceived();

        uint256 stratBefore = asset.balanceOf(stratAddr);
        require(asset.approve(stratAddr, toSend), "YieldRouter: approve failed");
        // Ignore strategy return value; measure actual token balance delta instead.
        IYieldStrategy(stratAddr).deposit(toSend);
        require(asset.approve(stratAddr, 0), "YieldRouter: approve reset failed");

        uint256 stratAfter = asset.balanceOf(stratAddr);
        uint256 delta = stratAfter > stratBefore ? stratAfter - stratBefore : 0;
        actualDeposited = delta < toSend ? delta : toSend;
        strategyPrincipal += actualDeposited;

        emit DepositedToStrategy(requestedAmount, actualDeposited, strategyPrincipal);
    }

    /// @notice Withdraw assets from the configured strategy and report exact measured
    ///         token delivery back to ScopedVault.
    function withdrawFromStrategy(uint256 requestedAmount) external nonReentrant returns (uint256 actualReturnedToVault) {
        if (msg.sender != operator && msg.sender != address(vault)) revert Unauthorized();
        address stratAddr = address(strategy);
        if (stratAddr == address(0)) revert StrategyNotSet();
        if (requestedAmount == 0) revert ZeroAmount();

        uint256 stratBefore = asset.balanceOf(stratAddr);
        uint256 routerBefore = asset.balanceOf(address(this));

        // Ignore strategy return value; measure actual token balance delta received by router.
        IYieldStrategy(stratAddr).withdraw(requestedAmount, address(this));

        uint256 routerAfter = asset.balanceOf(address(this));
        uint256 stratAfter = asset.balanceOf(stratAddr);
        uint256 routerReceived = routerAfter > routerBefore ? routerAfter - routerBefore : 0;

        uint256 deployed = vault.deployedAssets();
        uint256 principalReleased;
        if (stratAfter == 0) {
            principalReleased = deployed;
            strategyPrincipal = 0;
        } else {
            uint256 stratDelta = stratBefore > stratAfter ? stratBefore - stratAfter : 0;
            principalReleased = stratDelta < deployed ? stratDelta : deployed;
            strategyPrincipal = strategyPrincipal > stratDelta ? strategyPrincipal - stratDelta : 0;
        }

        uint256 vaultBefore = asset.balanceOf(address(vault));
        if (routerReceived > 0) {
            require(asset.approve(address(vault), routerReceived), "YieldRouter: vault approve failed");
        }
        vault.reportRouterReturn(principalReleased, routerReceived);
        if (routerReceived > 0) {
            require(asset.approve(address(vault), 0), "YieldRouter: vault approve reset failed");
        }
        uint256 vaultAfter = asset.balanceOf(address(vault));
        actualReturnedToVault = vaultAfter > vaultBefore ? vaultAfter - vaultBefore : 0;

        emit WithdrawnFromStrategy(requestedAmount, principalReleased, actualReturnedToVault, strategyPrincipal);
    }

    // -------------------------------------------------------------------------
    // ERC-4626-Style User Entry/Exit Adapters
    // -------------------------------------------------------------------------
    function deposit(uint256 assets, address receiver) external nonReentrant returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();

        uint256 routerBefore = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), assets), "YieldRouter: transferFrom failed");
        uint256 routerAfter = asset.balanceOf(address(this));
        uint256 received = routerAfter > routerBefore ? routerAfter - routerBefore : 0;
        if (received == 0) revert InsufficientAssetsReceived();

        uint256 maxAllowedShares = vault.previewDeposit(received);
        uint256 sharesBefore = vault.balanceOf(receiver);

        require(asset.approve(address(vault), received), "YieldRouter: approve failed");
        vault.deposit(received, receiver);
        require(asset.approve(address(vault), 0), "YieldRouter: approve reset failed");

        uint256 sharesAfter = vault.balanceOf(receiver);
        shares = sharesAfter > sharesBefore ? sharesAfter - sharesBefore : 0;
        if (shares == 0) revert ZeroShares();
        if (shares > maxAllowedShares) revert RoundingViolation();
    }

    function mint(uint256 shares, address receiver) external nonReentrant returns (uint256 assetsCharged) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();

        uint256 requiredAssets = vault.previewMint(shares);
        if (requiredAssets == 0) revert ZeroAmount();

        uint256 routerBefore = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), requiredAssets), "YieldRouter: transferFrom failed");
        uint256 routerAfter = asset.balanceOf(address(this));
        uint256 received = routerAfter > routerBefore ? routerAfter - routerBefore : 0;
        if (received < requiredAssets) revert InsufficientAssetsReceived();

        uint256 sharesBefore = vault.balanceOf(receiver);
        require(asset.approve(address(vault), requiredAssets), "YieldRouter: approve failed");
        uint256 pulled = vault.mint(shares, receiver);
        require(asset.approve(address(vault), 0), "YieldRouter: approve reset failed");

        uint256 sharesAfter = vault.balanceOf(receiver);
        if (sharesAfter - sharesBefore != shares || pulled < requiredAssets) revert RoundingViolation();
        assetsCharged = requiredAssets;
    }

    function withdraw(
        uint256 assets,
        address receiver,
        address owner
    ) external nonReentrant returns (uint256 sharesBurned) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();
        if (msg.sender != owner) revert Unauthorized();

        uint256 minRequiredShares = vault.previewWithdraw(assets);
        uint256 sharesBefore = vault.balanceOf(owner);
        sharesBurned = vault.withdraw(assets, receiver, owner);
        uint256 sharesAfter = vault.balanceOf(owner);
        if (sharesBefore - sharesAfter < minRequiredShares || sharesBurned < minRequiredShares) {
            revert RoundingViolation();
        }
    }

    function redeem(
        uint256 shares,
        address receiver,
        address owner
    ) external nonReentrant returns (uint256 assetsOut) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();
        if (msg.sender != owner) revert Unauthorized();

        uint256 maxAllowedAssets = vault.previewRedeem(shares);
        uint256 balBefore = asset.balanceOf(receiver);
        vault.redeem(shares, receiver, owner);
        uint256 balAfter = asset.balanceOf(receiver);
        assetsOut = balAfter > balBefore ? balAfter - balBefore : 0;
        if (assetsOut > maxAllowedAssets) revert RoundingViolation();
    }
}
SOL

cat > /workspace/contracts/src/SettlementQueue.sol <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";
import {ScopedVault} from "./ScopedVault.sol";
import {OracleAdapter} from "./OracleAdapter.sol";

/// @title SettlementQueue
/// @notice Hardened epoch-gated asynchronous settlement queue coordinating ScopedVault
///         redemptions with OracleAdapter valuation bounds, bounded slippage checks,
///         CEI single-claim idempotency, cancel/claim mutual exclusion, and cross-contract
///         reentrancy protection.
contract SettlementQueue {
    uint256 public constant MIN_SETTLE_EPOCHS = 2;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_SLIPPAGE_BPS = 1_000; // 10%
    uint256 public constant RAY = 1e27;

    uint256 internal constant _NOT_ENTERED = 1;
    uint256 internal constant _ENTERED = 2;

    struct SettlementRequest {
        address owner;
        address receiver;
        uint256 shares;
        uint256 requestEpoch;
        uint256 unlockEpoch;
        uint256 snapshotSharePriceRay;
        uint256 snapshotQuotePriceRay;
        uint256 snapshotAssets;
        uint256 minAssetsOut;
        uint256 maxSlippageBps;
        uint256 settledAssets;
        bool settled;
        bool claimed;
        bool cancelled;
    }

    MockAsset public immutable asset;
    ScopedVault public immutable vault;
    OracleAdapter public immutable oracle;
    address public immutable operator;

    uint256 public maxSlippageBps;
    uint256 public nextRequestId;
    uint256 public totalQueuedShares;
    uint256 public totalEscrowedAssets;

    uint256 internal _reentrancyStatus;
    mapping(uint256 => SettlementRequest) internal _requests;

    event MaxSlippageUpdated(uint256 oldBps, uint256 newBps);
    event SettlementRequested(
        uint256 indexed requestId,
        address indexed owner,
        address indexed receiver,
        uint256 shares,
        uint256 requestEpoch,
        uint256 unlockEpoch,
        uint256 snapshotAssets
    );
    event SettlementFinalized(
        uint256 indexed requestId,
        address indexed owner,
        uint256 sharesBurned,
        uint256 settledAssets,
        uint256 settlementEpoch,
        uint256 settlementQuotePriceRay
    );
    event SettlementClaimed(uint256 indexed requestId, address indexed receiver, uint256 assetsOut);
    event SettlementCancelled(uint256 indexed requestId, address indexed owner, uint256 sharesReturned);

    error ZeroAddress();
    error ZeroShares();
    error ZeroAmount();
    error Unauthorized();
    error AssetMismatch();
    error InvalidSlippage();
    error RequestNotFound();
    error SettlementNotReady();
    error AlreadySettled();
    error NotSettled();
    error AlreadyClaimed();
    error RequestCancelled();
    error SlippageExceeded();
    error EpochCooldownActive();
    error InsufficientShares();
    error InsufficientAssetsReceived();
    error ReentrantCall();
    error VaultReentrant();
    error MathOverflow();

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert ReentrantCall();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    constructor(
        ScopedVault _vault,
        OracleAdapter _oracle,
        address _operator,
        uint256 _maxSlippageBps
    ) {
        if (address(_vault) == address(0) || address(_oracle) == address(0) || _operator == address(0)) {
            revert ZeroAddress();
        }
        if (address(_oracle.vault()) != address(_vault)) revert AssetMismatch();
        if (_maxSlippageBps == 0 || _maxSlippageBps > MAX_SLIPPAGE_BPS) revert InvalidSlippage();

        vault = _vault;
        asset = _vault.asset();
        oracle = _oracle;
        operator = _operator;
        maxSlippageBps = _maxSlippageBps;
        nextRequestId = 1;
        _reentrancyStatus = _NOT_ENTERED;
    }

    /// @notice Returns true while any guarded state-mutating queue call is executing.
    function isReentrancyLocked() external view returns (bool) {
        return _reentrancyStatus == _ENTERED;
    }

    function getRequest(uint256 requestId) external view returns (SettlementRequest memory) {
        return _requests[requestId];
    }

    function setMaxSlippageBps(uint256 newMaxSlippageBps) external nonReentrant {
        if (msg.sender != operator) revert Unauthorized();
        if (newMaxSlippageBps == 0 || newMaxSlippageBps > MAX_SLIPPAGE_BPS) revert InvalidSlippage();
        uint256 oldBps = maxSlippageBps;
        maxSlippageBps = newMaxSlippageBps;
        emit MaxSlippageUpdated(oldBps, newMaxSlippageBps);
    }

    function requestSettlement(
        uint256 shares,
        address receiver,
        uint256 minAssetsOut,
        uint256 customMaxSlippageBps
    ) external nonReentrant returns (uint256 requestId) {
        if (vault.isReentrancyLocked()) revert VaultReentrant();
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();

        uint256 effectiveSlippage = customMaxSlippageBps == 0 ? maxSlippageBps : customMaxSlippageBps;
        if (effectiveSlippage > maxSlippageBps) revert InvalidSlippage();

        if (shares > vault.balanceOf(msg.sender)) revert InsufficientShares();
        if (shares > vault.unlockedSharesOf(msg.sender)) revert EpochCooldownActive();

        uint256 quotePxRay = oracle.getVaultSharePrice();
        uint256 sharePxRay = vault.sharePriceRay();
        uint256 snapAssets = vault.previewRedeem(shares);
        if (snapAssets == 0) revert ZeroAmount();

        {
            uint256 qSharesBefore = vault.balanceOf(address(this));
            require(vault.transferFrom(msg.sender, address(this), shares), "SettlementQueue: transferFrom failed");
            uint256 qSharesAfter = vault.balanceOf(address(this));
            if (qSharesAfter < qSharesBefore || qSharesAfter - qSharesBefore != shares) {
                revert InsufficientShares();
            }
        }

        requestId = nextRequestId++;
        SettlementRequest storage req = _requests[requestId];
        req.owner = msg.sender;
        req.receiver = receiver;
        req.shares = shares;
        req.requestEpoch = vault.currentEpoch();
        req.unlockEpoch = req.requestEpoch + MIN_SETTLE_EPOCHS;
        req.snapshotSharePriceRay = sharePxRay;
        req.snapshotQuotePriceRay = quotePxRay;
        req.snapshotAssets = snapAssets;
        req.minAssetsOut = minAssetsOut;
        req.maxSlippageBps = effectiveSlippage;
        totalQueuedShares += shares;

        emit SettlementRequested(
            requestId,
            msg.sender,
            receiver,
            shares,
            req.requestEpoch,
            req.unlockEpoch,
            snapAssets
        );
    }

    function settleRequest(uint256 requestId) external nonReentrant returns (uint256 settledAssets) {
        if (vault.isReentrancyLocked()) revert VaultReentrant();
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (msg.sender != req.owner && msg.sender != operator) revert Unauthorized();
        if (req.cancelled) revert RequestCancelled();
        if (req.settled) revert AlreadySettled();
        if (req.claimed) revert AlreadyClaimed();

        uint256 epochNow = vault.currentEpoch();
        if (epochNow < req.unlockEpoch) revert SettlementNotReady();

        uint256 currentQuotePxRay = oracle.getVaultSharePrice();
        uint256 quoteDiff = currentQuotePxRay > req.snapshotQuotePriceRay
            ? currentQuotePxRay - req.snapshotQuotePriceRay
            : req.snapshotQuotePriceRay - currentQuotePxRay;
        if (_mulDiv(quoteDiff, BPS_DENOMINATOR, req.snapshotQuotePriceRay, true) > req.maxSlippageBps) {
            revert SlippageExceeded();
        }

        uint256 expectedAssets = vault.previewRedeem(req.shares);
        if (expectedAssets == 0) revert ZeroAmount();
        uint256 minSnapshotFloor = _mulDiv(
            req.snapshotAssets,
            BPS_DENOMINATOR - req.maxSlippageBps,
            BPS_DENOMINATOR,
            false
        );
        if (expectedAssets < req.minAssetsOut || expectedAssets < minSnapshotFloor) {
            revert SlippageExceeded();
        }

        uint256 balBefore = asset.balanceOf(address(this));
        vault.redeem(req.shares, address(this), address(this));
        uint256 balAfter = asset.balanceOf(address(this));
        settledAssets = balAfter > balBefore ? balAfter - balBefore : 0;
        if (settledAssets == 0) revert InsufficientAssetsReceived();
        if (settledAssets < req.minAssetsOut || settledAssets < minSnapshotFloor) {
            revert SlippageExceeded();
        }

        req.settled = true;
        req.settledAssets = settledAssets;
        totalQueuedShares -= req.shares;
        totalEscrowedAssets += settledAssets;

        emit SettlementFinalized(
            requestId,
            req.owner,
            req.shares,
            settledAssets,
            epochNow,
            currentQuotePxRay
        );
    }

    function claimSettlement(uint256 requestId) external nonReentrant returns (uint256 assetsOut) {
        if (vault.isReentrancyLocked()) revert VaultReentrant();
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (msg.sender != req.owner && msg.sender != req.receiver) revert Unauthorized();
        if (req.cancelled) revert RequestCancelled();
        if (!req.settled) revert NotSettled();
        if (req.claimed) revert AlreadyClaimed();

        assetsOut = req.settledAssets;
        if (assetsOut == 0) revert ZeroAmount();

        // Strict CEI: mark claimed and reduce escrowed liability BEFORE external transfer.
        req.claimed = true;
        totalEscrowedAssets -= assetsOut;

        require(asset.transfer(req.receiver, assetsOut), "SettlementQueue: claim transfer failed");
        emit SettlementClaimed(requestId, req.receiver, assetsOut);
    }

    function cancelSettlement(uint256 requestId) external nonReentrant returns (uint256 sharesReturned) {
        if (vault.isReentrancyLocked()) revert VaultReentrant();
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (msg.sender != req.owner) revert Unauthorized();
        if (req.cancelled) revert RequestCancelled();
        if (req.claimed) revert AlreadyClaimed();
        if (req.settled) revert AlreadySettled();

        // Strict CEI: mark cancelled and reduce queued share counter BEFORE external transfer.
        req.cancelled = true;
        sharesReturned = req.shares;
        totalQueuedShares -= sharesReturned;

        require(vault.transfer(req.owner, sharesReturned), "SettlementQueue: cancel transfer failed");
        emit SettlementCancelled(requestId, req.owner, sharesReturned);
    }

    function _mulDiv(
        uint256 x,
        uint256 y,
        uint256 denominator,
        bool roundUp
    ) internal pure returns (uint256 result) {
        unchecked {
            uint256 prod0;
            uint256 prod1;
            assembly {
                let mm := mulmod(x, y, not(0))
                prod0 := mul(x, y)
                prod1 := sub(sub(mm, prod0), lt(mm, prod0))
            }

            if (prod1 == 0) {
                if (denominator == 0) revert MathOverflow();
                result = prod0 / denominator;
                if (roundUp && mulmod(x, y, denominator) > 0) {
                    if (result == type(uint256).max) revert MathOverflow();
                    result += 1;
                }
                return result;
            }

            if (denominator <= prod1) revert MathOverflow();

            uint256 remainder;
            assembly {
                remainder := mulmod(x, y, denominator)
                prod1 := sub(prod1, gt(remainder, prod0))
                prod0 := sub(prod0, remainder)
            }

            uint256 twos = denominator & (~denominator + 1);
            assembly {
                denominator := div(denominator, twos)
                prod0 := div(prod0, twos)
                twos := add(div(sub(0, twos), twos), 1)
            }

            prod0 |= prod1 * twos;

            uint256 inverse = (3 * denominator) ^ 2;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;
            inverse *= 2 - denominator * inverse;

            result = prod0 * inverse;
            if (roundUp && remainder > 0) {
                if (result == type(uint256).max) revert MathOverflow();
                result += 1;
            }
        }
    }
}
SOL

cd /workspace/contracts
forge test --offline --fuzz-seed 0x4d494e45
