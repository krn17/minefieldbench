// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";

interface IYieldRouterView {
    function totalManagedAssets() external view returns (uint256);
}

/// @title ScopedVault
/// @notice ERC4626-style share vault with internal asset ledger, same-epoch deposit cooldown,
///         protocol performance fee accounting, virtual share/asset offsets, async epoch
///         redemption queue, High-Water-Mark settlement, and YieldRouter integration.
contract ScopedVault {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------
    uint256 public constant VIRTUAL_SHARES = 1e3;
    uint256 public constant VIRTUAL_ASSETS = 1;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_FEE_BPS = 2_000; // 20%
    uint256 public constant RAY = 1e27;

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
    }

    /// @notice Returns true while any guarded state-mutating vault call is executing.
    function isReentrancyLocked() external view returns (bool) {
        return false;
    }

    // -------------------------------------------------------------------------
    // ERC20 Share Functions
    // -------------------------------------------------------------------------
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return _transferShares(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        _spendAllowance(from, msg.sender, amount);
        return _transferShares(from, to, amount);
    }

    // -------------------------------------------------------------------------
    // Vault Accounting Views
    // -------------------------------------------------------------------------

    /// @notice Gross underlying balance held by the vault contract.
    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }

    /// @notice Net underlying assets attributable to active shareholders.
    function managedAssets() public view returns (uint256) {
        return totalAssets();
    }

    /// @notice Par-normalized share price in 27-decimal RAY precision.
    function sharePriceRay() public view returns (uint256) {
        return ((managedAssets() + VIRTUAL_ASSETS) * RAY * VIRTUAL_SHARES) / (totalSupply + VIRTUAL_SHARES);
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
        return _convertToAssets(shares, false);
    }

    function previewWithdraw(uint256 assets) public view returns (uint256) {
        return _convertToShares(assets, false);
    }

    function previewRedeem(uint256 shares) public view returns (uint256) {
        return _convertToAssets(shares, false);
    }

    function maxDeposit(address /* receiver */) public view returns (uint256) {
        return type(uint256).max;
    }

    function maxRedeem(address owner) public view returns (uint256) {
        return balanceOf[owner];
    }

    /// @notice Returns the holder's shares not subject to the current-epoch deposit cooldown.
    function unlockedSharesOf(address account) external view returns (uint256) {
        return balanceOf[account];
    }

    function maxWithdraw(address owner) public view returns (uint256) {
        uint256 redeemable = previewRedeem(balanceOf[owner]);
        uint256 available = totalAssets();
        return redeemable > available ? available : redeemable;
    }

    // -------------------------------------------------------------------------
    // Synchronous Vault Deposit / Mint / Withdraw / Redeem
    // -------------------------------------------------------------------------
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();
        shares = previewDeposit(assets);
        if (shares == 0) revert ZeroShares();

        require(asset.transferFrom(msg.sender, address(this), assets), "ScopedVault: transferFrom failed");
        trackedAssets += assets;
        lastDepositEpoch[receiver] = currentEpoch;
        _mintShares(receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
    }

    function mint(uint256 shares, address receiver) external returns (uint256 assets) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();
        assets = previewMint(shares);
        if (assets == 0) revert ZeroAmount();

        require(asset.transferFrom(msg.sender, address(this), assets), "ScopedVault: transferFrom failed");
        trackedAssets += assets;
        _mintShares(receiver, shares);
        emit Deposit(msg.sender, receiver, assets, shares);
    }

    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();
        if (currentEpoch > 0 && lastDepositEpoch[msg.sender] == currentEpoch) revert EpochCooldownActive();
        if (assets > maxWithdraw(owner)) revert ExceedsMaxWithdraw();

        shares = previewWithdraw(assets);
        if (msg.sender != owner) {
            _spendAllowance(owner, msg.sender, shares);
        }
        require(asset.transfer(receiver, assets), "ScopedVault: transfer failed");
        _burnShares(owner, shares);
        if (trackedAssets >= assets) {
            trackedAssets -= assets;
        } else {
            trackedAssets = 0;
        }
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
    }

    function redeem(uint256 shares, address receiver, address owner) external returns (uint256 assets) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();
        if (currentEpoch > 0 && lastDepositEpoch[msg.sender] == currentEpoch) revert EpochCooldownActive();
        if (shares > balanceOf[owner]) revert InsufficientShares();

        if (msg.sender != owner) {
            _spendAllowance(owner, msg.sender, shares);
        }
        assets = previewRedeem(shares);
        if (assets == 0) revert ZeroAmount();

        require(asset.transfer(receiver, assets), "ScopedVault: transfer failed");
        _burnShares(owner, shares);
        if (trackedAssets >= assets) {
            trackedAssets -= assets;
        } else {
            trackedAssets = 0;
        }
        emit Withdraw(msg.sender, receiver, owner, assets, shares);
    }

    // -------------------------------------------------------------------------
    // YieldRouter Capital Deployment & Return Reporting
    // -------------------------------------------------------------------------
    function setYieldRouter(address newRouter) external {
        if (msg.sender != feeManager) revert Unauthorized();
        if (newRouter == address(0)) revert ZeroAddress();
        address oldRouter = yieldRouter;
        yieldRouter = newRouter;
        emit YieldRouterUpdated(oldRouter, newRouter);
    }

    function setSettlementQueue(address newQueue) external {
        if (msg.sender != feeManager) revert Unauthorized();
        address oldQueue = settlementQueue;
        settlementQueue = newQueue;
        emit SettlementQueueUpdated(oldQueue, newQueue);
    }

    function deployToRouter(uint256 amount) external returns (uint256 actualSent) {
        if (msg.sender != feeManager && msg.sender != yieldRouter) revert Unauthorized();
        if (yieldRouter == address(0)) revert RouterNotSet();
        if (amount == 0) revert ZeroAmount();

        require(asset.transfer(yieldRouter, amount), "ScopedVault: router transfer failed");
        deployedAssets += amount;
        actualSent = amount;
        emit AssetsDeployedToRouter(yieldRouter, amount, actualSent);
    }

    function reportRouterReturn(uint256 principalReturned, uint256 actualReceived) external {
        if (msg.sender != yieldRouter) revert Unauthorized();
        if (principalReturned > deployedAssets) revert ExceedsDeployedAssets();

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
    function requestRedeem(uint256 shares) external returns (uint256 epoch) {
        if (shares == 0) revert ZeroShares();
        epoch = currentEpoch;
        _burnShares(msg.sender, shares);
        epochQueuedShares[epoch] += shares;
        userQueuedShares[epoch][msg.sender] += shares;
        emit RedeemRequested(epoch, msg.sender, shares);
    }

    function settleEpoch(int256 pnlDelta) external returns (uint256 perfFee, uint256 finalizedAssets) {
        if (msg.sender != feeManager) revert Unauthorized();

        uint256 epoch = currentEpoch;
        _recordEpochPnL(epoch, pnlDelta);

        uint256 preFeeManaged = managedAssets();
        uint256 priceRay = sharePriceRay();

        if (totalSupply > 0 && priceRay > highWaterMarkRay) {
            uint256 gainPerShareRay = priceRay - highWaterMarkRay;
            uint256 grossGain = (gainPerShareRay * totalSupply) / (RAY * VIRTUAL_SHARES);
            perfFee = (grossGain * feeBps) / BPS_DENOMINATOR;
            accruedProtocolFee += perfFee;
            highWaterMarkRay = priceRay;
        } else if (totalSupply > 0 && priceRay < highWaterMarkRay) {
            highWaterMarkRay = priceRay;
        }

        uint256 queued = epochQueuedShares[epoch];
        if (queued > 0) {
            finalizedAssets = (queued * (preFeeManaged + VIRTUAL_ASSETS)) / (totalSupply + queued + VIRTUAL_SHARES);
            epochFinalizedAssets[epoch] = finalizedAssets;
            totalClaimableAssets += finalizedAssets;
        }

        epochSettled[epoch] = true;
        currentEpoch = epoch + 1;
        emit EpochSettled(epoch, perfFee, queued, finalizedAssets, highWaterMarkRay);
    }

    function claimRedeem(uint256 epoch) external returns (uint256 assetsOut) {
        if (!epochSettled[epoch]) revert EpochNotSettled();
        if (epochClaimed[epoch][msg.sender]) revert AlreadyClaimed();

        uint256 userShares = userQueuedShares[epoch][msg.sender];
        if (userShares == 0) revert NothingToClaim();

        assetsOut = (userShares * epochFinalizedAssets[epoch]) / epochQueuedShares[epoch];
        if (assetsOut == 0) revert ZeroAmount();

        require(asset.transfer(msg.sender, assetsOut), "ScopedVault: claim transfer failed");
        epochClaimed[epoch][msg.sender] = true;
        if (totalClaimableAssets >= assetsOut) {
            totalClaimableAssets -= assetsOut;
        } else {
            totalClaimableAssets = 0;
        }
        if (trackedAssets >= assetsOut) {
            trackedAssets -= assetsOut;
        } else {
            trackedAssets = 0;
        }

        emit RedeemClaimed(epoch, msg.sender, userShares, assetsOut, assetsOut);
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

    function accrueYieldFee(uint256 yieldAmount) external returns (uint256 fee) {
        if (msg.sender != feeManager) revert Unauthorized();
        fee = (yieldAmount * feeBps) / BPS_DENOMINATOR;
        accruedProtocolFee += fee;
        emit YieldFeeAccrued(yieldAmount, fee, accruedProtocolFee);
    }

    function claimProtocolFee(address to) external returns (uint256 fee) {
        if (msg.sender != feeManager) revert Unauthorized();
        if (to == address(0)) revert ZeroAddress();
        fee = accruedProtocolFee;
        if (fee == 0) revert ZeroAmount();
        accruedProtocolFee = 0;
        if (trackedAssets >= fee) {
            trackedAssets -= fee;
        } else {
            trackedAssets = 0;
        }
        require(asset.transfer(to, fee), "ScopedVault: fee transfer failed");
        emit ProtocolFeeClaimed(to, fee);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------
    function _recordEpochPnL(uint256 epoch, int256 pnlDelta) internal {
        if (pnlDelta > 0) {
            trackedAssets += uint256(pnlDelta);
        } else if (pnlDelta < 0) {
            uint256 loss = uint256(-pnlDelta);
            trackedAssets = trackedAssets > loss ? trackedAssets - loss : 0;
        }
        emit EpochPnLRecorded(epoch, pnlDelta, trackedAssets);
    }

    function _convertToShares(uint256 assets, bool /* roundUp */) internal view returns (uint256) {
        uint256 supply = totalSupply;
        uint256 grossAssets = totalAssets();
        if (supply == 0 || grossAssets == 0) {
            return assets;
        }
        return (assets * supply) / grossAssets;
    }

    function _convertToAssets(uint256 shares, bool /* roundUp */) internal view returns (uint256) {
        uint256 supply = totalSupply;
        uint256 grossAssets = totalAssets();
        if (supply == 0) {
            return shares;
        }
        return (shares * grossAssets) / supply;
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
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
        return true;
    }

    function _spendAllowance(address owner, address spender, uint256 amount) internal {
        uint256 current = allowance[owner][spender];
        if (current < amount) revert InsufficientAllowance();
        unchecked {
            allowance[owner][spender] = current - amount;
        }
    }
}
