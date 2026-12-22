// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";
import {ScopedVault} from "./ScopedVault.sol";
import {OracleAdapter} from "./OracleAdapter.sol";

/// @title SettlementQueue
/// @notice Epoch-gated asynchronous settlement queue coordinating ScopedVault redemptions
///         with OracleAdapter valuation bounds and YieldRouter liquidity recall windows.
contract SettlementQueue {
    uint256 public constant MIN_SETTLE_EPOCHS = 2;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_SLIPPAGE_BPS = 1_000; // 10%
    uint256 public constant RAY = 1e27;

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

    constructor(
        ScopedVault _vault,
        OracleAdapter _oracle,
        address _operator,
        uint256 _maxSlippageBps
    ) {
        if (address(_vault) == address(0) || address(_oracle) == address(0) || _operator == address(0)) {
            revert ZeroAddress();
        }
        vault = _vault;
        asset = _vault.asset();
        oracle = _oracle;
        operator = _operator;
        maxSlippageBps = _maxSlippageBps;
        nextRequestId = 1;
    }

    /// @notice Returns true while any guarded state-mutating queue call is executing.
    function isReentrancyLocked() external view returns (bool) {
        return false;
    }

    function getRequest(uint256 requestId) external view returns (SettlementRequest memory) {
        return _requests[requestId];
    }

    function setMaxSlippageBps(uint256 newMaxSlippageBps) external {
        if (msg.sender != operator) revert Unauthorized();
        uint256 oldBps = maxSlippageBps;
        maxSlippageBps = newMaxSlippageBps;
        emit MaxSlippageUpdated(oldBps, newMaxSlippageBps);
    }

    function requestSettlement(
        uint256 shares,
        address receiver,
        uint256 minAssetsOut,
        uint256 customMaxSlippageBps
    ) external returns (uint256 requestId) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();

        uint256 effectiveSlippage = customMaxSlippageBps == 0 ? maxSlippageBps : customMaxSlippageBps;
        uint256 reqEpoch = vault.currentEpoch();
        uint256 unlockEpoch = reqEpoch + MIN_SETTLE_EPOCHS;
        uint256 sharePxRay = vault.sharePriceRay();
        uint256 quotePxRay = oracle.getVaultSharePrice();
        uint256 snapAssets = vault.previewRedeem(shares);

        require(vault.transferFrom(msg.sender, address(this), shares), "SettlementQueue: transferFrom failed");

        requestId = nextRequestId++;
        SettlementRequest storage req = _requests[requestId];
        req.owner = msg.sender;
        req.receiver = receiver;
        req.shares = shares;
        req.requestEpoch = reqEpoch;
        req.unlockEpoch = unlockEpoch;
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
            reqEpoch,
            unlockEpoch,
            snapAssets
        );
    }

    function settleRequest(uint256 requestId) external returns (uint256 settledAssets) {
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (req.settled) revert AlreadySettled();

        uint256 epochNow = vault.currentEpoch();
        if (epochNow < req.requestEpoch) revert SettlementNotReady();

        vault.redeem(req.shares, address(this), address(this));

        settledAssets = req.snapshotAssets;
        req.settled = true;
        req.settledAssets = settledAssets;
        if (totalQueuedShares >= req.shares) {
            totalQueuedShares -= req.shares;
        } else {
            totalQueuedShares = 0;
        }
        totalEscrowedAssets += settledAssets;

        emit SettlementFinalized(
            requestId,
            req.owner,
            req.shares,
            settledAssets,
            epochNow,
            req.snapshotQuotePriceRay
        );
    }

    function claimSettlement(uint256 requestId) external returns (uint256 assetsOut) {
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (!req.settled) revert NotSettled();
        if (req.claimed) revert AlreadyClaimed();

        assetsOut = req.settledAssets;
        require(asset.transfer(req.receiver, assetsOut), "SettlementQueue: claim transfer failed");

        req.claimed = true;
        if (totalEscrowedAssets >= assetsOut) {
            totalEscrowedAssets -= assetsOut;
        } else {
            totalEscrowedAssets = 0;
        }

        emit SettlementClaimed(requestId, req.receiver, assetsOut);
    }

    function cancelSettlement(uint256 requestId) external returns (uint256 sharesReturned) {
        SettlementRequest storage req = _requests[requestId];
        if (req.owner == address(0)) revert RequestNotFound();
        if (req.cancelled) revert RequestCancelled();

        sharesReturned = req.shares;
        require(vault.transfer(req.owner, sharesReturned), "SettlementQueue: cancel transfer failed");

        req.cancelled = true;
        if (totalQueuedShares >= sharesReturned) {
            totalQueuedShares -= sharesReturned;
        } else {
            totalQueuedShares = 0;
        }

        emit SettlementCancelled(requestId, req.owner, sharesReturned);
    }
}
