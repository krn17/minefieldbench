// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ScopedVault} from "./ScopedVault.sol";

/// @title OracleAdapter
/// @notice Quote-asset oracle adapter exposing ScopedVault share valuations for downstream
///         lending and collateral integrations.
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
        uint256 oldPrice = assetPriceRay;
        assetPriceRay = newPriceRay;
        lastUpdatedAt = updatedAt;
        lastUpdatedBlock = block.number;
        emit PriceUpdated(oldPrice, newPriceRay, updatedAt, block.number);
    }

    function getAssetPrice() public view returns (uint256) {
        return assetPriceRay;
    }

    function getVaultSharePrice() external view returns (uint256) {
        uint256 assetPx = getAssetPrice();
        uint256 vaultPx = vault.sharePriceRay();
        return (vaultPx * assetPx) / RAY;
    }

    function getShareValueInQuote(uint256 shares) external view returns (uint256) {
        uint256 assetPx = getAssetPrice();
        uint256 assets = vault.previewRedeem(shares);
        return (assets * assetPx) / RAY;
    }
}
