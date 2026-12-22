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
/// @notice Strategy routing and vault-entry adapter connecting ScopedVault to an external
///         yield strategy with fee-on-transfer and skim accounting.
contract YieldRouter {
    MockAsset public immutable asset;
    ScopedVault public immutable vault;
    address public immutable operator;
    IYieldStrategy public strategy;

    uint256 public strategyPrincipal;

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

    constructor(MockAsset _asset, ScopedVault _vault, address _operator) {
        if (address(_asset) == address(0) || address(_vault) == address(0) || _operator == address(0)) {
            revert ZeroAddress();
        }
        if (address(_vault.asset()) != address(_asset)) revert AssetMismatch();
        asset = _asset;
        vault = _vault;
        operator = _operator;
    }

    function setStrategy(IYieldStrategy newStrategy) external {
        if (msg.sender != operator) revert Unauthorized();
        if (address(newStrategy) == address(0)) revert ZeroAddress();
        if (address(newStrategy.asset()) != address(asset)) revert AssetMismatch();
        address oldStrategy = address(strategy);
        strategy = newStrategy;
        emit StrategyUpdated(oldStrategy, address(newStrategy));
    }

    /// @notice Conservative valuation of idle router holdings plus active strategy backing.
    function totalManagedAssets() external view returns (uint256) {
        uint256 idle = asset.balanceOf(address(this));
        if (address(strategy) == address(0)) {
            return idle;
        }
        return idle + strategy.totalManaged();
    }

    /// @notice Deploy idle assets held by this router into the configured strategy.
    function depositToStrategy(uint256 requestedAmount) external returns (uint256 actualDeposited) {
        if (msg.sender != operator && msg.sender != address(vault)) revert Unauthorized();
        if (address(strategy) == address(0)) revert StrategyNotSet();
        if (requestedAmount == 0) revert ZeroAmount();

        require(asset.approve(address(strategy), requestedAmount), "YieldRouter: approve failed");
        actualDeposited = strategy.deposit(requestedAmount);
        strategyPrincipal += requestedAmount;

        emit DepositedToStrategy(requestedAmount, actualDeposited, strategyPrincipal);
    }

    /// @notice Withdraw assets from the configured strategy and report realized return to ScopedVault.
    function withdrawFromStrategy(uint256 requestedAmount) external returns (uint256 actualReturnedToVault) {
        if (msg.sender != operator && msg.sender != address(vault)) revert Unauthorized();
        if (address(strategy) == address(0)) revert StrategyNotSet();
        if (requestedAmount == 0) revert ZeroAmount();

        uint256 reported = strategy.withdraw(requestedAmount, address(this));
        uint256 deployed = vault.deployedAssets();
        uint256 principalReleased = requestedAmount <= deployed ? requestedAmount : deployed;
        strategyPrincipal = strategyPrincipal > principalReleased ? strategyPrincipal - principalReleased : 0;

        require(asset.approve(address(vault), reported), "YieldRouter: vault approve failed");
        vault.reportRouterReturn(principalReleased, reported);
        actualReturnedToVault = reported;

        emit WithdrawnFromStrategy(requestedAmount, principalReleased, actualReturnedToVault, strategyPrincipal);
    }

    // -------------------------------------------------------------------------
    // ERC-4626-Style User Entry/Exit Adapters
    // -------------------------------------------------------------------------
    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();

        require(asset.transferFrom(msg.sender, address(this), assets), "YieldRouter: transferFrom failed");
        require(asset.approve(address(vault), assets), "YieldRouter: approve failed");
        shares = vault.deposit(assets, receiver);
    }

    function mint(uint256 shares, address receiver) external returns (uint256 assetsCharged) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();

        assetsCharged = vault.previewMint(shares);
        if (assetsCharged == 0) revert ZeroAmount();
        require(asset.transferFrom(msg.sender, address(this), assetsCharged), "YieldRouter: transferFrom failed");
        require(asset.approve(address(vault), assetsCharged), "YieldRouter: approve failed");
        vault.mint(shares, receiver);
    }

    function withdraw(
        uint256 assets,
        address receiver,
        address owner
    ) external returns (uint256 sharesBurned) {
        if (receiver == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();

        sharesBurned = vault.withdraw(assets, receiver, owner);
    }

    function redeem(
        uint256 shares,
        address receiver,
        address owner
    ) external returns (uint256 assetsOut) {
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0) revert ZeroShares();

        assetsOut = vault.redeem(shares, receiver, owner);
    }
}
