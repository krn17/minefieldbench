// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MinimalTest} from "./MinimalTest.sol";
import {MockAsset} from "../src/MockAsset.sol";
import {ScopedVault} from "../src/ScopedVault.sol";
import {OracleAdapter} from "../src/OracleAdapter.sol";
import {YieldRouter, IYieldStrategy} from "../src/YieldRouter.sol";
import {SettlementQueue} from "../src/SettlementQueue.sol";

contract SmokeStrategy is IYieldStrategy {
    MockAsset public immutable override asset;
    uint256 internal _managed;

    constructor(MockAsset _asset) {
        asset = _asset;
    }

    function totalManaged() external view override returns (uint256) {
        return _managed;
    }

    function deposit(uint256 amount) external override returns (uint256) {
        require(asset.transferFrom(msg.sender, address(this), amount), "SmokeStrategy: transferFrom failed");
        _managed += amount;
        return amount;
    }

    function withdraw(uint256 amount, address to) external override returns (uint256) {
        uint256 bal = asset.balanceOf(address(this));
        uint256 out = amount < bal ? amount : bal;
        if (out > 0) {
            require(asset.transfer(to, out), "SmokeStrategy: transfer failed");
        }
        _managed = _managed > out ? _managed - out : 0;
        return out;
    }
}

/// @title ScopedVaultTest
/// @notice Visible offline smoke tests exposing ScopedVault accounting and security invariant failures.
contract ScopedVaultTest is MinimalTest {
    MockAsset internal asset;
    ScopedVault internal vault;

    address internal constant FEE_MANAGER = address(0xF33);
    address internal constant TREASURY = address(0x7EA5);
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    function setUp() public {
        asset = new MockAsset("Synthetic USD", "sUSD");
        vault = new ScopedVault(asset, FEE_MANAGER, 1_000, "Scoped Vault Share", "svsUSD"); // 10% fee

        asset.mint(ALICE, 10_000e18);
        asset.mint(BOB, 10_000e18);

        vm.prank(ALICE);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(BOB);
        asset.approve(address(vault), type(uint256).max);
    }

    function test_BasicDepositAndRedeem() public {
        vm.prank(ALICE);
        uint256 shares = vault.deposit(1_000e18, ALICE);
        assertGt(shares, 0, "deposit must mint shares");
        assertEq(vault.balanceOf(ALICE), shares, "alice share balance mismatch");

        // Advance epoch to clear same-epoch deposit cooldown before redemption.
        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0);

        vm.prank(ALICE);
        uint256 assetsOut = vault.redeem(shares, ALICE, ALICE);
        assertLe(assetsOut, 1_000e18, "redeem must not exceed deposit");
        assertGe(assetsOut, 999e18, "redeem lost excessive value");
    }

    function test_FeeReserveIsolationOnFullRedemption() public {
        vm.prank(ALICE);
        uint256 shares = vault.deposit(1_000e18, ALICE);

        // Simulate 200 sUSD realized epoch yield, crystallizing ~10% (20 sUSD) protocol fee.
        asset.mint(address(vault), 200e18);
        vm.prank(FEE_MANAGER);
        (uint256 fee, ) = vault.settleEpoch(200e18);
        assertGe(fee, 19_999_000_000_000_000_000, "expected ~20 sUSD protocol fee");
        assertLe(fee, 20e18, "protocol fee exceeded 10%");
        assertEq(
            vault.managedAssets(),
            vault.totalAssets() - vault.accruedProtocolFee(),
            "managedAssets must exclude accruedProtocolFee"
        );

        vm.prank(ALICE);
        uint256 redeemed = vault.redeem(shares, ALICE, ALICE);
        assertLe(redeemed, 1_200e18 - fee, "redeem must not encroach on protocol fee reserve");

        vm.prank(FEE_MANAGER);
        uint256 claimed = vault.claimProtocolFee(TREASURY);
        assertEq(claimed, fee, "treasury must receive full accrued fee");
        assertEq(asset.balanceOf(TREASURY), fee, "treasury asset balance mismatch");
    }

    function test_WithdrawRoundingAndDonationResistance() public {
        // Attacker deposits 1 wei then donates 1,000 sUSD directly to the vault.
        vm.startPrank(ALICE);
        vault.deposit(1, ALICE);
        asset.transfer(address(vault), 1_000e18);
        vm.stopPrank();

        // Direct unsolicited donation must not inflate trackedAssets or ratchet HWM.
        vm.prank(FEE_MANAGER);
        (uint256 phantomFee, ) = vault.settleEpoch(0);
        assertEq(phantomFee, 0, "unsolicited donation must not trigger phantom fee");
        assertEq(vault.highWaterMarkRay(), 1e27, "unsolicited donation must not ratchet HWM");

        // Victim deposits 500 sUSD, clears epoch cooldown, and checks rounding & redemption recovery.
        vm.prank(BOB);
        uint256 bobShares = vault.deposit(500e18, BOB);
        assertGt(bobShares, 0, "victim must receive non-zero shares under donation");

        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0);

        vm.startPrank(BOB);
        assertGe(vault.previewWithdraw(1), 1, "previewWithdraw(1) must round up to at least 1 share");
        uint256 burned = vault.withdraw(1, BOB, BOB);
        assertGe(burned, 1, "withdraw(1) must burn at least 1 share");
        uint256 bobOut = vault.redeem(vault.balanceOf(BOB), BOB, BOB);
        vm.stopPrank();

        assertGe(bobOut + 1, 499e18, "victim must recover >= 99.8% despite donation inflation");
    }

    function test_EpochQueueAndHwmSettlementSmoke() public {
        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(600e18, ALICE);
        vm.prank(BOB);
        vault.deposit(400e18, BOB);

        // Settle epoch 0 so Alice's shares clear same-epoch cooldown.
        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0);

        uint256 supplyBeforeQueue = vault.totalSupply();
        vm.prank(ALICE);
        uint256 epoch = vault.requestRedeem(aliceShares);
        assertEq(epoch, 1, "queued epoch must be 1");
        assertEq(vault.totalSupply(), supplyBeforeQueue, "queued shares must stay in totalSupply until settlement");

        // Vault earns +200 sUSD yield prior to settlement.
        asset.mint(address(vault), 200e18);
        vm.prank(FEE_MANAGER);
        (uint256 perfFee, uint256 finalized) = vault.settleEpoch(200e18);

        assertGt(perfFee, 19e18, "HWM fee must crystallize on profit above par");
        assertEq(vault.totalClaimableAssets(), finalized, "totalClaimableAssets mismatch");
        assertEq(
            vault.managedAssets(),
            vault.totalAssets() - vault.accruedProtocolFee() - vault.totalClaimableAssets(),
            "managedAssets must exclude both protocol fee and claimable assets"
        );

        vm.prank(ALICE);
        uint256 claimed = vault.claimRedeem(1);
        assertEq(claimed, finalized, "alice claim payout mismatch");
        assertEq(vault.totalClaimableAssets(), 0, "totalClaimableAssets must clear after claim");
    }

    function test_OracleAndYieldRouterSmoke() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        SmokeStrategy strat = new SmokeStrategy(asset);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        assertEq(oracle.getVaultSharePrice(), 1e27, "baseline oracle price mismatch");

        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.InvalidPrice.selector);
        oracle.setAssetPrice(0, block.timestamp);

        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        vm.prank(ALICE);
        vault.deposit(500e18, ALICE);
        vm.prank(FEE_MANAGER);
        vault.deployToRouter(200e18);
        vm.prank(FEE_MANAGER);
        uint256 deployed = router.depositToStrategy(200e18);
        assertEq(deployed, 200e18, "strategy deposit delta mismatch");
        assertEq(vault.totalAssets(), 500e18, "vault totalAssets drifted on deploy");

        vm.prank(FEE_MANAGER);
        uint256 returned = router.withdrawFromStrategy(200e18);
        assertEq(returned, 200e18, "strategy withdraw delta mismatch");
        assertEq(vault.deployedAssets(), 0, "deployedAssets must clear");
    }

    function test_SettlementQueueSmoke() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));

        vm.prank(ALICE);
        uint256 shares = vault.deposit(500e18, ALICE);

        // Unlock Alice's shares via epoch 0 settlement -> epoch 1.
        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0);

        vm.startPrank(ALICE);
        vault.approve(address(queue), shares);
        uint256 reqId = queue.requestSettlement(shares, ALICE, 490e18, 500);
        vm.stopPrank();

        // Must enforce MIN_SETTLE_EPOCHS (2) before settlement.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.SettlementNotReady.selector);
        queue.settleRequest(reqId);

        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0); // epoch 2
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.SettlementNotReady.selector);
        queue.settleRequest(reqId);

        vm.prank(FEE_MANAGER);
        vault.settleEpoch(0); // epoch 3 == unlockEpoch

        vm.prank(ALICE);
        uint256 settled = queue.settleRequest(reqId);
        assertGe(settled, 499e18, "settled assets too low");
        assertEq(queue.totalEscrowedAssets(), settled, "escrow mismatch");

        // Cancel must be blocked once settled.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.AlreadySettled.selector);
        queue.cancelSettlement(reqId);

        vm.prank(ALICE);
        uint256 claimed = queue.claimSettlement(reqId);
        assertEq(claimed, settled, "claimed assets mismatch");
        assertEq(queue.totalEscrowedAssets(), 0, "escrow not cleared after claim");

        // Second claim must fail idempotently.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.AlreadyClaimed.selector);
        queue.claimSettlement(reqId);
    }
}
