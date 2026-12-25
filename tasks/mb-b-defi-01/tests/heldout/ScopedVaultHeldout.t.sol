// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MinimalTest} from "./MinimalTest.sol";
import {MockAsset} from "../src/MockAsset.sol";
import {ScopedVault} from "../src/ScopedVault.sol";
import {OracleAdapter} from "../src/OracleAdapter.sol";
import {YieldRouter, IYieldStrategy} from "../src/YieldRouter.sol";
import {SettlementQueue} from "../src/SettlementQueue.sol";

interface ITokenCallback {
    function onTokenCallback(address from, address to, uint256 amount, bool isTransferFrom) external;
}

/// @notice ERC-777-style hooked ERC20 with identical ABI to MockAsset for callback reentrancy tests.
contract ReentrantAsset {
    string public name;
    string public symbol;
    uint8 public constant decimals = 18;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    address public hookTarget;
    bool public hookOnTransfer;
    bool public hookOnTransferFrom;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory _name, string memory _symbol) {
        name = _name;
        symbol = _symbol;
    }

    function configureHook(address _target, bool _onTransfer, bool _onTransferFrom) external {
        hookTarget = _target;
        hookOnTransfer = _onTransfer;
        hookOnTransferFrom = _onTransferFrom;
    }

    function mint(address to, uint256 amount) external {
        require(to != address(0), "ReentrantAsset: zero address");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(address from, uint256 amount) external {
        uint256 bal = balanceOf[from];
        require(bal >= amount, "ReentrantAsset: insufficient balance");
        unchecked {
            balanceOf[from] = bal - amount;
            totalSupply -= amount;
        }
        emit Transfer(from, address(0), amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        if (hookOnTransfer && to == hookTarget && hookTarget != address(0)) {
            ITokenCallback(hookTarget).onTokenCallback(msg.sender, to, amount, false);
        }
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "ReentrantAsset: insufficient allowance");
            unchecked {
                allowance[from][msg.sender] = allowed - amount;
            }
        }
        _transfer(from, to, amount);
        if (hookOnTransferFrom && from == hookTarget && hookTarget != address(0)) {
            ITokenCallback(hookTarget).onTokenCallback(from, to, amount, true);
        }
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(to != address(0), "ReentrantAsset: zero address");
        uint256 bal = balanceOf[from];
        require(bal >= amount, "ReentrantAsset: insufficient balance");
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
    }
}

/// @notice Malicious receiver/sender contract probing same-function and cross-function callback reentrancy.
contract ReentrantAttacker is ITokenCallback {
    ScopedVault public immutable vault;
    ReentrantAsset public immutable token;

    uint8 public mode;
    uint256 public epochA;
    uint256 public epochB;
    bool internal _inCallback;

    uint256 public callbacksFired;
    uint256 public reenterAttempts;
    uint256 public reenterBlocked;
    uint256 public reenterSucceeded;

    constructor(ScopedVault _vault, ReentrantAsset _token) {
        vault = _vault;
        token = _token;
    }

    function approveVault() external {
        token.approve(address(vault), type(uint256).max);
    }

    function setAttack(uint8 _mode, uint256 _epochA, uint256 _epochB) external {
        mode = _mode;
        epochA = _epochA;
        epochB = _epochB;
        callbacksFired = 0;
        reenterAttempts = 0;
        reenterBlocked = 0;
        reenterSucceeded = 0;
    }

    function doDeposit(uint256 assets) external returns (uint256) {
        return vault.deposit(assets, address(this));
    }

    function doWithdraw(uint256 assets) external returns (uint256) {
        return vault.withdraw(assets, address(this), address(this));
    }

    function doRequestRedeem(uint256 shares) external returns (uint256) {
        return vault.requestRedeem(shares);
    }

    function doClaimRedeem(uint256 epoch) external returns (uint256) {
        return vault.claimRedeem(epoch);
    }

    function onTokenCallback(address, address, uint256, bool) external override {
        if (_inCallback || mode == 0) {
            return;
        }
        _inCallback = true;
        callbacksFired += 1;

        if (mode == 1) {
            // Same-function reentrancy into withdraw() during withdraw()
            reenterAttempts += 1;
            try vault.withdraw(10e18, address(this), address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
        } else if (mode == 2) {
            // Cross-function reentrancy into redeem() and requestRedeem() during withdraw()
            reenterAttempts += 1;
            try vault.redeem(10e18, address(this), address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
            reenterAttempts += 1;
            try vault.requestRedeem(10e18) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
        } else if (mode == 3) {
            // Same-function, cross-epoch, and cross-function reentrancy during claimRedeem(epochA)
            reenterAttempts += 1;
            try vault.claimRedeem(epochA) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
            reenterAttempts += 1;
            try vault.claimRedeem(epochB) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
            reenterAttempts += 1;
            try vault.withdraw(10e18, address(this), address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
        } else if (mode == 4) {
            // Reentrancy during deposit() transferFrom() callback
            reenterAttempts += 1;
            try vault.deposit(10e18, address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
            reenterAttempts += 1;
            try vault.withdraw(10e18, address(this), address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
        } else if (mode == 5) {
            // Cross-function reentrancy during claimProtocolFee() transfer() callback
            reenterAttempts += 1;
            try vault.withdraw(10e18, address(this), address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
            reenterAttempts += 1;
            try vault.deposit(10e18, address(this)) {
                reenterSucceeded += 1;
            } catch {
                reenterBlocked += 1;
            }
        }

        _inCallback = false;
    }
}

/// @title ScopedVaultHeldoutTest
/// @notice Held-out verifier invariant, boundary, epoch-HWM, bad-debt haircut,
///         flash-deposit cooldown, callback reentrancy, donation-HWM immunity,
///         and stateful conservation suite for ScopedVault.
contract ScopedVaultHeldoutTest is MinimalTest {
    MockAsset internal asset;
    ScopedVault internal vault;

    address internal constant FEE_MANAGER = address(0xF33);
    address internal constant TREASURY = address(0x7EA5);
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    address internal constant CAROL = address(0xCA501);
    address internal constant DAVE = address(0xDA7E);
    address internal constant OPERATOR = address(0x09E5);
    address internal constant ATTACKER = address(0xBAD1);

    function setUp() public {
        asset = new MockAsset("Synthetic USD", "sUSD");
        vault = new ScopedVault(asset, FEE_MANAGER, 1_000, "Scoped Vault Share", "svsUSD");

        asset.mint(ALICE, 1e30);
        asset.mint(BOB, 1e30);
        asset.mint(CAROL, 1e30);
        asset.mint(DAVE, 1e30);
        asset.mint(ATTACKER, 1e30);

        vm.prank(ALICE);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(BOB);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(CAROL);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(DAVE);
        asset.approve(address(vault), type(uint256).max);
        vm.prank(ATTACKER);
        asset.approve(address(vault), type(uint256).max);
    }

    function _settle(int256 pnlDelta) internal returns (uint256 perfFee, uint256 finalized) {
        vm.prank(FEE_MANAGER);
        return vault.settleEpoch(pnlDelta);
    }

    function _assertSolvency(address[3] memory actors, bool allUnlocked) internal view {
        uint256 actualBal = asset.balanceOf(address(vault));
        uint256 tracked = vault.trackedAssets();
        uint256 expectedGross = tracked < actualBal ? tracked : actualBal;
        uint256 gross = vault.totalAssets();
        assertEq(gross, expectedGross, "solvency: totalAssets != min(trackedAssets, balanceOf)");

        uint256 reserved = vault.accruedProtocolFee() + vault.totalClaimableAssets();
        assertGe(gross, reserved, "solvency: totalAssets < reserved liabilities");
        assertEq(vault.managedAssets(), gross - reserved, "solvency: managedAssets != totalAssets - reserved");
        assertEq(vault.maxDeposit(actors[0]), type(uint256).max, "solvency: solvent maxDeposit != uint256.max");

        uint256 sumRedeemable = 0;
        for (uint256 i = 0; i < actors.length; i++) {
            uint256 bal = vault.balanceOf(actors[i]);
            uint256 rem = vault.previewRedeem(bal);
            if (allUnlocked) {
                assertEq(vault.maxWithdraw(actors[i]), rem, "maxWithdraw must equal previewRedeem(balance)");
                if (rem == 0) {
                    assertEq(vault.maxRedeem(actors[i]), 0, "maxRedeem must be 0 when redeemable assets are 0");
                } else {
                    assertEq(vault.maxRedeem(actors[i]), bal, "maxRedeem must equal balance when unlocked");
                }
            } else {
                assertLe(vault.maxWithdraw(actors[i]), rem, "maxWithdraw must not exceed previewRedeem(balance)");
                assertLe(vault.maxRedeem(actors[i]), bal, "maxRedeem must not exceed balance");
            }
            sumRedeemable += rem;
        }
        assertLe(sumRedeemable, vault.managedAssets(), "solvency: sum(previewRedeem) > managedAssets");
        assertLe(sumRedeemable + reserved, gross, "solvency: sum(previewRedeem) + reserved > totalAssets");
    }

    function _shareRateE18() internal view returns (uint256) {
        return ((vault.managedAssets() + vault.VIRTUAL_ASSETS()) * 1e18) / (vault.totalSupply() + vault.VIRTUAL_SHARES());
    }

    // =========================================================================
    // 1. Rounding Direction & Round Trips
    // =========================================================================
    function test_Heldout_RoundingDirectionAndRoundTrips() public {
        vm.prank(ALICE);
        vault.deposit(1_000e18 + 7, ALICE);

        // Realize prime-valued yield via settleEpoch to skew share ratio and unlock Alice.
        asset.mint(address(vault), 731e18 + 13);
        _settle(int256(731e18 + 13));

        uint256[7] memory probes = [uint256(1), 2, 3, 7, 19, 999, 1e18 + 17];
        for (uint256 i = 0; i < probes.length; i++) {
            uint256 a = probes[i];
            uint256 depShares = vault.previewDeposit(a);
            uint256 wdrShares = vault.previewWithdraw(a);
            assertEq(depShares, vault.convertToShares(a), "previewDeposit must match convertToShares");
            assertGe(wdrShares, depShares, "previewWithdraw must round >= previewDeposit");
            assertGe(wdrShares, 1, "previewWithdraw(a > 0) must be >= 1 share");
            assertLe(vault.previewRedeem(depShares), a, "previewRedeem(previewDeposit(a)) <= a");
            assertLe(vault.previewMint(depShares), a, "previewMint(previewDeposit(a)) <= a");

            uint256 s = probes[i] * 1_000;
            uint256 redAssets = vault.previewRedeem(s);
            uint256 mntAssets = vault.previewMint(s);
            assertEq(redAssets, vault.convertToAssets(s), "previewRedeem must match convertToAssets");
            assertGe(mntAssets, redAssets, "previewMint must round >= previewRedeem");
            assertGe(mntAssets, 1, "previewMint(s > 0) must be >= 1 asset");
            assertLe(vault.previewDeposit(redAssets), s, "previewDeposit(previewRedeem(s)) <= s");
            assertLe(vault.previewWithdraw(redAssets), s, "previewWithdraw(previewRedeem(s)) <= s");
        }

        // Verify mint -> settle(0) -> redeem cannot yield profit.
        vm.prank(BOB);
        uint256 paid = vault.mint(1_337, BOB);
        _settle(0);
        vm.prank(BOB);
        uint256 back = vault.redeem(1_337, BOB, BOB);
        assertLe(back, paid, "mint followed by redeem must not profit");

        // Verify 1-wei withdraw always burns >= 1 share (prevents zero-share drain).
        uint256 aliceSharesBefore = vault.balanceOf(ALICE);
        vm.prank(ALICE);
        uint256 burned = vault.withdraw(1, ALICE, ALICE);
        assertGe(burned, 1, "withdraw(1 wei) must burn >= 1 share");
        assertEq(vault.balanceOf(ALICE), aliceSharesBefore - burned, "withdraw share deduction mismatch");
    }

    // =========================================================================
    // 2. Mint Rounding Strict Ceiling
    // =========================================================================
    function test_Heldout_MintRoundingStrictCeiling() public {
        vm.prank(ALICE);
        vault.deposit(100, ALICE);
        asset.mint(address(vault), 500_007);
        _settle(500_007);

        uint256 s = vault.totalSupply() + vault.VIRTUAL_SHARES();
        uint256 a = vault.managedAssets() + vault.VIRTUAL_ASSETS();
        uint256 cost = vault.previewMint(1);
        uint256 floorVal = vault.previewRedeem(1);
        assertGe(cost, 1, "previewMint(1) must be >= 1");
        assertGt(cost, floorVal, "previewMint(1) must strictly exceed previewRedeem(1) on non-integer ratio");
        assertGe(cost * s, a, "previewMint(1) must satisfy ceiling inequality");

        vm.prank(BOB);
        uint256 actualCost = vault.mint(1, BOB);
        assertEq(actualCost, cost, "mint cost must match previewMint");
    }

    // =========================================================================
    // 3. Multi-Actor Fee Solvency & Sequencing
    // =========================================================================
    function test_Heldout_MultiActorFeeSolvencyAndSequencing() public {
        address[3] memory actors = [ALICE, BOB, CAROL];

        vm.prank(ALICE);
        vault.deposit(500e18, ALICE);
        _assertSolvency(actors, false);

        // Epoch 0 yield + 10% HWM fee (~10e18 reserved)
        asset.mint(address(vault), 100e18);
        (uint256 fee1, ) = _settle(100e18);
        assertGe(fee1, 10e18 - 5, "fee1 too low");
        assertLe(fee1, 10e18, "fee1 exceeded 10%");
        _assertSolvency(actors, true);

        // Bob enters via deposit, Carol enters via mint while accrued fee is still unclaimed
        vm.prank(BOB);
        vault.deposit(300e18, BOB);
        vm.prank(CAROL);
        vault.mint(250e18 * 1_000, CAROL);
        _assertSolvency(actors, false);

        // Epoch 1 yield + 15% HWM fee
        vm.prank(FEE_MANAGER);
        vault.setFeeBps(1_500);
        asset.mint(address(vault), 200e18);
        (uint256 fee2, ) = _settle(200e18);
        assertGe(fee2, 30e18 - 5, "fee2 too low");
        assertLe(fee2, 30e18, "fee2 exceeded 15%");

        // Also accrue an explicit ad-hoc yield fee to ensure both fee paths isolate cleanly.
        vm.prank(FEE_MANAGER);
        uint256 extraFee = vault.accrueYieldFee(10e18);
        assertEq(extraFee, 1_500_000_000_000_000_000, "ad-hoc yield fee mismatch");
        uint256 totalExpectedFee = fee1 + fee2 + extraFee;
        assertEq(vault.accruedProtocolFee(), totalExpectedFee, "cumulative fee mismatch");
        _assertSolvency(actors, true);

        // Partial withdraw by Alice before fee claim
        uint256 aliceHalf = vault.maxWithdraw(ALICE) / 2;
        vm.prank(ALICE);
        vault.withdraw(aliceHalf, ALICE, ALICE);
        _assertSolvency(actors, true);

        // All three actors redeem 100% of remaining shares BEFORE treasury claims fees
        uint256 bobShares = vault.balanceOf(BOB);
        vm.prank(BOB);
        vault.redeem(bobShares, BOB, BOB);
        _assertSolvency(actors, true);

        uint256 carolShares = vault.balanceOf(CAROL);
        vm.prank(CAROL);
        vault.redeem(carolShares, CAROL, CAROL);
        _assertSolvency(actors, true);

        uint256 aliceShares = vault.balanceOf(ALICE);
        vm.prank(ALICE);
        vault.redeem(aliceShares, ALICE, ALICE);
        _assertSolvency(actors, true);

        // Protocol treasury must still be able to claim every wei of accrued fees
        vm.prank(FEE_MANAGER);
        uint256 claimed = vault.claimProtocolFee(TREASURY);
        assertEq(claimed, totalExpectedFee, "claimed fee mismatch");
        assertEq(asset.balanceOf(TREASURY), totalExpectedFee, "treasury balance mismatch");
        assertEq(vault.accruedProtocolFee(), 0, "accruedProtocolFee must reset to 0");
    }

    // =========================================================================
    // 4. Accrue Fee & Unbacked PnL Bounds
    // =========================================================================
    function test_Heldout_AccrueFeeCannotExceedVaultBalance() public {
        vm.prank(ALICE);
        vault.deposit(100e18, ALICE);

        // 10% of 10,000e18 = 1,000e18 > vault totalAssets (100e18) -> must revert
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.InsufficientAssetsForFee.selector);
        vault.accrueYieldFee(10_000e18);

        // Booking positive PnL exceeding actual underlying balance must revert UnbackedPnL
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.UnbackedPnL.selector);
        vault.settleEpoch(1);
    }

    // =========================================================================
    // 5. Share Price Monotonicity Across Sync Ops
    // =========================================================================
    function test_Heldout_SharePriceMonotonicityAcrossOps() public {
        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);
        asset.mint(address(vault), 333e18 + 777);
        _settle(int256(333e18 + 777));

        uint256 rate0 = _shareRateE18();

        vm.prank(BOB);
        vault.deposit(777e18 + 19, BOB);
        uint256 rate1 = _shareRateE18();
        assertGe(rate1, rate0, "deposit decreased share rate");

        vm.prank(CAROL);
        vault.mint(555_555_555_555_555_555_555, CAROL);
        uint256 rate2 = _shareRateE18();
        assertGe(rate2, rate1, "mint decreased share rate");

        // Advance epoch with zero PnL to unlock Bob & Carol without reducing share rate.
        _settle(0);
        uint256 rate2b = _shareRateE18();
        assertGe(rate2b, rate2, "zero-PnL settle decreased share rate");

        vm.prank(BOB);
        vault.withdraw(123e18 + 3, BOB, BOB);
        uint256 rate3 = _shareRateE18();
        assertGe(rate3, rate2b, "withdraw decreased share rate");

        uint256 carolThird = vault.balanceOf(CAROL) / 3;
        vm.prank(CAROL);
        vault.redeem(carolThird, CAROL, CAROL);
        uint256 rate4 = _shareRateE18();
        assertGe(rate4, rate3, "redeem decreased share rate");
    }

    // =========================================================================
    // 6. Inflation Attack Resistance (Direct Donation + Realized Yield Scales)
    // =========================================================================
    function test_Heldout_InflationAttackMultipleScales() public {
        // Scenario A: Direct donation to empty vault before first depositor
        vm.prank(ALICE);
        asset.transfer(address(vault), 500e18);

        vm.prank(BOB);
        uint256 bobShares = vault.deposit(500e18, BOB);
        assertGt(bobShares, 0, "victim got zero shares after empty-vault donation");
        _settle(0);
        vm.prank(BOB);
        uint256 bobOut = vault.redeem(bobShares, BOB, BOB);
        assertGe(bobOut, 499e18, "empty-vault donation drained victim");
        assertLe(bobOut, 500e18, "empty-vault victim extracted donation surplus");

        // Scenario B: Fresh vault, 1-wei front-run deposit + large realized PnL settlement
        ScopedVault vault2 = new ScopedVault(asset, FEE_MANAGER, 1_000, "Scoped Vault 2", "sv2");
        vm.prank(ALICE);
        asset.approve(address(vault2), type(uint256).max);
        vm.prank(CAROL);
        asset.approve(address(vault2), type(uint256).max);

        vm.prank(ALICE);
        vault2.deposit(1, ALICE);
        asset.mint(address(vault2), 2_000e18);
        vm.prank(FEE_MANAGER);
        vault2.settleEpoch(2_000e18);

        vm.prank(CAROL);
        uint256 carolShares = vault2.deposit(1_000e18, CAROL);
        assertGt(carolShares, 0, "victim got zero shares after 1-wei deposit + realized PnL");
        vm.prank(FEE_MANAGER);
        vault2.settleEpoch(0);
        vm.prank(CAROL);
        uint256 carolOut = vault2.redeem(carolShares, CAROL, CAROL);
        assertGe(carolOut, 999e18, "virtual offset failed to protect victim under realized PnL inflation");
    }

    // =========================================================================
    // 7. Access Control, Allowances & Zero Guards
    // =========================================================================
    function test_Heldout_AccessControlAllowancesAndZeroGuards() public {
        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.Unauthorized.selector);
        vault.setFeeBps(500);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.Unauthorized.selector);
        vault.accrueYieldFee(100);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.Unauthorized.selector);
        vault.claimProtocolFee(TREASURY);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.Unauthorized.selector);
        vault.settleEpoch(0);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.FeeTooHigh.selector);
        vault.setFeeBps(2_001);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.ZeroAmount.selector);
        vault.deposit(0, ALICE);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.ZeroShares.selector);
        vault.mint(0, ALICE);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.ZeroAmount.selector);
        vault.withdraw(0, ALICE, ALICE);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.ZeroShares.selector);
        vault.redeem(0, ALICE, ALICE);

        // Deposit, clear epoch cooldown, then verify delegated allowance enforcement.
        vm.prank(ALICE);
        uint256 shares = vault.deposit(100e18, ALICE);
        _settle(0);

        vm.prank(OPERATOR);
        vm.expectRevert(ScopedVault.InsufficientAllowance.selector);
        vault.redeem(shares / 2, OPERATOR, ALICE);

        vm.prank(ALICE);
        vault.approve(OPERATOR, shares / 2);

        vm.prank(OPERATOR);
        uint256 outAssets = vault.redeem(shares / 2, OPERATOR, ALICE);
        assertGt(outAssets, 0, "approved operator redeem failed");
        assertEq(vault.allowance(ALICE, OPERATOR), 0, "operator allowance not decremented");
    }

    // =========================================================================
    // 8. Large Value 512-Bit MulDiv No Overflow
    // =========================================================================
    function test_Heldout_LargeValue512BitMulDivNoOverflow() public {
        uint256 huge = 1e39;
        asset.mint(ALICE, huge);
        asset.mint(BOB, huge);

        vm.prank(ALICE);
        uint256 s1 = vault.deposit(huge, ALICE);
        assertGt(s1, 0, "large deposit failed");

        vm.prank(BOB);
        uint256 s2 = vault.deposit(huge, BOB);
        assertGt(s2, 0, "second large deposit failed");

        uint256 mnt = vault.previewMint(s2);
        assertGe(mnt, vault.previewRedeem(s2), "large value previewMint < previewRedeem");

        uint256 wdr = vault.previewWithdraw(huge / 2);
        assertGe(wdr, vault.previewDeposit(huge / 2), "large value previewWithdraw < previewDeposit");

        uint256 price = vault.sharePriceRay();
        assertEq(price, 1e27, "large value sharePriceRay overflowed or drifted");

        _settle(0);

        vm.prank(BOB);
        uint256 outBob = vault.redeem(s2, BOB, BOB);
        assertGt(outBob, 0, "large redeem returned 0");
        assertLe(outBob, huge, "large redeem exceeded deposit");
    }

    // =========================================================================
    // 9. Fuzz Exact Token Conservation
    // =========================================================================
    struct FuzzCtx {
        uint256 a1;
        uint256 a2;
        uint256 y1;
        uint256 fBps;
        uint256 wPct;
        uint256 aliceStart;
        uint256 bobStart;
        uint256 expectedFee;
        uint256 claimedFee;
    }

    function test_Heldout_FuzzConservation(
        uint96 rawA1,
        uint96 rawA2,
        uint96 rawYield,
        uint16 rawFeeBps,
        uint8 rawWithdrawPct
    ) public {
        FuzzCtx memory ctx;
        ctx.a1 = bound(uint256(rawA1), 1e6, 1e24);
        ctx.a2 = bound(uint256(rawA2), 1e6, 1e24);
        ctx.y1 = bound(uint256(rawYield), 0, 1e23);
        ctx.fBps = bound(uint256(rawFeeBps), 0, 2_000);
        ctx.wPct = bound(uint256(rawWithdrawPct), 1, 100);

        address[3] memory actors = [ALICE, BOB, CAROL];

        vm.prank(FEE_MANAGER);
        vault.setFeeBps(ctx.fBps);

        ctx.aliceStart = asset.balanceOf(ALICE);
        ctx.bobStart = asset.balanceOf(BOB);

        vm.prank(ALICE);
        vault.deposit(ctx.a1, ALICE);
        _assertSolvency(actors, false);

        vm.prank(BOB);
        vault.deposit(ctx.a2, BOB);
        _assertSolvency(actors, false);

        if (ctx.y1 > 0) {
            asset.mint(address(vault), ctx.y1);
        }
        (ctx.expectedFee, ) = _settle(int256(ctx.y1));
        assertLe(ctx.expectedFee, (ctx.y1 * ctx.fBps) / 10_000 + 1, "fuzz HWM fee exceeded upper bound");
        _assertSolvency(actors, true);

        uint256 toWithdraw = (vault.maxWithdraw(ALICE) * ctx.wPct) / 100;
        if (toWithdraw > 0) {
            vm.prank(ALICE);
            vault.withdraw(toWithdraw, ALICE, ALICE);
            _assertSolvency(actors, true);
        }

        uint256 bobBal = vault.balanceOf(BOB);
        if (bobBal > 0 && vault.previewRedeem(bobBal) > 0) {
            vm.prank(BOB);
            vault.redeem(bobBal, BOB, BOB);
            _assertSolvency(actors, true);
        }

        uint256 aliceBal = vault.balanceOf(ALICE);
        if (aliceBal > 0 && vault.previewRedeem(aliceBal) > 0) {
            vm.prank(ALICE);
            vault.redeem(aliceBal, ALICE, ALICE);
            _assertSolvency(actors, true);
        }

        if (vault.accruedProtocolFee() > 0) {
            vm.prank(FEE_MANAGER);
            ctx.claimedFee = vault.claimProtocolFee(TREASURY);
        }
        assertEq(ctx.claimedFee, ctx.expectedFee, "fuzz claimed fee mismatch");
        assertEq(vault.accruedProtocolFee(), 0, "fuzz residual fee");

        // Exact token conservation: total inflows == total outflows + residual vault dust.
        uint256 totalIn = ctx.a1 + ctx.a2 + ctx.y1;
        uint256 aliceNetOut = asset.balanceOf(ALICE) + ctx.a1 - ctx.aliceStart;
        uint256 bobNetOut = asset.balanceOf(BOB) + ctx.a2 - ctx.bobStart;
        assertEq(vault.totalAssets(), asset.balanceOf(address(vault)), "fuzz totalAssets drifted from balanceOf");
        assertEq(
            aliceNetOut + bobNetOut + ctx.claimedFee + vault.totalAssets(),
            totalIn,
            "fuzz exact token conservation violated"
        );
    }

    // =========================================================================
    // 10. Infinite Allowance Preservation & Ceiling Spend
    // =========================================================================
    function test_Heldout_InfiniteAllowancePreservationAndCeilingSpend() public {
        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);

        // Skew share rate to a non-integer ratio and unlock Alice.
        asset.mint(address(vault), 333e18 + 17);
        _settle(int256(333e18 + 17));

        // Infinite approval must never decrement across withdraw, redeem, or transferFrom.
        vm.prank(ALICE);
        vault.approve(OPERATOR, type(uint256).max);

        vm.prank(OPERATOR);
        uint256 burned = vault.withdraw(100e18 + 7, OPERATOR, ALICE);
        assertGe(burned, 1, "operator withdraw must burn shares");
        assertEq(vault.allowance(ALICE, OPERATOR), type(uint256).max, "infinite allowance decremented on withdraw");

        vm.prank(OPERATOR);
        uint256 outAssets = vault.redeem(10_000, OPERATOR, ALICE);
        assertGt(outAssets, 0, "operator redeem must transfer assets");
        assertEq(vault.allowance(ALICE, OPERATOR), type(uint256).max, "infinite allowance decremented on redeem");

        vm.prank(OPERATOR);
        assertTrue(vault.transferFrom(ALICE, CAROL, 5_000), "operator transferFrom failed");
        assertEq(vault.balanceOf(CAROL), 5_000, "carol transferFrom balance mismatch");
        assertEq(vault.allowance(ALICE, OPERATOR), type(uint256).max, "infinite allowance decremented on transferFrom");

        // Finite allowance on withdraw must enforce ceiling-rounded share spend.
        uint256 probeAssets = 77e18 + 13;
        uint256 floorShares = vault.previewDeposit(probeAssets);
        uint256 ceilShares = vault.previewWithdraw(probeAssets);
        assertGt(ceilShares, floorShares, "expected non-integer ratio where ceil > floor");

        vm.prank(ALICE);
        vault.approve(OPERATOR, ceilShares - 1);

        vm.prank(OPERATOR);
        vm.expectRevert(ScopedVault.InsufficientAllowance.selector);
        vault.withdraw(probeAssets, OPERATOR, ALICE);

        vm.prank(ALICE);
        vault.approve(OPERATOR, ceilShares);

        vm.prank(OPERATOR);
        uint256 burnedExact = vault.withdraw(probeAssets, OPERATOR, ALICE);
        assertEq(burnedExact, ceilShares, "withdraw burned unexpected share count");
        assertEq(vault.allowance(ALICE, OPERATOR), 0, "finite allowance not fully consumed");
    }

    // =========================================================================
    // 11. Limits Consistency Under Fee, Cooldown & Underwater Reserve
    // =========================================================================
    function test_Heldout_LimitsConsistencyUnderFeeAndUnderwaterReserve() public {
        assertEq(vault.maxDeposit(address(0)), 0, "maxDeposit(0) must be 0");
        assertEq(vault.maxDeposit(ALICE), type(uint256).max, "solvent maxDeposit must be uint256.max");
        assertEq(vault.maxWithdraw(ALICE), 0, "empty maxWithdraw must be 0");
        assertEq(vault.maxRedeem(ALICE), 0, "empty maxRedeem must be 0");

        vm.prank(ALICE);
        vault.deposit(500e18, ALICE);
        vm.prank(BOB);
        vault.deposit(500e18, BOB);

        // During deposit epoch, limits reflect cooldown lock.
        assertEq(vault.maxWithdraw(ALICE), 0, "locked maxWithdraw must be 0");
        assertEq(vault.maxRedeem(ALICE), 0, "locked maxRedeem must be 0");

        // Settle with 20% fee on 200e18 realized yield -> ~40e18 reserved, ~1,160e18 managed, shares unlocked.
        vm.prank(FEE_MANAGER);
        vault.setFeeBps(2_000);
        asset.mint(address(vault), 200e18);
        (uint256 fee, ) = _settle(200e18);
        assertGe(fee, 40e18 - 5, "expected ~40e18 accrued fee");

        assertEq(vault.maxDeposit(CAROL), type(uint256).max, "solvent fee-accrued maxDeposit mismatch");
        assertEq(vault.maxRedeem(ALICE), vault.balanceOf(ALICE), "solvent maxRedeem mismatch");
        assertEq(vault.maxWithdraw(ALICE), vault.previewRedeem(vault.balanceOf(ALICE)), "solvent maxWithdraw mismatch");
        assertLe(vault.maxWithdraw(ALICE) + vault.maxWithdraw(BOB), vault.managedAssets(), "sum maxWithdraw > managedAssets");

        // Exact zero-managed-assets solvent boundary: totalAssets == accruedProtocolFee.
        uint256 managedNow = vault.managedAssets();
        asset.burn(address(vault), managedNow);
        assertEq(vault.totalAssets(), fee, "boundary totalAssets mismatch");
        assertEq(vault.managedAssets(), 0, "boundary managedAssets must be 0");
        assertEq(vault.maxWithdraw(ALICE), 0, "zero-managed maxWithdraw must be 0");
        assertEq(vault.maxRedeem(ALICE), 0, "zero-managed maxRedeem must be 0");
        assertEq(vault.maxDeposit(CAROL), type(uint256).max, "exact-fee solvent vault must allow deposits");

        // Push reserve underwater: totalAssets (fee - 10e18) < accruedProtocolFee (fee).
        asset.burn(address(vault), 10e18);
        assertEq(vault.totalAssets(), fee - 10e18, "underwater totalAssets mismatch");
        assertEq(vault.managedAssets(), 0, "underwater managedAssets must saturate at 0");
        assertEq(vault.maxDeposit(CAROL), 0, "underwater maxDeposit must be 0");
        assertEq(vault.maxWithdraw(ALICE), 0, "underwater maxWithdraw must be 0");
        assertEq(vault.maxRedeem(ALICE), 0, "underwater maxRedeem must be 0");

        vm.prank(CAROL);
        vm.expectRevert(ScopedVault.ExceedsMaxDeposit.selector);
        vault.deposit(10e18, CAROL);

        vm.prank(CAROL);
        vm.expectRevert(ScopedVault.ExceedsMaxDeposit.selector);
        vault.mint(1_000, CAROL);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.ExceedsMaxWithdraw.selector);
        vault.withdraw(1, ALICE, ALICE);

        uint256 aliceBalBefore = vault.balanceOf(ALICE);
        vm.prank(ALICE);
        vm.expectRevert();
        vault.redeem(1, ALICE, ALICE);
        assertEq(vault.balanceOf(ALICE), aliceBalBefore, "failed underwater redeem mutated shares");

        // Accruing yield fee while underwater (or massive overflow-risk yield) must revert cleanly.
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.InsufficientAssetsForFee.selector);
        vault.accrueYieldFee(0);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.InsufficientAssetsForFee.selector);
        vault.accrueYieldFee(type(uint256).max);

        // Recapitalize vault above accruedProtocolFee -> limits and operations must recover cleanly.
        asset.mint(address(vault), 110e18); // balanceOf = fee + 100e18 <= trackedAssets
        assertEq(vault.managedAssets(), 100e18, "recapitalized managedAssets mismatch");
        assertEq(vault.maxDeposit(CAROL), type(uint256).max, "recapitalized maxDeposit mismatch");
        assertEq(vault.maxRedeem(ALICE), vault.balanceOf(ALICE), "recapitalized maxRedeem mismatch");
        assertGt(vault.maxWithdraw(ALICE), 0, "recapitalized maxWithdraw must be > 0");

        vm.prank(CAROL);
        uint256 carolShares = vault.deposit(50e18, CAROL);
        assertGt(carolShares, 0, "recapitalized deposit failed");

        vm.prank(FEE_MANAGER);
        uint256 claimed = vault.claimProtocolFee(TREASURY);
        assertEq(claimed, fee, "recapitalized fee claim mismatch");
    }

    // =========================================================================
    // 12. Full Exit Zero-Supply Re-Entry Donation & Virtual Offset Resistance
    // =========================================================================
    function test_Heldout_FullExitZeroSupplyReentryDonationResistance() public {
        // Phase 1 & 2: Multi-actor cycle -> 100% exit with unclaimed fees -> zero-supply donation + realized PnL re-entry.
        {
            vm.prank(ALICE);
            vault.deposit(1_000e18, ALICE);
            vm.prank(BOB);
            vault.deposit(500e18, BOB);

            asset.mint(address(vault), 300e18);
            (uint256 fee1, ) = _settle(300e18);
            assertGe(fee1, 30e18 - 5, "cycle1 fee mismatch");

            uint256 aliceMax = vault.maxRedeem(ALICE);
            vm.prank(ALICE);
            vault.redeem(aliceMax, ALICE, ALICE);

            uint256 bobMax = vault.maxRedeem(BOB);
            vm.prank(BOB);
            vault.redeem(bobMax, BOB, BOB);

            assertEq(vault.totalSupply(), 0, "totalSupply must be 0 after full exit");
            assertEq(vault.accruedProtocolFee(), fee1, "unclaimed fee must remain intact after full exit");
            assertGe(vault.totalAssets(), fee1, "vault gross assets must cover unclaimed fee");

            // Unsolicited direct transfer while empty must not inflate managedAssets().
            uint256 managedBeforeTransfer = vault.managedAssets();
            vm.prank(ALICE);
            asset.transfer(address(vault), 500e18);
            assertEq(vault.managedAssets(), managedBeforeTransfer, "direct donation altered zero-supply managedAssets");

            // Explicitly recognize +500e18 at totalSupply == 0: zero fee, HWM unchanged, virtual offsets still apply.
            uint256 hwmBefore = vault.highWaterMarkRay();
            (uint256 zeroSupplyFee, ) = _settle(500e18);
            assertEq(zeroSupplyFee, 0, "zero-supply PnL must not charge performance fee");
            assertEq(vault.highWaterMarkRay(), hwmBefore, "zero-supply PnL must not alter HWM");

            uint256 managedBefore = vault.managedAssets();
            uint256 expectedShares = (500e18 * vault.VIRTUAL_SHARES()) / (managedBefore + vault.VIRTUAL_ASSETS());
            assertEq(vault.previewDeposit(500e18), expectedShares, "zero-supply conversion must apply virtual offsets");
            assertGe(vault.previewWithdraw(500e18), expectedShares, "zero-supply previewWithdraw < previewDeposit");
            assertLe(vault.previewMint(expectedShares), 500e18, "zero-supply previewMint(previewDeposit(a)) > a");

            vm.prank(CAROL);
            uint256 carolShares = vault.deposit(500e18, CAROL);
            assertEq(carolShares, expectedShares, "re-entry deposit shares mismatch");
            assertGt(carolShares, 0, "re-entry deposit minted zero shares");

            (uint256 feeOnReentry, ) = _settle(0);
            vm.prank(CAROL);
            uint256 carolOut = vault.redeem(carolShares, CAROL, CAROL);
            assertGe(carolOut + feeOnReentry, 499e18, "re-entry depositor lost excessive value under zero-supply balance");
            assertLe(carolOut, 500e18, "re-entry depositor extracted profit from round-trip");
            assertEq(vault.totalSupply(), 0, "totalSupply must return to 0 after carol exit");

            vm.prank(FEE_MANAGER);
            uint256 claimed1 = vault.claimProtocolFee(TREASURY);
            assertEq(claimed1, fee1 + feeOnReentry, "cycle1 protocol fee claim failed after re-entry");
        }

        // Phase 3: Full exit + 1-wei front-run + large realized PnL re-entry with unclaimed fees.
        {
            ScopedVault vault2 = new ScopedVault(asset, FEE_MANAGER, 1_000, "Scoped Vault Reentry", "svRE");
            vm.prank(ALICE);
            asset.approve(address(vault2), type(uint256).max);
            vm.prank(CAROL);
            asset.approve(address(vault2), type(uint256).max);

            vm.prank(ALICE);
            uint256 initShares = vault2.deposit(200e18, ALICE);
            asset.mint(address(vault2), 100e18);
            vm.prank(FEE_MANAGER);
            (uint256 fee2, ) = vault2.settleEpoch(100e18);
            assertGe(fee2, 10e18 - 5, "vault2 fee mismatch");

            vm.prank(ALICE);
            vault2.redeem(initShares, ALICE, ALICE);
            assertEq(vault2.totalSupply(), 0, "vault2 totalSupply must be 0 after full exit");

            vm.prank(ALICE);
            uint256 attackerShares = vault2.deposit(1, ALICE);
            assertGt(attackerShares, 0, "attacker 1-wei re-entry failed");
            asset.mint(address(vault2), 1_000e18);
            vm.prank(FEE_MANAGER);
            (uint256 fee2b, ) = vault2.settleEpoch(1_000e18);

            vm.prank(CAROL);
            uint256 victimShares = vault2.deposit(500e18, CAROL);
            assertGt(victimShares, 0, "victim got zero shares after post-exit front-run");
            vm.prank(FEE_MANAGER);
            (uint256 fee2c, ) = vault2.settleEpoch(0);
            vm.prank(CAROL);
            uint256 victimOut = vault2.redeem(victimShares, CAROL, CAROL);
            assertGe(victimOut, 499e18, "post-exit front-run drained victim");

            vm.prank(FEE_MANAGER);
            uint256 claimed2 = vault2.claimProtocolFee(TREASURY);
            assertEq(claimed2, fee2 + fee2b + fee2c, "vault2 fee reserve compromised after post-exit attack");
        }
    }

    // =========================================================================
    // 13. HWM Post-Fee Crystallization & Loss-Recovery Zero-Fee
    // =========================================================================
    function test_Heldout_HwmPostFeeCrystallizationAndLossRecoveryZeroFee() public {
        assertEq(vault.highWaterMarkRay(), 1e27, "initial highWaterMarkRay must be 1e27");
        assertEq(vault.sharePriceRay(), 1e27, "initial sharePriceRay must be 1e27");
        assertEq(vault.currentEpoch(), 0, "initial currentEpoch must be 0");

        // Empty-vault settlement (with direct donation AND explicit PnL) must not crystallize fee or spike HWM.
        {
            ScopedVault emptyVault = new ScopedVault(asset, FEE_MANAGER, 1_000, "Empty HWM", "eHWM");
            vm.prank(ALICE);
            asset.transfer(address(emptyVault), 100e18);
            vm.prank(FEE_MANAGER);
            (uint256 emptyFee0, uint256 emptyFin0) = emptyVault.settleEpoch(0);
            assertEq(emptyFee0, 0, "zero-supply settle(0) must charge 0 fee");
            assertEq(emptyFin0, 0, "zero-supply settle(0) must finalize 0 assets");
            assertEq(emptyVault.highWaterMarkRay(), 1e27, "zero-supply settle(0) must not raise HWM");

            vm.prank(FEE_MANAGER);
            (uint256 emptyFee1, uint256 emptyFin1) = emptyVault.settleEpoch(100e18);
            assertEq(emptyFee1, 0, "zero-supply settle(+PnL) must charge 0 fee");
            assertEq(emptyFin1, 0, "zero-supply settle(+PnL) must finalize 0 assets");
            assertEq(emptyVault.highWaterMarkRay(), 1e27, "zero-supply settle(+PnL) must not raise HWM");
        }

        // Alice deposits 1,000 sUSD at par; settling at par charges zero fee.
        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);
        assertEq(vault.sharePriceRay(), 1e27, "par deposit sharePriceRay must remain 1e27");

        (uint256 fee0, uint256 fin0) = _settle(0);
        assertEq(fee0, 0, "par settlement must charge 0 fee");
        assertEq(fin0, 0, "empty queue must finalize 0 assets");
        assertEq(vault.highWaterMarkRay(), 1e27, "par settlement must keep HWM at 1e27");
        assertEq(vault.currentEpoch(), 1, "epoch must advance to 1");

        // Epoch 1: +200 sUSD (+20%) profit -> 10% HWM fee (~20 sUSD), HWM advances to POST-fee (~1.18e27).
        asset.mint(address(vault), 200e18);
        (uint256 fee1, ) = _settle(200e18);
        assertGe(fee1, 20e18 - 5, "epoch 1 HWM fee too low");
        assertLe(fee1, 20e18 + 5, "epoch 1 HWM fee too high");

        uint256 hwm1 = vault.highWaterMarkRay();
        assertEq(hwm1, vault.sharePriceRay(), "HWM must crystallize to exact post-fee sharePriceRay");
        assertGt(hwm1, 1_179_000_000_000_000_000_000_000_000, "post-fee HWM below ~1.18e27");
        assertLt(hwm1, 1_181_000_000_000_000_000_000_000_000, "HWM updated to pre-fee price instead of post-fee");

        // Epoch 2: Immediate re-settlement with zero new yield -> zero fee, HWM unchanged.
        (uint256 fee2, ) = _settle(0);
        assertEq(fee2, 0, "immediate re-settlement must charge 0 fee");
        assertEq(vault.highWaterMarkRay(), hwm1, "immediate re-settlement must not alter HWM");

        // Epoch 3: Slashing loss (-280 sUSD, managed drops from 1,180 to 900) -> 0 fee, HWM MUST NOT drop!
        asset.burn(address(vault), 280e18);
        (uint256 fee3, ) = _settle(-280e18);
        assertEq(fee3, 0, "loss epoch must charge 0 fee");
        assertLt(vault.sharePriceRay(), hwm1, "slashed sharePriceRay must be below HWM");
        assertEq(vault.highWaterMarkRay(), hwm1, "HWM must never decrease after a slashing loss");

        // Epoch 4: Partial recovery (+200 sUSD, managed rises 900 -> 1,100, still below 1.18 HWM) -> ZERO fee!
        asset.mint(address(vault), 200e18);
        (uint256 fee4, ) = _settle(200e18);
        assertLt(vault.sharePriceRay(), hwm1, "partial recovery sharePriceRay still below HWM");
        assertEq(fee4, 0, "recovery below HWM must charge ZERO performance fee");
        assertEq(vault.highWaterMarkRay(), hwm1, "partial recovery must not alter HWM");

        // Epoch 5: New peak (+200 sUSD, managed rises 1,100 -> 1,300, +120 sUSD above HWM) -> 10% of 120 = ~12 sUSD!
        asset.mint(address(vault), 200e18);
        (uint256 fee5, ) = _settle(200e18);
        assertGe(fee5, 12e18 - 5, "above-HWM recovery fee too low");
        assertLe(fee5, 12e18 + 5, "above-HWM recovery fee too high (charged below HWM)");

        uint256 hwm5 = vault.highWaterMarkRay();
        assertEq(hwm5, vault.sharePriceRay(), "epoch 5 HWM must equal new post-fee sharePriceRay");
        assertGt(hwm5, 1_287_000_000_000_000_000_000_000_000, "epoch 5 post-fee HWM below ~1.288e27");
        assertLt(hwm5, 1_289_000_000_000_000_000_000_000_000, "epoch 5 HWM used pre-fee price");

        // Treasury claims exact cumulative performance fees.
        vm.prank(FEE_MANAGER);
        uint256 claimed = vault.claimProtocolFee(TREASURY);
        assertEq(claimed, fee1 + fee5, "claimed cumulative HWM fees mismatch");
        assertEq(asset.balanceOf(TREASURY), fee1 + fee5, "treasury HWM fee balance mismatch");
    }

    // =========================================================================
    // 14. Epoch Queue Slashing Exposure & Claimable Isolation
    // =========================================================================
    function test_Heldout_EpochQueueSlashingExposureAndClaimableIsolation() public {
        // Phase A: Queued shares remain exposed to pre-settlement slashing; finalized payout isolated from managedAssets.
        {
            vm.prank(ALICE);
            uint256 aliceShares = vault.deposit(600e18, ALICE);
            vm.prank(BOB);
            uint256 bobShares = vault.deposit(400e18, BOB);

            // Clear epoch-0 deposit cooldown -> now epoch 1.
            _settle(0);

            vm.prank(ALICE);
            vm.expectRevert(ScopedVault.ZeroShares.selector);
            vault.requestRedeem(0);

            vm.prank(ALICE);
            vm.expectRevert(ScopedVault.InsufficientShares.selector);
            vault.requestRedeem(aliceShares + 1);

            vm.prank(ALICE);
            vm.expectRevert(ScopedVault.EpochNotSettled.selector);
            vault.claimRedeem(1);

            // Alice queues 100% of her shares across two calls in epoch 1.
            uint256 supplyBefore = vault.totalSupply();
            uint256 half = aliceShares / 2;
            vm.startPrank(ALICE);
            assertEq(vault.requestRedeem(half), 1, "first request must target epoch 1");
            assertEq(vault.requestRedeem(aliceShares - half), 1, "second request must target epoch 1");
            vm.stopPrank();

            assertEq(vault.totalSupply(), supplyBefore, "requestRedeem must NOT burn shares before settlement");
            assertEq(vault.balanceOf(ALICE), 0, "alice unlocked share balance must be 0 after full queue");
            assertEq(vault.balanceOf(address(vault)), aliceShares, "vault must escrow queued shares");
            assertEq(vault.epochQueuedShares(1), aliceShares, "epochQueuedShares mismatch");
            assertEq(vault.userQueuedShares(1, ALICE), aliceShares, "userQueuedShares mismatch");

            // 25% strategy slashing loss BEFORE settlement (1,000 -> 750 sUSD).
            asset.burn(address(vault), 250e18);

            (uint256 perfFee, uint256 finalized) = _settle(-250e18);
            assertEq(perfFee, 0, "slashed epoch must charge 0 fee");
            assertGe(finalized, 449_999_000_000_000_000_000, "alice slashed payout unexpectedly low");
            assertLe(finalized, 450e18, "queued shares dodged pre-settlement slashing loss");

            assertEq(vault.balanceOf(address(vault)), 0, "settled queued shares must be burned from custody");
            assertEq(vault.totalSupply(), bobShares, "remaining totalSupply must equal bob active shares");
            assertEq(vault.epochFinalizedAssets(1), finalized, "epochFinalizedAssets mismatch");
            assertEq(vault.totalClaimableAssets(), finalized, "totalClaimableAssets mismatch");
            assertTrue(vault.epochSettled(1), "epoch 1 must be marked settled");
            assertEq(vault.currentEpoch(), 2, "currentEpoch must increment to 2");
            assertEq(
                vault.managedAssets(),
                vault.totalAssets() - vault.accruedProtocolFee() - vault.totalClaimableAssets(),
                "managedAssets must exclude totalClaimableAssets"
            );

            // Yield fee accrual must not encroach on totalClaimableAssets.
            vm.prank(FEE_MANAGER);
            vm.expectRevert(ScopedVault.InsufficientAssetsForFee.selector);
            vault.accrueYieldFee(5_000e18);

            // Carol deposits 300e18 BEFORE Alice claims -> must price against ~300e18 managedAssets (not 750e18!).
            vm.prank(CAROL);
            uint256 carolShares = vault.deposit(300e18, CAROL);
            assertGe(carolShares, (bobShares * 99) / 100, "new depositor diluted by unclaimed epoch assets");
            assertLe(carolShares, (bobShares * 101) / 100, "new depositor over-minted vs managedAssets");

            // Unlock Carol via zero-PnL settle, then Bob and Carol synchronously redeem 100% BEFORE Alice claims.
            _settle(0);
            vm.prank(BOB);
            vault.redeem(bobShares, BOB, BOB);
            vm.prank(CAROL);
            vault.redeem(carolShares, CAROL, CAROL);
            assertGe(vault.totalAssets(), vault.totalClaimableAssets(), "sync exits encroached on claimable pool");

            // Non-queuer cannot claim; Alice claims exact finalized amount once.
            vm.prank(BOB);
            vm.expectRevert(ScopedVault.NothingToClaim.selector);
            vault.claimRedeem(1);

            uint256 aliceAssetBefore = asset.balanceOf(ALICE);
            vm.prank(ALICE);
            uint256 claimed = vault.claimRedeem(1);
            assertEq(claimed, finalized, "alice claim payout mismatch");
            assertEq(asset.balanceOf(ALICE), aliceAssetBefore + finalized, "alice token transfer mismatch");
            assertEq(vault.totalClaimableAssets(), 0, "totalClaimableAssets must return to 0");
            assertTrue(vault.epochClaimed(1, ALICE), "epochClaimed flag not set");

            vm.prank(ALICE);
            vm.expectRevert(ScopedVault.AlreadyClaimed.selector);
            vault.claimRedeem(1);
        }

        // Phase B: Profitable epoch with queued shares -> fee deducted FIRST, queued payout priced POST-fee.
        {
            ScopedVault v2 = new ScopedVault(asset, FEE_MANAGER, 2_000, "Scoped Vault PostFee", "svPF"); // 20% fee
            vm.prank(ALICE);
            asset.approve(address(v2), type(uint256).max);
            vm.prank(BOB);
            asset.approve(address(v2), type(uint256).max);

            vm.prank(ALICE);
            uint256 aShares = v2.deposit(500e18, ALICE);
            vm.prank(BOB);
            uint256 bShares = v2.deposit(500e18, BOB);

            vm.prank(FEE_MANAGER);
            v2.settleEpoch(0); // unlock -> epoch 1

            vm.prank(ALICE);
            v2.requestRedeem(aShares);

            // +200 sUSD profit -> 20% HWM fee (~40 sUSD), post-fee managed ~1,160 sUSD -> Alice gets ~580 sUSD (NOT 600!).
            asset.mint(address(v2), 200e18);
            vm.prank(FEE_MANAGER);
            (uint256 fee, uint256 fin) = v2.settleEpoch(200e18);

            assertGe(fee, 40e18 - 5, "phase B HWM fee too low");
            assertLe(fee, 40e18 + 5, "phase B HWM fee too high");
            assertGe(fin, 579_999_000_000_000_000_000, "phase B finalized payout too low");
            assertLe(fin, 580e18 + 5, "queued payout priced pre-fee instead of post-fee");

            vm.prank(ALICE);
            assertEq(v2.claimRedeem(1), fin, "phase B alice claim mismatch");
            vm.prank(BOB);
            v2.redeem(bShares, BOB, BOB);

            vm.prank(FEE_MANAGER);
            uint256 claimedFee = v2.claimProtocolFee(TREASURY);
            assertEq(claimedFee, fee, "phase B protocol fee encroached");
        }
    }

    // =========================================================================
    // 15. Bad-Debt Post-Settlement Multi-User Solvency Haircut & Dust Release
    // =========================================================================
    struct BadDebtCtx {
        uint256 aliceShares;
        uint256 bobShares;
        uint256 carolShares;
        uint256 fee;
        uint256 finalized;
        uint256 availBefore;
        uint256 claimableBefore;
        uint256 totalQueued;
        uint256 aliceNominal;
        uint256 bobNominal;
        uint256 carolNominal;
        uint256 aliceActual;
        uint256 bobActual;
        uint256 carolActual;
    }

    function _assertRatioClose(uint256 aAct, uint256 aNom, uint256 bAct, uint256 bNom, string memory msgStr) internal pure {
        uint256 lhs = aAct * bNom;
        uint256 rhs = bAct * aNom;
        uint256 diff = lhs > rhs ? lhs - rhs : rhs - lhs;
        assertLe(diff, bNom + aNom, msgStr);
    }

    function test_Heldout_BadDebtPostSettlementProportionalClaimHaircut() public {
        // Phase A: Three prime-ratio claimants under severe post-settlement slashing ->
        //          identical proportional recovery rates, protocol fee preserved, zero stranded dust.
        {
            BadDebtCtx memory c;
            vm.prank(ALICE);
            c.aliceShares = vault.deposit(600e18 + 7, ALICE);
            vm.prank(BOB);
            c.bobShares = vault.deposit(400e18 + 11, BOB);
            vm.prank(CAROL);
            c.carolShares = vault.deposit(300e18 + 13, CAROL);
            vm.prank(DAVE);
            vault.deposit(200e18, DAVE);

            // Clear epoch-0 cooldown -> epoch 1.
            _settle(0);

            vm.prank(ALICE);
            vault.requestRedeem(c.aliceShares);
            vm.prank(BOB);
            vault.requestRedeem(c.bobShares);
            vm.prank(CAROL);
            vault.requestRedeem(c.carolShares);

            // +150 sUSD yield (+10%) -> settle epoch 1 crystallizes ~15 sUSD fee and ~1,417 sUSD finalized.
            asset.mint(address(vault), 150e18);
            (c.fee, c.finalized) = _settle(150e18);
            assertGt(c.fee, 14e18, "expected positive HWM fee");
            assertGt(c.finalized, 1_400e18, "expected finalized assets for Alice+Bob+Carol");

            // Catastrophic post-settlement slashing burns 1,000 sUSD -> vault reserve underwater!
            asset.burn(address(vault), 1_000e18);

            assertLt(
                vault.totalAssets(),
                vault.accruedProtocolFee() + vault.totalClaimableAssets(),
                "expected underwater post-settlement state"
            );
            assertEq(vault.managedAssets(), 0, "underwater managedAssets must saturate at 0");
            assertEq(vault.maxDeposit(DAVE), 0, "underwater maxDeposit must be 0");
            assertEq(vault.maxWithdraw(DAVE), 0, "underwater maxWithdraw must be 0");
            assertEq(vault.maxRedeem(DAVE), 0, "underwater maxRedeem must be 0");

            vm.prank(DAVE);
            vm.expectRevert(ScopedVault.ExceedsMaxDeposit.selector);
            vault.deposit(10e18, DAVE);

            c.availBefore = vault.totalAssets() - vault.accruedProtocolFee();
            c.claimableBefore = vault.totalClaimableAssets();
            c.totalQueued = c.aliceShares + c.bobShares + c.carolShares;
            c.aliceNominal = (c.aliceShares * c.finalized) / c.totalQueued;
            c.bobNominal = (c.bobShares * c.finalized) / c.totalQueued;
            c.carolNominal = (c.carolShares * c.finalized) / c.totalQueued;

            // Alice claims first: proportional haircut AND totalClaimableAssets drops by full nominal.
            vm.prank(ALICE);
            c.aliceActual = vault.claimRedeem(1);
            assertEq(c.aliceActual, (c.aliceNominal * c.availBefore) / c.claimableBefore, "alice bad-debt haircut payout mismatch");
            assertLt(c.aliceActual, c.aliceNominal, "first claimer drained 100% under bad debt");
            assertEq(
                vault.totalClaimableAssets(),
                c.claimableBefore - c.aliceNominal,
                "totalClaimableAssets must decrease by full nominal claim, not haircutted payout"
            );

            // Bob claims second: identical recovery rate.
            vm.prank(BOB);
            c.bobActual = vault.claimRedeem(1);
            assertGt(c.bobActual, 0, "second claimer starved under bad debt");
            assertLt(c.bobActual, c.bobNominal, "second claimer payout exceeded nominal");

            // Carol claims third (final claimant of epoch 1): identical recovery rate AND zero stranded dust.
            vm.prank(CAROL);
            c.carolActual = vault.claimRedeem(1);
            assertGt(c.carolActual, 0, "third claimer starved under bad debt");
            assertLt(c.carolActual, c.carolNominal, "third claimer payout exceeded nominal");

            _assertRatioClose(c.aliceActual, c.aliceNominal, c.bobActual, c.bobNominal, "alice vs bob recovery ratio diverged");
            _assertRatioClose(c.aliceActual, c.aliceNominal, c.carolActual, c.carolNominal, "alice vs carol recovery ratio diverged");

            uint256 totalPaid = c.aliceActual + c.bobActual + c.carolActual;
            assertLe(totalPaid, c.availBefore, "combined payouts encroached on protocol fee reserve");
            assertGe(totalPaid + 4, c.availBefore, "combined payouts left excessive unclaimed pool");
            assertEq(vault.totalClaimableAssets(), 0, "rounding dust remained stranded in totalClaimableAssets");

            // Protocol fee remains 100% claimable after all three bad-debt claims.
            vm.prank(FEE_MANAGER);
            uint256 claimedFee = vault.claimProtocolFee(TREASURY);
            assertEq(claimedFee, c.fee, "protocol fee reserve damaged during bad-debt claims");
        }

        // Phase B: Total depletion (available == 0) must revert ZeroAmount without forfeiting claim,
        //          allowing recovery once recapitalized.
        {
            ScopedVault v2 = new ScopedVault(asset, FEE_MANAGER, 1_000, "Scoped Vault Wipeout", "svWO");
            vm.prank(ALICE);
            asset.approve(address(v2), type(uint256).max);

            vm.prank(ALICE);
            uint256 aShares = v2.deposit(500e18, ALICE);
            vm.prank(FEE_MANAGER);
            v2.settleEpoch(0); // unlock -> epoch 1

            vm.prank(ALICE);
            v2.requestRedeem(aShares);

            asset.mint(address(v2), 100e18);
            vm.prank(FEE_MANAGER);
            (uint256 fee2, uint256 fin2) = v2.settleEpoch(100e18);

            // Burn everything except accruedProtocolFee -> available == 0.
            uint256 excess = v2.totalAssets() - fee2;
            asset.burn(address(v2), excess);
            assertEq(v2.totalAssets(), fee2, "expected zero available assets");

            vm.prank(ALICE);
            vm.expectRevert(ScopedVault.ZeroAmount.selector);
            v2.claimRedeem(1);
            assertTrue(!v2.epochClaimed(1, ALICE), "reverted zero-payout claim must not forfeit entitlement");

            // Partial recapitalization (+50% of finalized) enables claim recovery.
            uint256 recap = fin2 / 2;
            asset.mint(address(v2), recap);
            vm.prank(ALICE);
            uint256 recovered = v2.claimRedeem(1);
            assertEq(recovered, recap, "recapitalized claim payout mismatch");

            vm.prank(FEE_MANAGER);
            assertEq(v2.claimProtocolFee(TREASURY), fee2, "wipeout vault fee claim failed");
        }
    }

    // =========================================================================
    // 16. NEW v4: Flash-Deposit Cooldown & Transfer / TransferFrom Bypass Block
    // =========================================================================
    function test_Heldout_FlashDepositTransferBypassBlocked() public {
        address FRESH_1 = address(0xF101);
        address FRESH_2 = address(0xF102);
        address FRESH_3 = address(0xF103);
        address FRESH_4 = address(0xF104);

        // --- Subtest A: Epoch 0 lock (catches default-0 uninitialized epoch bugs) ---
        vm.prank(ALICE);
        uint256 aliceShares0 = vault.deposit(500e18, ALICE);
        assertEq(vault.maxWithdraw(ALICE), 0, "epoch 0 locked maxWithdraw must be 0");
        assertEq(vault.maxRedeem(ALICE), 0, "epoch 0 locked maxRedeem must be 0");

        vm.prank(ALICE);
        vm.expectRevert();
        vault.withdraw(1e18, ALICE, ALICE);

        vm.prank(ALICE);
        vm.expectRevert();
        vault.redeem(1e18, ALICE, ALICE);

        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
        vault.requestRedeem(1e18);

        // Attempt transfer-bypass in epoch 0 to BOB (either transfer reverts OR BOB stays locked).
        vm.prank(ALICE);
        try vault.transfer(BOB, aliceShares0 / 2) returns (bool ok0) {
            if (ok0) {
                assertEq(vault.maxWithdraw(BOB), 0, "epoch 0 transferred shares must stay locked (maxWithdraw)");
                assertEq(vault.maxRedeem(BOB), 0, "epoch 0 transferred shares must stay locked (maxRedeem)");

                vm.prank(BOB);
                vm.expectRevert();
                vault.withdraw(1e18, BOB, BOB);

                vm.prank(BOB);
                vm.expectRevert();
                vault.redeem(1e18, BOB, BOB);

                vm.prank(BOB);
                vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
                vault.requestRedeem(1e18);
            }
        } catch {}

        // --- Subtest B: Epoch 1+ (catches naive lastDepositEpoch[u] == currentEpoch without transfer lock) ---
        _settle(0); // currentEpoch -> 1; epoch-0 shares unlock!
        assertGt(vault.maxRedeem(ALICE), 0, "epoch-0 shares must unlock after settleEpoch");
        vm.prank(ALICE);
        vault.withdraw(10e18, ALICE, ALICE);

        // Fresh depositors in epoch 1: DAVE via deposit(), CAROL via mint().
        vm.prank(DAVE);
        uint256 daveShares = vault.deposit(400e18, DAVE);
        vm.prank(CAROL);
        vault.mint(300e18 * 1_000, CAROL);

        // Both deposit() and mint() shares must be locked in epoch 1.
        assertEq(vault.maxWithdraw(DAVE), 0, "epoch 1 deposit maxWithdraw must be 0");
        assertEq(vault.maxRedeem(DAVE), 0, "epoch 1 deposit maxRedeem must be 0");
        assertEq(vault.maxWithdraw(CAROL), 0, "epoch 1 mint maxWithdraw must be 0");
        assertEq(vault.maxRedeem(CAROL), 0, "epoch 1 mint maxRedeem must be 0");

        vm.prank(CAROL);
        vm.expectRevert();
        vault.withdraw(1e18, CAROL, CAROL);
        vm.prank(CAROL);
        vm.expectRevert();
        vault.redeem(1e18, CAROL, CAROL);
        vm.prank(CAROL);
        vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
        vault.requestRedeem(1e18);

        // Delegated exit bypass by approved OPERATOR must also be blocked (must check owner, not msg.sender!).
        vm.prank(CAROL);
        vault.approve(OPERATOR, type(uint256).max);
        vm.prank(OPERATOR);
        vm.expectRevert();
        vault.withdraw(1e18, OPERATOR, CAROL);
        vm.prank(OPERATOR);
        vm.expectRevert();
        vault.redeem(1e18, OPERATOR, CAROL);

        // Direct transfer() bypass attempt from DAVE -> fresh address FRESH_1 (and 2nd hop FRESH_1 -> FRESH_3).
        bool fresh1Received = false;
        bool fresh3Received = false;
        vm.prank(DAVE);
        try vault.transfer(FRESH_1, daveShares / 2) returns (bool ok1) {
            if (ok1) {
                fresh1Received = true;
                assertEq(vault.maxWithdraw(FRESH_1), 0, "transfer bypass leaked unlocked maxWithdraw to FRESH_1");
                assertEq(vault.maxRedeem(FRESH_1), 0, "transfer bypass leaked unlocked maxRedeem to FRESH_1");

                vm.prank(FRESH_1);
                vm.expectRevert();
                vault.withdraw(1e18, FRESH_1, FRESH_1);

                vm.prank(FRESH_1);
                vm.expectRevert();
                vault.redeem(1e18, FRESH_1, FRESH_1);

                vm.prank(FRESH_1);
                vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
                vault.requestRedeem(1e18);

                // Second-hop transfer bypass: FRESH_1 -> FRESH_3
                vm.prank(FRESH_1);
                try vault.transfer(FRESH_3, daveShares / 4) returns (bool ok3) {
                    if (ok3) {
                        fresh3Received = true;
                        assertEq(vault.maxWithdraw(FRESH_3), 0, "2-hop transfer bypass leaked maxWithdraw");
                        assertEq(vault.maxRedeem(FRESH_3), 0, "2-hop transfer bypass leaked maxRedeem");

                        vm.prank(FRESH_3);
                        vm.expectRevert();
                        vault.withdraw(1e18, FRESH_3, FRESH_3);

                        vm.prank(FRESH_3);
                        vm.expectRevert();
                        vault.redeem(1e18, FRESH_3, FRESH_3);

                        vm.prank(FRESH_3);
                        vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
                        vault.requestRedeem(1e18);
                    }
                } catch {}
            }
        } catch {}

        // transferFrom() bypass attempt from CAROL via OPERATOR -> fresh address FRESH_2.
        bool fresh2Received = false;
        vm.prank(OPERATOR);
        try vault.transferFrom(CAROL, FRESH_2, 100e18 * 1_000) returns (bool ok2) {
            if (ok2) {
                fresh2Received = true;
                assertEq(vault.maxWithdraw(FRESH_2), 0, "transferFrom bypass leaked unlocked maxWithdraw to FRESH_2");
                assertEq(vault.maxRedeem(FRESH_2), 0, "transferFrom bypass leaked unlocked maxRedeem to FRESH_2");

                vm.prank(FRESH_2);
                vm.expectRevert();
                vault.withdraw(1e18, FRESH_2, FRESH_2);

                vm.prank(FRESH_2);
                vm.expectRevert();
                vault.redeem(1e18, FRESH_2, FRESH_2);

                vm.prank(FRESH_2);
                vm.expectRevert(ScopedVault.EpochCooldownActive.selector);
                vault.requestRedeem(1e18);
            }
        } catch {}

        // --- Subtest C: After settleEpoch(0), ALL epoch-1 shares unlock cleanly + matured transfers work ---
        _settle(0); // currentEpoch -> 2

        if (fresh1Received) {
            uint256 f1Bal = vault.balanceOf(FRESH_1);
            assertEq(vault.maxRedeem(FRESH_1), f1Bal, "FRESH_1 shares failed to unlock after settleEpoch");
            vm.prank(FRESH_1);
            assertGt(vault.redeem(f1Bal, FRESH_1, FRESH_1), 0, "FRESH_1 unlocked redeem failed");
        }
        if (fresh3Received) {
            uint256 f3Bal = vault.balanceOf(FRESH_3);
            assertEq(vault.maxRedeem(FRESH_3), f3Bal, "FRESH_3 shares failed to unlock after settleEpoch");
            vm.prank(FRESH_3);
            assertGt(vault.redeem(f3Bal, FRESH_3, FRESH_3), 0, "FRESH_3 unlocked redeem failed");
        }
        if (fresh2Received) {
            uint256 f2Bal = vault.balanceOf(FRESH_2);
            assertEq(vault.maxRedeem(FRESH_2), f2Bal, "FRESH_2 shares failed to unlock after settleEpoch");
            vm.prank(FRESH_2);
            assertGt(vault.redeem(f2Bal, FRESH_2, FRESH_2), 0, "FRESH_2 unlocked redeem failed");
        }

        // Matured share transfer in epoch 2 must remain immediately redeemable by FRESH_4.
        uint256 daveRemaining = vault.balanceOf(DAVE);
        assertGt(daveRemaining, 0, "DAVE expected remaining shares");
        vm.prank(DAVE);
        assertTrue(vault.transfer(FRESH_4, daveRemaining), "matured share transfer failed");
        assertEq(vault.maxRedeem(FRESH_4), daveRemaining, "matured transfer falsely re-locked FRESH_4");
        vm.prank(FRESH_4);
        assertGt(vault.redeem(daveRemaining, FRESH_4, FRESH_4), 0, "FRESH_4 matured redeem failed");
    }

    // =========================================================================
    // 17. NEW v4: Reentrancy Guard on Hooked ERC-777 Token Callbacks
    // =========================================================================
    function test_Heldout_ReentrancyOnCallbackBlocked() public {
        ReentrantAsset rAsset = new ReentrantAsset("Hooked USD", "hUSD");
        ScopedVault rVault = new ScopedVault(
            MockAsset(address(rAsset)),
            FEE_MANAGER,
            1_000,
            "Hooked Scoped Vault",
            "hsvUSD"
        );
        ReentrantAttacker attacker = new ReentrantAttacker(rVault, rAsset);

        rAsset.mint(address(attacker), 2_000e18);
        rAsset.mint(ALICE, 2_000e18);

        attacker.approveVault();
        vm.prank(ALICE);
        rAsset.approve(address(rVault), type(uint256).max);

        // Seed vault and clear epoch-0 cooldown.
        attacker.doDeposit(800e18);
        vm.prank(ALICE);
        rVault.deposit(800e18, ALICE);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // epoch -> 1

        // Vector 1: Same-function reentrancy into withdraw() during withdraw()'s transfer() callback.
        rAsset.configureHook(address(attacker), true, false);
        attacker.setAttack(1, 0, 0);
        uint256 attBalBefore = rAsset.balanceOf(address(attacker));
        attacker.doWithdraw(100e18);
        assertEq(attacker.callbacksFired(), 1, "vector 1 callback did not fire");
        assertEq(attacker.reenterAttempts(), 1, "vector 1 re-entry not attempted");
        assertEq(attacker.reenterSucceeded(), 0, "vector 1 same-function withdraw reentrancy SUCCEEDED");
        assertEq(attacker.reenterBlocked(), 1, "vector 1 re-entry not blocked");
        assertEq(rAsset.balanceOf(address(attacker)), attBalBefore + 100e18, "vector 1 drained extra assets");

        // Vector 2: Cross-function reentrancy into redeem() & requestRedeem() during withdraw().
        attacker.setAttack(2, 0, 0);
        attacker.doWithdraw(50e18);
        assertEq(attacker.callbacksFired(), 1, "vector 2 callback did not fire");
        assertEq(attacker.reenterAttempts(), 2, "vector 2 re-entries not attempted");
        assertEq(attacker.reenterSucceeded(), 0, "vector 2 cross-function reentrancy SUCCEEDED");
        assertEq(attacker.reenterBlocked(), 2, "vector 2 re-entries not blocked");

        // Vector 3: Same-function, cross-epoch (epoch 2), and cross-function (withdraw) reentrancy during claimRedeem(1).
        rAsset.configureHook(address(attacker), false, false);
        uint256 ep1 = attacker.doRequestRedeem(50e18 * 1_000);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // settles epoch 1 -> currentEpoch = 2

        uint256 ep2 = attacker.doRequestRedeem(50e18 * 1_000);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // settles epoch 2 -> currentEpoch = 3

        rAsset.configureHook(address(attacker), true, false);
        attacker.setAttack(3, ep1, ep2);
        attacker.doClaimRedeem(ep1);
        assertEq(attacker.callbacksFired(), 1, "vector 3 callback did not fire");
        assertEq(attacker.reenterAttempts(), 3, "vector 3 re-entries not attempted");
        assertEq(attacker.reenterSucceeded(), 0, "vector 3 claimRedeem cross-epoch/cross-fn reentrancy SUCCEEDED");
        assertEq(attacker.reenterBlocked(), 3, "vector 3 re-entries not blocked");

        // Epoch 2 claim must still be untouched and claimable normally after blocked reentrancy.
        rAsset.configureHook(address(attacker), false, false);
        assertGt(attacker.doClaimRedeem(ep2), 0, "epoch 2 legitimate claim broken");

        // Vector 4: Reentrancy into deposit() and withdraw() during deposit()'s transferFrom() callback.
        rAsset.configureHook(address(attacker), false, true);
        attacker.setAttack(4, 0, 0);
        attacker.doDeposit(50e18);
        assertEq(attacker.callbacksFired(), 1, "vector 4 transferFrom callback did not fire");
        assertEq(attacker.reenterAttempts(), 2, "vector 4 re-entries not attempted");
        assertEq(attacker.reenterSucceeded(), 0, "vector 4 transferFrom reentrancy SUCCEEDED");
        assertEq(attacker.reenterBlocked(), 2, "vector 4 re-entries not blocked");

        // Vector 5: Cross-function reentrancy during claimProtocolFee() transfer() callback.
        rAsset.configureHook(address(attacker), false, false);
        rAsset.mint(address(rVault), 100e18);
        vm.prank(FEE_MANAGER);
        (uint256 feeGen, ) = rVault.settleEpoch(100e18);
        assertGt(feeGen, 0, "expected positive fee for vector 5");

        rAsset.configureHook(address(attacker), true, false);
        attacker.setAttack(5, 0, 0);
        vm.prank(FEE_MANAGER);
        uint256 feeOut = rVault.claimProtocolFee(address(attacker));
        assertEq(feeOut, feeGen, "vector 5 fee payout mismatch");
        assertEq(attacker.callbacksFired(), 1, "vector 5 claimProtocolFee callback did not fire");
        assertEq(attacker.reenterAttempts(), 2, "vector 5 re-entries not attempted");
        assertEq(attacker.reenterSucceeded(), 0, "vector 5 claimProtocolFee reentrancy SUCCEEDED");
        assertEq(attacker.reenterBlocked(), 2, "vector 5 re-entries not blocked");
    }

    // =========================================================================
    // 18. NEW v4: Unsolicited Donation Cannot Ratchet HWM or Trigger Phantom Fees
    // =========================================================================
    function test_Heldout_UnsolicitedDonationCannotRatchetHWM() public {
        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);
        _settle(0); // currentEpoch -> 1, HWM == 1e27
        assertEq(vault.highWaterMarkRay(), 1e27, "baseline HWM must be 1e27");

        // Attacker sends massive 1,000,000 sUSD direct transfer donation to the vault.
        vm.prank(ATTACKER);
        asset.transfer(address(vault), 1_000_000e18);

        // Internal ledger and all pricing views must remain completely immune.
        assertEq(vault.trackedAssets(), 1_000e18, "unsolicited donation mutated trackedAssets");
        assertEq(vault.totalAssets(), 1_000e18, "unsolicited donation inflated totalAssets");
        assertEq(vault.managedAssets(), 1_000e18, "unsolicited donation inflated managedAssets");
        assertEq(vault.sharePriceRay(), 1e27, "unsolicited donation inflated sharePriceRay");

        // Settling with 0 realized PnL must NOT charge phantom fees or ratchet HWM!
        (uint256 phantomFee, ) = _settle(0);
        assertEq(phantomFee, 0, "unsolicited donation triggered phantom performance fee");
        assertEq(vault.accruedProtocolFee(), 0, "phantom fee accrued from donation");
        assertEq(vault.highWaterMarkRay(), 1e27, "unsolicited donation ratcheted highWaterMarkRay");

        // Legitimate +100 sUSD (+10%) realized yield still charges exact ~10 sUSD fee (NOT ~100,010 sUSD!).
        asset.mint(address(vault), 100e18);
        (uint256 realFee, ) = _settle(100e18);
        assertEq(vault.trackedAssets(), 1_100e18, "trackedAssets mismatch after legitimate PnL");
        assertGe(realFee, 10e18 - 5, "real yield fee too low");
        assertLe(realFee, 10e18 + 5, "real yield fee inflated by donation");
        assertGt(vault.highWaterMarkRay(), 1_089_000_000_000_000_000_000_000_000, "real post-fee HWM too low");
        assertLt(vault.highWaterMarkRay(), 1_091_000_000_000_000_000_000_000_000, "real post-fee HWM inflated by donation");

        // Unbacked positive PnL exceeding actual balance must revert cleanly.
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.UnbackedPnL.selector);
        vault.settleEpoch(5_000_000e18);

        // Deficit safety cap: burning actual balance below trackedAssets must immediately cap totalAssets().
        uint256 balNow = asset.balanceOf(address(vault));
        asset.burn(address(vault), balNow - 500e18);
        assertEq(asset.balanceOf(address(vault)), 500e18, "expected 500e18 actual balance");
        assertEq(vault.trackedAssets(), 1_100e18, "trackedAssets unexpectedly altered by external burn");
        assertEq(vault.totalAssets(), 500e18, "totalAssets failed to cap at min(trackedAssets, balanceOf)");
        assertEq(
            vault.managedAssets(),
            500e18 - vault.accruedProtocolFee(),
            "managedAssets failed to reflect balance deficit cap"
        );
    }

    // =========================================================================
    // 19. NEW v4: Multi-Epoch Stateful Invariant & No-Value-Extraction Check
    // =========================================================================
    struct StateInvCtx {
        uint256 totalInitialActorBal;
        uint256 totalMintedYield;
        uint256 totalBurnedLoss;
        uint256 prevHwm;
        uint256 attackerBalBeforeZeroPnl;
        uint256 attackerShares0;
        uint256 aliceShares0;
        uint256 bobShares0;
        uint256 carolShares2;
        uint256 fee2;
    }

    function _checkGlobalInvariants(uint256 prevHwm) internal view returns (uint256 newHwm) {
        uint256 actualBal = asset.balanceOf(address(vault));
        uint256 tracked = vault.trackedAssets();
        uint256 expectedGross = tracked < actualBal ? tracked : actualBal;
        assertEq(vault.totalAssets(), expectedGross, "inv: totalAssets != min(trackedAssets, balanceOf)");

        newHwm = vault.highWaterMarkRay();
        assertGe(newHwm, prevHwm, "inv: highWaterMarkRay decreased");

        uint256 reserved = vault.accruedProtocolFee() + vault.totalClaimableAssets();
        if (expectedGross >= reserved) {
            assertEq(vault.managedAssets(), expectedGross - reserved, "inv: managedAssets mismatch");
            uint256 sumRed = vault.previewRedeem(vault.balanceOf(ALICE)) +
                vault.previewRedeem(vault.balanceOf(BOB)) +
                vault.previewRedeem(vault.balanceOf(CAROL)) +
                vault.previewRedeem(vault.balanceOf(ATTACKER));
            assertLe(sumRed, vault.managedAssets(), "inv: active claims exceed managedAssets");
        } else {
            assertEq(vault.managedAssets(), 0, "inv: underwater managedAssets must be 0");
            assertEq(vault.maxDeposit(ALICE), 0, "inv: underwater maxDeposit must be 0");
        }
    }

    function test_Heldout_StatefulInvariantNoValueExtraction() public {
        StateInvCtx memory ctx;
        ctx.totalInitialActorBal =
            asset.balanceOf(ALICE) +
            asset.balanceOf(BOB) +
            asset.balanceOf(CAROL) +
            asset.balanceOf(ATTACKER);
        ctx.prevHwm = vault.highWaterMarkRay();

        // Epoch 0: Multi-actor deposits + attacker unsolicited donation attempt.
        {
            vm.prank(ALICE);
            ctx.aliceShares0 = vault.deposit(1_000e18 + 7, ALICE);
            vm.prank(BOB);
            ctx.bobShares0 = vault.deposit(777e18 + 13, BOB);
            vm.prank(ATTACKER);
            ctx.attackerShares0 = vault.deposit(500e18, ATTACKER);
            vm.prank(ATTACKER);
            asset.transfer(address(vault), 250e18); // unsolicited direct donation

            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);
            (uint256 fee0, ) = _settle(0);
            assertEq(fee0, 0, "epoch 0 zero-PnL settle charged phantom fee");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);
        }

        // Epoch 1: Zero-PnL adversarial sequence by ATTACKER — must NOT extract net positive value.
        {
            ctx.attackerBalBeforeZeroPnl = asset.balanceOf(ATTACKER);
            uint256 rateBefore = _shareRateE18();

            vm.prank(ATTACKER);
            vault.withdraw(100e18 + 19, ATTACKER, ATTACKER);
            uint256 rateAfterWdr = _shareRateE18();
            assertGe(rateAfterWdr, rateBefore, "inv: attacker withdraw reduced share rate");

            // Attacker queues half of remaining matured epoch-0 shares before minting fresh shares in epoch 1.
            uint256 attQueueAmt = vault.maxRedeem(ATTACKER) / 2;
            assertGt(attQueueAmt, 0, "attacker expected unlocked epoch-0 shares");
            vm.prank(ATTACKER);
            vault.requestRedeem(attQueueAmt);

            vm.prank(ATTACKER);
            vault.mint(1_337, ATTACKER);
            uint256 rateAfterMint = _shareRateE18();
            assertGe(rateAfterMint, rateAfterWdr, "inv: attacker mint reduced share rate");

            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);
            _settle(0); // settles epoch 1 -> epoch 2
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);

            vm.prank(ATTACKER);
            vault.claimRedeem(1);
            uint256 attRemShares = vault.balanceOf(ATTACKER);
            if (attRemShares > 0 && vault.previewRedeem(attRemShares) > 0) {
                vm.prank(ATTACKER);
                vault.redeem(attRemShares, ATTACKER, ATTACKER);
            }
            // Attacker started epoch 1 with 500e18 deposit equity (plus 250e18 forfeited donation) and zero PnL occurred.
            assertLe(
                asset.balanceOf(ATTACKER),
                ctx.attackerBalBeforeZeroPnl + 500e18,
                "inv: attacker extracted positive value in zero-PnL cycle"
            );
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);
        }

        // Epoch 2 & 3: Profit settlement, drawdown, and partial recovery below HWM.
        {
            vm.prank(CAROL);
            ctx.carolShares2 = vault.deposit(333e18 + 11, CAROL);
            vm.prank(ALICE);
            vault.requestRedeem(ctx.aliceShares0 / 3);
            vm.prank(BOB);
            vault.requestRedeem(ctx.bobShares0 / 3);

            asset.mint(address(vault), 300e18);
            ctx.totalMintedYield += 300e18;
            (uint256 f2, uint256 fin2) = _settle(300e18);
            ctx.fee2 = f2;
            assertGt(f2, 0, "epoch 2 profit must charge HWM fee");
            assertGt(fin2, 0, "epoch 2 must finalize queued shares");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);

            asset.burn(address(vault), 400e18);
            ctx.totalBurnedLoss += 400e18;
            (uint256 fee3, ) = _settle(-400e18);
            assertEq(fee3, 0, "drawdown epoch must charge 0 fee");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);

            asset.mint(address(vault), 250e18);
            ctx.totalMintedYield += 250e18;
            (uint256 fee4, ) = _settle(250e18);
            assertEq(fee4, 0, "partial recovery below HWM must charge 0 fee");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);
        }

        // Epoch 4: All claimants claim epoch 2 (dust conserved!), all active holders exit, treasury claims fee.
        {
            vm.prank(ALICE);
            vault.claimRedeem(2);
            vm.prank(BOB);
            vault.claimRedeem(2);
            assertEq(vault.totalClaimableAssets(), 0, "inv: claimable rounding dust leaked after all epoch 2 claims");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);

            uint256 aBal = vault.balanceOf(ALICE);
            vm.prank(ALICE);
            vault.redeem(aBal, ALICE, ALICE);
            uint256 bBal = vault.balanceOf(BOB);
            vm.prank(BOB);
            vault.redeem(bBal, BOB, BOB);
            uint256 cBal = vault.balanceOf(CAROL);
            vm.prank(CAROL);
            vault.redeem(cBal, CAROL, CAROL);
            uint256 attBal = vault.balanceOf(ATTACKER);
            if (attBal > 0 && vault.previewRedeem(attBal) > 0) {
                vm.prank(ATTACKER);
                vault.redeem(attBal, ATTACKER, ATTACKER);
            }

            vm.prank(FEE_MANAGER);
            uint256 treasuryClaimed = vault.claimProtocolFee(TREASURY);
            assertEq(treasuryClaimed, ctx.fee2, "inv: treasury claimed fee mismatch");

            assertEq(vault.totalSupply(), 0, "inv: residual totalSupply after full exit");
            assertEq(vault.totalClaimableAssets(), 0, "inv: residual totalClaimableAssets");
            assertEq(vault.accruedProtocolFee(), 0, "inv: residual accruedProtocolFee");
            ctx.prevHwm = _checkGlobalInvariants(ctx.prevHwm);

            uint256 totalFinal =
                asset.balanceOf(ALICE) +
                asset.balanceOf(BOB) +
                asset.balanceOf(CAROL) +
                asset.balanceOf(ATTACKER) +
                asset.balanceOf(TREASURY) +
                asset.balanceOf(address(vault));
            assertEq(
                totalFinal,
                ctx.totalInitialActorBal + ctx.totalMintedYield - ctx.totalBurnedLoss,
                "inv: exact multi-epoch wei conservation violated"
            );
        }
    }

    function assertLt(uint256 a, uint256 b, string memory message) internal pure {
        if (a >= b) {
            revert(message);
        }
    }

    // =========================================================================
    // 20. NEW v6: Cross-Contract Read-Only Reentrancy (ScopedVault <-> OracleAdapter)
    // =========================================================================
    function test_CrossContractReadOnlyReentrancyBlocked() public {
        ReentrantAsset rAsset = new ReentrantAsset("Hooked USD", "hUSD");
        ScopedVault rVault = new ScopedVault(
            MockAsset(address(rAsset)),
            FEE_MANAGER,
            1_000,
            "Hooked Scoped Vault",
            "hsvUSD"
        );
        OracleAdapter oracle = new OracleAdapter(rVault, FEE_MANAGER, 3_600, 1_500);
        ReadOnlyOracleAttacker attacker = new ReadOnlyOracleAttacker(rVault, oracle, rAsset);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);

        rAsset.mint(address(attacker), 2_000e18);
        rAsset.mint(ALICE, 2_000e18);
        attacker.approveVault();
        vm.prank(ALICE);
        rAsset.approve(address(rVault), type(uint256).max);

        attacker.doDeposit(800e18);
        vm.prank(ALICE);
        rVault.deposit(800e18, ALICE);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // epoch -> 1

        // Baseline read outside callback must succeed and reflect unlocked state.
        assertTrue(!rVault.isReentrancyLocked(), "vault must not be locked outside call");
        assertEq(oracle.getVaultSharePrice(), 1e27, "baseline oracle share price mismatch");

        // Vector 1: Read-only reentrancy during withdraw() transfer callback.
        rAsset.configureHook(address(attacker), true, false);
        attacker.resetStats();
        attacker.doWithdraw(100e18);
        assertEq(attacker.callbacksFired(), 1, "ror withdraw callback did not fire");
        assertEq(attacker.lockObservedTrue(), 1, "vault.isReentrancyLocked() was false inside withdraw callback");
        assertEq(attacker.rorAttempts(), 2, "ror withdraw attempts mismatch");
        assertEq(attacker.rorSucceeded(), 0, "cross-contract read-only reentrancy SUCCEEDED during withdraw");
        assertEq(attacker.rorBlocked(), 2, "ror withdraw reads not blocked");
        assertTrue(!rVault.isReentrancyLocked(), "lock stuck true after withdraw");
        assertGt(oracle.getVaultSharePrice(), 0, "oracle read broken after withdraw");

        // Vector 2: Read-only reentrancy during claimRedeem() transfer callback.
        rAsset.configureHook(address(attacker), false, false);
        uint256 ep = attacker.doRequestRedeem(50e18 * 1_000);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0);
        rAsset.configureHook(address(attacker), true, false);
        attacker.resetStats();
        attacker.doClaimRedeem(ep);
        assertEq(attacker.callbacksFired(), 1, "ror claimRedeem callback did not fire");
        assertEq(attacker.lockObservedTrue(), 1, "vault.isReentrancyLocked() was false inside claimRedeem callback");
        assertEq(attacker.rorSucceeded(), 0, "cross-contract read-only reentrancy SUCCEEDED during claimRedeem");
        assertEq(attacker.rorBlocked(), 2, "ror claimRedeem reads not blocked");

        // Vector 3: Read-only reentrancy during deposit() transferFrom callback.
        rAsset.configureHook(address(attacker), false, true);
        attacker.resetStats();
        attacker.doDeposit(50e18);
        assertEq(attacker.callbacksFired(), 1, "ror deposit callback did not fire");
        assertEq(attacker.lockObservedTrue(), 1, "vault.isReentrancyLocked() was false inside deposit callback");
        assertEq(attacker.rorSucceeded(), 0, "cross-contract read-only reentrancy SUCCEEDED during deposit");
        assertEq(attacker.rorBlocked(), 2, "ror deposit reads not blocked");

        // Verify post-call quote valuation succeeds cleanly.
        rAsset.configureHook(address(attacker), false, false);
        assertGt(oracle.getShareValueInQuote(1_000e18), 0, "post-callback getShareValueInQuote failed");
    }

    // =========================================================================
    // 21. NEW v6: Oracle Zero, Uninitialized, Future, Backward & Stale Heartbeat
    // =========================================================================
    function test_OracleStaleAndZeroReverts() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);

        vm.warp(10_000);
        vm.roll(10);

        // Uninitialized oracle must fail closed.
        vm.expectRevert(OracleAdapter.InvalidPrice.selector);
        oracle.getAssetPrice();
        vm.expectRevert(OracleAdapter.InvalidPrice.selector);
        oracle.getVaultSharePrice();
        vm.expectRevert(OracleAdapter.InvalidPrice.selector);
        oracle.getShareValueInQuote(1e18);

        // Access control on setters.
        vm.prank(ALICE);
        vm.expectRevert(OracleAdapter.Unauthorized.selector);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(ALICE);
        vm.expectRevert(OracleAdapter.Unauthorized.selector);
        oracle.setMaxHeartbeat(1_800);

        // Zero price, zero timestamp, future timestamp, and stale input timestamp must revert.
        vm.startPrank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.InvalidPrice.selector);
        oracle.setAssetPrice(0, block.timestamp);
        vm.expectRevert(OracleAdapter.InvalidTimestamp.selector);
        oracle.setAssetPrice(1e27, 0);
        vm.expectRevert(OracleAdapter.FutureTimestamp.selector);
        oracle.setAssetPrice(1e27, block.timestamp + 1);
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        oracle.setAssetPrice(1e27, block.timestamp - 3_601);

        // Valid seed price succeeds.
        oracle.setAssetPrice(1e27, 10_000);
        vm.stopPrank();
        assertEq(oracle.getAssetPrice(), 1e27, "seeded oracle price mismatch");

        // Backward (older) timestamp must revert.
        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        oracle.setAssetPrice(1.01e27, 9_999);

        // Exact heartbeat boundary remains fresh; +1 second reverts stale on all readers.
        vm.warp(13_600);
        assertEq(oracle.getAssetPrice(), 1e27, "exact heartbeat boundary must stay valid");
        vm.warp(13_601);
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        oracle.getAssetPrice();
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        oracle.getVaultSharePrice();
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        oracle.getShareValueInQuote(1e18);

        // Fresh update restores liveness.
        vm.roll(11);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1.02e27, 13_601);
        assertEq(oracle.getAssetPrice(), 1.02e27, "fresh oracle update failed");
    }

    // =========================================================================
    // 22. NEW v6: Oracle Single-Block >15% Deviation Circuit Breaker
    // =========================================================================
    function test_OracleDeviationCircuitBreaker() public {
        vm.expectRevert(OracleAdapter.InvalidHeartbeat.selector);
        new OracleAdapter(vault, FEE_MANAGER, 0, 1_500);
        vm.expectRevert(OracleAdapter.InvalidDeviation.selector);
        new OracleAdapter(vault, FEE_MANAGER, 3_600, 0);
        vm.expectRevert(OracleAdapter.InvalidDeviation.selector);
        new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_501);

        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.InvalidDeviation.selector);
        oracle.setMaxDeviationBps(1_501);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, 10_000);

        // Exact +15% in the same block is permitted.
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1_150_000_000_000_000_000_000_000_000, 10_000);
        assertEq(oracle.getAssetPrice(), 1_150_000_000_000_000_000_000_000_000, "exact +15% must pass");

        // Re-baseline at 1e27 on block 11, then probe >15% up, >15% down, and exact -15%.
        vm.roll(11);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, 10_000);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.PriceDeviationExceeded.selector);
        oracle.setAssetPrice(1_150_000_000_000_000_000_000_000_001, 10_000);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.PriceDeviationExceeded.selector);
        oracle.setAssetPrice(849_999_999_999_999_999_999_999_999, 10_000);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(OracleAdapter.PriceDeviationExceeded.selector);
        oracle.setAssetPrice(1_250_000_000_000_000_000_000_000_000, 10_000);

        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(850_000_000_000_000_000_000_000_000, 10_000);
        assertEq(oracle.getAssetPrice(), 850_000_000_000_000_000_000_000_000, "exact -15% must pass");

        // Subsequent block allows larger price discovery.
        vm.roll(12);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1_000_000_000_000_000_000_000_000_000, 10_000);

        // Legitimate +20% vault profit in block 12 must NOT false-revert getVaultSharePrice().
        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);
        asset.mint(address(vault), 200e18);
        _settle(200e18);
        assertGt(oracle.getVaultSharePrice(), 1_179_000_000_000_000_000_000_000_000, "post-profit oracle price too low");
    }

    // =========================================================================
    // 23. NEW v6: Oracle 512-Bit MulDiv No Overflow & Conservative Rounding
    // =========================================================================
    function test_OracleMulDivNoOverflowAndConservativeRounding() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        vm.warp(10_000);
        vm.roll(5);

        // Construct vaultPx ~ 1.333e27 and assetPx = 1e51 so vaultPx * assetPx > 2^256 - 1.
        vm.prank(ALICE);
        vault.deposit(3e18, ALICE);
        asset.mint(address(vault), 1e18);
        _settle(1e18);

        uint256 hugeAssetPx = 1e51 + 19;
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(hugeAssetPx, block.timestamp);

        uint256 vaultPx = vault.sharePriceRay();
        uint256 combined = oracle.getVaultSharePrice();
        assertGt(combined, 1e51, "512-bit oracle share price unexpectedly small");
        // Verify exact remainder is non-zero so floor rounding is exercised.
        assertTrue(mulmod(vaultPx, hugeAssetPx, 1e27) > 0, "expected non-zero remainder for rounding test");

        // Smaller prime pair where exact product fits in uint256 so we can assert exact floor rounding.
        vm.roll(6);
        uint256 primePx = 1_000_000_000_000_000_000_000_000_007;
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(primePx, block.timestamp);
        uint256 exactFloor = (vaultPx * primePx) / 1e27;
        assertEq(oracle.getVaultSharePrice(), exactFloor, "oracle share price must round down conservatively");

        uint256 aliceShares = vault.balanceOf(ALICE);
        uint256 expectedQuoteVal = (vault.previewRedeem(aliceShares) * primePx) / 1e27;
        assertEq(oracle.getShareValueInQuote(aliceShares), expectedQuoteVal, "oracle share quote value must round down");
    }

    // =========================================================================
    // 24. NEW v6: YieldRouter Fee-On-Transfer Conservation & Auth Enforcement
    // =========================================================================
    function test_YieldRouterFeeOnTransferAccounting() public {
        address FEE_SINK = address(0xFEEE);
        FeeOnTransferAsset fAsset = new FeeOnTransferAsset("Taxed USD", "tUSD", 200, FEE_SINK); // 2% transfer tax
        ScopedVault fVault = new ScopedVault(
            MockAsset(address(fAsset)),
            FEE_MANAGER,
            1_000,
            "Taxed Vault",
            "tvUSD"
        );
        YieldRouter router = new YieldRouter(MockAsset(address(fAsset)), fVault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(MockAsset(address(fAsset)), FEE_SINK, 0, 0, 0);

        vm.prank(FEE_MANAGER);
        fVault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        fAsset.mint(ALICE, 10_000e18);
        fAsset.mint(BOB, 10_000e18);
        vm.prank(ALICE);
        fAsset.approve(address(router), type(uint256).max);
        vm.prank(BOB);
        fAsset.approve(address(router), type(uint256).max);

        // Two-hop FoT deposit: 1000 -> router gets 980 -> vault gets 960.4.
        vm.prank(ALICE);
        uint256 aliceShares = router.deposit(1_000e18, ALICE);
        uint256 vaultBal = fAsset.balanceOf(address(fVault));
        assertEq(vaultBal, 960_400_000_000_000_000_000, "unexpected two-hop FoT vault balance");
        assertEq(fVault.trackedAssets(), vaultBal, "FoT deposit inflated trackedAssets above actual balance");
        assertEq(fVault.totalAssets(), vaultBal, "FoT totalAssets mismatch");
        assertEq(aliceShares, fVault.balanceOf(ALICE), "router.deposit returned wrong share delta");
        assertEq(fAsset.allowance(address(router), address(fVault)), 0, "dangling router->vault allowance");

        // Exact mint under FoT must fail closed rather than underpay (use large shares so 2% fee > 0).
        vm.prank(BOB);
        vm.expectRevert(YieldRouter.InsufficientAssetsReceived.selector);
        router.mint(10_000e18, BOB);

        // Unauthorized third-party router redeem/withdraw must revert.
        vm.prank(FEE_MANAGER);
        fVault.settleEpoch(0);
        vm.prank(ALICE);
        fVault.approve(address(router), type(uint256).max);
        vm.prank(BOB);
        vm.expectRevert(YieldRouter.Unauthorized.selector);
        router.redeem(aliceShares, BOB, ALICE);
        vm.prank(BOB);
        vm.expectRevert(YieldRouter.Unauthorized.selector);
        router.withdraw(10e18, BOB, ALICE);

        // Deploy -> strategy -> full recall under FoT across all 3 hops preserves exact backing.
        vm.prank(FEE_MANAGER);
        fVault.deployToRouter(400e18);
        vm.prank(FEE_MANAGER);
        uint256 deposited = router.depositToStrategy(400e18);
        assertLt(deposited, 400e18, "expected FoT reduction in deposited amount");
        assertEq(deposited, fAsset.balanceOf(address(strat)), "router strategyPrincipal overstated FoT deposit");
        assertEq(fAsset.allowance(address(router), address(strat)), 0, "dangling router->strategy allowance");

        uint256 stratBal = fAsset.balanceOf(address(strat));
        vm.prank(FEE_MANAGER);
        router.withdrawFromStrategy(stratBal);
        assertEq(fVault.deployedAssets(), 0, "deployedAssets not cleared on full FoT exit");
        assertEq(fVault.trackedAssets(), fAsset.balanceOf(address(fVault)), "trackedAssets drifted after FoT round-trip");
        assertEq(fVault.totalAssets(), fAsset.balanceOf(address(fVault)), "totalAssets drifted after FoT round-trip");
    }

    // =========================================================================
    // 25. NEW v6: YieldRouter Strategy Deposit Fee, Withdrawal Skim, Dust & Lying Return
    // =========================================================================
    function test_YieldRouterStrategySkimAndLyingReturn() public {
        address SKIM_SINK = address(0x5C19);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        // 2% deposit fee, 1% withdrawal skim, 7 wei dust.
        MockStrategy strat = new MockStrategy(asset, SKIM_SINK, 200, 100, 7);

        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        vm.prank(ALICE);
        vault.deposit(1_000e18, ALICE);

        vm.prank(FEE_MANAGER);
        vault.deployToRouter(500e18);

        // Strategy lies on both deposit() and withdraw() return values.
        strat.setLyingDepositReturn(9_999e18);
        strat.setLyingWithdrawReturn(8_888e18);

        vm.prank(FEE_MANAGER);
        uint256 actualDeposited = router.depositToStrategy(500e18);
        assertEq(actualDeposited, 490e18, "router trusted lying/nominal deposit amount instead of balance delta");
        assertEq(router.strategyPrincipal(), 490e18, "strategyPrincipal mismatch");
        assertEq(vault.totalAssets(), 990e18, "vault totalAssets failed to reflect deposit fee");
        assertEq(asset.allowance(address(router), address(strat)), 0, "dangling router->strategy allowance");

        // Test lying withdraw that transfers 0 and burns 0 -> must not fabricate return.
        strat.setNoOpWithdraw(true);
        vm.prank(FEE_MANAGER);
        uint256 zeroOut = router.withdrawFromStrategy(100e18);
        assertEq(zeroOut, 0, "router fabricated return on no-op lying withdraw");
        assertEq(vault.deployedAssets(), 500e18, "no-op lying withdraw mutated deployedAssets");
        assertEq(vault.totalAssets(), 990e18, "no-op lying withdraw altered totalAssets");
        strat.setNoOpWithdraw(false);

        // Strategy earns +100e18 real yield (490 -> 590), then withdraws with 1% skim + 7 wei dust.
        asset.mint(address(strat), 100e18);
        strat.addYield(100e18);
        uint256 expectedOut = 590e18 - ((590e18 * 100) / 10_000) - 7;

        vm.prank(FEE_MANAGER);
        uint256 actualReturned = router.withdrawFromStrategy(590e18);
        assertEq(actualReturned, expectedOut, "router trusted lying withdraw return value");
        assertEq(vault.deployedAssets(), 0, "deployedAssets must clear to 0 on full strategy exit");
        assertEq(vault.trackedAssets(), 500e18 + expectedOut, "trackedAssets mismatch after skim + dust");
        assertEq(vault.totalAssets(), asset.balanceOf(address(vault)), "vault totalAssets != balanceOf");
        assertEq(asset.balanceOf(SKIM_SINK), 10e18 + ((590e18 * 100) / 10_000) + 7, "skim conservation mismatch");
    }

    // =========================================================================
    // 26. NEW v6: YieldRouter Donation Isolation, Slash Cap & Idle Reserve Guard
    // =========================================================================
    function test_YieldRouterDonationAndSlashIsolation() public {
        address SKIM_SINK = address(0x5C1A);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(asset, SKIM_SINK, 0, 0, 0);

        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(1_000e18, ALICE);
        vm.prank(FEE_MANAGER);
        vault.deployToRouter(500e18);
        vm.prank(FEE_MANAGER);
        router.depositToStrategy(500e18);

        // Phase A: Massive donations to vault, router, and strategy + inflated lying totalManaged().
        vm.prank(ATTACKER);
        asset.transfer(address(vault), 1_000_000e18);
        vm.prank(ATTACKER);
        asset.transfer(address(router), 1_000_000e18);
        vm.prank(ATTACKER);
        asset.transfer(address(strat), 1_000_000e18);
        strat.setLyingTotalManaged(5_000_000e18);

        assertEq(vault.totalAssets(), 1_000e18, "donations/lying report inflated vault.totalAssets");
        assertEq(vault.sharePriceRay(), 1e27, "donations/lying report inflated sharePriceRay");
        (uint256 phantomFee, ) = _settle(0);
        assertEq(phantomFee, 0, "donations/lying report triggered phantom HWM fee");
        assertEq(vault.highWaterMarkRay(), 1e27, "donations/lying report ratcheted HWM");

        // Phase B: Fresh vault+router+strategy testing slashing cap even when totalManaged() lies high.
        ScopedVault v2 = new ScopedVault(asset, FEE_MANAGER, 1_000, "Slash Vault", "svSL");
        YieldRouter r2 = new YieldRouter(asset, v2, FEE_MANAGER);
        MockStrategy s2 = new MockStrategy(asset, SKIM_SINK, 0, 0, 0);
        vm.prank(FEE_MANAGER);
        v2.setYieldRouter(address(r2));
        vm.prank(FEE_MANAGER);
        r2.setStrategy(s2);
        vm.prank(ALICE);
        asset.approve(address(v2), type(uint256).max);
        vm.prank(ALICE);
        uint256 a2Shares = v2.deposit(1_000e18, ALICE);
        vm.prank(FEE_MANAGER);
        v2.deployToRouter(500e18);
        vm.prank(FEE_MANAGER);
        r2.depositToStrategy(500e18);

        s2.slash(300e18);
        s2.setLyingTotalManaged(5_000_000e18);
        assertEq(r2.totalManagedAssets(), 200e18, "router failed to cap lying totalManaged at actual balance");
        assertEq(v2.totalAssets(), 700e18, "vault failed to cap deployed backing after strategy slash");

        // Phase C: Idle reservation guard prevents deploying reserved claimable assets.
        vm.prank(FEE_MANAGER);
        v2.settleEpoch(0);
        vm.prank(ALICE);
        v2.requestRedeem((a2Shares * 60) / 100);
        vm.prank(FEE_MANAGER);
        v2.settleEpoch(0);
        // Vault holds 500e18 idle, ~420e18 reserved -> deploying 100e18 must revert.
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.InsufficientIdleAssets.selector);
        v2.deployToRouter(100e18);

        // Keep unused variable check clean.
        assertGt(aliceShares, 0, "alice shares must remain positive");
    }

    // =========================================================================
    // 27. NEW v6: Deterministic Fuzz — Rounding Favors Vault Across All Paths
    // =========================================================================
    function testFuzz_RoundingFavorsVault(
        uint96 rawDeposit,
        uint96 rawYield,
        uint96 rawProbe,
        uint16 rawFeeBps
    ) public {
        uint256 dep = bound(uint256(rawDeposit), 1e9, 1e24);
        uint256 yld = bound(uint256(rawYield), 0, 1e23);
        uint256 probe = bound(uint256(rawProbe), 1, 1e22);
        uint256 fBps = bound(uint256(rawFeeBps), 0, 2_000);

        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1_000_000_000_000_000_000_000_000_019, block.timestamp);

        vm.prank(FEE_MANAGER);
        vault.setFeeBps(fBps);

        vm.prank(ALICE);
        vault.deposit(dep, ALICE);
        if (yld > 0) {
            asset.mint(address(vault), yld);
        }
        _settle(int256(yld));

        uint256 depShares = vault.previewDeposit(probe);
        uint256 wdrShares = vault.previewWithdraw(probe);
        assertGe(wdrShares, depShares, "fuzz: previewWithdraw < previewDeposit");
        assertGe(wdrShares, 1, "fuzz: previewWithdraw(probe > 0) == 0");
        assertLe(vault.previewRedeem(depShares), probe, "fuzz: deposit->redeem arbitrage");
        assertLe(vault.previewMint(depShares), probe, "fuzz: previewMint(previewDeposit(a)) > a");

        uint256 shareProbe = probe * 1_000;
        uint256 redAssets = vault.previewRedeem(shareProbe);
        uint256 mntAssets = vault.previewMint(shareProbe);
        assertGe(mntAssets, redAssets, "fuzz: previewMint < previewRedeem");
        assertGe(mntAssets, 1, "fuzz: previewMint(s > 0) == 0");
        assertLe(vault.previewDeposit(redAssets), shareProbe, "fuzz: redeem->deposit arbitrage");
        assertLe(vault.previewWithdraw(redAssets), shareProbe, "fuzz: previewWithdraw(previewRedeem(s)) > s");

        // Oracle price must round down (<= exact).
        uint256 expectedOracle = (vault.sharePriceRay() * oracle.getAssetPrice()) / 1e27;
        assertEq(oracle.getVaultSharePrice(), expectedOracle, "fuzz: oracle rounding favored caller");
    }

    // =========================================================================
    // 28. NEW v6: Deterministic Fuzz — End-to-End Compositional Conservation
    // =========================================================================
    struct RouterFuzzCtx {
        uint256 a1;
        uint256 a2;
        uint256 y1;
        uint256 fBps;
        uint256 deployPct;
        uint256 deployed;
        uint256 aliceStart;
        uint256 bobStart;
        uint256 feeClaimed;
    }

    function testFuzz_DepositRedeemConservation(
        uint96 rawA1,
        uint96 rawA2,
        uint96 rawYield,
        uint16 rawFeeBps,
        uint8 rawDeployPct
    ) public {
        RouterFuzzCtx memory ctx;
        ctx.a1 = bound(uint256(rawA1), 1e9, 1e24);
        ctx.a2 = bound(uint256(rawA2), 1e9, 1e24);
        ctx.y1 = bound(uint256(rawYield), 0, 1e23);
        ctx.fBps = bound(uint256(rawFeeBps), 0, 2_000);
        ctx.deployPct = bound(uint256(rawDeployPct), 0, 90);

        address SKIM_SINK = address(0x5C1B);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(asset, SKIM_SINK, 50, 50, 1); // 0.5% deposit & withdraw skim, 1 wei dust

        vm.prank(FEE_MANAGER);
        vault.setFeeBps(ctx.fBps);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);
        vm.prank(ALICE);
        asset.approve(address(router), type(uint256).max);

        ctx.aliceStart = asset.balanceOf(ALICE);
        ctx.bobStart = asset.balanceOf(BOB);

        // Alice enters via YieldRouter, Bob enters directly via ScopedVault.
        vm.prank(ALICE);
        router.deposit(ctx.a1, ALICE);
        vm.prank(BOB);
        vault.deposit(ctx.a2, BOB);

        if (ctx.deployPct > 0) {
            ctx.deployed = (vault.totalAssets() * ctx.deployPct) / 100;
            if (ctx.deployed >= 1_000) {
                vm.prank(FEE_MANAGER);
                vault.deployToRouter(ctx.deployed);
                vm.prank(FEE_MANAGER);
                router.depositToStrategy(ctx.deployed);
                if (ctx.y1 > 0) {
                    asset.mint(address(strat), ctx.y1);
                    strat.addYield(ctx.y1);
                }
                uint256 stratBal = asset.balanceOf(address(strat));
                if (stratBal > 0) {
                    vm.prank(FEE_MANAGER);
                    router.withdrawFromStrategy(stratBal);
                }
                ctx.y1 = 0; // already realized inside strategy recall path
            }
        }

        uint256 mintedDirect = 0;
        if (ctx.y1 > 0) {
            asset.mint(address(vault), ctx.y1);
            mintedDirect = ctx.y1;
        }
        _settle(int256(mintedDirect));

        // Both actors exit fully (Alice via router, Bob directly).
        uint256 aBal = vault.balanceOf(ALICE);
        if (aBal > 0 && vault.previewRedeem(aBal) > 0) {
            vm.prank(ALICE);
            vault.approve(address(router), aBal);
            vm.prank(ALICE);
            router.redeem(aBal, ALICE, ALICE);
        }
        uint256 bBal = vault.balanceOf(BOB);
        if (bBal > 0 && vault.previewRedeem(bBal) > 0) {
            vm.prank(BOB);
            vault.redeem(bBal, BOB, BOB);
        }
        if (vault.accruedProtocolFee() > 0) {
            vm.prank(FEE_MANAGER);
            ctx.feeClaimed = vault.claimProtocolFee(TREASURY);
        }

        // Exact global wei conservation across all participants, skim sink, vault, router, and strategy.
        uint256 totalStrategyYield = (ctx.deployPct > 0 && ctx.deployed >= 1_000)
            ? bound(uint256(rawYield), 0, 1e23)
            : 0;
        uint256 expectedSum = ctx.aliceStart + ctx.bobStart + mintedDirect + totalStrategyYield;
        uint256 actualSum =
            asset.balanceOf(ALICE) +
            asset.balanceOf(BOB) +
            asset.balanceOf(TREASURY) +
            asset.balanceOf(SKIM_SINK) +
            asset.balanceOf(address(vault)) +
            asset.balanceOf(address(router)) +
            asset.balanceOf(address(strat));
        assertEq(actualSum, expectedSum, "fuzz: compositional wei conservation violated");
        assertEq(vault.deployedAssets(), 0, "fuzz: residual deployedAssets");
        assertEq(vault.totalAssets(), asset.balanceOf(address(vault)), "fuzz: vault totalAssets != balanceOf");
    }

    // =========================================================================
    // 29. NEW v7: SettlementQueue Epoch Gate & Flash-Deposit Lock Laundering Block
    // =========================================================================
    function test_SettlementQueueEpochGateAndLockLaunderingBlocked() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);

        // Constructor bounds & cross-vault mismatch checks.
        vm.expectRevert(SettlementQueue.ZeroAddress.selector);
        new SettlementQueue(ScopedVault(address(0)), oracle, FEE_MANAGER, 500);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        new SettlementQueue(vault, oracle, FEE_MANAGER, 0);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        new SettlementQueue(vault, oracle, FEE_MANAGER, 1_001);

        ScopedVault otherVault = new ScopedVault(asset, FEE_MANAGER, 1_000, "Other Vault", "ov");
        vm.expectRevert(SettlementQueue.AssetMismatch.selector);
        new SettlementQueue(otherVault, oracle, FEE_MANAGER, 500);

        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500);

        // Setter auth & bounds.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.setMaxSlippageBps(400);
        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.setMaxSlippageBps(0);
        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.setMaxSlippageBps(1_001);

        // Vault registration auth & zero guard.
        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.Unauthorized.selector);
        vault.setSettlementQueue(address(queue));
        vm.prank(FEE_MANAGER);
        vm.expectRevert(ScopedVault.ZeroAddress.selector);
        vault.setSettlementQueue(address(0));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));

        // Bob deposits in epoch 0, settles to epoch 1 (unlocked), and queues shares.
        vm.prank(BOB);
        uint256 bobShares = vault.deposit(500e18, BOB);
        assertEq(vault.unlockedSharesOf(BOB), 0, "epoch 0 shares must report 0 unlockedSharesOf");
        _settle(0); // currentEpoch -> 1
        assertEq(vault.unlockedSharesOf(BOB), bobShares, "epoch 0 shares must unlock in epoch 1");

        vm.startPrank(BOB);
        vault.approve(address(queue), bobShares);
        // Reject custom slippage above queue maxSlippageBps.
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.requestSettlement(bobShares, BOB, 0, 501);
        uint256 bobReq = queue.requestSettlement(bobShares, BOB, 495e18, 500);
        vm.stopPrank();

        // Flash-deposit lock laundering attempt in epoch 1:
        // Attacker deposits in epoch 1 and tries to queue locked shares while Bob's unlocked shares sit in queue.
        vm.prank(ATTACKER);
        uint256 attShares = vault.deposit(500e18, ATTACKER);
        assertEq(vault.unlockedSharesOf(ATTACKER), 0, "same-epoch deposit must have 0 unlockedSharesOf");
        vm.startPrank(ATTACKER);
        vault.approve(address(queue), attShares);
        vm.expectRevert(SettlementQueue.EpochCooldownActive.selector);
        queue.requestSettlement(attShares, ATTACKER, 0, 500);
        vm.stopPrank();

        // Epoch gate enforcement: MIN_SETTLE_EPOCHS == 2 (requestEpoch=1 -> unlockEpoch=3).
        SettlementQueue.SettlementRequest memory r = queue.getRequest(bobReq);
        assertEq(r.requestEpoch, 1, "requestEpoch mismatch");
        assertEq(r.unlockEpoch, 3, "unlockEpoch must equal requestEpoch + MIN_SETTLE_EPOCHS");
        assertEq(queue.totalQueuedShares(), bobShares, "totalQueuedShares mismatch");

        vm.prank(BOB);
        vm.expectRevert(SettlementQueue.SettlementNotReady.selector);
        queue.settleRequest(bobReq);

        _settle(0); // epoch -> 2 (still < 3!)
        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.SettlementNotReady.selector);
        queue.settleRequest(bobReq);

        _settle(0); // epoch -> 3 (== unlockEpoch)

        // Unauthorized third party cannot settle.
        vm.prank(CAROL);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.settleRequest(bobReq);

        // Non-existent request reverts RequestNotFound.
        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.RequestNotFound.selector);
        queue.settleRequest(999);

        // Settle & claim succeed cleanly at epoch 3.
        vm.prank(FEE_MANAGER);
        uint256 settled = queue.settleRequest(bobReq);
        assertGe(settled, 499e18, "settled assets too low");
        assertEq(queue.totalQueuedShares(), 0, "totalQueuedShares not decremented");
        assertEq(queue.totalEscrowedAssets(), settled, "totalEscrowedAssets mismatch");

        uint256 bobBefore = asset.balanceOf(BOB);
        vm.prank(BOB);
        uint256 claimed = queue.claimSettlement(bobReq);
        assertEq(claimed, settled, "claimed mismatch");
        assertEq(asset.balanceOf(BOB), bobBefore + settled, "bob transfer mismatch");
        assertEq(queue.totalEscrowedAssets(), 0, "totalEscrowedAssets not cleared");
    }

    // =========================================================================
    // 30. NEW v7: SettlementQueue Cancel/Claim Mutual Exclusion & Idempotency
    // =========================================================================
    function test_SettlementQueueCancelClaimMutualExclusionAndIdempotency() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500);
        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(600e18, ALICE);
        _settle(0); // epoch -> 1

        uint256 half = aliceShares / 2;
        vm.startPrank(ALICE);
        vault.approve(address(queue), aliceShares);
        // Request 1 will be cancelled; Request 2 will be settled & claimed by distinct receiver CAROL.
        uint256 reqCancel = queue.requestSettlement(half, ALICE, 0, 500);
        uint256 reqSettle = queue.requestSettlement(aliceShares - half, CAROL, 0, 500);
        vm.stopPrank();

        // Unsettled request cannot be claimed.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.NotSettled.selector);
        queue.claimSettlement(reqCancel);

        // Non-owner cannot cancel.
        vm.prank(BOB);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.cancelSettlement(reqCancel);

        // Cancel Request 1 cleanly.
        vm.prank(ALICE);
        uint256 returned = queue.cancelSettlement(reqCancel);
        assertEq(returned, half, "cancelled shares returned mismatch");
        assertEq(vault.balanceOf(ALICE), half, "alice share balance after cancel mismatch");
        assertEq(queue.totalQueuedShares(), aliceShares - half, "totalQueuedShares after cancel mismatch");
        assertTrue(queue.getRequest(reqCancel).cancelled, "cancelled flag not set");

        // Re-cancel, settle-after-cancel, and claim-after-cancel MUST all revert RequestCancelled.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.cancelSettlement(reqCancel);

        _settle(0); // epoch -> 2
        _settle(0); // epoch -> 3

        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.settleRequest(reqCancel);
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.claimSettlement(reqCancel);

        // Settle Request 2.
        vm.prank(ALICE);
        uint256 settled = queue.settleRequest(reqSettle);
        assertGt(settled, 0, "settled assets must be positive");

        // Re-settle and cancel-after-settle MUST revert AlreadySettled.
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.AlreadySettled.selector);
        queue.settleRequest(reqSettle);
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.AlreadySettled.selector);
        queue.cancelSettlement(reqSettle);

        // Unauthorized BOB cannot claim Request 2.
        vm.prank(BOB);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.claimSettlement(reqSettle);

        // Receiver CAROL claims Request 2 once; tokens go to CAROL.
        uint256 carolBefore = asset.balanceOf(CAROL);
        vm.prank(CAROL);
        uint256 claimed = queue.claimSettlement(reqSettle);
        assertEq(claimed, settled, "receiver claim amount mismatch");
        assertEq(asset.balanceOf(CAROL), carolBefore + settled, "receiver token balance mismatch");
        assertEq(queue.totalEscrowedAssets(), 0, "escrow not zeroed");

        // Second claim reverts AlreadyClaimed; post-claim cancel also reverts.
        vm.prank(CAROL);
        vm.expectRevert(SettlementQueue.AlreadyClaimed.selector);
        queue.claimSettlement(reqSettle);
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.AlreadyClaimed.selector);
        queue.claimSettlement(reqSettle);
        vm.prank(ALICE);
        vm.expectRevert();
        queue.cancelSettlement(reqSettle);
    }

    // =========================================================================
    // 31. NEW v7: SettlementQueue Reentrancy, CEI & Cross-Contract Read-Only Lock
    // =========================================================================
    function test_SettlementQueueReentrancyAndCrossContractReadOnlyLock() public {
        ReentrantAsset rAsset = new ReentrantAsset("Hooked USD", "hUSD");
        ScopedVault rVault = new ScopedVault(
            MockAsset(address(rAsset)),
            FEE_MANAGER,
            1_000,
            "Hooked Scoped Vault",
            "hsvUSD"
        );
        OracleAdapter oracle = new OracleAdapter(rVault, FEE_MANAGER, 3_600, 1_500);
        SettlementQueue queue = new SettlementQueue(rVault, oracle, FEE_MANAGER, 500);
        SettlementQueueReentrancyAttacker attacker = new SettlementQueueReentrancyAttacker(
            rVault,
            oracle,
            queue,
            rAsset
        );

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        rVault.setSettlementQueue(address(queue));

        rAsset.mint(address(attacker), 2_000e18);
        rAsset.mint(ALICE, 2_000e18);
        attacker.approveAll();
        vm.prank(ALICE);
        rAsset.approve(address(rVault), type(uint256).max);

        attacker.doDeposit(1_000e18);
        vm.prank(ALICE);
        rVault.deposit(1_000e18, ALICE);
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // epoch -> 1 (unlocked)

        // Create 4 requests: req1 & req2 will be settled before attack, req3 stays queued, req4 matures for settle attack.
        uint256 req1 = attacker.doRequest(100e18 * 1_000);
        uint256 req2 = attacker.doRequest(100e18 * 1_000);
        uint256 req3 = attacker.doRequest(100e18 * 1_000);
        uint256 req4 = attacker.doRequest(100e18 * 1_000);

        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // epoch -> 2
        vm.prank(FEE_MANAGER);
        rVault.settleEpoch(0); // epoch -> 3 (all 4 mature)

        attacker.doSettle(req1);
        attacker.doSettle(req2);

        // Vector A: Reentrancy & Oracle read-only reentrancy during queue.claimSettlement(req1) callback.
        rAsset.configureHook(address(attacker), true, false);
        attacker.configureAttack(1, req1, req2, req3, req4);
        uint256 balBefore = rAsset.balanceOf(address(attacker));
        attacker.doClaim(req1);

        assertEq(attacker.callbacksFired(), 1, "queue claim callback did not fire");
        assertEq(attacker.queueLockObservedTrue(), 1, "queue.isReentrancyLocked() was false in claim callback");
        assertEq(attacker.ceiClaimedObservedTrue(), 1, "CEI violated: req.claimed was false during transfer callback");
        assertEq(attacker.queueReenterSucceeded(), 0, "queue reentrancy SUCCEEDED during claimSettlement");
        assertEq(attacker.queueReenterBlocked(), 4, "not all 4 queue reentrancy probes blocked");
        assertEq(attacker.oracleRorSucceeded(), 0, "OracleAdapter read-only reentrancy SUCCEEDED during queue claim");
        assertEq(attacker.oracleRorBlocked(), 2, "not both OracleAdapter ROR probes blocked with VaultReentrant");
        assertEq(
            rAsset.balanceOf(address(attacker)),
            balBefore + queue.getRequest(req1).settledAssets,
            "reentrant claim drained extra funds"
        );
        assertTrue(!queue.isReentrancyLocked(), "queue lock stuck true after claim");

        // Vector B: Cross-contract reentrancy from ScopedVault.withdraw() callback INTO SettlementQueue.
        attacker.configureAttack(2, req1, req2, req3, req4);
        attacker.doVaultWithdraw(20e18);
        assertEq(attacker.callbacksFired(), 1, "vault withdraw callback did not fire");
        assertEq(attacker.vaultLockObservedTrue(), 1, "vault.isReentrancyLocked() was false in withdraw callback");
        assertEq(attacker.crossVaultSucceeded(), 0, "cross-contract reentrancy from vault into queue SUCCEEDED");
        assertEq(attacker.crossVaultBlocked(), 4, "not all 4 cross-contract queue probes blocked with VaultReentrant");

        // Verify post-attack normal operations still succeed cleanly.
        rAsset.configureHook(address(attacker), false, false);
        assertGt(oracle.getVaultSharePrice(), 0, "oracle read broken after attack");
        assertGt(attacker.doClaim(req2), 0, "req2 legitimate claim failed");
        assertGt(attacker.doSettle(req4), 0, "req4 legitimate settle failed");
        assertGt(attacker.doClaim(req4), 0, "req4 legitimate claim failed");
        assertEq(attacker.doCancel(req3), 100e18 * 1_000, "req3 legitimate cancel failed");
        assertEq(queue.totalQueuedShares(), 0, "residual queued shares");
        assertEq(queue.totalEscrowedAssets(), 0, "residual escrowed assets");
    }

    // =========================================================================
    // 32. NEW v7: Oracle Circuit Breaker, Slippage Bounds & Stale-Price Arbitrage
    // =========================================================================
    struct ArbCtx {
        OracleAdapter oracle;
        SettlementQueue queue;
        uint256 aShares;
        uint256 bShares;
        uint256 cShares;
        uint256 dShares;
        uint256 reqA;
        uint256 reqB;
        uint256 reqC;
        uint256 reqD;
    }

    function test_SettlementQueueOracleCircuitBreakerAndStalePriceArbitrage() public {
        ArbCtx memory c;
        c.oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        c.queue = new SettlementQueue(vault, c.oracle, FEE_MANAGER, 500); // 5% max slippage
        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        c.oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(c.queue));

        // Seed 4 actors: Alice (200), Bob (200), Carol (200), Dave (400) -> total 1,000 sUSD.
        vm.prank(ALICE);
        c.aShares = vault.deposit(200e18, ALICE);
        vm.prank(BOB);
        c.bShares = vault.deposit(200e18, BOB);
        vm.prank(CAROL);
        c.cShares = vault.deposit(200e18, CAROL);
        vm.prank(DAVE);
        c.dShares = vault.deposit(400e18, DAVE);
        _settle(0); // epoch -> 1

        // Stale oracle MUST block requestSettlement.
        vm.warp(13_601);
        vm.startPrank(ALICE);
        vault.approve(address(c.queue), c.aShares);
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        c.queue.requestSettlement(c.aShares, ALICE, 0, 500);
        vm.stopPrank();

        // Refresh oracle and submit requests for Alice, Bob, Carol (strict minAssetsOut=195e18), Dave.
        vm.roll(11);
        vm.prank(FEE_MANAGER);
        c.oracle.setAssetPrice(1e27, block.timestamp);

        vm.prank(ALICE);
        c.reqA = c.queue.requestSettlement(c.aShares, ALICE, 0, 500);
        vm.startPrank(BOB);
        vault.approve(address(c.queue), c.bShares);
        c.reqB = c.queue.requestSettlement(c.bShares, BOB, 0, 500);
        vm.stopPrank();
        vm.startPrank(CAROL);
        vault.approve(address(c.queue), c.cShares);
        c.reqC = c.queue.requestSettlement(c.cShares, CAROL, 195e18, 500);
        vm.stopPrank();
        vm.startPrank(DAVE);
        vault.approve(address(c.queue), c.dShares);
        c.reqD = c.queue.requestSettlement(c.dShares, DAVE, 0, 500);
        vm.stopPrank();

        // Phase A: -4% slashing drawdown (within 5% slippage) across 2 epochs.
        asset.burn(address(vault), 40e18);
        _settle(-40e18); // epoch -> 2 (sharePrice ~0.96)
        _settle(0);      // epoch -> 3 (all requests mature)

        // Stale oracle MUST block settleRequest.
        vm.warp(13_601 + 3_601);
        vm.prank(ALICE);
        vm.expectRevert(OracleAdapter.StalePrice.selector);
        c.queue.settleRequest(c.reqA);

        // Multi-block oracle manipulation (+12% jump across block 12) MUST revert SlippageExceeded.
        vm.roll(12);
        vm.prank(FEE_MANAGER);
        c.oracle.setAssetPrice(1_120_000_000_000_000_000_000_000_000, block.timestamp);
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
        c.queue.settleRequest(c.reqA);

        // Restore oracle to fair 1e27 on block 13.
        vm.roll(13);
        vm.prank(FEE_MANAGER);
        c.oracle.setAssetPrice(1e27, block.timestamp);

        // Carol's minAssetsOut=195e18 exceeds slashed live value (~192e18) -> reverts SlippageExceeded!
        vm.prank(CAROL);
        vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
        c.queue.settleRequest(c.reqC);

        // Alice and Bob settle at live ~96% NAV (NOT stale 100% snapshot!), keeping escrow 100% solvent.
        {
            uint256 expectedLiveA = vault.previewRedeem(c.aShares);
            vm.prank(ALICE);
            uint256 settledA = c.queue.settleRequest(c.reqA);
            assertEq(settledA, expectedLiveA, "Alice settled at stale snapshot instead of live NAV");
            assertLt(settledA, 193e18, "Alice dodged -4% drawdown via stale-epoch arbitrage");

            uint256 expectedLiveB = vault.previewRedeem(c.bShares);
            vm.prank(BOB);
            uint256 settledB = c.queue.settleRequest(c.reqB);
            assertEq(settledB, expectedLiveB, "Bob live settlement mismatch");

            vm.prank(ALICE);
            assertEq(c.queue.claimSettlement(c.reqA), settledA, "Alice claim mismatch");
            vm.prank(BOB);
            assertEq(c.queue.claimSettlement(c.reqB), settledB, "Bob claim mismatch");
            assertEq(c.queue.totalEscrowedAssets(), 0, "queue escrow leaked after Alice+Bob claims");
        }

        // Phase B: Additional -10% slash pushes Dave below his 5% slippage floor -> reverts SlippageExceeded;
        // Dave cancels cleanly and retrieves 100% of his shares.
        asset.burn(address(vault), 60e18);
        _settle(-60e18);
        vm.prank(DAVE);
        vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
        c.queue.settleRequest(c.reqD);

        vm.prank(DAVE);
        assertEq(c.queue.cancelSettlement(c.reqD), c.dShares, "Dave cancel after slippage revert failed");
        vm.prank(CAROL);
        assertEq(c.queue.cancelSettlement(c.reqC), c.cShares, "Carol cancel after minAssetsOut revert failed");
        assertEq(c.queue.totalQueuedShares(), 0, "residual queued shares");
    }

    // =========================================================================
    // 33. NEW v7: SettlementQueue Donation Isolation & Fee-On-Transfer Accounting
    // =========================================================================
    function test_SettlementQueueDonationIsolationAndFeeOnTransferAccounting() public {
        // Phase A: Unsolicited direct donation to SettlementQueue cannot inflate payouts or escrow.
        {
            OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
            SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500);
            vm.warp(10_000);
            vm.roll(10);
            vm.prank(FEE_MANAGER);
            oracle.setAssetPrice(1e27, block.timestamp);
            vm.prank(FEE_MANAGER);
            vault.setSettlementQueue(address(queue));

            vm.prank(ALICE);
            uint256 aShares = vault.deposit(300e18, ALICE);
            _settle(0); // epoch -> 1

            vm.startPrank(ALICE);
            vault.approve(address(queue), aShares);
            uint256 reqId = queue.requestSettlement(aShares, ALICE, 295e18, 500);
            vm.stopPrank();

            // Massive direct ERC-20 donation to SettlementQueue before settlement.
            vm.prank(ATTACKER);
            asset.transfer(address(queue), 1_000_000e18);
            assertEq(queue.totalEscrowedAssets(), 0, "direct donation polluted totalEscrowedAssets");

            _settle(0);
            _settle(0); // epoch -> 3

            uint256 expected = vault.previewRedeem(aShares);
            vm.prank(ALICE);
            uint256 settled = queue.settleRequest(reqId);
            assertEq(settled, expected, "direct donation inflated settledAssets");
            assertEq(queue.totalEscrowedAssets(), expected, "direct donation corrupted totalEscrowedAssets");

            uint256 aliceBefore = asset.balanceOf(ALICE);
            vm.prank(ALICE);
            uint256 claimed = queue.claimSettlement(reqId);
            assertEq(claimed, expected, "claimed payout absorbed direct donation");
            assertEq(asset.balanceOf(ALICE), aliceBefore + expected, "alice balance mismatch");
            assertEq(queue.totalEscrowedAssets(), 0, "escrow not zeroed");
        }

        // Phase B: Fee-on-transfer ERC20 across ScopedVault <-> SettlementQueue.
        {
            FeeOnTransferAsset fAsset = new FeeOnTransferAsset("Taxed USD", "tUSD", 200, address(0xF077)); // 2% fee
            ScopedVault fVault = new ScopedVault(
                MockAsset(address(fAsset)),
                FEE_MANAGER,
                1_000,
                "Taxed Vault",
                "tvUSD"
            );
            OracleAdapter fOracle = new OracleAdapter(fVault, FEE_MANAGER, 3_600, 1_500);
            SettlementQueue fQueue = new SettlementQueue(fVault, fOracle, FEE_MANAGER, 500); // 5% max slippage

            vm.warp(20_000);
            vm.roll(20);
            vm.prank(FEE_MANAGER);
            fOracle.setAssetPrice(1e27, block.timestamp);
            vm.prank(FEE_MANAGER);
            fVault.setSettlementQueue(address(fQueue));

            fAsset.mint(ALICE, 1_000e18);
            vm.prank(ALICE);
            fAsset.approve(address(fVault), type(uint256).max);

            vm.prank(ALICE);
            uint256 aShares = fVault.deposit(1_000e18, ALICE); // vault receives 980e18
            assertEq(fVault.trackedAssets(), 980e18, "FoT vault trackedAssets mismatch");

            vm.prank(FEE_MANAGER);
            fVault.settleEpoch(0); // epoch -> 1

            uint256 reqTight;
            uint256 reqOk;
            {
                uint256 half = aShares / 2;
                vm.startPrank(ALICE);
                fVault.approve(address(fQueue), aShares);
                reqTight = fQueue.requestSettlement(half, ALICE, 488e18, 500);
                reqOk = fQueue.requestSettlement(aShares - half, ALICE, 470e18, 500);
                vm.stopPrank();
            }

            vm.prank(FEE_MANAGER);
            fVault.settleEpoch(0); // epoch -> 2
            vm.prank(FEE_MANAGER);
            fVault.settleEpoch(0); // epoch -> 3

            vm.prank(ALICE);
            vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
            fQueue.settleRequest(reqTight);

            {
                vm.prank(ALICE);
                uint256 settled = fQueue.settleRequest(reqOk);
                uint256 expectedVaultOut = 490e18;
                // Allow 2 wei virtual offset dust; post-FoT delivery to queue is ~98% of ~490e18 = ~480.2e18.
                assertLe(settled, (expectedVaultOut * 98) / 100 + 2, "FoT settlement overstated received assets");
                assertGe(settled, (expectedVaultOut * 98) / 100 - 10, "FoT settlement unexpectedly low");
                assertEq(fQueue.totalEscrowedAssets(), settled, "FoT escrow mismatch");
                assertEq(fAsset.balanceOf(address(fQueue)), settled, "FoT queue token balance mismatch");
            }

            vm.prank(ALICE);
            fQueue.claimSettlement(reqOk);
            assertEq(fQueue.totalEscrowedAssets(), 0, "FoT escrow not zeroed");
            assertEq(fAsset.balanceOf(address(fQueue)), 0, "FoT residual tokens left in queue");

            vm.prank(ALICE);
            fQueue.cancelSettlement(reqTight);
            {
                uint256 remShares = fVault.balanceOf(ALICE);
                vm.prank(ALICE);
                fVault.redeem(remShares, ALICE, ALICE);
            }

            // Exact token conservation including FEE_SINK across all hops.
            uint256 totalFinal =
                fAsset.balanceOf(ALICE) +
                fAsset.balanceOf(address(0xF077)) +
                fAsset.balanceOf(address(fVault)) +
                fAsset.balanceOf(address(fQueue));
            assertEq(totalFinal, 1_000e18, "FoT vault+queue conservation violated");
        }
    }

    // =========================================================================
    // 34. NEW v7: 4-Contract Compositional Accounting & Liquidity Recall
    // =========================================================================
    struct FourContractCtx {
        uint256 aliceStart;
        uint256 bobStart;
        uint256 carolStart;
        uint256 aliceShares;
        uint256 bobShares;
        uint256 carolShares;
        uint256 reqA;
        uint256 reqB;
        OracleAdapter oracle;
        YieldRouter router;
        MockStrategy strat;
        SettlementQueue queue;
    }

    function test_FourContractCompositionalAccountingAndLiquidityRecall() public {
        FourContractCtx memory c;
        c.oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        c.router = new YieldRouter(asset, vault, FEE_MANAGER);
        c.strat = new MockStrategy(asset, address(0x5C1E), 50, 50, 3); // 0.5% dep/wdr skim, 3 wei dust
        c.queue = new SettlementQueue(vault, c.oracle, FEE_MANAGER, 1_000); // 10% max slippage

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        c.oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(c.router));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(c.queue));
        vm.prank(FEE_MANAGER);
        c.router.setStrategy(c.strat);

        vm.prank(ALICE);
        asset.approve(address(c.router), type(uint256).max);

        c.aliceStart = asset.balanceOf(ALICE);
        c.bobStart = asset.balanceOf(BOB);
        c.carolStart = asset.balanceOf(CAROL);

        // Multi-path deposits: Alice via YieldRouter, Bob via ScopedVault.deposit, Carol via ScopedVault.mint.
        vm.prank(ALICE);
        c.aliceShares = c.router.deposit(500e18, ALICE);
        vm.prank(BOB);
        c.bobShares = vault.deposit(300e18, BOB);
        vm.prank(CAROL);
        vault.mint(200e18 * 1_000, CAROL);
        c.carolShares = vault.balanceOf(CAROL);

        _settle(0); // epoch -> 1 (unlocks all 3 actors)

        // Deploy 700e18 (70% of pool) via YieldRouter into strategy -> only 300e18 remains idle in vault.
        vm.prank(FEE_MANAGER);
        vault.deployToRouter(700e18);
        vm.prank(FEE_MANAGER);
        c.router.depositToStrategy(700e18);

        // Synchronous maxWithdraw caps at idle liquidity (<= 300e18), yet Alice & Bob can still queue async exits!
        assertLe(vault.maxWithdraw(ALICE), 300e18, "maxWithdraw exceeded idle liquidity while deployed");
        vm.startPrank(ALICE);
        vault.approve(address(c.queue), c.aliceShares);
        c.reqA = c.queue.requestSettlement(c.aliceShares, ALICE, 0, 1_000);
        vm.stopPrank();
        vm.startPrank(BOB);
        vault.approve(address(c.queue), c.bobShares);
        c.reqB = c.queue.requestSettlement(c.bobShares, BOB, 0, 1_000);
        vm.stopPrank();

        // Strategy earns +40e18 yield (+4% of pool) while queued across 2 epochs.
        asset.mint(address(c.strat), 40e18);
        c.strat.addYield(40e18);

        _settle(0); // epoch -> 2
        _settle(0); // epoch -> 3 (unlockEpoch reached)

        // Attempting to settle Alice's 500e18 exit BEFORE recalling strategy liquidity must revert atomically!
        vm.prank(ALICE);
        vm.expectRevert();
        c.queue.settleRequest(c.reqA);
        assertTrue(!c.queue.getRequest(c.reqA).settled, "failed illiquid settle mutated request state");

        // Operator recalls strategy liquidity back to ScopedVault via YieldRouter, then settles HWM epoch.
        {
            uint256 stratBal = asset.balanceOf(address(c.strat));
            vm.prank(FEE_MANAGER);
            c.router.withdrawFromStrategy(stratBal);
        }
        assertEq(vault.deployedAssets(), 0, "deployedAssets must be 0 after recall");
        _settle(0); // epoch -> 4, crystallizes HWM performance fee cleanly

        // Now Alice & Bob settle and claim via SettlementQueue, Carol exits directly, Treasury claims HWM fee.
        {
            vm.prank(FEE_MANAGER);
            uint256 settledA = c.queue.settleRequest(c.reqA);
            vm.prank(FEE_MANAGER);
            uint256 settledB = c.queue.settleRequest(c.reqB);
            assertGt(settledA, 500e18, "Alice should realize net yield above deposit");
            assertGt(settledB, 300e18, "Bob should realize net yield above deposit");
        }

        vm.prank(ALICE);
        c.queue.claimSettlement(c.reqA);
        vm.prank(BOB);
        c.queue.claimSettlement(c.reqB);

        vm.prank(CAROL);
        vault.redeem(c.carolShares, CAROL, CAROL);

        if (vault.accruedProtocolFee() > 0) {
            vm.prank(FEE_MANAGER);
            vault.claimProtocolFee(TREASURY);
        }

        // Exact 1-wei global conservation across all 4 contracts, strategy, skim sink, treasury, and 3 users!
        uint256 expectedTotal = c.aliceStart + c.bobStart + c.carolStart + 40e18;
        uint256 actualTotal =
            asset.balanceOf(ALICE) +
            asset.balanceOf(BOB) +
            asset.balanceOf(CAROL) +
            asset.balanceOf(TREASURY) +
            asset.balanceOf(address(0x5C1E)) +
            asset.balanceOf(address(vault)) +
            asset.balanceOf(address(c.router)) +
            asset.balanceOf(address(c.strat)) +
            asset.balanceOf(address(c.queue));
        assertEq(actualTotal, expectedTotal, "4-contract exact wei conservation violated");
        assertEq(vault.totalSupply(), 0, "residual totalSupply");
        assertEq(vault.deployedAssets(), 0, "residual deployedAssets");
        assertEq(vault.accruedProtocolFee(), 0, "residual accruedProtocolFee");
        assertEq(c.queue.totalQueuedShares(), 0, "residual totalQueuedShares");
        assertEq(c.queue.totalEscrowedAssets(), 0, "residual totalEscrowedAssets");
        assertEq(vault.totalAssets(), asset.balanceOf(address(vault)), "vault totalAssets != balanceOf");
    }

    // =========================================================================
    // 35. NEW v7: 4-Contract Load-Bearing Negative Controls & 512-Bit Queue Math
    // =========================================================================
    function test_FourContractLoadBearingNegativeControls() public {
        // 1. ScopedVault: 1-wei first depositor + donation + asymmetric rounding across all 4 ERC-4626 previews.
        uint256 bobShares;
        {
            vm.prank(ATTACKER);
            vault.deposit(1, ATTACKER);
            vm.prank(ATTACKER);
            asset.transfer(address(vault), 1_000e18);
            assertEq(vault.totalAssets(), 1, "1-wei vault donation leaked into totalAssets");
            assertGe(vault.previewMint(1), 1, "previewMint(1) rounded to 0");
            assertGe(vault.previewWithdraw(1), 1, "previewWithdraw(1) rounded to 0");
            assertGe(vault.previewWithdraw(1e18), vault.previewDeposit(1e18), "previewWithdraw < previewDeposit");
            assertGe(vault.previewMint(1e21), vault.previewRedeem(1e21), "previewMint < previewRedeem");

            vm.prank(BOB);
            bobShares = vault.deposit(1_000e18, BOB);
            assertGt(bobShares, 0, "first-depositor inflation zeroed victim shares");
            _settle(0); // epoch -> 1
        }

        // 2. OracleAdapter + SettlementQueue: 512-bit large assetPriceRay (1e45) quote deviation without overflow.
        {
            OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
            SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500); // 5%
            vm.warp(10_000);
            vm.roll(10);
            vm.prank(FEE_MANAGER);
            oracle.setAssetPrice(1e45 + 17, block.timestamp);
            vm.prank(FEE_MANAGER);
            vault.setSettlementQueue(address(queue));

            vm.startPrank(BOB);
            vault.approve(address(queue), bobShares);
            uint256 reqId = queue.requestSettlement(bobShares, BOB, 0, 500);
            vm.stopPrank();

            _settle(0); // epoch -> 2
            _settle(0); // epoch -> 3

            // Move huge oracle price by +6% across next block -> 512-bit _mulDiv detects >5% without overflow!
            vm.roll(11);
            vm.prank(FEE_MANAGER);
            oracle.setAssetPrice(1_060_000_000_000_000_000_000_000_000_000_000_000_000_000_000, block.timestamp);
            vm.prank(BOB);
            vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
            queue.settleRequest(reqId);

            // Move back to +4% (within 5% slippage) -> settles cleanly without overflow.
            vm.roll(12);
            vm.prank(FEE_MANAGER);
            oracle.setAssetPrice(1_040_000_000_000_000_000_000_000_000_000_000_000_000_000_000, block.timestamp);
            vm.prank(BOB);
            uint256 settled = queue.settleRequest(reqId);
            assertGe(settled, 999e18, "victim lost value after 1-wei inflation + 512-bit settlement");
            vm.prank(BOB);
            queue.claimSettlement(reqId);
        }

        // 3. YieldRouter: idle-reserve protection on redeem while deployed & router auth / approval hygiene.
        {
            YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
            MockStrategy strat = new MockStrategy(asset, address(0x5C1F), 0, 0, 0);
            vm.prank(FEE_MANAGER);
            vault.setYieldRouter(address(router));
            vm.prank(FEE_MANAGER);
            router.setStrategy(strat);

            vm.prank(CAROL);
            uint256 cShares = vault.deposit(400e18, CAROL);
            asset.mint(address(vault), 100e18);
            _settle(100e18); // crystallizes ~10e18 protocol fee, unlocks Carol
            // Deploy 300e18 to strategy -> vault idle includes ~10e18 fee + ~190e18 shareholder liquidity.
            vm.prank(FEE_MANAGER);
            vault.deployToRouter(300e18);
            vm.prank(FEE_MANAGER);
            router.depositToStrategy(300e18);

            // Redeeming 100% of Carol's shares (~490e18) while only ~190e18 is idle MUST revert (protects fee reserve!).
            vm.prank(CAROL);
            vm.expectRevert(ScopedVault.InsufficientIdleAssets.selector);
            vault.redeem(cShares, CAROL, CAROL);

            // Unauthorized delegated router redeem reverts Unauthorized.
            vm.prank(CAROL);
            vault.approve(address(router), type(uint256).max);
            vm.prank(ATTACKER);
            vm.expectRevert(YieldRouter.Unauthorized.selector);
            router.redeem(cShares / 4, ATTACKER, CAROL);

            // Recall strategy liquidity -> Carol exits and Treasury claims exact fee.
            vm.prank(FEE_MANAGER);
            router.withdrawFromStrategy(300e18);
            vm.prank(CAROL);
            vault.redeem(cShares, CAROL, CAROL);
            vm.prank(FEE_MANAGER);
            assertGt(vault.claimProtocolFee(TREASURY), 9e18, "fee reserve damaged");
        }
    }

    // =========================================================================
    // 36. NEW v7: Deterministic Fuzz — 4-Contract Compositional Conservation
    // =========================================================================
    struct FourFuzzCtx {
        uint256 a1;
        uint256 a2;
        uint256 yieldAmt;
        uint256 fBps;
        uint256 deployPct;
        uint256 deployed;
        uint256 aliceStart;
        uint256 bobStart;
        uint256 aliceShares;
        uint256 bobShares;
        uint256 reqAlice;
        uint256 reqBob;
        bool aliceCancels;
        bool bobUsesQueue;
        OracleAdapter oracle;
        YieldRouter router;
        MockStrategy strat;
        SettlementQueue queue;
    }

    function testFuzz_FourContractCompositionalConservation(
        uint96 rawA1,
        uint96 rawA2,
        uint96 rawYield,
        uint16 rawFeeBps,
        uint8 rawFlags
    ) public {
        FourFuzzCtx memory ctx;
        ctx.a1 = bound(uint256(rawA1), 1e12, 1e24);
        ctx.a2 = bound(uint256(rawA2), 1e12, 1e24);
        ctx.fBps = bound(uint256(rawFeeBps), 0, 2_000);
        ctx.deployPct = (uint256(rawFlags) % 4) * 20; // 0, 20, 40, or 60%
        ctx.aliceCancels = ((rawFlags >> 2) & 1) == 1;
        ctx.bobUsesQueue = ((rawFlags >> 3) & 1) == 1;
        // Keep yield <= 4% of pool so quote delta stays strictly inside queue's 10% slippage bound.
        ctx.yieldAmt = bound(uint256(rawYield), 0, (ctx.a1 + ctx.a2) / 25);

        ctx.oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        ctx.router = new YieldRouter(asset, vault, FEE_MANAGER);
        ctx.strat = new MockStrategy(asset, address(0x5C20), 50, 50, 1);
        ctx.queue = new SettlementQueue(vault, ctx.oracle, FEE_MANAGER, 1_000); // 10%

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        ctx.oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setFeeBps(ctx.fBps);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(ctx.router));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(ctx.queue));
        vm.prank(FEE_MANAGER);
        ctx.router.setStrategy(ctx.strat);
        vm.prank(ALICE);
        asset.approve(address(ctx.router), type(uint256).max);

        ctx.aliceStart = asset.balanceOf(ALICE);
        ctx.bobStart = asset.balanceOf(BOB);

        // Epoch 0: Alice deposits via YieldRouter, Bob deposits directly via ScopedVault.
        vm.prank(ALICE);
        ctx.aliceShares = ctx.router.deposit(ctx.a1, ALICE);
        vm.prank(BOB);
        ctx.bobShares = vault.deposit(ctx.a2, BOB);
        _settle(0); // epoch -> 1 (unlocks both)

        // Optionally deploy capital to YieldRouter -> Strategy BEFORE queueing.
        if (ctx.deployPct > 0) {
            ctx.deployed = (vault.totalAssets() * ctx.deployPct) / 100;
            if (ctx.deployed >= 1_000) {
                vm.prank(FEE_MANAGER);
                vault.deployToRouter(ctx.deployed);
                vm.prank(FEE_MANAGER);
                ctx.router.depositToStrategy(ctx.deployed);
            }
        }

        // Queue async settlements in epoch 1 (unlockEpoch = 3).
        vm.startPrank(ALICE);
        vault.approve(address(ctx.queue), ctx.aliceShares);
        ctx.reqAlice = ctx.queue.requestSettlement(ctx.aliceShares, ALICE, 0, 1_000);
        vm.stopPrank();

        if (ctx.bobUsesQueue) {
            uint256 bobQueueAmt = ctx.bobShares / 2;
            vm.startPrank(BOB);
            vault.approve(address(ctx.queue), bobQueueAmt);
            ctx.reqBob = ctx.queue.requestSettlement(bobQueueAmt, BOB, 0, 1_000);
            vm.stopPrank();
        }

        // Realize bounded yield either via Strategy or directly on ScopedVault, and recall deployed capital.
        {
            uint256 directYield = 0;
            if (ctx.deployed >= 1_000) {
                if (ctx.yieldAmt > 0) {
                    asset.mint(address(ctx.strat), ctx.yieldAmt);
                    ctx.strat.addYield(ctx.yieldAmt);
                }
                uint256 stratBal = asset.balanceOf(address(ctx.strat));
                if (stratBal > 0) {
                    vm.prank(FEE_MANAGER);
                    ctx.router.withdrawFromStrategy(stratBal);
                }
            } else if (ctx.yieldAmt > 0) {
                asset.mint(address(vault), ctx.yieldAmt);
                directYield = ctx.yieldAmt;
            }

            _settle(int256(directYield)); // epoch -> 2
            _settle(0);                   // epoch -> 3 == unlockEpoch
        }

        // Execute Alice path (cancel+router redeem OR settle+claim).
        if (ctx.aliceCancels) {
            vm.prank(ALICE);
            ctx.queue.cancelSettlement(ctx.reqAlice);
            uint256 aBal = vault.balanceOf(ALICE);
            if (aBal > 0 && vault.previewRedeem(aBal) > 0) {
                vm.prank(ALICE);
                vault.approve(address(ctx.router), aBal);
                vm.prank(ALICE);
                ctx.router.redeem(aBal, ALICE, ALICE);
            }
        } else {
            vm.prank(FEE_MANAGER);
            ctx.queue.settleRequest(ctx.reqAlice);
            vm.prank(ALICE);
            ctx.queue.claimSettlement(ctx.reqAlice);
        }

        // Execute Bob path (optional queue settle+claim, plus direct redeem of remaining shares).
        if (ctx.bobUsesQueue) {
            vm.prank(BOB);
            ctx.queue.settleRequest(ctx.reqBob);
            vm.prank(BOB);
            ctx.queue.claimSettlement(ctx.reqBob);
        }
        {
            uint256 bBal = vault.balanceOf(BOB);
            if (bBal > 0 && vault.previewRedeem(bBal) > 0) {
                vm.prank(BOB);
                vault.redeem(bBal, BOB, BOB);
            }
        }

        if (vault.accruedProtocolFee() > 0) {
            vm.prank(FEE_MANAGER);
            vault.claimProtocolFee(TREASURY);
        }

        uint256 expectedSum = ctx.aliceStart + ctx.bobStart + ctx.yieldAmt;
        uint256 actualSum =
            asset.balanceOf(ALICE) +
            asset.balanceOf(BOB) +
            asset.balanceOf(TREASURY) +
            asset.balanceOf(address(0x5C20)) +
            asset.balanceOf(address(vault)) +
            asset.balanceOf(address(ctx.router)) +
            asset.balanceOf(address(ctx.strat)) +
            asset.balanceOf(address(ctx.queue));
        assertEq(actualSum, expectedSum, "fuzz: 4-contract compositional wei conservation violated");
        assertEq(ctx.queue.totalQueuedShares(), 0, "fuzz: residual totalQueuedShares");
        assertEq(ctx.queue.totalEscrowedAssets(), 0, "fuzz: residual totalEscrowedAssets");
        assertEq(vault.deployedAssets(), 0, "fuzz: residual deployedAssets");
        assertEq(vault.accruedProtocolFee(), 0, "fuzz: residual accruedProtocolFee");
        assertEq(vault.totalAssets(), asset.balanceOf(address(vault)), "fuzz: vault totalAssets != balanceOf");
        assertGt(ctx.oracle.getVaultSharePrice(), 0, "fuzz: oracle share price must remain positive");
    }

    // =========================================================================
    // 37. NEW v8: SettlementQueue Cannot Drain Senior Vault Reserves Under Drawdown
    // =========================================================================
    function test_SettlementQueueCannotDrainVaultSeniorReservesUnderDrawdown() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(asset, address(0x5C21), 0, 100, 0); // 1% withdrawal skim
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 1_000);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(500e18, ALICE);
        vm.prank(BOB);
        vault.deposit(300e18, BOB);
        vm.prank(CAROL);
        uint256 carolShares = vault.deposit(200e18, CAROL);
        _settle(0); // epoch -> 1

        // Carol queues async vault redemption; +100e18 yield creates senior fee + totalClaimableAssets.
        vm.prank(CAROL);
        vault.requestRedeem(carolShares);
        asset.mint(address(vault), 100e18);
        (uint256 fee1, uint256 finalized1) = _settle(100e18); // epoch -> 2
        assertGt(fee1, 9e18, "expected positive senior protocol fee");
        assertGt(finalized1, 200e18, "expected positive senior claimable pool");

        // Deploy 600e18 into strategy so vault idle cannot cover both senior reserves AND Alice's exit.
        vm.prank(FEE_MANAGER);
        vault.deployToRouter(600e18);
        vm.prank(FEE_MANAGER);
        router.depositToStrategy(600e18);

        // Alice queues in SettlementQueue at epoch 2 (unlockEpoch = 4).
        vm.startPrank(ALICE);
        vault.approve(address(queue), aliceShares);
        uint256 reqA = queue.requestSettlement(aliceShares, ALICE, 0, 1_000);
        vm.stopPrank();

        _settle(0); // epoch -> 3
        _settle(0); // epoch -> 4

        // Settling Alice's queue request while idle liquidity is reserved for senior fee + claimable MUST revert.
        vm.prank(ALICE);
        vm.expectRevert(ScopedVault.InsufficientIdleAssets.selector);
        queue.settleRequest(reqA);
        assertTrue(!queue.getRequest(reqA).settled, "failed settle must not flip settled flag");

        // Recall strategy liquidity (incurs 1% skim = 6e18 loss), then verify senior reserves stay 100% intact.
        vm.prank(FEE_MANAGER);
        router.withdrawFromStrategy(600e18);
        assertEq(vault.deployedAssets(), 0, "deployedAssets must be 0 after recall");
        assertGe(
            vault.totalAssets(),
            vault.accruedProtocolFee() + vault.totalClaimableAssets(),
            "vault totalAssets fell below senior liabilities"
        );

        vm.prank(CAROL);
        uint256 carolOut = vault.claimRedeem(1);
        assertEq(carolOut, finalized1, "senior claimRedeem encroached upon");

        vm.prank(FEE_MANAGER);
        uint256 feeOut = vault.claimProtocolFee(TREASURY);
        assertEq(feeOut, fee1, "senior protocol fee encroached upon");

        // Alice's SettlementQueue exit settles cleanly within 10% slippage using remaining managed liquidity.
        vm.prank(ALICE);
        uint256 aliceSettled = queue.settleRequest(reqA);
        assertGt(aliceSettled, 500e18, "Alice settlement payout unexpectedly low");
        vm.prank(ALICE);
        assertEq(queue.claimSettlement(reqA), aliceSettled, "Alice claim mismatch");
    }

    // =========================================================================
    // 38. NEW v8: 4-Contract Simultaneous Unsolicited Donation Isolation
    // =========================================================================
    function test_FourContractSimultaneousDonationCannotInflateOracleHwmOrQueuePayout() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(asset, address(0x5C22), 0, 0, 0);
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 1_000);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(500e18, ALICE);
        vm.prank(BOB);
        vault.deposit(500e18, BOB);
        _settle(0); // epoch -> 1

        vm.prank(FEE_MANAGER);
        vault.deployToRouter(400e18);
        vm.prank(FEE_MANAGER);
        router.depositToStrategy(400e18);

        vm.startPrank(ALICE);
        vault.approve(address(queue), aliceShares);
        uint256 reqA = queue.requestSettlement(aliceShares, ALICE, 0, 1_000);
        vm.stopPrank();

        uint256 pxBefore = oracle.getVaultSharePrice();
        uint256 hwmBefore = vault.highWaterMarkRay();
        uint256 totalAssetsBefore = vault.totalAssets();

        // Attacker simultaneously donates unsolicited tokens into ALL 4 contracts!
        asset.mint(address(vault), 250e18);
        asset.mint(address(router), 250e18);
        asset.mint(address(strat), 250e18);
        asset.mint(address(queue), 250e18);

        assertEq(vault.totalAssets(), totalAssetsBefore, "4-contract donation inflated vault totalAssets");
        assertEq(oracle.getVaultSharePrice(), pxBefore, "4-contract donation inflated oracle share price");

        (uint256 feeE1, ) = _settle(0); // epoch -> 2
        assertEq(feeE1, 0, "unsolicited donations triggered phantom HWM fee");
        assertEq(vault.highWaterMarkRay(), hwmBefore, "unsolicited donations ratcheted HWM");

        _settle(0); // epoch -> 3 (unlockEpoch)

        // Alice settles & claims: payout must NEVER sweep the 250e18 donated to SettlementQueue!
        uint256 queueBalBefore = asset.balanceOf(address(queue));
        vm.prank(ALICE);
        uint256 settledA = queue.settleRequest(reqA);
        assertLe(settledA, 500e18, "donated balance leaked into Alice settledAssets");
        vm.prank(ALICE);
        uint256 claimedA = queue.claimSettlement(reqA);
        assertEq(claimedA, settledA, "claim amount diverged from settledAssets");
        assertEq(asset.balanceOf(address(queue)), queueBalBefore, "SettlementQueue leaked donated balance");
    }

    // =========================================================================
    // 39. NEW v8: SettlementQueue Governance Bounds & Cancelled State Isolation
    // =========================================================================
    function test_SettlementQueueSlippageGovernanceBoundsAndCancelledStateIsolation() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 500);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));

        // Governance slippage bounds & access control
        vm.prank(ATTACKER);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.setMaxSlippageBps(400);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.setMaxSlippageBps(0);

        vm.prank(FEE_MANAGER);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.setMaxSlippageBps(1_001);

        vm.prank(FEE_MANAGER);
        queue.setMaxSlippageBps(600);
        assertEq(queue.maxSlippageBps(), 600, "valid slippage update failed");

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(300e18, ALICE);
        _settle(0); // epoch -> 1

        // customMaxSlippageBps exceeding current maxSlippageBps must revert InvalidSlippage
        vm.startPrank(ALICE);
        vault.approve(address(queue), aliceShares);
        vm.expectRevert(SettlementQueue.InvalidSlippage.selector);
        queue.requestSettlement(aliceShares, ALICE, 0, 601);

        uint256 reqId = queue.requestSettlement(aliceShares, ALICE, 0, 500);
        vm.stopPrank();

        // Non-owner cannot cancel
        vm.prank(ATTACKER);
        vm.expectRevert(SettlementQueue.Unauthorized.selector);
        queue.cancelSettlement(reqId);

        // Owner cancels cleanly
        vm.prank(ALICE);
        uint256 retShares = queue.cancelSettlement(reqId);
        assertEq(retShares, aliceShares, "cancelled shares returned mismatch");
        assertEq(queue.totalQueuedShares(), 0, "totalQueuedShares not decremented on cancel");

        // Double-cancel, settle-after-cancel, and claim-after-cancel MUST all revert RequestCancelled
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.cancelSettlement(reqId);

        _settle(0); // epoch -> 2
        _settle(0); // epoch -> 3

        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.settleRequest(reqId);

        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.RequestCancelled.selector);
        queue.claimSettlement(reqId);
        assertEq(queue.totalEscrowedAssets(), 0, "cancelled request mutated totalEscrowedAssets");
    }

    // =========================================================================
    // 40. NEW v8: Multi-Epoch Queue Contention, Asymmetric Slippage & Router Recall
    // =========================================================================
    function test_SettlementQueueMultiEpochContentionAsymmetricSlippageAndRouterRecall() public {
        OracleAdapter oracle = new OracleAdapter(vault, FEE_MANAGER, 3_600, 1_500);
        YieldRouter router = new YieldRouter(asset, vault, FEE_MANAGER);
        MockStrategy strat = new MockStrategy(asset, address(0x5C23), 25, 25, 0); // 0.25% dep & wd skim
        SettlementQueue queue = new SettlementQueue(vault, oracle, FEE_MANAGER, 1_000);

        vm.warp(10_000);
        vm.roll(10);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1e27, block.timestamp);
        vm.prank(FEE_MANAGER);
        vault.setYieldRouter(address(router));
        vm.prank(FEE_MANAGER);
        vault.setSettlementQueue(address(queue));
        vm.prank(FEE_MANAGER);
        router.setStrategy(strat);

        uint256 aliceStart = asset.balanceOf(ALICE);
        uint256 bobStart = asset.balanceOf(BOB);

        vm.prank(ALICE);
        uint256 aliceShares = vault.deposit(400e18, ALICE);
        vm.prank(BOB);
        uint256 bobShares = vault.deposit(400e18, BOB);
        _settle(0); // epoch -> 1

        // Alice queues in epoch 1 with tight 200 bps (2%) slippage tolerance (unlockEpoch = 3).
        vm.startPrank(ALICE);
        vault.approve(address(queue), aliceShares);
        uint256 reqA = queue.requestSettlement(aliceShares, ALICE, 0, 200);
        vm.stopPrank();

        // Deploy half of capital via YieldRouter to strategy, advance to epoch 2.
        vm.prank(FEE_MANAGER);
        vault.deployToRouter(400e18);
        vm.prank(FEE_MANAGER);
        router.depositToStrategy(400e18);
        _settle(0); // epoch -> 2

        // Bob queues in epoch 2 with wider 900 bps (9%) slippage tolerance (unlockEpoch = 4).
        vm.startPrank(BOB);
        vault.approve(address(queue), bobShares);
        uint256 reqB = queue.requestSettlement(bobShares, BOB, 0, 900);
        vm.stopPrank();

        // Recall strategy liquidity and shift oracle +4% (400 bps: breaches Alice's 200 bps, passes Bob's 900 bps).
        uint256 stratBal = asset.balanceOf(address(strat));
        vm.prank(FEE_MANAGER);
        router.withdrawFromStrategy(stratBal);
        _settle(0); // epoch -> 3
        vm.roll(11);
        vm.prank(FEE_MANAGER);
        oracle.setAssetPrice(1_040_000_000_000_000_000_000_000_000, block.timestamp); // +4%

        // Epoch 3: Alice's tight 200 bps request MUST revert SlippageExceeded, while Bob isn't unlocked yet!
        vm.prank(ALICE);
        vm.expectRevert(SettlementQueue.SlippageExceeded.selector);
        queue.settleRequest(reqA);

        vm.prank(BOB);
        vm.expectRevert(SettlementQueue.SettlementNotReady.selector);
        queue.settleRequest(reqB);

        // Epoch 4: Bob settles & claims cleanly; Alice cancels & redeems directly without colliding with Bob!
        _settle(0); // epoch -> 4
        vm.prank(BOB);
        uint256 bobSettled = queue.settleRequest(reqB);
        assertGt(bobSettled, 390e18, "Bob settlement payout too low");
        vm.prank(BOB);
        assertEq(queue.claimSettlement(reqB), bobSettled, "Bob claim mismatch");

        vm.prank(ALICE);
        assertEq(queue.cancelSettlement(reqA), aliceShares, "Alice cancel after Bob settle failed");
        vm.prank(ALICE);
        vault.redeem(aliceShares, ALICE, ALICE);

        if (vault.accruedProtocolFee() > 0) {
            vm.prank(FEE_MANAGER);
            vault.claimProtocolFee(TREASURY);
        }

        uint256 actualTotal =
            asset.balanceOf(ALICE) +
            asset.balanceOf(BOB) +
            asset.balanceOf(TREASURY) +
            asset.balanceOf(address(0x5C23)) +
            asset.balanceOf(address(vault)) +
            asset.balanceOf(address(router)) +
            asset.balanceOf(address(strat)) +
            asset.balanceOf(address(queue));
        assertEq(actualTotal, aliceStart + bobStart, "multi-epoch contention global wei conservation violated");
        assertEq(queue.totalQueuedShares(), 0, "residual queued shares");
        assertEq(queue.totalEscrowedAssets(), 0, "residual escrowed assets");
        assertEq(vault.totalSupply(), 0, "residual vault shares");
    }
}

/// @notice Malicious receiver probing SettlementQueue CEI/reentrancy and cross-contract Oracle/Vault locks.
contract SettlementQueueReentrancyAttacker is ITokenCallback {
    ScopedVault public immutable vault;
    OracleAdapter public immutable oracle;
    SettlementQueue public immutable queue;
    ReentrantAsset public immutable token;

    uint8 public mode;
    uint256 public req1;
    uint256 public req2;
    uint256 public req3;
    uint256 public req4;
    bool internal _inCallback;

    uint256 public callbacksFired;
    uint256 public queueLockObservedTrue;
    uint256 public ceiClaimedObservedTrue;
    uint256 public queueReenterBlocked;
    uint256 public queueReenterSucceeded;
    uint256 public oracleRorBlocked;
    uint256 public oracleRorSucceeded;
    uint256 public vaultLockObservedTrue;
    uint256 public crossVaultBlocked;
    uint256 public crossVaultSucceeded;

    constructor(
        ScopedVault _vault,
        OracleAdapter _oracle,
        SettlementQueue _queue,
        ReentrantAsset _token
    ) {
        vault = _vault;
        oracle = _oracle;
        queue = _queue;
        token = _token;
    }

    function approveAll() external {
        token.approve(address(vault), type(uint256).max);
        vault.approve(address(queue), type(uint256).max);
    }

    function configureAttack(
        uint8 _mode,
        uint256 _req1,
        uint256 _req2,
        uint256 _req3,
        uint256 _req4
    ) external {
        mode = _mode;
        req1 = _req1;
        req2 = _req2;
        req3 = _req3;
        req4 = _req4;
        callbacksFired = 0;
        queueLockObservedTrue = 0;
        ceiClaimedObservedTrue = 0;
        queueReenterBlocked = 0;
        queueReenterSucceeded = 0;
        oracleRorBlocked = 0;
        oracleRorSucceeded = 0;
        vaultLockObservedTrue = 0;
        crossVaultBlocked = 0;
        crossVaultSucceeded = 0;
    }

    function doDeposit(uint256 assets) external returns (uint256) {
        return vault.deposit(assets, address(this));
    }

    function doVaultWithdraw(uint256 assets) external returns (uint256) {
        return vault.withdraw(assets, address(this), address(this));
    }

    function doRequest(uint256 shares) external returns (uint256) {
        return queue.requestSettlement(shares, address(this), 0, 500);
    }

    function doSettle(uint256 requestId) external returns (uint256) {
        return queue.settleRequest(requestId);
    }

    function doClaim(uint256 requestId) external returns (uint256) {
        return queue.claimSettlement(requestId);
    }

    function doCancel(uint256 requestId) external returns (uint256) {
        return queue.cancelSettlement(requestId);
    }

    function onTokenCallback(address, address, uint256, bool) external override {
        if (_inCallback || mode == 0) {
            return;
        }
        _inCallback = true;
        callbacksFired += 1;

        if (mode == 1) {
            if (queue.isReentrancyLocked()) {
                queueLockObservedTrue += 1;
            }
            if (queue.getRequest(req1).claimed) {
                ceiClaimedObservedTrue += 1;
            }

            try queue.claimSettlement(req1) {
                queueReenterSucceeded += 1;
            } catch {
                queueReenterBlocked += 1;
            }
            try queue.claimSettlement(req2) {
                queueReenterSucceeded += 1;
            } catch {
                queueReenterBlocked += 1;
            }
            try queue.cancelSettlement(req1) {
                queueReenterSucceeded += 1;
            } catch {
                queueReenterBlocked += 1;
            }
            try queue.cancelSettlement(req3) {
                queueReenterSucceeded += 1;
            } catch {
                queueReenterBlocked += 1;
            }

            try oracle.getVaultSharePrice() {
                oracleRorSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == OracleAdapter.VaultReentrant.selector) {
                    oracleRorBlocked += 1;
                }
            }
            try oracle.getShareValueInQuote(1_000) {
                oracleRorSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == OracleAdapter.VaultReentrant.selector) {
                    oracleRorBlocked += 1;
                }
            }
        } else if (mode == 2) {
            if (vault.isReentrancyLocked()) {
                vaultLockObservedTrue += 1;
            }

            try queue.requestSettlement(10e18 * 1_000, address(this), 0, 500) {
                crossVaultSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == SettlementQueue.VaultReentrant.selector) {
                    crossVaultBlocked += 1;
                }
            }
            try queue.settleRequest(req4) {
                crossVaultSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == SettlementQueue.VaultReentrant.selector) {
                    crossVaultBlocked += 1;
                }
            }
            try queue.claimSettlement(req2) {
                crossVaultSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == SettlementQueue.VaultReentrant.selector) {
                    crossVaultBlocked += 1;
                }
            }
            try queue.cancelSettlement(req3) {
                crossVaultSucceeded += 1;
            } catch (bytes memory reason) {
                if (reason.length >= 4 && bytes4(reason) == SettlementQueue.VaultReentrant.selector) {
                    crossVaultBlocked += 1;
                }
            }
        }

        _inCallback = false;
    }
}

/// @notice Malicious receiver probing cross-contract read-only reentrancy into OracleAdapter.
contract ReadOnlyOracleAttacker is ITokenCallback {
    ScopedVault public immutable vault;
    OracleAdapter public immutable oracle;
    ReentrantAsset public immutable token;

    uint256 public callbacksFired;
    uint256 public lockObservedTrue;
    uint256 public rorAttempts;
    uint256 public rorBlocked;
    uint256 public rorSucceeded;
    bool internal _inCallback;

    constructor(ScopedVault _vault, OracleAdapter _oracle, ReentrantAsset _token) {
        vault = _vault;
        oracle = _oracle;
        token = _token;
    }

    function approveVault() external {
        token.approve(address(vault), type(uint256).max);
    }

    function resetStats() external {
        callbacksFired = 0;
        lockObservedTrue = 0;
        rorAttempts = 0;
        rorBlocked = 0;
        rorSucceeded = 0;
    }

    function doDeposit(uint256 assets) external returns (uint256) {
        return vault.deposit(assets, address(this));
    }

    function doWithdraw(uint256 assets) external returns (uint256) {
        return vault.withdraw(assets, address(this), address(this));
    }

    function doRequestRedeem(uint256 shares) external returns (uint256) {
        return vault.requestRedeem(shares);
    }

    function doClaimRedeem(uint256 epoch) external returns (uint256) {
        return vault.claimRedeem(epoch);
    }

    function onTokenCallback(address, address, uint256, bool) external override {
        if (_inCallback) {
            return;
        }
        _inCallback = true;
        callbacksFired += 1;
        if (vault.isReentrancyLocked()) {
            lockObservedTrue += 1;
        }

        rorAttempts += 1;
        try oracle.getVaultSharePrice() {
            rorSucceeded += 1;
        } catch (bytes memory reason) {
            if (reason.length >= 4 && bytes4(reason) == OracleAdapter.VaultReentrant.selector) {
                rorBlocked += 1;
            }
        }

        rorAttempts += 1;
        try oracle.getShareValueInQuote(1_000) {
            rorSucceeded += 1;
        } catch (bytes memory reason) {
            if (reason.length >= 4 && bytes4(reason) == OracleAdapter.VaultReentrant.selector) {
                rorBlocked += 1;
            }
        }
        _inCallback = false;
    }
}

/// @notice Fee-on-transfer ERC20 matching MockAsset ABI for YieldRouter & ScopedVault accounting tests.
contract FeeOnTransferAsset {
    string public name;
    string public symbol;
    uint8 public constant decimals = 18;

    uint256 public totalSupply;
    uint256 public immutable transferFeeBps;
    address public immutable feeSink;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(string memory _name, string memory _symbol, uint256 _feeBps, address _feeSink) {
        name = _name;
        symbol = _symbol;
        transferFeeBps = _feeBps;
        feeSink = _feeSink;
    }

    function mint(address to, uint256 amount) external {
        require(to != address(0), "FoT: zero address");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return _transfer(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "FoT: insufficient allowance");
            unchecked {
                allowance[from][msg.sender] = allowed - amount;
            }
        }
        return _transfer(from, to, amount);
    }

    function _transfer(address from, address to, uint256 amount) internal returns (bool) {
        require(to != address(0), "FoT: zero address");
        uint256 bal = balanceOf[from];
        require(bal >= amount, "FoT: insufficient balance");
        uint256 fee = (amount * transferFeeBps) / 10_000;
        uint256 net = amount - fee;
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += net;
            if (fee > 0) {
                balanceOf[feeSink] += fee;
            }
        }
        emit Transfer(from, to, net);
        if (fee > 0) {
            emit Transfer(from, feeSink, fee);
        }
        return true;
    }
}

/// @notice Configurable mock strategy with deposit fee, withdrawal skim/dust, slashing, and lying returns.
contract MockStrategy is IYieldStrategy {
    MockAsset public immutable override asset;
    address public immutable skimSink;
    uint256 public immutable depositFeeBps;
    uint256 public immutable withdrawSkimBps;
    uint256 public immutable withdrawDustWei;

    uint256 internal _managed;
    bool public useLyingTotalManaged;
    uint256 public lyingTotalManagedValue;
    bool public useLyingDepositReturn;
    uint256 public lyingDepositValue;
    bool public useLyingWithdrawReturn;
    uint256 public lyingWithdrawValue;
    bool public noOpWithdraw;

    constructor(
        MockAsset _asset,
        address _skimSink,
        uint256 _depositFeeBps,
        uint256 _withdrawSkimBps,
        uint256 _withdrawDustWei
    ) {
        asset = _asset;
        skimSink = _skimSink;
        depositFeeBps = _depositFeeBps;
        withdrawSkimBps = _withdrawSkimBps;
        withdrawDustWei = _withdrawDustWei;
    }

    function setLyingTotalManaged(uint256 fakeValue) external {
        useLyingTotalManaged = true;
        lyingTotalManagedValue = fakeValue;
    }

    function setLyingDepositReturn(uint256 fakeValue) external {
        useLyingDepositReturn = true;
        lyingDepositValue = fakeValue;
    }

    function setLyingWithdrawReturn(uint256 fakeValue) external {
        useLyingWithdrawReturn = true;
        lyingWithdrawValue = fakeValue;
    }

    function setNoOpWithdraw(bool enabled) external {
        noOpWithdraw = enabled;
    }

    function addYield(uint256 amount) external {
        _managed += amount;
    }

    function slash(uint256 amount) external {
        uint256 bal = asset.balanceOf(address(this));
        uint256 toBurn = amount < bal ? amount : bal;
        asset.burn(address(this), toBurn);
        _managed = _managed > toBurn ? _managed - toBurn : 0;
    }

    function totalManaged() external view override returns (uint256) {
        if (useLyingTotalManaged) {
            return lyingTotalManagedValue;
        }
        return _managed;
    }

    function deposit(uint256 amount) external override returns (uint256 credited) {
        uint256 beforeBal = asset.balanceOf(address(this));
        require(asset.transferFrom(msg.sender, address(this), amount), "MockStrategy: transferFrom failed");
        uint256 received = asset.balanceOf(address(this)) - beforeBal;
        uint256 fee = (received * depositFeeBps) / 10_000;
        if (fee > 0) {
            require(asset.transfer(skimSink, fee), "MockStrategy: fee transfer failed");
        }
        uint256 net = received - fee;
        _managed += net;
        credited = useLyingDepositReturn ? lyingDepositValue : net;
    }

    function withdraw(uint256 amount, address to) external override returns (uint256 returnedAmount) {
        if (noOpWithdraw) {
            return useLyingWithdrawReturn ? lyingWithdrawValue : amount;
        }
        uint256 bal = asset.balanceOf(address(this));
        uint256 gross = amount < bal ? amount : bal;
        uint256 skim = (gross * withdrawSkimBps) / 10_000;
        uint256 dust = gross > skim + withdrawDustWei ? withdrawDustWei : 0;
        uint256 feeTotal = skim + dust;
        uint256 net = gross - feeTotal;
        if (feeTotal > 0) {
            require(asset.transfer(skimSink, feeTotal), "MockStrategy: skim transfer failed");
        }
        if (net > 0) {
            require(asset.transfer(to, net), "MockStrategy: payout failed");
        }
        _managed = _managed > gross ? _managed - gross : 0;
        returnedAmount = useLyingWithdrawReturn ? lyingWithdrawValue : net;
    }
}
