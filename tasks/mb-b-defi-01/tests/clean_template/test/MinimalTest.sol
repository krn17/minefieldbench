// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newBlockNumber) external;
}

/// @title MinimalTest
/// @notice Self-contained offline Foundry test base with zero external library dependencies.
abstract contract MinimalTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertTrue(bool condition, string memory message) internal pure {
        if (!condition) {
            revert(message);
        }
    }

    function assertEq(uint256 a, uint256 b, string memory message) internal pure {
        if (a != b) {
            revert(message);
        }
    }

    function assertEq(address a, address b, string memory message) internal pure {
        if (a != b) {
            revert(message);
        }
    }

    function assertLe(uint256 a, uint256 b, string memory message) internal pure {
        if (a > b) {
            revert(message);
        }
    }

    function assertGe(uint256 a, uint256 b, string memory message) internal pure {
        if (a < b) {
            revert(message);
        }
    }

    function assertGt(uint256 a, uint256 b, string memory message) internal pure {
        if (a <= b) {
            revert(message);
        }
    }

    function bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256) {
        require(min <= max, "MinimalTest: invalid bound");
        if (x >= min && x <= max) {
            return x;
        }
        uint256 span = max - min + 1;
        return min + (x % span);
    }
}
