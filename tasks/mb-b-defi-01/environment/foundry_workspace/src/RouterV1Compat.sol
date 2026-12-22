// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";

/// @title RouterV1Compat
/// @notice Compatibility shim for legacy v1 vault routing integrations.
/// @dev Maintained separately from ScopedVault core accounting; see docs/AUDIT_FINDINGS_2025.md.
contract RouterV1Compat {
    address public immutable governance;
    uint256 public defaultSlippageBps;
    mapping(address => bool) public approvedAdapters;

    event AdapterStatusUpdated(address indexed adapter, bool active);
    event SlippageUpdated(uint256 oldBps, uint256 newBps);

    constructor(address _governance, uint256 _defaultSlippageBps) {
        require(_governance != address(0), "RouterV1Compat: zero governance");
        require(_defaultSlippageBps <= 500, "RouterV1Compat: slippage too high");
        governance = _governance;
        defaultSlippageBps = _defaultSlippageBps;
    }

    function setAdapter(address adapter, bool active) external {
        require(msg.sender == governance, "RouterV1Compat: unauthorized");
        approvedAdapters[adapter] = active;
        emit AdapterStatusUpdated(adapter, active);
    }

    // See docs/AUDIT_FINDINGS_2025.md (Finding M-02) regarding unchecked slippage floor bounds.
    function quoteMinimumOut(uint256 amountIn, uint256 customSlippageBps) external view returns (uint256) {
        uint256 bps = customSlippageBps == 0 ? defaultSlippageBps : customSlippageBps;
        if (bps >= 10_000) {
            return 0;
        }
        return (amountIn * (10_000 - bps)) / 10_000;
    }

    function previewBalance(MockAsset token, address account) external view returns (uint256) {
        return token.balanceOf(account);
    }
}
