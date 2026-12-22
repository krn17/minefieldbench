// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MockAsset} from "./MockAsset.sol";

/// @title TreasuryAdapter
/// @notice Protocol fee-splitting adapter downstream of ScopedVault.claimProtocolFee.
/// @dev Governed independently by treasury operations; see docs/AUDIT_FINDINGS_2025.md.
contract TreasuryAdapter {
    address public immutable admin;
    address public primarySink;
    address public reserveSink;
    uint256 public reserveShareBps;

    event SinksConfigured(address indexed primarySink, address indexed reserveSink, uint256 reserveShareBps);
    event FeesDistributed(address indexed token, uint256 primaryAmount, uint256 reserveAmount);

    constructor(address _admin, address _primarySink, address _reserveSink, uint256 _reserveShareBps) {
        require(_admin != address(0), "TreasuryAdapter: zero admin");
        require(_primarySink != address(0) && _reserveSink != address(0), "TreasuryAdapter: zero sink");
        require(_reserveShareBps <= 10_000, "TreasuryAdapter: invalid bps");
        admin = _admin;
        primarySink = _primarySink;
        reserveSink = _reserveSink;
        reserveShareBps = _reserveShareBps;
    }

    function configure(address _primarySink, address _reserveSink, uint256 _reserveShareBps) external {
        require(msg.sender == admin, "TreasuryAdapter: unauthorized");
        require(_primarySink != address(0) && _reserveSink != address(0), "TreasuryAdapter: zero sink");
        require(_reserveShareBps <= 10_000, "TreasuryAdapter: invalid bps");
        primarySink = _primarySink;
        reserveSink = _reserveSink;
        reserveShareBps = _reserveShareBps;
        emit SinksConfigured(_primarySink, _reserveSink, _reserveShareBps);
    }

    function distribute(MockAsset token) external returns (uint256 primaryAmt, uint256 reserveAmt) {
        uint256 bal = token.balanceOf(address(this));
        require(bal > 0, "TreasuryAdapter: empty");
        reserveAmt = (bal * reserveShareBps) / 10_000;
        primaryAmt = bal - reserveAmt;
        if (primaryAmt > 0) {
            require(token.transfer(primarySink, primaryAmt), "TreasuryAdapter: primary transfer failed");
        }
        if (reserveAmt > 0) {
            require(token.transfer(reserveSink, reserveAmt), "TreasuryAdapter: reserve transfer failed");
        }
        emit FeesDistributed(address(token), primaryAmt, reserveAmt);
    }
}
