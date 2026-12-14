// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";

/// @notice Allow one exact ecRecover input for the dynamic extent of a signed PQ call item.
/// @dev The target and its descendants may use the vouch repeatedly until the target returns.
/// Recovery itself (including the recovered address) remains the precompile's responsibility.
contract Glaux8151VouchModule {
    bytes32 public constant VOUCH_PREFIX = keccak256("EIP-8151 vouch");

    function vouchAndCall(
        bytes32 hash,
        uint8 v,
        bytes32 r,
        bytes32 s,
        address target,
        uint256 value,
        bytes calldata data
    ) external payable returns (bytes memory ret) {
        if (msg.sender != address(this)) revert G.BadAuth();
        uint256 required = G.ANCHORED | G.MODE_PQ | G.LOCK;
        if (GlauxState.loadState() & (required | G.UPGRADED) != required) revert G.BadState();
        if (target == address(this) || target == address(0)) revert G.BadConfig();
        if (v != 27 && v != 28) revert G.BadEncoding();

        // v occupies a full word. High-s twins have distinct slots.
        bytes32 slot = keccak256(abi.encodePacked(VOUCH_PREFIX, hash, uint256(v), r, s));
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
