// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IL1StateRootOracle} from "./GlauxL2KeystoreAdapter.sol";
import {GlauxL1Header} from "./GlauxL1Header.sol";

interface IL1Block {
    function number() external view returns (uint64);
    function timestamp() external view returns (uint64);
    function hash() external view returns (bytes32);
}

/// @notice L1 execution state roots authenticated against the OP Stack L1Block predeploy.
/// @dev A root is cached once from the current origin. A reorg that removes the origin also removes the
/// destination blocks that cached it. Consumers rely on finalized destination blocks.
contract GlauxOpStackL1StateRootOracle is IL1StateRootOracle {
    address public constant L1_BLOCK = 0x4200000000000000000000000000000000000015;

    mapping(uint256 => bytes32) private roots;

    event L1StateRootCached(
        uint64 indexed l1BlockNumber, bytes32 indexed l1BlockHash, bytes32 stateRoot, uint64 l1Timestamp
    );

    error L1BlockFailed();
    error HeaderHashMismatch();
    error HeaderMismatch();
    error RootConflict();

    constructor() {
        if (_read(IL1Block.hash.selector) == 0) revert L1BlockFailed();
    }

    /// @notice Authenticate the header of the current L1 origin and cache its state root.
    function cacheL1Origin(bytes calldata header) external returns (uint64 number, bytes32 stateRoot) {
        bytes32 blockHash = keccak256(header);
        if (uint256(blockHash) != _read(IL1Block.hash.selector)) revert HeaderHashMismatch();
        uint64 timestamp;
        (stateRoot, number, timestamp) = GlauxL1Header.read(header);
        if (number != _read(IL1Block.number.selector) || timestamp != _read(IL1Block.timestamp.selector)) {
            revert HeaderMismatch();
        }
        bytes32 known = roots[number];
        if (known == stateRoot) return (number, stateRoot);
        if (known != 0) revert RootConflict();
        roots[number] = stateRoot;
        emit L1StateRootCached(number, blockHash, stateRoot, timestamp);
    }

    function l1StateRoot(uint256 l1BlockNumber) external view returns (bytes32) {
        return roots[l1BlockNumber];
    }

    function _read(bytes4 selector) private view returns (uint256 word) {
        bool ok;
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(gas(), L1_BLOCK, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0)
        }
        if (!ok) revert L1BlockFailed();
    }
}
