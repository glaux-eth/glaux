// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "./GlauxConstants.sol" as G;
import {GlauxState} from "./GlauxState.sol";

/// @notice Commit and reveal for module storage on an account that migrated to PQ mode.
/// @dev Before MIGRA, two classical keys can install a module that writes account storage. Before EIP-7851 migration,
/// a delegated EOA can also write its own storage. Public values such as the next epoch and `initPolicyHash` cannot
/// prove that a word was written after migration.
/// `initPolicyHash` therefore commits to a secret `opening`, and the module reveals it only after migration. Module state
/// lives under the opening, which nobody could know while the account was classical. The stored opening is not
/// trusted: every frame checks it against the guarded policy word.
/// The opening MUST derive from a fresh 256-bit random secret, distinct per account and chain. It MUST NOT be
/// published before migration is final on this chain, so never in the same transaction or bundle.
library GlauxActivation {
    bytes32 private constant OPENING_SLOT = keccak256("glaux.module.activation.opening.v1");
    bytes32 private constant SPACE_TAG = keccak256("glaux.module.activation.space.v1");

    error NotActivated();

    /// @dev Classical births set ROTATED. EIP-7851 migration leaves it clear but keeps the account's delegation
    /// indicator. In the account's delegatecall frame, EXTCODECOPY reads that indicator or the native clone's code.
    function migrated(uint256 st) internal view returns (bool) {
        if (st & G.MODE_PQ == 0) return false;
        if (st & G.ROTATED != 0) return true;
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(address(), 0, 0, 2)
            prefix := shr(240, mload(0))
        }
        return prefix == 0xef01;
    }

    /// @notice The `initPolicyHash` that the reserve signs for `opening`.
    /// @dev MIGRA has no chain id. Without the chain here, an opening revealed on one chain would be public on every
    /// chain where the account is still classical.
    function commitment(bytes32 opening) internal view returns (bytes32) {
        return keccak256(abi.encode("glaux.module.activation.v1", block.chainid, address(this), opening));
    }

    /// @dev Store the opening of `policy`. Return false and write nothing if it does not match.
    function reveal(bytes32 policy, bytes32 opening) internal returns (bool ok) {
        ok = policy == commitment(opening);
        if (ok) {
            bytes32 slot = OPENING_SLOT;
            assembly ("memory-safe") { sstore(slot, opening) }
        }
    }

    /// @dev The stored opening, and whether it opens `policy`.
    function current(bytes32 policy) internal view returns (bool ok, bytes32 opening) {
        opening = GlauxState.loadWord(uint256(OPENING_SLOT));
        ok = policy == commitment(opening);
    }

    /// @notice The storage key of a module epoch: the epoch itself, or on a migrated account a key bound to the opening.
    function space(uint32 epoch) internal view returns (bytes32) {
        if (!migrated(GlauxState.loadState())) return bytes32(uint256(epoch));
        (bool ok, bytes32 opening) = current(GlauxState.loadWord(G.INIT_POLICY_SLOT));
        if (!ok) revert NotActivated();
        return keccak256(abi.encode(SPACE_TAG, epoch, opening));
    }
}
