// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {LeanSphincs160} from "./GlauxLeanSphincs160Verifier.sol";

/// Experimental Calendar-SHRINCS fast proof, using the same WOTS+C and Merkle code as the fallback.
library GlauxCalendarShrincsVerifier {
    bytes20 internal constant DISABLED_CALENDAR_ROOT = bytes20(keccak256("CALSHRINCS:DISABLED:CALENDAR:v1"));
    uint256 private constant CAL = 1 << 167;
    uint256 private constant TREE = 2 << 96;

    function master(bytes20 calendarRoot, bytes20 fallbackHash) internal pure returns (bytes20) {
        return bytes20(keccak256(abi.encodePacked("CALSHRINCS:MASTER:v1", calendarRoot, fallbackHash)));
    }

    function enabled(bytes20 root) internal pure returns (bool) {
        return root != bytes20(0) && root != DISABLED_CALENDAR_ROOT;
    }

    function verify(bytes20 p, bytes20 commitment, bytes32 message32, bytes calldata sig)
        internal
        pure
        returns (bool ok, uint16 epoch, uint8 replicaId, uint16 leafIdx)
    {
        if (p == bytes20(0) || commitment == bytes20(0)) return (false, 0, 0, 0);
        if (sig.length != 2260 || sig[0] != 0 || bytes6(sig[6:12]) != 0) return (false, 0, 0, 0);
        epoch = uint16(bytes2(sig[1:3]));
        replicaId = uint8(sig[3]);
        leafIdx = uint16(bytes2(sig[4:6]));
        if (epoch >= 8192 || replicaId >= 8 || leafIdx >= 32768) return (false, 0, 0, 0);
        uint256 idx = (uint256(epoch) << 3) | replicaId;
        ok = checkRoot(p, commitment, message32, sig, idx, leafIdx);
    }

    function checkRoot(bytes20 p, bytes20 commitment, bytes32 digest, bytes calldata sig, uint256 idx, uint256 leaf)
        private
        pure
        returns (bool)
    {
        uint256 base = CAL | (idx << 136);
        uint256 bottom = base | ((leaf >> 10) << 104);
        (bool valid, bytes20 node) = LeanSphincs160.wots(p, bottom | ((leaf & 1023) << 64), digest, 32, sig[12:816]);
        if (!valid) return false;
        node = LeanSphincs160.climb(p, bottom | TREE, leaf & 1023, node, sig[816:1016]);
        uint256 top = base | (1 << 168);
        (valid, node) = LeanSphincs160.wots(p, top | ((leaf >> 10) << 64), bytes32(node), 20, sig[1016:1820]);
        if (!valid) return false;
        node = LeanSphincs160.climb(p, top | TREE, leaf >> 10, node, sig[1820:1920]);
        node = LeanSphincs160.climb(p, CAL | (2 << 168) | TREE, idx, node, sig[1920:2240]);
        return enabled(node) && master(node, bytes20(sig[2240:])) == commitment;
    }
}
