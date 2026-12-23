// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {LeanSphincs160} from "../../src/modules/GlauxLeanSphincs160Verifier.sol";

/// @title LeanSphincs160Signer
/// @notice Test-only leanSPHINCS-160 signer for the STANDARD profile with four classes. It lets Forge sign a userOpHash
/// that depends on deployment addresses. Never use it with a real key: seeds are public and execution is traced.
/// @dev Hashes and addresses follow the verifier. Secrets come from Keccak-256 instead of upstream's SHAKE256, which
/// no verifier can observe. Hypertree and FORS trees are heaps: node 1 is the root, node i has children 2i and 2i + 1.
library LeanSphincs160Signer {
    uint256 private constant SIG_BYTES = 6772;
    uint256 private constant CLASS_INDEX_BITS = 18; // 20 active index bits less 2 prefix bits
    uint256 private constant TOP_LAYER = 2 << 168;
    uint256 private constant TREE = 2 << 96;
    uint256 private constant FORS_TREE = 3 << 96;
    uint256 private constant FORS_ROOTS = 4 << 96;
    uint256 private constant FORS_PRF = 6 << 96;

    struct Key {
        bytes20 p;
        bytes20 root;
        bytes32 seed;
        bytes32[2048] top; // the kept top tree: 1,024 leaves, 256 per class
    }

    struct Work {
        bytes20 p;
        bytes32 seed; // seed of the signing class
        uint256 digest;
        uint256 index;
        uint256 cursor; // memory address of the next signature byte; writes only move forward
        bytes32 node; // the value the next layer signs
    }

    /// The optional second subtree supplies a valid AUTOMATED signature outside STANDARD.
    function generate(Key storage k, bytes32 seed, bool secondSubtree) internal {
        uint256 first = secondSubtree ? 1024 : 0;
        bytes20 p = bytes20(keccak256(abi.encode("P", seed)));
        bytes32[] memory nodes = new bytes32[](2048);
        for (uint256 j; j < 1024; ++j) {
            nodes[1024 + j] = wotsPk(p, classSeed(seed, (first + j) >> 8), TOP_LAYER | ((first + j) << 64));
        }
        buildTree(p, TOP_LAYER | TREE, first, nodes);
        for (uint256 i = 1; i < 2048; ++i) {
            k.top[i] = nodes[i];
        }
        // The ten levels above the kept tree have surrogate siblings.
        bytes32 root = nodes[1];
        for (uint256 z = 10; z < 20; ++z) {
            bytes32 sibling = surrogate(seed, z);
            uint256 addr = TOP_LAYER | TREE | ((z + 1) << 32);
            root = secondSubtree && z == 10 ? parent(p, addr, sibling, root) : parent(p, addr, root, sibling);
        }
        k.p = p;
        k.seed = seed;
        k.root = bytes20(root);
    }

    function sign(Key storage k, uint256 cls, bytes32 m0, bytes8 m1) internal view returns (bytes memory sig) {
        Work memory w;
        w.p = k.p;
        w.seed = classSeed(k.seed, cls);
        sig = new bytes(SIG_BYTES);
        uint256 start;
        assembly ("memory-safe") {
            start := add(sig, 32)
        }
        w.cursor = start;
        grind(w, k.root, cls, m0, m1);
        forsSign(w);
        lowerLayer(w, 0, w.index >> 5, w.index & 31);
        lowerLayer(w, 1, w.index >> 10, (w.index >> 5) & 31);
        topLayer(k, w);
        require(w.cursor == start + SIG_BYTES, "signer layout");
    }

    /// The first randomizer whose index lies in the class. Expected 2^12 attempts.
    function grind(Work memory w, bytes20 root, uint256 cls, bytes32 m0, bytes8 m1) private pure {
        uint160 r = uint160(uint256(keccak256(abi.encode(w.seed, m0, m1))));
        while (true) {
            uint256 d = LeanSphincs160.messageDigest(w.p, root, bytes20(r), m0, m1);
            uint256 index = LeanSphincs160.hypertreeIndex(d);
            if (index >> CLASS_INDEX_BITS == cls) {
                w.digest = d;
                w.index = index;
                put(w, bytes32(bytes20(r)));
                return;
            }
            unchecked {
                ++r;
            }
        }
    }

    function forsSign(Work memory w) private pure {
        uint256 addr = ((w.index >> 5) << 104) | ((w.index & 31) << 64);
        bytes32[] memory nodes = new bytes32[](2048);
        bytes memory roots = new bytes(340);
        for (uint256 c; c < 17; ++c) {
            forsTree(w, addr, c << 10, nodes);
            uint256 s = (w.digest >> (246 - 10 * c)) & 1023;
            put(w, secret(w.seed, addr | FORS_PRF | (c << 10) | s));
            putPath(w, nodes, 1024 + s);
            bytes32 root = nodes[1];
            // Ascending 32-byte stores of 20-byte values. The last one ends at the padded allocation (352 bytes).
            assembly ("memory-safe") {
                mstore(add(add(roots, 32), mul(c, 20)), root)
            }
        }
        w.node = bytes32(bytes20(keccak256(abi.encodePacked(w.p, uint176(addr | FORS_ROOTS), roots))));
    }

    function forsTree(Work memory w, uint256 addr, uint256 first, bytes32[] memory nodes) private pure {
        for (uint256 j; j < 1024; ++j) {
            bytes32 sk = secret(w.seed, addr | FORS_PRF | first | j);
            nodes[1024 + j] = leafHash(w.p, addr | FORS_TREE | first | j, sk);
        }
        buildTree(w.p, addr | FORS_TREE, first, nodes);
    }

    /// Layers 0 and 1: a 32-leaf tree of WOTS+C keys signs w.node, and its root becomes w.node.
    function lowerLayer(Work memory w, uint256 layer, uint256 tree, uint256 leaf) private pure {
        uint256 base = (layer << 168) | (tree << 104);
        bytes32[] memory nodes = new bytes32[](64);
        for (uint256 j; j < 32; ++j) {
            nodes[32 + j] = wotsPk(w.p, w.seed, base | (j << 64));
        }
        buildTree(w.p, base | TREE, 0, nodes);
        wotsSign(w, base | (leaf << 64));
        putPath(w, nodes, 32 + leaf);
        w.node = nodes[1];
    }

    function topLayer(Key storage k, Work memory w) private view {
        uint256 leaf = w.index >> 10;
        wotsSign(w, TOP_LAYER | (leaf << 64));
        for (uint256 at = 1024 + (leaf % 1024); at > 1; at >>= 1) {
            put(w, k.top[at ^ 1]);
        }
        for (uint256 z = 10; z < 20; ++z) {
            put(w, surrogate(k.seed, z));
        }
    }

    function wotsSign(Work memory w, uint256 addr) private pure {
        (uint256 counter, uint256 digits) = searchCounter(w.p, addr, w.node);
        uint256 at = w.cursor;
        assembly ("memory-safe") {
            mstore(at, shl(224, counter))
        }
        w.cursor = wotsChains(w.p, w.seed, addr, digits, at + 4);
    }

    /// The first counter whose 40 digits sum to 375. Expected about 2,000 attempts.
    function searchCounter(bytes20 p, uint256 addr, bytes32 m) private pure returns (uint256 counter, uint256 digits) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, or(addr, shl(96, 7))))
            mstore(add(buf, 42), m)
            let mask := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
            for {} 1 { counter := add(counter, 1) } {
                mstore(add(buf, 62), shl(224, counter))
                digits := keccak256(buf, 66)
                let x := shr(96, digits)
                x := add(and(x, mask), and(shr(4, x), mask))
                x := and(add(x, shr(8, x)), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                if eq(mod(x, 65535), 375) { break }
            }
        }
    }

    /// Writes 40 chain values after digit[i] steps each and returns the advanced cursor.
    function wotsChains(bytes20 p, bytes32 seed, uint256 addr, uint256 digits, uint256 cursor)
        private
        pure
        returns (uint256)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            for { let i := 0 } lt(i, 40) { i := add(i, 1) } {
                mstore(0, seed)
                mstore(32, or(or(addr, shl(96, 5)), shl(32, i)))
                mstore(add(buf, 20), shl(80, or(addr, shl(32, i))))
                mstore(add(buf, 42), keccak256(0, 64))
                let steps := and(shr(sub(252, shl(2, i)), digits), 15)
                for { let j := 0 } lt(j, steps) { j := add(j, 1) } {
                    mstore8(add(buf, 41), j)
                    mstore(add(buf, 42), keccak256(buf, 62))
                }
                mstore(cursor, and(mload(add(buf, 42)), not(0xffffffffffffffffffffffff)))
                cursor := add(cursor, 20)
            }
        }
        return cursor;
    }

    function wotsPk(bytes20 p, bytes32 seed, uint256 addr) private pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let pk := add(buf, 96)
            mstore(buf, p)
            mstore(pk, p)
            mstore(add(pk, 20), shl(80, or(addr, shl(96, 1))))
            let dst := add(pk, 42)
            for { let i := 0 } lt(i, 40) { i := add(i, 1) } {
                mstore(0, seed)
                mstore(32, or(or(addr, shl(96, 5)), shl(32, i)))
                mstore(add(buf, 20), shl(80, or(addr, shl(32, i))))
                mstore(add(buf, 42), keccak256(0, 64))
                for { let j := 0 } lt(j, 15) { j := add(j, 1) } {
                    mstore8(add(buf, 41), j)
                    mstore(add(buf, 42), keccak256(buf, 62))
                }
                mstore(dst, mload(add(buf, 42)))
                dst := add(dst, 20)
            }
            node := and(keccak256(pk, 842), not(0xffffffffffffffffffffffff))
        }
    }

    /// Fills the inner nodes. `first` is the global number of leaf 0, including the chosen subtree offset.
    function buildTree(bytes20 p, uint256 addr, uint256 first, bytes32[] memory nodes) private pure {
        uint256 z = 1;
        for (uint256 width = nodes.length >> 2; width != 0; width >>= 1) {
            uint256 level = addr | (z << 32) | (first >> z);
            for (uint256 i; i < width; ++i) {
                uint256 child = 2 * (width + i);
                nodes[width + i] = parent(p, level | i, nodes[child], nodes[child + 1]);
            }
            ++z;
        }
    }

    function putPath(Work memory w, bytes32[] memory nodes, uint256 at) private pure {
        for (; at > 1; at >>= 1) {
            put(w, nodes[at ^ 1]);
        }
    }

    /// Appends the 20 high bytes of v.
    function put(Work memory w, bytes32 v) private pure {
        uint256 at = w.cursor;
        assembly ("memory-safe") {
            mstore(at, and(v, not(0xffffffffffffffffffffffff)))
        }
        w.cursor = at + 20;
    }

    function leafHash(bytes20 p, uint256 addr, bytes32 x) private pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, addr))
            mstore(add(buf, 42), x)
            node := and(keccak256(buf, 62), not(0xffffffffffffffffffffffff))
        }
    }

    function parent(bytes20 p, uint256 addr, bytes32 left, bytes32 right) private pure returns (bytes32 node) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, addr))
            mstore(add(buf, 42), left)
            mstore(add(buf, 62), right)
            node := and(keccak256(buf, 82), not(0xffffffffffffffffffffffff))
        }
    }

    function secret(bytes32 seed, uint256 addr) private pure returns (bytes32 x) {
        assembly ("memory-safe") {
            mstore(0, seed)
            mstore(32, addr)
            x := keccak256(0, 64)
        }
    }

    function classSeed(bytes32 seed, uint256 cls) private pure returns (bytes32) {
        return keccak256(abi.encode("class", seed, cls));
    }

    function surrogate(bytes32 seed, uint256 z) private pure returns (bytes32) {
        return bytes32(bytes20(keccak256(abi.encode("surrogate", seed, z))));
    }
}
