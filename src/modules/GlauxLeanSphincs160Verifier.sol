// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @title LeanSphincs160
/// @notice leanSPHINCS-160 verification as in ethereum/lean-sphincs@b8baf1b evm/sphincs.py, for a 40-byte message
/// m = m0 || m1, plus the capability-fragment class read from the hypertree index.
/// @dev ADRSc values are right-aligned 176-bit integers: layer (bits 168-175), tree (104-167), type (96-103),
/// keypair (64-95), word2 (32-63), word3 (0-31). P and tree nodes are left-aligned bytes20.
library LeanSphincs160 {
    uint256 internal constant SIG_BYTES = 6772;
    uint256 internal constant STANDARD = 10;
    uint256 internal constant AUTOMATED = 20;
    /// Heights of the two lower layers (5 + 5): an active index has profileBits + 10 bits.
    uint256 internal constant LOWER_BITS = 10;
    /// R (20 B) followed by 17 FORS openings of 11 nodes (3,740 B).
    uint256 private constant FORS_END = 3760;
    uint256 private constant TREE = 2 << 96;
    uint256 private constant FORS_TREE = 3 << 96;
    uint256 private constant FORS_ROOTS = 4 << 96;

    /// H_msg = Keccak-256(R || P || root || 0x00 0x12 "leanSPHINCS:160-v1" || m).
    function messageDigest(bytes20 p, bytes20 root, bytes20 r, bytes32 m0, bytes8 m1) internal pure returns (uint256) {
        uint256 digest;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, r)
            mstore(add(buf, 20), p)
            mstore(add(buf, 40), root)
            mstore(add(buf, 60), shl(96, 0x00126c65616e535048494e43533a3136302d7631))
            mstore(add(buf, 80), m0)
            mstore(add(buf, 112), m1)
            digest := keccak256(buf, 120)
        }
        return digest;
    }

    /// The 30-bit hypertree index: bytes 22-25 of H_msg mod 2^25 (upper layers), then byte 26 mod 2^5 (bottom leaf).
    function hypertreeIndex(uint256 d) internal pure returns (uint256) {
        return (((d >> 48) & 0x1ffffff) << 5) | ((d >> 40) & 31);
    }

    /// Class f owns the indices [f * 2^(active - prefix), (f + 1) * 2^(active - prefix)), active = profile + 10.
    /// An index at or above 2^active lies under a surrogate of the top tree: no signer can reach it.
    function classOf(uint256 index, uint256 profileBits, uint256 prefixBits)
        internal
        pure
        returns (bool inProfile, uint256 cls)
    {
        uint256 active = profileBits + LOWER_BITS;
        if (index >> active != 0) return (false, 0);
        return (true, index >> (active - prefixBits));
    }

    function verify(bytes20 p, bytes20 root, bytes32 m0, bytes8 m1, bytes calldata sig)
        internal
        pure
        returns (bool, uint256)
    {
        if (sig.length != SIG_BYTES) return (false, 0);
        bytes20 r;
        assembly ("memory-safe") { r := calldataload(sig.offset) }
        uint256 d = messageDigest(p, root, r, m0, m1);
        uint256 index = hypertreeIndex(d);
        if (!verifyDigest(p, root, index, d, sig)) return (false, 0);
        return (true, index);
    }

    /// The rest of verification once H_msg is known. The caller must check sig.length == SIG_BYTES.
    function verifyDigest(bytes20 p, bytes20 root, uint256 index, uint256 d, bytes calldata sig)
        internal
        pure
        returns (bool)
    {
        // Keep one bounded calldata slice per proof or path. The hot loops then read fixed offsets.
        bytes20 node = fors(p, index, d, sig[20:FORS_END]);
        // A WOTS+C proof consumes 4 + 40 * 20 bytes, followed by height * 20 path bytes.
        bool ok;
        uint256 table = chainTable();
        uint256 tree = index >> 5;
        (ok, node) = wotsWithTable(table, p, (tree << 104) | ((index & 31) << 64), node, 20, sig[3760:4564]);
        if (!ok) return false;
        node = climbPath(p, (tree << 104) | TREE, index & 31, node, sig[4564:4664]);

        uint256 base = (1 << 168) | ((index >> 10) << 104);
        (ok, node) = wotsWithTable(table, p, base | ((tree & 31) << 64), node, 20, sig[4664:5468]);
        if (!ok) return false;
        node = climbPath(p, base | TREE, tree & 31, node, sig[5468:5568]);

        base = (2 << 168) | ((index >> 30) << 104);
        uint256 leaf = (index >> 10) & 0xfffff;
        (ok, node) = wotsWithTable(table, p, base | (leaf << 64), node, 20, sig[5568:6372]);
        if (!ok) return false;
        return climbPath(p, base | TREE, leaf, node, sig[6372:6772]) == root;
    }

    function fors(bytes20 p, uint256 index, uint256 d, bytes calldata openings) private pure returns (bytes20 result) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let roots := add(buf, 96)
            let header := add(buf, 10)
            let left := add(buf, 42)
            let right := add(buf, 62)
            mstore(buf, p)
            let addr := or(shl(104, shr(5, index)), shl(64, and(index, 31)))
            mstore(roots, p)
            mstore(add(roots, 20), shl(80, or(addr, FORS_ROOTS)))
            mstore(add(buf, 20), shl(80, or(addr, FORS_TREE)))
            // Last ten bytes of P and ADRSc, with the low two words reserved for height and index.
            let base := mload(header)
            let at := openings.offset
            let dst := add(roots, 42)
            // Tree i uses the next 10 digest bits and a global leaf number i * 1024 + local.
            for { let tree := 0 } lt(tree, 17408) { tree := add(tree, 1024) } {
                let leaf := or(tree, shr(246, d))
                d := shl(10, d)
                mstore(header, or(base, leaf))
                mstore(left, calldataload(at))
                // Spread direction bit i to bit 16*i using sum(2^(15*i)) for i = 0..9.
                // Mask one bit per lane, then scale it to a byte offset of 0 or 20.
                let spread := mul(and(leaf, 1023), 0x8001000200040008001000200040008001)
                let offsets := mul(and(spread, 0x1000100010001000100010001000100010001), 20)
                // Duplicate the node into both slots, then replace just the sibling's 20 bytes.
                // Only [0,62) for leaves and [0,82) for parents enter Keccak. Each root store
                // overlaps the following slot by 12 bytes, outside the final 382-byte preimage.
                mstore(left, keccak256(buf, 62))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x100000000), shr(1, leaf)))
                calldatacopy(sub(right, byte(31, offsets)), add(at, 20), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x200000000), shr(2, leaf)))
                calldatacopy(sub(right, byte(29, offsets)), add(at, 40), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x300000000), shr(3, leaf)))
                calldatacopy(sub(right, byte(27, offsets)), add(at, 60), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x400000000), shr(4, leaf)))
                calldatacopy(sub(right, byte(25, offsets)), add(at, 80), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x500000000), shr(5, leaf)))
                calldatacopy(sub(right, byte(23, offsets)), add(at, 100), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x600000000), shr(6, leaf)))
                calldatacopy(sub(right, byte(21, offsets)), add(at, 120), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x700000000), shr(7, leaf)))
                calldatacopy(sub(right, byte(19, offsets)), add(at, 140), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x800000000), shr(8, leaf)))
                calldatacopy(sub(right, byte(17, offsets)), add(at, 160), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x900000000), shr(9, leaf)))
                calldatacopy(sub(right, byte(15, offsets)), add(at, 180), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0xa00000000), shr(10, leaf)))
                calldatacopy(sub(right, byte(13, offsets)), add(at, 200), 20)
                mstore(dst, keccak256(buf, 82))
                dst := add(dst, 20)
                at := add(at, 220)
            }
            result := and(keccak256(roots, 382), not(0xffffffffffffffffffffffff))
        }
    }

    /// WOTS+C: digits of Keccak-256(P || ADRS(ENCODING) || message[:len] || counter) must sum to 375, else
    /// (false, 0). `addr` carries layer, tree and keypair with type CHAIN (0).
    function wots(bytes20 p, uint256 addr, bytes32 message, uint256 len, bytes calldata proof)
        internal
        pure
        returns (bool ok, bytes20 node)
    {
        return wotsWithTable(chainTable(), p, addr, message, len, proof);
    }

    // Use the compiler's internal function pointers, never absolute bytecode offsets.
    // Allocate the table once, then reserve 96 bytes for the chain and 864 for WOTS_PK.
    // The last 32-byte store ends at PK + 854. All three layers reuse this space.
    function chainTable() private pure returns (uint256 ptr) {
        function(uint256, uint256, uint256, uint256) internal pure[16] memory table = [
            chain0,
            chain1,
            chain2,
            chain3,
            chain4,
            chain5,
            chain6,
            chain7,
            chain8,
            chain9,
            chain10,
            chain11,
            chain12,
            chain13,
            chain14,
            chain15
        ];
        assembly ("memory-safe") {
            ptr := table
            mstore(0x40, add(ptr, 1472)) // 16 * 32 + 96 + 864
        }
    }

    function wotsWithTable(uint256 table, bytes20 p, uint256 addr, bytes32 message, uint256 len, bytes calldata proof)
        private
        pure
        returns (bool ok, bytes20 node)
    {
        bytes32 digits;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, or(addr, shl(96, 7))))
            mstore(add(buf, 42), message)
            mstore(add(add(buf, 42), len), calldataload(proof.offset))
            digits := keccak256(buf, add(46, len))
            // Sum nibble pairs into bytes (max 30), then adjacent bytes into 16-bit lanes (max 60).
            // 2^16 = 1 mod 65535 and the total is at most 600, so the reduction is exact.
            let x := shr(96, digits)
            let mask := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
            x := add(and(x, mask), and(shr(4, x), mask))
            x := and(add(x, shr(8, x)), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
            ok := eq(mod(x, 65535), 375)
        }
        if (ok) node = chains(table, p, addr, digits, proof);
    }

    function chains(uint256 table, bytes20 p, uint256 addr, bytes32 digits, bytes calldata proof)
        private
        pure
        returns (bytes20 node)
    {
        uint256 buf;
        uint256 pos;
        uint256 chainIndex;
        uint256 value;
        uint256 pk;
        function(uint256, uint256, uint256, uint256) internal pure run;
        assembly ("memory-safe") {
            buf := add(table, 512)
            pk := add(buf, 96)
            pos := add(buf, 41)
            chainIndex := add(buf, 37)
            value := add(buf, 42)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, addr))
            mstore(pk, p)
            mstore(add(pk, 20), shl(80, or(addr, shl(96, 1))))
        }
        // For digit i, (digits >> (252 - 4*i - 5)) & 480 is precisely 32 * digit[i].
        // Only the 16 entries of the local table can be selected. Each runs steps digit[i]..14
        // and writes its endpoint at PK + 42 + 20*i.
        // forgefmt: disable-start
        // BEGIN generated dispatch
        unchecked {
            assembly ("memory-safe") {
                mstore8(chainIndex, 0)
                mstore(value, calldataload(add(proof.offset, 4)))
                run := mload(add(table, and(shr(247, digits), 480)))
            }
            run(buf, pos, value, pk + 42);
            assembly ("memory-safe") {
                mstore8(chainIndex, 1)
                mstore(value, calldataload(add(proof.offset, 24)))
                run := mload(add(table, and(shr(243, digits), 480)))
            }
            run(buf, pos, value, pk + 62);
            assembly ("memory-safe") {
                mstore8(chainIndex, 2)
                mstore(value, calldataload(add(proof.offset, 44)))
                run := mload(add(table, and(shr(239, digits), 480)))
            }
            run(buf, pos, value, pk + 82);
            assembly ("memory-safe") {
                mstore8(chainIndex, 3)
                mstore(value, calldataload(add(proof.offset, 64)))
                run := mload(add(table, and(shr(235, digits), 480)))
            }
            run(buf, pos, value, pk + 102);
            assembly ("memory-safe") {
                mstore8(chainIndex, 4)
                mstore(value, calldataload(add(proof.offset, 84)))
                run := mload(add(table, and(shr(231, digits), 480)))
            }
            run(buf, pos, value, pk + 122);
            assembly ("memory-safe") {
                mstore8(chainIndex, 5)
                mstore(value, calldataload(add(proof.offset, 104)))
                run := mload(add(table, and(shr(227, digits), 480)))
            }
            run(buf, pos, value, pk + 142);
            assembly ("memory-safe") {
                mstore8(chainIndex, 6)
                mstore(value, calldataload(add(proof.offset, 124)))
                run := mload(add(table, and(shr(223, digits), 480)))
            }
            run(buf, pos, value, pk + 162);
            assembly ("memory-safe") {
                mstore8(chainIndex, 7)
                mstore(value, calldataload(add(proof.offset, 144)))
                run := mload(add(table, and(shr(219, digits), 480)))
            }
            run(buf, pos, value, pk + 182);
            assembly ("memory-safe") {
                mstore8(chainIndex, 8)
                mstore(value, calldataload(add(proof.offset, 164)))
                run := mload(add(table, and(shr(215, digits), 480)))
            }
            run(buf, pos, value, pk + 202);
            assembly ("memory-safe") {
                mstore8(chainIndex, 9)
                mstore(value, calldataload(add(proof.offset, 184)))
                run := mload(add(table, and(shr(211, digits), 480)))
            }
            run(buf, pos, value, pk + 222);
            assembly ("memory-safe") {
                mstore8(chainIndex, 10)
                mstore(value, calldataload(add(proof.offset, 204)))
                run := mload(add(table, and(shr(207, digits), 480)))
            }
            run(buf, pos, value, pk + 242);
            assembly ("memory-safe") {
                mstore8(chainIndex, 11)
                mstore(value, calldataload(add(proof.offset, 224)))
                run := mload(add(table, and(shr(203, digits), 480)))
            }
            run(buf, pos, value, pk + 262);
            assembly ("memory-safe") {
                mstore8(chainIndex, 12)
                mstore(value, calldataload(add(proof.offset, 244)))
                run := mload(add(table, and(shr(199, digits), 480)))
            }
            run(buf, pos, value, pk + 282);
            assembly ("memory-safe") {
                mstore8(chainIndex, 13)
                mstore(value, calldataload(add(proof.offset, 264)))
                run := mload(add(table, and(shr(195, digits), 480)))
            }
            run(buf, pos, value, pk + 302);
            assembly ("memory-safe") {
                mstore8(chainIndex, 14)
                mstore(value, calldataload(add(proof.offset, 284)))
                run := mload(add(table, and(shr(191, digits), 480)))
            }
            run(buf, pos, value, pk + 322);
            assembly ("memory-safe") {
                mstore8(chainIndex, 15)
                mstore(value, calldataload(add(proof.offset, 304)))
                run := mload(add(table, and(shr(187, digits), 480)))
            }
            run(buf, pos, value, pk + 342);
            assembly ("memory-safe") {
                mstore8(chainIndex, 16)
                mstore(value, calldataload(add(proof.offset, 324)))
                run := mload(add(table, and(shr(183, digits), 480)))
            }
            run(buf, pos, value, pk + 362);
            assembly ("memory-safe") {
                mstore8(chainIndex, 17)
                mstore(value, calldataload(add(proof.offset, 344)))
                run := mload(add(table, and(shr(179, digits), 480)))
            }
            run(buf, pos, value, pk + 382);
            assembly ("memory-safe") {
                mstore8(chainIndex, 18)
                mstore(value, calldataload(add(proof.offset, 364)))
                run := mload(add(table, and(shr(175, digits), 480)))
            }
            run(buf, pos, value, pk + 402);
            assembly ("memory-safe") {
                mstore8(chainIndex, 19)
                mstore(value, calldataload(add(proof.offset, 384)))
                run := mload(add(table, and(shr(171, digits), 480)))
            }
            run(buf, pos, value, pk + 422);
            assembly ("memory-safe") {
                mstore8(chainIndex, 20)
                mstore(value, calldataload(add(proof.offset, 404)))
                run := mload(add(table, and(shr(167, digits), 480)))
            }
            run(buf, pos, value, pk + 442);
            assembly ("memory-safe") {
                mstore8(chainIndex, 21)
                mstore(value, calldataload(add(proof.offset, 424)))
                run := mload(add(table, and(shr(163, digits), 480)))
            }
            run(buf, pos, value, pk + 462);
            assembly ("memory-safe") {
                mstore8(chainIndex, 22)
                mstore(value, calldataload(add(proof.offset, 444)))
                run := mload(add(table, and(shr(159, digits), 480)))
            }
            run(buf, pos, value, pk + 482);
            assembly ("memory-safe") {
                mstore8(chainIndex, 23)
                mstore(value, calldataload(add(proof.offset, 464)))
                run := mload(add(table, and(shr(155, digits), 480)))
            }
            run(buf, pos, value, pk + 502);
            assembly ("memory-safe") {
                mstore8(chainIndex, 24)
                mstore(value, calldataload(add(proof.offset, 484)))
                run := mload(add(table, and(shr(151, digits), 480)))
            }
            run(buf, pos, value, pk + 522);
            assembly ("memory-safe") {
                mstore8(chainIndex, 25)
                mstore(value, calldataload(add(proof.offset, 504)))
                run := mload(add(table, and(shr(147, digits), 480)))
            }
            run(buf, pos, value, pk + 542);
            assembly ("memory-safe") {
                mstore8(chainIndex, 26)
                mstore(value, calldataload(add(proof.offset, 524)))
                run := mload(add(table, and(shr(143, digits), 480)))
            }
            run(buf, pos, value, pk + 562);
            assembly ("memory-safe") {
                mstore8(chainIndex, 27)
                mstore(value, calldataload(add(proof.offset, 544)))
                run := mload(add(table, and(shr(139, digits), 480)))
            }
            run(buf, pos, value, pk + 582);
            assembly ("memory-safe") {
                mstore8(chainIndex, 28)
                mstore(value, calldataload(add(proof.offset, 564)))
                run := mload(add(table, and(shr(135, digits), 480)))
            }
            run(buf, pos, value, pk + 602);
            assembly ("memory-safe") {
                mstore8(chainIndex, 29)
                mstore(value, calldataload(add(proof.offset, 584)))
                run := mload(add(table, and(shr(131, digits), 480)))
            }
            run(buf, pos, value, pk + 622);
            assembly ("memory-safe") {
                mstore8(chainIndex, 30)
                mstore(value, calldataload(add(proof.offset, 604)))
                run := mload(add(table, and(shr(127, digits), 480)))
            }
            run(buf, pos, value, pk + 642);
            assembly ("memory-safe") {
                mstore8(chainIndex, 31)
                mstore(value, calldataload(add(proof.offset, 624)))
                run := mload(add(table, and(shr(123, digits), 480)))
            }
            run(buf, pos, value, pk + 662);
            assembly ("memory-safe") {
                mstore8(chainIndex, 32)
                mstore(value, calldataload(add(proof.offset, 644)))
                run := mload(add(table, and(shr(119, digits), 480)))
            }
            run(buf, pos, value, pk + 682);
            assembly ("memory-safe") {
                mstore8(chainIndex, 33)
                mstore(value, calldataload(add(proof.offset, 664)))
                run := mload(add(table, and(shr(115, digits), 480)))
            }
            run(buf, pos, value, pk + 702);
            assembly ("memory-safe") {
                mstore8(chainIndex, 34)
                mstore(value, calldataload(add(proof.offset, 684)))
                run := mload(add(table, and(shr(111, digits), 480)))
            }
            run(buf, pos, value, pk + 722);
            assembly ("memory-safe") {
                mstore8(chainIndex, 35)
                mstore(value, calldataload(add(proof.offset, 704)))
                run := mload(add(table, and(shr(107, digits), 480)))
            }
            run(buf, pos, value, pk + 742);
            assembly ("memory-safe") {
                mstore8(chainIndex, 36)
                mstore(value, calldataload(add(proof.offset, 724)))
                run := mload(add(table, and(shr(103, digits), 480)))
            }
            run(buf, pos, value, pk + 762);
            assembly ("memory-safe") {
                mstore8(chainIndex, 37)
                mstore(value, calldataload(add(proof.offset, 744)))
                run := mload(add(table, and(shr(99, digits), 480)))
            }
            run(buf, pos, value, pk + 782);
            assembly ("memory-safe") {
                mstore8(chainIndex, 38)
                mstore(value, calldataload(add(proof.offset, 764)))
                run := mload(add(table, and(shr(95, digits), 480)))
            }
            run(buf, pos, value, pk + 802);
            assembly ("memory-safe") {
                mstore8(chainIndex, 39)
                mstore(value, calldataload(add(proof.offset, 784)))
                run := mload(add(table, and(shr(91, digits), 480)))
            }
            run(buf, pos, value, pk + 822);
        }
        // END generated dispatch
        // forgefmt: disable-end
        assembly ("memory-safe") {
            node := and(keccak256(pk, 842), not(0xffffffffffffffffffffffff))
        }
    }

    // Hash only the high 20 bytes at value. The next endpoint overwrites the low 12 bytes
    // of each PK store and the trailing 12 bytes of the last store lie outside PK[0:842].
    // forgefmt: disable-start
    // BEGIN generated chains
    function chain0(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 0) mstore(value, keccak256(buf, 62))
            mstore8(pos, 1) mstore(value, keccak256(buf, 62))
            mstore8(pos, 2) mstore(value, keccak256(buf, 62))
            mstore8(pos, 3) mstore(value, keccak256(buf, 62))
            mstore8(pos, 4) mstore(value, keccak256(buf, 62))
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain1(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 1) mstore(value, keccak256(buf, 62))
            mstore8(pos, 2) mstore(value, keccak256(buf, 62))
            mstore8(pos, 3) mstore(value, keccak256(buf, 62))
            mstore8(pos, 4) mstore(value, keccak256(buf, 62))
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain2(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 2) mstore(value, keccak256(buf, 62))
            mstore8(pos, 3) mstore(value, keccak256(buf, 62))
            mstore8(pos, 4) mstore(value, keccak256(buf, 62))
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain3(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 3) mstore(value, keccak256(buf, 62))
            mstore8(pos, 4) mstore(value, keccak256(buf, 62))
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain4(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 4) mstore(value, keccak256(buf, 62))
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain5(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 5) mstore(value, keccak256(buf, 62))
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain6(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 6) mstore(value, keccak256(buf, 62))
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain7(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 7) mstore(value, keccak256(buf, 62))
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain8(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 8) mstore(value, keccak256(buf, 62))
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain9(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 9) mstore(value, keccak256(buf, 62))
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain10(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 10) mstore(value, keccak256(buf, 62))
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain11(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 11) mstore(value, keccak256(buf, 62))
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain12(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 12) mstore(value, keccak256(buf, 62))
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain13(uint256 buf, uint256 pos, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 13) mstore(value, keccak256(buf, 62))
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain14(uint256 buf, uint256 pos, uint256, uint256 dst) private pure {
        assembly ("memory-safe") {
            mstore8(pos, 14) mstore(dst, keccak256(buf, 62))
        }
    }

    function chain15(uint256, uint256, uint256 value, uint256 dst) private pure {
        assembly ("memory-safe") { mstore(dst, mload(value)) }
    }

    // END generated chains
    // forgefmt: disable-end

    // The three hypertree paths have exactly 5, 5 and 20 levels.
    function climbPath(bytes20 p, uint256 addr, uint256 index, bytes20 node, bytes calldata path)
        private
        pure
        returns (bytes20)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let header := add(buf, 10)
            let left := add(buf, 42)
            let right := add(buf, 62)
            mstore(buf, p)
            mstore(add(buf, 20), shl(80, addr))
            let base := mload(header)
            let end := add(path.offset, path.length)
            mstore(left, node)
            for { let at := path.offset } lt(at, end) { at := add(at, 100) } {
                // Same bit spread as FORS, here for five levels at a time.
                let offsets := mul(and(mul(and(index, 31), 0x1000200040008001), 0x10001000100010001), 20)
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x100000000), shr(1, index)))
                calldatacopy(sub(right, byte(31, offsets)), at, 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x200000000), shr(2, index)))
                calldatacopy(sub(right, byte(29, offsets)), add(at, 20), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x300000000), shr(3, index)))
                calldatacopy(sub(right, byte(27, offsets)), add(at, 40), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x400000000), shr(4, index)))
                calldatacopy(sub(right, byte(25, offsets)), add(at, 60), 20)
                mstore(left, keccak256(buf, 82))
                mstore(right, mload(left))
                mstore(header, or(add(base, 0x500000000), shr(5, index)))
                calldatacopy(sub(right, byte(23, offsets)), add(at, 80), 20)
                mstore(left, keccak256(buf, 82))
                index := shr(5, index)
                base := add(base, shl(32, 5))
            }
            node := and(mload(left), not(0xffffffffffffffffffffffff))
        }
        return node;
    }

    /// Climb a Merkle path. `addr` includes the node type and, for FORS, the keypair.
    function climb(bytes20 p, uint256 addr, uint256 index, bytes20 node, bytes calldata path)
        internal
        pure
        returns (bytes20)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, p)
            let z := 1
            for { let i := 0 } lt(i, path.length) { i := add(i, 20) } {
                let sibling := calldataload(add(path.offset, i))
                let right := and(index, 1)
                index := shr(1, index)
                mstore(add(buf, 20), shl(80, or(addr, or(shl(32, z), index))))
                switch right
                case 0 {
                    mstore(add(buf, 42), node)
                    mstore(add(buf, 62), sibling)
                }
                default {
                    mstore(add(buf, 42), sibling)
                    mstore(add(buf, 62), node)
                }
                node := and(keccak256(buf, 82), not(0xffffffffffffffffffffffff))
                z := add(z, 1)
            }
        }
        return node;
    }
}

/// @title GlauxLeanSphincs160Verifier
/// @notice Experimental, opt-in stateless leanSPHINCS-160 verifier with capability-fragment class extraction. It holds no keys,
/// no storage and no enrollment: the class of a signature is a function of (pk, m, sig) alone.
contract GlauxLeanSphincs160Verifier {
    uint256 public constant SIG_BYTES = LeanSphincs160.SIG_BYTES;

    /// The unchanged leanSPHINCS-160 verifier: pk = P || root (40 B), m (40 B), sig (6,772 B).
    function verify(bytes calldata pk, bytes calldata m, bytes calldata sig) external pure returns (bool ok) {
        if (pk.length != 40 || m.length != 40) return false;
        (ok,) = verify_(pk, m, sig);
    }

    /// The hypertree index from one Keccak-256, without verifying anything else.
    function hypertreeIndex(bytes calldata pk, bytes calldata m, bytes calldata sig)
        external
        pure
        returns (bool ok, uint256 index)
    {
        return index_(pk, m, sig);
    }

    /// The class a signature claims, read from H_msg alone (no verification).
    function fragmentClass(
        bytes calldata pk,
        bytes calldata m,
        bytes calldata sig,
        uint256 profileBits,
        uint256 prefixBits
    ) external pure returns (bool inProfile, uint256 cls) {
        if (!layout(profileBits, prefixBits)) return (false, 0);
        (bool ok, uint256 index) = index_(pk, m, sig);
        if (!ok) return (false, 0);
        return LeanSphincs160.classOf(index, profileBits, prefixBits);
    }

    /// Full verification and the class of the signature. A valid signature always lies inside the profile.
    function verifyFragment(
        bytes calldata pk,
        bytes calldata m,
        bytes calldata sig,
        uint256 profileBits,
        uint256 prefixBits
    ) external pure returns (bool ok, uint256 cls) {
        if (!layout(profileBits, prefixBits) || pk.length != 40 || m.length != 40) {
            return (false, 0);
        }
        uint256 index;
        (ok, index) = verify_(pk, m, sig);
        if (!ok) return (false, 0);
        (ok, cls) = LeanSphincs160.classOf(index, profileBits, prefixBits);
        if (!ok) return (false, 0);
    }

    // The callers check both lengths. The 20-byte and 8-byte values use only the high
    // bytes of each load. Remaining bytes are overwritten or excluded from the hash.
    function unpack(bytes calldata pk, bytes calldata m)
        private
        pure
        returns (bytes20 p, bytes20 root, bytes32 m0, bytes8 m1)
    {
        assembly ("memory-safe") {
            p := calldataload(pk.offset)
            root := calldataload(add(pk.offset, 20))
            m0 := calldataload(m.offset)
            m1 := calldataload(add(m.offset, 32))
        }
    }

    function verify_(bytes calldata pk, bytes calldata m, bytes calldata sig) private pure returns (bool, uint256) {
        (bytes20 p, bytes20 root, bytes32 m0, bytes8 m1) = unpack(pk, m);
        return LeanSphincs160.verify(p, root, m0, m1, sig);
    }

    function layout(uint256 profileBits, uint256 prefixBits) private pure returns (bool) {
        return (profileBits == LeanSphincs160.STANDARD || profileBits == LeanSphincs160.AUTOMATED)
            && prefixBits <= profileBits;
    }

    function index_(bytes calldata pk, bytes calldata m, bytes calldata sig) private pure returns (bool, uint256) {
        if (pk.length != 40 || m.length != 40 || sig.length != LeanSphincs160.SIG_BYTES) return (false, 0);
        (bytes20 p, bytes20 root, bytes32 m0, bytes8 m1) = unpack(pk, m);
        bytes20 r;
        assembly ("memory-safe") { r := calldataload(sig.offset) }
        uint256 d = LeanSphincs160.messageDigest(p, root, r, m0, m1);
        return (true, LeanSphincs160.hypertreeIndex(d));
    }
}
