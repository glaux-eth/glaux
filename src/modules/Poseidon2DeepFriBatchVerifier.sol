// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IStarkBatchVerifier} from "./StarkBatchAggregator.sol";

/// @notice Experimental, non-zero-knowledge Poseidon2 preimage STARK verifier.
/// @dev Openings can reveal the witness. This does not verify SLH-DSA signatures.
/// Never use this proof alone for authorization. See docs/poseidon2-deep-fri.md.
/// Arithmetic words encode re + im*u as re | (im << 64), with u^2 = 7.
/// Wire elements instead put the real limb first, both limbs big-endian.
contract Poseidon2DeepFriBatchVerifier is IStarkBatchVerifier {
    uint256 public constant P = 0xffffffff00000001;
    uint256 private constant G = 13797081185216407910;
    uint256 private constant OMEGA = 70368744161280; // G^8
    uint256 private constant INV_OFFSET = 2635249152773512046;
    uint256 private constant INV_TWO = 9223372034707292161;
    uint256 private constant HEADER = 584;

    // Plonky3 width-8 Goldilocks constants (MIT OR Apache-2.0), interpolated by
    // scripts/stark/poseidon2_goldilocks.py. Eight full lanes then one partial lane.
    bytes private constant TABLE = hex"6359e48f4269bec08405c91272d3d3226ec41e650eea43eb58b995b4f3e9931c"
        hex"20ec0d3cfaf45ca41ac1d96fd59326f0f7771c06f9e11c1f4adfd1638eeea8d6"
        hex"364154e9f594a96dfc44d9e2edb3169d7468f980f051c9b7fa7b1751b7b83d23"
        hex"8ed66e8da9ac5912ba483d2a69e2e2b0a7966fe1a30c4dbe12559bbf17a9b51a"
        hex"dae17c5cc5baf1303ab30afce9605f8fd5d78f67392c20966d6281d2e31f3193"
        hex"635607bb06143d6cb3440580cee3f63b05a572e3738aa8f8e583e87e72dd5697"
        hex"f06174b5534ee7918066f32d5f7a37bbba076cbdb4d2885e0a7402bba92b77d2"
        hex"37895fce1caf94d8deaf2ba8ca98c773b35d77c1ab428c4d222828c168498fbd"
        hex"37d71277b6512b22023aef58c5a39f52c855ca86fadc9c1d95116c558d257ae6"
        hex"6e9f62a1d3e185c3a2fed6144d20ed2cca40a86253eb8f805f0adc2fd61dffd2"
        hex"f1746e1c97ae88a64d7710bdac10383ebbc2ae6bcb1e6cc004a7d275606b9955"
        hex"776f20da9b0c373581f402dc23a425b16103e08e06d56131e9502c8c442fef57"
        hex"6564bde75309c246aaed06f7c7bcd8051a4256fe90acaa7b8ba6e61fe2963386"
        hex"c93a7309e546ac7db7a069c1b145ae8048b49528e8c3b69bc23aeb21a0032c39"
        hex"0c572d0abea5b6c4a4046166649403e4b291df030c75aad7b9e23826a78e9dc3"
        hex"2b7f0397eb9cd09c87a91a9cb1c97cd4f67ac9442f8e8659b78d958fa31bf191"
        hex"06a0c20d59350e3b9298532a4519af5ca11cead42edbc320bd035ae776b53faf"
        hex"1ce236abf3976876287a8f0cae5bca3f3ee8852abd963ff265fdaf8290a7c6c4"
        hex"870ac7b052760af1c40509e1a1b0598097692ed16c6269eb199fcae8c64a3c82"
        hex"ad26f163f25ab0907ee3057c6a382758f8f49aaa1f23c92492b9a550f7c7db06"
        hex"354261e0967860457742a5d3cfe7209acf34edad193df2ae141be5ccec126963" hex"7ceedb9c6476f4e700b1d613b18b30ca";

    bytes32 public constant CONSTANTS_DIGEST = keccak256(TABLE);
    bytes32 public constant PROGRAM_ID = keccak256(abi.encodePacked("glaux.poseidon2.deepfri.v1", CONSTANTS_DIGEST));
    bytes32 public immutable TARGET_COMMITMENT;
    uint8 public immutable NUM_QUERIES;
    uint8 public immutable GRINDING_BITS;

    error InvalidTargetCommitment();
    error InvalidQueryCount();
    error InvalidGrindingBits();

    struct Transcript {
        bytes32[6] roots;
        uint256[32] alpha;
        uint256[23] ood;
        uint256[23] rho;
        uint256[5] beta;
        uint256 z;
        uint256 eta;
        uint256 finalValue;
        uint256 queries;
    }

    struct Openings {
        // Absolute calldata offsets, indexed by layer then pair index.
        uint256[128][6] leaf;
        bytes32[128] nodes;
        uint256 cursor;
    }

    constructor(bytes32 targetCommitment, uint8 numQueries, uint8 grindingBits) {
        for (uint256 i; i < 4; ++i) {
            if (uint64(uint256(targetCommitment) >> (64 * i)) >= P) revert InvalidTargetCommitment();
        }
        if (numQueries < 8 || numQueries > 128) revert InvalidQueryCount();
        if (grindingBits > 24) revert InvalidGrindingBits();
        TARGET_COMMITMENT = targetCommitment;
        NUM_QUERIES = numQueries;
        GRINDING_BITS = grindingBits;
    }

    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view override returns (bool) {
        if (proof.length < HEADER) return false;
        uint256 start;
        assembly ("memory-safe") {
            start := proof.offset
        }
        Transcript memory t;
        if (!_replay(t, publicInputsHash, proof, start)) return false;
        if (!_checkOod(t)) return false;

        Openings memory o;
        o.cursor = start + HEADER;
        if (!_authenticate(t, o)) return false;
        // Raw calldata reads can zero-pad or reach beyond the ABI slice. Offsets advance
        // monotonically from the header and depend only on sampled indices, so this
        // single equality excludes every such read as well as trailing proof bytes.
        if (o.cursor != start + proof.length) return false;
        if (!_deep(t, o)) return false;
        return _fri(t, o);
    }

    function _replay(Transcript memory t, bytes32 inputs, bytes calldata proof, uint256 start)
        private
        view
        returns (bool)
    {
        if (!_canonical(start + 64, 368) || !_canonical(start + 560, 16)) return false;
        bytes32 s = keccak256(
            abi.encodePacked(PROGRAM_ID, address(this), inputs, TARGET_COMMITMENT, NUM_QUERIES, GRINDING_BITS)
        );
        t.roots[0] = bytes32(proof[:32]);
        t.roots[1] = bytes32(proof[32:64]);
        s = keccak256(abi.encodePacked(hex"02", s, t.roots[0]));
        for (uint8 i; i < 32; ++i) {
            t.alpha[i] = _challenge(s, 16, i);
        }
        s = keccak256(abi.encodePacked(hex"03", s, t.roots[1]));
        t.z = _challenge(s, 17, 0);
        s = keccak256(abi.encodePacked(hex"04", s, proof[64:432]));
        for (uint8 i; i < 23; ++i) {
            t.ood[i] = _read(start + 64 + uint256(i) * 16);
            t.rho[i] = _challenge(s, 18, i);
        }
        t.eta = _challenge(s, 19, 0);
        t.beta[0] = _challenge(s, 20, 0);
        for (uint8 r = 1; r <= 4; ++r) {
            uint256 at = 432 + uint256(r - 1) * 32;
            bytes32 root = bytes32(proof[at:at + 32]);
            t.roots[r + 1] = root;
            s = keccak256(abi.encodePacked(hex"05", s, r, root));
            t.beta[r] = _challenge(s, 20, r);
        }
        t.finalValue = _read(start + 560);
        s = keccak256(abi.encodePacked(hex"06", s, proof[560:576]));
        bytes8 nonce = bytes8(proof[576:584]);
        uint256 work = uint256(keccak256(abi.encodePacked(hex"07", s, nonce)));
        if (work >> (256 - uint256(GRINDING_BITS)) != 0) return false;
        s = keccak256(abi.encodePacked(hex"08", s, nonce));
        for (uint8 j; j < NUM_QUERIES; ++j) {
            uint256 q = uint256(keccak256(abi.encodePacked(hex"09", s, j))) & 127;
            t.queries |= uint256(1) << q;
        }
        return true;
    }

    function _challenge(bytes32 s, uint8 tag, uint8 i) private pure returns (uint256) {
        uint256 re = uint256(keccak256(abi.encodePacked(tag, s, i, hex"00"))) % P;
        uint256 im = uint256(keccak256(abi.encodePacked(tag, s, i, hex"01")));
        // Only z (17) and eta (19) have odd tags. Both must lie outside the base field.
        uint256 nonzero = tag & 1;
        return re | ((nonzero + im % (P - nonzero)) << 64);
    }

    function _canonical(uint256 at, uint256 size) private pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := 1
            for { let end := add(at, size) } lt(at, end) { at := add(at, 8) } {
                ok := and(ok, lt(shr(192, calldataload(at)), P))
            }
        }
    }

    function _read(uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            let w := calldataload(at)
            v := or(shr(192, w), shl(64, and(shr(128, w), 0xffffffffffffffff)))
        }
    }

    function _add(uint256 a, uint256 b) private pure returns (uint256 c) {
        assembly ("memory-safe") {
            let mask := 0xffffffffffffffff
            c := or(mod(add(and(a, mask), and(b, mask)), P), shl(64, mod(add(shr(64, a), shr(64, b)), P)))
        }
    }

    function _sub(uint256 a, uint256 b) private pure returns (uint256 c) {
        assembly ("memory-safe") {
            let mask := 0xffffffffffffffff
            let re := mod(sub(add(P, and(a, mask)), and(b, mask)), P)
            c := or(re, shl(64, mod(sub(add(P, shr(64, a)), shr(64, b)), P)))
        }
    }

    // Both unreduced coordinates are below 8*P^2 < 2^131.
    function _mul(uint256 a, uint256 b) private pure returns (uint256 c) {
        assembly ("memory-safe") {
            let ar := and(a, 0xffffffffffffffff)
            let ai := shr(64, a)
            let br := and(b, 0xffffffffffffffff)
            let bi := shr(64, b)
            let re := mod(add(mul(ar, br), mul(7, mul(ai, bi))), P)
            let im := mod(add(mul(ar, bi), mul(ai, br)), P)
            c := or(re, shl(64, im))
        }
    }

    function _sbox(uint256 v) private pure returns (uint256) {
        uint256 square = _mul(v, v);
        return _mul(_mul(square, square), _mul(square, v));
    }

    // Ascending monomials, eight 8-byte coefficients per full lane and 22 for the partial lane.
    function _horner(bytes memory table, uint256 start, uint256 end, uint256 z) private pure returns (uint256 value) {
        unchecked {
            // The low limb of mload(table + end) ends at byte end of the data.
            assembly ("memory-safe") {
                value := and(mload(add(table, end)), 0xffffffffffffffff)
            }
            end -= 8;
            while (end > start) {
                uint256 c;
                assembly ("memory-safe") {
                    c := and(mload(add(table, end)), 0xffffffffffffffff)
                }
                value = _add(_mul(value, z), c);
                end -= 8;
            }
        }
    }

    function _external(uint256[8] memory row) private pure returns (uint256[8] memory out) {
        for (uint256 base; base < 8; base += 4) {
            uint256 sum;
            for (uint256 i; i < 4; ++i) {
                sum = _add(sum, row[base + i]);
            }
            for (uint256 i; i < 4; ++i) {
                uint256 next = row[base + ((i + 1) & 3)];
                out[base + i] = _add(sum, _add(row[base + i], _add(next, next)));
            }
        }
        for (uint256 i; i < 4; ++i) {
            uint256 sum = _add(out[i], out[i + 4]);
            out[i] = _add(out[i], sum);
            out[i + 4] = _add(out[i + 4], sum);
        }
    }

    function _internal(uint256[8] memory row) private pure returns (uint256[8] memory out) {
        uint256[8] memory diag = [P - 2, 1, 2, INV_TWO, 3, P - INV_TWO, P - 3, P - 4];
        uint256 sum;
        for (uint256 i; i < 8; ++i) {
            sum = _add(sum, row[i]);
        }
        for (uint256 i; i < 8; ++i) {
            out[i] = _add(sum, _mul(diag[i], row[i]));
        }
    }

    function _transition(Transcript memory t, uint256 first, uint256[8] memory expected)
        private
        pure
        returns (uint256 mix)
    {
        for (uint256 i; i < 8; ++i) {
            mix = _add(mix, _mul(t.alpha[first + i], _sub(t.ood[8 + i], expected[i])));
        }
    }

    // Residuals grouped by their common denominator, in row 0, full, partial, row 31 order.
    function _residuals(Transcript memory t) private view returns (uint256[4] memory m) {
        bytes memory table = TABLE;
        uint256[8] memory row;
        uint256[8] memory full;
        for (uint256 i; i < 8; ++i) {
            row[i] = t.ood[i];
            full[i] = _sbox(_add(row[i], _horner(table, i * 64, (i + 1) * 64, t.z)));
        }
        m[0] = _transition(t, 4, _external(row));
        m[1] = _transition(t, 12, _external(full));
        for (uint256 i; i < 4; ++i) {
            m[0] = _add(m[0], _mul(t.alpha[i], row[i + 4]));
            uint256 target = uint64(uint256(TARGET_COMMITMENT) >> (192 - i * 64));
            m[3] = _add(m[3], _mul(t.alpha[28 + i], _sub(row[i], target)));
        }
        row[0] = _sbox(_add(row[0], _horner(table, 512, 688, t.z)));
        m[2] = _transition(t, 20, _internal(row));
    }

    function _checkOod(Transcript memory t) private view returns (bool) {
        uint256 z = t.z;
        uint256 d0 = _sub(z, 1);
        uint256 dF = 1;
        uint256 dP = 1;
        uint256 point = OMEGA;
        for (uint256 i = 1; i < 31; ++i) {
            if (i <= 4 || i >= 27) dF = _mul(dF, _sub(z, point));
            else dP = _mul(dP, _sub(z, point));
            point = mulmod(point, OMEGA, P);
        }
        uint256 d31 = _sub(z, point);
        uint256[4] memory m = _residuals(t);
        uint256 boundary = _add(_mul(m[0], d31), _mul(m[3], d0));
        uint256 rounds = _add(_mul(m[1], dP), _mul(m[2], dF));
        uint256 rhs = _add(_mul(boundary, _mul(dF, dP)), _mul(rounds, _mul(d0, d31)));
        return _mul(_mul(_mul(d0, d31), _mul(dF, dP)), _quotient(t)) == rhs;
    }

    function _quotient(Transcript memory t) private pure returns (uint256 q) {
        uint256 z32 = t.z;
        for (uint256 i; i < 5; ++i) {
            z32 = _mul(z32, z32);
        }
        q = t.ood[22];
        for (uint256 i = 22; i > 16; --i) {
            q = _add(_mul(q, z32), t.ood[i - 1]);
        }
    }

    // Merge the upper half of the bitmap onto the lower half for the next pair domain.
    function _project(uint256 bits, uint256 half) private pure returns (uint256) {
        return (bits | (bits >> half)) & ((uint256(1) << half) - 1);
    }

    function _authenticate(Transcript memory t, Openings memory o) private pure returns (bool) {
        uint256 bits = t.queries;
        for (uint256 layer; layer < 6; ++layer) {
            uint256 depth = layer < 2 ? 7 : 8 - layer;
            if (layer >= 2) bits = _project(bits, uint256(1) << depth);
            uint256 size = layer == 0 ? 128 : layer == 1 ? 224 : 32;
            if (!_leaves(o, layer, bits, size)) return false;
            uint256 active = bits;
            for (uint256 i; i < depth; ++i) {
                active = _parents(o, layer, active);
            }
            if (o.nodes[0] != t.roots[layer]) return false;
        }
        return true;
    }

    function _leaves(Openings memory o, uint256 layer, uint256 bits, uint256 size) private pure returns (bool) {
        uint256 start = o.cursor;
        uint256 at = start;
        unchecked {
            for (uint256 i; bits != 0; ++i) {
                if (bits & 1 != 0) {
                    o.leaf[layer][i] = at;
                    bytes32 node;
                    assembly ("memory-safe") {
                        let p := mload(0x40)
                        mstore(p, shl(240, layer))
                        calldatacopy(add(p, 2), at, size)
                        node := keccak256(p, add(2, size))
                    }
                    o.nodes[i] = node;
                    at += size;
                }
                bits >>= 1;
            }
        }
        o.cursor = at;
        return _canonical(start, at - start);
    }

    // Consume two occupancy bits per parent, left first. Writing parents in ascending
    // order only overwrites children already consumed. Inactive slots are never read.
    function _parents(Openings memory o, uint256 layer, uint256 bits) private pure returns (uint256 parents) {
        unchecked {
            for (uint256 i; bits != 0; ++i) {
                uint256 pair = bits & 3;
                bits >>= 2;
                if (pair == 0) continue;
                bytes32 sibling;
                if (pair != 3) {
                    uint256 at = o.cursor;
                    assembly ("memory-safe") {
                        sibling := calldataload(at)
                    }
                    o.cursor = at + 32;
                }
                bytes32 left = pair == 2 ? sibling : o.nodes[2 * i];
                bytes32 right = pair == 1 ? sibling : o.nodes[2 * i + 1];
                bytes32 node;
                assembly ("memory-safe") {
                    let p := mload(0x40)
                    mstore(p, shl(240, or(0x100, layer)))
                    mstore(add(p, 2), left)
                    mstore(add(p, 34), right)
                    node := keccak256(p, 66)
                }
                o.nodes[i] = node;
                parents |= uint256(1) << i;
            }
        }
    }

    function _power(uint256 x, uint256 n) private pure returns (uint256 result) {
        result = 1;
        while (n != 0) {
            if (n & 1 != 0) result = mulmod(result, x, P);
            x = mulmod(x, x, P);
            n >>= 1;
        }
    }

    function _fraction(Transcript memory t, uint256 x, uint256 row, uint256 chunks)
        private
        pure
        returns (uint256 numerator, uint256 denominator)
    {
        uint256 total;
        uint256 shifted;
        unchecked {
            for (uint256 i; i < 8; ++i) {
                uint256 v;
                assembly ("memory-safe") {
                    v := shr(192, calldataload(add(row, mul(i, 8))))
                }
                total = _add(total, _mul(t.rho[i], _sub(v, t.ood[i])));
                shifted = _add(shifted, _mul(t.rho[i + 8], _sub(v, t.ood[i + 8])));
            }
            for (uint256 i; i < 7; ++i) {
                uint256 v = _read(chunks + i * 16);
                total = _add(total, _mul(t.rho[i + 16], _sub(v, t.ood[i + 16])));
            }
        }
        uint256 a = _sub(x, t.z);
        uint256 b = _sub(x, _mul(t.z, OMEGA));
        numerator = _mul(_add(1, _mul(t.eta, x)), _add(_mul(b, total), _mul(a, shifted)));
        denominator = _mul(a, b);
    }

    function _next(Openings memory o, uint256 r, uint256 q) private pure returns (uint256) {
        uint256 half = 64 >> r;
        return _read(o.leaf[r + 2][q & (half - 1)] + (q >= half ? 16 : 0));
    }

    function _deep(Transcript memory t, Openings memory o) private pure returns (bool) {
        uint256 bits = t.queries;
        for (uint256 q; bits != 0; ++q) {
            if (bits & 1 != 0) {
                if (!_deepPair(t, o, q)) return false;
            }
            bits >>= 1;
        }
        return true;
    }

    function _deepPair(Transcript memory t, Openings memory o, uint256 q) private pure returns (bool) {
        uint256 x = mulmod(7, _power(G, q), P);
        uint256 row = o.leaf[0][q];
        uint256 chunks = o.leaf[1][q];
        (uint256 a, uint256 b) = _fraction(t, x, row, chunks);
        (uint256 c, uint256 d) = _fraction(t, P - x, row + 64, chunks + 112);
        return _crossMultiply(x, t.beta[0], _next(o, 0, q), a, b, c, d);
    }

    function _crossMultiply(uint256 x, uint256 beta, uint256 next, uint256 a, uint256 b, uint256 c, uint256 d)
        private
        pure
        returns (bool)
    {
        uint256 lhs = _mul(_mul(next, _add(x, x)), _mul(b, d));
        uint256 plus = _mul(_add(x, beta), _mul(a, d));
        uint256 minus = _mul(_sub(x, beta), _mul(c, b));
        return lhs == _add(plus, minus);
    }

    function _fold(uint256 at, uint256 beta, uint256 invX) private pure returns (uint256) {
        uint256 a = _read(at);
        uint256 b = _read(at + 16);
        return _mul(_add(_add(a, b), _mul(_mul(beta, _sub(a, b)), invX)), INV_TWO);
    }

    function _fri(Transcript memory t, Openings memory o) private pure returns (bool) {
        uint256 bits = t.queries;
        for (uint256 r = 1; r <= 4; ++r) {
            bits = _project(bits, 128 >> r);
            uint256 active = bits;
            for (uint256 q; active != 0; ++q) {
                if (active & 1 != 0) {
                    uint256 invX = _power(mulmod(INV_OFFSET, _power(G, 256 - q), P), uint256(1) << r);
                    uint256 next = r == 4 ? t.finalValue : _next(o, r, q);
                    if (_fold(o.leaf[r + 1][q], t.beta[r], invX) != next) return false;
                }
                active >>= 1;
            }
        }
        return true;
    }
}
