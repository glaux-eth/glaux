// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IStarkBatchVerifier} from "./StarkBatchAggregator.sol";

/// @notice Experimental transparent FRI proximity and boundary verifier. Anyone can prove any header.
/// @dev Never use this alone for authorization. This verifier checks proximity and boundary openings.
/// A full FIPS 205 SLH-DSA (SHA-256) AIR remains future work.
///
/// The trace T agrees with the four big-endian public input limbs (reduced mod P) at 1, i, -1, -i.
/// At both points of each initial opening we check T = B + (X^4 - 1) Q, with B the cubic interpolant.
/// FRI tests proximity of Q to degree < 32. For a quotient of that degree, B + (X^4 - 1) Q has degree < 36.
/// Goldilocks prime 18446744069414584321. The coset 7 * <GENERATOR> has 256 points, blowup 8 (rate 1/8),
/// five binary folds, 8 to 128 queries with replacement and 0 to 24 Fiat-Shamir grinding bits.
///
/// Grinding. After the final constant the prover supplies a uint64 nonce whose proof-of-work hash
/// keccak256(abi.encode(POW_TAG, transcript, nonce)) has GRINDING_BITS leading zero bits. The nonce is
/// absorbed before any query index is derived. In the independent-hash model, the expected trial count
/// to find a passing nonce is approximately 2^GRINDING_BITS. The verifier computes one work hash and
/// one absorption. Zero grinding bits disable the work check and leave nonce absorption in place.
///
/// Independent queries with an assumed acceptance probability of 1/8 give an optimistic heuristic of
/// 3 bits per query. Applicability requires a proximity analysis. Crites and Stewart give counterexamples
/// to specific up-to-capacity Reed-Solomon conjectures (https://eprint.iacr.org/2025/2046).
/// Adding GRINDING_BITS to the heuristic models query-phase work. The commit-phase error requires
/// separate analysis of the protocol parameters, including the 64-bit field used for folding challenges.
contract TransparentFriBatchVerifier is IStarkBatchVerifier {
    uint256 public constant P = 0xffffffff00000001;
    uint256 public constant DOMAIN_LOG2 = 8;
    uint256 public constant NUM_ROUNDS = 5;
    uint256 public constant GENERATOR = 13797081185216407910; // 7^((P-1)/256)
    uint256 public constant COSET_OFFSET = 7;
    uint8 public constant MIN_QUERIES = 8;
    uint8 public constant MAX_QUERIES = 128;
    uint8 public constant MAX_GRINDING_BITS = 24;
    uint8 public immutable NUM_QUERIES;
    uint8 public immutable GRINDING_BITS;

    bytes32 private constant PROTOCOL_TAG = keccak256("glaux.fri.boundary.v1");
    bytes32 private constant POW_TAG = keccak256("glaux.fri.pow.v1");
    uint256 private constant I = 1 << 48; // GENERATOR^64
    uint256 private constant INV_TWO = (P + 1) / 2;
    uint256 private constant INV_FOUR = (3 * P + 1) / 4;
    uint256 private constant INV_OFFSET = 2635249152773512046;
    // Five roots and the final constant, then the proof-of-work nonce.
    uint256 private constant POW_OFFSET = NUM_ROUNDS * 32 + 8;
    uint256 private constant HEADER = POW_OFFSET + 8;
    // Five Q pairs, one T pair and 7 + 6 + 5 + 4 + 3 sibling hashes.
    uint256 private constant OPENING = 6 * 16 + 25 * 32;

    struct Statement {
        bytes32[5] roots;
        uint256[5] alpha;
        uint256[4] boundary;
        uint256 finalConstant;
    }

    error InvalidQueryCount();
    error InvalidGrindingBits();

    constructor(uint8 numQueries, uint8 grindingBits) {
        if (numQueries < MIN_QUERIES || numQueries > MAX_QUERIES) revert InvalidQueryCount();
        if (grindingBits > MAX_GRINDING_BITS) revert InvalidGrindingBits();
        NUM_QUERIES = numQueries;
        GRINDING_BITS = grindingBits;
    }

    /// @dev Packed big-endian proof of exactly 176 + 896 * NUM_QUERIES bytes:
    ///   [0, 160)    five bytes32 layer roots;
    ///   [160, 168)  uint64 final constant, canonical (< P);
    ///   [168, 176)  uint64 proof-of-work nonce, any value (it is not a field element);
    ///   [176, ...)  one 896-byte opening per query.
    /// Each round opens Q(x), Q(-x) as uint64s in lower-index-first order, plus T(x), T(-x)
    /// in round zero, followed by the bottom-up path for that pair. Queries sample with replacement.
    /// Returns false for a malformed proof, insufficient nonce work, or a field or Merkle mismatch.
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view override returns (bool) {
        if (proof.length != HEADER + OPENING * NUM_QUERIES) return false;
        Statement memory s;
        s.finalConstant = uint64(bytes8(proof[NUM_ROUNDS * 32:POW_OFFSET]));
        if (s.finalConstant >= P) return false;
        s.boundary = _interpolate(uint256(publicInputsHash));
        bytes32 state =
            keccak256(abi.encodePacked(PROTOCOL_TAG, address(this), publicInputsHash, NUM_QUERIES, GRINDING_BITS));
        for (uint256 r; r < NUM_ROUNDS; ++r) {
            s.roots[r] = bytes32(proof[32 * r:32 * r + 32]);
            state = keccak256(abi.encodePacked(hex"02", state, s.roots[r]));
            s.alpha[r] = uint256(state) % P;
        }
        state = keccak256(abi.encodePacked(hex"03", state, uint64(s.finalConstant)));
        {
            uint64 powNonce = uint64(bytes8(proof[POW_OFFSET:HEADER]));
            bytes32 powHash = keccak256(abi.encode(POW_TAG, state, powNonce));
            if (GRINDING_BITS != 0 && uint256(powHash) >> (256 - uint256(GRINDING_BITS)) != 0) return false;
            // Bind the query seed to the selected nonce before sampling.
            state = keccak256(abi.encodePacked(hex"05", state, powNonce));
        }
        for (uint256 j; j < NUM_QUERIES; ++j) {
            uint256 q = uint256(keccak256(abi.encodePacked(hex"04", state, uint8(j)))) & 127;
            if (!_query(s, proof[HEADER + j * OPENING:], q)) return false;
        }
        return true;
    }

    function _query(Statement memory s, bytes calldata data, uint256 q) private pure returns (bool) {
        uint256 inverse = mulmod(INV_OFFSET, _power(256 - q), P);
        uint256 expected;
        for (uint256 r; r < NUM_ROUNDS; ++r) {
            uint256 a = uint64(bytes8(data[:8]));
            uint256 b = uint64(bytes8(data[8:16]));
            if (a >= P || b >= P) return false;

            {
                uint256 depth = DOMAIN_LOG2 - 1 - r;
                uint256 half = 1 << depth;
                uint256 width = r == 0 ? 32 : 16;
                if (r == 0) {
                    uint256 x = mulmod(COSET_OFFSET, _power(q), P);
                    if (!_boundary(s.boundary, data, x, a, b)) return false;
                } else {
                    // x is the square of the previous point. It may now be in the upper half.
                    if (q >= half) (a, b) = (b, a);
                    if (a != expected) return false;
                }
                q &= half - 1;
                if (_root(data, width, depth, q) != s.roots[r]) return false;
                data = data[width + 32 * depth:];
            }
            expected = _fold(a, b, inverse, s.alpha[r]);
            inverse = mulmod(inverse, inverse, P);
        }
        return expected == s.finalConstant;
    }

    function _root(bytes calldata data, uint256 width, uint256 depth, uint256 index)
        private
        pure
        returns (bytes32 node)
    {
        node = keccak256(abi.encodePacked(hex"00", data[:width]));
        for (uint256 level; level < depth; ++level) {
            bytes32 sibling = bytes32(data[width:width + 32]);
            node = index & 1 == 0
                ? keccak256(abi.encodePacked(hex"01", node, sibling))
                : keccak256(abi.encodePacked(hex"01", sibling, node));
            index >>= 1;
            width += 32;
        }
    }

    function _fold(uint256 a, uint256 b, uint256 inverse, uint256 alpha) private pure returns (uint256) {
        uint256 odd = mulmod(addmod(a, P - b, P), inverse, P);
        return mulmod(addmod(addmod(a, b, P), mulmod(alpha, odd, P), P), INV_TWO, P);
    }

    function _power(uint256 exponent) private pure returns (uint256 result) {
        uint256 base = GENERATOR;
        result = 1;
        while (exponent != 0) {
            if (exponent & 1 != 0) result = mulmod(result, base, P);
            base = mulmod(base, base, P);
            exponent >>= 1;
        }
    }

    // Four-point inverse NTT, with i^2 = -1.
    function _interpolate(uint256 h) private pure returns (uint256[4] memory c) {
        uint256 a = uint64(h >> 192) % P;
        uint256 b = uint64(h >> 128) % P;
        uint256 d = uint64(h >> 64) % P;
        uint256 e = uint64(h) % P;
        uint256 odd = mulmod(I, b + P - e, P);
        c[0] = mulmod(a + b + d + e, INV_FOUR, P);
        c[1] = mulmod(a + 2 * P - d - odd, INV_FOUR, P);
        c[2] = mulmod(a + d + 2 * P - b - e, INV_FOUR, P);
        c[3] = mulmod(a + P - d + odd, INV_FOUR, P);
    }

    function _boundary(uint256[4] memory c, bytes calldata data, uint256 x, uint256 a, uint256 b)
        private
        pure
        returns (bool)
    {
        uint256 xx = mulmod(x, x, P);
        uint256 z = addmod(mulmod(xx, xx, P), P - 1, P);
        uint256 even = addmod(c[0], mulmod(c[2], xx, P), P);
        uint256 odd = mulmod(x, addmod(c[1], mulmod(c[3], xx, P), P), P);
        // Equality to canonical residues also rejects either out-of-field trace value.
        return uint64(bytes8(data[16:24])) == addmod(even + odd, mulmod(z, a, P), P)
            && uint64(bytes8(data[24:32])) == addmod(even + P - odd, mulmod(z, b, P), P);
    }
}
