// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxState} from "../lib/GlauxState.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";

/// @notice ERC-4337 EntryPoint v0.7 signature aggregator (ERC-7766). Selector-identical to the reference interface.
interface IAggregator {
    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature) external view;
    function validateUserOpSignature(PackedUserOperation calldata userOp)
        external
        view
        returns (bytes memory sigForUserOp);
    function aggregateSignatures(PackedUserOperation[] calldata userOps)
        external
        view
        returns (bytes memory aggregatedSignature);
}

/// @notice Transparent, hash-based STARK verifier for one batch statement.
interface IStarkBatchVerifier {
    /// @param publicInputsHash keccak256(abi.encode(programId, keccak256(publicValues))). The verifier absorbs it
    /// into the Fiat-Shamir transcript before the first prover commitment.
    /// @return True only when `proof` proves the pinned program over exactly these public inputs.
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view returns (bool);
}

/// @notice Permissionless ERC-7766 aggregator over independently registered STARK batch headers
/// (docs/pq-stark-aggregator-spec.md).
/// @dev `submitBatch` verifies one proof per batch and records its Merkle root. Each user operation then proves
/// membership of its leaf. The per-operation hooks read only this contract's storage, read no timestamp and make no
/// external call: the account returns the batch expiry in its validation data and EntryPoint enforces it.
contract StarkBatchAggregator is IAggregator {
    bytes32 public constant OP_TAG = keccak256("glaux.stark.op.v1");
    bytes32 public constant HEADER_TAG = keccak256("glaux.stark.header.v1");
    /// @dev Domain of the digest each daily key signs inside the circuit. The contract never recomputes it.
    bytes32 public constant SIG_TAG = keccak256("glaux.stark.sig.v1");
    uint32 public constant HEADER_VERSION = 1;
    uint32 private constant MAX_DEPTH = 16;
    uint32 public constant MAX_BATCH_SIZE = uint32(1) << MAX_DEPTH;
    uint256 public constant MAX_BATCH_TTL = 7 days;
    /// @dev Pure SLH-DSA-SHA2-128s with an empty context.
    uint8 public constant SCHEME_ID_SLH_DSA = 1;
    /// @dev Experimental P2SPX-C-GL8-128s (glaux-eth/pq-stark-prover). 0x02 stays reserved for leanSPHINCS.
    uint8 public constant SCHEME_ID_P2SPX = 3;
    uint8 public immutable SCHEME_ID;

    /// @dev Static head of the canonical per-operation encoding: four value words and two array offsets.
    uint256 private constant HEAD = 192;

    struct OpCommitment {
        bytes32 userOpHash;
        address sender;
        uint256 nonce;
        uint8 schemeId;
        uint8 signerCount;
        bytes32 keySetHash;
    }

    struct BatchHeader {
        uint32 version;
        uint64 chainId;
        address entryPoint;
        address aggregator;
        uint64 batchSeq;
        bytes32 prevHeaderHash;
        uint32 opCount;
        bytes32 merkleBatchRoot;
        uint48 validUntil;
        bytes32 programId;
        bytes32 daCommitment;
    }

    struct BatchRecord {
        bytes32 merkleBatchRoot;
        uint32 opCount;
        uint48 validUntil;
    }

    /// @dev abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path), canonical only.
    struct PerOpSignature {
        bytes32 headerHash;
        uint32 leafIndex;
        uint8 schemeId;
        uint48 validUntil;
        bytes32[] keyIds;
        bytes32[] path;
    }

    address public immutable ENTRY_POINT;
    IStarkBatchVerifier public immutable VERIFIER;
    bytes32 public immutable VERIFIER_HASH;
    bytes32 public immutable PROGRAM_ID;
    /// @notice Bytes before the canonical per-operation signature. Use 0 for a bare signature or 60 for
    /// Glaux7579Adapter (validator[20] || namespace[32] || generation[8]). GlauxPqDailyModule uses a separate
    /// one-byte 0x01 protocol and cannot pair directly with StarkBatchAggregator.
    /// @custom:security The aggregator does not authenticate ownership of s.keyIds for userOp.sender.
    /// The account validator MUST check s.keyIds and s.schemeId against the account's enrolled PQ signer set.
    uint256 public immutable SIG_PREFIX_LENGTH;

    mapping(bytes32 headerHash => BatchRecord) public batches;

    event BatchSubmitted(bytes32 indexed headerHash, BatchHeader header);

    error InvalidConfiguration();
    error BatchAlreadySubmitted(bytes32 headerHash);
    /// @dev 1 version, 2 chainId, 3 entryPoint, 4 aggregator, 5 programId, 6 batchSeq,
    /// 8 opCount, 9 merkleBatchRoot, 10 validUntil.
    error InvalidHeader(uint8 field);
    error VerifierUnavailable();
    error InvalidBatchProof();
    /// @dev 1 short head, 2 keyIds offset, 3 keyIds length, 4 path offset, 5 path length, 6 total length,
    /// 7 dirty high bits.
    error MalformedSignature(uint8 reason);
    error HeaderHashMismatch();
    error UnknownBatch(bytes32 headerHash);
    error ValidUntilMismatch();
    error LeafIndexOutOfRange();
    error UnsupportedScheme(uint8 schemeId);
    error InvalidKeySet();
    error InvalidPathLength();
    error MerkleRootMismatch();
    error EmptyUserOps();
    error InvalidAggregatedSignature();

    /// @param verifierHash_ Runtime code hash the deployer audited. A non-delegated contract keeps its code, so the
    /// pin holds for the life of this aggregator; a replacement verifier needs a new aggregator.
    constructor(
        address entryPoint_,
        IStarkBatchVerifier verifier_,
        bytes32 verifierHash_,
        bytes32 programId_,
        uint256 sigPrefixLength_,
        uint8 schemeId_
    ) {
        if (
            entryPoint_ == address(0) || programId_ == bytes32(0)
                || !GlauxState.admissible(address(verifier_), verifierHash_)
        ) revert InvalidConfiguration();
        if (schemeId_ != SCHEME_ID_SLH_DSA && schemeId_ != SCHEME_ID_P2SPX) revert UnsupportedScheme(schemeId_);
        SCHEME_ID = schemeId_;
        ENTRY_POINT = entryPoint_;
        VERIFIER = verifier_;
        VERIFIER_HASH = verifierHash_;
        PROGRAM_ID = programId_;
        SIG_PREFIX_LENGTH = sigPrefixLength_;
    }

    /// @notice Registers each distinct header once. The proof commits to the sequence and predecessor
    /// chosen by the prover, independently of other submissions.
    function submitBatch(BatchHeader calldata header, bytes calldata proof) external returns (bytes32 headerHash) {
        _checkHeader(header);
        headerHash = hashHeader(header);
        if (batches[headerHash].opCount != 0) revert BatchAlreadySubmitted(headerHash);
        if (!GlauxState.admissible(address(VERIFIER), VERIFIER_HASH)) revert VerifierUnavailable();
        bytes memory query = abi.encodeCall(IStarkBatchVerifier.verifyProof, (publicInputsHash(header), proof));
        // Copy at most one word, even on a revert. Only an exact ABI true registers the batch.
        address verifier = address(VERIFIER);
        bool accepted;
        assembly ("memory-safe") {
            let ok := staticcall(gas(), verifier, add(query, 32), mload(query), 0, 32)
            accepted := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
        if (!accepted) revert InvalidBatchProof();

        batches[headerHash] = BatchRecord(header.merkleBatchRoot, header.opCount, header.validUntil);
        emit BatchSubmitted(headerHash, header);
    }

    /// @notice Returns the operation's signature unchanged once it verifies. Canonical decoding fixes every byte
    /// after the envelope, so the input already equals its re-encoding.
    function validateUserOpSignature(PackedUserOperation calldata userOp) external view returns (bytes memory) {
        _verifyPerOp(userOp, bytes32(0), false);
        return userOp.signature;
    }

    /// @param signature abi.encode(headerHash). Every operation must be a member of that one registered batch.
    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature) external view {
        if (userOps.length == 0) revert EmptyUserOps();
        if (signature.length != 32) revert InvalidAggregatedSignature();
        bytes32 headerHash = bytes32(signature);
        for (uint256 i; i < userOps.length; ++i) {
            _verifyPerOp(userOps[i], headerHash, true);
        }
    }

    function aggregateSignatures(PackedUserOperation[] calldata userOps) external view returns (bytes memory) {
        if (userOps.length == 0) revert EmptyUserOps();
        bytes32 headerHash = _verifyPerOp(userOps[0], bytes32(0), false).headerHash;
        for (uint256 i = 1; i < userOps.length; ++i) {
            _verifyPerOp(userOps[i], headerHash, true);
        }
        return abi.encode(headerHash);
    }

    /// @notice headerHash = keccak256(abi.encode(HEADER_TAG, header)).
    function hashHeader(BatchHeader calldata header) public pure returns (bytes32) {
        return keccak256(abi.encode(HEADER_TAG, header));
    }

    /// @notice The single public input of the proof: the pinned program and the 352-byte `abi.encode(header)`.
    function publicInputsHash(BatchHeader calldata header) public view returns (bytes32) {
        return keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))));
    }

    /// @notice EntryPoint v0.7 `getUserOpHash`, computed locally: validation must not call EntryPoint.
    function userOpHash(PackedUserOperation calldata op) public view returns (bytes32) {
        bytes32 packed = keccak256(
            abi.encode(
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        return keccak256(abi.encode(packed, ENTRY_POINT, block.chainid));
    }

    function _checkHeader(BatchHeader calldata h) private view {
        if (h.version != HEADER_VERSION) revert InvalidHeader(1);
        if (h.chainId != block.chainid) revert InvalidHeader(2);
        if (h.entryPoint != ENTRY_POINT) revert InvalidHeader(3);
        if (h.aggregator != address(this)) revert InvalidHeader(4);
        if (h.programId != PROGRAM_ID) revert InvalidHeader(5);
        if (h.batchSeq == 0) revert InvalidHeader(6);
        if (h.opCount == 0 || h.opCount > MAX_BATCH_SIZE) revert InvalidHeader(8);
        if (h.merkleBatchRoot == bytes32(0)) revert InvalidHeader(9);
        if (h.validUntil <= block.timestamp || h.validUntil > block.timestamp + MAX_BATCH_TTL) {
            revert InvalidHeader(10);
        }
    }

    /// @dev The shared per-operation procedure of both validation hooks. A registered record always carries a
    /// nonzero expiry, so exact equality with the signed `validUntil` also rejects a zero one.
    function _verifyPerOp(PackedUserOperation calldata userOp, bytes32 expected, bool bound)
        internal
        view
        returns (PerOpSignature memory s)
    {
        s = _decode(userOp.signature);
        if (bound && s.headerHash != expected) revert HeaderHashMismatch();

        BatchRecord memory rec = batches[s.headerHash];
        if (rec.opCount == 0) revert UnknownBatch(s.headerHash);
        if (s.validUntil != rec.validUntil) revert ValidUntilMismatch();
        if (s.leafIndex >= rec.opCount) revert LeafIndexOutOfRange();
        if (s.schemeId != SCHEME_ID) revert UnsupportedScheme(s.schemeId);
        if (s.keyIds[0] == bytes32(0) || (s.keyIds.length == 2 && s.keyIds[0] >= s.keyIds[1])) revert InvalidKeySet();
        if (s.path.length != _ceilLog2(rec.opCount)) revert InvalidPathLength();

        bytes32 node = _leafNode(_opLeaf(userOpHash(userOp), userOp.sender, userOp.nonce, s.schemeId, s.keyIds));
        for (uint256 lvl; lvl < s.path.length; ++lvl) {
            node = ((s.leafIndex >> lvl) & 1) == 0 ? _innerNode(node, s.path[lvl]) : _innerNode(s.path[lvl], node);
        }
        if (node != rec.merkleBatchRoot) revert MerkleRootMismatch();
    }

    /// @dev Skips the account envelope, then accepts only the canonical ABI encoding: fixed offsets, exact length
    /// and clean static words. Every bound is checked before `abi.decode`, which therefore cannot fail.
    function _decode(bytes calldata sig) internal view returns (PerOpSignature memory s) {
        if (sig.length < HEAD || sig.length - HEAD < SIG_PREFIX_LENGTH) revert MalformedSignature(1);
        sig = sig[SIG_PREFIX_LENGTH:];
        uint256 len = sig.length;
        if (uint256(bytes32(sig[128:160])) != HEAD) revert MalformedSignature(2);
        if (len < HEAD + 32) revert MalformedSignature(3);
        uint256 keyCount = uint256(bytes32(sig[192:224]));
        if (keyCount > (len - 224) / 32) revert MalformedSignature(3);
        uint256 pathOffset = 224 + keyCount * 32;
        if (uint256(bytes32(sig[160:192])) != pathOffset) revert MalformedSignature(4);
        if (len < pathOffset + 32) revert MalformedSignature(5);
        uint256 pathCount = uint256(bytes32(sig[pathOffset:pathOffset + 32]));
        if (pathCount > (len - pathOffset - 32) / 32) revert MalformedSignature(5);
        if (len != pathOffset + 32 + pathCount * 32) revert MalformedSignature(6);
        if (
            uint256(bytes32(sig[32:64])) > type(uint32).max || uint256(bytes32(sig[64:96])) > type(uint8).max
                || uint256(bytes32(sig[96:128])) > type(uint48).max
        ) revert MalformedSignature(7);

        // Bound both allocations before decoding, after classifying malformed ABI lengths and offsets.
        if (keyCount == 0 || keyCount > 2) revert InvalidKeySet();
        if (pathCount > MAX_DEPTH) revert InvalidPathLength();
        (s.headerHash, s.leafIndex, s.schemeId, s.validUntil, s.keyIds, s.path) =
            abi.decode(sig, (bytes32, uint32, uint8, uint48, bytes32[], bytes32[]));
    }

    /// @dev opLeaf = keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash)).
    function _opLeaf(bytes32 opHash, address sender, uint256 nonce, uint8 schemeId, bytes32[] memory keyIds)
        internal
        pure
        returns (bytes32)
    {
        OpCommitment memory c =
            OpCommitment(opHash, sender, nonce, schemeId, uint8(keyIds.length), keccak256(abi.encode(keyIds)));
        return keccak256(abi.encode(OP_TAG, c));
    }

    function _leafNode(bytes32 leaf) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    function _innerNode(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function _ceilLog2(uint256 n) internal pure returns (uint256 depth) {
        while ((uint256(1) << depth) < n) {
            ++depth;
        }
    }
}
