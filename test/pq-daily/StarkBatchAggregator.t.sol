// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Test} from "forge-std/Test.sol";
import {ChainCode} from "../base/ChainCode.sol";

/// @notice Verifier for one ordered STARK batch statement.
interface IStarkBatchVerifier {
    function verifyBatch(bytes32 programId, bytes calldata publicValues, bytes calldata proof)
        external
        view
        returns (bool);
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts any proof whose first word is a publicly computable hash of the program and statement.
contract MockStarkVerifier is IStarkBatchVerifier {
    function verifyBatch(bytes32 programId, bytes calldata publicValues, bytes calldata proof)
        external
        pure
        returns (bool)
    {
        return proof.length >= 32 && keccak256(abi.encode(programId, keccak256(publicValues))) == bytes32(proof[:32]);
    }
}

/// @notice ERC-7766 aggregator over sequentially registered STARK batch headers.
/// @dev `submitBatch` registers a proven header. Each operation then proves membership of its leaf in the
/// header's Merkle root. The per-operation hooks read no timestamp and make no external calls; expiry is the
/// account's responsibility through its returned validation data.
contract StarkBatchAggregator is IAggregator {
    bytes32 public constant OP_TAG = keccak256("glaux.stark.op.v1");
    bytes32 public constant HEADER_TAG = keccak256("glaux.stark.header.v1");
    bytes32 public constant SIG_TAG = keccak256("glaux.stark.sig.v1");
    /// @dev EntryPoint v0.8 EIP-712 constants. The pinned EntryPoint v0.7 hash computed below does not use them.
    bytes32 public constant PACKED_USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EP_NAME_HASH = keccak256("ERC4337");
    bytes32 public constant EP_VERSION_HASH = keccak256("1");
    uint32 public constant HEADER_VERSION = 1;
    uint32 public constant MAX_BATCH_SIZE = 65_536;
    uint256 public constant MAX_BATCH_TTL = 7 days;

    uint256 internal constant SIG_HEAD_LENGTH = 192;
    uint8 internal constant SCHEME_ID = 1;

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

    /// @dev Decoded per-operation signature:
    /// abi.encode(bytes32 headerHash, uint32 leafIndex, uint8 schemeId, uint48 validUntil, bytes32[] keyIds,
    /// bytes32[] path).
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
    bytes32 public immutable PROGRAM_ID;

    uint64 public lastBatchSeq;
    bytes32 public lastHeaderHash;
    mapping(bytes32 => BatchRecord) public batches;

    event BatchSubmitted(bytes32 indexed headerHash, BatchHeader header);

    error ZeroConstructorArgument();
    /// @dev 1 version, 2 chainId, 3 entryPoint, 4 aggregator, 5 programId, 6 batchSeq, 7 prevHeaderHash,
    /// 8 opCount, 9 merkleBatchRoot, 10 validUntil.
    error InvalidHeader(uint8 field);
    error BatchAlreadyRegistered(bytes32 headerHash);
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

    constructor(IEntryPoint entryPoint, IStarkBatchVerifier verifier, bytes32 programId) {
        if (address(entryPoint) == address(0) || address(verifier) == address(0) || programId == bytes32(0)) {
            revert ZeroConstructorArgument();
        }
        ENTRY_POINT = address(entryPoint);
        VERIFIER = verifier;
        PROGRAM_ID = programId;
    }

    /// @notice Registers the next header in the sequence after its proof verifies. Every check precedes any write.
    function submitBatch(BatchHeader calldata header, bytes calldata proof) external returns (bytes32 headerHash) {
        _checkHeader(header);
        headerHash = _headerHash(header);
        if (batches[headerHash].opCount != 0) revert BatchAlreadyRegistered(headerHash);
        if (!VERIFIER.verifyBatch(PROGRAM_ID, abi.encode(header), proof)) revert InvalidBatchProof();

        batches[headerHash] = BatchRecord(header.merkleBatchRoot, header.opCount, header.validUntil);
        lastBatchSeq = header.batchSeq;
        lastHeaderHash = headerHash;
        emit BatchSubmitted(headerHash, header);
    }

    function validateUserOpSignature(PackedUserOperation calldata userOp) external view returns (bytes memory) {
        PerOpSignature memory s = _verifyPerOp(userOp, bytes32(0), false);
        return abi.encode(s.headerHash, s.leafIndex, s.schemeId, s.validUntil, s.keyIds, s.path);
    }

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

    function _checkHeader(BatchHeader calldata h) internal view {
        if (h.version != HEADER_VERSION) revert InvalidHeader(1);
        if (h.chainId != block.chainid) revert InvalidHeader(2);
        if (h.entryPoint != ENTRY_POINT) revert InvalidHeader(3);
        if (h.aggregator != address(this)) revert InvalidHeader(4);
        if (h.programId != PROGRAM_ID) revert InvalidHeader(5);
        if (h.batchSeq != uint256(lastBatchSeq) + 1) revert InvalidHeader(6);
        if (h.prevHeaderHash != lastHeaderHash) revert InvalidHeader(7);
        if (h.opCount == 0 || h.opCount > MAX_BATCH_SIZE) revert InvalidHeader(8);
        if (h.merkleBatchRoot == bytes32(0)) revert InvalidHeader(9);
        if (h.validUntil <= block.timestamp || h.validUntil > block.timestamp + MAX_BATCH_TTL) {
            revert InvalidHeader(10);
        }
    }

    function _verifyPerOp(PackedUserOperation calldata userOp, bytes32 expectedHeaderHash, bool checkExpected)
        internal
        view
        returns (PerOpSignature memory s)
    {
        s = _decodeSignature(userOp.signature);
        if (checkExpected && s.headerHash != expectedHeaderHash) revert HeaderHashMismatch();

        BatchRecord memory rec = batches[s.headerHash];
        if (rec.opCount == 0 || rec.validUntil == 0) revert UnknownBatch(s.headerHash);
        if (s.validUntil != rec.validUntil) revert ValidUntilMismatch();
        if (s.leafIndex >= rec.opCount) revert LeafIndexOutOfRange();
        if (s.schemeId != SCHEME_ID) revert UnsupportedScheme(s.schemeId);
        uint256 keyCount = s.keyIds.length;
        if (keyCount == 0 || keyCount > 2 || (keyCount == 2 && s.keyIds[0] >= s.keyIds[1])) revert InvalidKeySet();
        if (s.path.length != _ceilLog2(rec.opCount)) revert InvalidPathLength();

        bytes32 node = _leafNode(_opLeaf(_userOpHash(userOp), userOp.sender, userOp.nonce, s.schemeId, s.keyIds));
        for (uint256 lvl; lvl < s.path.length; ++lvl) {
            node = ((s.leafIndex >> lvl) & 1) == 0 ? _innerNode(node, s.path[lvl]) : _innerNode(s.path[lvl], node);
        }
        if (node != rec.merkleBatchRoot) revert MerkleRootMismatch();
    }

    /// @dev Accepts only the canonical ABI encoding: fixed offsets, exact length and clean static words.
    function _decodeSignature(bytes calldata sig) internal pure returns (PerOpSignature memory s) {
        uint256 len = sig.length;
        if (len < SIG_HEAD_LENGTH) revert MalformedSignature(1);
        if (uint256(bytes32(sig[128:160])) != SIG_HEAD_LENGTH) revert MalformedSignature(2);
        if (len < SIG_HEAD_LENGTH + 32) revert MalformedSignature(3);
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

        (s.headerHash, s.leafIndex, s.schemeId, s.validUntil, s.keyIds, s.path) =
            abi.decode(sig, (bytes32, uint32, uint8, uint48, bytes32[], bytes32[]));
    }

    /// @dev EntryPoint v0.7 `getUserOpHash`, computed locally without calling the EntryPoint.
    function _userOpHash(PackedUserOperation calldata op) internal view returns (bytes32) {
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

    function _headerHash(BatchHeader calldata header) internal pure returns (bytes32) {
        return keccak256(abi.encode(HEADER_TAG, header));
    }

    function _opLeaf(bytes32 userOpHash, address sender, uint256 nonce, uint8 schemeId, bytes32[] memory keyIds)
        internal
        pure
        returns (bytes32)
    {
        OpCommitment memory c =
            OpCommitment(userOpHash, sender, nonce, schemeId, uint8(keyIds.length), keccak256(abi.encode(keyIds)));
        return keccak256(abi.encode(OP_TAG, c));
    }

    function _leafNode(bytes32 opLeaf) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), opLeaf));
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

/// @dev Exposes internal helpers so the tests can check the deployed code against the golden vectors.
contract StarkBatchAggregatorHarness is StarkBatchAggregator {
    constructor(IEntryPoint entryPoint, IStarkBatchVerifier verifier, bytes32 programId)
        StarkBatchAggregator(entryPoint, verifier, programId)
    {}

    function verifyPerOp(PackedUserOperation calldata userOp, bytes32 expectedHeaderHash, bool checkExpected)
        external
        view
        returns (PerOpSignature memory)
    {
        return _verifyPerOp(userOp, expectedHeaderHash, checkExpected);
    }

    function userOpHash(PackedUserOperation calldata userOp) external view returns (bytes32) {
        return _userOpHash(userOp);
    }

    function headerHash(BatchHeader calldata header) external pure returns (bytes32) {
        return _headerHash(header);
    }

    function opLeaf(bytes32 hash, address sender, uint256 nonce, uint8 schemeId, bytes32[] calldata keyIds)
        external
        pure
        returns (bytes32)
    {
        return _opLeaf(hash, sender, nonce, schemeId, keyIds);
    }

    function leafNode(bytes32 leaf) external pure returns (bytes32) {
        return _leafNode(leaf);
    }

    function innerNode(bytes32 left, bytes32 right) external pure returns (bytes32) {
        return _innerNode(left, right);
    }

    function ceilLog2(uint256 n) external pure returns (uint256) {
        return _ceilLog2(n);
    }
}

contract StarkBatchAggregatorTest is Test {
    uint256 private constant REPEAT = type(uint256).max / 0xff; // 0x0101...01

    // Golden inputs.
    uint64 private constant CHAIN_ID = 1;
    bytes32 private constant PK0 = bytes32(REPEAT * 0x11);
    bytes32 private constant PK1 = bytes32(REPEAT * 0x22);
    bytes32 private constant G_USER_OP_HASH = bytes32(REPEAT * 0xaa);
    address private constant G_SENDER = 0x1000000000000000000000000000000000000001;
    uint256 private constant G_NONCE = 7;
    uint8 private constant G_SCHEME_ID = 1;
    uint8 private constant G_SIGNER_COUNT = 2;
    address private constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address private constant AGG = 0x2000000000000000000000000000000000000002;
    uint48 private constant VALID_UNTIL = 1_800_000_000;
    bytes32 private constant PROGRAM_ID = bytes32(REPEAT * 0xbb);
    uint256 private constant NOW = VALID_UNTIL - 1 days;

    // Golden outputs.
    bytes32 private constant V_OP_TAG = 0x04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556;
    bytes32 private constant V_HEADER_TAG = 0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244;
    bytes32 private constant V_SIG_TAG = 0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1;
    bytes32 private constant V_KEY_ID_0 = 0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816;
    bytes32 private constant V_KEY_ID_1 = 0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59;
    bytes32 private constant V_SIGNER_SET_HASH = 0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5;
    bytes32 private constant V_OP_DIGEST = 0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a;
    bytes32 private constant V_OP_LEAF = 0x138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970;
    bytes32 private constant V_LEAF_NODE_0 = 0x6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591;
    bytes32 private constant V_INNER_LEAF0_ZERO = 0x5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652;
    bytes32 private constant V_HEADER_HASH = 0x94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954;

    MockStarkVerifier private verifier;
    StarkBatchAggregatorHarness private agg;

    function setUp() public {
        vm.chainId(CHAIN_ID);
        vm.warp(NOW);
        verifier = new MockStarkVerifier();
        StarkBatchAggregatorHarness impl =
            new StarkBatchAggregatorHarness(IEntryPoint(ENTRY_POINT), verifier, PROGRAM_ID);
        // The golden header names AGG as its aggregator, so the runtime (immutables included) is placed there.
        vm.etch(AGG, address(impl).code);
        agg = StarkBatchAggregatorHarness(AGG);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Golden vectors
    // ---------------------------------------------------------------------------------------------------------

    function test_vector01_opTag() public view {
        assertEq(keccak256("glaux.stark.op.v1"), V_OP_TAG);
        assertEq(agg.OP_TAG(), V_OP_TAG);
    }

    function test_vector02_headerTag() public view {
        assertEq(keccak256("glaux.stark.header.v1"), V_HEADER_TAG);
        assertEq(agg.HEADER_TAG(), V_HEADER_TAG);
    }

    function test_vector03_sigTag() public view {
        assertEq(keccak256("glaux.stark.sig.v1"), V_SIG_TAG);
        assertEq(agg.SIG_TAG(), V_SIG_TAG);
    }

    /// @dev keyId(pk) = keccak256(pk) over the raw public key bytes.
    function test_vector04_keyId0() public pure {
        assertEq(keccak256(abi.encodePacked(PK0)), V_KEY_ID_0);
    }

    function test_vector05_keyId1() public pure {
        assertEq(keccak256(abi.encodePacked(PK1)), V_KEY_ID_1);
    }

    function test_vector06_keySetHash() public pure {
        assertLt(uint256(V_KEY_ID_0), uint256(V_KEY_ID_1), "golden key ids are sorted");
        assertEq(keccak256(abi.encode(_keys(2))), V_SIGNER_SET_HASH);
    }

    /// @dev opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash)).
    function test_vector07_opDigest() public pure {
        assertEq(keccak256(abi.encode(V_SIG_TAG, G_USER_OP_HASH, V_SIGNER_SET_HASH)), V_OP_DIGEST);
    }

    function test_vector08_opLeaf() public view {
        StarkBatchAggregator.OpCommitment memory c = _goldenCommitment();
        assertEq(keccak256(abi.encode(V_OP_TAG, c)), V_OP_LEAF);
        assertEq(
            keccak256(
                abi.encode(V_OP_TAG, G_USER_OP_HASH, G_SENDER, G_NONCE, G_SCHEME_ID, G_SIGNER_COUNT, V_SIGNER_SET_HASH)
            ),
            V_OP_LEAF
        );
        assertEq(agg.opLeaf(G_USER_OP_HASH, G_SENDER, G_NONCE, G_SCHEME_ID, _keys(2)), V_OP_LEAF);
    }

    function test_vector09_leafNode() public view {
        assertEq(keccak256(abi.encodePacked(bytes1(0x00), V_OP_LEAF)), V_LEAF_NODE_0);
        assertEq(agg.leafNode(V_OP_LEAF), V_LEAF_NODE_0);
    }

    function test_vector10_innerNodeWithZeroSibling() public view {
        assertEq(_inner(V_LEAF_NODE_0, bytes32(0)), V_INNER_LEAF0_ZERO);
        assertEq(agg.innerNode(V_LEAF_NODE_0, bytes32(0)), V_INNER_LEAF0_ZERO);
    }

    function test_vector11_headerHash() public {
        StarkBatchAggregator.BatchHeader memory h = _goldenHeader();
        assertEq(abi.encode(h).length, 352, "publicValues length");
        assertEq(keccak256(abi.encode(V_HEADER_TAG, h)), V_HEADER_HASH);
        assertEq(agg.headerHash(h), V_HEADER_HASH);

        vm.expectEmit(true, false, false, true, AGG);
        emit StarkBatchAggregator.BatchSubmitted(V_HEADER_HASH, h);
        assertEq(agg.submitBatch(h, _proof(h)), V_HEADER_HASH);

        (bytes32 root, uint32 opCount, uint48 validUntil) = agg.batches(V_HEADER_HASH);
        assertEq(root, V_LEAF_NODE_0);
        assertEq(opCount, 1);
        assertEq(validUntil, VALID_UNTIL);
        assertEq(agg.lastBatchSeq(), 1);
        assertEq(agg.lastHeaderHash(), V_HEADER_HASH);
    }

    function test_constantsAndImmutables() public view {
        assertEq(
            agg.PACKED_USEROP_TYPEHASH(),
            keccak256(
                "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
            )
        );
        assertEq(
            agg.EIP712_DOMAIN_TYPEHASH(),
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
        );
        assertEq(agg.EP_NAME_HASH(), keccak256("ERC4337"));
        assertEq(agg.EP_VERSION_HASH(), keccak256("1"));
        assertEq(agg.HEADER_VERSION(), 1);
        assertEq(agg.MAX_BATCH_SIZE(), 65_536);
        assertEq(agg.MAX_BATCH_TTL(), 7 days);
        assertEq(agg.ENTRY_POINT(), ENTRY_POINT);
        assertEq(address(agg.VERIFIER()), address(verifier));
        assertEq(agg.PROGRAM_ID(), PROGRAM_ID);
    }

    function test_constructorRejectsZeroArguments() public {
        vm.expectRevert(StarkBatchAggregator.ZeroConstructorArgument.selector);
        new StarkBatchAggregator(IEntryPoint(address(0)), verifier, PROGRAM_ID);
        vm.expectRevert(StarkBatchAggregator.ZeroConstructorArgument.selector);
        new StarkBatchAggregator(IEntryPoint(ENTRY_POINT), IStarkBatchVerifier(address(0)), PROGRAM_ID);
        vm.expectRevert(StarkBatchAggregator.ZeroConstructorArgument.selector);
        new StarkBatchAggregator(IEntryPoint(ENTRY_POINT), verifier, bytes32(0));
    }

    function test_mockVerifierBindsProgramAndStatement() public view {
        bytes memory statement = abi.encode(_goldenHeader());
        bytes memory proof = abi.encodePacked(keccak256(abi.encode(PROGRAM_ID, keccak256(statement))));
        assertTrue(verifier.verifyBatch(PROGRAM_ID, statement, proof));
        assertFalse(verifier.verifyBatch(bytes32(uint256(PROGRAM_ID) ^ 1), statement, proof));
        assertFalse(verifier.verifyBatch(PROGRAM_ID, bytes.concat(statement, hex"00"), proof));
        assertFalse(verifier.verifyBatch(PROGRAM_ID, statement, _truncate(proof, 31)));
        assertFalse(verifier.verifyBatch(PROGRAM_ID, statement, ""));
    }

    // ---------------------------------------------------------------------------------------------------------
    // Merkle depths
    // ---------------------------------------------------------------------------------------------------------

    function test_depth0_singleOp() public {
        _roundTrip(1, 0);
    }

    function test_depth1_twoOps() public {
        _roundTrip(2, 1);
    }

    function test_depth2_oddThreeOps() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _roundTrip(3, 2);

        // The unpaired third leaf is hashed with a zero sibling at level 0.
        StarkBatchAggregator.PerOpSignature memory s = agg.verifyPerOp(ops[2], h, true);
        assertEq(s.leafIndex, 2);
        assertEq(s.path[0], bytes32(0));

        // The phantom fourth position is outside opCount even though the padded tree has room for it.
        _expectSigRevert(
            ops[2],
            _sig(h, 3, s.keyIds, s.path),
            abi.encodeWithSelector(StarkBatchAggregator.LeafIndexOutOfRange.selector)
        );
    }

    function test_depth16_maxBatch() public {
        PackedUserOperation memory op = _op(G_SENDER, G_NONCE);
        bytes32[] memory keys = _keys(2);
        uint32 leafIndex = 0xA5C3;
        bytes32[] memory path = new bytes32[](16);
        bytes32 node = _refLeafNode(op, keys);
        for (uint256 lvl; lvl < 16; ++lvl) {
            path[lvl] = keccak256(abi.encode("glaux.test.sibling", lvl));
            node = ((leafIndex >> lvl) & 1) == 0 ? _inner(node, path[lvl]) : _inner(path[lvl], node);
        }
        uint32 maxSize = agg.MAX_BATCH_SIZE();
        assertEq(agg.ceilLog2(maxSize), 16);
        bytes32 h = _submitNext(maxSize, node);

        op.signature = _sig(h, leafIndex, keys, path);
        assertEq(agg.validateUserOpSignature(op), op.signature);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        assertEq(agg.aggregateSignatures(ops), abi.encode(h));
        agg.validateSignatures(ops, abi.encode(h));

        // Each index bit selects the fold order.
        _expectSigRevert(
            op,
            _sig(h, leafIndex ^ 1, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector)
        );
        _expectSigRevert(
            op,
            _sig(h, leafIndex ^ 0x8000, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector)
        );
        _expectSigRevert(
            op, _sig(h, maxSize, keys, path), abi.encodeWithSelector(StarkBatchAggregator.LeafIndexOutOfRange.selector)
        );
        _expectSigRevert(
            op,
            _sig(h, leafIndex, keys, _truncatePath(path, 15)),
            abi.encodeWithSelector(StarkBatchAggregator.InvalidPathLength.selector)
        );
    }

    function test_ceilLog2Table() public view {
        uint256[10] memory n = [uint256(1), 2, 3, 4, 5, 8, 9, 32_768, 32_769, 65_536];
        uint256[10] memory d = [uint256(0), 1, 2, 2, 3, 3, 4, 15, 16, 16];
        for (uint256 i; i < n.length; ++i) {
            assertEq(agg.ceilLog2(n[i]), d[i]);
        }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Batch submission
    // ---------------------------------------------------------------------------------------------------------

    function test_sequentialBatchGuard() public {
        StarkBatchAggregator.BatchHeader memory h1 = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        bytes32 hash1 = agg.submitBatch(h1, _proof(h1));

        // Replaying the same header fails the sequence check.
        _expectHeaderRevert(h1, 6);
        // Skipping a sequence number fails.
        _expectHeaderRevert(_header(3, hash1, 1, bytes32(uint256(2))), 6);
        // The next header must link to the last accepted header.
        _expectHeaderRevert(_header(2, bytes32(0), 1, bytes32(uint256(2))), 7);
        _expectHeaderRevert(_header(2, bytes32(uint256(hash1) ^ 1), 1, bytes32(uint256(2))), 7);
        assertEq(agg.lastBatchSeq(), 1);
        assertEq(agg.lastHeaderHash(), hash1);

        StarkBatchAggregator.BatchHeader memory h2 = _header(2, hash1, 1, bytes32(uint256(2)));
        bytes32 hash2 = agg.submitBatch(h2, _proof(h2));
        assertEq(agg.lastBatchSeq(), 2);
        assertEq(agg.lastHeaderHash(), hash2);
        (, uint32 opCount1,) = agg.batches(hash1);
        (, uint32 opCount2,) = agg.batches(hash2);
        assertEq(opCount1, 1);
        assertEq(opCount2, 1);
    }

    function test_headerFieldGuards() public {
        StarkBatchAggregator.BatchHeader memory h;

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.version = 2;
        _expectHeaderRevert(h, 1);

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.chainId = 5;
        _expectHeaderRevert(h, 2);

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.entryPoint = address(0xE4337);
        _expectHeaderRevert(h, 3);

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.aggregator = address(verifier);
        _expectHeaderRevert(h, 4);

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.programId = bytes32(uint256(PROGRAM_ID) ^ 1);
        _expectHeaderRevert(h, 5);

        _expectHeaderRevert(_header(0, bytes32(0), 1, bytes32(uint256(1))), 6);
        _expectHeaderRevert(_header(1, bytes32(uint256(1)), 1, bytes32(uint256(1))), 7);
        _expectHeaderRevert(_header(1, bytes32(0), 0, bytes32(uint256(1))), 8);
        _expectHeaderRevert(_header(1, bytes32(0), 65_537, bytes32(uint256(1))), 8);
        _expectHeaderRevert(_header(1, bytes32(0), 1, bytes32(0)), 9);

        h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        h.validUntil = uint48(NOW);
        _expectHeaderRevert(h, 10);
        h.validUntil = uint48(NOW - 1);
        _expectHeaderRevert(h, 10);
        h.validUntil = uint48(NOW + 7 days + 1);
        _expectHeaderRevert(h, 10);

        assertEq(agg.lastBatchSeq(), 0);
        assertEq(agg.lastHeaderHash(), bytes32(0));

        // The window excludes the current timestamp and includes now + MAX_BATCH_TTL.
        h.validUntil = uint48(NOW + 7 days);
        agg.submitBatch(h, _proof(h));
        assertEq(agg.lastBatchSeq(), 1);
    }

    function test_forgedProof_revertsWithZeroStorageWrites() public {
        StarkBatchAggregator.BatchHeader memory h = _header(1, bytes32(0), 1, bytes32(uint256(1)));
        bytes memory good = _proof(h);
        StarkBatchAggregator.BatchHeader memory other = _header(1, bytes32(0), 2, bytes32(uint256(1)));

        bytes[] memory forged = new bytes[](5);
        forged[0] = _withByte(good, 31, good[31] ^ 0x01);
        forged[1] = _truncate(good, 31);
        forged[2] = "";
        forged[3] = abi.encodePacked(keccak256(abi.encode(bytes32(uint256(PROGRAM_ID) ^ 1), keccak256(abi.encode(h)))));
        forged[4] = _proof(other);

        bytes32 hh = agg.headerHash(h);
        for (uint256 i; i < forged.length; ++i) {
            vm.record();
            vm.expectRevert(StarkBatchAggregator.InvalidBatchProof.selector);
            agg.submitBatch(h, forged[i]);
            (, bytes32[] memory writes) = vm.accesses(AGG);
            assertEq(writes.length, 0, "storage written before proof check");
        }
        assertEq(agg.lastBatchSeq(), 0);
        assertEq(agg.lastHeaderHash(), bytes32(0));
        (bytes32 root, uint32 opCount, uint48 validUntil) = agg.batches(hh);
        assertEq(root, bytes32(0));
        assertEq(opCount, 0);
        assertEq(validUntil, 0);

        assertEq(agg.submitBatch(h, good), hh);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Signature encoding
    // ---------------------------------------------------------------------------------------------------------

    function test_nonCanonicalSignaturesRejected() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registeredBatch(2);
        PackedUserOperation memory op = ops[0];
        bytes memory good = op.signature; // one key, one path element: 320 bytes
        assertEq(good.length, 320);
        assertEq(agg.validateUserOpSignature(op), good);
        assertEq(good, _sig(h, 0, _keys(1), agg.verifyPerOp(op, h, true).path));

        // 1: shorter than the static head.
        _expectMalformed(op, "", 1);
        _expectMalformed(op, _truncate(good, 191), 1);
        // 2: keyIds offset other than 192.
        _expectMalformed(op, _withWord(good, 128, 193), 2);
        _expectMalformed(op, _withWord(good, 128, 0), 2);
        _expectMalformed(op, _withWord(good, 128, 224), 2);
        // 3: keyIds length word missing or larger than the remaining bytes.
        _expectMalformed(op, _truncate(good, 223), 3);
        _expectMalformed(op, _withWord(good, 192, 4), 3);
        _expectMalformed(op, _withWord(good, 192, 1 << 255), 3);
        _expectMalformed(op, _withWord(good, 192, type(uint256).max), 3);
        // 4: path offset not immediately after keyIds.
        _expectMalformed(op, _withWord(good, 160, 288), 4);
        _expectMalformed(op, _withWord(good, 160, 224), 4);
        _expectMalformed(op, _withWord(good, 192, 2), 4);
        _expectMalformed(op, _withWord(good, 192, 0), 4);
        // 5: path length word missing or larger than the remaining bytes.
        _expectMalformed(op, _truncate(good, 319), 5);
        _expectMalformed(op, _truncate(good, 288), 5);
        _expectMalformed(op, _truncate(good, 287), 5);
        _expectMalformed(op, _withWord(good, 256, 2), 5);
        _expectMalformed(op, _withWord(good, 256, type(uint256).max), 5);
        // 6: trailing bytes.
        _expectMalformed(op, bytes.concat(good, hex"00"), 6);
        _expectMalformed(op, bytes.concat(good, bytes32(0)), 6);
        _expectMalformed(op, _withWord(good, 256, 0), 6);
        // 7: dirty high bits in leafIndex, schemeId and validUntil.
        _expectMalformed(op, _withByte(good, 32, 0x01), 7);
        _expectMalformed(op, _withByte(good, 59, 0x01), 7);
        _expectMalformed(op, _withByte(good, 64, 0x80), 7);
        _expectMalformed(op, _withByte(good, 94, 0x01), 7);
        _expectMalformed(op, _withByte(good, 96, 0x01), 7);
        _expectMalformed(op, _withByte(good, 101, 0x01), 7);

        // A packed (non-ABI) encoding of the same fields is rejected.
        bytes memory packed = abi.encodePacked(h, uint32(0), uint8(1), VALID_UNTIL, _keys(1)[0], bytes32(0));
        PackedUserOperation memory c = _clone(op);
        c.signature = packed;
        vm.expectRevert();
        agg.validateUserOpSignature(c);

        // The same rejection reaches the aggregate hooks.
        c.signature = _withByte(good, 64, 0x80);
        PackedUserOperation[] memory one = new PackedUserOperation[](1);
        one[0] = c;
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(7)));
        agg.validateSignatures(one, abi.encode(h));
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(7)));
        agg.aggregateSignatures(one);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Per-operation verification
    // ---------------------------------------------------------------------------------------------------------

    /// @dev Registers a three-operation batch (depth 2) and returns leaf 0, which uses one key.
    function _negativeFixture()
        private
        returns (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path)
    {
        PackedUserOperation[] memory ops;
        (ops, h) = _registeredBatch(3);
        op = ops[0];
        StarkBatchAggregator.PerOpSignature memory s = agg.verifyPerOp(op, h, true);
        keys = s.keyIds;
        path = s.path;
    }

    function test_verifyPerOp_headerBinding() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        // Expected header binding applies only when requested.
        bytes32 wrong = bytes32(uint256(h) ^ 1);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.verifyPerOp(op, wrong, true);
        agg.verifyPerOp(op, wrong, false);

        // Unregistered header.
        _expectSigRevert(
            op, _sig(wrong, 0, keys, path), abi.encodeWithSelector(StarkBatchAggregator.UnknownBatch.selector, wrong)
        );
    }

    function test_verifyPerOp_batchRecordAndScheme() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        // validUntil must equal the registered value exactly.
        _expectSigRevert(
            op,
            _sigFull(h, 0, 1, VALID_UNTIL - 1, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.ValidUntilMismatch.selector)
        );
        _expectSigRevert(
            op,
            _sigFull(h, 0, 1, VALID_UNTIL + 1, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.ValidUntilMismatch.selector)
        );
        // Leaf index bound.
        _expectSigRevert(
            op, _sig(h, 3, keys, path), abi.encodeWithSelector(StarkBatchAggregator.LeafIndexOutOfRange.selector)
        );
        _expectSigRevert(
            op,
            _sig(h, type(uint32).max, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.LeafIndexOutOfRange.selector)
        );
        // Scheme.
        _expectSigRevert(
            op,
            _sigFull(h, 0, 0, VALID_UNTIL, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.UnsupportedScheme.selector, uint8(0))
        );
        _expectSigRevert(
            op,
            _sigFull(h, 0, 2, VALID_UNTIL, keys, path),
            abi.encodeWithSelector(StarkBatchAggregator.UnsupportedScheme.selector, uint8(2))
        );
    }

    function test_verifyPerOp_keySetShape() public {
        (PackedUserOperation memory op, bytes32 h,, bytes32[] memory path) = _negativeFixture();

        bytes memory badKeys = abi.encodeWithSelector(StarkBatchAggregator.InvalidKeySet.selector);
        _expectSigRevert(op, _sig(h, 0, new bytes32[](0), path), badKeys);
        bytes32[] memory three = new bytes32[](3);
        (three[0], three[1], three[2]) = (V_KEY_ID_0, V_KEY_ID_1, bytes32(type(uint256).max));
        _expectSigRevert(op, _sig(h, 0, three, path), badKeys);
        bytes32[] memory unsorted = new bytes32[](2);
        (unsorted[0], unsorted[1]) = (V_KEY_ID_1, V_KEY_ID_0);
        _expectSigRevert(op, _sig(h, 0, unsorted, path), badKeys);
        bytes32[] memory dup = new bytes32[](2);
        (dup[0], dup[1]) = (V_KEY_ID_0, V_KEY_ID_0);
        _expectSigRevert(op, _sig(h, 0, dup, path), badKeys);
    }

    function test_verifyPerOp_pathLength() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        // Path length must equal ceilLog2(opCount).
        bytes memory badPath = abi.encodeWithSelector(StarkBatchAggregator.InvalidPathLength.selector);
        _expectSigRevert(op, _sig(h, 0, keys, _truncatePath(path, 1)), badPath);
        _expectSigRevert(op, _sig(h, 0, keys, new bytes32[](0)), badPath);
        _expectSigRevert(op, _sig(h, 0, keys, new bytes32[](3)), badPath);
    }

    function test_verifyPerOp_rootBindsPathIndexAndKeys() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);
        bytes32[] memory tampered = new bytes32[](2);
        (tampered[0], tampered[1]) = (bytes32(uint256(path[0]) ^ 1), path[1]);
        _expectSigRevert(op, _sig(h, 0, keys, tampered), badRoot);
        _expectSigRevert(op, _sig(h, 1, keys, path), badRoot);
        bytes32[] memory otherKey = new bytes32[](1);
        otherKey[0] = V_KEY_ID_1;
        _expectSigRevert(op, _sig(h, 0, otherKey, path), badRoot);
        _expectSigRevert(op, _sig(h, 0, _keys(2), path), badRoot);
    }

    function test_verifyPerOp_rootBindsEveryHashedUserOpField() public {
        (PackedUserOperation memory op,,,) = _negativeFixture();
        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);
        for (uint256 field; field < 8; ++field) {
            _expectOpRevert(_mutate(op, field), badRoot);
        }
        // The signature itself is not hashed into the leaf, only decoded.
        agg.validateUserOpSignature(op);
    }

    function test_verifyPerOp_crossBatchAndChainBinding() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();
        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);

        // A leaf from one batch does not verify against another batch's root.
        PackedUserOperation[] memory ops2 = _makeOps(3, 0x100);
        bytes32 h2 = _registerBatch(ops2);
        _expectSigRevert(op, _sig(h2, 0, keys, path), badRoot);

        // The local userOpHash binds the chain id.
        vm.chainId(5);
        _expectOpRevert(op, badRoot);
        vm.chainId(CHAIN_ID);
        agg.verifyPerOp(op, h, true);
    }

    // ---------------------------------------------------------------------------------------------------------
    // ERC-7766 parity
    // ---------------------------------------------------------------------------------------------------------

    function test_erc7766_bundlerFlowParity() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registeredBatch(3);
        for (uint256 i; i < ops.length; ++i) {
            bytes memory out = agg.validateUserOpSignature(ops[i]);
            assertEq(out, ops[i].signature, "per-op hook returns the canonical signature");
            ops[i].signature = out;
        }
        bytes memory aggregated = agg.aggregateSignatures(ops);
        assertEq(aggregated.length, 32);
        assertEq(aggregated, abi.encode(h));
        agg.validateSignatures(ops, aggregated);

        // Membership is per operation, so subsets and reorderings of one batch verify.
        PackedUserOperation[] memory sub = new PackedUserOperation[](2);
        (sub[0], sub[1]) = (ops[2], ops[0]);
        assertEq(agg.aggregateSignatures(sub), aggregated);
        agg.validateSignatures(sub, aggregated);

        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.validateSignatures(ops, abi.encode(bytes32(uint256(h) ^ 1)));
        vm.expectRevert(StarkBatchAggregator.InvalidAggregatedSignature.selector);
        agg.validateSignatures(ops, bytes.concat(aggregated, hex"00"));
        vm.expectRevert(StarkBatchAggregator.InvalidAggregatedSignature.selector);
        agg.validateSignatures(ops, _truncate(aggregated, 31));
        vm.expectRevert(StarkBatchAggregator.InvalidAggregatedSignature.selector);
        agg.validateSignatures(ops, "");

        PackedUserOperation[] memory none = new PackedUserOperation[](0);
        vm.expectRevert(StarkBatchAggregator.EmptyUserOps.selector);
        agg.validateSignatures(none, aggregated);
        vm.expectRevert(StarkBatchAggregator.EmptyUserOps.selector);
        agg.aggregateSignatures(none);

        // Operations from two registered batches cannot share one aggregate signature.
        PackedUserOperation[] memory ops2 = _makeOps(1, 0x200);
        bytes32 h2 = _registerBatch(ops2);
        PackedUserOperation[] memory mixed = new PackedUserOperation[](2);
        (mixed[0], mixed[1]) = (ops[0], ops2[0]);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.aggregateSignatures(mixed);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h));
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h2));
    }

    function test_erc7766_userOpHashParityWithEntryPointV07() public {
        vm.etch(ENTRY_POINT, ChainCode.ENTRYPOINT_V07_RUNTIME);
        assertEq(keccak256(ENTRY_POINT.code), ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK);

        PackedUserOperation memory op = _op(G_SENDER, G_NONCE);
        PackedUserOperation memory full = _op(address(0xC0FFEE), (uint256(42) << 64) | 3);
        full.initCode = abi.encodePacked(address(0xFAC7), hex"deadbeef");
        full.paymasterAndData = abi.encodePacked(address(0x9A7), uint128(1e5), uint128(2e5), hex"0102");
        full.signature = hex"c0ffee";

        uint64[4] memory chains = [uint64(1), 10, 8453, 11_155_111];
        for (uint256 i; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            bytes32 expected = IEntryPoint(ENTRY_POINT).getUserOpHash(op);
            assertEq(agg.userOpHash(op), expected);
            assertEq(_refUserOpHash(op), expected);
            expected = IEntryPoint(ENTRY_POINT).getUserOpHash(full);
            assertEq(agg.userOpHash(full), expected);
            assertEq(_refUserOpHash(full), expected);
        }

        // The signature field is excluded from the hash.
        full.signature = hex"";
        assertEq(agg.userOpHash(full), IEntryPoint(ENTRY_POINT).getUserOpHash(full));
    }

    function test_perOpHooksMakeNoExternalCalls() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registeredBatch(2);
        // Any call to either address would now fail.
        vm.etch(ENTRY_POINT, hex"fe");
        vm.etch(address(verifier), hex"fe");
        vm.expectCall(ENTRY_POINT, bytes(""), 0);
        vm.expectCall(address(verifier), bytes(""), 0);

        for (uint256 i; i < ops.length; ++i) {
            assertEq(agg.validateUserOpSignature(ops[i]), ops[i].signature);
        }
        assertEq(agg.aggregateSignatures(ops), abi.encode(h));
        agg.validateSignatures(ops, abi.encode(h));
    }

    // ---------------------------------------------------------------------------------------------------------
    // Timestamp invariance
    // ---------------------------------------------------------------------------------------------------------

    function test_warpInvariance() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registeredBatch(3);
        bytes memory wrongAggregate = abi.encode(bytes32(uint256(h) ^ 1));

        uint256[6] memory times =
            [uint256(0), 1, NOW, VALID_UNTIL, uint256(VALID_UNTIL) + 1, uint256(VALID_UNTIL) + 3650 days];
        for (uint256 t; t < times.length; ++t) {
            vm.warp(times[t]);
            for (uint256 i; i < ops.length; ++i) {
                assertEq(agg.validateUserOpSignature(ops[i]), ops[i].signature);
            }
            assertEq(agg.aggregateSignatures(ops), abi.encode(h));
            agg.validateSignatures(ops, abi.encode(h));
            vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
            agg.validateSignatures(ops, wrongAggregate);
        }

        // Registration, by contrast, is time-bound.
        vm.warp(VALID_UNTIL);
        _expectHeaderRevert(_header(agg.lastBatchSeq() + 1, agg.lastHeaderHash(), 1, bytes32(uint256(1))), 10);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------

    function _goldenCommitment() private pure returns (StarkBatchAggregator.OpCommitment memory) {
        return StarkBatchAggregator.OpCommitment({
            userOpHash: G_USER_OP_HASH,
            sender: G_SENDER,
            nonce: G_NONCE,
            schemeId: G_SCHEME_ID,
            signerCount: G_SIGNER_COUNT,
            keySetHash: V_SIGNER_SET_HASH
        });
    }

    function _goldenHeader() private pure returns (StarkBatchAggregator.BatchHeader memory) {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: CHAIN_ID,
            entryPoint: ENTRY_POINT,
            aggregator: AGG,
            batchSeq: 1,
            prevHeaderHash: bytes32(0),
            opCount: 1,
            merkleBatchRoot: V_LEAF_NODE_0,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    function _header(uint64 seq, bytes32 prev, uint32 opCount, bytes32 root)
        private
        view
        returns (StarkBatchAggregator.BatchHeader memory)
    {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: uint64(block.chainid),
            entryPoint: ENTRY_POINT,
            aggregator: AGG,
            batchSeq: seq,
            prevHeaderHash: prev,
            opCount: opCount,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    function _proof(StarkBatchAggregator.BatchHeader memory h) private pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(h)))));
    }

    function _submitNext(uint32 opCount, bytes32 root) private returns (bytes32) {
        StarkBatchAggregator.BatchHeader memory h = _header(agg.lastBatchSeq() + 1, agg.lastHeaderHash(), opCount, root);
        return agg.submitBatch(h, _proof(h));
    }

    function _expectHeaderRevert(StarkBatchAggregator.BatchHeader memory h, uint8 field) private {
        bytes memory proof = _proof(h);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.InvalidHeader.selector, field));
        agg.submitBatch(h, proof);
    }

    function _keys(uint256 n) private pure returns (bytes32[] memory k) {
        k = new bytes32[](n);
        if (n > 0) k[0] = V_KEY_ID_0;
        if (n > 1) k[1] = V_KEY_ID_1;
    }

    function _op(address sender, uint256 nonce) private pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = abi.encodeWithSelector(bytes4(0xb61d27f6), address(0xBEEF), nonce, hex"");
        op.accountGasLimits = bytes32((uint256(150_000) << 128) | 100_000);
        op.preVerificationGas = 60_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _makeOps(uint256 n, uint256 salt) private pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](n);
        for (uint256 i; i < n; ++i) {
            ops[i] = _op(address(uint160(0x1000 + salt + i)), G_NONCE + i);
        }
    }

    /// @dev Builds the tree, registers the next header and writes each operation's canonical signature.
    /// Operation i uses one key when i is even and two keys when i is odd.
    function _registerBatch(PackedUserOperation[] memory ops) private returns (bytes32 h) {
        uint256 n = ops.length;
        bytes32[] memory leaves = new bytes32[](n);
        bytes32[][] memory keySets = new bytes32[][](n);
        for (uint256 i; i < n; ++i) {
            keySets[i] = _keys(1 + (i % 2));
            leaves[i] = _refLeafNode(ops[i], keySets[i]);
        }
        (bytes32 root, bytes32[][] memory paths) = _buildTree(leaves);
        h = _submitNext(uint32(n), root);
        for (uint256 i; i < n; ++i) {
            ops[i].signature = _sig(h, i, keySets[i], paths[i]);
        }
    }

    function _registeredBatch(uint256 n) private returns (PackedUserOperation[] memory ops, bytes32 h) {
        ops = _makeOps(n, 0);
        h = _registerBatch(ops);
    }

    function _roundTrip(uint256 n, uint256 depth) private returns (PackedUserOperation[] memory ops, bytes32 h) {
        (ops, h) = _registeredBatch(n);
        assertEq(agg.ceilLog2(n), depth);
        for (uint256 i; i < n; ++i) {
            uint256 keyCount = 1 + (i % 2);
            assertEq(ops[i].signature.length, 192 + 32 + 32 * keyCount + 32 + 32 * depth);
            assertEq(agg.validateUserOpSignature(ops[i]), ops[i].signature);
            StarkBatchAggregator.PerOpSignature memory s = agg.verifyPerOp(ops[i], h, true);
            assertEq(s.headerHash, h);
            assertEq(s.leafIndex, i);
            assertEq(s.path.length, depth);
        }
        assertEq(agg.aggregateSignatures(ops), abi.encode(h));
        agg.validateSignatures(ops, abi.encode(h));
    }

    function _depth(uint256 n) private pure returns (uint256 d) {
        while ((uint256(1) << d) < n) {
            ++d;
        }
    }

    /// @dev Unpaired nodes are hashed with a zero sibling.
    function _buildTree(bytes32[] memory leaves) private pure returns (bytes32 root, bytes32[][] memory paths) {
        uint256 n = leaves.length;
        uint256 depth = _depth(n);
        paths = new bytes32[][](n);
        for (uint256 i; i < n; ++i) {
            paths[i] = new bytes32[](depth);
        }
        bytes32[] memory level = leaves;
        for (uint256 lvl; lvl < depth; ++lvl) {
            for (uint256 i; i < n; ++i) {
                uint256 sib = (i >> lvl) ^ 1;
                paths[i][lvl] = sib < level.length ? level[sib] : bytes32(0);
            }
            bytes32[] memory next = new bytes32[]((level.length + 1) / 2);
            for (uint256 j; j < next.length; ++j) {
                bytes32 right = 2 * j + 1 < level.length ? level[2 * j + 1] : bytes32(0);
                next[j] = _inner(level[2 * j], right);
            }
            level = next;
        }
        root = level[0];
    }

    function _refUserOpHash(PackedUserOperation memory op) private view returns (bytes32) {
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

    function _refLeafNode(PackedUserOperation memory op, bytes32[] memory keys) private view returns (bytes32) {
        bytes32 leaf = keccak256(
            abi.encode(
                V_OP_TAG,
                _refUserOpHash(op),
                op.sender,
                op.nonce,
                uint8(1),
                uint8(keys.length),
                keccak256(abi.encode(keys))
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    function _inner(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function _sig(bytes32 h, uint256 leafIndex, bytes32[] memory keys, bytes32[] memory path)
        private
        pure
        returns (bytes memory)
    {
        return abi.encode(h, uint32(leafIndex), uint8(1), VALID_UNTIL, keys, path);
    }

    function _sigFull(
        bytes32 h,
        uint32 leafIndex,
        uint8 schemeId,
        uint48 validUntil,
        bytes32[] memory keys,
        bytes32[] memory path
    ) private pure returns (bytes memory) {
        return abi.encode(h, leafIndex, schemeId, validUntil, keys, path);
    }

    function _clone(PackedUserOperation memory op) private pure returns (PackedUserOperation memory) {
        return PackedUserOperation(
            op.sender,
            op.nonce,
            op.initCode,
            op.callData,
            op.accountGasLimits,
            op.preVerificationGas,
            op.gasFees,
            op.paymasterAndData,
            op.signature
        );
    }

    /// @dev Changes one hashed userOp field and keeps the signature.
    function _mutate(PackedUserOperation memory op, uint256 field) private pure returns (PackedUserOperation memory c) {
        c = _clone(op);
        if (field == 0) c.sender = address(uint160(op.sender) ^ 1);
        else if (field == 1) c.nonce = op.nonce + 1;
        else if (field == 2) c.initCode = hex"00";
        else if (field == 3) c.callData = bytes.concat(op.callData, hex"00");
        else if (field == 4) c.accountGasLimits = bytes32(uint256(op.accountGasLimits) + 1);
        else if (field == 5) c.preVerificationGas = op.preVerificationGas + 1;
        else if (field == 6) c.gasFees = bytes32(uint256(op.gasFees) + 1);
        else c.paymasterAndData = hex"00";
    }

    function _expectOpRevert(PackedUserOperation memory op, bytes memory err) private {
        vm.expectRevert(err);
        agg.validateUserOpSignature(op);
    }

    function _expectSigRevert(PackedUserOperation memory op, bytes memory sig, bytes memory err) private {
        PackedUserOperation memory c = _clone(op);
        c.signature = sig;
        vm.expectRevert(err);
        agg.validateUserOpSignature(c);
    }

    function _expectMalformed(PackedUserOperation memory op, bytes memory sig, uint8 reason) private {
        _expectSigRevert(op, sig, abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, reason));
    }

    function _withWord(bytes memory data, uint256 offset, uint256 value) private pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), offset), value)
        }
    }

    function _withByte(bytes memory data, uint256 index, bytes1 value) private pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = value;
    }

    function _truncate(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }

    function _truncatePath(bytes32[] memory path, uint256 length) private pure returns (bytes32[] memory out) {
        out = new bytes32[](length);
        for (uint256 i; i < length; ++i) {
            out[i] = path[i];
        }
    }
}
