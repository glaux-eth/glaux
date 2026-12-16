// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IAggregator as ReferenceAggregator} from "account-abstraction/interfaces/IAggregator.sol";
// Imported so that a run filtered to this file still builds the artifact that deployCodeTo reads.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {IAggregator, IStarkBatchVerifier, StarkBatchAggregator} from "../../src/modules/StarkBatchAggregator.sol";

/// @dev EntryPoint v0.7 `getUserOpHash`, declared over the repository's selector-identical PackedUserOperation.
interface IEntryPointUserOpHash {
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts any proof whose first word is the publicly computable public-inputs hash.
contract ProdMockStarkVerifier is IStarkBatchVerifier {
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external pure returns (bool) {
        return proof.length >= 32 && bytes32(proof[:32]) == publicInputsHash;
    }
}

/// @dev Exposes the internal commitment helpers of the production contract to the golden-vector checks.
contract StarkBatchAggregatorProdHarness is StarkBatchAggregator {
    constructor(
        address entryPoint,
        IStarkBatchVerifier verifier,
        bytes32 verifierHash,
        bytes32 programId,
        uint256 sigPrefixLength,
        uint8 schemeId
    ) StarkBatchAggregator(entryPoint, verifier, verifierHash, programId, sigPrefixLength, schemeId) {}

    function verifyPerOp(PackedUserOperation calldata userOp, bytes32 expected, bool bound)
        external
        view
        returns (PerOpSignature memory)
    {
        return _verifyPerOp(userOp, expected, bound);
    }

    function opLeaf(bytes32 opHash, address sender, uint256 nonce, uint8 schemeId, bytes32[] calldata keyIds)
        external
        pure
        returns (bytes32)
    {
        return _opLeaf(opHash, sender, nonce, schemeId, keyIds);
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

abstract contract StarkProdBase is Test {
    uint256 internal constant REPEAT = type(uint256).max / 0xff; // 0x0101...01

    // Golden inputs (docs/pq-stark-aggregator-spec.md §7).
    uint64 internal constant CHAIN_ID = 1;
    bytes32 internal constant PK0 = bytes32(REPEAT * 0x11);
    bytes32 internal constant PK1 = bytes32(REPEAT * 0x22);
    bytes32 internal constant G_USER_OP_HASH = bytes32(REPEAT * 0xaa);
    address internal constant G_SENDER = 0x1000000000000000000000000000000000000001;
    uint256 internal constant G_NONCE = 7;
    address internal constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address internal constant AGG = 0x2000000000000000000000000000000000000002;
    uint48 internal constant VALID_UNTIL = 1_800_000_000;
    bytes32 internal constant PROGRAM_ID = bytes32(REPEAT * 0xbb);
    uint256 internal constant NOW = VALID_UNTIL - 1 days;

    // Golden outputs.
    bytes32 internal constant V_OP_TAG = 0x04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556;
    bytes32 internal constant V_HEADER_TAG = 0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244;
    bytes32 internal constant V_SIG_TAG = 0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1;
    bytes32 internal constant V_KEY_ID_0 = 0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816;
    bytes32 internal constant V_KEY_ID_1 = 0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59;
    bytes32 internal constant V_SIGNER_SET_HASH = 0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5;
    bytes32 internal constant V_OP_DIGEST = 0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a;
    bytes32 internal constant V_OP_LEAF = 0x138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970;
    bytes32 internal constant V_LEAF_NODE_0 = 0x6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591;
    bytes32 internal constant V_INNER_LEAF0_ZERO = 0x5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652;
    bytes32 internal constant V_HEADER_HASH = 0x94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954;

    string internal constant HARNESS = "StarkBatchAggregatorProd.t.sol:StarkBatchAggregatorProdHarness";

    ProdMockStarkVerifier internal verifier;
    StarkBatchAggregatorProdHarness internal agg;

    function setUp() public virtual {
        vm.chainId(CHAIN_ID);
        vm.warp(NOW);
        // Artifacts keep the creation code of the harness out of every test contract.
        verifier = ProdMockStarkVerifier(deployCode("StarkBatchAggregatorProd.t.sol:ProdMockStarkVerifier"));
        agg = _harnessAt(AGG, 0, 1);
    }

    /// @dev The golden header names AGG as its aggregator, so the runtime (immutables included) is placed there.
    function _harnessAt(address where, uint256 prefix, uint8 schemeId)
        internal
        returns (StarkBatchAggregatorProdHarness)
    {
        address impl = deployCode(
            HARNESS,
            abi.encode(ENTRY_POINT, address(verifier), address(verifier).codehash, PROGRAM_ID, prefix, schemeId)
        );
        vm.etch(where, impl.code);
        return StarkBatchAggregatorProdHarness(where);
    }

    function _goldenHeader() internal pure returns (StarkBatchAggregator.BatchHeader memory) {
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

    function _rawHeader(address aggregator, uint64 seq, bytes32 prev, uint32 opCount, bytes32 root)
        internal
        view
        returns (StarkBatchAggregator.BatchHeader memory)
    {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: uint64(block.chainid),
            entryPoint: ENTRY_POINT,
            aggregator: aggregator,
            batchSeq: seq,
            prevHeaderHash: prev,
            opCount: opCount,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    /// @dev A standalone header for this root.
    function _next(StarkBatchAggregatorProdHarness a, uint32 opCount, bytes32 root)
        internal
        view
        returns (StarkBatchAggregator.BatchHeader memory)
    {
        return _rawHeader(address(a), 1, bytes32(0), opCount, root);
    }

    /// @dev Reference public-inputs hash, computed independently of the contract.
    function _proof(StarkBatchAggregator.BatchHeader memory h) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(h)))));
    }

    function _submitNext(StarkBatchAggregatorProdHarness a, uint32 opCount, bytes32 root) internal returns (bytes32) {
        StarkBatchAggregator.BatchHeader memory h = _next(a, opCount, root);
        return a.submitBatch(h, _proof(h));
    }

    function _expectHeaderRevert(StarkBatchAggregator.BatchHeader memory h, uint8 field) internal {
        bytes memory proof = _proof(h);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.InvalidHeader.selector, field));
        agg.submitBatch(h, proof);
    }

    function _keys(uint256 n) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](n);
        if (n > 0) k[0] = V_KEY_ID_0;
        if (n > 1) k[1] = V_KEY_ID_1;
    }

    function _op(address sender, uint256 nonce) internal pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = abi.encodeWithSelector(bytes4(0xb61d27f6), address(0xBEEF), nonce, hex"");
        op.accountGasLimits = bytes32((uint256(150_000) << 128) | 100_000);
        op.preVerificationGas = 60_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _makeOps(uint256 n, uint256 salt) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](n);
        for (uint256 i; i < n; ++i) {
            ops[i] = _op(address(uint160(0x1000 + salt + i)), G_NONCE + i);
        }
    }

    /// @dev Opaque account envelope placed before the canonical encoding when `a` expects one.
    function _envelope(StarkBatchAggregatorProdHarness a) internal view returns (bytes memory) {
        if (a.SIG_PREFIX_LENGTH() == 0) return "";
        return abi.encodePacked(bytes20(uint160(0xE0E0)), keccak256("glaux.test.envelope"), bytes8(uint64(9)));
    }

    /// @dev Builds the tree, registers the next header and writes each operation's signature.
    /// Operation i uses one key when i is even and two keys when i is odd.
    function _registerBatch(StarkBatchAggregatorProdHarness a, PackedUserOperation[] memory ops)
        internal
        returns (bytes32 h)
    {
        uint8 schemeId = a.SCHEME_ID();
        uint256 n = ops.length;
        bytes32[] memory leaves = new bytes32[](n);
        bytes32[][] memory keySets = new bytes32[][](n);
        for (uint256 i; i < n; ++i) {
            keySets[i] = _keys(1 + (i % 2));
            leaves[i] = _refLeafNode(ops[i], keySets[i], schemeId);
        }
        (bytes32 root, bytes32[][] memory paths) = _buildTree(leaves);
        h = _submitNext(a, uint32(n), root);
        bytes memory envelope = _envelope(a);
        for (uint256 i; i < n; ++i) {
            ops[i].signature =
                bytes.concat(envelope, _sigFull(h, uint32(i), schemeId, VALID_UNTIL, keySets[i], paths[i]));
        }
    }

    function _registeredBatch(uint256 n) internal returns (PackedUserOperation[] memory ops, bytes32 h) {
        ops = _makeOps(n, 0);
        h = _registerBatch(agg, ops);
    }

    function _depth(uint256 n) private pure returns (uint256 d) {
        while ((uint256(1) << d) < n) {
            ++d;
        }
    }

    /// @dev Pad the leaf level to a power of two. Empty subtrees are hashes of their padded children.
    function _buildTree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory paths) {
        uint256 n = leaves.length;
        uint256 depth = _depth(n);
        bytes32[] memory level = new bytes32[](uint256(1) << depth);
        paths = new bytes32[][](n);
        for (uint256 i; i < n; ++i) {
            level[i] = leaves[i];
            paths[i] = new bytes32[](depth);
        }
        for (uint256 lvl; lvl < depth; ++lvl) {
            for (uint256 i; i < n; ++i) {
                paths[i][lvl] = level[(i >> lvl) ^ 1];
            }
            bytes32[] memory up = new bytes32[](level.length / 2);
            for (uint256 j; j < up.length; ++j) {
                bytes32 right = level[2 * j + 1];
                up[j] = _inner(level[2 * j], right);
            }
            level = up;
        }
        root = level[0];
    }

    function _refUserOpHash(PackedUserOperation memory op) internal view returns (bytes32) {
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

    function _refLeafNode(PackedUserOperation memory op, bytes32[] memory keys, uint8 schemeId)
        internal
        view
        returns (bytes32)
    {
        bytes32 leaf = keccak256(
            abi.encode(
                V_OP_TAG,
                _refUserOpHash(op),
                op.sender,
                op.nonce,
                schemeId,
                uint8(keys.length),
                keccak256(abi.encode(keys))
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    function _inner(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), left, right));
    }

    function _sig(bytes32 h, uint256 leafIndex, bytes32[] memory keys, bytes32[] memory path)
        internal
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
    ) internal pure returns (bytes memory) {
        return abi.encode(h, leafIndex, schemeId, validUntil, keys, path);
    }

    function _clone(PackedUserOperation memory op) internal pure returns (PackedUserOperation memory) {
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

    function _expectOpRevert(PackedUserOperation memory op, bytes memory err) internal {
        vm.expectRevert(err);
        agg.validateUserOpSignature(op);
    }

    function _expectSigRevert(PackedUserOperation memory op, bytes memory sig, bytes memory err) internal {
        PackedUserOperation memory c = _clone(op);
        c.signature = sig;
        vm.expectRevert(err);
        agg.validateUserOpSignature(c);
    }

    function _withByte(bytes memory data, uint256 index, bytes1 value) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = value;
    }

    function _withWord(bytes memory data, uint256 offset, uint256 value) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), offset), value)
        }
    }

    function _truncate(bytes memory data, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }

    function _truncatePath(bytes32[] memory path, uint256 length) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](length);
        for (uint256 i; i < length; ++i) {
            out[i] = path[i];
        }
    }
}

contract StarkProdVectorsTest is StarkProdBase {
    function test_tagsMatchGoldenVectors() public view {
        assertEq(keccak256("glaux.stark.op.v1"), V_OP_TAG);
        assertEq(keccak256("glaux.stark.header.v1"), V_HEADER_TAG);
        assertEq(keccak256("glaux.stark.sig.v1"), V_SIG_TAG);
        assertEq(agg.OP_TAG(), V_OP_TAG);
        assertEq(agg.HEADER_TAG(), V_HEADER_TAG);
        assertEq(agg.SIG_TAG(), V_SIG_TAG);
    }

    /// @dev keyId(pk) = keccak256(pk); opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash)).
    function test_keyCommitmentsAndDigestMatchGoldenVectors() public pure {
        assertEq(keccak256(abi.encodePacked(PK0)), V_KEY_ID_0);
        assertEq(keccak256(abi.encodePacked(PK1)), V_KEY_ID_1);
        assertLt(uint256(V_KEY_ID_0), uint256(V_KEY_ID_1), "golden key ids are sorted");
        assertEq(keccak256(abi.encode(_keys(2))), V_SIGNER_SET_HASH);
        assertEq(keccak256(abi.encode(V_SIG_TAG, G_USER_OP_HASH, V_SIGNER_SET_HASH)), V_OP_DIGEST);
    }

    function test_leafAndNodesMatchGoldenVectors() public view {
        StarkBatchAggregator.OpCommitment memory c =
            StarkBatchAggregator.OpCommitment(G_USER_OP_HASH, G_SENDER, G_NONCE, 1, 2, V_SIGNER_SET_HASH);
        assertEq(keccak256(abi.encode(V_OP_TAG, c)), V_OP_LEAF);
        assertEq(agg.opLeaf(G_USER_OP_HASH, G_SENDER, G_NONCE, 1, _keys(2)), V_OP_LEAF);
        assertEq(agg.leafNode(V_OP_LEAF), V_LEAF_NODE_0);
        assertEq(agg.innerNode(V_LEAF_NODE_0, bytes32(0)), V_INNER_LEAF0_ZERO);
        assertEq(_inner(V_LEAF_NODE_0, bytes32(0)), V_INNER_LEAF0_ZERO);
    }

    function test_goldenHeaderHashPublicInputsAndRegistration() public {
        StarkBatchAggregator.BatchHeader memory h = _goldenHeader();
        bytes memory publicValues = abi.encode(h);
        assertEq(publicValues.length, 352, "publicValues length");
        assertEq(keccak256(abi.encode(V_HEADER_TAG, h)), V_HEADER_HASH);
        assertEq(agg.hashHeader(h), V_HEADER_HASH);
        assertEq(agg.publicInputsHash(h), keccak256(abi.encode(PROGRAM_ID, keccak256(publicValues))));
        assertEq(abi.encodePacked(agg.publicInputsHash(h)), _proof(h));

        vm.expectEmit(true, false, false, true, AGG);
        emit StarkBatchAggregator.BatchSubmitted(V_HEADER_HASH, h);
        assertEq(agg.submitBatch(h, _proof(h)), V_HEADER_HASH);

        (bytes32 root, uint32 opCount, uint48 validUntil) = agg.batches(V_HEADER_HASH);
        assertEq(root, V_LEAF_NODE_0);
        assertEq(opCount, 1);
        assertEq(validUntil, VALID_UNTIL);
    }

    function test_constantsImmutablesAndReferenceInterface() public view {
        assertEq(agg.HEADER_VERSION(), 1);
        assertEq(agg.MAX_BATCH_SIZE(), 65_536);
        assertEq(agg.MAX_BATCH_TTL(), 7 days);
        assertEq(agg.SCHEME_ID(), 1);
        assertEq(agg.ENTRY_POINT(), ENTRY_POINT);
        assertEq(address(agg.VERIFIER()), address(verifier));
        assertEq(agg.VERIFIER_HASH(), address(verifier).codehash);
        assertEq(agg.PROGRAM_ID(), PROGRAM_ID);
        assertEq(agg.SIG_PREFIX_LENGTH(), 0);
        // The local declaration keeps src/ self-contained and must stay selector-identical to EntryPoint v0.7.
        assertEq(type(IAggregator).interfaceId, type(ReferenceAggregator).interfaceId);
        assertEq(IAggregator.validateSignatures.selector, ReferenceAggregator.validateSignatures.selector);
        assertEq(IAggregator.validateUserOpSignature.selector, ReferenceAggregator.validateUserOpSignature.selector);
        assertEq(IAggregator.aggregateSignatures.selector, ReferenceAggregator.aggregateSignatures.selector);
    }
}

/// @dev Uses `new` so that constructor reverts surface as custom errors; it embeds only the production creation code.
contract StarkProdConstructorTest is Test {
    address internal constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 internal constant PROGRAM = keccak256("glaux.test.stark.program");

    function test_constructorPinsEntryPointProgramAndVerifierCode() public {
        ProdMockStarkVerifier v = new ProdMockStarkVerifier();
        bytes32 hash = address(v).codehash;
        bytes4 bad = StarkBatchAggregator.InvalidConfiguration.selector;

        vm.expectRevert(bad);
        new StarkBatchAggregator(address(0), v, hash, PROGRAM, 0, 1);
        vm.expectRevert(bad);
        new StarkBatchAggregator(EP, v, hash, bytes32(0), 0, 1);
        vm.expectRevert(bad);
        new StarkBatchAggregator(EP, IStarkBatchVerifier(address(0)), bytes32(0), PROGRAM, 0, 1);
        // An address without code, a wrong pin, and an EIP-7702 delegation designator.
        vm.expectRevert(bad);
        new StarkBatchAggregator(EP, IStarkBatchVerifier(address(0xBEEF)), keccak256(""), PROGRAM, 0, 1);
        vm.expectRevert(bad);
        new StarkBatchAggregator(EP, v, bytes32(uint256(hash) ^ 1), PROGRAM, 0, 1);
        address delegated = address(0xD7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(v)));
        vm.expectRevert(bad);
        new StarkBatchAggregator(EP, IStarkBatchVerifier(delegated), delegated.codehash, PROGRAM, 0, 1);

        StarkBatchAggregator a = new StarkBatchAggregator(EP, v, hash, PROGRAM, 60, 1);
        assertEq(a.ENTRY_POINT(), EP);
        assertEq(address(a.VERIFIER()), address(v));
        assertEq(a.VERIFIER_HASH(), hash);
        assertEq(a.PROGRAM_ID(), PROGRAM);
        assertEq(a.SIG_PREFIX_LENGTH(), 60);
    }

    function test_constructorPinsSupportedSchemesOnly() public {
        ProdMockStarkVerifier v = new ProdMockStarkVerifier();
        bytes32 hash = address(v).codehash;
        StarkBatchAggregator slh = new StarkBatchAggregator(EP, v, hash, PROGRAM, 0, 1);
        StarkBatchAggregator spx = new StarkBatchAggregator(EP, v, hash, PROGRAM, 0, 3);
        assertEq(slh.SCHEME_ID(), 1);
        assertEq(spx.SCHEME_ID(), 3);
        uint8[4] memory invalid = [uint8(0), 2, 4, 255];
        for (uint256 i; i < invalid.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.UnsupportedScheme.selector, invalid[i]));
            new StarkBatchAggregator(EP, v, hash, PROGRAM, 0, invalid[i]);
        }
    }

    function test_largePrefixRejectsShortSignature() public {
        ProdMockStarkVerifier v = new ProdMockStarkVerifier();
        StarkBatchAggregator a = new StarkBatchAggregator(EP, v, address(v).codehash, PROGRAM, type(uint256).max, 1);
        PackedUserOperation memory op;
        op.signature = new bytes(192);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(1)));
        a.validateUserOpSignature(op);
    }

    /// @dev Deployment limits apply to the release build. Coverage produces separate unoptimized bytecode.
    function test_runtimeFitsEip170() public view {
        if (vm.isContext(VmSafe.ForgeContext.Coverage)) return;
        bytes memory runtime = vm.getDeployedCode("StarkBatchAggregator.sol:StarkBatchAggregator");
        assertGt(runtime.length, 0);
        assertLe(runtime.length, 24_576, "StarkBatchAggregator runtime above EIP-170");
        assertLe(vm.getCode("StarkBatchAggregator.sol:StarkBatchAggregator").length + 6 * 32, 49_152);
    }
}

contract StarkProdSchemeTest is StarkProdBase {
    function test_p2spxBatchAndSchemeIsolation() public {
        StarkBatchAggregatorProdHarness spx = _harnessAt(address(0x3333), 0, 3);
        PackedUserOperation[] memory ops = _makeOps(2, 0);
        bytes32 h = _registerBatch(spx, ops);
        for (uint256 i; i < ops.length; ++i) {
            assertEq(spx.validateUserOpSignature(ops[i]), ops[i].signature);
        }
        assertEq(spx.aggregateSignatures(ops), abi.encode(h));
        spx.validateSignatures(ops, abi.encode(h));

        // Keep the registered header and all other fields intact in each direction.
        ops[0].signature = _withByte(ops[0].signature, 95, 0x01);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.UnsupportedScheme.selector, uint8(1)));
        spx.validateUserOpSignature(ops[0]);
        _registerBatch(agg, ops);
        ops[0].signature = _withByte(ops[0].signature, 95, 0x03);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.UnsupportedScheme.selector, uint8(3)));
        agg.validateUserOpSignature(ops[0]);
    }

    /// @dev glaux-eth/pq-stark-prover V1 n1_single_op.
    function test_p2spxProverPublicInputsHash() public {
        StarkBatchAggregator.BatchHeader memory h = _goldenHeader();
        h.entryPoint = 0x1111111111111111111111111111111111111111;
        h.aggregator = 0x2222222222222222222222222222222222222222;
        h.programId = 0xf532a720a6f0e63d444afcb4a7bba5d38588a1d44a44f9e9e21297bcbf2aa626;
        h.merkleBatchRoot = 0xa9fdc3381dc7ea1b67ff64d80d673f26714442be911fcd1910ddc560577ef6e7;
        h.validUntil = 0x6b49d200;
        StarkBatchAggregator spx =
            new StarkBatchAggregator(h.entryPoint, verifier, address(verifier).codehash, h.programId, 0, 3);
        assertEq(spx.publicInputsHash(h), 0xbbb0f511b5cb1340170449acd7817e35a56be5e121acbe58434872dca0b8f07f);
    }
}

contract StarkProdSubmissionTest is StarkProdBase {
    function test_independentBatchesCanShareSequenceNumber() public {
        StarkBatchAggregator.BatchHeader memory h1 =
            _rawHeader(AGG, 17, keccak256("first parent"), 1, bytes32(uint256(1)));
        StarkBatchAggregator.BatchHeader memory h2 =
            _rawHeader(AGG, 17, keccak256("other parent"), 1, bytes32(uint256(2)));
        bytes memory proof1 = _proof(h1);
        bytes memory proof2 = _proof(h2);
        bytes32 hash2 = agg.submitBatch(h2, proof2);
        bytes32 hash1 = agg.submitBatch(h1, proof1);
        assertNotEq(hash1, hash2);
        assertEq(abi.encode(h1).length, 352);
        h1.prevHeaderHash = h2.prevHeaderHash;
        assertNotEq(agg.hashHeader(h1), hash1);
        assertNotEq(abi.encodePacked(agg.publicInputsHash(h1)), proof1);
        (, uint32 opCount1,) = agg.batches(hash1);
        (, uint32 opCount2,) = agg.batches(hash2);
        assertEq(opCount1, 1);
        assertEq(opCount2, 1);
    }

    function test_duplicateReturnsBeforeProofVerification() public {
        StarkBatchAggregator.BatchHeader memory h = _next(agg, 1, bytes32(uint256(1)));
        bytes32 hash = agg.submitBatch(h, _proof(h));
        vm.record();
        vm.expectCall(address(agg.VERIFIER()), abi.encodePacked(IStarkBatchVerifier.verifyProof.selector), 0);
        assertEq(agg.submitBatch(h, ""), hash);
        (, bytes32[] memory writes) = vm.accesses(address(agg));
        assertEq(writes.length, 0);
    }

    function test_headerFieldGuards() public {
        StarkBatchAggregator.BatchHeader memory h;

        h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        h.version = 2;
        _expectHeaderRevert(h, 1);

        h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        h.chainId = 5;
        _expectHeaderRevert(h, 2);

        h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        h.entryPoint = address(0xE4337);
        _expectHeaderRevert(h, 3);

        _expectHeaderRevert(_rawHeader(address(verifier), 1, bytes32(0), 1, bytes32(uint256(1))), 4);

        h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        h.programId = bytes32(uint256(PROGRAM_ID) ^ 1);
        _expectHeaderRevert(h, 5);

        _expectHeaderRevert(_rawHeader(AGG, 0, bytes32(0), 1, bytes32(uint256(1))), 6);
        _expectHeaderRevert(_rawHeader(AGG, 1, bytes32(0), 0, bytes32(uint256(1))), 8);
        _expectHeaderRevert(_rawHeader(AGG, 1, bytes32(0), 65_537, bytes32(uint256(1))), 8);
        _expectHeaderRevert(_rawHeader(AGG, 1, bytes32(0), 1, bytes32(0)), 9);

        h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        h.validUntil = uint48(NOW);
        _expectHeaderRevert(h, 10);
        h.validUntil = uint48(NOW - 1);
        _expectHeaderRevert(h, 10);
        h.validUntil = uint48(NOW + 7 days + 1);
        _expectHeaderRevert(h, 10);

        // The window excludes the current timestamp and includes now + MAX_BATCH_TTL.
        h.validUntil = uint48(NOW + 7 days);
        agg.submitBatch(h, _proof(h));
    }

    /// @dev Forged proofs and every misbehaving verifier reply revert with zero storage writes.
    function test_onlyAnExactTrueVerdictRegisters() public {
        StarkBatchAggregator.BatchHeader memory h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        bytes memory good = _proof(h);
        bytes32 hh = agg.hashHeader(h);

        bytes[] memory forged = new bytes[](5);
        forged[0] = _withByte(good, 31, good[31] ^ 0x01);
        forged[1] = _truncate(good, 31);
        forged[2] = "";
        forged[3] = abi.encodePacked(keccak256(abi.encode(bytes32(uint256(PROGRAM_ID) ^ 1), keccak256(abi.encode(h)))));
        forged[4] = _proof(_rawHeader(AGG, 1, bytes32(0), 2, bytes32(uint256(1))));
        for (uint256 i; i < forged.length; ++i) {
            _expectRejectedWithoutWrites(h, forged[i]);
        }

        vm.mockCallRevert(address(verifier), bytes(""), bytes("verifier fault"));
        _expectRejectedWithoutWrites(h, good);
        vm.clearMockedCalls();
        vm.mockCallRevert(address(verifier), bytes(""), abi.encode(true));
        _expectRejectedWithoutWrites(h, good);
        vm.clearMockedCalls();

        bytes[5] memory replies = [
            bytes(""),
            abi.encodePacked(uint8(1)),
            abi.encode(uint256(2)),
            bytes.concat(abi.encode(true), hex"00"),
            abi.encode(true, true)
        ];
        for (uint256 i; i < replies.length; ++i) {
            vm.mockCall(address(verifier), bytes(""), replies[i]);
            _expectRejectedWithoutWrites(h, good);
            vm.clearMockedCalls();
        }

        (bytes32 root, uint32 opCount, uint48 validUntil) = agg.batches(hh);
        assertEq(root, bytes32(0));
        assertEq(opCount, 0);
        assertEq(validUntil, 0);

        vm.expectCall(
            address(verifier), abi.encodeCall(IStarkBatchVerifier.verifyProof, (agg.publicInputsHash(h), good))
        );
        assertEq(agg.submitBatch(h, good), hh);
    }

    /// @dev The pinned verifier code is re-checked on every submission.
    function test_verifierCodeChangeFailsClosed() public {
        StarkBatchAggregator.BatchHeader memory h = _rawHeader(AGG, 1, bytes32(0), 1, bytes32(uint256(1)));
        bytes memory code = address(verifier).code;

        vm.etch(address(verifier), hex"00");
        vm.expectRevert(StarkBatchAggregator.VerifierUnavailable.selector);
        agg.submitBatch(h, _proof(h));

        vm.etch(address(verifier), hex"");
        vm.expectRevert(StarkBatchAggregator.VerifierUnavailable.selector);
        agg.submitBatch(h, _proof(h));

        vm.etch(address(verifier), code);
        agg.submitBatch(h, _proof(h));
    }

    function _expectRejectedWithoutWrites(StarkBatchAggregator.BatchHeader memory h, bytes memory proof) private {
        vm.record();
        vm.expectRevert(StarkBatchAggregator.InvalidBatchProof.selector);
        agg.submitBatch(h, proof);
        (, bytes32[] memory writes) = vm.accesses(AGG);
        assertEq(writes.length, 0, "storage written before the proof check");
    }
}

contract StarkProdMerkleTest is StarkProdBase {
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

    function test_depth3_fiveLeavesPadBeforeHashing() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _roundTrip(5, 3);
        StarkBatchAggregator.PerOpSignature memory s = agg.verifyPerOp(ops[4], h, true);
        assertEq(s.path[0], bytes32(0));
        assertEq(s.path[1], _inner(bytes32(0), bytes32(0)));
    }

    function test_depth16_maxBatch() public {
        PackedUserOperation memory op = _op(G_SENDER, G_NONCE);
        bytes32[] memory keys = _keys(2);
        uint32 leafIndex = 0xA5C3;
        bytes32[] memory path = new bytes32[](16);
        bytes32 node = _refLeafNode(op, keys, 1);
        for (uint256 lvl; lvl < 16; ++lvl) {
            path[lvl] = keccak256(abi.encode("glaux.test.sibling", lvl));
            node = ((leafIndex >> lvl) & 1) == 0 ? _inner(node, path[lvl]) : _inner(path[lvl], node);
        }
        uint32 maxSize = agg.MAX_BATCH_SIZE();
        assertEq(agg.ceilLog2(maxSize), 16);
        bytes32 h = _submitNext(agg, maxSize, node);

        op.signature = _sig(h, leafIndex, keys, path);
        assertEq(op.signature.length, 832, "two keys at depth 16");
        assertEq(agg.validateUserOpSignature(op), op.signature);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        assertEq(agg.aggregateSignatures(ops), abi.encode(h));
        agg.validateSignatures(ops, abi.encode(h));

        // Each index bit selects the fold order.
        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);
        _expectSigRevert(op, _sig(h, leafIndex ^ 1, keys, path), badRoot);
        _expectSigRevert(op, _sig(h, leafIndex ^ 0x8000, keys, path), badRoot);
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
}

contract StarkProdEncodingTest is StarkProdBase {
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

        // A packed (non-ABI) encoding of the same fields is too short for the head.
        _expectMalformed(op, abi.encodePacked(h, uint32(0), uint8(1), VALID_UNTIL, _keys(1)[0], bytes32(0)), 1);

        // The same rejection reaches the aggregate hooks.
        PackedUserOperation[] memory one = new PackedUserOperation[](1);
        one[0] = _clone(op);
        one[0].signature = _withByte(good, 64, 0x80);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(7)));
        agg.validateSignatures(one, abi.encode(h));
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(7)));
        agg.aggregateSignatures(one);
    }

    /// @dev With a 60-byte account envelope the aggregator skips exactly that many opaque bytes and applies every
    /// canonical rule to the remainder. The leaf does not hash the signature, so the envelope cannot move it.
    function test_envelopeIsOpaqueAndTheCanonicalTailStaysStrict() public {
        StarkBatchAggregatorProdHarness env = _harnessAt(address(0x3000000000000000000000000000000000000003), 60, 1);
        PackedUserOperation[] memory ops = _makeOps(2, 0x300);
        bytes32 h = _registerBatch(env, ops);
        PackedUserOperation memory op = _clone(ops[0]);
        bytes memory good = op.signature;
        assertEq(good.length, 60 + 320);

        // ERC-7766: the replacement signature is the input, envelope included.
        assertEq(env.validateUserOpSignature(op), good);
        assertEq(env.aggregateSignatures(ops), abi.encode(h));
        env.validateSignatures(ops, abi.encode(h));

        // Any 60 envelope bytes verify.
        bytes memory canonical = new bytes(320);
        for (uint256 i; i < 320; ++i) {
            canonical[i] = good[60 + i];
        }
        op.signature = bytes.concat(new bytes(60), canonical);
        assertEq(env.validateUserOpSignature(op), op.signature);

        // Missing envelope: the head check counts the envelope, then the shifted words fail the offset rule.
        op.signature = _truncate(good, 251);
        _expectMalformedOn(env, op, 1);
        op.signature = _truncate(good, 252);
        _expectMalformedOn(env, op, 3);
        op.signature = canonical;
        _expectMalformedOn(env, op, 2);
        // Dirty high bits and trailing bytes after the envelope.
        op.signature = _withByte(good, 60 + 32, 0x01);
        _expectMalformedOn(env, op, 7);
        op.signature = bytes.concat(good, hex"00");
        _expectMalformedOn(env, op, 6);
        // The aggregator without an envelope rejects the enveloped form.
        op.signature = good;
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, uint8(2)));
        agg.validateUserOpSignature(op);
    }

    function _expectMalformed(PackedUserOperation memory op, bytes memory sig, uint8 reason) private {
        _expectSigRevert(op, sig, abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, reason));
    }

    function _expectMalformedOn(StarkBatchAggregatorProdHarness a, PackedUserOperation memory op, uint8 reason)
        private
    {
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, reason));
        a.validateUserOpSignature(op);
    }
}

contract StarkProdVerificationTest is StarkProdBase {
    function test_headerBinding() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        // The expected-header binding applies only when requested.
        bytes32 wrong = bytes32(uint256(h) ^ 1);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.verifyPerOp(op, wrong, true);
        agg.verifyPerOp(op, wrong, false);

        // Unregistered header.
        _expectSigRevert(
            op, _sig(wrong, 0, keys, path), abi.encodeWithSelector(StarkBatchAggregator.UnknownBatch.selector, wrong)
        );
    }

    function test_batchRecordAndScheme() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();
        bytes memory badExpiry = abi.encodeWithSelector(StarkBatchAggregator.ValidUntilMismatch.selector);
        bytes memory badIndex = abi.encodeWithSelector(StarkBatchAggregator.LeafIndexOutOfRange.selector);

        // validUntil must equal the registered value exactly, zero included.
        _expectSigRevert(op, _sigFull(h, 0, 1, VALID_UNTIL - 1, keys, path), badExpiry);
        _expectSigRevert(op, _sigFull(h, 0, 1, VALID_UNTIL + 1, keys, path), badExpiry);
        _expectSigRevert(op, _sigFull(h, 0, 1, 0, keys, path), badExpiry);
        // Leaf index bound.
        _expectSigRevert(op, _sig(h, 3, keys, path), badIndex);
        _expectSigRevert(op, _sig(h, type(uint32).max, keys, path), badIndex);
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

    function test_keySetShape() public {
        (PackedUserOperation memory op, bytes32 h,, bytes32[] memory path) = _negativeFixture();

        bytes memory badKeys = abi.encodeWithSelector(StarkBatchAggregator.InvalidKeySet.selector);
        _expectSigRevert(op, _sig(h, 0, new bytes32[](0), path), badKeys);
        _expectSigRevert(op, _sig(h, 0, new bytes32[](1), path), badKeys);
        bytes32[] memory zeroFirst = _keys(2);
        zeroFirst[0] = bytes32(0);
        _expectSigRevert(op, _sig(h, 0, zeroFirst, path), badKeys);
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

    function test_pathLength() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();

        bytes memory badPath = abi.encodeWithSelector(StarkBatchAggregator.InvalidPathLength.selector);
        _expectSigRevert(op, _sig(h, 0, keys, _truncatePath(path, 1)), badPath);
        _expectSigRevert(op, _sig(h, 0, keys, new bytes32[](0)), badPath);
        _expectSigRevert(op, _sig(h, 0, keys, new bytes32[](3)), badPath);
        _expectSigRevert(op, _sig(h, 0, keys, new bytes32[](17)), badPath);
    }

    function test_rootBindsPathIndexAndKeys() public {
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

    function test_rootBindsEveryHashedUserOpField() public {
        (PackedUserOperation memory op,,,) = _negativeFixture();
        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);
        for (uint256 field; field < 8; ++field) {
            _expectOpRevert(_mutate(op, field), badRoot);
        }
        // The signature itself is not hashed into the leaf, only decoded.
        agg.validateUserOpSignature(op);
    }

    function test_crossBatchAndChainBinding() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory keys, bytes32[] memory path) = _negativeFixture();
        bytes memory badRoot = abi.encodeWithSelector(StarkBatchAggregator.MerkleRootMismatch.selector);

        // A leaf from one batch does not verify against another batch's root.
        PackedUserOperation[] memory ops2 = _makeOps(3, 0x100);
        bytes32 h2 = _registerBatch(agg, ops2);
        _expectSigRevert(op, _sig(h2, 0, keys, path), badRoot);

        // The local userOpHash binds the chain id.
        vm.chainId(5);
        _expectOpRevert(op, badRoot);
        vm.chainId(CHAIN_ID);
        agg.verifyPerOp(op, h, true);
    }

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
}

contract StarkProdHooksTest is StarkProdBase {
    function test_erc7766BundlerFlowParity() public {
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
        bytes32 h2 = _registerBatch(agg, ops2);
        PackedUserOperation[] memory mixed = new PackedUserOperation[](2);
        (mixed[0], mixed[1]) = (ops[0], ops2[0]);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.aggregateSignatures(mixed);
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h));
        vm.expectRevert(StarkBatchAggregator.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h2));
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
        _expectHeaderRevert(_next(agg, 1, bytes32(uint256(1))), 10);
    }
}

contract StarkProdEntryPointTest is StarkProdBase {
    function test_userOpHashParityWithEntryPointV07() public {
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRY_POINT);

        PackedUserOperation memory op = _op(G_SENDER, G_NONCE);
        PackedUserOperation memory full = _op(address(0xC0FFEE), (uint256(42) << 64) | 3);
        full.initCode = abi.encodePacked(address(0xFAC7), hex"deadbeef");
        full.paymasterAndData = abi.encodePacked(address(0x9A7), uint128(1e5), uint128(2e5), hex"0102");
        full.signature = hex"c0ffee";

        uint64[4] memory chains = [uint64(1), 10, 8453, 11_155_111];
        for (uint256 i; i < chains.length; ++i) {
            vm.chainId(chains[i]);
            _assertUserOpHashParity(op);
            _assertUserOpHashParity(full);
        }

        // The signature field is excluded from the hash.
        bytes32 signedHash = agg.userOpHash(full);
        full.signature = hex"";
        assertEq(agg.userOpHash(full), signedHash);
    }

    function _assertUserOpHashParity(PackedUserOperation memory op) private view {
        bytes32 expected = IEntryPointUserOpHash(ENTRY_POINT).getUserOpHash(op);
        assertEq(agg.userOpHash(op), expected);
        assertEq(_refUserOpHash(op), expected);
    }
}
