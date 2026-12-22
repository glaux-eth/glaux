// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IAggregator as ReferenceAggregator} from "account-abstraction/interfaces/IAggregator.sol";
// Imported so that a run filtered to this file still builds the artifact that deployCodeTo reads.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxStarkDailyValidator} from "../../src/modules/GlauxStarkDailyValidator.sol";
import {IAggregator, IStarkBatchVerifier, StarkBatchAggregator} from "../../src/modules/StarkBatchAggregator.sol";
import {StarkBatchAggregatorV2} from "../../src/modules/StarkBatchAggregatorV2.sol";

/// @dev EntryPoint v0.7 `UserOpsPerAggregator`; the aggregator is ABI-encoded as an address.
struct V2AggregatedOps {
    PackedUserOperation[] userOps;
    address aggregator;
    bytes signature;
}

/// @dev Selector-identical subset of EntryPoint v0.7 over the repository's PackedUserOperation type.
interface IV2EntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function handleAggregatedOps(V2AggregatedOps[] calldata opsPerAggregator, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

/// @dev The `v2` commitments, rebuilt word by word from the BatchBridgeSlh memory layout of pq-stark-prover.
library StarkV2Reference {
    bytes32 internal constant PROGRAM_ID = keccak256("glaux.slh.sha2_128s.stark.v1.scheme1");

    function leafNode(bytes32 opHash, bytes32[] memory keyIds) internal pure returns (bytes32) {
        bytes32 set = keccak256(abi.encodePacked(uint256(32), keyIds.length, keyIds));
        bytes32 digest = keccak256(bytes.concat(keccak256("glaux.stark.sig.v1"), opHash, set));
        bytes32 leaf =
            keccak256(abi.encodePacked(keccak256("glaux.stark.op.v2"), digest, uint256(1), keyIds.length, set));
        return keccak256(bytes.concat(hex"00", leaf));
    }

    function inner(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return keccak256(bytes.concat(hex"01", left, right));
    }

    /// @dev Folds a full level in place. The length must be a power of two.
    function root(bytes32[] memory nodes) internal pure returns (bytes32) {
        for (uint256 size = nodes.length; size > 1; size /= 2) {
            for (uint256 i; i < size / 2; ++i) {
                nodes[i] = inner(nodes[2 * i], nodes[2 * i + 1]);
            }
        }
        return nodes[0];
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Checks the statement that pq-stark-prover binds, without any signature or proof check. The proof is
/// abi.encode(header) followed by one record per operation: userOpHash[32] || signerCount[1] || publicKey[32] each.
contract StarkV2StatementVerifierMock is IStarkBatchVerifier {
    uint256 private constant HEADER_LENGTH = 352;
    uint256 private constant MAX_SLOTS = 128;

    struct Scan {
        uint256 at;
        uint256 slots;
        bytes32[] opHashes;
        bytes32[] nodes;
    }

    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external pure returns (bool) {
        if (proof.length < HEADER_LENGTH || keccak256(proof[:HEADER_LENGTH]) != publicInputsHash) return false;
        if (uint256(_word(proof, 0)) != 2 || _word(proof, 288) != StarkV2Reference.PROGRAM_ID) return false;
        uint256 count = uint256(_word(proof, 192));
        if (count == 0 || count > MAX_SLOTS) return false;

        Scan memory s;
        s.at = HEADER_LENGTH;
        s.opHashes = new bytes32[](count);
        uint256 width = 1;
        while (width < count) {
            width *= 2;
        }
        s.nodes = new bytes32[](width);
        for (uint256 i; i < count; ++i) {
            if (!_record(proof, s, i)) return false;
        }
        return s.at == proof.length && StarkV2Reference.root(s.nodes) == _word(proof, 224);
    }

    function _record(bytes calldata proof, Scan memory s, uint256 i) private pure returns (bool) {
        uint256 at = s.at;
        if (proof.length < at + 33) return false;
        bytes32 opHash = _word(proof, at);
        uint256 signers = uint8(proof[at + 32]);
        s.at = at + 33 + 32 * signers;
        s.slots += signers;
        if (signers == 0 || signers > 2 || s.slots > MAX_SLOTS || proof.length < s.at) return false;
        if (_seen(s.opHashes, i, opHash)) return false;
        s.opHashes[i] = opHash;

        bytes32[] memory keyIds = new bytes32[](signers);
        for (uint256 j; j < signers; ++j) {
            keyIds[j] = keccak256(abi.encode(_word(proof, at + 33 + 32 * j)));
            if (j != 0 && keyIds[j] <= keyIds[j - 1]) return false;
        }
        s.nodes[i] = StarkV2Reference.leafNode(opHash, keyIds);
        return true;
    }

    function _seen(bytes32[] memory opHashes, uint256 count, bytes32 opHash) private pure returns (bool) {
        for (uint256 i; i < count; ++i) {
            if (opHashes[i] == opHash) return true;
        }
        return false;
    }

    function _word(bytes calldata data, uint256 offset) private pure returns (bytes32) {
        return bytes32(data[offset:offset + 32]);
    }
}

/// @dev Exposes the internal helpers of the production contract.
contract StarkV2Harness is StarkBatchAggregatorV2 {
    constructor(
        address entryPoint,
        IStarkBatchVerifier verifier,
        bytes32 verifierHash,
        bytes32 programId,
        uint16 sigPrefixLength
    ) StarkBatchAggregatorV2(entryPoint, verifier, verifierHash, programId, sigPrefixLength) {}

    function verifyPerOp(PackedUserOperation calldata userOp, bytes32 expected, bool bound)
        external
        view
        returns (PerOpSignature memory)
    {
        return _verifyPerOp(userOp, expected, bound);
    }

    function opLeaf(bytes32 opHash, bytes32[] calldata keyIds) external pure returns (bytes32) {
        return _opLeaf(opHash, keyIds);
    }

    function ceilLog2(uint256 n) external pure returns (uint256) {
        return _ceilLog2(n);
    }
}

/// @dev Names its aggregator and batch expiry to EntryPoint, as an account validator does.
contract StarkV2AccountMock {
    uint256 private immutable VALIDATION_DATA;
    uint256 public calls;

    constructor(address aggregator, uint48 validUntil) {
        VALIDATION_DATA = uint256(uint160(aggregator)) | (uint256(validUntil) << 160);
    }

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external view returns (uint256) {
        return VALIDATION_DATA;
    }

    function ping() external {
        ++calls;
    }
}

abstract contract StarkV2Base is Test {
    uint256 internal constant REPEAT = type(uint256).max / 0xff; // 0x0101...01

    uint64 internal constant CHAIN_ID = 1;
    bytes32 internal constant PK0 = bytes32(REPEAT * 0x11);
    bytes32 internal constant PK1 = bytes32(REPEAT * 0x22);
    address internal constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address internal constant AGG = 0x2000000000000000000000000000000000000002;
    address internal constant AGG60 = 0x3000000000000000000000000000000000000003;
    uint48 internal constant VALID_UNTIL = 1_800_000_000;
    uint256 internal constant NOW = VALID_UNTIL - 1 days;
    bytes32 internal constant PROGRAM_ID = StarkV2Reference.PROGRAM_ID;

    // Golden values that v1 and v2 share (docs/pq-stark-aggregator-spec.md).
    bytes32 internal constant G_USER_OP_HASH = bytes32(REPEAT * 0xaa);
    bytes32 internal constant V_HEADER_TAG = 0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244;
    bytes32 internal constant V_SIG_TAG = 0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1;
    bytes32 internal constant V_KEY_ID_0 = 0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816;
    bytes32 internal constant V_KEY_ID_1 = 0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59;
    bytes32 internal constant V_SIGNER_SET_HASH = 0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5;
    bytes32 internal constant V_OP_DIGEST = 0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a;

    string internal constant SELF_FILE = "StarkBatchAggregatorV2.t.sol:";

    StarkV2StatementVerifierMock internal verifier;
    /// @dev Bare signatures.
    StarkV2Harness internal agg;
    /// @dev Signatures behind the 60-byte Glaux7579Adapter envelope.
    StarkV2Harness internal env;

    function setUp() public virtual {
        vm.chainId(CHAIN_ID);
        vm.warp(NOW);
        // Artifacts keep the creation code of the harness out of every test contract.
        verifier = StarkV2StatementVerifierMock(deployCode(string.concat(SELF_FILE, "StarkV2StatementVerifierMock")));
        agg = _harnessAt(AGG, 0);
        env = _harnessAt(AGG60, 60);
    }

    function _harnessAt(address where, uint16 prefix) internal returns (StarkV2Harness) {
        address impl = deployCode(
            string.concat(SELF_FILE, "StarkV2Harness"),
            abi.encode(ENTRY_POINT, address(verifier), address(verifier).codehash, PROGRAM_ID, prefix)
        );
        vm.etch(where, impl.code);
        return StarkV2Harness(where);
    }

    // ---- Headers and statements ----

    function _header(address aggregator, uint32 opCount, bytes32 root)
        internal
        pure
        returns (StarkBatchAggregatorV2.BatchHeader memory)
    {
        return StarkBatchAggregatorV2.BatchHeader({
            version: 2,
            chainId: CHAIN_ID,
            entryPoint: ENTRY_POINT,
            aggregator: aggregator,
            batchSeq: 1,
            prevHeaderHash: bytes32(0),
            opCount: opCount,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    /// @dev The header and records that the prover's bridge reads from the start of the proof.
    function _statement(
        StarkBatchAggregatorV2.BatchHeader memory header,
        PackedUserOperation[] memory ops,
        bytes32[][] memory keys
    ) internal view returns (bytes memory out) {
        out = abi.encode(header);
        for (uint256 i; i < ops.length; ++i) {
            out = bytes.concat(out, _record(_refUserOpHash(ops[i]), keys[i].length));
        }
    }

    function _record(bytes32 opHash, uint256 signers) internal pure returns (bytes memory) {
        if (signers == 1) return abi.encodePacked(opHash, uint8(1), PK0);
        return abi.encodePacked(opHash, uint8(2), PK0, PK1);
    }

    /// @dev A one-operation, one-key batch: the smallest statement the mock verifier accepts.
    function _single() internal view returns (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) {
        PackedUserOperation[] memory ops = _makeOps(1, 0);
        bytes32[][] memory keys = _keySets(1);
        h = _header(AGG, 1, StarkV2Reference.leafNode(_refUserOpHash(ops[0]), keys[0]));
        proof = _statement(h, ops, keys);
    }

    // ---- Operations and batches ----

    function _keys(uint256 n) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](n);
        if (n > 0) k[0] = V_KEY_ID_0;
        if (n > 1) k[1] = V_KEY_ID_1;
    }

    /// @dev Alternates one and two keys while the batch stays within the prover's 128 key slots.
    function _keySets(uint256 n) internal pure returns (bytes32[][] memory keys) {
        keys = new bytes32[][](n);
        for (uint256 i; i < n; ++i) {
            keys[i] = _keys(n > 85 ? 1 : 1 + (i % 2));
        }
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
            ops[i] = _op(address(uint160(0x1000 + salt + i)), 7 + i);
        }
    }

    /// @dev Opaque account envelope placed before the canonical encoding when `a` expects one.
    function _envelope(StarkV2Harness a) internal view returns (bytes memory) {
        if (a.SIG_PREFIX_LENGTH() == 0) return "";
        return abi.encodePacked(bytes20(uint160(0xE0E0)), keccak256("glaux.test.envelope"), bytes8(uint64(9)));
    }

    /// @dev Builds the tree, registers its header and writes each operation's signature.
    function _register(StarkV2Harness a, PackedUserOperation[] memory ops) internal returns (bytes32 h) {
        bytes32[][] memory keys = _keySets(ops.length);
        bytes32[][] memory paths;
        (h, paths) = _submit(a, ops, keys);
        bytes memory envelope = _envelope(a);
        for (uint256 i; i < ops.length; ++i) {
            ops[i].signature = bytes.concat(envelope, _sig(h, uint32(i), keys[i], paths[i]));
        }
    }

    function _submit(StarkV2Harness a, PackedUserOperation[] memory ops, bytes32[][] memory keys)
        private
        returns (bytes32 h, bytes32[][] memory paths)
    {
        bytes32[] memory leaves = new bytes32[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            leaves[i] = StarkV2Reference.leafNode(_refUserOpHash(ops[i]), keys[i]);
        }
        bytes32 root;
        (root, paths) = _buildTree(leaves);
        StarkBatchAggregatorV2.BatchHeader memory header = _header(address(a), uint32(ops.length), root);
        h = a.submitBatch(header, _statement(header, ops, keys));
    }

    function _registered(uint256 n) internal returns (PackedUserOperation[] memory ops, bytes32 h) {
        ops = _makeOps(n, 0);
        h = _register(agg, ops);
    }

    /// @dev Pads the leaf level with zero words to a power of two and hashes every pair.
    function _buildTree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory paths) {
        uint256 n = leaves.length;
        uint256 depth;
        while ((uint256(1) << depth) < n) {
            ++depth;
        }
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
                up[j] = StarkV2Reference.inner(level[2 * j], level[2 * j + 1]);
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

    // ---- Signatures ----

    function _sig(bytes32 h, uint32 leafIndex, bytes32[] memory keys, bytes32[] memory path)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(h, leafIndex, uint8(1), VALID_UNTIL, keys, path);
    }

    /// @dev Expects `agg` to reject `op` under `sig`, then restores the operation's own signature.
    function _rejectSig(PackedUserOperation memory op, bytes memory sig, bytes memory err) internal {
        bytes memory saved = op.signature;
        op.signature = sig;
        vm.expectRevert(err);
        agg.validateUserOpSignature(op);
        op.signature = saved;
    }

    function _err(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodePacked(selector);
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

    function _slice(bytes memory data, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i; i < out.length; ++i) {
            out[i] = data[from + i];
        }
    }

    function _acceptEveryProof() internal {
        vm.mockCall(
            address(verifier), abi.encodePacked(IStarkBatchVerifier.verifyProof.selector), abi.encode(uint256(1))
        );
    }
}

contract StarkV2VectorsTest is StarkV2Base {
    function test_constantsAndImmutables() public view {
        assertEq(agg.OP_TAG_V2(), keccak256("glaux.stark.op.v2"));
        assertEq(agg.HEADER_TAG(), V_HEADER_TAG);
        assertEq(agg.SIG_TAG(), V_SIG_TAG);
        assertEq(agg.HEADER_VERSION(), 2);
        assertEq(agg.MAX_BATCH_SIZE(), 128);
        assertEq(agg.MAX_BATCH_TTL(), 7 days);
        assertEq(agg.SCHEME_ID(), 1);
        assertEq(agg.PROGRAM_ID(), keccak256("glaux.slh.sha2_128s.stark.v1.scheme1"));
        assertEq(agg.ENTRY_POINT(), ENTRY_POINT);
        assertEq(address(agg.VERIFIER()), address(verifier));
        assertEq(agg.VERIFIER_HASH(), address(verifier).codehash);
        assertEq(agg.SIG_PREFIX_LENGTH(), 0);
        assertEq(env.SIG_PREFIX_LENGTH(), 60);
        assertEq(type(IAggregator).interfaceId, type(ReferenceAggregator).interfaceId);
    }

    /// @dev opLeaf = keccak256(OP_TAG_V2 || opDigest || schemeId || signerCount || keySetHash), 160 bytes.
    function test_leafCommitsToTheGoldenDigest() public view {
        bytes32 expected = keccak256(
            abi.encodePacked(keccak256("glaux.stark.op.v2"), V_OP_DIGEST, uint256(1), uint256(2), V_SIGNER_SET_HASH)
        );
        assertEq(agg.opLeaf(G_USER_OP_HASH, _keys(2)), expected);
        for (uint256 n = 1; n <= 2; ++n) {
            bytes32 node = keccak256(bytes.concat(hex"00", agg.opLeaf(G_USER_OP_HASH, _keys(n))));
            assertEq(node, StarkV2Reference.leafNode(G_USER_OP_HASH, _keys(n)));
        }
    }

    function test_headerHashAndPublicInputs() public view {
        StarkBatchAggregatorV2.BatchHeader memory h = _header(AGG, 1, bytes32(uint256(1)));
        bytes memory publicValues = abi.encode(h);
        assertEq(publicValues.length, 352);
        assertEq(agg.hashHeader(h), keccak256(bytes.concat(V_HEADER_TAG, publicValues)));
        // Unlike v1, the program ID enters through the header alone.
        assertEq(agg.publicInputsHash(h), keccak256(publicValues));
        assertNotEq(agg.publicInputsHash(h), keccak256(abi.encode(PROGRAM_ID, keccak256(publicValues))));
    }

    function test_ceilLog2Table() public view {
        uint256[9] memory n = [uint256(1), 2, 3, 4, 5, 32, 64, 65, 128];
        uint256[9] memory d = [uint256(0), 1, 2, 2, 3, 5, 6, 7, 7];
        for (uint256 i; i < n.length; ++i) {
            assertEq(agg.ceilLog2(n[i]), d[i]);
        }
    }
}

/// @dev Uses `new` so that constructor reverts surface as custom errors.
contract StarkV2ConstructorTest is Test {
    address internal constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 internal constant PROGRAM = StarkV2Reference.PROGRAM_ID;

    function test_constructorPinsEntryPointProgramAndVerifierCode() public {
        StarkV2StatementVerifierMock v = new StarkV2StatementVerifierMock();
        bytes32 hash = address(v).codehash;
        bytes4 bad = StarkBatchAggregatorV2.InvalidConfiguration.selector;

        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(address(0), v, hash, PROGRAM, 0);
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, v, hash, bytes32(0), 0);
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, v, hash, bytes32(uint256(PROGRAM) ^ 1), 0);
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, IStarkBatchVerifier(address(0)), bytes32(0), PROGRAM, 0);
        // An address without code, a wrong pin, and an EIP-7702 delegation designator.
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, IStarkBatchVerifier(address(0xBEEF)), keccak256(""), PROGRAM, 0);
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, v, bytes32(uint256(hash) ^ 1), PROGRAM, 0);
        address delegated = address(0xD7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(v)));
        vm.expectRevert(bad);
        new StarkBatchAggregatorV2(EP, IStarkBatchVerifier(delegated), delegated.codehash, PROGRAM, 0);

        StarkBatchAggregatorV2 a = new StarkBatchAggregatorV2(EP, v, hash, PROGRAM, 60);
        assertEq(a.ENTRY_POINT(), EP);
        assertEq(address(a.VERIFIER()), address(v));
        assertEq(a.VERIFIER_HASH(), hash);
        assertEq(a.SIG_PREFIX_LENGTH(), 60);
    }

    function test_largestPrefixRejectsShortSignature() public {
        StarkV2StatementVerifierMock v = new StarkV2StatementVerifierMock();
        bytes32 hash = address(v).codehash;
        StarkBatchAggregatorV2 a = new StarkBatchAggregatorV2(EP, v, hash, PROGRAM, type(uint16).max);
        PackedUserOperation memory op;
        op.signature = new bytes(192);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregatorV2.MalformedSignature.selector, uint8(1)));
        a.validateUserOpSignature(op);
    }

    /// @dev Deployment limits apply to the release build. Coverage produces separate unoptimized bytecode.
    function test_runtimeFitsEip170() public view {
        if (vm.isContext(VmSafe.ForgeContext.Coverage)) return;
        bytes memory runtime = vm.getDeployedCode("StarkBatchAggregatorV2.sol:StarkBatchAggregatorV2");
        assertGt(runtime.length, 0);
        assertLe(runtime.length, 24_576, "StarkBatchAggregatorV2 runtime above EIP-170");
        // Five constructor words follow the creation code (EIP-3860).
        assertLe(vm.getCode("StarkBatchAggregatorV2.sol:StarkBatchAggregatorV2").length + 5 * 32, 49_152);
    }
}

contract StarkV2SubmissionTest is StarkV2Base {
    function test_submitBatchRegistersTheHeader() public {
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) = _single();
        bytes32 expected = keccak256(abi.encode(V_HEADER_TAG, h));

        vm.expectCall(
            address(verifier), abi.encodeCall(IStarkBatchVerifier.verifyProof, (keccak256(abi.encode(h)), proof))
        );
        vm.expectEmit(true, false, false, true, AGG);
        emit StarkBatchAggregatorV2.BatchSubmitted(expected, h);
        assertEq(agg.submitBatch(h, proof), expected);

        (bytes32 root, uint32 opCount, uint48 validUntil) = agg.batches(expected);
        assertEq(root, h.merkleBatchRoot);
        assertEq(opCount, 1);
        assertEq(validUntil, VALID_UNTIL);
    }

    function test_headerFieldGuards() public {
        StarkBatchAggregatorV2.BatchHeader memory h = _header(AGG, 1, bytes32(uint256(1)));

        h.version = 1;
        _rejectHeader(h, 1);
        h.version = 3;
        _rejectHeader(h, 1);
        h.version = 2;

        h.chainId = 5;
        _rejectHeader(h, 2);
        h.chainId = CHAIN_ID;

        h.entryPoint = address(0xE4337);
        _rejectHeader(h, 3);
        h.entryPoint = ENTRY_POINT;

        h.aggregator = AGG60;
        _rejectHeader(h, 4);
        h.aggregator = AGG;

        h.programId = bytes32(uint256(PROGRAM_ID) ^ 1);
        _rejectHeader(h, 5);
        h.programId = PROGRAM_ID;

        h.batchSeq = 0;
        _rejectHeader(h, 6);
        h.batchSeq = 1;

        h.opCount = 0;
        _rejectHeader(h, 8);
        h.opCount = 129;
        _rejectHeader(h, 8);
        h.opCount = type(uint32).max;
        _rejectHeader(h, 8);
        h.opCount = 1;

        h.merkleBatchRoot = bytes32(0);
        _rejectHeader(h, 9);
    }

    /// @dev The registration window excludes the current timestamp and includes now + MAX_BATCH_TTL.
    function test_expiredAndOverlongBatchesRejected() public {
        StarkBatchAggregatorV2.BatchHeader memory h = _header(AGG, 1, bytes32(uint256(1)));
        uint48[4] memory invalid = [uint48(0), uint48(NOW - 1), uint48(NOW), uint48(NOW + 7 days + 1)];
        for (uint256 i; i < invalid.length; ++i) {
            h.validUntil = invalid[i];
            _rejectHeader(h, 10);
        }

        _acceptEveryProof();
        h.validUntil = uint48(NOW + 1);
        agg.submitBatch(h, "");
        h.validUntil = uint48(NOW + 7 days);
        agg.submitBatch(h, "");
    }

    function test_duplicateBatchRejectedBeforeProofVerification() public {
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) = _single();
        bytes32 hash = agg.submitBatch(h, proof);

        vm.expectCall(address(verifier), abi.encodePacked(IStarkBatchVerifier.verifyProof.selector), 0);
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregatorV2.BatchAlreadySubmitted.selector, hash));
        agg.submitBatch(h, proof);
    }

    function test_independentHeadersShareSequenceAndRoot() public {
        PackedUserOperation[] memory ops = _makeOps(1, 0);
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) = _single();
        bytes32 first = agg.submitBatch(h, proof);
        h.prevHeaderHash = keccak256("other parent");
        bytes32 second = agg.submitBatch(h, _statement(h, ops, _keySets(1)));
        assertNotEq(first, second);
    }

    /// @dev The statement binds the header, the operation, its keys and the root.
    function test_statementMismatchRejected() public {
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory good) = _single();
        _rejectProof(h, "");
        _rejectProof(h, _slice(good, 0, 352));
        _rejectProof(h, _slice(good, 0, good.length - 1));
        _rejectProof(h, bytes.concat(good, hex"00"));
        // Header word, userOpHash, signer count and public key.
        _rejectProof(h, _withByte(good, 191, 0xff));
        _rejectProof(h, _withByte(good, 352, ~good[352]));
        _rejectProof(h, _withByte(good, 384, 0x02));
        _rejectProof(h, _withByte(good, 385, 0x12));

        // The same records do not prove another root, sequence or operation count.
        h.merkleBatchRoot = bytes32(uint256(h.merkleBatchRoot) ^ 1);
        _rejectProof(h, good);
        _rejectProof(h, bytes.concat(abi.encode(h), _slice(good, 352, good.length)));
        h.merkleBatchRoot = bytes32(uint256(h.merkleBatchRoot) ^ 1);
        h.batchSeq = 2;
        _rejectProof(h, good);
        h.batchSeq = 1;
        h.opCount = 2;
        _rejectProof(h, bytes.concat(abi.encode(h), _slice(good, 352, good.length)));
        h.opCount = 1;

        agg.submitBatch(h, good);
    }

    function test_onlyAnExactTrueVerdictRegisters() public {
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory good) = _single();
        vm.mockCallRevert(address(verifier), bytes(""), bytes("verifier fault"));
        _rejectProof(h, good);
        vm.clearMockedCalls();
        vm.mockCallRevert(address(verifier), bytes(""), abi.encode(true));
        _rejectProof(h, good);
        vm.clearMockedCalls();

        bytes[6] memory replies = [
            bytes(""),
            abi.encodePacked(uint8(1)),
            abi.encode(uint256(0)),
            abi.encode(uint256(2)),
            bytes.concat(abi.encode(true), hex"00"),
            abi.encode(true, true)
        ];
        for (uint256 i; i < replies.length; ++i) {
            vm.mockCall(address(verifier), bytes(""), replies[i]);
            _rejectProof(h, good);
            vm.clearMockedCalls();
        }
        agg.submitBatch(h, good);
    }

    /// @dev The pinned verifier code is checked again on every submission.
    function test_verifierHashMismatchFailsClosed() public {
        (StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) = _single();
        bytes memory code = address(verifier).code;

        vm.etch(address(verifier), hex"00");
        vm.expectRevert(StarkBatchAggregatorV2.VerifierUnavailable.selector);
        agg.submitBatch(h, proof);
        vm.etch(address(verifier), hex"");
        vm.expectRevert(StarkBatchAggregatorV2.VerifierUnavailable.selector);
        agg.submitBatch(h, proof);

        vm.etch(address(verifier), code);
        agg.submitBatch(h, proof);
    }

    function _rejectHeader(StarkBatchAggregatorV2.BatchHeader memory h, uint8 field) private {
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregatorV2.InvalidHeader.selector, field));
        agg.submitBatch(h, "");
    }

    function _rejectProof(StarkBatchAggregatorV2.BatchHeader memory h, bytes memory proof) private {
        vm.record();
        vm.expectRevert(StarkBatchAggregatorV2.InvalidBatchProof.selector);
        agg.submitBatch(h, proof);
        (, bytes32[] memory writes) = vm.accesses(AGG);
        assertEq(writes.length, 0, "storage written before the proof check");
    }
}

contract StarkV2MerkleTest is StarkV2Base {
    function test_everyDepthWithBareSignatures() public {
        _roundTrips(agg);
    }

    function test_everyDepthWithAdapterEnvelope() public {
        _roundTrips(env);
    }

    /// @dev Position 65 of a 65-operation batch exists in the padded tree but lies outside opCount.
    function test_phantomLeafRejected() public {
        (PackedUserOperation[] memory ops,) = _registered(65);
        PackedUserOperation memory last = ops[64];
        bytes memory badIndex = _err(StarkBatchAggregatorV2.LeafIndexOutOfRange.selector);
        _rejectSig(last, _withWord(last.signature, 32, 65), badIndex);
    }

    function test_fullBatchBindsEveryIndexBitAndSibling() public {
        (PackedUserOperation[] memory ops,) = _registered(128);
        PackedUserOperation memory op = ops[0x55];
        bytes memory badRoot = _err(StarkBatchAggregatorV2.MerkleRootMismatch.selector);
        // One key: the path starts after the head, the key array and the path length word.
        uint256 path = 192 + 64 + 32;
        for (uint256 lvl; lvl < 7; ++lvl) {
            _rejectSig(op, _withWord(op.signature, 32, 0x55 ^ (1 << lvl)), badRoot);
            uint256 last = path + 32 * lvl + 31;
            _rejectSig(op, _withByte(op.signature, last, op.signature[last] ^ 0x01), badRoot);
        }
        bytes memory badIndex = _err(StarkBatchAggregatorV2.LeafIndexOutOfRange.selector);
        _rejectSig(op, _withWord(op.signature, 32, 128), badIndex);
        agg.validateUserOpSignature(op);
    }

    function _roundTrips(StarkV2Harness a) private {
        uint256[8] memory sizes = [uint256(1), 2, 3, 5, 9, 17, 33, 128];
        for (uint256 depth; depth < sizes.length; ++depth) {
            _roundTrip(a, sizes[depth], depth);
        }
    }

    function _roundTrip(StarkV2Harness a, uint256 n, uint256 depth) private {
        PackedUserOperation[] memory ops = _makeOps(n, 0x1000 * n);
        bytes32 h = _register(a, ops);
        uint256 prefix = a.SIG_PREFIX_LENGTH();
        for (uint256 i; i < n; ++i) {
            StarkBatchAggregatorV2.PerOpSignature memory s = a.verifyPerOp(ops[i], h, true);
            assertEq(s.headerHash, h);
            assertEq(s.leafIndex, i);
            assertEq(s.path.length, depth);
            assertEq(ops[i].signature.length, prefix + 256 + 32 * (s.keyIds.length + depth));
            // ERC-7766: the replacement signature is the input, envelope included.
            assertEq(a.validateUserOpSignature(ops[i]), ops[i].signature);
        }
        assertEq(a.aggregateSignatures(ops), abi.encode(h));
        a.validateSignatures(ops, abi.encode(h));
    }
}

contract StarkV2EncodingTest is StarkV2Base {
    StarkV2Harness private target;
    bytes private envelope;

    function test_nonCanonicalBareSignaturesRejected() public {
        _checkCanonicalRules(agg);
    }

    function test_nonCanonicalEnvelopedSignaturesRejected() public {
        _checkCanonicalRules(env);
    }

    function test_envelopeLengthIsExactAndItsBytesAreOpaque() public {
        PackedUserOperation[] memory ops = _makeOps(2, 0x300);
        bytes32 h = _register(env, ops);
        PackedUserOperation memory op = ops[0];
        bytes memory good = op.signature;
        bytes memory body = _slice(good, 60, good.length);

        // The leaf does not hash the signature, so any 60 envelope bytes verify.
        op.signature = bytes.concat(new bytes(60), body);
        assertEq(env.validateUserOpSignature(op), op.signature);
        env.validateSignatures(ops, abi.encode(h));

        // The enveloped aggregator rejects a bare signature, and the bare one an enveloped signature.
        op.signature = body;
        _expectMalformed(env, op, 2);
        op.signature = good;
        _expectMalformed(agg, op, 2);
        // The head check counts the envelope.
        op.signature = _slice(good, 0, 251);
        _expectMalformed(env, op, 1);
        op.signature = _slice(good, 0, 252);
        _expectMalformed(env, op, 3);
    }

    function _checkCanonicalRules(StarkV2Harness a) private {
        target = a;
        envelope = _envelope(a);
        PackedUserOperation[] memory ops = _makeOps(2, 0);
        bytes32 h = _register(a, ops);
        PackedUserOperation memory op = ops[0];
        // One key and one path element: 320 bytes after the envelope.
        bytes memory good = _slice(op.signature, envelope.length, op.signature.length);
        assertEq(good.length, 320);

        _checkOffsetsAndLengths(op, good);
        _checkDirtyHighBits(op, good);

        // The same rejection reaches the aggregate hooks.
        op.signature = bytes.concat(envelope, _withByte(good, 64, 0x80));
        bytes memory dirty = abi.encodeWithSelector(StarkBatchAggregatorV2.MalformedSignature.selector, uint8(7));
        vm.expectRevert(dirty);
        a.validateSignatures(ops, abi.encode(h));
        vm.expectRevert(dirty);
        a.aggregateSignatures(ops);
    }

    function _checkOffsetsAndLengths(PackedUserOperation memory op, bytes memory good) private {
        // 1: shorter than the static head.
        _bad(op, "", 1);
        _bad(op, _slice(good, 0, 191), 1);
        // 2: keyIds offset other than 192.
        _bad(op, _withWord(good, 128, 0), 2);
        _bad(op, _withWord(good, 128, 193), 2);
        _bad(op, _withWord(good, 128, 224), 2);
        // 3: keyIds length word missing or larger than the remaining bytes.
        _bad(op, _slice(good, 0, 223), 3);
        _bad(op, _withWord(good, 192, 4), 3);
        _bad(op, _withWord(good, 192, type(uint256).max), 3);
        // 4: path offset not immediately after keyIds.
        _bad(op, _withWord(good, 160, 224), 4);
        _bad(op, _withWord(good, 160, 288), 4);
        _bad(op, _withWord(good, 192, 0), 4);
        _bad(op, _withWord(good, 192, 2), 4);
        // 5: path length word missing or larger than the remaining bytes.
        _bad(op, _slice(good, 0, 287), 5);
        _bad(op, _slice(good, 0, 288), 5);
        _bad(op, _slice(good, 0, 319), 5);
        _bad(op, _withWord(good, 256, 2), 5);
        _bad(op, _withWord(good, 256, type(uint256).max), 5);
        // 6: trailing bytes.
        _bad(op, bytes.concat(good, hex"00"), 6);
        _bad(op, bytes.concat(good, bytes32(0)), 6);
        _bad(op, _withWord(good, 256, 0), 6);
    }

    /// @dev The highest and the lowest dirty byte of leafIndex, schemeId and validUntil.
    function _checkDirtyHighBits(PackedUserOperation memory op, bytes memory good) private {
        uint8[6] memory offsets = [32, 59, 64, 94, 96, 121];
        for (uint256 i; i < offsets.length; ++i) {
            _bad(op, _withByte(good, offsets[i], 0x01), 7);
            _bad(op, _withByte(good, offsets[i], 0x80), 7);
        }
    }

    function _bad(PackedUserOperation memory op, bytes memory body, uint8 reason) private {
        bytes memory saved = op.signature;
        op.signature = bytes.concat(envelope, body);
        _expectMalformed(target, op, reason);
        op.signature = saved;
    }

    function _expectMalformed(StarkV2Harness a, PackedUserOperation memory op, uint8 reason) private {
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregatorV2.MalformedSignature.selector, reason));
        a.validateUserOpSignature(op);
    }
}

contract StarkV2VerificationTest is StarkV2Base {
    function test_headerHashBinding() public {
        (PackedUserOperation memory op, bytes32 h,) = _fixture();
        bytes32 wrong = bytes32(uint256(h) ^ 1);

        vm.expectRevert(StarkBatchAggregatorV2.HeaderHashMismatch.selector);
        agg.verifyPerOp(op, wrong, true);
        agg.verifyPerOp(op, wrong, false);
        _rejectSig(
            op,
            _withWord(op.signature, 0, uint256(wrong)),
            abi.encodeWithSelector(StarkBatchAggregatorV2.UnknownBatch.selector, wrong)
        );
    }

    function test_expiryIndexAndScheme() public {
        (PackedUserOperation memory op,,) = _fixture();
        bytes memory badExpiry = _err(StarkBatchAggregatorV2.ValidUntilMismatch.selector);
        _rejectSig(op, _withWord(op.signature, 96, 0), badExpiry);
        _rejectSig(op, _withWord(op.signature, 96, VALID_UNTIL - 1), badExpiry);
        _rejectSig(op, _withWord(op.signature, 96, VALID_UNTIL + 1), badExpiry);

        bytes memory badIndex = _err(StarkBatchAggregatorV2.LeafIndexOutOfRange.selector);
        _rejectSig(op, _withWord(op.signature, 32, 3), badIndex);
        _rejectSig(op, _withWord(op.signature, 32, type(uint32).max), badIndex);

        // Scheme 3 is valid for a v1 deployment and never for this contract.
        uint8[4] memory schemes = [0, 2, 3, 255];
        for (uint256 i; i < schemes.length; ++i) {
            _rejectSig(
                op,
                _withWord(op.signature, 64, schemes[i]),
                abi.encodeWithSelector(StarkBatchAggregatorV2.UnsupportedScheme.selector, schemes[i])
            );
        }
    }

    function test_keySetShape() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory path) = _fixture();
        bytes memory badKeys = _err(StarkBatchAggregatorV2.InvalidKeySet.selector);

        _rejectSig(op, _sig(h, 0, new bytes32[](0), path), badKeys);
        _rejectSig(op, _sig(h, 0, new bytes32[](1), path), badKeys);
        _rejectSig(op, _sig(h, 0, new bytes32[](3), path), badKeys);
        bytes32[] memory keys = _keys(2);
        keys[0] = bytes32(0);
        _rejectSig(op, _sig(h, 0, keys, path), badKeys);
        keys[0] = V_KEY_ID_1;
        _rejectSig(op, _sig(h, 0, keys, path), badKeys);
        keys[1] = V_KEY_ID_0;
        _rejectSig(op, _sig(h, 0, keys, path), badKeys);
    }

    function test_pathLength() public {
        (PackedUserOperation memory op, bytes32 h,) = _fixture();
        bytes memory badPath = _err(StarkBatchAggregatorV2.InvalidPathLength.selector);
        // Depth 2 is the only valid one here. Depth 8 already exceeds the decoder bound.
        uint8[6] memory lengths = [0, 1, 3, 7, 8, 16];
        for (uint256 i; i < lengths.length; ++i) {
            _rejectSig(op, _sig(h, 0, _keys(1), new bytes32[](lengths[i])), badPath);
        }
    }

    function test_rootBindsIndexKeysAndSiblings() public {
        (PackedUserOperation memory op, bytes32 h, bytes32[] memory path) = _fixture();
        bytes memory badRoot = _err(StarkBatchAggregatorV2.MerkleRootMismatch.selector);

        _rejectSig(op, _sig(h, 1, _keys(1), path), badRoot);
        _rejectSig(op, _sig(h, 0, _keys(2), path), badRoot);
        bytes32[] memory otherKey = new bytes32[](1);
        otherKey[0] = V_KEY_ID_1;
        _rejectSig(op, _sig(h, 0, otherKey, path), badRoot);
        path[0] = bytes32(uint256(path[0]) ^ 1);
        _rejectSig(op, _sig(h, 0, _keys(1), path), badRoot);
    }

    function test_rootBindsEveryHashedUserOpField() public {
        (PackedUserOperation memory op,,) = _fixture();
        bytes memory badRoot = _err(StarkBatchAggregatorV2.MerkleRootMismatch.selector);
        for (uint256 field; field < 8; ++field) {
            _rejectSig(_mutate(op, field), op.signature, badRoot);
        }
        agg.validateUserOpSignature(op);

        // The local userOpHash also binds the chain.
        vm.chainId(5);
        _rejectSig(op, op.signature, badRoot);
    }

    function _mutate(PackedUserOperation memory op, uint256 field) private pure returns (PackedUserOperation memory c) {
        c = PackedUserOperation(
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
        if (field == 0) c.sender = address(uint160(op.sender) ^ 1);
        else if (field == 1) c.nonce = op.nonce + 1;
        else if (field == 2) c.initCode = hex"00";
        else if (field == 3) c.callData = bytes.concat(op.callData, hex"00");
        else if (field == 4) c.accountGasLimits = bytes32(uint256(op.accountGasLimits) + 1);
        else if (field == 5) c.preVerificationGas = op.preVerificationGas + 1;
        else if (field == 6) c.gasFees = bytes32(uint256(op.gasFees) + 1);
        else c.paymasterAndData = hex"00";
    }

    /// @dev Leaf 0 of a three-operation batch: one key, depth 2.
    function _fixture() private returns (PackedUserOperation memory op, bytes32 h, bytes32[] memory path) {
        PackedUserOperation[] memory ops;
        (ops, h) = _registered(3);
        op = ops[0];
        path = agg.verifyPerOp(op, h, true).path;
    }
}

contract StarkV2HooksTest is StarkV2Base {
    function test_aggregateHooks() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registered(3);
        bytes memory aggregated = agg.aggregateSignatures(ops);
        assertEq(aggregated, abi.encode(h));

        // Membership is per operation, so subsets and reorderings of one batch verify.
        PackedUserOperation[] memory sub = new PackedUserOperation[](2);
        (sub[0], sub[1]) = (ops[2], ops[0]);
        assertEq(agg.aggregateSignatures(sub), aggregated);
        agg.validateSignatures(sub, aggregated);

        vm.expectRevert(StarkBatchAggregatorV2.HeaderHashMismatch.selector);
        agg.validateSignatures(ops, abi.encode(bytes32(uint256(h) ^ 1)));
        bytes[3] memory malformed = [bytes(""), _slice(aggregated, 0, 31), bytes.concat(aggregated, hex"00")];
        for (uint256 i; i < malformed.length; ++i) {
            vm.expectRevert(StarkBatchAggregatorV2.InvalidAggregatedSignature.selector);
            agg.validateSignatures(ops, malformed[i]);
        }

        PackedUserOperation[] memory none = new PackedUserOperation[](0);
        vm.expectRevert(StarkBatchAggregatorV2.EmptyUserOps.selector);
        agg.validateSignatures(none, aggregated);
        vm.expectRevert(StarkBatchAggregatorV2.EmptyUserOps.selector);
        agg.aggregateSignatures(none);
    }

    function test_twoBatchesCannotShareOneAggregate() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registered(1);
        PackedUserOperation[] memory others = _makeOps(1, 0x200);
        bytes32 h2 = _register(agg, others);
        PackedUserOperation[] memory mixed = new PackedUserOperation[](2);
        (mixed[0], mixed[1]) = (ops[0], others[0]);

        vm.expectRevert(StarkBatchAggregatorV2.HeaderHashMismatch.selector);
        agg.aggregateSignatures(mixed);
        vm.expectRevert(StarkBatchAggregatorV2.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h));
        vm.expectRevert(StarkBatchAggregatorV2.HeaderHashMismatch.selector);
        agg.validateSignatures(mixed, abi.encode(h2));
    }

    /// @dev The hooks call no other contract and read no timestamp. EntryPoint enforces the expiry.
    function test_hooksAreLocalAndTimeIndependent() public {
        (PackedUserOperation[] memory ops, bytes32 h) = _registered(3);
        vm.etch(ENTRY_POINT, hex"fe");
        vm.etch(address(verifier), hex"fe");
        uint256[4] memory times = [uint256(1), VALID_UNTIL, uint256(VALID_UNTIL) + 1, type(uint48).max];
        for (uint256 t; t < times.length; ++t) {
            vm.warp(times[t]);
            assertEq(agg.validateUserOpSignature(ops[0]), ops[0].signature);
            assertEq(agg.aggregateSignatures(ops), abi.encode(h));
            agg.validateSignatures(ops, abi.encode(h));
        }
    }
}

/// @dev Each version accepts its own leaf over an operation and rejects the other version's leaf over the same one.
contract StarkV2CrossVersionTest is StarkV2Base {
    StarkBatchAggregator internal v1;

    function setUp() public override {
        super.setUp();
        address deployed = deployCode(
            "StarkBatchAggregator.sol:StarkBatchAggregator",
            abi.encode(ENTRY_POINT, address(verifier), address(verifier).codehash, PROGRAM_ID, uint256(0), uint8(1))
        );
        v1 = StarkBatchAggregator(deployed);
    }

    function test_v1LeafRejectedByV2() public {
        PackedUserOperation memory op = _op(address(0x1000), 7);
        bytes32 root = _v1LeafNode(op);
        _acceptEveryProof();

        op.signature = _sig(_submitV1(root), 0, _keys(1), new bytes32[](0));
        assertEq(v1.validateUserOpSignature(op), op.signature);

        // Even a registered v2 header over the v1 root admits no v1 leaf.
        op.signature = _sig(agg.submitBatch(_header(AGG, 1, root), ""), 0, _keys(1), new bytes32[](0));
        vm.expectRevert(StarkBatchAggregatorV2.MerkleRootMismatch.selector);
        agg.validateUserOpSignature(op);
    }

    function test_v2LeafRejectedByV1() public {
        PackedUserOperation memory op = _op(address(0x1000), 7);
        bytes32 root = StarkV2Reference.leafNode(_refUserOpHash(op), _keys(1));
        _acceptEveryProof();

        op.signature = _sig(agg.submitBatch(_header(AGG, 1, root), ""), 0, _keys(1), new bytes32[](0));
        assertEq(agg.validateUserOpSignature(op), op.signature);

        op.signature = _sig(_submitV1(root), 0, _keys(1), new bytes32[](0));
        vm.expectRevert(StarkBatchAggregator.MerkleRootMismatch.selector);
        v1.validateUserOpSignature(op);
    }

    /// @dev The v2 statement check refuses a v1 root before any batch exists.
    function test_v1RootFailsTheV2Statement() public {
        PackedUserOperation[] memory ops = _makeOps(1, 0);
        StarkBatchAggregatorV2.BatchHeader memory h = _header(AGG, 1, _v1LeafNode(ops[0]));
        bytes memory proof = _statement(h, ops, _keySets(1));
        vm.expectRevert(StarkBatchAggregatorV2.InvalidBatchProof.selector);
        agg.submitBatch(h, proof);
    }

    function test_v2HeaderVersionRejectedByV1() public {
        StarkBatchAggregator.BatchHeader memory h = _v1Header(bytes32(uint256(1)));
        h.version = 2;
        vm.expectRevert(abi.encodeWithSelector(StarkBatchAggregator.InvalidHeader.selector, uint8(1)));
        v1.submitBatch(h, "");
    }

    function _submitV1(bytes32 root) private returns (bytes32) {
        return v1.submitBatch(_v1Header(root), "");
    }

    function _v1Header(bytes32 root) private view returns (StarkBatchAggregator.BatchHeader memory) {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: CHAIN_ID,
            entryPoint: ENTRY_POINT,
            aggregator: address(v1),
            batchSeq: 1,
            prevHeaderHash: bytes32(0),
            opCount: 1,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    /// @dev The v1 leaf over one key: it commits to userOpHash, sender and nonce instead of the signed digest.
    function _v1LeafNode(PackedUserOperation memory op) private view returns (bytes32) {
        bytes32 leaf = keccak256(
            abi.encode(
                keccak256("glaux.stark.op.v1"),
                _refUserOpHash(op),
                op.sender,
                op.nonce,
                uint8(1),
                uint8(1),
                keccak256(abi.encode(_keys(1)))
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }
}

contract StarkV2EntryPointTest is StarkV2Base {
    function setUp() public override {
        super.setUp();
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRY_POINT);
    }

    function test_userOpHashParityWithEntryPointV07() public view {
        PackedUserOperation memory op = _op(address(0xC0FFEE), (uint256(42) << 64) | 3);
        op.initCode = abi.encodePacked(address(0xFAC7), hex"deadbeef");
        op.paymasterAndData = abi.encodePacked(address(0x9A7), uint128(1e5), uint128(2e5), hex"0102");
        op.signature = hex"c0ffee";
        assertEq(agg.userOpHash(op), IV2EntryPoint(ENTRY_POINT).getUserOpHash(op));
        assertEq(agg.userOpHash(op), _refUserOpHash(op));
    }

    /// @dev EntryPoint runs the aggregator hook, then rejects the operations of an expired batch.
    function test_entryPointExecutesUntilTheBatchExpires() public {
        StarkV2AccountMock[2] memory accounts;
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        for (uint256 i; i < ops.length; ++i) {
            accounts[i] = new StarkV2AccountMock(AGG, VALID_UNTIL);
            ops[i] = _op(address(accounts[i]), 0);
            ops[i].callData = abi.encodeCall(StarkV2AccountMock.ping, ());
            // Zero fees need no deposit.
            ops[i].gasFees = bytes32(0);
        }
        bytes32 h = _register(agg, ops);
        V2AggregatedOps[] memory groups = new V2AggregatedOps[](1);
        groups[0] = V2AggregatedOps(ops, AGG, abi.encode(h));

        vm.warp(uint256(VALID_UNTIL) + 1);
        vm.expectRevert(abi.encodeWithSelector(IV2EntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        IV2EntryPoint(ENTRY_POINT).handleAggregatedOps(groups, payable(address(0xBEEF)));

        vm.warp(VALID_UNTIL);
        IV2EntryPoint(ENTRY_POINT).handleAggregatedOps(groups, payable(address(0xBEEF)));
        assertEq(accounts[0].calls(), 1);
        assertEq(accounts[1].calls(), 1);
    }
}

/// @dev The test contract stands in for the account behind Glaux7579Adapter.
contract StarkV2DailyValidatorTest is StarkV2Base {
    function validatorContext(address) external pure returns (bytes32, uint64) {
        return (keccak256("glaux.test.namespace"), 1);
    }

    function test_dailyValidatorPairsWithTheEnvelopedAggregator() public {
        GlauxStarkDailyValidator daily = new GlauxStarkDailyValidator(AGG60, AGG60.codehash);
        assertEq(daily.SCHEME_ID(), 1);
        daily.onInstall(abi.encode(_keys(2), uint8(1)));

        PackedUserOperation[] memory ops = _makeOps(128, 0);
        ops[127].sender = address(this);
        _register(env, ops);
        PackedUserOperation memory op = ops[127];
        assertEq(env.validateUserOpSignature(op), op.signature);

        // The adapter removes the envelope before it calls the validator.
        op.signature = _slice(op.signature, 60, op.signature.length);
        uint256 expected = uint256(uint160(AGG60)) | (uint256(VALID_UNTIL) << 160);
        assertEq(daily.validateUserOp(op, bytes32(0)), expected);
    }

    function test_dailyValidatorRejectsTheBareAggregator() public {
        vm.expectRevert(GlauxStarkDailyValidator.InvalidConfiguration.selector);
        new GlauxStarkDailyValidator(AGG, AGG.codehash);
    }
}
