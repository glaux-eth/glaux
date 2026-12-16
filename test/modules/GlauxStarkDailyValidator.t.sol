// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
// Imported so that a run filtered to this file still builds the artifact that deployCodeTo reads.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {IERC7579Account, IUserOpExecution, ModuleInit} from "../../src/interfaces/IERC7579Account.sol";
import {IGlauxValidatorContext} from "../../src/interfaces/IGlauxNamespaceAware.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {Glaux7579Adapter} from "../../src/modules/Glaux7579Adapter.sol";
import {GlauxStarkDailyValidator} from "../../src/modules/GlauxStarkDailyValidator.sol";
import {IStarkBatchVerifier, StarkBatchAggregator} from "../../src/modules/StarkBatchAggregator.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";

/// @dev EntryPoint v0.7 `UserOpsPerAggregator`; the aggregator is ABI-encoded as an address.
struct AggregatedOps {
    PackedUserOperation[] userOps;
    address aggregator;
    bytes signature;
}

/// @dev Selector-identical subset of EntryPoint v0.7 over the repository's PackedUserOperation type.
interface IEntryPointAggregated {
    error FailedOp(uint256 opIndex, string reason);

    event UserOperationRevertReason(
        bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason
    );

    function handleAggregatedOps(AggregatedOps[] calldata opsPerAggregator, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts exactly the publicly computable public-inputs hash as the proof. Anyone can therefore register a
/// batch for any key set, which is what an attacker with a genuine proof over their own keys can do.
contract StarkDailyVerifierMock is IStarkBatchVerifier {
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external pure returns (bool) {
        return proof.length == 32 && bytes32(proof) == publicInputsHash;
    }
}

contract StarkDailyTarget {
    uint256 public calls;

    function ping() external payable {
        ++calls;
    }
}

/// @dev A foreign account that scripts the two views the validator reads from its caller.
contract ScriptedAccount {
    bytes32 private namespace;
    uint64 private generation;
    address private adapter;

    function scriptContext(bytes32 namespace_, uint64 generation_) external {
        namespace = namespace_;
        generation = generation_;
    }

    function scriptModule(address adapter_) external {
        adapter = adapter_;
    }

    function validatorContext(address) external view returns (bytes32, uint64) {
        require(generation != 0);
        return (namespace, generation);
    }

    function module() external view returns (address, uint32, bytes32) {
        return (adapter, 1, adapter.codehash);
    }
}

/// @dev Names the aggregator like the daily validator, after moving one of the eight core words of its caller.
contract FrameDriftValidator {
    address public immutable AGGREGATOR;
    bytes32 private slot;

    constructor(address aggregator) {
        AGGREGATOR = aggregator;
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }

    function onInstall(bytes calldata) external payable {}

    function onUninstall(bytes calldata) external payable {}

    function selectSlot(uint256 selected) external {
        slot = bytes32(selected);
    }

    function validateUserOp(PackedUserOperation calldata, bytes32) external returns (uint256) {
        Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        vm.store(msg.sender, slot, vm.load(msg.sender, slot) ^ bytes32(uint256(1)));
        return uint160(AGGREGATOR);
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @dev A v0.6.0 account clone born through GlauxEntry, opted into Glaux7579Adapter by a signed CONFIG, with the
/// daily validator, the StarkBatchAggregator and the deployed EntryPoint v0.7 bytecode behind it.
abstract contract StarkDailyFixture is CoreTestBase {
    IEntryPointAggregated internal constant EP = IEntryPointAggregated(G.ENTRYPOINT);
    bytes32 internal constant PROGRAM_ID = keccak256("glaux.test.stark.program");
    bytes32 internal constant POLICY = keccak256("glaux.test.stark.daily.policy");
    uint48 internal constant VALID_UNTIL = 1_800_000_000;
    uint256 internal constant NOW = VALID_UNTIL - 1 days;
    uint16 internal constant ENVELOPE = 60;
    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    address internal constant BUNDLER = address(0xB0B);
    string internal constant SELF_FILE = "GlauxStarkDailyValidator.t.sol:";

    GlauxAccount internal account;
    Glaux7579Adapter internal adapter;
    StarkBatchAggregator internal agg;
    GlauxStarkDailyValidator internal daily;
    StarkDailyTarget internal target;
    address internal verifier;

    bytes32[4] private rootKeyHashes;
    bytes32 private configSalt;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(NOW);
        deployCodeTo("EntryPoint.sol:EntryPoint", G.ENTRYPOINT);
        account = GlauxAccount(payable(_birth()));
        adapter = Glaux7579Adapter(payable(deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C))));
        verifier = deployCode(string.concat(SELF_FILE, "StarkDailyVerifierMock"));
        agg = StarkBatchAggregator(_deployAggregator(ENVELOPE, _schemeId()));
        daily = GlauxStarkDailyValidator(
            deployCode(
                "GlauxStarkDailyValidator.sol:GlauxStarkDailyValidator", abi.encode(address(agg), address(agg).codehash)
            )
        );
        target = StarkDailyTarget(deployCode(string.concat(SELF_FILE, "StarkDailyTarget")));
        vm.deal(address(account), 10 ether);
        _setAdapter(POLICY);
    }

    function _schemeId() internal pure virtual returns (uint8) {
        return 1;
    }

    function _deployAggregator(uint256 prefix, uint8 schemeId) internal returns (address) {
        return deployCode(
            "StarkBatchAggregator.sol:StarkBatchAggregator",
            abi.encode(G.ENTRYPOINT, verifier, verifier.codehash, PROGRAM_ID, prefix, schemeId)
        );
    }

    // ---- The account: birth, signed module configuration and root calls ----

    function _birth() private returns (address predicted) {
        for (uint8 i; i < 3; ++i) {
            rootKeyHashes[i] = keccak256(_rootKey(i));
        }
        bytes32 commitment = GlauxCommit.commitC(3, rootKeyHashes, GlauxCommit.commitX(0, 0));
        predicted = vm.computeCreate2Address(commitment, GlauxAccount(payable(IMPL)).initHash(), G.NICK);
        bytes memory body =
            abi.encodePacked(uint8(3), rootKeyHashes[0], rootKeyHashes[1], rootKeyHashes[2], uint32(0), new bytes(160));
        for (uint8 i; i < 3; ++i) {
            bytes32 proof = GlauxDigest.birthStructHash(commitment, i, rootKeyHashes[i]);
            body = bytes.concat(body, _rootKey(i), _rootVote(predicted, i, proof));
        }
        assertEq(
            abi.decode(invoke(ENTRY, abi.encodePacked(commitment, uint16(body.length), body)), (address)), predicted
        );
        assertTrue(GlauxAccount(payable(predicted)).state() & G.ANCHORED != 0);
    }

    /// @dev Each signed CONFIG installs the adapter under the next module epoch, so it opens a fresh namespace.
    function _setAdapter(bytes32 policy) internal {
        uint16 next = uint16(GlauxState.updateNonceOf(account.state())) + 1;
        bytes32 salt = keccak256(abi.encode("configuration", next));
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote = keccak256(
                abi.encode(
                    G.MODULE_CONFIG_VOTE_TYPEHASH,
                    next,
                    address(adapter),
                    address(adapter).codehash,
                    policy,
                    salt,
                    i,
                    rootKeyHashes[i]
                )
            );
            votes = bytes.concat(votes, _rootVote(address(account), i, vote));
        }
        invoke(
            address(account),
            bytes.concat(
                G.SEL_CONFIG,
                _opening(),
                votes,
                abi.encodePacked(
                    G.OP_SET_MODULE, uint8(0), bytes32(0), configSalt, salt, adapter, address(adapter).codehash, policy
                )
            )
        );
        configSalt = salt;
        moduleRecord(address(account), address(adapter), next, address(adapter).codehash, policy);
    }

    /// @dev A two-of-three root spend whose single call targets the account itself. The account is locked while
    /// the call runs.
    function _rootCall(bytes memory data) internal {
        invoke(address(account), _rootPayload(data));
    }

    function _rootPayload(bytes memory data) internal view returns (bytes memory) {
        uint32 gasLimit = 1_000_000;
        uint40 expiry = type(uint40).max;
        uint64 nonce = uint64(GlauxState.nonceOf(account.state()));
        bytes32 callHash =
            keccak256(abi.encode(G.CALL_TYPEHASH, address(account), uint256(0), gasLimit, keccak256(data)));
        bytes32 callsHash = keccak256(abi.encodePacked(callHash));
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote = GlauxDigest.spendVoteStructHash(block.chainid, nonce, expiry, callsHash, i, rootKeyHashes[i]);
            votes = bytes.concat(votes, _rootVote(address(account), i, vote));
        }
        bytes memory calls = abi.encodePacked(uint8(1), address(account), uint8(0), gasLimit, uint24(data.length), data);
        return abi.encodePacked(G.SEL_SPEND, expiry, _opening(), votes, calls);
    }

    function _rootKey(uint8 index) private pure returns (bytes memory) {
        return abi.encodePacked(G.KIND_SECP256K1_EIP712, vm.addr(uint256(index) + 1));
    }

    function _rootVote(address accountAddress, uint8 index, bytes32 vote) private pure returns (bytes memory) {
        (bytes32 r, bytes32 vs) =
            vm.signCompact(uint256(index) + 1, GlauxDigest.eip712TypedDigestFor(accountAddress, vote));
        return abi.encodePacked(r, vs);
    }

    function _opening() private view returns (bytes memory) {
        // Three seats, revealing seats 0 and 1, with no PQ reserve.
        return
            abi.encodePacked(uint8(4), _rootKey(0), _rootKey(1), rootKeyHashes[2], GlauxCommit.commitX(0, configSalt));
    }

    /// @dev Installs the daily validator and registers its aggregator, both through locked root calls.
    function _enroll(bytes32[] memory keys, uint8 threshold) internal {
        _rootCall(abi.encodeCall(IERC7579Account.installModule, (1, address(daily), abi.encode(keys, threshold))));
        _registerAggregator();
    }

    function _registerAggregator() internal {
        _rootCall(abi.encodeCall(Glaux7579Adapter.setAggregator, (address(agg), address(agg).codehash)));
    }

    function _uninstall() internal {
        _rootCall(abi.encodeCall(IERC7579Account.uninstallModule, (1, address(daily), bytes(""))));
    }

    function _rotation(bytes32[] memory next, uint8 threshold) internal view returns (bytes memory) {
        return abi.encodeCall(
            IERC7579Account.execute,
            (
                bytes32(0),
                abi.encodePacked(
                    address(daily), uint256(0), abi.encodeCall(GlauxStarkDailyValidator.setSignerSet, (next, threshold))
                )
            )
        );
    }

    function _context() internal view returns (bytes32 ns, uint64 generation) {
        return IGlauxValidatorContext(address(account)).validatorContext(address(daily));
    }

    /// @dev The adapter namespace of the live module epoch, derived independently of the adapter.
    function _namespace(bytes32 policy) internal view returns (bytes32) {
        (, uint32 epoch,) = account.module();
        return keccak256(abi.encode("erc7579.glaux.v1", false, epoch, policy));
    }

    // ---- Daily keys ----

    /// @dev Distinct key identifiers in ascending order: the leading byte orders them.
    function _keySet(string memory label, uint256 lead, uint256 n) private pure returns (bytes32[] memory keys) {
        keys = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            keys[i] = bytes32(((lead + i) << 248) | uint256(uint240(uint256(keccak256(abi.encode(label, i))))));
        }
    }

    function _keys(uint256 n) internal pure returns (bytes32[] memory) {
        return _keySet("glaux.test.daily.key", 1, n);
    }

    /// @dev Keys the account never enrolled. They sort above every key of `_keys`.
    function _foreignKeys(uint256 n) internal pure returns (bytes32[] memory) {
        return _keySet("glaux.test.foreign.key", 0x81, n);
    }

    function _one(bytes32 key) internal pure returns (bytes32[] memory keys) {
        keys = new bytes32[](1);
        keys[0] = key;
    }

    function _two(bytes32 first, bytes32 second) internal pure returns (bytes32[] memory keys) {
        keys = new bytes32[](2);
        (keys[0], keys[1]) = (first, second);
    }

    function _pair(bytes32[] memory keys, uint256 a, uint256 b) internal pure returns (bytes32[] memory) {
        return _two(keys[a], keys[b]);
    }

    // ---- Operations and signatures ----

    function _payload(uint256 value) internal view returns (bytes memory) {
        return abi.encodeCall(
            IERC7579Account.execute,
            (bytes32(0), abi.encodePacked(address(target), value, abi.encodeCall(StarkDailyTarget.ping, ())))
        );
    }

    /// @dev Generic validators occupy the high 160 nonce bits.
    function _op(address validator, uint64 seq, bytes memory payload, bool wrapped)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.nonce = (uint256(uint160(validator)) << 96) | seq;
        op.callData = wrapped ? abi.encodePacked(IUserOpExecution.executeUserOp.selector, payload) : payload;
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 500_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    /// @dev The adapter envelope: validator[20] || namespace[32] || generation[8].
    function _envelope(PackedUserOperation memory op) internal view returns (bytes memory) {
        address validator = address(uint160(op.nonce >> 96));
        (bytes32 ns, uint64 gen) = IGlauxValidatorContext(op.sender).validatorContext(validator);
        return abi.encodePacked(validator, ns, gen);
    }

    /// @dev A canonical per-operation signature over an unregistered header. The validator does not check batch
    /// membership, so it is enough for every check that stops at the account.
    function _encode(uint8 scheme, uint48 validUntil, bytes32[] memory signers, uint256 depth)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(bytes32(uint256(1)), uint32(0), scheme, validUntil, signers, new bytes32[](depth));
    }

    function _canonical(bytes32[] memory signers) internal pure returns (bytes memory) {
        return _encode(1, VALID_UNTIL, signers, 0);
    }

    /// @dev An operation of the account whose signature is the live envelope followed by `canonical`. It is
    /// wrapped, so its validation ticket is keyed by the whole operation: a ticket left pending by an earlier
    /// installation never meets one of a later installation in the same transaction.
    function _signed(uint64 seq, bytes memory canonical) internal view returns (PackedUserOperation memory op) {
        op = _op(address(daily), seq, _payload(1), true);
        op.signature = bytes.concat(_envelope(op), canonical);
    }

    /// @dev What the adapter hands the validator: the signature after the envelope.
    function _bare(address sender, bytes memory canonical) internal pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.signature = canonical;
    }

    function _aggregated() internal view returns (uint256) {
        return uint256(uint160(address(agg))) | (uint256(VALID_UNTIL) << 160);
    }

    /// @dev Account validation as EntryPoint, through the core, the adapter and the validator.
    function _validate(PackedUserOperation memory op) internal returns (uint256) {
        bytes32 hash = EP.getUserOpHash(op);
        vm.prank(G.ENTRYPOINT);
        return account.validateUserOp(op, hash, 0);
    }

    function _expectRejected(bytes memory canonical) internal {
        assertEq(_validate(_signed(0, canonical)), 1);
    }

    function _assertEnrollment(bytes32 ns, bytes32[] memory keys, uint8 threshold, uint64 generation) internal view {
        GlauxStarkDailyValidator.SignerSetView memory current = daily.signerSet(address(account), ns);
        assertEq(current.keyIds, keys);
        assertEq(current.signerSetRoot, keccak256(abi.encode(keys)));
        assertEq(uint256(current.threshold), uint256(threshold));
        assertEq(uint256(current.generation), uint256(generation));
        assertTrue(current.installed);
    }

    // ---- Batches ----

    function _nextHeader(uint32 opCount, bytes32 root) internal view returns (StarkBatchAggregator.BatchHeader memory) {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: uint64(block.chainid),
            entryPoint: G.ENTRYPOINT,
            aggregator: address(agg),
            batchSeq: 1,
            prevHeaderHash: bytes32(0),
            opCount: opCount,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    /// @dev Builds the batch tree over `ops` for the signers `keys`, registers its header and writes each
    /// envelope-prefixed signature.
    function _prove(PackedUserOperation[] memory ops, bytes32[] memory keys) internal returns (bytes32 h) {
        bytes32[] memory leaves = new bytes32[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            leaves[i] = _leafNode(ops[i], keys);
        }
        (bytes32 root, bytes32[][] memory paths) = _tree(leaves);
        StarkBatchAggregator.BatchHeader memory header = _nextHeader(uint32(ops.length), root);
        h = agg.submitBatch(header, abi.encodePacked(keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))));
        for (uint256 i; i < ops.length; ++i) {
            ops[i].signature =
                bytes.concat(_envelope(ops[i]), abi.encode(h, uint32(i), _schemeId(), VALID_UNTIL, keys, paths[i]));
        }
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
        return keccak256(abi.encode(packed, G.ENTRYPOINT, block.chainid));
    }

    function _leafNode(PackedUserOperation memory op, bytes32[] memory keys) internal view returns (bytes32) {
        bytes32 leaf = keccak256(
            abi.encode(
                keccak256("glaux.stark.op.v1"),
                _refUserOpHash(op),
                op.sender,
                op.nonce,
                _schemeId(),
                uint8(keys.length),
                keccak256(abi.encode(keys))
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    /// @dev Pad the leaf level to a power of two. Empty subtrees are hashes of their padded children.
    function _tree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory paths) {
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
                bytes32 right = level[2 * j + 1];
                up[j] = keccak256(abi.encodePacked(bytes1(0x01), level[2 * j], right));
            }
            level = up;
        }
        root = level[0];
    }

    function _handleAggregated(PackedUserOperation[] memory ops, bytes memory signature) internal {
        AggregatedOps[] memory groups = new AggregatedOps[](1);
        groups[0] = AggregatedOps(ops, address(agg), signature);
        vm.prank(BUNDLER, BUNDLER);
        EP.handleAggregatedOps(groups, BENEFICIARY);
    }

    /// @dev One proven batch of a native and a wrapped operation, signed by `signers`, through
    /// EntryPoint.handleAggregatedOps. Both must execute and advance the validator's nonce lane.
    function _runBatch(bytes32[] memory signers, uint64 seq) internal {
        uint256 calls = target.calls();
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _op(address(daily), seq, _payload(1), false);
        ops[1] = _op(address(daily), seq + 1, _payload(2), true);
        bytes32 h = _prove(ops, signers);
        bytes memory aggregated = agg.aggregateSignatures(ops);
        assertEq(aggregated, abi.encode(h));
        _handleAggregated(ops, aggregated);
        assertEq(target.calls(), calls + 2);
        uint192 lane = uint192(uint160(address(daily))) << 32;
        assertEq(EP.getNonce(address(account), lane) & type(uint64).max, uint256(seq) + 2);
    }

    /// @dev A single proven operation that must fail account validation inside its aggregated group.
    function _expectForgeryRejected(bytes32[] memory signers) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _op(address(daily), 0, _payload(1), false);
        bytes32 h = _prove(ops, signers);
        // The aggregator accepts the group: the batch is genuinely proven for the keys it names.
        assertEq(agg.validateUserOpSignature(ops[0]), ops[0].signature);
        agg.validateSignatures(ops, abi.encode(h));

        assertEq(_validate(ops[0]), 1);
        vm.expectRevert(
            abi.encodeWithSelector(IEntryPointAggregated.FailedOp.selector, uint256(0), "AA24 signature error")
        );
        _handleAggregated(ops, abi.encode(h));
        assertEq(target.calls(), 0);
    }

    // ---- Storage ----

    /// @dev The record of `owner` under `ns`: mapping(namespace => mapping(account => SignerSet)) at slot 0.
    function _setSlot(address owner, bytes32 ns) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(owner, keccak256(abi.encode(ns, uint256(0))))));
    }

    /// @dev The sixth word of a record: count, threshold, generation and the installed flag.
    function _packed(uint256 count, uint256 threshold, uint256 generation, bool installed)
        internal
        pure
        returns (uint256)
    {
        return count | (threshold << 8) | (generation << 16) | (installed ? uint256(1) << 80 : 0);
    }

    function _assertLayout(bytes32 ns, bytes32[] memory keys, bytes32 root, uint256 packed) internal view {
        uint256 base = _setSlot(address(account), ns);
        for (uint256 i; i < 4; ++i) {
            assertEq(vm.load(address(daily), bytes32(base + i)), i < keys.length ? keys[i] : bytes32(0));
        }
        assertEq(vm.load(address(daily), bytes32(base + 4)), root);
        assertEq(uint256(vm.load(address(daily), bytes32(base + 5))), packed);
    }

    function _coreSlots() internal pure returns (uint256[8] memory) {
        return [
            G.STATE_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PQ_ROOT_SLOT,
            G.PUBLISHED_SLOT,
            G.INIT_POLICY_SLOT
        ];
    }

    function _coreWords() internal view returns (uint256[8] memory words) {
        uint256[8] memory slots = _coreSlots();
        for (uint256 i; i < slots.length; ++i) {
            words[i] = uint256(vm.load(address(account), bytes32(slots[i])));
        }
    }
}

/// @dev GlauxAccount clone -> Glaux7579Adapter -> GlauxStarkDailyValidator -> StarkBatchAggregator ->
/// EntryPoint.handleAggregatedOps, for every supported signer-set shape.
contract StarkFrontRunTest is StarkDailyFixture {
    function test_frontRunPreservesAtomicBundle() public {
        bytes32[] memory keys = _keys(2);
        _enroll(keys, 2);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _op(address(daily), 0, _payload(1), false);
        StarkBatchAggregator.BatchHeader memory header = _nextHeader(1, _leafNode(ops[0], keys));
        bytes memory proof = abi.encode(agg.publicInputsHash(header));
        vm.recordLogs();
        vm.prank(address(0xface));
        bytes32 h = agg.submitBatch(header, proof);
        ops[0].signature =
            bytes.concat(_envelope(ops[0]), abi.encode(h, uint32(0), _schemeId(), VALID_UNTIL, keys, new bytes32[](0)));
        this.bundle(header, proof, ops, h);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 events;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(agg) && logs[i].topics[0] == StarkBatchAggregator.BatchSubmitted.selector) {
                ++events;
            }
        }
        assertEq(events, 1);
        (bytes32 root, uint32 count, uint48 expiry) = agg.batches(h);
        assertEq(root, header.merkleBatchRoot);
        assertEq(count, 1);
        assertEq(expiry, VALID_UNTIL);
        assertEq(target.calls(), 1);
    }

    function bundle(
        StarkBatchAggregator.BatchHeader calldata header,
        bytes calldata proof,
        PackedUserOperation[] calldata ops,
        bytes32 h
    ) external {
        assertEq(agg.submitBatch(header, proof), h);
        _handleAggregated(ops, abi.encode(h));
    }
}

contract StarkDailyEndToEndTest is StarkDailyFixture {
    function test_oneOfOneExecutesAnAggregatedBatch() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        uint256 paid = BENEFICIARY.balance;
        _runBatch(keys, 0);
        assertEq(address(target).balance, 3);
        assertGt(BENEFICIARY.balance, paid);
    }

    function test_twoOfTwoExecutesAnAggregatedBatch() public {
        bytes32[] memory keys = _keys(2);
        _enroll(keys, 2);
        _runBatch(keys, 0);
        assertEq(address(target).balance, 3);
    }

    function test_twoOfThreeExecutesWithEverySignerPair() public {
        _runEveryPair(3);
    }

    function test_twoOfFourExecutesWithEverySignerPair() public {
        _runEveryPair(4);
    }

    function test_oneOfThreeAcceptsEachSignerAndAPair() public {
        bytes32[] memory keys = _keys(3);
        _enroll(keys, 1);
        for (uint64 i; i < 3; ++i) {
            _runBatch(_one(keys[i]), 2 * i);
        }
        _runBatch(_pair(keys, 0, 2), 6);
        assertEq(target.calls(), 8);
    }

    function _runEveryPair(uint256 n) private {
        bytes32[] memory keys = _keys(n);
        _enroll(keys, 2);
        uint64 seq;
        for (uint256 a; a < n; ++a) {
            for (uint256 b = a + 1; b < n; ++b) {
                _runBatch(_pair(keys, a, b), seq);
                seq += 2;
            }
        }
        assertEq(target.calls(), n * (n - 1));
    }
}

/// @dev The ownership gap: a batch that the aggregator accepts must still name keys the account enrolled.
contract StarkDailyForgeryTest is StarkDailyFixture {
    function test_provenBatchSignedByForeignKeysFailsAccountValidation() public {
        _enroll(_keys(2), 2);
        _expectForgeryRejected(_foreignKeys(2));
    }

    function test_provenBatchSignedByOneForeignKeyFailsAOneOfOneAccount() public {
        _enroll(_keys(1), 1);
        _expectForgeryRejected(_foreignKeys(1));
    }

    function test_provenBatchMixingAnEnrolledAndAForeignKeyFails() public {
        bytes32[] memory keys = _keys(3);
        _enroll(keys, 2);
        _expectForgeryRejected(_two(keys[1], _foreignKeys(1)[0]));
    }

    function test_provenBatchBelowTheThresholdFails() public {
        bytes32[] memory keys = _keys(3);
        _enroll(keys, 2);
        _expectForgeryRejected(_one(keys[0]));
    }
}

contract StarkDailyAccountIsolationTest is StarkDailyFixture {
    function test_enrollmentIsIsolatedPerAccount() public {
        bytes32[] memory keys = _keys(1);
        bytes32[] memory foreign = _foreignKeys(1);
        _enroll(keys, 1);
        (bytes32 ns,) = _context();

        // Another account enrolls the foreign key under the very same namespace value.
        ScriptedAccount other = ScriptedAccount(deployCode(string.concat(SELF_FILE, "ScriptedAccount")));
        other.scriptContext(ns, 1);
        vm.prank(address(other));
        daily.onInstall(abi.encode(foreign, uint8(1)));
        PackedUserOperation memory bare = _bare(address(other), _canonical(foreign));
        vm.prank(address(other));
        assertEq(daily.validateUserOp(bare, bytes32(0)), _aggregated());

        // That enrollment authorizes nothing for the Glaux account, directly or through its adapter.
        bare.sender = address(account);
        vm.prank(address(account));
        assertEq(daily.validateUserOp(bare, bytes32(0)), 1);
        _expectRejected(_canonical(foreign));
        _assertEnrollment(ns, keys, 1, 1);
        assertEq(_validate(_signed(0, _canonical(keys))), _aggregated());
    }
}

/// @dev Checks that stop at account validation: key shape, scheme, expiry and canonical framing.
contract StarkDailyEncodingTest is StarkDailyFixture {
    function setUp() public override {
        super.setUp();
        _enroll(_keys(2), 1);
    }

    function test_thresholdOneAcceptsOneOrTwoEnrolledSigners() public {
        bytes32[] memory keys = _keys(2);
        assertEq(_validate(_signed(0, _canonical(_one(keys[0])))), _aggregated());
        assertEq(_validate(_signed(0, _canonical(_one(keys[1])))), _aggregated());

        // ERC-7766: the aggregator in the low 160 bits, the signed expiry above it and no validAfter.
        uint256 word = _validate(_signed(0, _canonical(keys)));
        assertEq(address(uint160(word)), address(agg));
        assertEq(uint256(uint48(word >> 160)), uint256(VALID_UNTIL));
        assertEq(word >> 208, 0);
    }

    function test_zeroUnsortedAndDuplicateKeysAreRejected() public {
        bytes32[] memory keys = _keys(2);
        _expectRejected(_canonical(_one(bytes32(0))));
        _expectRejected(_canonical(_two(bytes32(0), keys[0])));
        _expectRejected(_canonical(_two(keys[1], keys[0])));
        _expectRejected(_canonical(_two(keys[0], keys[0])));
        _expectRejected(_canonical(_two(keys[1], keys[1])));
    }

    function test_nonEnrolledKeysAreRejectedInEveryPosition() public {
        bytes32[] memory keys = _keys(2);
        bytes32[] memory foreign = _foreignKeys(2);
        _expectRejected(_canonical(_one(foreign[0])));
        _expectRejected(_canonical(foreign));
        _expectRejected(_canonical(_two(keys[0], foreign[0])));
        _expectRejected(_canonical(_two(keys[1], foreign[1])));
        // A key below, and a key between, the enrolled ones.
        _expectRejected(_canonical(_one(bytes32(uint256(1)))));
        _expectRejected(_canonical(_two(keys[0], bytes32(uint256(keys[0]) + 1))));
    }

    function test_wrongSchemeAndZeroExpiryAreRejected() public {
        bytes32[] memory keys = _keys(2);
        _expectRejected(_encode(0, VALID_UNTIL, keys, 0));
        _expectRejected(_encode(2, VALID_UNTIL, keys, 0));
        _expectRejected(_encode(3, VALID_UNTIL, keys, 0));
        _expectRejected(_encode(255, VALID_UNTIL, keys, 0));
        _expectRejected(_encode(1, 0, keys, 0));

        // Any nonzero expiry is returned verbatim: EntryPoint enforces it, the aggregator matches it to the batch.
        uint256 low = uint256(uint160(address(agg)));
        assertEq(_validate(_signed(0, _encode(1, 1, keys, 0))), low | (uint256(1) << 160));
        assertEq(
            _validate(_signed(0, _encode(1, type(uint48).max, keys, 16))), low | (uint256(type(uint48).max) << 160)
        );
    }

    /// @dev Every encoding the aggregator refuses to decode is refused by the validator too, so the account never
    /// names the aggregator for a signature the aggregator cannot read.
    function test_nonCanonicalSignaturesAreRejectedLikeTheAggregator() public {
        bytes32[] memory keys = _keys(2);
        bytes memory good = _canonical(_one(keys[0]));
        assertEq(good.length, 288);
        assertEq(_validate(_signed(0, good)), _aggregated());

        // Shorter than the head, one key and both length words.
        _expectMalformed("", 1);
        _expectMalformed(_truncate(good, 191), 1);
        _expectMalformed(_truncate(good, 287), 5);
        // keyIds offset other than 192.
        _expectMalformed(_withWord(good, 128, 224), 2);
        _expectMalformed(_withWord(good, 128, 0), 2);
        // A key count beyond the remaining bytes, and a second key announced without room for the path length.
        _expectMalformed(_withWord(good, 192, type(uint256).max), 3);
        _expectMalformed(_withWord(good, 192, 2), 4);
        // Path offset not immediately after keyIds.
        _expectMalformed(_withWord(good, 160, 288), 4);
        // Path length beyond the remaining bytes, and trailing bytes.
        _expectMalformed(_withWord(good, 256, 1), 5);
        _expectMalformed(bytes.concat(good, hex"00"), 6);
        _expectMalformed(bytes.concat(good, bytes32(0)), 6);
        // Dirty high bits in leafIndex, schemeId and validUntil.
        _expectMalformed(_withWord(good, 32, uint256(1) << 32), 7);
        _expectMalformed(_withWord(good, 64, 0x101), 7);
        _expectMalformed(_withWord(good, 96, (uint256(1) << 48) | VALID_UNTIL), 7);

        // Canonical framing with a key or path count outside the aggregator's bounds.
        bytes memory badKeys = abi.encodeWithSelector(StarkBatchAggregator.InvalidKeySet.selector);
        _expectRejectedByBoth(_encode(1, VALID_UNTIL, new bytes32[](0), 1), badKeys);
        _expectRejectedByBoth(_canonical(_keys(3)), badKeys);
        _expectRejectedByBoth(
            _encode(1, VALID_UNTIL, keys, 17), abi.encodeWithSelector(StarkBatchAggregator.InvalidPathLength.selector)
        );
    }

    function _expectMalformed(bytes memory canonical, uint8 reason) private {
        _expectRejectedByBoth(
            canonical, abi.encodeWithSelector(StarkBatchAggregator.MalformedSignature.selector, reason)
        );
    }

    function _expectRejectedByBoth(bytes memory canonical, bytes memory aggregatorError) private {
        PackedUserOperation memory op = _signed(0, canonical);
        assertEq(_validate(op), 1);
        vm.expectRevert(aggregatorError);
        agg.validateUserOpSignature(op);
    }

    function _withWord(bytes memory data, uint256 offset, uint256 value) private pure returns (bytes memory out) {
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(add(add(out, 0x20), offset), value)
        }
    }

    function _truncate(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = data[i];
        }
    }
}

contract StarkDailyInstallTest is StarkDailyFixture {
    function test_installBindsTheNamespaceOfTheModuleEpoch() public {
        bytes32[] memory keys = _keys(3);
        bytes32 ns = _namespace(POLICY);
        bytes memory payload = _rootPayload(
            abi.encodeCall(IERC7579Account.installModule, (1, address(daily), abi.encode(keys, uint8(2))))
        );
        vm.expectEmit(true, true, false, true, address(daily));
        emit GlauxStarkDailyValidator.StarkSignerSetInstalled(
            address(account), ns, 1, keccak256(abi.encode(keys)), 2, keys
        );
        invoke(address(account), payload);

        (bytes32 liveNs, uint64 adapterGeneration) = _context();
        assertEq(liveNs, ns);
        assertEq(uint256(adapterGeneration), 1);
        assertEq(daily.installedNamespace(address(account)), ns);
        _assertEnrollment(ns, keys, 2, 1);

        // Six words per record at keccak256(account . keccak256(namespace . 0)), and the pointer at slot 1.
        _assertLayout(ns, keys, keccak256(abi.encode(keys)), _packed(3, 2, 1, true));
        assertEq(vm.load(address(daily), keccak256(abi.encode(address(account), uint256(1)))), ns);
    }
}

contract StarkDailyEpochTest is StarkDailyFixture {
    function test_moduleEpochBumpInvalidatesTheOldEnrollment() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        (bytes32 oldNs,) = _context();
        PackedUserOperation memory op = _signed(0, _canonical(keys));
        PackedUserOperation memory bare = _bare(address(account), _canonical(keys));
        assertEq(_validate(op), _aggregated());

        // The same adapter and policy under the next module epoch.
        _setAdapter(POLICY);
        bytes32 ns = _namespace(POLICY);
        assertNotEq(ns, oldNs);
        assertFalse(IERC7579Account(address(account)).isModuleInstalled(1, address(daily), ""));
        // The adapter refuses the old envelope, and the validator refuses the account in its new namespace.
        assertEq(_validate(op), 1);
        vm.prank(address(account));
        assertEq(daily.validateUserOp(bare, bytes32(0)), 1);
        // The old record still exists under the old namespace, where nothing reads it any more.
        _assertEnrollment(oldNs, keys, 1, 1);
        assertFalse(daily.signerSet(address(account), ns).installed);

        // Reinstalled under the new epoch with another key: only that key signs.
        bytes32[] memory fresh = _foreignKeys(1);
        _enroll(fresh, 1);
        assertEq(daily.installedNamespace(address(account)), ns);
        _assertEnrollment(ns, fresh, 1, 1);
        _expectRejected(_canonical(keys));
        assertEq(_validate(_signed(0, _canonical(fresh))), _aggregated());
        _runBatch(fresh, 0);
    }
}

contract StarkDailyUninstallTest is StarkDailyFixture {
    function test_uninstallClearsTheEnrollment() public {
        bytes32[] memory keys = _keys(3);
        _enroll(keys, 2);
        (bytes32 ns,) = _context();
        PackedUserOperation memory op = _signed(0, _canonical(_pair(keys, 0, 2)));
        PackedUserOperation memory bare = _bare(address(account), _canonical(_pair(keys, 0, 2)));
        assertEq(_validate(op), _aggregated());

        bytes memory payload =
            _rootPayload(abi.encodeCall(IERC7579Account.uninstallModule, (1, address(daily), bytes(""))));
        vm.expectEmit(true, true, false, true, address(daily));
        emit GlauxStarkDailyValidator.StarkSignerSetUninstalled(address(account), ns, 2);
        invoke(address(account), payload);

        // Every word of the record is zero again, except the generation.
        _assertLayout(ns, new bytes32[](0), bytes32(0), _packed(0, 0, 2, false));
        assertEq(daily.installedNamespace(address(account)), bytes32(0));
        assertFalse(daily.signerSet(address(account), ns).installed);
        assertEq(_validate(op), 1);
        vm.prank(address(account));
        assertEq(daily.validateUserOp(bare, bytes32(0)), 1);

        // A reinstall continues the validator's generation under the adapter's next installation.
        _enroll(keys, 2);
        (, uint64 adapterGeneration) = _context();
        assertEq(uint256(adapterGeneration), 2);
        _assertEnrollment(ns, keys, 2, 3);
        assertEq(_validate(op), 1);
        assertEq(_validate(_signed(0, _canonical(_pair(keys, 0, 2)))), _aggregated());
    }

    function test_forcedUninstallLeavesAStaleRecordThatReinstallReplaces() public {
        bytes32[] memory wide = _keys(4);
        _enroll(wide, 2);
        (bytes32 ns,) = _context();
        PackedUserOperation memory op = _signed(0, _canonical(_pair(wide, 1, 3)));
        assertEq(_validate(op), _aggregated());

        // The callback is skipped, so the record survives. The adapter no longer routes to the validator.
        _rootCall(abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (1, address(daily), bytes(""))));
        _assertEnrollment(ns, wide, 2, 1);
        assertEq(_validate(op), 1);

        // The next installation rewrites all four key slots.
        bytes32[] memory narrow = _one(wide[0]);
        _enroll(narrow, 1);
        _assertEnrollment(ns, narrow, 1, 2);
        _assertLayout(ns, narrow, keccak256(abi.encode(narrow)), _packed(1, 1, 2, true));
        _expectRejected(_canonical(_pair(wide, 1, 3)));
        _expectRejected(_canonical(_one(wide[1])));
        assertEq(_validate(_signed(0, _canonical(narrow))), _aggregated());
    }

    function test_uninstallWithoutAnInstallationOnlyAdvancesTheCallersGeneration() public {
        vm.prank(address(0xE0A));
        daily.onUninstall("");
        GlauxStarkDailyValidator.SignerSetView memory current = daily.signerSet(address(0xE0A), bytes32(0));
        assertEq(uint256(current.generation), 1);
        assertEq(current.keyIds.length, 0);
        assertFalse(current.installed);
        assertFalse(daily.signerSet(address(account), bytes32(0)).installed);
    }
}

contract StarkDailyBootstrapTest is StarkDailyFixture {
    function test_permissionlessBootstrapInstallsThroughTheLiveContext() public {
        bytes32[] memory keys = _keys(3);
        bytes32 salt = keccak256("glaux.test.stark.daily.bootstrap");
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = ModuleInit(1, address(daily), address(daily).codehash, abi.encode(keys, uint8(2)));
        bytes32 policy = keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(inits))));
        _setAdapter(policy);

        // The account is not locked here, so the validator reads the namespace from the account itself.
        vm.prank(address(0xCAFE));
        Glaux7579Adapter(payable(address(account))).bootstrapModules(salt, inits);
        bytes32 ns = _namespace(policy);
        assertEq(daily.installedNamespace(address(account)), ns);
        _assertEnrollment(ns, keys, 2, 1);

        _registerAggregator();
        _runBatch(_pair(keys, 0, 2), 0);
    }
}

/// @dev Signer-set rotation and the shape rules shared by installation and rotation.
contract StarkDailyRotationTest is StarkDailyFixture {
    function test_rootRotatesTheSignerSetWhileTheAccountIsLocked() public {
        bytes32[] memory keys = _keys(2);
        bytes32[] memory next = _foreignKeys(3);
        _enroll(keys, 2);
        (bytes32 ns,) = _context();

        bytes memory payload = _rootPayload(_rotation(next, 2));
        vm.expectEmit(true, true, false, true, address(daily));
        emit GlauxStarkDailyValidator.StarkSignerSetChanged(
            address(account), ns, 2, keccak256(abi.encode(next)), 2, next
        );
        invoke(address(account), payload);

        _assertEnrollment(ns, next, 2, 2);
        _expectRejected(_canonical(keys));
        assertEq(_validate(_signed(0, _canonical(_pair(next, 0, 2)))), _aggregated());
    }
}

contract StarkDailyRotationAuthorityTest is StarkDailyFixture {
    function test_enrolledSignersCannotRotateTheSetThroughAnAggregatedOperation() public {
        bytes32[] memory keys = _keys(3);
        bytes32[] memory next = _foreignKeys(1);
        _enroll(keys, 2);
        (bytes32 ns,) = _context();

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = _op(address(daily), 0, _rotation(next, 1), true);
        _prove(ops, _pair(keys, 0, 1));
        bytes memory signature = agg.aggregateSignatures(ops);
        bytes32 opHash = EP.getUserOpHash(ops[0]);
        vm.recordLogs();
        _handleAggregated(ops, signature);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 reverts;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory entry = logs[i];
            if (
                entry.emitter == G.ENTRYPOINT
                    && entry.topics[0] == IEntryPointAggregated.UserOperationRevertReason.selector
            ) {
                assertEq(entry.topics[1], opHash);
                assertEq(entry.topics[2], bytes32(uint256(uint160(address(account)))));
                assertEq(
                    entry.data,
                    abi.encode(ops[0].nonce, abi.encodePacked(GlauxStarkDailyValidator.Unauthorized.selector))
                );
                ++reverts;
            }
        }
        assertEq(reverts, 1, "EntryPoint must report the rotation revert");
        _assertEnrollment(ns, keys, 2, 1);
        _runBatch(_pair(keys, 0, 1), 1);
    }
}

contract StarkDailySignerSetTest is StarkDailyFixture {
    function test_invalidSignerSetsAreRejectedOnInstallAndOnRotation() public {
        bytes32[] memory keys = _keys(4);
        // A zero and an excessive threshold, fewer keys than the threshold, no key, five keys, a zero key,
        // descending keys and a repeated key.
        bytes32[][] memory sets = new bytes32[][](8);
        sets[0] = keys;
        sets[1] = keys;
        sets[2] = _one(keys[0]);
        sets[3] = new bytes32[](0);
        sets[4] = _keys(5);
        sets[5] = _two(bytes32(0), keys[0]);
        sets[6] = _two(keys[1], keys[0]);
        sets[7] = _two(keys[0], keys[0]);
        uint8[8] memory thresholds = [0, 3, 2, 1, 2, 1, 1, 1];

        for (uint256 i; i < sets.length; ++i) {
            failed(
                address(account),
                _rootPayload(
                    abi.encodeCall(
                        IERC7579Account.installModule, (1, address(daily), abi.encode(sets[i], thresholds[i]))
                    )
                ),
                GlauxStarkDailyValidator.InvalidSignerSet.selector
            );
        }
        assertFalse(IERC7579Account(address(account)).isModuleInstalled(1, address(daily), ""));

        _enroll(keys, 2);
        (bytes32 ns,) = _context();
        for (uint256 i; i < sets.length; ++i) {
            failed(
                address(account),
                _rootPayload(_rotation(sets[i], thresholds[i])),
                GlauxStarkDailyValidator.InvalidSignerSet.selector
            );
        }
        _assertEnrollment(ns, keys, 2, 1);
    }

    function test_rotationRequiresAnActiveInstallation() public {
        bytes32[] memory keys = _keys(1);
        bytes4 absent = GlauxStarkDailyValidator.NotInstalled.selector;

        failed(address(account), _rootPayload(_rotation(keys, 1)), absent);

        _enroll(keys, 1);
        vm.prank(address(0xE0A));
        vm.expectRevert(GlauxStarkDailyValidator.Unauthorized.selector);
        daily.setSignerSet(keys, 1);

        _uninstall();
        failed(address(account), _rootPayload(_rotation(keys, 1)), absent);
    }
}

contract StarkDailyAggregatorPinTest is StarkDailyFixture {
    function test_aggregatorCodeChangeOrDelegationFailsClosed() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        PackedUserOperation memory op = _signed(0, _canonical(keys));
        PackedUserOperation memory bare = _bare(address(account), _canonical(keys));
        assertEq(_validate(op), _aggregated());

        // Other code, no code and an EIP-7702 delegation designator at the pinned address.
        bytes memory code = address(agg).code;
        bytes[3] memory replacements = [bytes(hex"00"), bytes(""), abi.encodePacked(hex"ef0100", address(daily))];
        for (uint256 i; i < replacements.length; ++i) {
            vm.etch(address(agg), replacements[i]);
            assertEq(_validate(op), 1);
            vm.prank(address(account));
            assertEq(daily.validateUserOp(bare, bytes32(0)), 1);
        }

        vm.etch(address(agg), code);
        assertEq(_validate(op), _aggregated());
    }
}

contract StarkDailyP2spxTest is StarkDailyFixture {
    function _schemeId() internal pure override returns (uint8) {
        return 3;
    }

    function test_p2spxPinnedForAccountAndAggregatedExecution() public {
        assertEq(daily.SCHEME_ID(), 3);
        bytes32[] memory keys = _keys(2);
        _enroll(keys, 2);
        assertEq(_validate(_signed(0, _encode(1, VALID_UNTIL, keys, 0))), 1);
        assertEq(_validate(_signed(0, _encode(3, VALID_UNTIL, keys, 0))), _aggregated());
        _runBatch(keys, 0);
    }
}

contract StarkDailyConstructorTest is StarkDailyFixture {
    function test_constructorRejectsUnsupportedSchemes() public {
        uint8[3] memory invalid = [uint8(0), 2, 4];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(agg), abi.encodeWithSignature("SCHEME_ID()"), abi.encode(invalid[i]));
            vm.expectRevert(GlauxStarkDailyValidator.InvalidConfiguration.selector);
            new GlauxStarkDailyValidator(address(agg), address(agg).codehash);
        }
    }

    /// @dev Uses `new` so that constructor reverts surface as custom errors.
    function test_constructorPinsTheAggregatorCodeAndEnvelope() public {
        bytes32 hash = address(agg).codehash;
        bytes4 bad = GlauxStarkDailyValidator.InvalidConfiguration.selector;

        // The zero address, an address without code, a wrong pin and an EIP-7702 delegation designator.
        vm.expectRevert(bad);
        new GlauxStarkDailyValidator(address(0), bytes32(0));
        vm.expectRevert(bad);
        new GlauxStarkDailyValidator(address(0xA66), keccak256(""));
        vm.expectRevert(bad);
        new GlauxStarkDailyValidator(address(agg), bytes32(uint256(hash) ^ 1));
        address delegated = address(0xD7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(agg)));
        vm.expectRevert(bad);
        new GlauxStarkDailyValidator(delegated, delegated.codehash);

        // An aggregator that skips another prefix would decode other bytes than the validator checks.
        address unprefixed = _deployAggregator(0, 1);
        vm.expectRevert(bad);
        new GlauxStarkDailyValidator(unprefixed, unprefixed.codehash);

        GlauxStarkDailyValidator pinned = new GlauxStarkDailyValidator(address(agg), hash);
        assertEq(pinned.AGGREGATOR(), address(agg));
        assertEq(pinned.AGGREGATOR_HASH(), hash);
    }
}

contract StarkDailyModuleSurfaceTest is StarkDailyFixture {
    function test_moduleSurfaceAndPins() public view {
        for (uint256 id; id < 6; ++id) {
            assertEq(daily.isModuleType(id), id == 1);
        }
        assertTrue(daily.supportsGlauxNamespace());
        assertEq(daily.AGGREGATOR(), address(agg));
        assertEq(daily.AGGREGATOR_HASH(), address(agg).codehash);
        assertEq(daily.ENVELOPE_LENGTH(), agg.SIG_PREFIX_LENGTH());
        assertEq(uint256(daily.SCHEME_ID()), uint256(agg.SCHEME_ID()));
        assertEq(daily.MAX_ENROLLED_KEYS(), 4);
        assertEq(daily.MAX_SIGNERS(), 2);
    }

    function test_erc1271IsNotSupported() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        bytes32 message = keccak256("glaux.test.stark.daily.message");
        assertEq(daily.isValidSignatureWithSender(address(this), message, _canonical(keys)), bytes4(0xffffffff));
        // Through the account's ERC-1271 port, which relays to the adapter and the named validator.
        assertEq(
            account.isValidSignature(message, abi.encodePacked(address(daily), _canonical(keys))), bytes4(0xffffffff)
        );
    }

    /// @dev EIP-170 bounds the runtime and EIP-3860 the initcode, constructor arguments included.
    function test_validatorFitsTheDeploymentLimits() public view {
        string memory artifact = "GlauxStarkDailyValidator.sol:GlauxStarkDailyValidator";
        uint256 runtime = vm.getDeployedCode(artifact).length;
        assertGt(runtime, 0);
        assertLe(runtime, 24_576, "GlauxStarkDailyValidator runtime above EIP-170");
        assertEq(address(daily).code.length, runtime);
        assertLe(vm.getCode(artifact).length + 2 * 32, 49_152, "GlauxStarkDailyValidator initcode above EIP-3860");
    }
}

contract StarkDailyContextTest is StarkDailyFixture {
    function test_directValidationFailsClosed() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        (bytes32 ns,) = _context();
        PackedUserOperation memory bare = _bare(address(account), _canonical(keys));

        vm.prank(address(account));
        assertEq(daily.validateUserOp(bare, bytes32(0)), _aggregated());
        // A caller other than the sender of the operation.
        assertEq(daily.validateUserOp(bare, bytes32(0)), 1);

        // Senders without a validator context: an address without code, then a contract that refuses the query.
        ScriptedAccount other = ScriptedAccount(deployCode(string.concat(SELF_FILE, "ScriptedAccount")));
        address[2] memory senders = [address(0xE0A), address(other)];
        for (uint256 i; i < senders.length; ++i) {
            bare.sender = senders[i];
            vm.prank(senders[i]);
            assertEq(daily.validateUserOp(bare, bytes32(0)), 1);
        }

        // A context alone is not an enrollment, even under the namespace of an enrolled account.
        other.scriptContext(ns, 1);
        vm.prank(address(other));
        assertEq(daily.validateUserOp(bare, bytes32(0)), 1);
    }

    function test_installOutsideAnAdapterInstallationIsRejected() public {
        bytes memory data = abi.encode(_keys(1), uint8(1));
        bytes4 rejected = GlauxStarkDailyValidator.InvalidInstallation.selector;

        // The Glaux account outside an installation: its adapter holds no context for the validator.
        vm.prank(address(account));
        vm.expectRevert(rejected);
        daily.onInstall(data);

        // A foreign account whose module record names no admissible adapter, then one that names the adapter.
        ScriptedAccount other = ScriptedAccount(deployCode(string.concat(SELF_FILE, "ScriptedAccount")));
        vm.prank(address(other));
        vm.expectRevert(rejected);
        daily.onInstall(data);
        other.scriptModule(address(adapter));
        vm.prank(address(other));
        vm.expectRevert(rejected);
        daily.onInstall(data);

        assertEq(daily.installedNamespace(address(account)), bytes32(0));
        assertEq(daily.installedNamespace(address(other)), bytes32(0));
    }
}

/// @dev The eight core words of the account around the daily validator.
contract StarkDailyFrameTest is StarkDailyFixture {
    function test_validationWritesNoStorageAndReadsOnlyTheAccountsRecord() public {
        bytes32[] memory keys = _keys(4);
        _enroll(keys, 2);
        (bytes32 ns,) = _context();
        PackedUserOperation memory op = _signed(0, _canonical(_pair(keys, 1, 3)));
        bytes32 hash = EP.getUserOpHash(op);
        bytes32 frame = keccak256(abi.encode(_coreWords()));

        vm.record();
        vm.prank(G.ENTRYPOINT);
        assertEq(account.validateUserOp(op, hash, 0), _aggregated());

        _assertNoWrites(address(account));
        _assertNoWrites(address(daily));
        _assertAssociatedReads(ns);
        assertEq(keccak256(abi.encode(_coreWords())), frame);
    }

    function _assertNoWrites(address where) private view {
        (, bytes32[] memory writes) = vm.accesses(where);
        assertEq(writes.length, 0);
    }

    /// @dev ERC-7562: every slot the validator reads lies in the record keyed by the account.
    function _assertAssociatedReads(bytes32 ns) private view {
        (bytes32[] memory reads,) = vm.accesses(address(daily));
        assertGt(reads.length, 0);
        uint256 base = _setSlot(address(account), ns);
        for (uint256 i; i < reads.length; ++i) {
            assertGe(uint256(reads[i]), base);
            assertLt(uint256(reads[i]) - base, 6);
        }
    }
}

contract StarkDailyExecutionFrameTest is StarkDailyFixture {
    function test_theEightCoreWordsSurviveInstallationAndAnAggregatedBatch() public {
        bytes32[] memory keys = _keys(2);
        uint256[8] memory initial = _coreWords();
        _enroll(keys, 2);

        // The two root spends advanced the spend nonce in the state word. Nothing else moved.
        uint256[8] memory installed = _coreWords();
        assertEq(installed[0], initial[0] + 2);
        for (uint256 i = 1; i < 8; ++i) {
            assertEq(installed[i], initial[i]);
        }

        _runBatch(keys, 0);
        assertEq(keccak256(abi.encode(_coreWords())), keccak256(abi.encode(installed)));
    }
}

contract StarkDailyFrameDriftTest is StarkDailyFixture {
    function test_frameGuardRevertsWhenAValidatorCallbackMovesACoreWord() public {
        bytes32[] memory keys = _keys(1);
        _enroll(keys, 1);
        FrameDriftValidator drifter =
            FrameDriftValidator(deployCode(string.concat(SELF_FILE, "FrameDriftValidator"), abi.encode(address(agg))));
        _rootCall(abi.encodeCall(IERC7579Account.installModule, (1, address(drifter), bytes(""))));

        PackedUserOperation memory op = _op(address(drifter), 0, _payload(0), true);
        op.signature = _envelope(op);
        bytes32 hash = EP.getUserOpHash(op);
        uint256[8] memory slots = _coreSlots();
        for (uint256 i; i < slots.length; ++i) {
            drifter.selectSlot(slots[i]);
            bytes32 initial = vm.load(address(account), bytes32(slots[i]));
            vm.prank(G.ENTRYPOINT);
            vm.expectRevert(Glaux7579Adapter.FrameChanged.selector);
            account.validateUserOp(op, hash, 0);
            assertEq(vm.load(address(account), bytes32(slots[i])), initial);
        }

        // The daily validator passes under the same guard, next to the drifting one.
        assertEq(_validate(_signed(0, _canonical(keys))), _aggregated());
    }
}
