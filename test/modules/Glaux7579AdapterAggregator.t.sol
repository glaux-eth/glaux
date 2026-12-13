// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
// Imported so that a run filtered to this file still builds the artifact that deployCodeTo reads.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {ModuleInit, IERC7579Account, IUserOpExecution} from "../../src/interfaces/IERC7579Account.sol";
import {IFalconSessionChargeable} from "../../src/interfaces/IGlauxNamespaceAware.sol";
import {Glaux7579Adapter} from "../../src/modules/Glaux7579Adapter.sol";
import {IStarkBatchVerifier, StarkBatchAggregator} from "../../src/modules/StarkBatchAggregator.sol";
import {ChecksRelay, EightSlotAccount, HandlerMock, ModuleTarget} from "./Glaux7579Adapter.t.sol";

/// @dev EntryPoint v0.7 `UserOpsPerAggregator`; the aggregator is ABI-encoded as an address.
struct UserOpsPerAggregator {
    PackedUserOperation[] userOps;
    address aggregator;
    bytes signature;
}

/// @dev Selector-identical subset of EntryPoint v0.7 over the repository's PackedUserOperation type.
interface IEntryPointV07 {
    error FailedOp(uint256 opIndex, string reason);
    error FailedOpWithRevert(uint256 opIndex, string reason, bytes inner);
    error SignatureValidationFailed(address aggregator);

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function handleAggregatedOps(UserOpsPerAggregator[] calldata opsPerAggregator, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts exactly the publicly computable public-inputs hash as the proof.
contract AdapterStarkVerifierMock is IStarkBatchVerifier {
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external pure returns (bool) {
        return proof.length == 32 && bytes32(proof) == publicInputsHash;
    }
}

/// @dev Module surface shared by the validator doubles. Namespace-aware, so a fresh namespace may reinstall one.
abstract contract ValidatorDouble {
    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }

    function onInstall(bytes calldata) external payable {}

    function onUninstall(bytes calldata) external payable {}

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @notice MOCK ONLY: stands in for the daily post-quantum validator of docs/pq-stark-aggregator-spec.md §2. It reads
/// the expiry from the canonical per-operation signature that the adapter hands over after stripping its 60-byte
/// envelope, and returns it with the pinned aggregator. Batch membership is the aggregator's to check.
contract StarkDailyValidatorMock is ValidatorDouble {
    address public immutable AGGREGATOR;

    constructor(address aggregator) {
        AGGREGATOR = aggregator;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32) external view returns (uint256) {
        if (op.signature.length < 256) return 1;
        uint256 validUntil = uint256(bytes32(op.signature[96:128]));
        if (validUntil == 0 || validUntil > type(uint48).max) return 1;
        return uint256(uint160(AGGREGATOR)) | (validUntil << 160);
    }
}

/// @dev Returns whatever validation word the test scripts.
contract ScriptedValidator is ValidatorDouble {
    uint256 public verdict;

    function script(uint256 value) external {
        verdict = value;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32) external view returns (uint256) {
        return verdict;
    }
}

/// @dev A scripted validator that advertises the session debit interface, like FalconSessionValidator.
contract ChargeableScriptedValidator is ScriptedValidator {
    uint256 public constant COST = 1234;
    uint256 public charged;

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IFalconSessionChargeable).interfaceId || id == 0x01ffc9a7;
    }

    function executionGasCost(bytes32, PackedUserOperation calldata) external pure returns (uint256) {
        return COST;
    }

    function chargeExecution(bytes32, uint256, uint256 maxGasCost) external {
        charged += maxGasCost;
    }
}

/// @dev Names a registered aggregator after moving the core state word, which the frame guard must catch.
contract DriftingValidator is ValidatorDouble {
    address public immutable AGGREGATOR;

    constructor(address aggregator) {
        AGGREGATOR = aggregator;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32) external returns (uint256) {
        Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        bytes32 slot = bytes32(G.STATE_SLOT);
        vm.store(msg.sender, slot, bytes32(uint256(vm.load(msg.sender, slot)) + 1));
        return uint160(AGGREGATOR);
    }
}

/// @notice MOCK ONLY: accepts every group, standing in for a foreign aggregator a bundler might choose.
contract PermissiveAggregator {
    function validateSignatures(PackedUserOperation[] calldata, bytes calldata) external pure {}
}

abstract contract AdapterAggregatorFixture is Test {
    IEntryPointV07 internal constant EP = IEntryPointV07(G.ENTRYPOINT);
    bytes32 internal constant SALT = keccak256("glaux.test.aggregator.salt");
    bytes32 internal constant PROGRAM_ID = keccak256("glaux.test.stark.program");
    bytes32 internal constant KEY_ID = keccak256("glaux.test.daily.key");
    uint48 internal constant VALID_UNTIL = 1_800_000_000;
    uint256 internal constant NOW = VALID_UNTIL - 1 days;
    uint16 internal constant ENVELOPE = 60;
    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    address internal constant BUNDLER = address(0xB0B);
    string internal constant SELF_FILE = "Glaux7579AdapterAggregator.t.sol:";

    Glaux7579Adapter internal impl;
    EightSlotAccount internal core;
    ModuleTarget internal target;
    StarkBatchAggregator internal agg;
    StarkDailyValidatorMock internal daily;
    address internal checks;

    function setUp() public virtual {
        vm.warp(NOW);
        deployCodeTo("EntryPoint.sol:EntryPoint", G.ENTRYPOINT);
        checks = deployCode("Glaux7579Adapter.t.sol:ChecksRelay");
        impl = Glaux7579Adapter(payable(deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(checks))));
        target = ModuleTarget(deployCode("Glaux7579Adapter.t.sol:ModuleTarget"));
        address verifier = deployCode(string.concat(SELF_FILE, "AdapterStarkVerifierMock"));
        agg = StarkBatchAggregator(
            deployCode(
                "StarkBatchAggregator.sol:StarkBatchAggregator",
                abi.encode(G.ENTRYPOINT, verifier, verifier.codehash, PROGRAM_ID, ENVELOPE)
            )
        );
        daily = StarkDailyValidatorMock(
            deployCode(string.concat(SELF_FILE, "StarkDailyValidatorMock"), abi.encode(address(agg)))
        );
        core = _newAccount();
    }

    /// @dev An eight-slot core model whose module is the adapter, bootstrapped with the daily validator.
    function _newAccount() internal returns (EightSlotAccount c) {
        c = EightSlotAccount(payable(deployCode("Glaux7579Adapter.t.sol:EightSlotAccount", abi.encode(checks))));
        vm.deal(address(c), 2 ether);
        _configure(c, SALT, 1, address(daily));
    }

    function _acct(EightSlotAccount c) internal pure returns (Glaux7579Adapter) {
        return Glaux7579Adapter(payable(address(c)));
    }

    function _inits(address validator) internal view returns (ModuleInit[] memory inits) {
        inits = new ModuleInit[](1);
        inits[0] = ModuleInit(1, validator, validator.codehash, "");
    }

    function _policy(bytes32 salt, address validator) internal view returns (bytes32) {
        return keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(_inits(validator)))));
    }

    function _configure(EightSlotAccount c, bytes32 salt, uint32 epoch, address validator) internal {
        c.configure(address(impl), epoch, true, _policy(salt, validator));
        _acct(c).bootstrapModules(salt, _inits(validator));
    }

    /// @dev Registration goes through the core's locked self-call, the same admin path as installModule.
    function _register(EightSlotAccount c, address aggregator) internal {
        c.root(abi.encodeCall(Glaux7579Adapter.setAggregator, (aggregator, aggregator.codehash)));
    }

    function _revoke(EightSlotAccount c, address aggregator) internal {
        c.root(abi.encodeCall(Glaux7579Adapter.setAggregator, (aggregator, bytes32(0))));
    }

    function _installValidator(address validator) internal {
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, validator, bytes(""))));
    }

    function _aggregated(address aggregator) internal pure returns (uint256) {
        return uint256(uint160(aggregator)) | (uint256(VALID_UNTIL) << 160);
    }

    function _body(uint256 value) internal view returns (bytes memory) {
        return abi.encodePacked(address(target), value, abi.encodeCall(ModuleTarget.ping, ()));
    }

    function _payload(uint256 value) internal view returns (bytes memory) {
        return abi.encodeCall(IERC7579Account.execute, (bytes32(0), _body(value)));
    }

    function _keySet() internal pure returns (bytes32[] memory keys) {
        keys = new bytes32[](1);
        keys[0] = KEY_ID;
    }

    /// @dev Generic validators occupy the high 160 nonce bits.
    function _op(EightSlotAccount c, address validator, uint64 seq, bytes memory payload, bool wrapped)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = address(c);
        op.nonce = (uint256(uint160(validator)) << 96) | seq;
        op.callData = wrapped ? abi.encodePacked(IUserOpExecution.executeUserOp.selector, payload) : payload;
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 300_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    /// @dev The adapter envelope: validator[20] || namespace[32] || generation[8].
    function _envelope(PackedUserOperation memory op) internal view returns (bytes memory) {
        address validator = address(uint160(op.nonce >> 96));
        (bytes32 ns, uint64 gen) = Glaux7579Adapter(payable(op.sender)).validatorContext(validator);
        return abi.encodePacked(validator, ns, gen);
    }

    /// @dev A well-formed but unproven per-operation signature, for checks that stop at the account.
    function _signedUnproven(EightSlotAccount c, address validator, uint64 seq, bytes memory payload, bool wrapped)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(c, validator, seq, payload, wrapped);
        op.signature = bytes.concat(
            _envelope(op), abi.encode(bytes32(0), uint32(0), uint8(1), VALID_UNTIL, _keySet(), new bytes32[](0))
        );
    }

    function _nextHeader(uint32 opCount, bytes32 root) internal view returns (StarkBatchAggregator.BatchHeader memory) {
        return StarkBatchAggregator.BatchHeader({
            version: 1,
            chainId: uint64(block.chainid),
            entryPoint: G.ENTRYPOINT,
            aggregator: address(agg),
            batchSeq: agg.lastBatchSeq() + 1,
            prevHeaderHash: agg.lastHeaderHash(),
            opCount: opCount,
            merkleBatchRoot: root,
            validUntil: VALID_UNTIL,
            programId: PROGRAM_ID,
            daCommitment: bytes32(0)
        });
    }

    /// @dev Builds the batch tree over `ops`, registers its header and writes each envelope-prefixed signature.
    function _prove(PackedUserOperation[] memory ops) internal returns (bytes32 h) {
        bytes32[] memory keys = _keySet();
        bytes32[] memory leaves = new bytes32[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            leaves[i] = _leafNode(ops[i], keys);
        }
        (bytes32 root, bytes32[][] memory paths) = _tree(leaves);
        StarkBatchAggregator.BatchHeader memory header = _nextHeader(uint32(ops.length), root);
        h = agg.submitBatch(header, abi.encodePacked(keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))));
        for (uint256 i; i < ops.length; ++i) {
            ops[i].signature =
                bytes.concat(_envelope(ops[i]), abi.encode(h, uint32(i), uint8(1), VALID_UNTIL, keys, paths[i]));
        }
    }

    function _provedPair() internal returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](2);
        ops[0] = _op(core, address(daily), 0, _payload(1), false);
        ops[1] = _op(core, address(daily), 1, _payload(2), true);
        _prove(ops);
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
                uint8(1),
                uint8(keys.length),
                keccak256(abi.encode(keys))
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    /// @dev Unpaired nodes are hashed with a zero sibling.
    function _tree(bytes32[] memory leaves) internal pure returns (bytes32 root, bytes32[][] memory paths) {
        uint256 n = leaves.length;
        uint256 depth;
        while ((uint256(1) << depth) < n) {
            ++depth;
        }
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
            bytes32[] memory up = new bytes32[]((level.length + 1) / 2);
            for (uint256 j; j < up.length; ++j) {
                bytes32 right = 2 * j + 1 < level.length ? level[2 * j + 1] : bytes32(0);
                up[j] = keccak256(abi.encodePacked(bytes1(0x01), level[2 * j], right));
            }
            level = up;
        }
        root = level[0];
    }

    function _handleAggregated(PackedUserOperation[] memory ops, address aggregator, bytes memory signature) internal {
        UserOpsPerAggregator[] memory groups = new UserOpsPerAggregator[](1);
        groups[0] = UserOpsPerAggregator(ops, aggregator, signature);
        vm.prank(BUNDLER, BUNDLER);
        EP.handleAggregatedOps(groups, BENEFICIARY);
    }
}

/// @dev End-to-end through the deployed EntryPoint v0.7 bytecode, the StarkBatchAggregator and the adapter.
contract AdapterAggregatorEntryPointTest is AdapterAggregatorFixture {
    function test_handleAggregatedOpsExecutesAcrossAccountsNativeAndWrapped() public {
        EightSlotAccount other = _newAccount();
        _register(core, address(agg));
        _register(other, address(agg));

        PackedUserOperation[] memory ops = new PackedUserOperation[](3);
        ops[0] = _op(core, address(daily), 0, _payload(1), false);
        ops[1] = _op(core, address(daily), 1, _payload(2), true);
        ops[2] = _op(other, address(daily), 0, _payload(4), false);
        bytes32 h = _prove(ops);

        // ERC-7766 bundler flow: per-operation replacement signatures, then one aggregate signature.
        for (uint256 i; i < ops.length; ++i) {
            assertEq(agg.validateUserOpSignature(ops[i]), ops[i].signature);
            assertEq(agg.userOpHash(ops[i]), EP.getUserOpHash(ops[i]));
        }
        bytes memory aggregated = agg.aggregateSignatures(ops);
        assertEq(aggregated, abi.encode(h));

        uint256 paid = BENEFICIARY.balance;
        _handleAggregated(ops, address(agg), aggregated);

        assertEq(target.calls(), 3);
        assertEq(address(target).balance, 7);
        uint192 key = uint192(uint160(address(daily))) << 32;
        assertEq(EP.getNonce(address(core), key) & type(uint64).max, 2);
        assertEq(EP.getNonce(address(other), key) & type(uint64).max, 1);
        assertGt(BENEFICIARY.balance, paid);
    }

    function test_unregisteredAggregatorFailsAccountValidation() public {
        PackedUserOperation[] memory ops = _provedPair();
        bytes memory aggregated = agg.aggregateSignatures(ops);
        // The aggregator accepts the group; the account refuses the aggregator its validator named.
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPointV07.FailedOpWithRevert.selector,
                uint256(0),
                "AA23 reverted",
                abi.encodeWithSelector(Glaux7579Adapter.Unauthorized.selector)
            )
        );
        _handleAggregated(ops, address(agg), aggregated);
        assertEq(target.calls(), 0);
    }

    function test_tamperedAggregateLeafOrOperationFailsTheAggregator() public {
        _register(core, address(agg));
        PackedUserOperation[] memory ops = _provedPair();
        bytes32 h = abi.decode(agg.aggregateSignatures(ops), (bytes32));
        bytes memory failed = abi.encodeWithSelector(IEntryPointV07.SignatureValidationFailed.selector, address(agg));

        vm.expectRevert(failed);
        _handleAggregated(ops, address(agg), abi.encode(bytes32(uint256(h) ^ 1)));

        // A flipped Merkle sibling bit.
        bytes memory original = bytes.concat(ops[1].signature);
        uint256 last = ops[1].signature.length - 1;
        ops[1].signature[last] = ops[1].signature[last] ^ 0x01;
        vm.expectRevert(failed);
        _handleAggregated(ops, address(agg), abi.encode(h));
        ops[1].signature = original;

        // An operation changed after proving.
        ops[0].callData = _payload(5);
        vm.expectRevert(failed);
        _handleAggregated(ops, address(agg), abi.encode(h));

        assertEq(target.calls(), 0);
    }

    function test_aggregatedAuthorityCannotRunOutsideItsGroup() public {
        _register(core, address(agg));
        PackedUserOperation[] memory ops = _provedPair();
        address foreign = deployCode(string.concat(SELF_FILE, "PermissiveAggregator"));
        bytes memory mismatch =
            abi.encodeWithSelector(IEntryPointV07.FailedOp.selector, uint256(0), "AA24 signature error");

        // Plain handleOps expects no aggregator.
        vm.expectRevert(mismatch);
        vm.prank(BUNDLER, BUNDLER);
        EP.handleOps(ops, BENEFICIARY);

        // A permissive foreign aggregator passes its own check but is not the one the account named.
        vm.expectRevert(mismatch);
        _handleAggregated(ops, foreign, "");

        assertEq(target.calls(), 0);
    }
}

/// @dev Validation and execution entry points called directly as EntryPoint. Sequences that need a ticket to survive
/// from validation to execution run inside one external call, so they hold under `isolate = true` as well.
contract AdapterAggregatorUnitTest is AdapterAggregatorFixture {
    function test_setAggregatorIsSelfOnlyCodePinnedAndRevocable() public {
        Glaux7579Adapter account = _acct(core);
        bytes32 aggHash = address(agg).codehash;

        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.setAggregator(address(agg), aggHash);

        // The account itself, an address without code, a wrong pin and a delegation designator are refused.
        _expectRegisterRevert(address(core), address(core).codehash);
        _expectRegisterRevert(address(0xA66), keccak256(""));
        _expectRegisterRevert(address(agg), bytes32(uint256(aggHash) ^ 1));
        address delegated = address(0xD7702);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(agg)));
        _expectRegisterRevert(delegated, delegated.codehash);
        assertFalse(account.isAggregatorAuthorized(address(agg)));
        assertFalse(account.isAggregatorAuthorized(address(0)));

        vm.expectEmit(true, false, false, true, address(core));
        emit Glaux7579Adapter.AggregatorSet(address(agg), aggHash);
        _register(core, address(agg));
        assertTrue(account.isAggregatorAuthorized(address(agg)));
        // The record is the mapping appended at namespace offset 4; earlier struct fields keep their slots.
        assertEq(vm.load(address(core), _aggregatorSlot(address(agg))), aggHash);

        // A code change at the registered address voids it without any write.
        bytes memory code = address(agg).code;
        vm.etch(address(agg), hex"00");
        assertFalse(account.isAggregatorAuthorized(address(agg)));
        vm.etch(address(agg), code);
        assertTrue(account.isAggregatorAuthorized(address(agg)));

        vm.expectEmit(true, false, false, true, address(core));
        emit Glaux7579Adapter.AggregatorSet(address(agg), bytes32(0));
        _revoke(core, address(agg));
        assertFalse(account.isAggregatorAuthorized(address(agg)));
        assertEq(vm.load(address(core), _aggregatorSlot(address(agg))), bytes32(0));
    }

    function test_registrationIsScopedToTheLiveNamespace() public {
        Glaux7579Adapter account = _acct(core);
        _register(core, address(agg));
        assertTrue(account.isAggregatorAuthorized(address(agg)));

        // A fresh signed policy at the same epoch derives a namespace that starts without any aggregator.
        _configure(core, keccak256("glaux.test.fresh.salt"), 1, address(daily));
        assertFalse(account.isAggregatorAuthorized(address(agg)));
        PackedUserOperation memory op = _signedUnproven(core, address(daily), 0, _payload(0), false);
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.validateUserOp(op, bytes32(uint256(1)), 0);

        _register(core, address(agg));
        vm.prank(G.ENTRYPOINT);
        assertEq(account.validateUserOp(op, bytes32(uint256(1)), 0), _aggregated(address(agg)));

        // The original namespace keeps its own record; the classical mode derives yet another namespace.
        core.configure(address(impl), 1, true, _policy(SALT, address(daily)));
        assertTrue(account.isAggregatorAuthorized(address(agg)));
        core.configure(address(impl), 1, false, _policy(SALT, address(daily)));
        assertFalse(account.isAggregatorAuthorized(address(agg)));
    }

    function test_validationNamesOnlyARegisteredLiveAggregator() public {
        Glaux7579Adapter account = _acct(core);
        PackedUserOperation memory op = _signedUnproven(core, address(daily), 0, _payload(0), false);

        // Unregistered.
        _expectValidateRevert(op, Glaux7579Adapter.Unauthorized.selector);

        // Another registered aggregator does not authorize the one the validator names.
        address foreign = deployCode(string.concat(SELF_FILE, "PermissiveAggregator"));
        _register(core, foreign);
        _expectValidateRevert(op, Glaux7579Adapter.Unauthorized.selector);

        // Registered, then its code changes.
        _register(core, address(agg));
        bytes memory code = address(agg).code;
        vm.etch(address(agg), hex"00");
        _expectValidateRevert(op, Glaux7579Adapter.Unauthorized.selector);
        vm.etch(address(agg), code);

        // ERC-7766: the validation word carries the aggregator and the signed expiry verbatim.
        vm.prank(G.ENTRYPOINT);
        assertEq(account.validateUserOp(op, bytes32(uint256(1)), 0), _aggregated(address(agg)));
    }

    function test_rejectionWordIsReturnedVerbatimWithoutATicket() public {
        ScriptedValidator s = _scripted();
        this.runRejection(s);
        assertEq(target.calls(), 0);
    }

    function runRejection(ScriptedValidator s) external {
        require(msg.sender == address(this), "self only");
        uint256 word = 1 | (uint256(VALID_UNTIL) << 160);
        s.script(word);
        PackedUserOperation memory op = _signedUnproven(core, address(s), 0, _payload(1), false);
        vm.prank(G.ENTRYPOINT);
        assertEq(_acct(core).validateUserOp(op, bytes32(uint256(1)), 0), word);
        _expectExecuteRevert(1);
    }

    function test_aggregatedTicketsBindTheAggregatorThroughExecution() public {
        address foreign = deployCode(string.concat(SELF_FILE, "PermissiveAggregator"));
        _register(core, address(agg));
        _register(core, foreign);
        ScriptedValidator s = _scripted();
        this.runTicketLifecycle(s, foreign);
        assertEq(target.calls(), 3);
    }

    function runTicketLifecycle(ScriptedValidator s, address foreign) external {
        require(msg.sender == address(this), "self only");
        bytes memory payload = _payload(0);
        PackedUserOperation memory a = _signedUnproven(core, address(s), 0, payload, false);
        PackedUserOperation memory b = _signedUnproven(core, address(s), 1, payload, false);
        uint256 viaAgg = uint160(address(agg));

        // Identical native calls under one aggregator share one counter, and each executes once.
        s.script(viaAgg);
        _validateAs(a, viaAgg);
        _validateAs(b, viaAgg);
        _executeAsEntryPoint(0);
        _executeAsEntryPoint(0);
        _expectExecuteRevert(0);

        // A pending aggregated ticket refuses a direct or a differently aggregated twin.
        _validateAs(a, viaAgg);
        s.script(0);
        _expectValidateRevert(b, Glaux7579Adapter.InvalidTicket.selector);
        s.script(uint160(foreign));
        _expectValidateRevert(b, Glaux7579Adapter.InvalidTicket.selector);

        // Revocation after validation voids the pending ticket until the aggregator is registered again.
        _revoke(core, address(agg));
        _expectExecuteRevert(0);
        _register(core, address(agg));
        _executeAsEntryPoint(0);
    }

    function test_chargeableValidatorDebitsAggregatedExecution() public {
        _register(core, address(agg));
        ChargeableScriptedValidator c =
            ChargeableScriptedValidator(deployCode(string.concat(SELF_FILE, "ChargeableScriptedValidator")));
        _installValidator(address(c));
        this.runChargeable(c);
        assertEq(c.charged(), c.COST());
        assertEq(target.calls(), 1);
    }

    function runChargeable(ChargeableScriptedValidator c) external {
        require(msg.sender == address(this), "self only");
        (bytes32 ns, uint64 gen) = _acct(core).validatorContext(address(c));
        // Session validators use the zero nonce key and carry the session id after the envelope.
        PackedUserOperation memory op = _op(core, address(0), 0, _payload(0), false);
        op.signature = abi.encodePacked(address(c), ns, gen, keccak256("glaux.test.session"));
        c.script(uint160(address(agg)));
        _validateAs(op, uint160(address(agg)));
        _executeAsEntryPoint(0);
    }

    function test_frameDriftDuringAggregatedValidationReverts() public {
        _register(core, address(agg));
        address drifter = deployCode(string.concat(SELF_FILE, "DriftingValidator"), abi.encode(address(agg)));
        _installValidator(drifter);
        bytes32 state = vm.load(address(core), bytes32(G.STATE_SLOT));
        PackedUserOperation memory op = _signedUnproven(core, drifter, 0, _payload(0), false);
        _expectValidateRevert(op, Glaux7579Adapter.FrameChanged.selector);
        assertEq(vm.load(address(core), bytes32(G.STATE_SLOT)), state);
    }

    function test_newEntryPointsAreReservedAndAccountIdAdvances() public {
        address handler = deployCode("Glaux7579Adapter.t.sol:HandlerMock");
        bytes4[2] memory selectors =
            [Glaux7579Adapter.setAggregator.selector, Glaux7579Adapter.isAggregatorAuthorized.selector];
        for (uint256 i; i < selectors.length; ++i) {
            vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
            core.root(
                abi.encodeCall(IERC7579Account.installModule, (3, handler, abi.encodePacked(selectors[i], hex"00")))
            );
        }
        assertEq(_acct(core).accountId(), "glaux.Glaux7579Adapter.1.1.0");
    }

    /// @dev EIP-170 runtime and EIP-3860 initcode limits, read from the compiled artifact.
    function test_adapterRuntimeFitsEip170() public view {
        bytes memory runtime = vm.getDeployedCode("Glaux7579Adapter.sol:Glaux7579Adapter");
        assertGt(runtime.length, 0);
        assertLe(runtime.length, 24_576, "Glaux7579Adapter runtime above EIP-170");
        assertLe(vm.getCode("Glaux7579Adapter.sol:Glaux7579Adapter").length, 49_152);
    }

    function _scripted() private returns (ScriptedValidator s) {
        s = ScriptedValidator(deployCode(string.concat(SELF_FILE, "ScriptedValidator")));
        _installValidator(address(s));
    }

    function _aggregatorSlot(address aggregator) private view returns (bytes32) {
        (bytes32 ns,) = _acct(core).validatorContext(address(daily));
        return keccak256(abi.encode(aggregator, uint256(ns) + 4));
    }

    function _expectRegisterRevert(address aggregator, bytes32 codeHash) private {
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(Glaux7579Adapter.setAggregator, (aggregator, codeHash)));
    }

    function _validateAs(PackedUserOperation memory op, uint256 expected) private {
        vm.prank(G.ENTRYPOINT);
        assertEq(_acct(core).validateUserOp(op, keccak256(abi.encode(op.nonce)), 0), expected);
    }

    function _expectValidateRevert(PackedUserOperation memory op, bytes4 err) private {
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(err);
        _acct(core).validateUserOp(op, keccak256(abi.encode(op.nonce)), 0);
    }

    function _executeAsEntryPoint(uint256 value) private {
        bytes memory body = _body(value);
        vm.prank(G.ENTRYPOINT);
        _acct(core).execute(bytes32(0), body);
    }

    function _expectExecuteRevert(uint256 value) private {
        bytes memory body = _body(value);
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
        _acct(core).execute(bytes32(0), body);
    }
}
