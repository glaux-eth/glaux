// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
// Keep the EntryPoint artifact available when forge compiles only this test file.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {Execution, IERC7579Account, IUserOpExecution} from "../../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {Glaux7579Adapter} from "../../src/modules/Glaux7579Adapter.sol";
import {
    GlauxCoa7579Validator as Coa,
    IGlauxCoaPolicyVerifier as PolicyVerifier
} from "../../src/modules/GlauxCoA7579Validator.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {TestPqPaymaster} from "./PqModuleMocks.sol";

/// @dev Selector-identical subset of EntryPoint v0.7 using the core's PackedUserOperation type.
interface ICoaEntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

/// @dev Test oracle for the single threshold node emitted by the module. Enumerates coalitions directly.
contract CoaThresholdOracle is PolicyVerifier {
    function checkSmallPolicy(uint8 n, bytes calldata oldPolicy, bytes calldata newPolicy, uint8 floor)
        external
        pure
        returns (bool, uint8, uint16)
    {
        return _compare(n, oldPolicy, newPolicy, floor, false);
    }

    function checkSmallPolicyExact(uint8 n, bytes calldata oldPolicy, bytes calldata newPolicy, uint8 floor)
        external
        pure
        returns (bool, uint8, uint16)
    {
        return _compare(n, oldPolicy, newPolicy, floor, true);
    }

    struct DecodedPair {
        bytes oldSeats;
        bytes newSeats;
        uint8 oldThreshold;
        uint8 newThreshold;
        uint16 full;
    }

    function _compare(uint8 n, bytes calldata oldPolicy, bytes calldata newPolicy, uint8 floor, bool exact)
        private
        pure
        returns (bool, uint8, uint16)
    {
        require(keccak256(msg.data) == keccak256(abi.encodeWithSelector(msg.sig, n, oldPolicy, newPolicy, floor)));
        DecodedPair memory p;
        (p.oldSeats, p.oldThreshold) = _decode(oldPolicy);
        (p.newSeats, p.newThreshold) = _decode(newPolicy);
        p.full = uint16((1 << n) - 1);
        uint16 expansion;
        uint16 loss;
        uint16 blocking;
        for (uint16 mask = 1; mask <= p.full; ++mask) {
            bool oldWins = _wins(p.oldSeats, p.oldThreshold, mask);
            bool newWins = _wins(p.newSeats, p.newThreshold, mask);
            if (newWins && !oldWins) expansion = _earlier(mask, expansion);
            if (exact && oldWins && !newWins) loss = _earlier(mask, loss);
            if (floor != 0 && _size(mask) < floor && !_wins(p.newSeats, p.newThreshold, p.full ^ mask)) {
                blocking = _earlier(mask, blocking);
            }
        }
        if (expansion != 0) return (false, 1, expansion);
        if (loss != 0) return (false, 3, loss);
        if (blocking != 0) return (false, 2, blocking);
        return (true, 0, 0);
    }

    function _decode(bytes calldata policy) private pure returns (bytes memory seats, uint8 threshold) {
        uint8 count = uint8(policy[96]);
        uint256 programAt = 97 + uint256(count);
        bytes calldata seatSlice = policy[97:programAt];
        bytes calldata program = policy[programAt:];
        require(program.length == 4 && program[0] == 0x01 && program[1] == 0x03 && uint8(program[3]) == count);
        require(bytes32(policy[32:64]) == keccak256(abi.encode(seatSlice)));
        require(
            bytes32(policy[:32]) == keccak256(abi.encode(bytes32(policy[64:96]), uint256(count), seatSlice, program))
        );
        return (seatSlice, uint8(program[2]));
    }

    function _wins(bytes memory seats, uint8 threshold, uint16 mask) private pure returns (bool) {
        uint256 votes;
        for (uint256 i; i < seats.length; ++i) {
            votes += (mask >> uint8(seats[i])) & 1;
        }
        return votes >= threshold;
    }

    function _size(uint16 mask) private pure returns (uint256 count) {
        while (mask != 0) {
            mask &= mask - 1;
            ++count;
        }
    }

    function _earlier(uint16 candidate, uint16 best) private pure returns (uint16) {
        if (best == 0 || _size(candidate) < _size(best)) return candidate;
        if (_size(candidate) > _size(best)) return best;
        uint16 different = candidate ^ best;
        // The coalition containing the lowest differing domain is lexicographically first.
        return candidate & (different & (~different + 1)) != 0 ? candidate : best;
    }
}

contract CoaAlwaysAccept {
    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(true, uint8(0), uint16(0));
    }
}

abstract contract CoaFixture is CoreTestBase {
    ICoaEntryPoint internal constant EP = ICoaEntryPoint(G.ENTRYPOINT);
    address payable internal constant BENEFICIARY = payable(address(0xBEEF));
    uint96 internal constant MAX_OP_FEE_WEI = 0.01 ether;
    uint48 internal constant DEADLINE = 1_800_000_000;
    bytes32 internal constant UNIVERSE = keccak256("test.coa.universe");
    bytes32 internal constant POLICY = keccak256("test.coa.adapter.policy");
    bytes32 internal constant TEST_OP_HASH = keccak256("test.coa.operation");
    uint256 internal constant NONCE_KEY_SHIFT = 96;

    GlauxAccount internal account;
    Glaux7579Adapter internal adapter;
    Coa internal validator;
    address internal verifier;
    Coa.Roster internal initial;
    Coa.Roster internal replacement;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(DEADLINE - 10);
        deployCodeTo("EntryPoint.sol:EntryPoint", G.ENTRYPOINT);
        adapter = Glaux7579Adapter(payable(deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C))));
        verifier = deployCode("GlauxCoA7579Validator.t.sol:CoaThresholdOracle");
        validator = Coa(
            deployCode(
                "GlauxCoA7579Validator.sol:GlauxCoa7579Validator",
                abi.encode(address(adapter), address(adapter).codehash, verifier, verifier.codehash)
            )
        );

        bytes32[4] memory hashes;
        for (uint8 i; i < 3; ++i) {
            hashes[i] = keccak256(_rootKey(i));
        }
        bytes32 commitment = GlauxCommit.commitC(3, hashes, GlauxCommit.commitX(0, 0));
        account = GlauxAccount(payable(clone(commitment)));
        // Seed the core's post-CONFIG frame. Lifecycle calls below are signed native root spends.
        setWord(address(account), G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED, commitment));
        setWord(address(account), G.MODULE_SLOT, uint160(address(adapter)) | (uint256(1) << 160));
        setWord(address(account), G.MODULE_HASH_SLOT, uint256(address(adapter).codehash));
        setWord(address(account), G.INIT_POLICY_SLOT, uint256(POLICY));
        vm.deal(address(account), 10 ether);
        initial = _roster(11, 3, 2);
        replacement = _roster(21, 3, 2);
    }

    function _roster(uint256 first, uint8 count, uint8 threshold) internal pure returns (Coa.Roster memory roster) {
        roster.count = count;
        roster.threshold = threshold;
        for (uint256 i; i < count; ++i) {
            address key = vm.addr(first + i);
            uint256 j = i;
            while (j != 0 && roster.keys[j - 1] > key) {
                roster.keys[j] = roster.keys[j - 1];
                --j;
            }
            roster.keys[j] = key;
            roster.domains[i] = uint8(i % 3);
        }
    }

    function _rootKey(uint8 index) private pure returns (bytes memory) {
        return abi.encodePacked(G.KIND_SECP256K1_EIP712, vm.addr(uint256(index) + 1));
    }

    function _rootPayload(address target, bytes memory data) internal view returns (bytes memory) {
        uint32 gasLimit = 1_000_000;
        uint40 expiry = type(uint40).max;
        uint64 nonce = uint64(GlauxState.nonceOf(account.state()));
        bytes32 callHash = keccak256(abi.encode(G.CALL_TYPEHASH, target, uint256(0), gasLimit, keccak256(data)));
        bytes32 callsHash = keccak256(abi.encodePacked(callHash));
        bytes memory opening =
            abi.encodePacked(uint8(4), _rootKey(0), _rootKey(1), keccak256(_rootKey(2)), GlauxCommit.commitX(0, 0));
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote =
                GlauxDigest.spendVoteStructHash(block.chainid, nonce, expiry, callsHash, i, keccak256(_rootKey(i)));
            (bytes32 r, bytes32 vs) =
                vm.signCompact(uint256(i) + 1, GlauxDigest.eip712TypedDigestFor(address(account), vote));
            votes = bytes.concat(votes, abi.encodePacked(r, vs));
        }
        bytes memory calls = abi.encodePacked(uint8(1), target, uint8(0), gasLimit, uint24(data.length), data);
        return abi.encodePacked(G.SEL_SPEND, expiry, opening, votes, calls);
    }

    function _installPayload(bytes memory data) internal view returns (bytes memory) {
        bytes memory install = abi.encodeCall(IERC7579Account.installModule, (1, address(validator), data));
        return _rootPayload(address(account), install);
    }

    function _installRaw(bytes memory data) internal {
        accountCall(_installPayload(data));
    }

    function _install(Coa.Roster memory roster, uint8 mode, uint8 floor) internal {
        _installRaw(abi.encode(UNIVERSE, uint8(3), floor, mode, MAX_OP_FEE_WEI, roster));
    }

    function _uninstall(bool force) internal {
        bytes memory data = force
            ? abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (1, address(validator), ""))
            : abi.encodeCall(IERC7579Account.uninstallModule, (1, address(validator), ""));
        accountCall(_rootPayload(address(account), data));
    }

    function accountCall(bytes memory data) internal {
        invoke(address(account), data);
    }

    function _context() internal view returns (bytes32, uint64) {
        return Glaux7579Adapter(payable(address(account))).validatorContext(address(validator));
    }

    function _recordSlot(bytes32 ns) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(address(account), keccak256(abi.encode(ns, uint256(0))))));
    }

    function _assertConfig(
        bytes32 ns,
        uint64 generation,
        uint64 epoch,
        Coa.Roster memory roster,
        uint8 mode,
        uint8 floor
    ) internal view {
        uint256 slot = _recordSlot(ns);
        assertEq(vm.load(address(validator), bytes32(slot)), keccak256(_wire(roster)));
        assertEq(vm.load(address(validator), bytes32(slot + 1)), UNIVERSE);
        assertEq(
            uint256(vm.load(address(validator), bytes32(slot + 2))),
            uint256(generation) | (uint256(epoch) << 64) | (uint256(3) << 128) | (uint256(floor) << 136)
                | (uint256(mode) << 144) | (uint256(MAX_OP_FEE_WEI) << 152)
        );
        assertEq(vm.load(address(validator), bytes32(slot + 3)), bytes32(0));
    }

    function _wire(Coa.Roster memory roster) internal pure returns (bytes memory) {
        bytes memory seats = abi.encodePacked(roster.domains[0], roster.domains[1]);
        if (roster.count >= 3) seats = bytes.concat(seats, bytes1(roster.domains[2]));
        if (roster.count == 4) seats = bytes.concat(seats, bytes1(roster.domains[3]));
        bytes memory program = bytes.concat(hex"0103", bytes1(roster.threshold), bytes1(roster.count));
        bytes32 rosterRoot = keccak256(abi.encode(roster.keys[0], roster.keys[1], roster.keys[2], roster.keys[3]));
        return bytes.concat(
            keccak256(abi.encode(rosterRoot, seats.length, seats, program)),
            keccak256(abi.encode(seats)),
            rosterRoot,
            bytes1(roster.count),
            seats,
            program
        );
    }

    function _request(Coa.Roster memory proposal) internal view returns (Coa.Rotation memory) {
        return Coa.Rotation(0, DEADLINE, initial, proposal);
    }

    function _digest(Coa.Rotation memory request, bytes32 ns, uint64 generation) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("GlauxCoa7579.Rotate.v1"),
                block.chainid,
                address(validator),
                address(account),
                ns,
                generation,
                request.expectedEpoch,
                UNIVERSE,
                keccak256(_wire(request.oldRoster)),
                keccak256(_wire(request.newRoster)),
                request.validUntil
            )
        );
    }

    function _sign(address signer, bytes32 digest) internal pure returns (bytes memory) {
        for (uint256 candidate = 11; candidate <= 24; ++candidate) {
            if (vm.addr(candidate) == signer) {
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(candidate, digest);
                return abi.encodePacked(r, s, v);
            }
        }
        revert("test signer unavailable");
    }

    function _quorum(Coa.Roster memory roster, bytes32 digest) internal pure returns (bytes memory sigs) {
        for (uint256 i; i < roster.threshold; ++i) {
            sigs = bytes.concat(sigs, _sign(roster.keys[i], digest));
        }
    }

    function _rotation(Coa.Rotation memory request, bytes memory signatures) internal pure returns (bytes memory) {
        return abi.encodeCall(
            Coa.rotate, (request.expectedEpoch, request.validUntil, request.oldRoster, request.newRoster, signatures)
        );
    }

    function _prepare(Coa.Rotation memory request) internal view returns (bytes memory, bytes32) {
        (bytes32 ns, uint64 generation) = _context();
        bytes32 digest = _digest(request, ns, generation);
        return (_rotation(request, _quorum(request.oldRoster, digest)), digest);
    }

    function _wrap(bytes32 mode, address target, uint256 value, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            IUserOpExecution.executeUserOp.selector,
            abi.encodeCall(IERC7579Account.execute, (mode, abi.encodePacked(target, value, data)))
        );
    }

    function _op(uint256 nonce, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = nonce;
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 500_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    function _nonce(uint64 sequence) internal view returns (uint256) {
        return (uint256(uint160(address(validator))) << NONCE_KEY_SHIFT) | sequence;
    }

    function _signOp(PackedUserOperation memory op, Coa.Roster memory roster, bytes32 digest) internal view {
        (bytes32 ns, uint64 generation) = _context();
        bytes32 userOpDigest = keccak256(abi.encode(keccak256("GlauxCoa7579.UserOp.v1"), digest, EP.getUserOpHash(op)));
        op.signature = abi.encodePacked(address(validator), ns, generation, _quorum(roster, userOpDigest));
    }

    function _signed(Coa.Rotation memory request, uint64 sequence)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        (bytes memory rotation, bytes32 digest) = _prepare(request);
        op = _op(_nonce(sequence), _wrap(0, address(validator), 0, rotation));
        _signOp(op, request.oldRoster, digest);
    }

    function _validate(PackedUserOperation memory op) internal returns (uint256) {
        bytes32 hash = EP.getUserOpHash(op);
        vm.prank(G.ENTRYPOINT);
        return account.validateUserOp(op, hash, 0);
    }

    function _direct(PackedUserOperation memory op, bytes32 hash) internal returns (uint256) {
        vm.prank(address(account));
        return validator.validateUserOp(op, hash);
    }

    function _clean(bytes memory signature) internal pure returns (bytes memory clean) {
        clean = new bytes(signature.length - 60);
        for (uint256 i; i < clean.length; ++i) {
            clean[i] = signature[60 + i];
        }
    }

    function _one(PackedUserOperation memory op) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    function _expectRotation(bytes memory data, bytes memory reason) internal {
        address target = address(validator);
        vm.prank(address(account));
        (bool success, bytes memory result) = target.call(data);
        assertFalse(success);
        assertEq(result, reason);
    }

    function _writeWord(bytes memory data, uint256 offset, uint256 word) internal pure {
        require(offset + 32 <= data.length);
        assembly ("memory-safe") { mstore(add(add(data, 32), offset), word) }
    }
}

abstract contract CoaInstalledFixture is CoaFixture {
    function setUp() public virtual override {
        super.setUp();
        _install(initial, 1, 0);
    }
}

contract CoaFeeCapTest is CoaFixture {
    function test_rotationRejectsExcessivePreVerificationGas() public {
        _install(initial, 1, 0);
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.preVerificationGas = 9_000_000_000;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);
        vm.expectRevert(abi.encodeWithSelector(ICoaEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        EP.handleOps(_one(op), BENEFICIARY);
    }

    function test_feeCapAcceptsExactBoundaryAndRejectsOneWeiMore() public {
        uint96 cap = 1_050_000;
        _installRaw(abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), cap, initial));
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.gasFees = bytes32(uint256(1));
        _signOp(op, initial, digest);
        assertEq(_validate(op), uint256(DEADLINE) << 160);

        ++op.preVerificationGas;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);
    }

    function test_feeCapRejectsExtremeGasFieldsWithoutReverting() public {
        _install(initial, 1, 0);
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.preVerificationGas = type(uint256).max;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        op.preVerificationGas = 0;
        op.accountGasLimits = bytes32(type(uint256).max);
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);
    }

    function test_zeroFeeCapRejectsPositivePriceAndAllowsZeroPrice() public {
        _installRaw(abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), uint96(0), initial));
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        op.accountGasLimits = 0;
        op.preVerificationGas = 0;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        // Only the low limb is maxFeePerGas.
        op.gasFees = bytes32(uint256(1 gwei) << 128);
        _signOp(op, initial, digest);
        assertEq(_validate(op), uint256(DEADLINE) << 160);
    }

    function test_zeroFeeCapAllowsSponsoredRotationThroughEntryPoint() public {
        _installRaw(abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), uint96(0), initial));
        address sponsor = address(new TestPqPaymaster());
        EntryPoint(payable(G.ENTRYPOINT)).depositTo{value: 1 ether}(sponsor);
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.paymasterAndData = abi.encodePacked(sponsor, uint128(50_000), uint128(50_000));
        _signOp(op, initial, digest);
        EP.handleOps(_one(op), BENEFICIARY);

        (bytes32 ns,) = _context();
        assertEq(vm.load(address(validator), bytes32(_recordSlot(ns))), keccak256(_wire(replacement)));
    }

    function test_feeCapRejectsMalformedPaymasterData() public {
        _install(initial, 1, 0);
        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.gasFees = 0;
        op.paymasterAndData = abi.encodePacked(address(0xBEEF), bytes31(0));
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        op.paymasterAndData = abi.encodePacked(address(0), uint128(50_000), uint128(50_000));
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);
    }

    function test_pqNamespaceRotationEnforcesFeeCap() public {
        // Model a native PQ account's authorized installation via the adapter's account-only entry point.
        setWord(address(account), G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        vm.prank(address(account));
        IERC7579Account(address(account))
            .installModule(
                1, address(validator), abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial)
            );
        (bytes32 ns, uint64 generation) = _context();
        assertEq(ns, keccak256(abi.encode("erc7579.glaux.v1", true, uint32(1), POLICY)));

        (PackedUserOperation memory op, bytes32 digest) = _rotationOp();
        op.preVerificationGas = uint256(MAX_OP_FEE_WEI) / 1 gwei - 1_000_000 + 1;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        --op.preVerificationGas;
        _signOp(op, initial, digest);
        EP.handleOps(_one(op), BENEFICIARY);
        _assertConfig(ns, generation, 1, replacement, 1, 0);
    }

    function _rotationOp() private view returns (PackedUserOperation memory op, bytes32 digest) {
        bytes memory rotation;
        (rotation, digest) = _prepare(_request(replacement));
        op = _op(_nonce(0), _wrap(0, address(validator), 0, rotation));
    }
}

contract CoaRoutingTest is CoaInstalledFixture {
    function test_rotationThroughEntryPointCommitsAndEmits() public {
        (bytes32 ns, uint64 generation) = _context();
        Coa.Rotation memory request = _request(replacement);
        PackedUserOperation memory op = _signed(request, 0);
        vm.expectEmit(true, true, false, true, address(validator));
        emit Coa.CoaRotated(
            address(account), ns, generation, 1, keccak256(_wire(initial)), keccak256(_wire(replacement))
        );
        EP.handleOps(_one(op), BENEFICIARY);
        _assertConfig(ns, generation, 1, replacement, 1, 0);
        assertEq(EP.getNonce(address(account), uint192(op.nonce >> 64)), op.nonce + 1);

        Coa.Rotation memory next = Coa.Rotation(1, DEADLINE, replacement, initial);
        EP.handleOps(_one(_signed(next, 1)), BENEFICIARY);
        _assertConfig(ns, generation, 2, initial, 1, 0);
    }

    function test_executionEpochRecheckRejectsSecondValidatedOperation() public {
        (bytes32 ns, uint64 generation) = _context();
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        // Keep the first policy unchanged so the second execution can fail specifically on the epoch.
        ops[0] = _signed(_request(initial), 0);
        ops[1] = _signed(_request(replacement), 1);

        bytes32 secondHash = EP.getUserOpHash(ops[1]);
        vm.recordLogs();
        EP.handleOps(ops, BENEFICIARY);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool sawRevert;
        for (uint256 i; i < logs.length; ++i) {
            if (
                logs[i].emitter == G.ENTRYPOINT && logs[i].topics.length == 3 && logs[i].topics[1] == secondHash
                    && logs[i].topics[0] == keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)")
            ) {
                (uint256 nonce, bytes memory reason) = abi.decode(logs[i].data, (uint256, bytes));
                assertEq(nonce, ops[1].nonce);
                assertEq(reason, abi.encodeWithSelector(Coa.InvalidEpoch.selector));
                sawRevert = true;
            }
        }
        assertTrue(sawRevert);
        assertEq(EP.getNonce(address(account), uint192(ops[1].nonce >> 64)), ops[1].nonce + 1);
        _assertConfig(ns, generation, 1, initial, 1, 0);
    }

    function test_expiryIsReturnedToEntryPointAndEnforcedOnExecution() public {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        vm.warp(uint256(DEADLINE) + 1);
        assertEq(_validate(op), uint256(DEADLINE) << 160);
        PackedUserOperation[] memory ops = _one(op);
        vm.expectRevert(abi.encodeWithSelector(ICoaEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        EP.handleOps(ops, BENEFICIARY);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidDeadline.selector));

        vm.warp(DEADLINE);
        EP.handleOps(ops, BENEFICIARY);
        (bytes32 ns, uint64 generation) = _context();
        _assertConfig(ns, generation, 1, replacement, 1, 0);
    }

    function test_lockedRootSpendRevertsWithNoModule() public {
        (bytes memory rotation,) = _prepare(_request(replacement));
        bytes memory spend = _rootPayload(address(validator), rotation);
        vm.expectRevert(G.NoModule.selector);
        accountCall(spend);
    }

    function test_validationReadsOnlyTheAccountRecordAndMakesNoWrites() public {
        (bytes32 ns,) = _context();
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        vm.record();
        assertEq(_validate(op), uint256(DEADLINE) << 160);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(validator));
        assertEq(writes.length, 0);
        assertGe(reads.length, 3);
        uint256 slot = _recordSlot(ns);
        for (uint256 i; i < reads.length; ++i) {
            assertGe(uint256(reads[i]), slot);
            assertLe(uint256(reads[i]), slot + 2);
        }
    }
}

contract CoaAuthorizationTest is CoaInstalledFixture {
    function test_nonceBindsValidatorAndRequiresZeroMiddleBits() public {
        Coa.Rotation memory request = _request(replacement);
        PackedUserOperation memory op = _signed(request, 0);
        (, bytes32 digest) = _prepare(request);
        op.nonce |= uint256(1) << 64;
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        op.nonce = uint256(uint160(address(0xCAFE))) << 96;
        _signOp(op, initial, digest);
        bytes32 hash = EP.getUserOpHash(op);
        assertEq(_validate(op), 1);
        op.signature = _clean(op.signature);
        assertEq(_direct(op, hash), 1);
    }

    function test_userOpQuorumBindsFeesAndCannotBeReplacedWithRotationQuorum() public {
        Coa.Rotation memory request = _request(replacement);
        PackedUserOperation memory op = _signed(request, 0);
        op.preVerificationGas += 1;
        assertEq(_validate(op), 1);
        op.preVerificationGas -= 1;
        op.gasFees = bytes32(uint256(op.gasFees) + 1);
        assertEq(_validate(op), 1);

        (bytes32 ns, uint64 generation) = _context();
        bytes32 digest = _digest(request, ns, generation);
        op.signature = abi.encodePacked(address(validator), ns, generation, _quorum(initial, digest));
        assertEq(_validate(op), 1);
    }

    function test_userOpSignerMustBeDistinctEnrolledAndOrdered() public {
        Coa.Rotation memory request = _request(replacement);
        PackedUserOperation memory op = _signed(request, 0);
        (bytes32 ns, uint64 generation) = _context();
        bytes32 hash = EP.getUserOpHash(op);
        bytes32 digest =
            keccak256(abi.encode(keccak256("GlauxCoa7579.UserOp.v1"), _digest(request, ns, generation), hash));
        bytes memory first = _sign(initial.keys[0], digest);
        bytes memory second = _sign(initial.keys[1], digest);
        op.signature = bytes.concat(first, first);
        assertEq(_direct(op, hash), 1);
        op.signature = bytes.concat(second, first);
        assertEq(_direct(op, hash), 1);
        op.signature = bytes.concat(first, _sign(replacement.keys[0], digest));
        assertEq(_direct(op, hash), 1);
        op.signature = bytes.concat(first, _sign(initial.keys[2], digest));
        assertEq(_direct(op, hash), uint256(DEADLINE) << 160);
    }

    function test_incumbentQuorumRejectsExtraSignatures() public {
        Coa.Rotation memory request = _request(replacement);
        (bytes32 ns, uint64 generation) = _context();
        bytes32 digest = _digest(request, ns, generation);
        bytes memory extra = bytes.concat(_quorum(initial, digest), _sign(initial.keys[2], digest));
        bytes memory rotation = _rotation(request, extra);
        PackedUserOperation memory op = _op(_nonce(0), _wrap(0, address(validator), 0, rotation));
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidQuorum.selector));
    }

    function test_rotationQuorumRejectsHighSBadVAndShortSignatures() public {
        Coa.Rotation memory request = _request(replacement);
        (bytes32 ns, uint64 generation) = _context();
        bytes32 digest = _digest(request, ns, generation);
        bytes memory first = _sign(initial.keys[0], digest);
        bytes memory second = _sign(initial.keys[1], digest);
        uint256 s;
        assembly ("memory-safe") { s := mload(add(first, 64)) }
        _writeWord(first, 32, SECP256K1_ORDER - s);
        first[64] = bytes1(uint8(55 - uint8(first[64])));
        _expectRotation(
            _rotation(request, bytes.concat(first, second)), abi.encodeWithSelector(Coa.InvalidQuorum.selector)
        );

        first = _sign(initial.keys[0], digest);
        first[64] = 0;
        _expectRotation(
            _rotation(request, bytes.concat(first, second)), abi.encodeWithSelector(Coa.InvalidQuorum.selector)
        );
        _expectRotation(_rotation(request, second), abi.encodeWithSelector(Coa.InvalidQuorum.selector));
    }

    function test_incumbentHashRejectsSubstitutedRoster() public {
        Coa.Rotation memory request = _request(replacement);
        request.oldRoster = replacement;
        assertEq(_validate(_signed(request, 0)), 1);
        (bytes memory rotation,) = _prepare(request);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidIncumbent.selector));
    }

    function test_rotationRejectsInvalidProposedRoster() public {
        Coa.Rotation memory request = _request(replacement);
        request.newRoster.domains[0] = 3;
        assertEq(_validate(_signed(request, 0)), 1);
        (bytes memory rotation,) = _prepare(request);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidRoster.selector));
    }

    function test_retainedKeyCannotChangeDomainsEvenWithSameCoalitions() public {
        Coa.Rotation memory request = _request(initial);
        (request.newRoster.domains[0], request.newRoster.domains[1]) =
        (request.newRoster.domains[1], request.newRoster.domains[0]);
        assertEq(_validate(_signed(request, 0)), 1);
        (bytes memory rotation,) = _prepare(request);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidRoster.selector));
    }

    function test_rotationDigestBindsChainAndDeadline() public {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        // Change just the deadline in the signed rotate calldata and test the execution quorum.
        _writeWord(rotation, 36, DEADLINE + 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidQuorum.selector));
        vm.chainId(block.chainid + 1);
        assertEq(_validate(op), 1);
    }
}

contract CoaEncodingTest is CoaInstalledFixture {
    function test_requiresWrappedCanonicalSingleZeroValueRotation() public {
        Coa.Rotation memory request = _request(replacement);
        (bytes memory rotation, bytes32 digest) = _prepare(request);
        PackedUserOperation memory op = _op(_nonce(0), "");
        bytes memory single = abi.encodePacked(address(validator), uint256(0), rotation);
        op.callData = abi.encodeCall(IERC7579Account.execute, (bytes32(0), single));
        _signOp(op, initial, digest);
        assertEq(_validate(op), 1);

        // Both quorums are valid from here on, so each rejection below comes from the call encoding alone.
        op = _template(digest);
        _acceptCall(op, _wrap(0, address(validator), 0, rotation));
        _rejectCall(op, abi.encodeCall(IERC7579Account.execute, (bytes32(0), single)));
        _rejectCall(op, _wrap(bytes32(uint256(1) << 240), address(validator), 0, rotation));
        _rejectCall(op, _wrap(bytes32(uint256(1)), address(validator), 0, rotation));
        _rejectCall(op, _wrap(0, address(validator), 1, rotation));
        _rejectCall(op, _wrap(0, address(0xCAFE), 0, rotation));
        _rejectCall(op, _wrap(0, address(validator), 0, hex"12345678"));

        Execution[] memory batch = new Execution[](1);
        batch[0] = Execution(address(validator), 0, rotation);
        _rejectCall(
            op,
            abi.encodePacked(
                IUserOpExecution.executeUserOp.selector,
                abi.encodeCall(IERC7579Account.execute, (bytes32(uint256(1) << 248), abi.encode(batch)))
            )
        );
    }

    function test_dirtyWordsOffsetsPaddingAndTrailingBytesReturnFailure() public {
        (bytes memory rotation, bytes32 digest) = _prepare(_request(replacement));
        PackedUserOperation memory op = _template(digest);
        bytes memory wrapped = _wrap(0, address(validator), 0, rotation);
        _acceptCall(op, wrapped);
        _rejectCall(op, bytes.concat(wrapped, hex"00"));
        _writeWord(wrapped, 40, 96);
        _rejectCall(op, wrapped);

        _rejectCall(op, _wrap(0, address(validator), 0, bytes.concat(rotation, hex"00")));
        rotation[rotation.length - 1] = 0x01;
        _rejectCall(op, _wrap(0, address(validator), 0, rotation));
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidEncoding.selector));
        rotation[rotation.length - 1] = 0;
        _writeWord(rotation, 4, uint256(1) << 64);
        _rejectCall(op, _wrap(0, address(validator), 0, rotation));
        _writeWord(rotation, 4, 0);
        _writeWord(rotation, 708, 768);
        _rejectCall(op, _wrap(0, address(validator), 0, rotation));
    }

    function test_signatureLengthWordIsBoundedBeforeSlicing() public {
        (bytes memory rotation, bytes32 digest) = _prepare(_request(replacement));
        PackedUserOperation memory op = _template(digest);
        // The length word follows the 23-word head. Two signatures leave 160 padded bytes after it.
        _writeWord(rotation, 740, 261);
        _rejectCall(op, _wrap(0, address(validator), 0, rotation));
        _writeWord(rotation, 740, 161);
        _rejectCall(op, _wrap(0, address(validator), 0, rotation));
    }

    function test_rotateRejectsValueAndOversizedSignatures() public {
        Coa.Rotation memory request = _request(replacement);
        (bytes memory rotation,) = _prepare(request);
        address target = address(validator);
        vm.prank(address(account));
        (bool success, bytes memory result) = target.call{value: 1}(rotation);
        assertFalse(success);
        assertEq(result, abi.encodeWithSelector(Coa.InvalidEncoding.selector));
        _expectRotation(_rotation(request, new bytes(261)), abi.encodeWithSelector(Coa.InvalidEncoding.selector));
    }

    function test_senderAndLengthsAtValidatorBoundary() public {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        bytes32 hash = EP.getUserOpHash(op);
        op.signature = _clean(op.signature);
        assertEq(_direct(op, hash), uint256(DEADLINE) << 160);
        assertEq(validator.validateUserOp(op, hash), 1);
        op.signature = new bytes(261);
        assertEq(_direct(op, hash), 1);
        op.callData = new bytes(1225);
        op.signature = "";
        assertEq(_direct(op, hash), 1);
    }

    function test_zeroDeadlineFailsBothPaths() public {
        Coa.Rotation memory request = _request(replacement);
        request.validUntil = 0;
        assertEq(_validate(_signed(request, 0)), 1);
        (bytes memory rotation,) = _prepare(request);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidDeadline.selector));
    }

    function testFuzz_shortWrappedPayloadReturnsFailure(bytes calldata raw) public {
        vm.assume(raw.length < 52);
        _rejectCall(
            _op(_nonce(0), ""),
            abi.encodePacked(
                IUserOpExecution.executeUserOp.selector, abi.encodeCall(IERC7579Account.execute, (bytes32(0), raw))
            )
        );
    }

    /// @dev The UserOp quorum signs TEST_OP_HASH for the given rotation digest and does not cover the calldata. An
    /// operation that still carries that rotation can then be rejected by the call encoding alone.
    function _template(bytes32 digest) private view returns (PackedUserOperation memory op) {
        op = _op(_nonce(0), "");
        bytes32 userOpDigest = keccak256(abi.encode(keccak256("GlauxCoa7579.UserOp.v1"), digest, TEST_OP_HASH));
        op.signature = _quorum(initial, userOpDigest);
    }

    /// @dev Control for _rejectCall: the same signed template validates once its calldata is canonical.
    function _acceptCall(PackedUserOperation memory template, bytes memory data) private {
        template.callData = data;
        assertEq(_direct(template, TEST_OP_HASH), uint256(DEADLINE) << 160);
    }

    function _rejectCall(PackedUserOperation memory template, bytes memory data) private {
        template.callData = data;
        assertEq(_direct(template, TEST_OP_HASH), 1);
    }
}

contract CoaPolicyTest is CoaFixture {
    function test_safetyPermitsRemovingWinningCoalitions() public {
        _install(initial, 1, 0);
        Coa.Roster memory stricter = initial;
        stricter.threshold = 3;
        EP.handleOps(_one(_signed(_request(stricter), 0)), BENEFICIARY);
        (bytes32 ns, uint64 generation) = _context();
        _assertConfig(ns, generation, 1, stricter, 1, 0);
    }

    function test_safetyRejectsAuthorityExpansionWithWitness() public {
        _install(initial, 1, 0);
        Coa.Roster memory concentrated = replacement;
        concentrated.domains[1] = 0;
        _rejectPolicy(concentrated, 1, 1);
    }

    function test_exactDispatchReportsLostCoalitionAndAcceptsEquivalentReplacement() public {
        _install(initial, 2, 0);
        Coa.Roster memory stricter = initial;
        stricter.threshold = 3;
        _rejectPolicy(stricter, 3, 3);
        EP.handleOps(_one(_signed(_request(replacement), 0)), BENEFICIARY);
        (bytes32 ns, uint64 generation) = _context();
        _assertConfig(ns, generation, 1, replacement, 2, 0);
    }

    function test_blockingFloorAppliesOnInstallAndRotation() public {
        bytes memory blocked =
            _installPayload(abi.encode(UNIVERSE, uint8(3), uint8(3), uint8(1), MAX_OP_FEE_WEI, initial));
        vm.expectRevert(abi.encodeWithSelector(Coa.AuthorityConcentrationDetected.selector, 2, 3));
        accountCall(blocked);
        _install(initial, 1, 2);
        Coa.Roster memory stricter = initial;
        stricter.threshold = 3;
        _rejectPolicy(stricter, 2, 1);
    }

    function test_fourSignaturesAndMaximumCalldataAreAccepted() public {
        initial = _roster(11, 4, 4);
        replacement = _roster(21, 4, 4);
        _install(initial, 2, 0);
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        assertEq(op.callData.length, 1224);
        assertEq(op.signature.length, 320);
        EP.handleOps(_one(op), BENEFICIARY);
        (bytes32 ns, uint64 generation) = _context();
        _assertConfig(ns, generation, 1, replacement, 2, 0);
    }

    function _rejectPolicy(Coa.Roster memory proposal, uint8 reason, uint16 witness) private {
        Coa.Rotation memory request = _request(proposal);
        assertEq(_validate(_signed(request, 0)), 1);
        (bytes memory rotation,) = _prepare(request);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.AuthorityConcentrationDetected.selector, reason, witness));
        (bytes32 ns, uint64 generation) = _context();
        uint8 mode = reason == 3 ? 2 : 1;
        _assertConfig(ns, generation, 0, initial, mode, reason == 2 ? 2 : 0);
    }
}

contract CoaVerifierTest is CoaInstalledFixture {
    function test_verifierCodePinIsRechecked() public {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        vm.etch(verifier, vm.getDeployedCode("GlauxCoA7579Validator.t.sol:CoaAlwaysAccept"));
        assertEq(_validate(op), 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.VerifierFault.selector));
    }

    function test_verifierRequiresCanonicalSuccessTuple() public {
        _fault(abi.encode(uint256(1), uint256(2), uint256(0)));
        _fault(abi.encode(uint256(1), uint256(0), uint256(1)));
    }

    function test_verifierRejectsMalformedReturnWordsAndLengths() public {
        _fault(abi.encode(uint256(2), uint256(0), uint256(0)));
        _fault(abi.encode(uint256(0), uint256(257), uint256(1)));
        _fault(abi.encode(uint256(0), uint256(0), uint256(1)));
        _fault(abi.encode(uint256(0), uint256(3), uint256(1)));
        _fault(abi.encode(uint256(0), uint256(2), uint256(0)));
        _fault(abi.encode(uint256(0), uint256(2), uint256(8)));
        _fault(abi.encode(uint256(0), uint256(2), uint256(65537)));
        _fault(abi.encode(uint256(1), uint256(0)));
        _fault(abi.encode(uint256(1), uint256(0), uint256(0), uint256(0)));
    }

    function test_verifierCallRevertFailsClosed() public {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        vm.mockCallRevert(verifier, abi.encodePacked(PolicyVerifier.checkSmallPolicy.selector), hex"beef");
        assertEq(_validate(op), 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.VerifierFault.selector));
    }

    function _fault(bytes memory result) private {
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        vm.mockCall(verifier, abi.encodePacked(PolicyVerifier.checkSmallPolicy.selector), result);
        assertEq(_validate(op), 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.VerifierFault.selector));
    }
}

contract CoaLifecycleTest is CoaFixture {
    function test_lifecycleNormalUninstallAndReinstall() public {
        _exerciseReinstall(false);
    }

    function test_lifecycleForceUninstallAndReinstall() public {
        _exerciseReinstall(true);
    }

    function _exerciseReinstall(bool force) private {
        _install(initial, 1, 0);
        (bytes32 ns, uint64 generation) = _context();
        PackedUserOperation memory stale = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        _uninstall(force);

        _assertConfig(ns, generation, 0, initial, 1, 0);
        assertEq(_validate(stale), 1);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
        _install(initial, 2, 0);
        (bytes32 reinstalledNs, uint64 nextGeneration) = _context();
        assertEq(reinstalledNs, ns);
        assertEq(nextGeneration, generation + 1);
        _assertConfig(ns, nextGeneration, 0, initial, 2, 0);

        assertEq(_validate(stale), 1);
        _expectRotation(rotation, abi.encodeWithSelector(Coa.InvalidQuorum.selector));
        EP.handleOps(_one(_signed(_request(replacement), 0)), BENEFICIARY);
        _assertConfig(ns, nextGeneration, 1, replacement, 2, 0);
    }

    function test_liveGenerationMustMatchStoredGeneration() public {
        _install(initial, 1, 0);
        (bytes32 ns, uint64 generation) = _context();
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        vm.mockCall(
            address(account),
            abi.encodeCall(Glaux7579Adapter.validatorContext, (address(validator))),
            abi.encode(ns, generation + 1)
        );
        assertEq(_validate(op), 1);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
    }

    function test_noLiveAuthorityAfterAdapterEpochChangeOrUpgrade() public {
        _install(initial, 1, 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        bytes32 hash = EP.getUserOpHash(op);
        op.signature = _clean(op.signature);
        setWord(address(account), G.MODULE_SLOT, uint160(address(adapter)) | (uint256(2) << 160));
        assertEq(_direct(op, hash), 1);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));

        setWord(address(account), G.MODULE_SLOT, uint160(address(adapter)) | (uint256(1) << 160));
        (bytes32 ns, uint64 generation) = _context();
        setWord(address(account), G.STATE_SLOT, account.state() | G.UPGRADED);
        // A replacement may expose the old adapter context. The core state guard still applies.
        vm.mockCall(
            address(account),
            abi.encodeCall(Glaux7579Adapter.validatorContext, (address(validator))),
            abi.encode(ns, generation)
        );
        assertEq(_direct(op, hash), 1);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
    }

    function test_adapterCodeChangeRemovesLiveAuthority() public {
        _install(initial, 1, 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        PackedUserOperation memory op = _signed(_request(replacement), 0);
        bytes32 hash = EP.getUserOpHash(op);
        op.signature = _clean(op.signature);
        (bytes32 ns, uint64 generation) = _context();
        vm.etch(address(adapter), vm.getDeployedCode("GlauxCoA7579Validator.t.sol:CoaAlwaysAccept"));
        // Keep the context readable so only the adapter code pin can reject.
        vm.mockCall(
            address(account),
            abi.encodeCall(Glaux7579Adapter.validatorContext, (address(validator))),
            abi.encode(ns, generation)
        );
        assertEq(_direct(op, hash), 1);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
    }

    function test_malformedAccountViewsFailClosed() public {
        _install(initial, 1, 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        bytes memory truncated = abi.encode(address(adapter), uint32(1));
        vm.mockCall(address(account), abi.encodeCall(GlauxAccount.module, ()), truncated);
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));

        vm.clearMockedCalls();
        // An unenrolled namespace stores generation zero, so a zero live generation must not match it.
        vm.mockCall(
            address(account),
            abi.encodeCall(Glaux7579Adapter.validatorContext, (address(validator))),
            abi.encode(UNIVERSE, uint64(0))
        );
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
    }

    function test_accountMustReportThePinnedAdapterPair() public {
        _install(initial, 1, 0);
        (bytes memory rotation,) = _prepare(_request(replacement));
        (bytes32 ns, uint64 generation) = _context();
        vm.mockCall(
            address(account),
            abi.encodeCall(GlauxAccount.module, ()),
            abi.encode(address(adapter), uint32(1), bytes32(uint256(1)))
        );
        vm.mockCall(
            address(account),
            abi.encodeCall(Glaux7579Adapter.validatorContext, (address(validator))),
            abi.encode(ns, generation)
        );
        _expectRotation(rotation, abi.encodeWithSelector(G.NoModule.selector));
    }
}

contract CoaInstallationTest is CoaFixture {
    function test_constructorRequiresBothAdmissibleRuntimesAndModuleSurface() public {
        vm.expectRevert(Coa.InvalidConfiguration.selector);
        new Coa(address(adapter), bytes32(0), verifier, verifier.codehash);
        vm.expectRevert(Coa.InvalidConfiguration.selector);
        new Coa(address(adapter), address(adapter).codehash, verifier, bytes32(0));
        assertTrue(validator.supportsGlauxNamespace());
        for (uint256 i; i < 5; ++i) {
            assertEq(validator.isModuleType(i), i == 1);
        }
        assertEq(validator.isValidSignatureWithSender(address(this), TEST_OP_HASH, hex"1234"), bytes4(0xffffffff));
        assertLe(address(validator).code.length, 24576);
    }

    function test_installRejectsInvalidConfigurationAndEncoding() public {
        _badInstall(abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), initial), Coa.InvalidEncoding.selector);
        _badInstall(
            abi.encode(bytes32(0), uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial),
            Coa.InvalidConfiguration.selector
        );
        _badInstall(
            abi.encode(UNIVERSE, uint8(0), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial),
            Coa.InvalidConfiguration.selector
        );
        _badInstall(
            abi.encode(UNIVERSE, uint8(13), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial),
            Coa.InvalidConfiguration.selector
        );
        _badInstall(
            abi.encode(UNIVERSE, uint8(3), uint8(4), uint8(1), MAX_OP_FEE_WEI, initial),
            Coa.InvalidConfiguration.selector
        );
        _badInstall(
            abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(3), MAX_OP_FEE_WEI, initial),
            Coa.InvalidConfiguration.selector
        );
        _badInstall(
            bytes.concat(abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial), hex"00"),
            Coa.InvalidEncoding.selector
        );
    }

    function test_installRejectsInvalidRosters() public {
        Coa.Roster memory roster = initial;
        roster.threshold = 1;
        _badRoster(roster);
        roster.threshold = 4;
        _badRoster(roster);
        roster.count = 5;
        _badRoster(roster);
        roster = initial;
        roster.keys[0] = address(0);
        _badRoster(roster);
        roster.keys[0] = roster.keys[1];
        _badRoster(roster);
        roster = initial;
        roster.keys[3] = address(1);
        _badRoster(roster);
        roster = initial;
        roster.domains[3] = 1;
        _badRoster(roster);
        roster = initial;
        roster.domains[0] = 3;
        _badRoster(roster);
    }

    function test_installRequiresTransientContextAndLifecycleRejectsValue() public {
        bytes memory data = abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial);
        vm.expectRevert(Coa.InvalidInstallation.selector);
        vm.prank(address(account));
        validator.onInstall(data);

        vm.expectRevert(Coa.InvalidEncoding.selector);
        validator.onInstall{value: 1}(data);
        vm.expectRevert(Coa.InvalidEncoding.selector);
        validator.onUninstall{value: 1}("");
        vm.expectRevert(Coa.InvalidEncoding.selector);
        validator.onUninstall(hex"00");

        _install(initial, 1, 0);
        (bytes32 ns, uint64 generation) = _context();
        bytes memory install = _rootPayload(
            address(account), abi.encodeCall(IERC7579Account.installModule, (1, address(validator), data))
        );
        // Model an adapter install callback with a stale transient generation.
        _uninstall(false);
        install = _rootPayload(
            address(account), abi.encodeCall(IERC7579Account.installModule, (1, address(validator), data))
        );
        vm.mockCall(
            address(adapter),
            abi.encodeCall(Glaux7579Adapter.installContext, (address(account), address(validator))),
            abi.encode(ns, generation)
        );
        vm.expectRevert(Coa.InvalidInstallation.selector);
        accountCall(install);
        _assertConfig(ns, generation, 0, initial, 1, 0);
    }

    function test_installRejectsUnpinnedCallerAndDirtyWords() public {
        bytes memory data = abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, initial);
        // Give this caller an install context so only the account pin can reject it.
        vm.mockCall(
            address(adapter),
            abi.encodeCall(Glaux7579Adapter.installContext, (address(this), address(validator))),
            abi.encode(UNIVERSE, uint64(1))
        );
        vm.expectRevert(Coa.InvalidInstallation.selector);
        validator.onInstall(data);

        // The low byte is still a valid domain count. The ABI decoder rejects the word without revert data.
        _writeWord(data, 32, 0x0103);
        address target = address(validator);
        (bool success, bytes memory result) = target.call(abi.encodeCall(Coa.onInstall, (data)));
        assertFalse(success);
        assertEq(result.length, 0);

        _writeWord(data, 32, 3);
        _writeWord(data, 4 * 32, uint256(1) << 96 | MAX_OP_FEE_WEI);
        _expectRotation(abi.encodeCall(Coa.onInstall, (data)), "");
    }

    function _badRoster(Coa.Roster memory roster) private {
        _badInstall(
            abi.encode(UNIVERSE, uint8(3), uint8(0), uint8(1), MAX_OP_FEE_WEI, roster), Coa.InvalidRoster.selector
        );
    }

    function _badInstall(bytes memory data, bytes4 errorSelector) private {
        bytes memory payload = _installPayload(data);
        vm.expectRevert(errorSelector);
        accountCall(payload);
    }
}
