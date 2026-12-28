// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {GlauxChecks} from "../src/GlauxChecks.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {IERC7579Account, IModule, IUserOpExecution, ModuleInit} from "../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {GlauxState} from "../src/lib/GlauxState.sol";
import {FalconSessionValidator, IFalconVerifier} from "../src/modules/FalconSessionValidator.sol";
import {Glaux7579Adapter} from "../src/modules/Glaux7579Adapter.sol";
import {ChainCode} from "./base/ChainCode.sol";
import "../src/lib/GlauxConstants.sol" as G;

contract CoreModuleFixture {
    address private immutable checks;

    constructor(address checks_) {
        checks = checks_;
    }

    function glauxCoreUpgradeLayout() external pure returns (bytes32) {
        return G.CORE_LAYOUT;
    }

    function writeWord(uint256 slot, bytes32 value) external {
        assembly ("memory-safe") { sstore(slot, value) }
    }

    function caller() external view returns (address) {
        return msg.sender;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        address sender = address(bytes20(msg.data[msg.data.length - 20:]));
        if (
            msg.sender == checks && hash == bytes32(uint256(uint160(sender)))
                && keccak256(signature) == keccak256(hex"1234")
        ) return this.isValidSignature.selector;
        return 0xffffffff;
    }

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external pure returns (uint256) {
        return 42;
    }
}

/// @dev Single-transaction EntryPoint driver so transient validation tickets survive under Osaka isolate = true.
contract EntryPointDriver {
    function run(PackedUserOperation calldata op, bytes32 opHash) external returns (uint256 validation) {
        validation = GlauxAccount(payable(op.sender)).validateUserOp(op, opHash, 0);
        if (validation != 1) IUserOpExecution(op.sender).executeUserOp(op, opHash);
    }
}

/// @dev Replacement core that keeps the original PQ adapter responsible for wrapped user operations.
contract PreservedAdapterCore {
    function glauxCoreUpgradeLayout() external pure returns (bytes32) {
        return G.CORE_LAYOUT;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        require(
            msg.sig == Glaux7579Adapter.validatorContext.selector || msg.sig == Glaux7579Adapter.validateUserOp.selector
                || msg.sig == IUserOpExecution.executeUserOp.selector
        );
        (address adapter,) = GlauxState.unpackModule(uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT)));
        require(GlauxState.admissible(adapter, GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT)));
        (bool ok, bytes memory result) = adapter.delegatecall(data);
        if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
        return result;
    }
}

abstract contract CoreTestBase is Test {
    address internal IMPL;
    address internal ENTRY;
    address internal constant MOD = address(0xc003);
    address internal constant F = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant V = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal C;
    address internal R;

    function setUp() public virtual {
        vm.etch(G.NICK, ChainCode.NICK_RUNTIME);
        // Deploy the two existing verifier runtimes at their pinned addresses.
        PinnedVerifierFixture fixture =
            PinnedVerifierFixture(vm.deployCode("GlauxV060Core.t.sol:PinnedVerifierFixture"));
        invoke(G.NICK, fixture.p256());
        invoke(G.NICK, fixture.slh());
        if (V.codehash == G.SLH_VERIFIER_HASH) {
            C = deployCore("GlauxChecks.sol:GlauxChecks", "C", abi.encode(F, V));
            R = deployCore("GlauxCold.sol:GlauxCold", "R", abi.encode(F, C));
            IMPL = deployCore("GlauxAccount.sol:GlauxAccount", "I", abi.encode(F, R, C));
            ENTRY = deployCore("GlauxEntry.sol:GlauxEntry", "E", abi.encode(IMPL));
        } else {
            // Unoptimized coverage runs patch SLH_VERIFIER_HASH, CHECKS_HASH, and COLD_HASH in a temp copy;
            // etch the unoptimized runtimes at the same pre-canonical addresses so pinned hashes and INIT_HASH match.
            deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", V);
            C = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
            R = 0x751d12235d348543E8e1E565653D6A9Af6487909;
            IMPL = 0x1F69833dbcf9B90e6aeE54c9a4544b5ec10F5e1d;
            ENTRY = 0x67c2fEEBa3FcB8754A837dD12aDd4F33497c886D;
            deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(F, V), C);
            deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(F, C), R);
            deployCodeTo("GlauxAccount.sol:GlauxAccount", abi.encode(F, R, C), IMPL);
            deployCodeTo("GlauxEntry.sol:GlauxEntry", abi.encode(IMPL), ENTRY);
        }
        vm.etch(MOD, address(new CoreModuleFixture(C)).code);
    }

    function deployCore(string memory artifact, string memory role, bytes memory args) private returns (address) {
        bytes32 salt = keccak256(abi.encodePacked("glaux/deploy/v1/", role));
        bytes memory init = bytes.concat(vm.getCode(artifact), args);
        return address(bytes20(invoke(G.NICK, bytes.concat(salt, init))));
    }

    function invoke(address dst, bytes memory data) internal returns (bytes memory out) {
        bool ok;
        (ok, out) = dst.call(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(out, 32), mload(out)) }
        }
    }

    function failed(address dst, bytes memory data, bytes4 reason) internal {
        (bool ok, bytes memory out) = dst.call(data);
        assertFalse(ok);
        assertEq(out, abi.encodePacked(reason));
    }

    function clone(bytes32 salt) internal returns (address acct) {
        bytes memory init = abi.encodePacked(
            hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73", IMPL, hex"5af43d82803e903d91603057fd5bf35b00"
        );
        acct = address(bytes20(invoke(G.NICK, abi.encodePacked(salt, init))));
    }

    function setWord(address acct, uint256 slot, uint256 value) internal {
        vm.store(acct, bytes32(slot), bytes32(value));
    }

    function etchDelegationVersion(address target, bytes3 prefix) internal returns (bytes32) {
        bytes memory code = abi.encodePacked(prefix, IMPL);
        try vm.etch(target, code) {
            assertEq(target.code, code);
        } catch {
            assertTrue(prefix != 0xef0100, "test EVM refused an EIP-7702 designator");
            assertEq(target.code.length, 0, "test EVM left code at the target");
            emit log_named_bytes("Delegation prefix refused by test EVM", abi.encodePacked(prefix));
        }
        return keccak256(code);
    }

    function moduleRecord(address acct, address module, uint32 epoch, bytes32 hash, bytes32 policy) internal view {
        (address installed, uint32 actualEpoch, bytes32 actualHash) = GlauxAccount(payable(acct)).module();
        assertEq(installed, module);
        assertEq(actualEpoch, epoch);
        assertEq(actualHash, hash);
        assertEq(vm.load(acct, bytes32(G.INIT_POLICY_SLOT)), policy);
    }
}

contract GlauxCoreBirthTest is CoreTestBase {
    function segment(uint8 count) internal returns (bytes memory data) {
        string memory prefix = string.concat("GlauxV060Core.t.sol:BirthVector", vm.toString(count), "Part");
        data = invoke(vm.deployCode(string.concat(prefix, "0")), "");
        if (count > 2) data = bytes.concat(data, invoke(vm.deployCode(string.concat(prefix, "1")), ""));
    }

    function birth(uint8 count) internal returns (address acct) {
        vm.roll(0);
        bytes memory body = segment(count);
        assertEq(body.length, 249 + uint256(count) * 7889);
        bytes32 root = keccak256(abi.encodePacked(hex"12", slice(body, 1, 132)));
        bytes32 x = keccak256(abi.encodePacked(hex"11", root, bytes32(0)));
        bytes memory preimage = abi.encodePacked(hex"1000", slice(body, 165, 84), x);
        assertEq(preimage.length, 118);
        bytes32 c = keccak256(preimage);
        acct = vm.computeCreate2Address(c, GlauxAccount(payable(IMPL)).initHash(), G.NICK);
        address module = count == 2 ? address(0) : MOD;
        vm.etch(MOD, hex"3360005260206000f3");
        bytes memory packet = abi.encodePacked(c, uint16(body.length), body);
        if (module != address(0)) packet = bytes.concat(packet, hex"01");
        assertEq(abi.decode(invoke(ENTRY, packet), (address)), module == address(0) ? acct : ENTRY);
        assertEq(GlauxAccount(payable(acct)).state(), G.ANCHORED | G.MODE_PQ);
        assertTrue(GlauxAccount(payable(acct)).isPqMode());
        assertEq(GlauxAccount(payable(acct)).pqRoot(), root);
        moduleRecord(
            acct,
            module,
            count == 2 ? 0 : 1,
            count == 2 ? bytes32(0) : MOD.codehash,
            count == 2 ? bytes32(0) : keccak256("initial policy")
        );
    }

    function slice(bytes memory input, uint256 from, uint256 size) private pure returns (bytes memory out) {
        out = new bytes(size);
        assembly ("memory-safe") { mcopy(add(out, 32), add(add(input, 32), from), size) }
    }

    function testBirthTwo() public {
        birth(2);
    }

    function testBirthThreeWithEntryCall() public {
        birth(3);
    }

    function testBirthFourWithEntryCall() public {
        birth(4);
    }

    function testRejectBirthHeaderRules() public {
        bytes memory body = segment(2);
        body[164] = 0x01;
        rejectBirth(body, G.BadConfig.selector);
        body[164] = 0;
        body[4] = 0x02;
        rejectBirth(body, G.BadConfig.selector);
        body[4] = 0x01;
        for (uint256 i = 37; i < 69; ++i) {
            body[i] = body[i - 32];
        }
        rejectBirth(body, G.BadConfig.selector);
        bytes memory single = slice(body, 0, 249 + 7889);
        for (uint256 i = 37; i < 69; ++i) {
            single[i] = 0;
        }
        rejectBirth(single, G.BadConfig.selector);
    }

    function testBirthOnBornAccountFails() public {
        address acct = birth(2);
        failed(acct, bytes.concat(G.SEL_INIT, segment(2)), G.BadState.selector);
    }

    function testRejectInvalidBirthTriples() public {
        bytes memory body = segment(2);
        body[248] = 0x01;
        rejectBirth(body, G.BadConfig.selector);
        body[248] = 0;
        body[184] = 0x01;
        rejectBirth(body, G.BadConfig.selector);
        bytes32 empty = keccak256("");
        assembly ("memory-safe") { mstore(add(body, 217), empty) }
        rejectBirth(body, G.BadConfig.selector);
    }

    function birthCommitment(bytes memory body) internal pure returns (bytes32) {
        bytes32 root = keccak256(abi.encodePacked(hex"12", slice(body, 1, 132)));
        bytes32 x = keccak256(abi.encodePacked(hex"11", root, slice(body, 133, 32)));
        return keccak256(abi.encodePacked(hex"1000", slice(body, 165, 84), x));
    }

    function rejectBirth(bytes memory body, bytes4 error) private {
        bytes32 c = birthCommitment(body);
        address acct = vm.computeCreate2Address(c, GlauxAccount(payable(IMPL)).initHash(), G.NICK);
        failed(ENTRY, abi.encodePacked(c, uint16(body.length), body), error);
        assertEq(acct.code.length, 0);
    }

    function testLastProofRequiredAndTrailingFailureRollsBackBirth() public {
        bytes memory body = segment(3);
        body[body.length - 1] ^= 0x01;
        rejectBirth(body, G.BadAuth.selector);
        body[body.length - 1] ^= 0x01;
        bytes32 c = birthCommitment(body);
        address acct = vm.computeCreate2Address(c, GlauxAccount(payable(IMPL)).initHash(), G.NICK);
        // The signed module hash differs from the fixture currently installed at MOD.
        failed(ENTRY, abi.encodePacked(c, uint16(body.length), body, hex"01"), G.NoModule.selector);
        assertEq(acct.code.length, 0);
    }

    function testRuntimeIdentity() public view {
        assertLe(IMPL.code.length, 24_064);
        assertEq(IMPL.code.length, 22_948);
        assertEq(R.code.length, 20775);
        assertEq(C.code.length, 21687);
        assertEq(V.code.length, 2058);
        assertEq(ENTRY.code.length, 6250);
        assertEq(IMPL.codehash, 0x13de6ed88fcab6a7e1d0c620eae419728a9bb8f97bc0abbc3c53bdb55df36297);
        assertEq(R.codehash, 0x7b694b0b144a6b8bbc080f81fae2a5e00ee4f4e611aa87e96a3c75e8c85e51b0);
        assertEq(C.codehash, 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351);
        assertEq(V.codehash, 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039);
        assertEq(ENTRY.codehash, 0x8063d9a0b48be023d57730935b921014e1aac7984ab0fcd0548ac55201fcbd5b);
    }
}

contract GlauxCoreRoutingTest is CoreTestBase {
    address private acct;

    function setUp() public override {
        super.setUp();
        acct = clone(0);
        setWord(acct, G.STATE_SLOT, G.ANCHORED);
        setWord(acct, G.MODULE_SLOT, uint160(MOD));
        vm.store(acct, bytes32(G.MODULE_HASH_SLOT), MOD.codehash);
    }

    function testForwardingRejectsEip7702Delegation() public {
        expectDelegationRejected(0xef0100);
    }

    function testForwardingRejectsEip7851Delegation() public {
        expectDelegationRejected(0xef0101);
    }

    function testForwardingRejectsUnknownDelegationVersion() public {
        expectDelegationRejected(0xef01ff);
    }

    function expectDelegationRejected(bytes3 prefix) private {
        address target = address(0xc004);
        bytes32 codeHash = etchDelegationVersion(target, prefix);
        setWord(acct, G.MODULE_SLOT, uint160(target));
        vm.store(acct, bytes32(G.MODULE_HASH_SLOT), codeHash);
        failed(acct, abi.encodeCall(CoreModuleFixture.caller, ()), G.NoModule.selector);
    }

    function testGuardedWordsAcrossModes() public {
        uint256[7] memory words = [
            G.PQ_ROOT_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PUBLISHED_SLOT,
            G.INIT_POLICY_SLOT
        ];
        uint256[5] memory modes = [uint256(0), G.LOCK, G.UPGRADED, G.MODE_PQ, G.UPGRADED | G.MODE_PQ];
        for (uint256 mode; mode < modes.length; ++mode) {
            uint256 st = G.ANCHORED | modes[mode];
            setWord(acct, G.STATE_SLOT, st);
            setWord(acct, G.PQ_ROOT_SLOT, 1);
            for (uint256 i; i < words.length; ++i) {
                if (st & G.UPGRADED != 0 && (i == 0 || i == 3 || i == 4)) continue;
                bytes32 before = vm.load(acct, bytes32(words[i]));
                if (st & G.LOCK != 0) vm.prank(acct);
                failed(
                    acct,
                    abi.encodeCall(CoreModuleFixture.writeWord, (words[i], bytes32(uint256(99)))),
                    G.BadState.selector
                );
                assertEq(vm.load(acct, bytes32(words[i])), before);
            }
        }
    }

    function testLockedSelfCallAndNonceBounds() public {
        bytes memory getCaller = abi.encodeCall(CoreModuleFixture.caller, ());
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.LOCK);
        failed(acct, getCaller, G.NoModule.selector);
        vm.prank(acct);
        assertEq(abi.decode(invoke(acct, getCaller), (address)), acct);
        vm.prank(acct);
        failed(
            acct,
            abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED | G.LOCK | 1))),
            G.BadState.selector
        );
        setWord(acct, G.STATE_SLOT, G.ANCHORED);
        invoke(acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED + 255))));
        failed(
            acct,
            abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED + 511))),
            G.BadState.selector
        );
        failed(
            acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED))), G.BadState.selector
        );
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.NONCE_MAX);
        failed(
            acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED))), G.BadState.selector
        );
        failed(
            acct,
            abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED + G.NONCE_MAX + 1))),
            G.BadState.selector
        );

        // Nested or synthetic ANCHORED | LOCK | UPGRADED: external call reverts before module-slot reads;
        // direct self-call forwards under the upgraded return guard.
        setWord(acct, G.PQ_ROOT_SLOT, 1);
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.LOCK | G.UPGRADED);
        vm.record();
        failed(acct, getCaller, G.NoModule.selector);
        (bytes32[] memory reads,) = vm.accesses(acct);
        for (uint256 i; i < reads.length; ++i) {
            assertNotEq(reads[i], bytes32(G.MODULE_SLOT));
            assertNotEq(reads[i], bytes32(G.MODULE_HASH_SLOT));
        }

        vm.record();
        vm.prank(acct);
        assertEq(abi.decode(invoke(acct, getCaller), (address)), acct);
        (bytes32[] memory selfReads,) = vm.accesses(acct);
        bool sawModule;
        for (uint256 i; i < selfReads.length; ++i) {
            if (selfReads[i] == bytes32(G.MODULE_SLOT)) sawModule = true;
        }
        assertTrue(sawModule);

        vm.prank(acct);
        invoke(acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.PQ_ROOT_SLOT, bytes32(uint256(2)))));
        assertEq(vm.load(acct, bytes32(G.PQ_ROOT_SLOT)), bytes32(uint256(2)));

        vm.prank(acct);
        failed(
            acct,
            abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(G.ANCHORED | G.UPGRADED))),
            G.BadState.selector
        );
        vm.prank(acct);
        failed(acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.PQ_ROOT_SLOT, bytes32(0))), G.BadState.selector);
        vm.prank(acct);
        failed(
            acct,
            abi.encodeCall(CoreModuleFixture.writeWord, (G.PUBLISHED_SLOT, bytes32(uint256(1)))),
            G.BadState.selector
        );
    }

    function validate(bytes memory data) private returns (uint256) {
        PackedUserOperation memory op;
        op.callData = data;
        vm.prank(G.ENTRYPOINT);
        return GlauxAccount(payable(acct)).validateUserOp(op, 0, 0);
    }

    function testPqFrameStateBoundsBeforeAndAfterUpgrade() public {
        setWord(acct, G.PQ_ROOT_SLOT, 1);
        uint256[2] memory modes = [G.MODE_PQ, G.MODE_PQ | G.UPGRADED];
        for (uint256 i; i < modes.length; ++i) {
            uint256 st = G.ANCHORED | modes[i];
            setWord(acct, G.STATE_SLOT, st);
            invoke(acct, abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(st + 255))));
            st += 255;
            failed(
                acct,
                abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(st + 256))),
                G.BadState.selector
            );
            failed(
                acct,
                abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(st ^ G.MODE_PQ))),
                G.BadState.selector
            );
            failed(
                acct,
                abi.encodeCall(CoreModuleFixture.writeWord, (G.STATE_SLOT, bytes32(st + (1 << 40)))),
                G.BadState.selector
            );
            assertEq(GlauxAccount(payable(acct)).state(), st);
        }
    }

    function testUserOpRouting() public {
        for (uint256 mode; mode < 3; ++mode) {
            setWord(acct, G.STATE_SLOT, G.ANCHORED | (mode == 1 ? G.MODE_PQ : mode == 2 ? G.UPGRADED : 0));
            setWord(acct, G.PQ_ROOT_SLOT, 1);
            assertEq(validate(""), 42);
            assertEq(validate(hex"1234"), 42);
            assertEq(validate(hex"11223344"), 42);
            assertEq(validate(abi.encodePacked(G.SEL_EXEC4337)), mode == 2 ? 42 : 1);
        }
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.LOCK);
        assertEq(validate(""), 1);
    }

    function testUpgradedPqSchemeCannotChangeRootOrRoutingRecord() public {
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ | G.UPGRADED);
        setWord(acct, G.PQ_ROOT_SLOT, 1);
        setWord(acct, G.PQ_SCHEME_SLOT, uint160(MOD));
        vm.store(acct, bytes32(G.PQ_SCHEME_HASH_SLOT), MOD.codehash);
        bytes memory prefix = abi.encodePacked(G.SEL_UPGRADE, hex"01");
        assertEq(
            abi.decode(invoke(acct, bytes.concat(prefix, abi.encodeCall(CoreModuleFixture.caller, ()))), (address)),
            address(this)
        );
        failed(
            acct,
            bytes.concat(prefix, abi.encodeCall(CoreModuleFixture.writeWord, (G.PQ_ROOT_SLOT, bytes32(uint256(2))))),
            G.BadState.selector
        );
        bytes32 next = bytes32((uint256(1) << 160) | uint160(MOD));
        failed(
            acct,
            bytes.concat(prefix, abi.encodeCall(CoreModuleFixture.writeWord, (G.PQ_SCHEME_SLOT, next))),
            G.BadState.selector
        );
    }

    function testSenderAwareRelayChecksClassicalOnce() public {
        address caller = address(0x1234);
        bytes32 hash = bytes32(uint256(uint160(caller)));
        bytes memory payload = abi.encodeCall(GlauxAccount.isValidSignature, (hash, hex"1234"));
        // Include an unrelated trailing sender. The last twenty bytes on re-entry must still be the real caller.
        payload = abi.encodePacked(payload, address(0x5678));
        vm.expectCall(acct, abi.encodeWithSelector(G.SEL_DECODE_VALIDATION, uint8(2), bytes(""), hex"1234", hash), 1);
        vm.expectCall(C, abi.encodeCall(GlauxChecks.relaySignature, (payload, caller)), 1);
        vm.prank(caller);
        assertEq(abi.decode(invoke(acct, payload), (bytes4)), GlauxAccount.isValidSignature.selector);
    }

    function testInadmissibleModuleSkipsRelay() public {
        vm.etch(MOD, "");
        vm.expectCall(C, abi.encodePacked(GlauxChecks.relaySignature.selector), 0);
        assertEq(GlauxAccount(payable(acct)).isValidSignature(0, ""), bytes4(0xffffffff));
    }
}

contract GlauxCoreConfigTest is CoreTestBase {
    address private acct;
    bytes32 private root;
    bytes32[4] private ids;
    bytes32 private constant POLICY = keccak256("module policy");
    bytes32 private constant SALT = keccak256("first update salt");
    bytes32 private constant MODULE_VOTE = keccak256(
        "GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    );

    function setUp() public override {
        super.setUp();
        acct = clone(0);
        ids[0] = keccak256(abi.encode(uint256(1)));
        ids[2] = keccak256(abi.encode(uint256(3)));
        root = keccak256(abi.encodePacked(hex"12", uint32(1), ids));
        vm.store(acct, bytes32(G.PQ_ROOT_SLOT), root);
        seedClassical(3);
    }

    function key(uint8 i) private pure returns (bytes memory) {
        return abi.encodePacked(i == 1 ? uint8(4) : uint8(3), vm.addr(uint256(i) + 1));
    }

    function seedClassical(uint8 n) private {
        bytes memory preimage = abi.encodePacked(hex"10", n);
        for (uint8 i; i < n; ++i) {
            preimage = bytes.concat(preimage, keccak256(key(i)));
        }
        bytes32 c = keccak256(bytes.concat(preimage, keccak256(abi.encodePacked(hex"11", root, bytes32(0)))));
        setWord(acct, G.STATE_SLOT, (uint256(c) & ~uint256(type(uint64).max)) | G.ANCHORED | G.ROTATED);
    }

    function opening(uint8 n, bytes32 oldSalt) private view returns (bytes memory data) {
        data = abi.encodePacked(n == 4 ? uint8(0x14) : uint8(4), key(0), key(1), keccak256(key(2)));
        if (n == 4) data = bytes.concat(data, keccak256(key(3)));
        return bytes.concat(data, keccak256(abi.encodePacked(hex"11", root, oldSalt)));
    }

    function wrap(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", acct, structHash));
    }

    function pair(bytes32 config, bytes32 readable) private view returns (bytes memory) {
        bytes32 rawVote = wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, wrap(config), uint8(0), keccak256(key(0)))));
        bytes32 domain = keccak256(abi.encode(G.DOMAIN_TYPEHASH, keccak256("Glaux"), keccak256("1"), acct));
        (bytes32 r0, bytes32 vs0) = vm.signCompact(1, rawVote);
        (bytes32 r1, bytes32 vs1) = vm.signCompact(2, keccak256(abi.encodePacked(hex"1901", domain, readable)));
        return abi.encodePacked(r0, vs0, r1, vs1);
    }

    function setBlock(uint16 nonce, bytes32 oldSalt, bytes32 newSalt, address module, bytes32 hash, bytes32 policy)
        private
        view
        returns (bytes memory)
    {
        bytes memory tail = abi.encodePacked(module, hash, policy);
        bytes32 config = keccak256(abi.encode(G.CONFIG_TYPEHASH, nonce, uint8(5), uint8(0), keccak256(tail), newSalt));
        bytes32 readable =
            keccak256(abi.encode(MODULE_VOTE, nonce, module, hash, policy, newSalt, uint8(1), keccak256(key(1))));
        return bytes.concat(
            opening(3, oldSalt), pair(config, readable), abi.encodePacked(hex"0500", root, oldSalt, newSalt), tail
        );
    }

    function removeBlock() private view returns (bytes memory) {
        bytes32 config = keccak256(abi.encode(G.CONFIG_TYPEHASH, uint16(1), uint8(3), uint8(3), bytes32(0), SALT));
        bytes32 readable = keccak256(
            abi.encode(
                G.CONFIG_VOTE_TYPEHASH, uint16(1), uint8(3), uint8(3), bytes32(0), SALT, uint8(1), keccak256(key(1))
            )
        );
        return bytes.concat(opening(4, 0), pair(config, readable), abi.encodePacked(hex"0303", root, bytes32(0), SALT));
    }

    function testPublishThroughColdRuntime() public {
        bytes memory wire = abi.encodePacked(
            G.SEL_PUBLISH, uint8(3), keccak256(key(0)), keccak256(key(1)), keccak256(key(2)), uint32(1), ids, bytes32(0)
        );
        invoke(acct, wire);
        assertEq(uint256(vm.load(acct, bytes32(G.PUBLISHED_SLOT))), (uint256(1) << 48) | 1);
        failed(acct, wire, G.Duplicate.selector);
    }

    function testValidClassicalSignatureTakesPrecedenceOverModule() public {
        bytes32 hash = keccak256("message");
        uint40 expiry = type(uint40).max;
        bytes32 message = keccak256(abi.encode(G.MESSAGE_TYPEHASH, block.chainid, hash, expiry));
        bytes32 readable =
            keccak256(abi.encode(G.MESSAGE_VOTE_TYPEHASH, block.chainid, hash, expiry, uint8(1), keccak256(key(1))));
        bytes memory signature = abi.encodePacked(expiry, opening(3, 0), pair(message, readable));
        setWord(acct, G.MODULE_SLOT, uint160(MOD));
        vm.store(acct, bytes32(G.MODULE_HASH_SLOT), MOD.codehash);
        vm.expectCall(C, abi.encodePacked(GlauxChecks.relaySignature.selector), 0);
        assertEq(GlauxAccount(payable(acct)).isValidSignature(hash, signature), GlauxAccount.isValidSignature.selector);
    }

    function testNativeUserOpAndRejectedPqBirthSuffix() public {
        bytes32 opHash = keccak256("user operation");
        uint40 expiry = type(uint40).max;
        bytes32 message = keccak256(abi.encode(G.USEROP_TYPEHASH, opHash, expiry));
        bytes32 readable = keccak256(abi.encode(G.USEROP_VOTE_TYPEHASH, opHash, expiry, uint8(1), keccak256(key(1))));
        PackedUserOperation memory op;
        bytes32 x = keccak256(abi.encodePacked(hex"11", root, bytes32(0)));
        bytes32 c = keccak256(abi.encodePacked(hex"1003", keccak256(key(0)), keccak256(key(1)), keccak256(key(2)), x));
        op.callData = abi.encodePacked(G.SEL_EXEC4337, c, uint16(0), uint8(0));
        op.signature = abi.encodePacked(expiry, opening(3, 0), pair(message, readable));
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxAccount(payable(acct)).validateUserOp(op, opHash, 0), uint256(expiry) << 160);
        address uninitialized = clone(bytes32(uint256(1)));
        op.signature = bytes.concat(op.signature, hex"00");
        vm.expectCall(uninitialized, abi.encodePacked(G.SEL_INIT), 0);
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxAccount(payable(uninitialized)).validateUserOp(op, opHash, 0), 1);
        assertEq(GlauxAccount(payable(uninitialized)).state(), 0);
    }

    function testSignedSpendCanCallItsModuleUnderLock() public {
        invoke(acct, bytes.concat(G.SEL_CONFIG, setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY)));
        bytes32 appSlot = keccak256("application data");
        bytes memory data = abi.encodeCall(CoreModuleFixture.writeWord, (uint256(appSlot), POLICY));
        uint32 budget = 200000;
        uint40 expiry = type(uint40).max;
        bytes32 callHash = keccak256(abi.encode(G.CALL_TYPEHASH, acct, uint256(0), budget, keccak256(data)));
        bytes32 calls = keccak256(abi.encode(callHash));
        bytes32 spend = keccak256(abi.encode(G.SPEND_TYPEHASH, block.chainid, uint64(0), expiry, calls));
        bytes32 readable = keccak256(
            abi.encode(G.SPEND_VOTE_TYPEHASH, block.chainid, uint64(0), expiry, calls, uint8(1), keccak256(key(1)))
        );
        bytes memory prefix = abi.encodePacked(G.SEL_SPEND, expiry, opening(3, SALT), pair(spend, readable));
        invoke(acct, abi.encodePacked(prefix, uint8(1), acct, uint8(0), budget, uint24(data.length), data));
        assertEq(vm.load(acct, appSlot), POLICY);
        assertEq(GlauxAccount(payable(acct)).state() & (G.NONCE_MAX | G.LOCK), 1);
    }

    function testRejectModuleAtFirstUpdateSpendPosition() public {
        bytes memory block1 = setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY);
        vm.expectCall(C, abi.encodePacked(GlauxChecks.checkChange.selector), 0);
        failed(acct, abi.encodePacked(G.SEL_UPDATE_SPEND, hex"01", block1), G.BadEncoding.selector);
        moduleRecord(acct, address(0), 0, 0, 0);
    }

    function testRejectModuleAtSecondUpdateSpendPosition() public {
        seedClassical(4);
        bytes memory block2 = setBlock(2, SALT, 0, MOD, MOD.codehash, POLICY);
        vm.expectCall(C, abi.encodePacked(GlauxChecks.checkChange.selector), 1);
        failed(acct, abi.encodePacked(G.SEL_UPDATE_SPEND, hex"02", removeBlock(), block2), G.BadEncoding.selector);
        moduleRecord(acct, address(0), 0, 0, 0);
    }

    function testInstallReadableVoteRevokeAndMigrate() public {
        bytes memory install = setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY);
        // Keep the signed packet and change only the policy.
        install[install.length - 1] ^= 0x01;
        failed(acct, bytes.concat(G.SEL_CONFIG, install), G.BadAuth.selector);
        install[install.length - 1] ^= 0x01;
        vm.recordLogs();
        invoke(acct, bytes.concat(G.SEL_CONFIG, install));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        checkLog(
            logs[0], "ModuleChanged(uint32,address,bytes32,bytes32)", abi.encode(uint32(1), MOD, MOD.codehash, POLICY)
        );
        bytes32 subject = keccak256(abi.encodePacked(MOD, MOD.codehash, POLICY));
        checkLog(
            logs[1],
            "KeyChanged(uint16,uint8,uint8,bytes32,bytes32)",
            abi.encode(uint16(1), uint8(5), uint8(0), subject, SALT)
        );
        moduleRecord(acct, MOD, 1, MOD.codehash, POLICY);
        invoke(acct, bytes.concat(G.SEL_CONFIG, setBlock(2, SALT, 0, address(0), 0, 0)));
        moduleRecord(acct, address(0), 2, 0, 0);
        pqUpdate(true, 3, MOD, MOD.codehash, POLICY);
        pqUpdate(false, 4, MOD, MOD.codehash, keccak256("replacement"));
        pqUpdate(false, 5, address(0), 0, 0);
    }

    function testMigrationZeroesPreviouslyInstalledPolicy() public {
        invoke(acct, bytes.concat(G.SEL_CONFIG, setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY)));
        pqUpdate(true, 2, address(0), 0, 0);
    }

    function testClassicalUpgradeClearsInitialPolicy() public {
        invoke(acct, bytes.concat(G.SEL_CONFIG, setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY)));
        moduleRecord(acct, MOD, 1, MOD.codehash, POLICY);
        upgradeCore(1, 0);
        assertEq(GlauxAccount(payable(acct)).state() & (G.UPGRADED | G.MODE_PQ), G.UPGRADED);
        upgradeCore(2, 0);
    }

    function testCoreUpgradeRejectsEip7702DelegationBeforeLayoutProbe() public {
        expectDelegationRejectedBeforeLayoutProbe(0xef0100);
    }

    function testCoreUpgradeRejectsEip7851DelegationBeforeLayoutProbe() public {
        expectDelegationRejectedBeforeLayoutProbe(0xef0101);
    }

    function testCoreUpgradeRejectsUnknownDelegationVersionBeforeLayoutProbe() public {
        expectDelegationRejectedBeforeLayoutProbe(0xef01ff);
    }

    function expectDelegationRejectedBeforeLayoutProbe(bytes3 prefix) private {
        address target = address(0xc004);
        bytes32 codeHash = etchDelegationVersion(target, prefix);
        bytes memory data = upgradePayload(1, target, codeHash);
        vm.mockCall(target, abi.encodePacked(G.SEL_LAYOUT), abi.encode(G.CORE_LAYOUT));
        vm.expectCall(target, abi.encodePacked(G.SEL_LAYOUT), 0);
        failed(acct, data, G.NoModule.selector);
        moduleRecord(acct, address(0), 0, 0, 0);
    }

    function upgradeCore(uint32 epoch, bytes32 policy) private {
        upgradeCore(epoch, policy, address(new CoreModuleFixture(C)));
    }

    function upgradeCore(uint32 epoch, bytes32 policy, address target) private {
        invoke(acct, upgradePayload(epoch, target, target.codehash));
        moduleRecord(acct, target, epoch, target.codehash, policy);
    }

    function upgradePayload(uint32 epoch, address target, bytes32 codeHash) private returns (bytes memory) {
        uint40 expiry = type(uint40).max;
        bytes32 signed = keccak256(abi.encode(G.UPGRADE_TYPEHASH, target, codeHash, epoch, expiry, root, bytes32(0)));
        bytes memory head = abi.encodePacked(G.SEL_UPGRADE, hex"00", epoch, expiry, target, codeHash);
        return bytes.concat(head, abi.encodePacked(uint32(1), ids), pqPair(signed));
    }

    function bootstrapAdapter(ModuleInit[] memory inits) private returns (address adapter, bytes32 policy, bytes32 ns) {
        adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        bytes32 salt = keccak256("adapter bootstrap salt");
        bytes32 bootstrapOpening = keccak256(abi.encode("glaux.7579.bootstrap.v2", salt, keccak256(abi.encode(inits))));
        policy = keccak256(abi.encode("glaux.module.activation.v1", block.chainid, acct, bootstrapOpening));
        pqUpdate(true, 1, adapter, adapter.codehash, policy);
        Glaux7579Adapter(payable(acct)).bootstrapModules(salt, inits);
        ns = keccak256(abi.encode("erc7579.glaux.v2", uint32(1), policy, bootstrapOpening));
    }

    function deployFalcon() private returns (FalconSessionValidator) {
        // MOD stands in for the pinned verifier. The runtime test mocks only its exact verify call.
        return FalconSessionValidator(
            vm.deployCode("FalconSessionValidator.sol:FalconSessionValidator", abi.encode(MOD, MOD.codehash))
        );
    }

    function testSecondUpgradePreservesPqInitPolicyAndAdapter() public {
        address falcon = address(deployFalcon());
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = ModuleInit(1, falcon, falcon.codehash, abi.encode(new FalconSessionValidator.SessionConfig[](0)));
        (address adapter, bytes32 policy, bytes32 expectedNs) = bootstrapAdapter(inits);
        assertNotEq(policy, bytes32(0));
        (bytes32 ns, uint64 generation) = Glaux7579Adapter(payable(acct)).validatorContext(falcon);
        assertEq(ns, expectedNs);
        assertEq(generation, 1);
        assertTrue(IERC7579Account(acct).isModuleInstalled(1, falcon, ""));

        // After a core upgrade, tag 1 routes the inner call to the preserved PQ scheme.
        bytes memory prefix = abi.encodePacked(G.SEL_UPGRADE, hex"01");
        bytes memory context = bytes.concat(prefix, abi.encodeCall(Glaux7579Adapter.validatorContext, (falcon)));
        bytes memory installed =
            bytes.concat(prefix, abi.encodeCall(IERC7579Account.isModuleInstalled, (1, falcon, bytes(""))));
        for (uint32 epoch = 1; epoch <= 2; ++epoch) {
            upgradeCore(epoch, policy);
            assertEq(vm.load(acct, bytes32(G.PQ_SCHEME_SLOT)), bytes32((uint256(1) << 160) | uint160(adapter)));
            assertEq(vm.load(acct, bytes32(G.PQ_SCHEME_HASH_SLOT)), adapter.codehash);
            assertEq(invoke(acct, context), abi.encode(ns, generation));
            assertTrue(abi.decode(invoke(acct, installed), (bool)));
        }
    }

    function testReplacementCoreExecutesPreservedFalconSessionAcrossUpgrades() public {
        address falcon = address(deployFalcon());
        address recipient = address(0xfac0);
        FalconSessionValidator.Permission[] memory perms = new FalconSessionValidator.Permission[](1);
        perms[0] = FalconSessionValidator.Permission(recipient, bytes4(0));
        FalconSessionValidator.SessionConfig[] memory configs = new FalconSessionValidator.SessionConfig[](1);
        configs[0] = FalconSessionValidator.SessionConfig(
            keccak256("upgrade session"), new bytes(1024), type(uint48).max, 1, 3, address(0), perms
        );
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = ModuleInit(1, falcon, falcon.codehash, abi.encode(configs));
        (address adapter, bytes32 policy, bytes32 ns) = bootstrapAdapter(inits);
        vm.deal(acct, 4);
        uint256 initial = recipient.balance;
        for (uint32 epoch; epoch <= 2; ++epoch) {
            if (epoch != 0) upgradeCore(epoch, policy, address(new PreservedAdapterCore()));
            assertEq(vm.load(acct, bytes32(epoch == 0 ? G.MODULE_HASH_SLOT : G.PQ_SCHEME_HASH_SLOT)), adapter.codehash);
            (bytes32 currentNs, uint64 generation) = Glaux7579Adapter(payable(acct)).validatorContext(falcon);
            assertEq(currentNs, ns);
            assertEq(generation, 1);
            runFalconTransfer(falcon, ns, recipient, epoch);
            assertEq(recipient.balance, initial + epoch + 1);
        }
        // The same session paid for all three transfers. Neither upgrade refreshed its allowance.
        runFalconTransfer(falcon, ns, recipient, 3);
        assertEq(recipient.balance, initial + 3);
        assertEq(acct.balance, 1);
    }

    function runFalconTransfer(address falcon, bytes32 ns, address recipient, uint256 nonce) private {
        bytes32 session = keccak256("upgrade session");
        PackedUserOperation memory op;
        op.sender = acct;
        op.nonce = nonce;
        op.callData = abi.encodePacked(
            IUserOpExecution.executeUserOp.selector,
            abi.encodeCall(IERC7579Account.execute, (bytes32(0), abi.encodePacked(recipient, uint256(1))))
        );
        bytes32 opHash = keccak256(abi.encode(acct, nonce, op.callData));
        bytes32 digest = keccak256(
            abi.encode("erc7579.glaux.falcon-session.v1", block.chainid, acct, falcon, ns, uint64(1), session, opHash)
        );
        bytes memory signature = abi.encodePacked(digest, new bytes(634));
        op.signature = abi.encodePacked(falcon, ns, uint64(1), session, signature);
        bytes memory verify = abi.encodeCall(IFalconVerifier.verify, (digest, new bytes(1024), signature));
        vm.mockCall(MOD, verify, abi.encode(true));
        vm.expectCall(MOD, verify, nonce == 3 ? 0 : 1);
        vm.etch(G.ENTRYPOINT, type(EntryPointDriver).runtimeCode);
        uint256 result = EntryPointDriver(G.ENTRYPOINT).run(op, opHash);
        if (nonce == 3) {
            assertEq(result, 1);
            return;
        }
        assertEq(result, uint256(type(uint48).max) << 160);
    }

    function pqSelfCall(uint64 nonce, bytes memory data) private {
        uint32 budget = 2_000_000;
        uint40 expiry = type(uint40).max;
        bytes32 callHash = keccak256(abi.encode(G.CALL_TYPEHASH, acct, uint256(0), budget, keccak256(data)));
        bytes32 calls = keccak256(abi.encode(callHash));
        bytes32 signed = keccak256(abi.encode(G.PQSPEND_TYPEHASH, root, block.chainid, nonce, expiry, calls));
        bytes memory head = abi.encodePacked(G.SEL_PQ_SPEND, expiry, uint32(1), ids, pqPair(signed));
        invoke(acct, abi.encodePacked(head, uint8(1), acct, uint8(0), budget, uint24(data.length), data));
        assertEq(GlauxAccount(payable(acct)).state() & (G.NONCE_MAX | G.LOCK), nonce + 1);
    }

    function testLockedSelfInstallAndReinstallFalconValidatorOnRealCore() public {
        (address adapter,, bytes32 expectedNs) = bootstrapAdapter(new ModuleInit[](0));
        FalconSessionValidator falcon = deployFalcon();
        bytes32 session = keccak256("locked session");
        FalconSessionValidator.SessionConfig[] memory configs = new FalconSessionValidator.SessionConfig[](1);
        configs[0] = FalconSessionValidator.SessionConfig(
            session, new bytes(1024), type(uint48).max, 1, 1, address(0), new FalconSessionValidator.Permission[](0)
        );
        bytes memory install = abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), abi.encode(configs)));
        uint256 state = GlauxAccount(payable(acct)).state();
        setWord(acct, G.STATE_SLOT, state | G.LOCK);
        failed(acct, install, G.NoModule.selector);
        setWord(acct, G.STATE_SLOT, state);

        vm.expectCall(address(falcon), abi.encodeCall(IModule.onInstall, (abi.encode(configs))), 2);
        pqSelfCall(0, install);
        (bytes32 contextNs, uint64 contextGen) =
            Glaux7579Adapter(payable(adapter)).installContext(acct, address(falcon));
        assertEq(contextNs, bytes32(0));
        assertEq(contextGen, 0);
        Glaux7579Adapter account = Glaux7579Adapter(payable(acct));
        (bytes32 ns, uint64 generation) = account.validatorContext(address(falcon));
        assertEq(ns, expectedNs);
        assertEq(generation, 1);
        // Even an installed validator cannot call back into the locked account to discover its context.
        state = GlauxAccount(payable(acct)).state();
        setWord(acct, G.STATE_SLOT, state | G.LOCK);
        vm.prank(address(falcon));
        failed(acct, abi.encodeCall(Glaux7579Adapter.validatorContext, (address(falcon))), G.NoModule.selector);
        setWord(acct, G.STATE_SLOT, state);

        // Exhaust the first session so a second charge requires a freshly initialized generation.
        vm.prank(acct);
        falcon.chargeExecution(session, 1, 0);
        pqSelfCall(1, abi.encodeCall(IERC7579Account.uninstallModule, (1, address(falcon), bytes(""))));
        assertFalse(account.isModuleInstalled(1, address(falcon), ""));
        pqSelfCall(2, install);
        (bytes32 nextNs, uint64 nextGeneration) = account.validatorContext(address(falcon));
        assertEq(nextNs, ns);
        assertEq(nextGeneration, 2);
        vm.prank(acct);
        falcon.chargeExecution(session, 1, 0);
    }

    function mockChecks(bytes4 selector, bytes memory reply) private {
        bytes memory prefix = abi.encodePacked(selector);
        vm.mockCall(C, prefix, reply);
        vm.expectCall(C, prefix, 1);
    }

    function setModuleReply(bytes32 subject, uint256 consumed) private view returns (bytes memory) {
        bytes32 x = keccak256(abi.encodePacked(hex"11", root, SALT));
        bytes32 commitment =
            keccak256(abi.encodePacked(hex"1003", keccak256(key(0)), keccak256(key(1)), keccak256(key(2)), x));
        return abi.encode(uint16(1), G.OP_SET_MODULE, uint8(0), subject, SALT, commitment, consumed);
    }

    function testRejectSetModuleTrailingByteAcceptedByChecks() public {
        bytes memory body = bytes.concat(setBlock(1, 0, SALT, MOD, MOD.codehash, POLICY), hex"00");
        mockChecks(
            GlauxChecks.checkChange.selector,
            setModuleReply(keccak256(abi.encodePacked(MOD, MOD.codehash, POLICY)), body.length)
        );
        failed(acct, bytes.concat(G.SEL_CONFIG, body), G.BadEncoding.selector);
    }

    function testRejectSetModuleInvalidPolicyAcceptedByChecks() public {
        bytes memory body = setBlock(1, 0, SALT, address(0), 0, POLICY);
        mockChecks(
            GlauxChecks.checkChange.selector,
            setModuleReply(keccak256(abi.encodePacked(address(0), bytes32(0), POLICY)), body.length)
        );
        failed(acct, bytes.concat(G.SEL_CONFIG, body), G.BadState.selector);
        moduleRecord(acct, address(0), 0, 0, 0);
    }

    function pqModuleBody(bytes32 policy) private view returns (bytes memory) {
        return abi.encodePacked(uint32(1), ids, address(0), bytes32(0), policy, new bytes(G.PQ_PAIR_LEN));
    }

    function testRejectMigrationInvalidPolicyAcceptedByChecks() public {
        GlauxChecks.MigraReply memory reply;
        reply.root = root;
        reply.initPolicyHash = POLICY;
        mockChecks(GlauxChecks.checkMigra.selector, abi.encode(reply));
        failed(acct, abi.encodePacked(G.SEL_MIGRA, hex"00", pqModuleBody(POLICY)), G.BadState.selector);
        assertFalse(GlauxAccount(payable(acct)).isPqMode());
    }

    function testRejectPqModuleInvalidPolicyAcceptedByChecks() public {
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        mockChecks(GlauxChecks.checkPqModule.selector, abi.encode(uint32(1), address(0), bytes32(0), POLICY));
        failed(acct, bytes.concat(G.SEL_PQ_MODULE, pqModuleBody(POLICY)), G.BadState.selector);
        moduleRecord(acct, address(0), 0, 0, 0);
    }

    function testRejectPqModuleTrailingByteAcceptedByChecks() public {
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        mockChecks(GlauxChecks.checkPqModule.selector, abi.encode(uint32(1), address(0), bytes32(0), bytes32(0)));
        failed(acct, bytes.concat(G.SEL_PQ_MODULE, pqModuleBody(0), hex"00"), G.BadState.selector);
    }

    function testRejectPqModuleExhaustedEpochAcceptedByChecks() public {
        setWord(acct, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        setWord(acct, G.MODULE_SLOT, uint256(type(uint32).max) << 160);
        mockChecks(GlauxChecks.checkPqModule.selector, abi.encode(uint32(0), address(0), bytes32(0), bytes32(0)));
        (bool ok, bytes memory out) = acct.call(bytes.concat(G.SEL_PQ_MODULE, pqModuleBody(0)));
        assertFalse(ok);
        assertEq(out, abi.encodeWithSignature("Panic(uint256)", 0x11));
        moduleRecord(acct, address(0), type(uint32).max, 0, 0);
    }

    function testEmptyMigrationKeepsZeroEpoch() public {
        pqUpdate(true, 0, address(0), 0, 0);
    }

    function checkLog(Vm.Log memory log, string memory eventType, bytes memory data) private view {
        assertEq(log.emitter, acct);
        assertEq(log.topics.length, 1);
        assertEq(log.topics[0], keccak256(bytes(eventType)));
        assertEq(log.data, data);
    }

    function pqUpdate(bool migrate, uint32 next, address module, bytes32 hash, bytes32 policy) private {
        bytes32 signed = migrate
            ? keccak256(
                abi.encode(
                    keccak256(
                        "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
                    ),
                    root,
                    module,
                    hash,
                    policy
                )
            )
            : keccak256(
                abi.encode(
                    keccak256(
                        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
                    ),
                    root,
                    next,
                    module,
                    hash,
                    policy
                )
            );
        bytes memory body = abi.encodePacked(uint32(1), ids, module, hash, policy, pqPair(signed));
        bytes memory wire =
            migrate ? abi.encodePacked(G.SEL_MIGRA, hex"00", body) : abi.encodePacked(G.SEL_PQ_MODULE, body);
        vm.recordLogs();
        invoke(acct, wire);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        if (migrate) {
            checkLog(logs[0], "Migrated(address,bytes32,bytes32)", abi.encode(module, hash, policy));
        } else {
            checkLog(logs[0], "ModuleChanged(uint32,address,bytes32,bytes32)", abi.encode(next, module, hash, policy));
        }
        moduleRecord(acct, module, next, hash, policy);
        assertTrue(GlauxAccount(payable(acct)).isPqMode());
        vm.clearMockedCalls();
    }

    function pqPair(bytes32 signed) private returns (bytes memory proofs) {
        for (uint8 i; i <= 2; i += 2) {
            bytes32 pk = bytes32(uint256(i) + 1);
            bytes memory sig = new bytes(7856);
            bytes memory verification = abi.encodeCall(
                GlauxSlhVerifier.verifyPure, (abi.encodePacked(pk), "", abi.encodePacked(wrap(signed)), sig)
            );
            vm.mockCall(V, verification, abi.encode(true));
            vm.expectCall(V, verification, 1);
            proofs = bytes.concat(proofs, abi.encodePacked(i, pk, sig));
        }
    }
}

// The published verifier deployment packets stay identical across core compiler profiles.
contract PinnedVerifierFixture {
    function p256() external pure returns (bytes memory) {
        return hex"83d22f6b5c5e9c371e2ca7c73bccdb546d8efd2a387853838f2675af6a98f0456080806040523461001657610d8e908161001b8239f35b5f80fdfe60e06040523461001a57610012366100c4565b602081519101f35b5f80fd5b6040810190811067ffffffffffffffff82111761003a57604052565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52604160045260245ffd5b60e0810190811067ffffffffffffffff82111761003a57604052565b90601f7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0910116810190811067ffffffffffffffff82111761003a57604052565b60a0810361018f578060201161001a575f60409180831161018b578060601161018b578060801161018b5760a01161018857815182810181811067ffffffffffffffff82111761015b579061012e91845260603581526080356020820152833560203584356101a6565b15610152575060ff6001915b51911660208201526020815261014f8161001e565b90565b60ff909161013a565b6024837f4e487b710000000000000000000000000000000000000000000000000000000081526041600452fd5b80fd5b5080fd5b506040515f60208201526020815261014f8161001e565b90928315801561038b575b8015610383575b8015610359575b6103515780519060206101d7818301938451906103b5565b1561034757604051948186019082825282604088015282606088015260808701527fffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f60a08701527fffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551958660c082015260c0815261025381610067565b5f80928192519060055afa903d1561033f573d9167ffffffffffffffff831161031257604051926102ab857fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0601f8401160185610083565b83523d828585013e5b156102e55782828051810103126101885750015190516102e093929185908181890994099151906104e0565b061490565b807f4e487b7100000000000000000000000000000000000000000000000000000000602492526001600452fd5b6024827f4e487b710000000000000000000000000000000000000000000000000000000081526041600452fd5b6060916102b4565b5050505050505f90565b505050505f90565b507fffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325518310156101bf565b5082156101b8565b507fffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc6325518410156101b1565b7fffffffff00000001000000000000000000000000ffffffffffffffffffffffff9081811080159061045d575b801561044c575b610445577f5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b8282818080957fffffffff00000001000000000000000000000000fffffffffffffffffffffffc0991818180090908089180091490565b5050505f90565b50801580156103e9575082156103e9565b50818310156103e2565b7f800000000000000000000000000000000000000000000000000000000000000081146104b3577fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0190565b7f4e487b71000000000000000000000000000000000000000000000000000000005f52601160045260245ffd5b9091926080525f91600160a05260a051935f92811580610708575b61034757610509838261072d565b95909460ff60c0525f5b5f60c05112156106df575b60a0518103610691575050507f4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5957f6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2969594939291965b5f60c05112156105b7575050505050507fffffffff00000001000000000000000000000000ffffffffffffffffffffffff91506105b260a051610c89565b900990565b956105c9929394959660a05191610a82565b9097929181928960a0528192819a6105e66080518960c051610712565b6105f160c051610467565b60c0528061060b5750505050505b96959493929196610574565b969b5061066b96939550919350916001810361067857507f4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5937f6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2969361093e565b979297919060a0526105ff565b6002036106885786938a9361093e565b8893889361093e565b600281036106aa57505050829581959493929196610574565b9197917ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd016105ff57509550849584966105ff565b506106ef6080518560c051610712565b806106fb60c051610467565b60c052156105135761051e565b50608051156104fb565b91906002600192841c831b16921c1681018091116104b35790565b80158061079b575b6107535761074f91610746916107a3565b92919091610c2b565b9091565b50507f6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296907f4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f590565b508115610735565b9190821580610936575b156107ff57507f6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c29691507f4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5906001908190565b7fb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a917fffffffff00000001000000000000000000000000ffffffffffffffffffffffff808481600186090894817f94e82e0c1ed3bdb90743191a9c5bbf0d88fc827fd214cc5f0b5ec6ba27673d6981600184090893841561090b575050808084800993840994818460010994828088600109957f6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c29609918784038481116104b35784908180867fffffffff00000001000000000000000000000000fffffffffffffffffffffffd0991818580090808978885038581116104b3578580949281930994080908935b93929190565b935093505092155f1461092a5761092191610b57565b91939092610905565b50505f805f925f610905565b5080156107ad565b91949592939095811580610a7a575b1561097c575050831580610974575b6109665793929190565b505f93508392508291508190565b50821561095c565b85919294951580610a72575b610a62577fffffffff00000001000000000000000000000000ffffffffffffffffffffffff968703918783116104b35787838189850908938689038981116104b35789908184840908928315610a48575050818880959493928180848196099b8c9485099b8c920999099609918784038481116104b35784908180867fffffffff00000001000000000000000000000000fffffffffffffffffffffffd0991818580090808978885038581116104b3578580949281930994080908929190565b96509650505050909350155f1461092a5761092191610b57565b9550509150915091906001908190565b508515610988565b50801561094d565b939092821580610b4f575b610966577fffffffff00000001000000000000000000000000ffffffffffffffffffffffff908185600209948280878009809709948380888a0998818080808680097fffffffff00000001000000000000000000000000fffffffffffffffffffffffc099280096003090884808a7fffffffff00000001000000000000000000000000fffffffffffffffffffffffd09818380090898898603918683116104b357888703908782116104b3578780969481809681950994089009089609930990565b508015610a8d565b919091801580610c23575b610c17577fffffffff00000001000000000000000000000000ffffffffffffffffffffffff90818460020991808084800980940991817fffffffff00000001000000000000000000000000fffffffffffffffffffffffc81808088860994800960030908958280837fffffffff00000001000000000000000000000000fffffffffffffffffffffffd09818980090896878403918483116104b357858503928584116104b35785809492819309940890090892565b505f9150819081908190565b508215610b62565b909392821580610c81575b610c7657610c4390610c89565b9182917fffffffff00000001000000000000000000000000ffffffffffffffffffffffff80809581940980099009930990565b50505090505f905f90565b508015610c36565b604051906020918281019183835283604083015283606083015260808201527fffffffff00000001000000000000000000000000fffffffffffffffffffffffd60a08201527fffffffff00000001000000000000000000000000ffffffffffffffffffffffff60c082015260c08152610d0181610067565b5f80928192519060055afa903d15610d79573d9167ffffffffffffffff83116103125760405192610d59857fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0601f8401160185610083565b83523d828585013e5b156102e55782828051810103126101885750015190565b606091610d6256fea164736f6c6343000815000a";
    }

    function slh() external pure returns (bytes memory) {
        return hex"1aa2b000491f5f1013239542b3ca591eccc590984e1d545669a326a54828e3b36080604052348015600e575f5ffd5b5061080a8061001c5f395ff3fe608060405234801561000f575f5ffd5b5060043610610029575f3560e01c80633187b2d41461002d575b5f5ffd5b61004061003b366004610614565b610054565b604051901515815260200160405180910390f35b5f6020881415806100675750611eb08214155b80610072575060ff86115b1561007e57505f6100ba565b6040516100b7908a908a906100a1905f908b908d9082908d908d906020016106e2565b60405160208183030381529060405286866100c6565b90505b98975050505050505050565b5f806101036100d8601083868861075e565b8989896040516020016100ef959493929190610785565b604051602081830303815290604052610578565b90505f61013a610116601083878961075e565b61012360105f8c8e61075e565b6040516100ef949392919088905f906020016107b5565b90506104a9565b5f60205f848460025afa610153575f5ffd5b60203d1461015f575f5ffd5b50505f517fffffffffffffffffffffffffffffffff0000000000000000000000000000000016919050565b8160501b60408201528260568201525f6101a5606683610141565b949350505050565b5f5f5b88811015610239577fffffffffffffffffffffffffffffffff0000000000000000000000000000000060108202860185013516600189811c83820160201b81178a1760501b6040870152991680801561021457826056870152886066870152610221565b8860568701528260668701525b50505061022f607684610141565b95506001016101b0565b5093979650505050505050565b8260501b60408201528382605683015e5f6102648560560183610141565b95945050505050565b5f8660401b600360601b178660681b175f5b600e81101561030557610fff8760018301600c02610100031c1681600c1b178160d0026010016102dd6102d4828a01357fffffffffffffffffffffffffffffffff000000000000000000000000000000001690565b8386178861018a565b6102f0600c848784601087018e8d6101ad565b6010850289015250506001909101905061027f565b505061032260e08860401b600460601b178860681b178585610246565b979650505050505050565b5f8560801c5f5f5b602081101561035c57600f8382600402607c031c16600f0382019150600181019050610335565b50600c9190911b175f5b602381101561043157600f82826004026088031c168160201b8a1760501b60408601526103ba6010830289018801357fffffffffffffffffffffffffffffffff000000000000000000000000000000001690565b6056860152805b600f8110156103f95780605587015360206056870160668860025afa6103e5575f5ffd5b60203d146103f1575f5ffd5b6001016103c1565b505060568401517fffffffffffffffffffffffffffffffff000000000000000000000000000000001660108202860152600101610366565b5061032290506102306c0100000000000000000000000089178585610246565b5f8560681b8560a81b17856102c002610b70016104778960401b83178b8389898961032d565b61049a60098b6c0200000000000000000000000086178461023087018c8b6101ad565b9b9a5050505050505050505050565b60408051611000810190915261080081017fffffffffffffffffffffffffffffffff000000000000000000000000000000008a351682525f60108301525f6030830152663fffffffffffff8360201c166101ff8460101c1661050f8183878c878961026d565b5f5b600781101561053f57610529828486848f8a8c610451565b600985901c946101ff1693509150600101610511565b507fffffffffffffffffffffffffffffffff0000000000000000000000000000000060108e013516149c9b505050505050505050505050565b5f5f60205f84516020860160025afa5f5192503d602014169050806105c9576040517fdd5cab3e00000000000000000000000000000000000000000000000000000000815260040160405180910390fd5b50919050565b5f5f83601f8401126105df575f5ffd5b50813567ffffffffffffffff8111156105f6575f5ffd5b60208301915083602082850101111561060d575f5ffd5b9250929050565b5f5f5f5f5f5f5f5f6080898b03121561062b575f5ffd5b883567ffffffffffffffff811115610641575f5ffd5b61064d8b828c016105cf565b909950975050602089013567ffffffffffffffff81111561066c575f5ffd5b6106788b828c016105cf565b909750955050604089013567ffffffffffffffff811115610697575f5ffd5b6106a38b828c016105cf565b909550935050606089013567ffffffffffffffff8111156106c2575f5ffd5b6106ce8b828c016105cf565b999c989b5096995094979396929594505050565b7fff00000000000000000000000000000000000000000000000000000000000000871681527fff000000000000000000000000000000000000000000000000000000000000008660f81b166001820152838560028301375f848201600281015f815284868237505f930160020192835250909695505050505050565b5f5f8585111561076c575f5ffd5b83861115610778575f5ffd5b5050820193919092039150565b848682375f8582015f8152848682375f90850190815283518060208601835e5f9101908152979650505050505050565b858782375f8682015f815285878237909401928352507fffffffff0000000000000000000000000000000000000000000000000000000016602082015260240194935050505056fea164736f6c634300081c000a";
    }
}

// Independent deterministic SLH-DSA-SHA2-128s vectors, split to fit EIP-170.
// Key i uses the first 48 bytes of SHAKE256("glaux.core.birth.test" || uint8(i)).

contract BirthVector2Part0 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea3c9a9ab974e1489e75815cad796ea91f8d9b1b0b529db743dae114eab53d4ecc62f82fa84ce99056df2f9d6f9e0f21779553399698c378d3001034f879323390d5d8e486dce2e7652afd11fe5bb873dac25e0556862a870f772623e9d9e6e4adc2c0b50aaa06d02e25c49f056f82d5c46095ed23e7df41342ab83aeb67e72606879749d9a0b0236220ffff0148e94dcd381ace60eb9fe4c2334944803cf857d66a37d9f365dd8bf6b252e894ed483658c523316b6c44bc5fb3f2c9c17edf22cf53257e04df5858ad2ffd9ac8449cbab71146dfd0496019c76a9a3fd3c575bb645a1b032f24d384071b5c8528f5d963b9af15d98618c61d65b7d9771c2d71206f5b594bbddaf9483d0c5f2eb4e53ca5f12791e9c53e300ae5c2a23668d67f371afd752ea2de331fb42b774ef7cd33a3660d3eddb8e94d698601e4f3bda1e04674982dba034044587ab6a8d4a7ac871b40014b408c1f0832437e0191829912923d15bc85141bcebcd60ddde3034371f1c5f3ad6eaf2ba0b985e082fc2ca12829eea038f46d1085fc0488e1eeebc3412d2bdf19587728f535a3c457dc51a9f9d6035f5d735609b6e52cd554cd333cbac66aab0604fde2ff73b3ef4d282dee030ba4fc48a79a045eebadca1db01cbd2ef0fbde8797de201ddced9af601c2830ce355b0949ff5117812d60b9140f3e5fbf349ee05e7db0aeeef35c2a2e79498125c730b94048aba2ebf0de225abc88f9717a00d9215f0d51002268fe73a106b9ad162ad6aee1b931beef7e605bf0f67a1d6970464dbdb7b2bedef358ce05e24a6b924374899b5356ec3deb420faf5c441688255b130870da92feacedb77ab95eb1159ffb5f8b4bac7d064b46a2ba01afe461282bae35d944ab0a208893e6b28c68d54ae364e94821ee3d8a8498ca1bb4d3b4e73dd979ddce9de51b17c53277b285c41e75724c4bb56fec0dc531420f8aff327d9ecc17411970301bbb2c1702bdc6ad44611581ba1a4a0dad8353c772047aa403125f5bb6e946f1bad9a7c762ad68643e6a69847a8d6fd1f7dcd9b6aee33db3cef51c908614363c3a2dacd770b828553f5c19b19bcbd220a7bf36c357da73b3753bc454cc47b8686672c01a542d681ad95c1b50b446ea60cc3410dbf67d9fca3358329cbf0a211f597b066ecf6bd0aa98ae64cba44c4d8c5d97acf173cc77854136a157c945d61f852c9932c4b733b5ae212ff205b3fe1ab352025363180f5e225d8714b215ba0f4814cdcdcd98da166b8dae10172349d59328827cf6f6f82a60e09643e1795775a9a76f113e94da6fd9a9911589a3b0cb573047d82c3722f70ea3f073b93b3e92bba5c1334c7aabc99c94c9bcde1dd99516e1295eecbeeaa1ec7a00c20072357ebae99f21cf6342c5d76d107640f9f6820e59f9883627e10ef64b0557b29bda0b87b150b0b5d5a7abbe702ec008315e2410a3de5eb529f96881f3fba678175d7133df5759a9bc1d116b19c24140f3392ffb1f5779e1fe975f2ee902d8559d1045b58a9945095e7090883bba2bb183493869e86d2d25cc6edbe11f362025e36727a975dc1d0bb9796e48c9f7f09944e9164bcbb58399ec767f080fecc9239bf5871be59ea7aa3245bd663a04113502f20505e51e2f99706605dc2f370b32fa3b078c4df98450e7fbf38281779798ad7dc1ce7338bbaceb2832587b50fefedb36d18c7b9ef5c440c785b7827cb19864609c5a0eac9ecab30fa26a5bd510cd19eb7191348c6800b677d541f9aac16d7c3be9635bffe09b928ca395d796d1783ab9b88d93ccf6866953ec7a42b13d483f12fd7990ffa351b05a44e64f851b9886447bacfa9c3c0ad203113220afe558ed59acbb623715c10bfaceb193ca9bcb7aacc9946b7dbe4472874502b659053d11936d998bed73dd1fd83298b597861bca663ab4bcb2b8273e3ca4e6415db436def4d8876d02e1d6d588c4d0b00febc4524cfaa28b6a9be75db213be12e7d9ba482420008e8e39f4ceec7060de41ef9adcb73c3213bf20895ba8d492313e6eaa022778c46f072f71777d12fa4423246d27e3c6ee02614cf329333d8778851d01efab465ea085b97f00cd08f4cb1a1645724e2301dd176278992481fe9b0c4a7949c299822da721b47b5ea52088bee21d1dad76ac78965c157586713cb51e679b3271c3f6c2012b4de691fa03909b281211dc83c1513420a0443da9331ad386dccd9573d770b5bea2c9d28d073891e83339a1a44a578c8aca5cd94fbbe6833d84c2ab1998b9cf005d103ea817a605fcf704cf92ec5529c1fe20d9495b8957e297b930633929744e1c320520ae6687e17c3a636c4400f77ad974a43c22fc38e25122e955c0229b309509432393e7bca0054d3571f17b9d68fc8b9981f695a55d6d7d5adce0d9440292465b27e717ef18ab72a53dd84dbef5146f83f82eaedc1017a77d6c562dc3687615c785de099315417a8ea4c7b4590ec8d4431f72f2786ba0b92f6cd4d0f7ede8b6cadfa21f561feda9c03d6b55a28c96e30afd466be3922efeebeeb47f0de772a865f2858d6acb6650a8ecb07898da432352f73f467ea1e66e8b5037a58c62fbd20c1b9564eb7db8d7027741e05f965ac5513a45332b3c3489d1e2e13c72ff235c602ad4e02439ff71deebcf8e15d1e9dbd442ecc72888bdcc27c299ebe1a681ad2229d43d2949786282aee45a045bc07a0e47f39c752689e2021c46b97b8db58c7bef20f00dcd61ec2af646e5cce696aa292639888a840ca9efc9c6c8d1fbc83308f472c40cccc7dda3fb3ad102c73843c89ac23d9cc4e01b9d535ca26ffa3227ec9c44f71aca63bb73b8422ed0efdeddc914e91461a1e6d356d03b34ca7c7f7a8ec3984488d01b94ccec4018b1163d0370974218d4eaa12bbec130cfd86fbe3f6cb2661602cfeb8a551579790d75fb95d2514a2d5b3c84adbacf43e83e809fb4e8e072ce2ac3035fcacf4c547dfaa111806240dd8bfc9694cc1c6e20eb54c8f2d91d65d8df4e95be4b8f41014ae50f895572b0947647d279708de56618dc25094102399ed9e8dbb6d892e66febf6698acb13c8877a6052a350502c847b12c9b0c478bb537db959e907a685b135779cd2e238811dc3c0835b7ae7b836b76eb91d175d1a35a3dd9f7925ff25478239cc6cf29f4510087f5343d14d68705fb2fc046c84c0c9f629277b70710ee717de8c120929ccc7e3e3ed619573be4b9930fb8311ac87ced53c16ef65eccdbd1ae1c810085ec2fad4601793963030df31b77564d4432651087208df6faff1241edbe30d727b56de53d30fd7ed4565a233ffe327a63e22e6f960a371f891e10b65347277c11469bcf01e2245119d390fa2745c129f0649bc01a72bfd5d8e5ce78de8c5c1415395794b358da6da6ad5f4df0fc19c42dbbcf14f59b1a1de0d06d59a51bdcedd0da87ba463355f6f89e0594d34f8ba71c2018a4b8fe19ef4d81e733319184d8bd5fbfa273782160ab140936490d9c05791fa4f11fa851625398b9611d85d474fac916b5f16802e068a5bebfd9b183ee4a046ded086f1f73914120622983fc5f267561b8cdce2880e1dbcad8525fb2168058bb2572a293a3d48cfff79613b37c7ad606fc8358a323e52ae90550729ca31d8d9cacd0f236031ea5ca666a8ce8dac8729d5d9913a44e3ef7b15675a34298ed3fe414359bbcaea49621fd04eca12256d8240e0677c21894c1ff7795eca7b6eedd4950ce9d505756af69f783ca0e9a6745d6a2c9ea1dc280b27cda8a10215d023d2f65813d58672910a9207975ee861416f6583c81b84f9c0937ed9f93c80ea18af80bcd81ee116ef43fe5d6dc3974884713dfdb62dece25f909c628612240db12487a4c368349eae983c4c9068fb042c3e4955cc26f696685abc506204976ea4059cb00b9288196570437573ce08986381aed25c159bd04621f807e902c62b6ee040623e418e33fa8eeb9a41b95588323e94de5c93a6c9cc86f1c97759d2c2307c0c34ea8f9c532ab5b402f35bd5973c7ab01141e587238b09c6d0adb997903f8d112faab7553d2ac13589d10f87200f305d7d935e88b1bb241db46f0784832a60884534aa0337437b5386b35a1ea0a0ec1fa54b08498082d2ed6f2ffc736ad25ead6d12d69a8740fc4e02ebae40b69beff3943f22c839b2c399b9996f91e40a170f76be1aa1b2e9fd79a60123a3633a2561c4b3d89c5e0e466cb0f96719bb09501eff5931cde4e4ca547e0473604b767723a02fedd25548d938acedb9713fd7b70067d8d82dc98b7d0f9e2360c7b94eaf3ba8af05009a94638fc527469aa6ee440cc3a34efc5430c727aa20234f89b0fc9f8aacac5f8cdbaaa525497798a8778c8f65abdaedb1e296995aa7699b995c7d6ad3c97b9798d81b9e8cce0f16988820b5bf3a758c140a79efffb6bbeaf0cd1cb601cf0ae8e918e978b3feb23996e9c6db32b2fda90f230d0e55ae515bfecf8a1dbaa4687d456147ad6f6c69477b879ab7f7a53004d508a166262f25e7cce01090c6d94c199079faf1c7de95a3535304577d2a1b60150217546af4c896463b9edf519ca4cb2d2c14b9a75bb037bb08223b894cc8d4a1d92ebdac5125eb367384c255114966867f1b1dc8d56dcb2f8893ad13b7de64ed75885c8bb8d424ea9a2266d09686078a32cda909faefbcfb98731dcdd7db184556d794aa97222f868ca31899c1857c8134dadab4e24937c31311c21a828d89cc3fd65f70e83984f8f036f8df1bf19431e9744f333081cd168e358d3782b13a2e43002efd8d8dd6f516c7e3f9b04139f062bb877b82544acd03a6c53900a9135ff132babc339655811a54cf1280b30fb23d074d45f1a22b05d8f8e08b31c716f9743d49f29aaf64c3dc9fe93594f3e7cbc0f419fe85285ffed11a3eb4326a54a37f454c6d5eeede14443e9f339ce0f2f1954157493905c9d57817842934612d08d61997dae1d757a5c6d9b83cdeacab52ba66b64809347c2df96000d1c29e06e0778542cfa95123d0ca217a8bf88460f573cfb77486a44c096ea8dd2a2818465a0ed42d2e0f948e96543fabe679b48228c2ae73bdd9c2fe95dde5736c861689ec27694c3c7299e9630cdd4b8517a032f2ff8af67cd77f25b4040de8cbd7cd7ee8e8b54abd3022c20f9796ea29c7ebd9824f774f10be9eb2a0357a314bb843a98b3c71e1a21ac7d7282e0f1e0105f495b885490f6e9c3330c290efa776e0f3b43a76f6f07c5a0203393dfd593514d08c147e11a160d00196bd27d68614a90e4e9bc173785c59108d4a82d5baf19140ca5b163f058376e8b4ab69beba543925a2a1f18ee75622b8719b1e2cef740e141d9c6efe405aac3dc295b54f099822140694a57d5315ab0479df8ed5ae48a579950c745de2eddd5076ffd8d98df997ddbb3b987b98a3af97acf0d44fd813b3020041fd275ba262de11ad537bba02810ade3001044da267f19e76296f4e13a34c7e0ffc101513a0937d9be983fd4a38d8fb1998ffa4cd04f3c4e925066d6bb3f073016e709fb2976a212fa13cb9343fc996009cbb080d6a4d027d5b4c2c3a20222da43362b096170cc127d9ac14ab620549b9f421a22106c31b50e3546e01ad4e98dd13ce6c75dc5d55d99ef87b6d7bc932dee42d1343976a7a2909427ead142d8d090d38b39bb91a9e978e16703dfa0451d9c2558d7960c322cb82ffbc376fb66dbe04d27b0fc1e33ad089855addbdcd523391588844fabc2a35f67ebb862dd44a5d78e0711c8abe80af94d400545f48ae3baec5c34a85701724f6ebd308ae6abecce439c3de4d3959d0f5944dfbbd9889e7daa44d26d993284f61b4f40d000a443c735c9c7c5313a87f90c074995e3c7f810efb9d0f24b462c0e3d39c6d5a41fa4d2a9286f1b16bcdf2767f9997b3cabe8c4187bb10abddf5ac9466ddf8e886a214cfd842f9becc6474b746d6f40ea798361f7184942d0e9408a7420cc26e2f3f84f9e11f014b6d0b0794386b3827e05612d68583ddf9d9e0837eaf53fcc438ecf28eb274db0cd81629529d59a025d1c81f21526cd97753f0f351400d339effe989cef4119a5fbe0d68e9990faac5de99d0abb386f8a7f90149cc2d56b91f9dcb23a6e2bfa9072a8147f1211b178badc2cebf110c09b92049c37cd20810adc6ec7c7fa62b97d14dda64bdcc222b2279efcae2d21cbb82011087b0f878d532a03f4df4329ea9e0ddb6955815694b2e0de277eda967bf749dcc75321dc4122a48633fd68bc5afcf8c45c47eb23bad5383239d4faf38425b762f9c5adf01cf3398f188eff8f251428da62c70789505ab95cca2d51c76e5b9cb061e5791391515abf4b39bdf0e0d91b6c41ccc59a56ea4144b188397a4db31a7032c69cb68e0a6e34eb026a1c3812de84846523defd5bf5a11f5f6f9cb46cdc1aa8dd3b791554772c69ec1a5fd07bdb025c690b03470c2d793c93e562b36e226a86c1d9aeb4e2ef82fdd6d6e0008c4cff95f0ebbbdf28d0cadaa1abd071c875909599cf7584e4781a27163da24baa85d014619ff6d8e844dcbbbefff8698569bee444105cb5decfe743a15988740184c69c1df8d491cde1ec342ed3a4bbb2030e92bd12d34d5b1d7e2433f7e0fea72db2cb262f38d6acbf6cc00d02a10e93c14e3b9f8ade1218e57cc02c89ececb4389ab86fa21b98137c5f6dd7955c290db219803485350be34625213bbff6c092ab4e1d720fc81d2fc1d1c20443cb9331a43e0443d6e635c139f4d21b510f8f2c4db70277aed877fc2100574a9614df45f6382b705ae0be8ded58b69ad2375f894cfe67d00eefce1051cfd2ce0a2bbe160efe2899080fa73470f820165eec16f0e229eea67994c56a833381141eda6c39c9d6115e0f94469af7eea7e9d0084a22de9d69b503b231747d6dc1426864ce93f93e06725367c820cf130e9429d1ae0c34368314f446b48b953825ce8de07c5793c195f64fdd208680b4b61cf42631662ba6923909ceae18e35dd132eb9fbe7e4ae3da1a84cb0ba12a7fac74cb7cd2b40c1e63884faabb1593c8df780a5c82f993bf4bb7eef1d54638dfc9fbe9e0ad7ba4c4e839d0f770a199be6d8229b77bd7f497156787bdc4ace0d93ffc12233234d2eeded0c45325c7776a1edf01009b9d7f7967f5b24e5fa47a322cab6302326a282d058233acdf8a0cc1254499ba5ea626f9a247b01bbca00f0b3f42e3c60c673a29b53c444b9c523958820d8c59f353347a876f1b830932cbe1de283ca39b9ed977ba1ce6dbf6fee8d80ebd5e97ea3760356f3bdef540b4800279b373e0b38d135e980e032231dbfbb21bb60a49a0c82eb217bfb807c415db2e18a6c1e46f0e0842e14551ca93d8c4e97a057926b78396387c19f0318d47f1379b04bc92fd3d0640096b65ebff1b6ffc29070ffdea43a47bebf153f242245fcd2c117adad4fad05828bfe22b8543f2028467bd5741188910df6c7d1ea04f782d16b99e5386aa78a7963e08c68aaab45fa9db36b86a2864cfb93a8ebdf6d27377669bf976c074b3eef5b8e4770aa2d6765a00eaf4b341d8f7c7ff1c5b4521af6cdf6e2ef00e35fdd099aa4097aef1cc776e483a7305b767e6c24d6f02b2e7755128acc1932b5e284d1f637d368018eb899f376a171fb508b4427e64a8127951e040cefdd1a070a0503a0915c58fd74f67aa7fa55e6c1064c484dc3348d9f11f72ca808862c8245990795c15b62874176e1f85684fa12b0dbb82551cbb102e62bf2e60d22d732ac10a24a8ee815814608e2cf27d5e734ce0e21a6d8bb8ef29382a028dab22c33047d59943c2c974551ca3e0702ae5b2946e9594ffcc67138c1a2b3c5e16c87b9979c965a6e900da7b50ae6860131a3872557fa572e91d90fdf6fcb50cc70a3b329193506181cb446cc3dc267ddc746f6e02b3562b8417bb9a70aa1080143c5938d2cbd8093a9b2d7489f99460e8b9697371b6a29f53b523429e1c0125aa7b65f436014d7153b96a266d32c2a020e02b919ab19e74e373194f8244d5a06c74dddec841bc134edab10400635c2c18f0487fee1ea275c483a321bffe8ceac232e9bb7699cf3fe8497aa4d735174f5c3bd87e0b95c96088181ce43d5ddc33dcb06576c3a239b490b9c7c8b722183738998e10ff46845167cb779811f303716214908dc4b92a93dc1309ea9e3bf2d55f77e733c7e53addb01cc8121d6d028ffe4e30acd06157bba6539f0209cb5c3970a17404561ef10cdb1a8f9082d9749cfa4def156d7f16f7ec28a44faea2ae50153f2ba306bd2fe928abcefb0193f6663e8cef9c40df02c0ec911bd91ccd2cf5b84b0be979e19360a47d9b4bf9aed887a0267cfa139e8c1b12dd29eb3f6bce12f1367a1c35bbd2f9a2256e0c327827a9ea5f7696be98fffccda5cb9d9fc528758f3444f95664862f3dbd4a43c516bf8f110cceaaa8ad80639408d9725a423c131908e6872303592865ba1f9ae210107b7b23087433b74c5306edf7ee198269b0182348b9ad9bc0eab4539847e6af38fa9a2c4b897d56608644abc8b5eaec32085cfc84770f1d5ef3be20d91b44c4bdcf056345093fbacc771c7f8df20afec743902700254cea152f36ff34058e25ce7eb9e4522930de6a31e0a13e19770489e75092ca6ca6d51a117a9c57e103e439cb0716694ca415ddccbe826e406429645c2fbaf626910fd2a8ff986f850353c237fcb1023609a762a6c6739885151426aae8d9944f42d8c8de00386279dcdea2e8a66c1c5091fff3aa8efb0fd078cfb37d482ed14118a3c6313bf3fb380d33300566c69cbdb2ac9b953dbe706ff67b013a4723dc6bcc3ee4be18c4c798b9bbdd178646b6b3b62b989658444cfb402236a8118a676737cb55ebb505e476eb03f3ec81d36a8d75d0b1edfe735161bcbddcf336562d8e5bd37123f0e18c15e46b592168dc062f8ee40d063d179e097db58396721a1f13198ebda6552cebf49f5fea45497877d18aac208cb5c968d421c6922e8a45f9da052f74b5074cf30cc05893035f7ed8baed706e3484273effc966b7837a767aeb0d4fcaf95dd17c86eb783194ca2058b28ea7de0366aecde96fc4dc1ee51ba94b2ae8bdfa72c3668c0045f815bf23982cc9cf098f1e7138899933c73328ee5fbd499e354af0f55dbcf9a054794bfc0f1561ffa73a02ee50562458250e226c3222a7f1ed8f069f135a89de92114ed5fce47147bda4fafdeeb8aeec99dd9225419a88296e5b8c5a74bd5be77746995f7827d104aa7b5089ff8dd568bac54b6bf178ec0ed9ea708ae2ba074ec907475ea6467495df0541622f2d936e631d9fba6b4de479d937c86b5e1287445cff8b87da75536bc64e894d2ebcc4fba686928d9a6c95e2526373546c9cd4edeaeb6d3519496786c55e352d8f5974a991a2bdee1f1500afd4d3d719f6a6f9890d0d8d1a90acb555e0e21e2936e391efda624c4a5851b83107b0d44bb15c5b72a4dc1715722ecde3aa65a568376f016064eeb253b125c35f67b9ef0ac1a749afec277810fdd2088c76b551966bd9fbcd725762e4be06e2a02bc40535aa4fd7f2faff004fe9082ef82a7d4adb717691cfbbf9a2dd4c2ba322922daa92534759b7f5aef52a94185dcd8bd59ef72ab060f8707f4ef369cded02b57e3903fb200b96823101761d591565263e09a0c0fd5829baf674cca2bba5d6692713e391aa2e6254a14513edbd40da409204ec55c08cdee3812d4112d2ced3d65cb3465c21d22650eabc88a9be44da4d2d19481db5ff8f7ce0066c67f5b69bc8c60f79e8c31ee5b1373b9acb9d1c48e79bfd956d474f309c159aeecc68f94ccb2a70fb6a998cef5208962f64e55e4eeb430542cb78c1301b2b30b6169b243226b879df6dace20458a062c20dbd4009b848f4c2ce28f0f413a59197701809a4c034dac3ae1d1d24de63f875413a430784fda9b96c77390c2bb41c093c835e6daac7dca2af4f315ede3f6094e45c456f28c227359f477468fceb8d99c01ac96958764502517ca8d336a1c218d85ece3eac110829669c4c7604892f675cb90b90a87d52aef2db368a1424312841cc22c23f1e5bf69a5c4ff9a3f851ca3ddfa10c71f0939daea966ba1bfd35405e1c848bf5a9a51e5cd903694e44334282d42e9f2b356fe2cbc977dbd06f39060f85a18f87b202ea26bb8bccda49d42c97341d4f3c63c9b0eb328a416bb96c88b544d17e24757574686ffc0a43a9164583483492d55f013b74ed99897249f7b51c67512922690adb9533e88f05f8e34f0590d1a602e45ab98d33ba7ddd2b47a6b74deea3b680e0b2656a4fc0b3581f054f5dae857b2c0a87430c2fdb7e22020084f67d59b6ccbd0a02d616bdff198c741e333d1b26ec407d9f5b024c6d15b6fa6b0cb3b0edac877918df41f166bd395e4d2c41b72b0ef3d926b2ab8e00930ebee00b0a557d65df90e066337189facc03f2a1965127762fe6cae6f5884168602aac3f382c6eef71ef4f14b99de6466157e5f077fc8b5f9c88ea971ffd94f4d762c52cfa5c543af0dadba8e37ff9a7c5a5adaae2b8deea07d9e28d151776409d71b023220a733ae9ce597431cafa53f807bec1a869128aadda6ebcdbf1bc0cd91dc67d138b782db05c3f58fbb738bbdb5b32d03b8822dca04c4f3fbf10a651f6e5ebcb4876a928fae3337073630a0ebe69000158f2c35fd0b20a3f1ea2cd938f11233a47c746e1a666a4538fa8785133038425c3998cf072167c361323f804a49fbd1eb81118d67ead033014506aa9dd0e58165c5213a3e7ebc21b303b20f1331d6a7b6d1335496fe465ab34c79368d05eb80190dc17008b09fcee64be4806560f668e431ccf00cb71f38da0f706b513d96c9ae8fd8d10aa2a19c514b9ab0e1b4f7ef54610d43f340ad1e5978a503340683729879deb9924cc22b3ad6698d6094328cd21bd523ca142b188afba1ef39ac7deb29d9a60937848c8c762b1a4979bb7735b6f2aaab9a026d53d09635873d0ec3ed5f271fe0ddc2d0d0c601beabf82f387828463cdd5cd33a2b3d25754f30c24729b916453a5ceb84281589e187f82a060e51e23ee16248705fd29808a08f6c814391d05aa2b3be594a1858d6e9cc9416a323a1dc3427750185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af653c279fa7dc586399e8f3e546cc21b0ae66a5e15b40fe74ea53c2c016967c2fd841a198c06d02bc7c370954dc4549b248868146a78f187f70f3a29b81cf576c56523d25499763cdc65fae78475caad3b1f83933f75b85635b012a149c44bc4e49c0ba95a40308d21a778440ff0531ea055452582e9d97ac93771d4da12bfcde17de799ff494db7590cda304af72cb4825d633fb77e8bda26d72ea622a4678906ff9497df7b3152686c1fbd7e204aa46b96fcca0e27f452a7052b5fcd0f611581516ae578c9720028b60b9450a2fe985ef61d6947c23bf0e1d35876ab90c0f0ea076565ceb301324b7244da9689f3f42f724cee259dab217a1b1e9b21959ea18c967dc47dd321f43502d81954681902bf622951d953066a94acdb93174fe2717b0f73b2bed998fa57b3ecbf8a3b0b77fd39c74bac8abc5a5410db8d155add605220d71cc05dcf47b91db1bc14573054efc86d121bf67a8270b3f63efb048d5c099bc7165393a519833ab9c948e6f4063acc5ac0d1e72a61607484a75c0e231075f35a1947dae4e569c0ae17f4a649a31f1771edcd8140576e8e9f4e605ed2a7bcdadf507c705e84a313ff27e606b755c7a764cf2ac25b0f536e95bd3386384f3c47193474e1da4cfdf83d9f5c5e857a0cbd834ab726a7271dc3eef261d9c870e6475113932b4ebc2a3f83b46dc3ef14082b42058a3e3e52d8332070e628389d838226d6689d9f339845230c79e86868d4210a3ae3f4133563011a6446a961bd4f60dcec7678900e2c05568a358a7560975b3e2d85cd98bd787953f76742b1d87fb5b230a67b4c05dc0f74ac771f2e2e17d9ec5235c9034ee45ae511231c625fa9d9c14c45ff4264dad3f9d852ec4902f16246917e66d43932e2d5e0f3445a06f9f5c358d29ef481f065805d17e0b88935f857f0a7995536a67fbb64ec16b8613477c2417f2b6643b113085eb048cfdaa1515cb35ede9c422924ceb163b4545dcf8ce2deb71eff18ca1be8d1be05042d840c549f294f8bf628d4d45704c66ae7929fc50d76e034d647114a190c7a5ff21d9c0d2aa7ede9533cbfe6c5c692308c2f3a00b254a11b5146d40e76f0dd229a5ce80c612ee144f866cc92434ab048b9a5ee1fb4a72ecc89acc5ef44adc2990f009cdd1f999a299cf10d571ce4ef2d3f2a76c59cac1fb57f38b050e9e0fba533f12b92d43cd07f44ac2e4deb882210f5d51229e08938c0fa092429bbf1d44a0820ad5eb6c44aacba8620ec438a5724c8feff9f644ced399495263a388b59519be73fad729605d03beb0e8dd7c8f2fcbd5c68eed024f6c8031473bd3341c0f913e6a9944aeb2f2ee29c5e52b648974c6db970ec7e976ac1d0a0c8bb44e3b6f2e2d4def489a2b64809692fbd188904102fa8358e05ca0318d5426a9b1d851350ee95c08c46d5b16418bc2424918007c85d4f97a287335f913c0b051fac2b13967071413d3658a3e79765361f1576b939c562388ca84292e8b4c130ae86e180196061954bb5de21bc922c003fbe1a51d3d498e4165b9227f3957b786580559ee5a56b21d00c6c72bf1fbe735cc447ad8c3ffed64b1777303e00bc5fd6c6f4e0104a9124b45dcf7183a49ba51362acd7ae50dac70e84ed3e4fa2f9f326c71cf9399d3ab5c35284b0621dc43f2af680a27449ebb02fe859a71e4d6fe0ffc8dab8bccffbdbe20d27c0042645637d6b842fbe264bf12b2985de19a26906062eb571d4f319b4fc1ba92a56c49296f4938259667e82d537b598a0fe69408dd7a72025f4818cb6975fa73625f8541138e61d0928e23ef3ff6ac65751e699f0b117c6331cfb48c104bd51211bc2041092c1646190c0746ee6a12b38acc75f316815bb2966e4fe5025332bc39e7ae67b21bb16a940a3e9887800ba3c5fcb29a2f9002db3714f130ab97ef2c77d2b4ef90b930e60ba97da0c521ccd86cc077c13466e6654a5ce8e832d354a420f7e3f7cf98df2b95ee651854b3d3f3415eba96ebbe92795c75bd76cfac523856ad7df11e500bc80e757b1565cc571c26e8f3f2be9be80502be215d2589bee9e0d97e33da61a948c26dfea3d83ff8550e8446c4843379909b48fedd7937339245ca918519a69b81660ff569135f2c4be9a70e8b1597d0232602d42da5ab5d7c4a3cdb26b3886c119dfb406924f5bc890459fb024f3056659cf41a9eb7b62d106c87bc9e719a42542afe8861a1fb072608f8581d83847a9cb93ee709e7a6ff5c4375ee29cfa8c658ffa8175d61f42e9c5c1fd344e75d693c960f73cde777d3b3544f05262250822733127b3ba561f5388abdb753a29943176ce3218745fee86b4068bcfc772f61e30f6e90b52ccf61ff8b64a97a9dd00d9a36c50e79e3df0eba2f919c2bdcb3bf1952c70b483abaf5c0047add8312dbdd7d8710dfc6535b9c7cce5a80e09a31369dbcfbab38c23a56f0be1bd126284910175b556757323f99e85fcea389a0280bb197316ce829c1654b268a48065a7933eeee4a5ef6bfa9b0d7c633e759f11c4f4cc416061bb7ae8cac8f73fd5ce006aad131a878880e93432d0e5b1e970403867905f4b74917feb3d2c0fc07162705eda812f5c670f03ae9154adb2d1d8a0e1e241dbe6402f5536fd8ece6ee3cd5158eb54f4cda918d10064a2d71957f906d08f326dabb8da4ebbba2f3c73dadbc2a551671e9e904d88b38f96b2250d814f05b6f5413a97887052bb5a052ce9faefcb2ebb9ba8da3ca66f257c05c6fced1281f1d0ce5a2880dc819b7c0aeaa637dc5274109ea486dc3ee9acad9fd0b165cd1e45230581a14786cbeb2fcb74802eefe2643c4e41282bb10c73d6c2cad55850c0ba184a5210b6639803e44b1032040feb5e3857863525192c6bd0c108e3ad1f70d8be8bd480c85eddcc1b20cfb42251c357d1731876308072ab7d3a6225c697676f5f2300166d8b8301c2c2ceefa5eef1453019f3d7bc975c53734f89bd80d873d2da0112c6bf1f9483a81a15e37064c9f4fe91314c969d258484b03d4659e81d6e07221d52bd25019e423245a46aa9ba378ee33289b115fccb198c6e0fe38adc263c3521e8a682717e01c01ff5e456bc09d4a42b6943d270787cbc7fd1d678e818bc50421d57ccaeb8d3cbf2bb6c7c5b67aa84768863b9135b8141d02637236af846197bb30fed70e297af8926a594b16c8197e9e8ab4cc7205095e35386455dec667a73e021cc7e9017959f8a07f6c08f0d9da7c510abb652ed2e3850f5a6c7c621cfc50caf8248ae27f683c45cf9cabd52f61d6f314a2e6dd29c39366f30566f2811becd0cf986c1eca3ac3cd5e622b30b10fdbd514b0509552d2b86960aae64fcbb2354a15da593524f2fe86f8d58c42eda58bd84b8363bd43940cae73ea3308bff199d52f3b2a5e4e4e5dafc987ee5c6a32a7eb15eaca2cb0dfc9eb7eb34ebafb5e29bba0e69f84d5735019ce09f84a2d761d64f131d6e463b6b2fe456e1c5a3f38dd4e7f3ea6ce1efb1504984596c0448a27d45c0806d95796d9570bd13e1b4a01f698320ee606fb79510592372732bf3882733325a59e669940237ea4a73d52db3769d56a230c82f860dbead029880a627b68ef39c556524fa2663d20c1d0eeb58dada50dd6b085187ba3ef3ace2394ca18652c6ce0a2f8a533acc119e3f33f52b01cfc6687c169efab4394978da3164eb000daa6790883102669ce3b7c620347b0426ac04176a14385b28b2d1661e7847a5a560a52b0b187607f7da81a8e728f6396c0fab9c8859738138058078af438d492ad3082725f02674726ef29eb61109cc459927bd356beaab40fd88484ccd0d5d0bab1dafc36301d650ef24e031bdc840f15524c66041004bfda413795749744e9960e4bb8203492c6de5ed6693399cf82ad06096f086662477796403679813c0d84c7b9242288f2f7747de21f30423fd9b46ee116b8b7fed978ec76fcd76e94155d020b58089e6c03639d1c69e1240ea1e1763c576ad437c178b5b2207d0a2907108e755e385813f0efcd016c79ebbceee88ae4ddb7c4ede77d372b5270e6d56af372d0667301fcf545ece8a045f664ba52e39bb6e8dfba3b21dae62f92a76ddff1c4fcb486b034814c2a4c8756edf6334a2b57095f6f2d28a5537cc5d9f44a6a189270d7dbaff3fdcb06591a20e4d6353c6cae416812fdd49790c9892f4da43bd1aed15dc8859cb142347c2c1545325d90f7afd0cbd5fa66a3adde14077ee54c67c5692119a0c49256a32745d40a7b826b96b57331c55bdd11575c6dd84c0aaa6428898e4d500f9f3b4a9eacf13fd84fdf3d958b0e0e29a7ebe1a0fa686896fa3d0068c922d46124b0e9a1c0e9044c3bef549b1cc402ad710d23bcc1cf25e47c58c7750648589ca0942b8e95a21bbe610a5688bfa4a4876118942902c3dc042a7b0f0d4231a77ded75f23de98f290d6e59f06d757e6651c146d7673c5eafd173af61e8c8473695a7018a73f52317295e3aa07f10b44d53e6628f46c2bf8e3cf19c19b5732c7f950fa9e8716b5333270a89ffc8d949253773a78981f30d3283a8ec7bf2a4a83bca934e8d8f68238081a9a973b9730fbf1381dead4c9684a09683e203db397cdaed9466b58b43c77c47b1f909ce1f00708d6d67b75034f35acf38d67b8c7d52e19f8ba55dde545808263b042139e5c311e7b5c7939f23d93e487aeb131a3c49106e65083b1e697a14354fb4287d4a011696d156d3e81704eeb015329087d73937abdebf5ced7e96f88d0f9dedb629ab1e47ce921de63c7d18c5278fe5bb2d5f66c16400f7f1cc13794541c19c2390e711ef7a30a3f82f9078b2a653f996d57adec6b681b58c294b9a1079fd97af2b8f623228940694df9e132c3d7633ef84252704ab6ca733db30f204290f518a51e2fc22bafe2095bc180ffdcbbecad1eb31ddef427eb60c1aafa74fa6eb3ebfd17698232982f9bc8e71f20350c5ee34adc1cf1480e17bc9500c1a554da1befa284319abbf5ae2020a5042f09c0085da180bcc5fac846e9fc8579547485d5e086ce3a178561ebfe91c0f04804529b7581ddc7ef532427a08e09d496e421a8dd33ac0fa7ae683d44d893d5e5e00f7acd455d6a0536f9eeff04af9299fe2afadb0c8b5240a33343d92a93000036df714dfe4519f6e3da843002bea306cf368e1ecebff141f1df1f57a1ca66799d7c8207c9cc099730a751693976426094a42a0702e6d376b46a23f0f69445f0eb6a068fc701d556155c5973dab986ab0d76c6fbe303fc36d1705c9e12f2f9d40f7de14a47b80245c28fdb038d36686b2d5de4ef9188092da4a44c32c4d5aa60e11f05bb7adb9695ac7473461fdd2d7b868c0004394ffaf77d11d92b39de4e95134662a14ffed1791444e121f967769539c20a90902220bbab434de18a62818821fe0b5af63fa9bf57eea65ec5b3275d32708f83d864d52b9ba0b6156c631ab9de417719f4980e36b641bcfcff80037d21564be6b2abde9acae7dbff47cec6235c132d739d7036608477925fd89528d472d20786e31f90fd3129f95f95ddf9a4ea1e4904bdb06e5365e0a94f4874e330b64c805e0e117ab1872c0975fd76e52a9031f6235c17b5205292d708ba6eb9608fcc5c4debe7b3bd33c901d832a5cddc0beac621b84162a52a2fc5d8d957b917059aa98c65e6b151c51d81b89d76effdf63c1790524a829cff03643e5e28c59cc7df3f81e2cdb380d15d173617f853687b320e1698b40881b59b21b80edde4a6e968cae5f8a64092ce60180a2617492b0b9bf33eb382b35e11b37ec77bc07a0ad94a9f06d8fd6524d42ecc12ac795b0cf4372c7215842d16abb02db72d9af4b39091c1a809652b907fa1e55f4a08ea09c05610d12ab3de84bc0b1f7227f7801f20c5ee590336efda36f163852ecca30c8d48ea9df6add8c5c0c9d5f1ebc875089d87b6c9b115b0c35590e860752d519ebe240e37da3e63a1d55a1c3929d549b1953c507fb5aa67f5e85e2c13c784310fa2010b2c653658ff02ac76fedfb0809ed38990cc80de7f2d63f936e5e918d72afbcff60b91cc9ef39837830a4fbdd8d131e4c0622897972646797c81db6f2dd691ccba9477f1c14e53beb272fef629084bdeb1081db4983ed8a66e523663ad8c95d44df3457c276d092e5a9e992b47e757c29dec2bf93ef15be0b2cddf7499072cbd9b090c62f5ea14ca31d35a4ecb821a8116c00faca478c7f71fccb9071ac95fc4c91ab73f971141356af95120a2156e97485c30e7d65295a98ef5e483a7659431f48a79b46c8734aaa21946cdc8156db3075ebf771a1c8baf43049dbf11f6580be322cdd36faf25c48a6f3675085c8a2171e2ee87515df1f2db76a39454d32848c216893bd757265434f0fb9c481eba5036463aee4357db4917add52af4e7fd381d57f294f429d14e149de96f72b32b4e92d8eb505ccf27a8a6ba072ab249d62707589c91d5816e288b5645633c7fde9903d0f3b6b324c48dad81209644bff44b3cea2f82d88c9cf9ad1e8901515cb6d1a1d438a445dabf3476c49ea4e2c6eb8891dfa201cb18054c54d64c6af574cd79a6f2a89bb98cf6d3e800afe3bcac9fc66beadb354582f5dee4aa5417f85d1ea990595777ad18216c1499744fd49bed75fb597b1dee31f4626462d7781c0d3997dc7633db537ca8ae32ce1b6258de84984f94e0302d224efb0891692b6a2c31b4b20b87829f2d2cbab19fe5b082f387080ac42cecf358f3180af2fa0aa457387b631116b4604db5f5513b4d071cef6e55f5c12f40cef40e3c83dd48eaff8ca1227e4b233274e10a074e3afe96a778d9d97e92b4b0e872236c4cbaac2f56bdfda092cf7b48ef0a3e3143dddf1dc0ee20dd3cf39978c1edbaf6d953509bde1d8c58a231efaee4461a47bdcbc3a80506c3d8b90a2602b2a177af7b930b6fbde6e1f4acf261c5582a518b1cd532e437d28289e1837cc9ae272746cb1d94ea9240ad3d690ad3f2ee1167373ab4d3bc7708a0fb7fa9709b143a411d5f0335a190414e5ba325b6c1b1a5f9ad0f787e7a2024b3210b48438bb92c3653a9d026102454e7e682bc140fc8993699337b0b29e7df73019b533a4a66b802137d2bb0d30fc7b37b549c378f8da3add1248689e41ccd923155caa77d78a477c5cc44c81c6424593baaeebd7b552a406407d10c79826ae47a93c50ea5774f30c96a0139b2077762a2fb4a27f2f95398da4e9856fc0a6a6b9f2073f8b8497da3e65b852b2b1eb8aff2b64ccf8e6ea4c864747a2cb68c3e66d7f983338ea38f1dbeb09c128ce285c49891876149f4b0ea63f23b285d723d61c2fb254aa4c2ab8b12b6f82001003de6c80529ca062c34bedca24cfea6999443171c33ecfd14216f99dc43cdd5e0cc88ce58f08b2ceef10b4fe38a59239ddc760b016746e265dcea590fd9856aed3883a868074244adb3dae0cf9d79e4b44980e741126f5c33437179c8e2dfdb5fe1bc50257948863d0600a67a1a1ab930441772da4fcb04af2c0d9b3cd6eb1022256d3123560272170f0f87b36d8174f05bdcb964fecb6056fe3df79d1b9d1fab357f2a51ee1a3e6b461e2ea25d67f13d4dd8ed5b682ea2b593cc726eb6a72c1bc33a46cdad1509e4e8910c47c1e95b56e936600235e452624856f15ed0ec46e93a4c1c50de2b5b030ff208903ec3b576a76753b81b381e148d1c5f4e5a6b7c306ecd0d296f4909e097510d0dcd4da0d350194d81d9a33681bb69580372e2291fe6744cfe2369b855c595f7cbbe18c56de06d008dd38a645bef036ffc24c8b2451251d87b221b9031f5520cfa80a6f50088785ecf6b397cd23920475ec08f4d98dbd7ac31ff3fe51ca11b7ed015d2b175b323f7bce35e8e01680b2b6b5d42ab23472aba229fe106f6debc9cf248deacf630f5d7825c1c3379804aed6036812b368ac0d1ea5c935b10bf32776227841590e5043d2936e5fffccd4655284bfabc9152062ca2cadf2c1aae4b55a9620a6aa21552452ca76e40a1119097ecdee3806e8aabc48eb765c1b3cfd27b376c870d3e8bcc7e3d41e759b35a995d52e87e2ab7737c0b0c9849bcf585f87789e393fc6db15ae05a11665d40785d875f854287bb5d31fe11a801ead0e8ff2f1d1002092c361ba86c31d4b2523e354c87e4d8d452679f5bcea791928ad25f549139303e2b080b2c8fdc36b6d3635b641d23fc0650d00795091fc64f83c9aba4de462d1a92e7291bf7b0b7aef39cb71f51348c6e4f5e3dbcaa93b041c3e5d2175a2d2bb8769ec90c36027ef615c1eb5f40d76a3224e3cb4d9bac1166b8a6028c1b9e28ffa60bdac8c708bc7f1a8f2ca06958e96c5bd45a6b4a7009774d1ff37f7eea958c72b5fea6d7ebd4560ff172df25203243eeb9f3c33405a115f62abf6268ea5345645e9ffaa87362b660794e7dda971c2a128b0f956faf55ceef5d875f6586aae00035c53ac8be0b8df8a3585a525d0482bfaedc22bf3892a36eec61ddbe9e8e59f52408a56620396e754d6c468a06a9c20602434b91dba7d4061d15006071c666b09509129328df30eecdd4193eab874bbc168c79259bfd1949cea7c6b2d19acd68a4e192feb095e777f308de282541bfe30795a4c3d60ed79f59194399bde233a927f5ded96c2148210472a04016bd426576efa6165442554c8f645f972f2a242781bba54a7aefcb380513a4fc3a5e921be8ffb9c02b39aaaf8a845770f98cb2aa9ff667172d474ecff0d8fa37a21752db4a5840a5dc5898398d078508ff7dae2f004abf8d371a6c3ecd7754a2fce8d5ea9fa60bd2cbb3c80e44affcf1712cb82c75e24a802fee67e2281d8805f13a49ee3e826702624a6095bfa5d68f25a765d410e416891264636a03a140084282135ea9094283217e1ebd9ef6cc20e818eb7d86e6d62e29dd47a36a4816cb14e58a730afcb0a05469c231697db0420b97c299681d3d3e0764a2145dc79b829dac1c965424d1601d449a1eea5df8174159f8c7698d7ed7ae04753d1899579405566034f92439c9c8b6ec72b37721961ab6acca0d112dd268ae2503a2d70b6fe79b2148b85a3e2692aaae89166b63fd2b525f1c7bff67f79d23055e88daf1d2fe8b66b78848fc434128bc11847abf94c10c934ef56e30b0f2f1f22f8147e824bd3440d5ada1ad7de2991e37e1773a316e93a619b5e07f513648b3d617a93125d4db3f40c535baa23429aad21a309f0383f5e0e12f31d023296cc1a8519a93ee7b6a95558b5725a4d0ed3eecda3eda7554e841619b6be4879f94f383ea4c2e23526e4550653d8816df8c5a3a44d15e9515b2a5e3251b83c7d9116379c1079db364c0d6236901f6956c9c8d038d8e003c88379915f24584ce07a57dd3cd25d2a46cd2afde19b17b577459e079c58c3287050b898d9cc437b9ed098a551f947cf4383d2a645935459b39de2a7f8c8064f30e7da4e1810e7d18c9dbb1e39546bb16198ff179d11b15d97eddd1047e72e29791dc59d873f3c62694564d5918d1a496360d18025e511860a4aacf3bd15e5d747c93b2c8d7043545a53469cba17f78702fc495a1448f728fab8fe4ee8c6b53b31d3a419d053c8659dbec6e4de7d9075063f6273a1e630b7d4053ac7a3958265c3a9c9d3bc16280a9706cfa5808cfd8b078bc6f943a56a8568b840463a1ca14ecb97efff51327305b602665eae5e3a82b181e5fbb9365b60e1789fd2908552c68877baec9c674eefd92d9ce3ecd7c175d47d639e61253b2da2d3467adb344318ad9b26aae998a32465ed7016252289aa3ca5b3e9cf7e5a34264b940a2082b2aecd9d07ba453ea9781bfbfdef442f719d69f72d7f768f3e3938e01e7a5389c6f90a4d49d8c75dbe7010a0f777d22a518335da0bd038a52014f1d6d875b9052e761246568b72f89ad84ac8187747d632d4936c83ed577d0746552ee416ed5f4886bccb5014bd4605809afb413b836376ec09dc85fa71e70faa9d1db4e3848be0da4efa85f1155f0e5d567d749b010c254f73680ba5fb2e649282b56efaf5a32964aa822dd5abf46d40bfeb6ceae1fa993b8a4fba35bf92b8c2bfca5c83421de4a6a2a875d8c77d392148a0d35d2ff4226f3854cdcf1879a54f141ce14a01cd252aa7e4795873fe96353447e6f2b8e7bdf859d868d8181649517e319acf29277861fcfb8279cb2176640c57d1eb9980d91a758e4647c436293ac8a333d66dd75e63be90cb4f0d65bb6a93a4193f33e781078b6c4e5253f332292938deaa9f8b2dfd1b947efa6c68e16531808219ac5abffd8d4344aeba2a3a1464638975f3b28059ae31eb1ed7968712d85d1ec64c130915cbd2d76ef9c399f343cc40b5c60694b637706d4d85dfb8bfbfb5cc6386d639951faaf78a3515150b701ef3591cd8a4678c50e93623b3caa4fbeb1ff11c8087a5aa75937d8b15bf6f6e4355b88315c2c5afcc798bf25834fc3e6852795dd4c428c53090a7961d35f6ffda1dc527fff844959ff4ae94c1dbc90358047d35182bab00dea21128307dcd8eeda8a249b514cc7df0fa0072c21551b345ec87652af90f0d376ef23656813004ef01bd232072bde1a7fab27f50c0ff4f9faeecbaaa195f205cdd7dcebeb5b28ffd4acc35bb35c9f48ad94aed17face05e77267ba7a69ee7d58db30e4bac8d0548e6fd90153f8268f5612491b09265d1fd7121b5fba0f660463a6708230d87490cffbc7e8e3a9cb6940e91d536f692e175c488f2012a2063b84279a40107fe38113f7527a03b3149424a3bcacb09161cb2258ac2dfd20cb9d7773f07a79f3c0ac8824000929310eab5768b94774ffba4b65e8380293658f61aac607f30cea780cc2d2d3fee3422369ced44eccd0282053f04928f6a346d93c7fc54fe48694a7882a0cef9d3cad549a0b7f4d64edba41058bf3a2619d3be29786f31beb896c97d95cc98cb8fa63468bd7676a6deed2ad6d5322c4263129d06e039e8a78cc046a4b21e8667d3650110405d341841f849e0160176279c62e3a3fdf7fbadc6e1a7db848aadd3b37684ab4ec13733ad26b6b336c34f4f59f0db15bf324938abf288751fc88047867d3168d335e1a8cd83ed8229f77c8885ec4994c187dbe80516b5316ab14ea1be302e73f5c8d3a16de237";
    }
}

contract BirthVector3Part0 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea954426c3f4a1623dd933addcbbdee2f2524b37201756f90d57f9415a34496d8100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c003bc3230af13299724348936e9b919b8982db9e35467a4baf29c309a1a506d39efb1828b8682baaae177becdd1f3d1c7a23405533b54efde6b5bafa63182ee3e260031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea3a760d1748274954716464b58ac2958d034f0dfc208f7c49bd836d222391b0322c3707c3488283d6605c2053e08fca7feb7be8a2e72f8679fc2e6ae4c4e75152d9e3ef1b4d995c2f8ca251055482b5f4e6a675c3a98fe426b8d52fbe27de6b1ecf4c1d1afd11715ac7d26cf481fef47008fee7e372b72ea32802969830c8ea74b325dd77094c97653d6cea5d2a61f79b3374969187a1f801f310e467f7b41eed04d1dc6a688682744d1d8d8b05efcc1eb1af965697abbe00ee6391ad487e5b85b2f17d6f161f4d208f746a9f9126932f23eba01cc26960b253694218cf873311cf04e455e9fa20451efa7a0dfe269f39a163424314760bb053ee194eb045bbe1fde5b4fc7badd79d0421b4f3f3aa07703cdf14ec6c9266b6c65e0992375f82ea78dc5f861a4abd803ac0fda852bbe4343b2dec6dd649fb6b46f06a636d7162d60e30fd4cb7f4145de4226d91d15d1b95f07fa529b4df46a589d4ccd19bc8cce6c517fa37a718aa00d43827ee16047536d2cd63f13977f7fdffba03ae4bedf79dc5c4e2c33ca6ef2f2a52b8ab8c45a008b11a3bf10d755dd1fabee4cda7875514f51f1237aabf71a10f4392a56dd23261e37cbc754f9a70a5a077a187e1a9a75e8941e00b8219f76b83d8f15cf46a1903697c9875caaf5b153051de509b65f32ed14ac1f644cf381f3acff5b9f947a5f02b6853efc99e7dc37391782b403f0b27e23bee0bff76842a95d2dab3f2f8d326fb1e0db4ea5f791b3e589bed0cb4f6ecec2f6ac41664966d6d8e7bc4a27bd6c98672581f7105afb56b6ad63f7f41f10bd770120c432496ebc1e3cd28c71963590b52a3c6aef107efdfd257135967b858f7c4b4e5f529958974fd2ff1bfbfd2b5e596b3b695b4644e6c33b1324065914ecdec6c559667f4f3d8e19aa0dccc21e915ec43de3191fc6928be6aaab63747e668d891c47f2c7394d15801238bdf6953d79e726d00b5ddc388c07ccf11bfd3720239fd67a81b11682f7b1794e32b552181066f5831480edc79391054171c7c4411312227b6aa0a33503d66c84b1748225a16707bb456dd30470ea38a48e786fc9b29cd95e30a2f2d126f5ae0605211aeb7427fd65fcac3c3c348d84e3f8900df3c4599f73ba52bbb8a8b94630f27e77a4e95bc0e3ea4a4586b87e6c7b03e082530e8669f843c8d43a33d3d6054b1b7329a09eef7f87346cdef470877639209eb7c61ef2d253d05dd70fd1f73a1f5c0dc38775179fc5726cd832dea690f36ab581896c1a111d6eec1ac655193f24b464e62fa94d8f31726f739b05b6d39d06446befda410a82f72645581084f64e98e70ec320ec9609ed439f52f3566393d51c6da30ecdbeb8a66b110499c51bc38bca43d8cfd0dbfbf04bfadfadbc31079da224a9f7c259f73a378da97247d5e49827d6f0894656aff68de4c4f22fdbcbe41dc9e425d843d324ab5c6dd594ad1d439f04259afbdef10735438f2d5590e8acbafa62f8e7cc5349265708f1d2f56accec685097997a1e2d1569e49902d87ff41a4c85d42f89ad7990b7ed83de54aabdfc0b93012f1f667bd90eeb2669a8301de86f2d81379e598836359eca3cfac1ffd74b12d5bc1595afb5b2803fa398cd19c35dc369d39b743badc066cf67551f06fd16d722b52b9e0d7d9ae560e2ef093c8142bed4fc8533cafd9c10e15a713fe1032232081517dc4aab4b66d129992fd5a580d7ea333575f1ca4258d5c2631661b38992c49588a8b746dbc669f563b9bc5518e1ac7889a91d47a50420b5e2697a6feed6f76a3dd132f563bedc38025617dae566de9c7bc080e8f49c42f442367f25d1c3d00dfe1ec0442aab42c68c2d8f6e782b65d88384e7f72421d4b22b40a26fe53346e9f4af35c72d8f4fc20de6e82b0c2a6dc6f778f8dbb5c50cf68d4fdab77014d13fab67e29e9f5bb3753bf7d8dd252e839889515fe27f09e019c55ff68327fc83d9d5fb1d661f78ab7c389195a63f63e7d444ce56b0829c290ae99c1b6d7411cfe04536833285f139f869bc14c3463a7ae0b3bfcc0a0ecd56abf4c64621120bec051d97a53242df21fcbc3951406f954915617a0777b40befb1d20cb1c8b172e75515c6b0ba911def9f9bdaa1bc9513b0d18d535819414f633f2da5106910b2c24d86f2bfe1daf6f09dfe23a1beeb2c5499c9095b90650e6652a1ca9b51311c621c477e246dc0b974041674eb5b6b367ebfc8587ae1a5b77c67b1ef54b6b9e207e140cf162e2336678fd56e9dee01d1bc68cb25b90791bbe1ef3a7b90a6d0fd243c1403fcf235294ba938161d33c68ce8bc78f444fdd832820af5d7e3608c6744f5287f4b5c885013b1268481d2418d71c25890bec7a8b69f127fbb8dc05e0bd7e581c4961cacc6d058e24e282ff39166160742c822674c46f8fbfbade426a6c03938df39d3a365787ce380f63b9ba98c02fc3e6ba92a4874099c32e47ef740bf5aa557e20a3aa75fde4701107f492fb3396e8fadaff7071673cd648d35c74bb9d4e2ec4d70b8ed44db99d367911524dfbb1464d134529dfa7fd06abfae72004c695b65aabd942e294cc22b1abf376cd5d7084818572c9c3a1af4bf6c7f4d23121a3a4a036601d2651ca33b1efde74dc9230c89fd55a4bf2b32b4e5117d53a54d2afb765478f9a380cdf1c4600462c0f436d4d0d67797644452cfa3953e15f300f49378e96523687da33713d1903484da5df89c5f2355b92c3f526568e91c1946065d48dc5cc2357f8e5a716fdd2496fd44538accc0c61df74057fd64464698c5625411b98b5d64a5b409457cc5a91e4bf1821520ec309e3e2891445ae5297a1fa7c2a45d87fa41158883a57065b6f329734ea05bdadc8b2b15647be63c3b04d0deefdbf1770c41cc9467ab205ffc42a7bdd0daf14f4d427ffb783dcdaa914f40bc2862d0912211b4d76dd091571d9ffebc51375e105702f8d71cdd702829b386efcbb440ff849c1efeb8b2ac4006ca18f4f1b4973b9e1e2113ffcb8df354257120b38b7b72580456af004162f1fb9af7d82fd7001ea3a104e1a0fcb99941bd2fedddd7e40b1e623d2ccce512728213977b9af34fe9586b2f082efbc93dfe1b6c6dfcb7fe1731c69e22cf242f5f5f4c762ea46ae9fa10bd2a790167cc3f3b8e0a24641c07e0ded771db46e5d8c563bf26886fcddc5395bfd5cbc082faa659ef9c6f2c5b46d0f41ae648599f12d3bf78bb19568290aa1eadf96da53cc3a838f11ffd7cea015dcd5950ff39d1594933aa9f4abbf246e82d45f2209be6d584181217345c54e529dadd829477e37592b76105579ed74d4371c50790d0a6d6f65d6edd974b94feee0387f5a440de781a08d4f86ca5220861bb8f03ebf44b526fc240e056bcd6a6387436d72aa0f84ca17c41bbc8daa0b23bc91ca0cbbc7584008d20d28b285b1c0c59fead0dd5231e80ea13d630dfa25eeb9899f6f56afb4e62049f15d6a8da652daf0dd156e595e64b35a893ad9d603ae8a776511c80308206cbff26ce9b6621e92c029aa95669f3e2b78142954d9409ea94c8fffd2c29ad29f86ae22b41bd1911771c07a55a2600c926ce5bf6886a38a18075083a093755173a67cc48154c9464021179ee94ef737e2599fe086cba41a3e1636c4092b3d2ef13d42afc1ebb8f834862154df8cd3858a9235481f7c08d868d587df340d648dd1d6821ec7e69e7796a18fbf418470db46ef1a9b9746067c831207b6a420af9536ad90abf58c5de7e82617c6e71a5c0e0ac0512e378bbbc0ffde30944ae0628b3cacb5d0e3fa8db18cb236d43a08a293e0bf32ca9c6438d057b55f4f13f753c369e3c53b463fb9c54d52f5f162e46f481bdb13f5664189396f516c696117486c61b722055313c63a01c011038822dcb7913d6b20819bc77c6cda7bde44b221ba8eb05daa0b122d2c8549632f909f97e5d17894c501efe09a1fd11daf5ce0c1e710bc8c3cd477df4d5c92446a43d532f6d5a238e3c99deb59b5075bde0518f51bbccea505b1c08ddd5fc63379c8c96192dfdbbf7376e83372f3a87a5ced5f6f0f3c1116aadcece593d030e091882897c42122fce5dcadaccf01d6596614704f58a3f341b9fea30476a0ce0b26f743355f3518653fe15bcc1a8330dfda2683e3c96855ae5fcb5a39cc0ea64bdf6fd22d15ac459f9549e2699cae819bd7a963545ad071825c50ee631c20441e38f5f5da9e8c92f59ebcf7259b587a2cd92494cd1efb50e884ec81a9c9c33bc8523a7939678fae3b04d405b63ebfa516348e0223079695ab31a244b65c68e1d7c575d92553189a1c595500cfa2938531c8c1a3bf2c49ddaf98fca65e7316a985a978776b808e862b180a91b1d0c7c50e9a459f8a0a50f7417e897fe47e192a5cbf4f4c2459c597f4a81eb08b8934836009c51fe3f4bf67c9e9f15ad9abf170326b8c7002036d5e2ba69fd8f088bb377d5d2138d2325d9f5504dd342258cac45de00ae0955f470d8d33435de5968d5d8aa5f084d563d4294094feb8a92c269a5d7c4fadc267f59d12d626f317d8ef0b3522f70dc97f2e3c54b9562d0056359a2af7ab57ec7ffe2ebde96895e80312f085ef2832ef4896ca87aedbdc62eb1469bd06c46262b991096af9c8282c8d2700d118bdd6634814bfebebbddc78fe05db5801149c4b99e34ad7763d2ea2c4faa92c36167bd5296d83ebf5c7fa6f89a401bc0648dfa7c8d213e84844b4752112d648d2e3de179c422aed978cfdb774ba10cde156866da2d6d3c1dcb70d4d940a15f71b3009560228ae7967513047970412cf79e53a2c25abcbf467799b962581f373d5327703f97ce3540e69e165d717403e6bc27c506ba552a83c6f0f23b7b6600fd866a85894611025fe1ca5487a4dbdbdbeb5b14becab99a57dd5d3be17681e3be400ab0ec21bf2b58e55e92994fa91cea397543ed864ef3d68bf3da5dfce3f0ed3619f91fb112977ad153d1d6afd5e43ec59223734514e6b92534c17b57b1e6899edfd852df0db4c22d2397bf9ab6ba6ebcc6c61d5a2bfdd2480bab205704a6bd684cb4dce06195f96b1c47d8435400636931fe01fab7c6da42758dc3b40b957644385d952264bbf0c636148ddd59ea2db03094758652107e1a58db20c7a0c6577dc2867e3026b9cc5949700ca6adf2feb89e2ec5dd301ad595bcab304a863dd074d626f45928c1bf64e761c1ca62e5435dcb9fe6c44b9ada612e00e4196590e11544940db049f2472d355c7886f439a1a9ca2909e22773a0a50218161c886e18f128833f023a610832f1e954271826322183eb4311744a3fcc6c9bbfe02c190a672a89fb2e4cc961c455bede645abe527d22d4ba2ffff2f557ad225d24e7a3e216acd2208238329b9613b62859dbb433ad7f778fbed3b391284364027d65469437660fd5f0c2ebeb05dc75da58ab3ee44ee7bded679dcc5963382c8adf28351abcdf19755839f23b08dd1496edb1e5d19b6f9f35d138d24a857739935970fac237c71a3134a560cb488577693a968a8f8d353d82367b4227140ecfcdbaaf5f1bd79799829f78e3dba5d8ff89c42454993ed3346ee657ac118cc9b1ab1b9d209ee0dcb9c0645c647ccf3bdd39ecfbeede8b220393a48c75c1652cba1b95a732b911964715cb52544ee1f6a9f61dd7283da5162c1a0f0eec8a5b6707d6141568a3ff0702eb8071bc78665be1093536e7d686e1fc7cd2bf98a169589788fc3e3c2ce8c72d89f7cd3ee683d29a17aee4fa5bb228d0f7defbad2cd6349148074765edb10a65f382b9a2bc9f931f7f936a9dc44b65b69c58577183aedc996b76ded477b7c86348472db20df8cb5228a75506bf3a9916dd27a534328c28bc16f6cc865e076911edb052bdd9f594f7027e83b17290e13a2d21f98def03299924e71f528f0fa4d09acd173d3524ea103ad42f87158519da861c3c859ce20f6a4e27ef42c8b7d2d065c8e98cc0a41293d9cc77f63287a65b0e8f3fe81c1f00f8da966facdd6af0550f581eec2d5650ddbfcf062a0fe6e3e57dccd10988cf8c8541b514394855fd1ce6cef631472dd9f27323bf6daef7d8f5588310b72ca88e05ee522d254833433d47cf46292e00f69f0232313684d9c84e2785bd9d66e456a5a9cce3b506c72f5e8ac49079d1c3f5fe3725caf2729770827779fe570f04e13680194f59d052c20ba3df26f8845e248a2efc0e173bc83bdca35fe325c7f631fba1445602d8e9d509bea251e769239deeb7e0b1eef4c2c83c4d06d6b67940c6c5a76817304e3a62b9748b806cf68b6a133f0d391159c8c1481fdfa54efa002c8ccee416def825d3a2af820e01ba5a2cb032c081ea0e75ab3fbdbb9235445cf0fa66784411845cada4d3ad64dec45b63f21e739a3f723f3f1bd18ce706027232fde25b5037c9696dea52726fcab4a6d7dc6d0b5f6c87356c30d7de9ed21fa472b3bdfe7026d93d1ea81f2daa4c4ff9e479584810e2c3e3750b1b38381bf9f42df38d0de7a8aa93f67cb2db6bf72b18182f87ba83adb4db4d29f0127964b359f6eeb1bcef26e53b3aa59bf864d3ec29cc6a359974d8d51a75d5fefbb918c9f60d56a50fc709df1165ab23b8833bf47ca50d85acb970917fc1bcdd7f66d87b7d04cf1b1dd556784fbc9aa4a4c9d371e87c86f10d5868768a079d56fcc43f0245485fa2758553e1b292ca521fb7b83248a6bfd50fd08706659dac2fc7a4e40a909ca4356b85c3eaa2bf61ea25a2452526551fb16f6df99addd62622708fdfb742537c4073838773a926c8b291446ee711a65f0cfd16278300c00ef39b06e46791d6e51251020aa90c88edfbe46461a7a03bfa7ef58be8cebc6b6df4670641e7d843517cc8099750856b04a5e554ba8a1bd0ed825637d1931cf98d6a0c74cba5f1a773dab11474416ab2680847ffa355f79f074ddb3eb1a51873d85483b2760cb8aa9c62eff8886ed2bb3968308e2b19d781b80424c9d8ab1e3ca4850f4b7c6c010f688af684b12ead18c5b4c5b6c0636ec80be14c5cf90b83446452ce283a00413f19ad5ab3c3c65e11bb31478e0791f3d8c63c520bc4fb4686bcad88f7710f719976776be15f85d97258be878c363d08025859ea546619ae70b3477a38ce6b323f930f104cd813a8b21eff72ea5bea76aa9033f11b670787a5e2865ec6339c0c868e5e6f452d13f0372a9a6f248d6bb583a562728d2e36b5842f10847d0b356932aef578aa95c8c7be68ba69399fd4f9bf12cccf5271c95751b5a72490208d2343498d3fea028081abbb83f854ac66f354aecbb744526ffe4f00da2b908cc90629903247e4ad1da2f251235595448b5ff3bed50ef750fa0a7a8cae506192b6db559df84dff9b99f08468cc8170fb5c60e96c55c1d02d46ec5ccb7e6e05da9fabb37f86f7c78e9d00a74b7b595075b9d6d1c28648046fcefb125bfdd8cbf34fde151769add19b5f5a422ec9b7073fec4da2be540dc40f17783b8fc1ea4d9c88f31793201b414f94ff092a0866fed624c341ceda42b31f74f4e6b2e114f900c2944dc546b3f516df6dd23cf5126359512ad4389dc0e7c6fef99b34f865e805baa1a881f3af9ec6b01fd55a96e637928ed01fffbdea8532704a096de0617a7a4374a3f8a6786ada30e943a32a32801d256940b3c268f76f142622db214d6da8b888da9c147f91b8a1b519424002c384bba496ae38c724b652749d95a559b9444f6bf7a10340fdb70f0bb68da5486fc6ba24f75db5f9546fd54b91eb5ee45d5cb4ca28fe600459ee68e45ae7b83a9af3a71e25b086b4597e4ef346c887e28f313df220c56c6b7038c0304c41fd961ae9addaef3e8636fd7c33b8cae65ea4903fd5c06d47006607f07a300eb139453842d1211a2738bfe17ca8f8b56de8300f461e535dc6a1f60ac65abae6d61934c1c22eaf195533ea67660d3a3d9d558b139ce25d87406621a1b134062cfafd2028a6584a102e5352de0f072d37d6b12d0f68a6e1acd4ee1fa6a6b0746857478b208340ee39ca229cbe72013c740f9af49e71f166c62f4d324e0aa8fa9cf8ce880e0cebc1b732a8896071803e944b49abebb68d268e821022490044ef72d5fb7b531cd2a44a6d9102739a0b4403ca3671c994b3d557d03c5eb2923255c2b082b1843ba3846a265109a03e33071e3e5acb27b00b4a0d3efc1b1e015831b46b4c574f9d6a13b839cf2c6a7fe52e230085f3251b203656f747ba8311783e62b8f54942d7719ea2c0516dcdcd845512ebc13e53644ffc5ab203def89329a2290f59c2cf882e4b09dba5c307f409edb19ff36bfc247c471b0b6d563c95d4b077100cbb44b84fd05777f091ef71b9864a9427b3d75faa01b69de617eedd5185528f642970b2ec1e760979fdd9ede4d95ee9afb5fb99182c5bcd817f48c711d952d23792cc438671e8ae9f30df415fa0c7f46cf10d5b0d0314805d542a2a48638d8853f60ceb836d0dd549e34c2278aff17abc49d0e015e06f7c254de51ecf7242839167d86add1d3ab87838835347c50c397cbeda557868ba1570cbc6eb92c5906768fb7195784d9b161b587ad095b4e2794aec119ba98d43cdf754fae3dc3d564e24a4d6c349f18dba852839a7e1091e62b4cae8e43e4c78ad0843cb3dbce67e8c9bc18660bcfe2c9930a68498e62091d55882e3e64ba16788de247026ddc425cfd6728c9fcb45de302e3b14e5b8048d30e22c5c783e8b97a0197c3e6fae4cbc09b2833341e1b4552544b2bb97d605e052ffa7c0b4e09352f9fe0c24380b5fcdffe4ec92d8ffaa127d7600298e43c80a4aa6404ae66eeec48615fe0e8a976df2f97d20faebe86399fdac216620ed3b698515409cc43608abcb345d042a40f27b7529ac986258bcaf9d7a9886e9b349153ef27b48ccaa55f4e76e73555d684d99acfc2028ae32f276e6c1f742dedf9bea28f073a29fe9ce3b09f329c8a84fded2a4223243b26e39c0c8391fbe94bc05f934a4a20d3f33b8124508369ee0ebc45c7e18e792041b67fc5562da01a061e1c6fb5b7254de15414f3c700cabd39172f392d34851bb30dd75a50544b5f39a97b2ca059250368081c26741b7adbc60be998c1d612cf01794144912eb8230f741c420867467512fae3877170ef8af5bc492a50cbb0750dacda6a017a1995885a12fb6ccc4c55851bad23d6f72c5675d5179f1c0bb4f196fc544b4d9388575455b61d978bb1d1b92581478d9fd4fd40e4f0e0573f4fe4be9d2613f328c19eb3045b752e6cc8045b6992404a21ad9788b8254ee12355cb247a8f3e53c514c458eada6bf1792b70022fe405ea3b783fad4ac9e171b29c3375608a404a55d91aea4f0cc8407c591379488fa3e03211361579c07069466ad5e773b1bb2c7e812cae29cd98514c88abb3a0ae2eb01920bf72085b910a7010853a4a31fc450f920735877ef0c52f3d1b01460831e8ab332789cdbef2640d060b7446cbd29fc260b416515f834347eafa078396f213ca1be99995bf4da9c412c81b2945375a4caff25e8970d5a12690d986e630d6a479a899c5c6f7c59d53a630f4ecd92356e131d7ad83a75b5bcb278f17e81c1f636ffec5dc29261301a4272cb764ae938732cd2cf3ffaa4e16d7674b6065656fb78d21c76571d5e8381b1c026ec3031002dfabdaf7bd64fad6b2d8d52e2680bcce1d959ff8c16fe2dda418c46855f846410a2dc14d5998844f878c68b08f3b1744578f6f5652dc2929a05089ad1e4656e35654ce164aa894156dc116d7682ab83b979e28fe44a98f0bc99a88f7dbd0db02d1a570a4e1f506f09350ca06b70974c6e976c8ab9427be49e04dcdc6bc7b3f601f0304569fb3ac66b9d5dbd70d64ad7c15f1928d26f0a3df25b132787fd25a59b639cdfbc49e4dfb56aa45e6d258dc4c5fbd98f6ba06c9a809592bcdd85a3a19fce7bcdd457181617a3887e9aa21981258aedda0c53ac3cd3ebdc4642f47aaf80f7802a3ae44e2cc94443c5656e65dbff9b501ca1cf7e358365ea7319fe476b41b3568f378041ce5de6734183951991c07abbf347d8a4a616313843b252b7212e09e3abb1bdff25a4e72cfaec5c549b5356882f234648f8933e0b8600d06802e72d0338329f8fb58a751ee895d92de450fdf0d0eb13a54e525c44f1fa928a50438d4f8b5b0adb8fd043dd0c368ca2fc347d16cc6e4f5bed6cce657feb21463eb6e46abd6575ab89bb30be638f56f2be0aeb337270f552baac7357c82a7ee1fe25dd10e6e9a6292cae9cf4fa662d5059f457d2ed5c9ef76c9cb0cb8f5f100ea3d05498c7ad5b503fedb4178d6fa463ca1bf69daf2d403b47204c3b127d3ff440b9115c25158ff66baa2de1a7f89acd62cdbf90a2bbf109f4994dfb86fbe6098b621a0c5e6840dee9e6b9c21f7f04dfc8a1427ffff249631536b653e95d38e7566c2664e64144e98189940d5bd23d08b6823be883e615fc24c80f739255d60ed16d5ab4c3129ae8d03ece4bcc70a0b57a68061074f09107dea663b8508e14cce36f489ea1da43203e06f55121dc1c178d8dab9674d80e51af6883d7363003974aa40efb958b67c6040bd737113aeab47e0a68567e0e00d886bd6b70b851d23b2dcd89883670f2939a4b77a1835ff910db10006546e9d9d6b6bcdbddc55174a883cd417c721f0071311f413cc29a1eab2c4a1633d68c433a6de6903a1b2f84e6ed09244969a17b8bca4ef90dca9873a10e034dc3df0d513b554df3d66a9c25dcd85567adff2b3efa9e864c1b9f2b6f6fdce87830fc709010bb434bdce38642589d2a1de3cb4e70b011ea4fbb77a7c8fa2b5758de33fe83d12133fd805efb73cb865c3b77ea05bcfe5a92baa2bb042e22f4f50ab329cde0f695c6c1d8104946b2c277a4bb1f3e5e8d97f34be4938fc1d909eaf56444ad35b1b8f6efbd5ac0ce3c63b2703641a5079cf8324eed13d3477274bf11741b3f5ae0bc9d8d4d6d3282b291a3d390ae1546b78d89ffcd928d8436e0f98620f034fed2c0e4375262681c7df20e2e49b7671ad2d08a667cfadfe8bb5f357829603e943f004e0a3e3a2b3d25754f30c24729b916453a5ceb84281589e187f82a060e51e23ee16248705fd29808a08f6c814391d05aa2b3be594a1858d6e9cc9416a323a1dc3427750185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af65355a159a410333342a59e23cc8fdce59b28347534164ddd2f332be68ef5ab4f54845db6d04fc532d7007a925d513af87d8d8c6845755b1fd819cc46757c4d883e9f08310f981d946277b8ae22773799cf76ab285acb032d676a03b94765a8e553f0aeb40a6352b33b0dcda6f543d863e2ec56a60f46864a8d64b283a47bef4dd1c08ed3140e25709e1e8e3aaf201c9fb75cc0be116056442217ffbd965df24e08526b6735dc937de6c5a7735b0cd982cea6d5e43272ceee33d14d1d14aa79cba07b747f49da6c1b1529083c073cdbde920b77ca3dce625223a26c4798b1db2e733bd639ce324584096e0fcc77935b8c53c397ece39a785e41659ebbb820c9618f6410703540a334a7a0bcb4d7f254dcd16105b054fec37c55983676c4bb6b07e286dfcd8066bfbc5e2dcb02831649199952025c572fa056429d91b30b8192207f2adb34773b46e750f2452e996192b4e9289b02a2925684f004519cb4518f813804ff99327c7767ce81f8caf38721fa2e7197a2d5246f675adc673429885e111ae149e0231513970b87388aae05eef681d1f30b4cabc42ccf5f23b83330bfc8f1f1748b696d7e679f921404832a05c1eeaa9f3b12d10ce28194115b9af0ea59d800ded534f82e712902aafc1bff5acccbc662f25c0ed67aa92df855b83a05d40f01cf7b1323e77b87bd7119ba4f2b8c5935b720c89cbbb579e76950f385574aaca50fec11cd879ce69aea08a9d1817ef84e4a9117d24cbc51c772e29cff9e0d6936686eb499b0d2ea0be1d9db3a8cf0483343036629587ee2bad385608866816b96ddfee2c9a8652369977bb5842832d1e61ed26fba5224682991389fc27788b0841af970552a02398d756499be3eeeb76e2b2b8012a0bc3b0b625792a3d9ba69cf76fe600872b83009f3f9d88cd40b1b28443b881f2029b8531fd80c65dd297a5fe190a0c64f6a400bef36db89ccf27890d2f800343ca4298334f505fef56c26b3fdc7d8462abac55e1e5c241b05079b2ce14406e6872b073425fe76e129b2f564e6d04a9667d9df4fd302ab66fbf0966c6232592bdb47ce272bb9df89ce8407e05bea3eeb1ffbd5d0403dbc5af296c63f998edcdce74c6c369b3a8e9266c34df6304154df7901816beeac1823e5e01ffcdf0bd8fcfecc44852d86cd7d5886184c69166407d7fc3e2d765388dd8608a3a0fd75ebb9f1b1bb870f2ff277f7abef860143272817ff3cb3f3988c5abdd16d23c53bdf361cd4effdde2063c3f59aa2a357bbbbc954e405a15622560366c50c5b55716a9bf542fb22f1946a01256996bcd0fd05cdf848f4961c67ce1c6bb74e9e265575ac5db5f0b611d26c1e4e5644239a7ef427e4f4d500e8392af993f36dd2c6f98b2ebce3099262f4fbfdae02456f1b37beeef7dc2e958b543ad96820bfa2ee83e79725fe84546b6b09f019dc93ed01a4cabbcfd4b8e030f291f8279c062fb27a4bbf21f4412619f63c3c69dc283a382f530369e032a25d218bb3c564f90e943d3559e6f181ad661306ce9831ad93adb50eeb5b77985d3a4fbc3b4e6f6549e4d4cf7f78b6e7c7630177e0dd636b82b03befdf24b512c612efe896c9eeba4074eb345e4b33a14ade4673530ddd4368b1f7fa9a38f507d27970984909bdee083f5e66426e2d3067d050d60dfb1c5e31138b3d1bc653ec8dcdd932bd5205a8b6f7906eaf27b86fac01472cc27160ccd04eaba13ff9876bc7b5932be108155e903c1c384d78dd4a8a6b39c33ba0ffd7155f017caac5c36b2a86ca7310445d48b2ddfb5f452162899a7412709259c759ead78b3173c6ca32c2e3b9497d45351c3a7b6680ddf91c0b0ca3091cbf28418820279c1b5e5942fab410e928c0a8e6f250340f01d1824374ae60b5453ff3d3d5c5df6eaf6c53d3fe1fafbb4e4abd0891b22307538937f9fb822d5c235b05ecbf154e1a677bd872d3b7764a10479765d6d9308b3c42ec66aecc04dbf912828032e534f5c218fa6e5204dd3fb430a90494e9b858d488bf5c3d553a1fc39d84ab76e80ec6abdb82b3eb6132eab85739a283d5400981432c381915af58e38c94eaf6508b8a4fab996c2b992bfb4bce3b953f601d4bd9789eac28e996bcaedc8e1137097c0fd796b55a5a1385fee31b5387fe3fe1ee49bbd0b9b8744474979bbe54810ce3b8f527662f80585042c581849f23a71401137ae157e163bd5cb256b99c86c072485ed556d8c96d57e086616a6012c17d84587b621c12ea2d77e025c45ef7fd505604cef0c9907e8b1beb4f45292170ba0ab42ddbfd3959da28fa75516968d2728d483fc8d2d61e55c97a00ec1255c9b32707d5c2edc1868fafb9b4b5b1aa4283a4601959a93641a9c86a168b6283ef4c8dbf174ae380414cc96124ead1641ddcdd33e899736e7fe8a93b42261237769b83878dc106b9a5f0a8f0209e791b58d54c9f2fe0f76ffa49a96633aa7b7d589157b227024faab016d07c64519c4de85c2253c40fa05613988719c3416ba8445d6bb4b4b65d9713be73c7c2452df0ef9b680311cab3b0f587dfd91682742eb6636a403119afade90afdcc9364f4a2cc023ff5045b4bed7dc35baf3cd7b1ab81fb72a13b9d604172af91df158bfe2f73f2814fae5f4196a99df865374f9a312f5e279dd77246f72d0a5fc04c27c1d4057ff9e5ab4fc9302941173ca3e258f7f82ea2e990fbd1ecdfd798956cbc27afa9f9d920df35134b035155769af30dc6093e8282c7b9dfc6c10f70cd75d9be756ba26cbeb114f97d1b1cd2031c39664310bce10878336a3f45319463a4e2f8d96762980737fd1054ef4c2b1cd420eaac58a811db8b2e3846ecd13455ee169436a9835173998a01ad73ba59edbceec5b1f7e0858ec26fa031a74947f13c17c925599323d360c4127d7cfb747e077e4b085139d91929fedbb3c884b6e44984d4b99a5c65949c72a3e85779082124f8c9e00054cd1914e7b68f4bff144536848f193b8303ea3d580ed6851226cb86519ada181726aaa783b21d797d01f332646249b6f01dc742b1d961ab476caac53690525c78b0e35c4b205cf92d2bcc6cbbcfa71a026f96f69350c471e862c923e214706134ea688d6e687177df0f9f026c7298be98f1b116e16d6dc195a734994e2426be98f635daebf5d0fee3f59dafc122ae33b79bd20fad26f68ecb84b2bb533a3645cf6d12aa152c5d84a8b9bf5c1b0be903020abac1a1c4470f95c783c59bd6eb6e34aa0c16f380f7deed999477d129087d1df0841488a6d27486243939e0b6053fd8c1afd612851a675b3729c9ed71cd659435b0205a9bab6ae023716818670d16bbce82374ea1de3638b907aad94e952b9c7411d085c8aeadf44f7fbfab26c9c3dde3507e540ec3d5802e0a6aaa900a55c876d10f28b0a92234cf4e446d39fdbc0a3d5f399f14c63be33b783eed4b6656bdc0c4e340bb0ddcbd38113d949d6efa5f9f50421bdbf18dd6c6a68ea1009821ae595ee4389e3cdbb2f75f91af0c2564361576514f7476d46a611ed5cf64999abe61501d3869c3262d3aa4addc52d4d01e8c5323b5ac38b43cea247f799ddf0b553c7750675c28ba3093458a379557df2880849a9f954adc8668c87e3971ad1234c4fa1bbf3cf4553c98e17a717b0e950b0605b4f5e7d713eaa5f49617dafd039de74b224ddeef4189e9cce1dd00a216c574077a3697a2f8c9d0997fa6b639b713ce720f1cebb74de580c6d85541834afc3c0b2c449336d178512ec7e51d19ab5c8daf6ef4c1b2e13215a517af438350893be0858c288e93759ca97a0ff2b2b38740f4b0a5616d78381c36ed91c2be969658b4b58154c9ff3f0030626deab446f8425cf068788cdc6dea71f811989f1b67ab654e4c7b8c623a0725f0134f3b5dffc1aabc841fb62542596dc07a33f4cff53bfcde0267684f112c95df99e72378f9658d18f7caca410d3075e56a5c7c8fe743e44fdd9d9a05efa5fc7908c2de1f3d0256f7b4c85e73c8c7075236354d2081ec6371803ad0fdc83878b4302578c4a40d13ad3c60d6a30ae1c750d4279282995c81519a263bf479cefb74662ba1ff0170b73e62da8b0ed0041a2328b97395f52388eff949841fb4996394a28680f9a0bfd159a101be37e70fbf8e33b18c5cb68b7aea830488f3284c03c242bd6207f32c1d2f78549fbefbe2b7831953d13fc4cdd60eb3ed8b13e84052b3b81b0a82da21eab81dd0bd839338d1327b5c5de6457d5e97d076e2fafe27ce2b9129b78a8e98ffb5cce4ba623e070b9294a73e3b7d251e5e67ab37dd90564948aa4cede40371a2ae4c49f1e54e00e4e244010198810ae24583e1c1be4a4dabf3136390bde47bc039085817e667e3cb10a8d884bf60cf07dc6c7f4493b35b6b182c6fdec5785c1ce82f5ffe32b31b5611741e943f39e05efd30df1a0cfc47f54d522664c1b156dd901c5f0335c8c4450cfa81aa46e8e79b37a8e47aa6c990af862ff1732074aeb6263badd725c636d78eb762f2ec58a537ba16e5ba78b00a11a975ac23250b4df39022dcfd8c02adb8389765e5ff7c3ce0a3cf699be359298add0fbd14510d8c21428259175c0763ea0a043519120dc1e41ab11344229e1d08d565590f824852462b4a8f45f2c205508bebc2dc625b83435161d294d494d1511adaff9ffd931710094d4671aca8e353740927c08b96cd0643d70339016937ed31857632611e07d810c1a027e02688c55691304be3962495bc894861304c9dc8f8675b0c41e03e2ae59a75b4f70a8f428782203c37cef6160ef8e42eacb32e872f234d8dac469f01f7d2475de7c85166e5b5f678d762c3d53610f70fc704d8d55d99013962637e4d0b5aea1434c16fb556464f9378b4d473dd7001c3341c9101dd8860c1de21bdb403ea293dae5d48190cdc1d6d7888291f0312e9adfd2feb666cb5f71b4f0bc3b8f29a4bceea3ee41f8bd90a042ba9f6e444c3d71f8c04bace0d72769e128e2a7ce5fb9481a14caa51b25484c34ea01ebb38e5459ddf7b1a83c5993ea556c1605faf44a763d1edfd88f9e7cb8b001a0a3ee3c44f8a6ffa1e30774dec0184018dd785d75ab2b3fcb81f8e7df15c620a23b0d5f1ca4f155fe96b71726888ec381637f4306779d323c6b23fdc57d906cd5f19eb1690e1b291ffebc18e140bd388f824f33626a470d929f9ae864638fcb0d9a1b5b20396997835660c7833bb6f7da52f06a32a816143a32267de353a37a0127c8189c34e6236d9ef08f970e4f8ad4cbeb2a1c13b8bc71ee6e1181a2f78b3c97d2cd427f06bf6f461fceab3595ccfecbb6b18af6f30ecbd029c718d1aaf6c0393c51d24829a211ff6054ebcb9c02efe879f5bedfd60c3c742326ceba5f81451223cda19eb3dc3c5506da0fbb4a5b46ec583590303d0a729f5dc7fae9d578998b01c5791a0af5e2fba02c7ff704369bd920fd7d0fb75dc5a6b16e1696b376938a7db8126315e05f1ec4c2f851b0d4a8229b576dd7892594c6618a7373061b943e352c26c17eefdbbffc6077def42f57a1ee88ba75c9d56051048d259af2ea2759408cbd006aaeea1013a8169a634df1d6742cab387b5b5ce5c9b1378474180b1303802fe7fa038eec2e1316a664e9fcacd80927879b66f5da9e88643de4144098ec5d2fc5904fa1d1c79f07657da42206e89a1f6510f6211d97998addb6b45fa43872b3ba34bda79e16d3ba47f148e01cef655c9597f536b8fe986d2d3f4a96a2b5af19fca53f23c042e56be083f0bb0f39a8f4494f0f64a514add2e0ec433bd530451c886fdf26ebe399a56edc153eeff606a91263db28acf94727b0760f0021a001428252a9245a94dbc50dc68cf5dcd391d5e7aeeb1d63b0ae9bf11d809aadaa4be6f620f404dca0ae35ecbd9a61af4249b03b33dd0a0fe6799405ffedd8606216755abd7865da635e1e76a041607f4826a4120c58a31b603709b2747d215efb9630721ebbf64a4883f91ca0cfd223a973ebf30b92f00b1a8ca6e6d531ff0a4610b4f32fa806d258394d2eabb1f8369086ca414367d9a422e0614d60bec3ec1c8ed38f86438cd629a2cbde3256fbbb4a10abf94b1ed0c545be177e186dcf3290753bc6af59cba917f0b386f6ff0ca887bd198dfc479294335c895e7dc4bdd25a06526f10a30d755f8822e9012233283618e43053f7c65c401ed2064da39abbf9374e9ef5a7d429147ee6d6fd677b2801ec86f38616045eaffab415dbef1d8c15d1a994426185244accdb102014758c4824fc3b11188a68431ffbf76a79fbfa234452d23f667f0015a202ba8da7cbd7998c107297410dc5f1365d91bebc8857de7e35eba8607b5dc9a253e97ed9f7c6af02db86bfb645508ba4adfe83fb39e2570f6dee4198209daa5ccb7d123176839b107fd9b79f5ad3d948c92d91686a4d65a1826ae4fa4353984a84fc1b51367791888dd84079d6dc24d7285bcd8cb74cf3d37579e6873fff7ce3e96d75c4fe654c0573aee9e325fd3c1da2ab24498c985233034e8f2e94e48bb38b41448998b8c0ebd4ccea0edda265b652aac3959c1c370fa127740d4725c8c9d571412a2073f03ec703e45260418c4a2a060c869454b62914ea4c6911c20410eff479c085d4b81d8797a7deb3deea3a2b600a37c8033d64d9a0147dae29676f255f148e9bf94a826f517f3db0c2ebb09e815743be0668b19648a184f7652435172da8a18e1e1e8fcc989e2aff5a667fa5e1cbb20cbf64b46a1b99b549ceb912e3de27abd4e33e5635c8fbcf97c06889cd04f432a835ca97cbada2e3352e4125312557ca5450cb6c522cff2249ed53bab7324d9848a6dfcfc811f7a049e7cb86b04cd6ec6cf18175ce82077a24ef7874b2caa151c8087b2d8394c64f3aa63cc46ce011af1c95737f771112660673aae309a3e7e021fbe837581897d45950103d551118cbdf1269032f74503201dc87dbb350ef79c80c648b5477bacc93604da02bec0d1fc0c1304311ff9ae577651aeffc612b50dcd88b8a7bdf25947dd15294e26c83143915e5717b2886a1c010955310302be3ad6e8648d8100a179e18c9a27e064b1e9676dc6ee77a487219234d8e705689680a0474c327e69ed019f1ea690f2b1277ec16ee2bca903735f3c60aadc26ddde135347e2a21894f28729a44d1431110d2b83ef8a712683de679df4bdab423b949e08f4fa57ad8d3c98ecf4a0ec30443637d1ff8e3212ac369e04748ff20b444359ba543c9e7253866882da53b15ef7f0a137647ee7a7d6418ad49f606a8f549ee700a0aa4761bafdef90a8d5af8959e1d2306b33ee1c1d2fdb843757f1b1b67f29c4e3a54e790d5206be5ff4a87ed22a9c5478b8a805821eb7240fae0ed9bd1b6e1da038b072d994d3b76ce57285156894c459035b70f53dfd367754fd2fa2703befc61a5c7f26e151dfe51060a801c1c145d2b234580f3cf4a2ccc9bea33a51dbe96513aaadc137ace12deb86d76b0afc16bdddaa6fe66735457f597715a25da8948dd089170cc60311b34159a09ca7b0a46bdd1e354203230bd7b3232d5bcbbbaeb0c565195f1e8dc073442ee5a77931eb1f404c591935a76fca1338ad3cfdbe2c4a575a200af8ce55d220db7df89e67af141cc38b028b72dad44efc8fcefe77c7d574302fff1397a849f6e9a7bf433f9ddef9f203a73a01ca39a7db24d08c247e53f7627899107a02d1251424dcd6ac2abe405bee3cc341c16208fc065ada155c7da8f4343a74c23b9e612f0310b2fd9269418db006aa03a92bc3b09bfb789c7703c4aab892b354e18498a4198d767bf22e9a372903847ef3b4e1a7b3e196133e8a7bcdbadd93f1c55091431f25637bb5ae9f7c553c117416c7494d0010d79884a1250df87106721cd6a8d86b352558fc1808fbe8a0dfe9aad91ed084a34aa9259695f9ac43739eb48f68d9230a80a41cf708d2a7d3025329434dd7d80246ac985a841bcc9237a542331eb48841c56c62cf7b8cdc2b9ecad85925276eb22329fd2a5f921f7281b96bc6ea45fa4e3c2a9b727b3a716dfb0e8af714288b8d93c5bbb73468d6fdca6f98e632a56b1f968bf4c6d690c3f2a31bf4019bf7856d992b8401a9b43dcc96d0ece3a6784558398612dee32b07992a59aad3cb1af2bd118d306b07f289f779107cda54eeb5962ae1aade5904e58d9e58c288224ae2db16d1375c0e5548d80ee7fcdc3d45b2825c5db3ce92a56c11299e610de1573e820bcf83c2f53c4163960a1a89393eb0f87142939b8c675eb5d440a764493c5b3ba3341fcf08ac85f2db8d623a62e9f1f10471e0e91b2ba393d9b6efcbc05c86d56b26b267835d3772547c4a45d4f3f5038af17ed3e63161f0a3790589dc64b89cb706685798b461d827f3a67fe47e6377585c125b0446e5a602e1a8f4f65d9cddc720ec541e427908cd0ab874d7203618780550c08d8c9eef6d02cefd08de2ed06530fe3eb137f385e58b2468cbbe379505c2d0a741389f872b2dee6d5758a4100b304e8a6d64c68c597ea0a9e5e491f22d23a0534703737ec6aba5ba795804e9be39b6f5f33f8719551708da929ae8222904d725331116b29de009ac5a9efc383f4661c33028a2d77e08a6769e7deebb2da226267db0731a499982027464373fd31fc88a199644adaa2060a1c99e8159d1b66f6c6fccf0f6c73e9b6a8377ee349c1c20ea6518d5400de36ab83eeff876e8c8e6486a864691b1aa6dafaab7f516749457a2bcd79b44be18d6993cd1159fa26a54c9edb9da7f03f6c3a678c19b8d8d35e66fcd63b6287fa5c2035d656a986fd855e541729ef604f16146d837d8d7b24b2448d388cc572695f4ef11b3165379e40b60699624c1c40103329a1ddbe3a56f5441664e820c01bfd1d5beb8fa20f4e957a2b5af93a520ac6f65b9655babf1e124d8ccf45678f4a1def9ef536f28433cb0e8d28a5b97cc0367f87731a6652e9ddacc8122810fea5aa7407d672854916cce8d82151954615d1ee99d7391e029eb97e6da107d278caa702138ca7b68456bfd38eaa66a3a2d6d4218377f6158e7f2c01488909ab614ea4e0407976e7f01d0f2809953471b5f34b2d70ae4a6653bf42bba7e5404cc8f18bddfe8b98ac482cdd3eb1f43543a267b8003e33cb90430e5c768220c89740a0fca0df6aa96829e512cc988a3b5fb1f1c31a4992caa10ac6d7779d8113c671c641a823590002747d8f2214638a6308f22bf743ea8cb0c882b51a6ea360770384675ea185b71dcf674d015fd59f7d3fd87b542896f3846bf94503fa2954e3be0d6d37028341330f126885633e53b2de39b9ee9ebecfd33b87f814b90d6071dc696e21b91b4e1729a57b58a085f7fc8d618a7074ff31fcc6ce26bcfdfc9a17c04103562714d10c252e39f9f6660a0870f9f44e78e08b2c3e2a3df01799018c40a24b9bcda0c7af88ef773aa590d67cde76f02e268a80f9fd8d9d63f69332e90dc4baf4fbd81e0419adfd0dbadb9376f89fd23023345d0ab51fb65da615af7bfc4486f7fafe97d44cd009f8a8f215a8ea146cd564d3a8adcb4ffaa1be8f934193056f444c57e1b480e00090db65cc0472854c9ecf093432ea3c6f4aa97cecae0d3998ed1089d61c87992284a83a4a8e5e8e1b8e18c81c4ecd2ea0b42a15c89d9a420bc2995d687b4edd04614d79b5fee4eae08a14b2fa9b1b840b0c6545b83232738127cf0161d1e04a0c5d93936d25ec076077de92587baa6ca199a82e78b2e30d3afa77a6d0b47dcc5ffc2fc161a999949c03dcead4746cdd212e3aba051758460be3d021fba2b3dc07adaae391fe2a4ed6dfc8a235f9976bea52042ab0efed38e8fb1e483721209524a06e8dbe414c6dd3b58a768f2b4bb182b0a421bb93d3712a7badba496002f909ecc061900effffb3c42b1f2a24b3c36b9eb0653ee7b3b877e9c9507e95e701a6ede659cf58d0c57c03edb5164dca8ff4d402cdb7fc3b65e47af01fb80b797559aa36e4e3f26dac184990dd512114e8ccd77c650538c5ecd958d1f7882072e7d43072b345c464c2029c925ec7de456361f5274cc1225652a33fa24601f5ac6e8d0b51f87275e9ad8807a26579d6dc8302768b9ca938b48323bb04c2e468cbb9fef215e8287e55a271a1cd9c23c9a3c8d4861efcd389bfe5aefedfb0325b9f3cd5a2e655f0792e617851a4dcd1fbf3242d6479a9ee2555a961a2947a9bf48efaff360c0fc5dc62d3799bf8997c5ae2c4a9080a9d63b3ab642c8c5fa2a948ed65af5e1b9b5f73a54e78b782c59f385007fdd240e655e1076dc4d7e0c98d0dc356294da946c9a030a043d08ad024fb78a6bee1e590218df81ab579033d449a64542b1e1ce0a3072b79ffe7b6beeef787ef851a0201465d1bcdafff5134a86f22f7750a4b24ec86203ac19eb76215333d56e598774f30d253306f0ee581437a327134d7a52beaa740069f70968c9a2a259bf57f5fe112adcf8800a101be042eb2ae8d355c1d9f8eca40305be0c07b6775b5531eba5b1db1acea65bdcf9158f5c60fdd7fa494a3f0ecc55203c302077f9ee13ab4dae72a328f9157c38d611497f57bf579952e63c8c6eb5658cead613d6b007858f96fd7f8b6310fae0a112119200511a5d4b9720c1486e8430286a1e3a5a03b262c4b76e994d72f0382230d9d3bcd6a5cb1c7b23076375b0541ca0960147672782999a787a907d4219ec1991b50d139c2d0644578ed2bbe0c8509320def69927dc26cc799dcee55426fe370173f3c116d766cd4a22beed693bb9c397087648c6574ecf58d7ef76bcbf41414f8e75af6c48b3fede0538fe1e76cf88e0116c84b3f249c888eb4507e205d050bda6986df034222d3a0a2fbdc56803315a86cb1d9da0cb96e94da0a25aeed4af5f8cde73c8fc73fe505ecf93bab873de83385b98f0a6866d2ba6a0b156d43abc582197e0e5e150f4584dd46761497a4af5bffc43a826733229a5adc9c6bedd793ac0cda0532bb5fcde46209687be10f84ddac92e518c8fea3843115c0b904862166b5f35699e5a31c17f1e981e2c2361a48acdabd44dcda9d767e5500ea9d179c15aea70cf0b912028dbb4f4637c7bdc96ab6b18955ea1d25a9de42df3a1aa20f289e3f3076aa735bd534d805072b4f02222";
    }
}

contract BirthVector3Part1 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"02f66ade5a896611807c5681e42f7c132acec6a89099247ca2927ae1fd8d0f9715934dd7476d8e6741539ff1ba0ffe79998a570fe04804b65e3b03c2a621b404ae7303eb195d75ba2071977b5421d6f97c141e9486a5eb5ae11d6783cd0426551b5baf5d8c359e832283d187caf1b7e6849e057f3786fea2e3abd54206cc7ba1b7ccfbd53458fdb5ca055e725baafd06b2c59e5393022647f63c90d940b1a14e7569b68f262db10df32acade3c42bc7cd6c844dc5ebaad296535d324bbdc80bfc02adfe9f3f11bdcb572fac1057c349a3da2dcc9cdd2bc677d4a7a5b3a79525a43e5baf3333bc8541008d8efa54850a5de5e580f15039225f1d1091eda22c3653b891a62987a9959ba4914fc6f3b69177a177a1f1e9bc360f7c025c3579a49d26902f5e67e7fe82e0df3ad1265596fc4ec78f6d0c6913a4753c2e4308a367d38155c044fe73d159bb0be3971f86627b855b39373cf9b703c73ff8ad274cd653c94f01faa279ebf7be9b21162071d624c9954014ed16b092ef7a9c9a682518cf843107e863689eccee4095c5a9ba5294ffbdfdf8aae27c57cc7d61c445d7dfa61e737495094197eb6d6e20a1e9798c5fbc51b1924e212828ed11716d1ff5c63eb1bab6e38fc387635e761bc62fbe2452dcda0b7ebb08b3f5d9f3b00852f606163c4a676e8e47689acb5e5cb7186db7e56ffca53a4b66106a8c3af69672c92584ee3e34935903d9e27389692265dc2d9bffdf443b518aeee9be77603013576fe61d601f0d29d5669b9d495af54d89f5f30aae41a4fc01d269580e2863e3acc58bbd96725cde48cb9d9361225d339d25879e8a4b41d00460fb6ccecbc7b5150c472b70613adb6c25d6702c141f297b751e64f41e2e62de201a2a37d1f64aca4acbe1a006969c20ec7fcf7a752b39814ad90b54e22c03bec10f0987a724b3c88c23ceb77223628b78dff2c3ca046d5caf1716ea98f31bd66f482ec0d5220c802e08bbe6804d8d56eaf512719ec7dfba8590a13a34b62c3a00ece93769aadec572a34e9ca521428114a857440cdd2e11874110cd446c1f3c6d1272ce10d9ad71fe671073de965628586072656a9169807e2fbc0ac703ff0e17701a2cd35f61a764a32a915368e94d4c23a61e3275c73aa07c6c30a38cd03451fb12fb3ab2b544e34dc94c2df6251f67038dd2e294ebba8ff1a377ac73b4bfb1d5d06d83b16ff455220e09e457c4439ef3f8032704fb0fcc1d1e294672577cbbe91061ae563a568b48fd6c9899f212f523c98f9bab0b776296881b030f6f9b18e21a2eba1edeb190b44c875e87e2a316208a2ca4efea42eeec57dac2a5167b9721f9e9dc28c649aeddf017720e2b715860de0f036736214c1cf98b8eb2664e7bd5d46ceb91292a22187faeead6f0a2cfee720028175a3f4f5030baa304a45021a8be69f985b34631de14f1f65f9b38ac98ac5e6df30fe78eafc5e2d95408947b5a3b4fa81fd6589c75e1a6ce02e50672e4d5bba0b991c79b9c94bd2abc96b37e41bc9708c10d4f9b13c312941031a716040324c6c7c80f42cdbd3cb1bf19cefb97cc9c734162b87f7322c9805c19733576f73899f23c164b2e015928edbcef4f70b1879ecc663f439688913c7d2290efcf22d7a67e6d6878af21bde4ba3b89c0f099917addd4a224c2b50906f4362adf9e3f905e32a4babe108cd3f0828b56152a808ee2188e4efab57b84d134a41293dc9a1641ff1fd83f81930e861fb9778e22419ccb001a0a435e3a6044c19ce83432a165fb99f7b66f3bfb0018d74d32aac126ab71c41fa867b8e6fda0d134f949c00cee1b959720d630312685cf5a9e76db331308169ab4cf60dcbf26b48f5a5ee8c18b2c27c5d69440dc111b9a6073e4e5451e077cb8152656eb7b61a1a443d81119201ca3a40a72410096cd8bfe142b62a993da335a659de91bce789662913b9f3db32038143b5bfa45f6534d8ad144120e40d16739517904b9b829ff4048c42415ff14a10476e3285e3232f3f622568a46ffd3d7870e07faa0c4819077520f29bb21bab824768772536e0570f1587c5107f3a2a548da4a8e9996e13fbdefc75bc71a638e1c7b4340ae5dfb211098d282383ec9417557cdcbaa4bc718a4c5b1706a149a8a007318761011cde7201af05a13194a9d7e90ecf919b71789782a60e7a3bc274fc0bbe79d54df666df4f2f8c581aec7c9da5a3a824e021521d6ad376cc102781f6edd0d7231b2f63d0ac47b6686a9c33561cbb68c4bad0968075d6da5fbc7f425ef6fe6985d7e78fe3d492472146f7a391cd19b57b23747d5802de5a444c765493db787733c7ae7afdd3dbc378b8b3cb17ab4633699f540740eaf3bfef77724dcf406e101c4c905f4680c7d7a9fa85d5a929fdb1a18aabf6282399f77dccb91955e6d6374f1ee231b3ccd618a5079d78841e9be091be73b62eb8d45724f8e74773bd9b12f013839b045fe12576ae36ba1c75f24e050a7085c6c0cbdb8c7bf98f239b2207a3950e84e5dd0567556d6f5f80e8d227192071a9b5ffdca68e832134e6d605baf4d1a4c94fc716ac9b3adf3371b6bf6218dd8837ecde03ba4ec6b6d20c68974286da0ba98ee9b2895286cc8b6e27f5630661bf74fbd3d1523b99227553e60c9bccae2210f151b559f8881750e2bed44dbcc7b7b73c29346d774d6ac2b8a5afde30895d5483d2a4826938c1667496eb310955557669d34ce0ff3888c986a5db1e32a8c08c57e45a7ddff9ffbbe055c76ef54810c6795b9cb90c779746be0767d8df9ba56e91530b140186cbeadd8f21166aea77de49521f6aa33e5baa9a518f69adb06f3daa751b14a5625011fcac80aeb91a6000b2bc338c81241b7a4be4f3b8f19e51a84b18c42acbe938143262f320979308c6bd9b72ec454f9155127d5993868c6ca778237828844736a0fb13611021d651e7b3cf72d78235c1b0074b53669346a8c458428c246c8748de08a4581d2d1e47d70c4698ba378fec1de6e545412a61736e1d7b132122e00d332457a38b227575bf4156003c3d2b51661fd8a78cfefbe35f3f5c1b21240b7207c21f89dfe9f6ded222b8adbcd663e7c39c69bf254943d15d6d08440e001b82cd26457fcb7ff53b33348b1c6a14b9222d4ebeefd2da27e824a197d2377a9183fb024b920b0806556a5ad88a26996d9e2cc4bd89e2384d6f2e96824341af02d33deafc7d60a7ef7a589cf4d67be8dc38470e65bcfbc3e7725e011bbec8df8da722637ba6248dc64ee061d34e449baaa95be9b268f80d49a662ac77f48d70dc85e6a9ea40227f12e21db619496373228c3fde175dc107581a0c35263a5b3c0b69a61e169b8a5392e94cbe0b710e26d398fb70d5754b08475b275111e5fa67fc9cde2ff008cd65553b67c3d1eaaa8214db9ac315a2a0a110005bda7da94d5b0542d2291d6d2f369c0c53940e203bac2aedc50af6cc4f41b13f39dc201e7f3764ec003f660adac44abe92176e668db8f80227baf1c3fd778826386c3ff194b5aaf868c53b964ab80c02b2ebfa87112f2c867c5069faba1a0a81e7c1153c01bc00ef15bf1b2d03d94c4a3585d152b22c7166f1233a4c4f8f4d7d8b1fd85c3f7d9973c78cdf542156db21e3d6cccbdbf54feeff5c4120e557b4d0e815ad48bc06057089259a8a77961652766813078e27dea74ea7df218823a00e9847d65835521468a04cffc1bf09af6914f113f190b309d7c8e6dbaf78d2cb35569622542bc325ed947cc9f022edd6d4956011aa3c41b0942c69b89cf8b7bb4da74290dd61782186f8f1e5dc78cbe47d701fb4e9726f60d7cf8a67e136ddffb157cd1e2b245153fadd2231eeafe760f1fe0db3c8807e2dec576428ac10184c873c44ab62520f74a7462776b08a63ae9d992ac2b339228d18b339a88acd13d2741d53a427d233734f25384a4883cfe4373a2b41359d5fa813cebca29f22fe4cc2c3a4ea891b5609fe79583d3702c5aaefe6cddfd7f5769d8a3df3ec004e0b991faea8cdbd0513a00a89b857456e51904c3ed566acaeba7c9b38544b8cced36c913fd2fbb35f10d4c7e10b44298fe568a5c7dfc61f6f949a2df2f2732634766c20fe88c40c99c7cd4dc38d7019d01b4d3820899f50c2c1d4bc480157f5370bda000bb7a223ba648eec1632a8dd375b2006bca0af9dbc9ccfbaa9f0e4a8a89a860b2595b4203ecc51ecd0d37bb45100aa8aaf383a8c3503dc9181824699bfbf15985f6ae1bdf2ba5dae4584ee20e9f997b8d6558431ccf5173ce75e0fdf298f4096def2509ef01583816500cf29e3b48d92e9ab72a6e704432412309aa3315b2e8daf4c8f2a85549f9d3048deced829572fd1117348cfabf070ef61b191b6570dba0242a98ffcb147dfd36831f1109fddc8370cfc7ad9481d82847ec847f6b9f715ea7f2dd8c210a17a5a1125918797f8a31b077882ba0853d516ac44a0b7885df4dada5d7fd9f272c92d34b5da0b82ae110b5691e337a8bdeb3e200c7aa4aa055ff3f86523f93e5a73980a8c7ae2d25d730d8729c87a1e6fc6fceca63e017a4ac87d977cc1c29f694f36e75eae2c78f7e70dced00a58cca2a59918facc648454d9ffdebde3132b0dd1437200e35b0b6a007439002e8741a3a75fae92b8933b003849a83e34c468365cebb895de5b80256afc8ea5150bb5e41617509d9d45ab9ce288346dea6f4141d398d25a6613d69f3f0fb87f71d0e94d1edfcc9fd0a798c8ae4872d30d7aded6384a0b5113c609f0b06e068134e104ac00174124022d75ad7c0a965405aa91cb38464a6deb45d1fb5cec299f5e6529a3a9a8baf5202075a82f3e5b3af0173f3ece44d874682d026a0d785ee00665bd3fd40bae84a505e4428d64555d66096ac03da549c6676cec85755c1a55bf14612d53ce13af1087f74fab0e8e0dab13fea7b7f2f0427dbefba9c51beaa02e5936259b896b8ffd4f1c834295baac789b958f0dc33dcf4377b280abe96675493f08c0fc1f1af1e0d2f653b29d81b08e0945338e0c7eb746685040b92dfb79ffee3cccb900337aebc7663f23c6d22f27387986559cd9c44c1aa28e260cf21121d9f4bbf198d52b2dd4310b7ec1a7f5d113b0dca0f612fec5c034128385a17f361727d0e8f081e6a9ad71a95bdb59e383abaeb2e93c55dbc3e631ac3cf100edc2ea056a94c58f0d3a8f989538bdc9ad3c45f7ff77c199c0c2dc2d540be637f70fa1aba529b9091b63d84f15de6e58161f9dc5fd126124582453e024b8d52773bac753ef91499f74fa3f367f9d3b2e2906e98165dce21fe6705ee2b2a9d7427fe5eef73ffa1064cf7db1b39ed6a12c3f6ca78efecac85015293ac4e03c6f01b5a191c70b990a528c1b327b966ad8c950d248668b1dbb672e1a616e856375179bef7cb94bc3c8ea7c16993052bdad29ade71b137903b827cf7344f670370b8b04f6eb276187e63c74b2c87c92b692c004ebcdbbb303b9f3ed67681a8a55ef1e09de7903309a68e9998bea7bf18468f7fc19cead6ec91ce9b99d9498e67e6884698a26caf24bdf74d6bf055105c57e712220edc012b6bf9165ec4c537e00826d18cc97ad8971fefafc665a4bfb9398050bb721780f77efc650d004eecd1e82b7a01a5c38437b6df2bd122c6da8c240cdf0d2be026d0251dc334dfe4e69138084bf5cdeca5e0c998bfd0867e89a1cb67b2a793734f65508c45250bf19940a05ee7450a06d43d34ff47c55da73846e4014285fbbb382fd9791b3ee56cce22ebb9288f6f22b6f323a0b220b0471bc059543ed064016aa7cd2a4e2db66060efad7d8cc7d4fe3ec71ed328081f049f540091948bbf8da928fe18d066577fb20d3964a658d5091567e692c9ea59b3f4a1213465113b00c152409f4bba62820931b5ea478f14c6011b8183bf882a1ce313869bb84c61a6afb6d0edf718a8ffc4b0da138c9dd0a5ecc6ad3435c1227b734bf8039ffcca322f577942678e5701c57dcfdd530c9d026bf8576c1d1d134e9687829149d5ab2a40a9e650aaa0bd989019c104c06ed44d813d8d673279b4a8f71f52e91dd4dfb84c135bdfab00dd0af4d86377c389a4b79d665fc67423c150bdac0bf3c78d632bb0b5843c25344a0af315688330a8cd569a26492ee6b86dc2ff2d6504f162676eff712c9a0f158b431b96dc12c6c991cd15e40f5b5b9e0b9f3a130a10b8780f0901d66447ec4116e586d9b630593a4b34e5a0c14a1256a85f2e930788fa01620137abdf9873ea9cd1d252eada9bd921ee99086eb95a159a6864415e25d8bf502e65bf61e979b1fcfe1420c499875dc4625bff740a0cf62bf8bf404027b6a632caffcb744e45df0024607af4f47d720bc1be5de72bbdf07862a96bf4a655f63d90b175ccf5c848dba7ea1d2f895346d8c1d34e4c32d2122b2a5d0061371d8dbf74319b6583f7a7e52c52958565e6b27d6fe84b61905b7ba05a83243148b56c42f3b36ac101e76b66fd4e6af867dca72f4fc6851c24a401de6a9d1b2807010834d28c2466ce238259316d5871f401c8f7846884248b0a71405f39908bc70c66b6c995e11343238e84cd645557333700febf8599c741d29d12cc506d80174ddcc9cd1845aac23ada803b9f499211265bb49d479251e98e1a6c44ea65cf181ae9cd9213667349959e43b4541cc1eed0cf38fadc86f0b9e78d7c797479e43c55ccb2b302297bf1be1d9525f58aa9894e6866eb1362dc67b3d695b1352fdd74741f476cc72be109cb912a3de7926d053c92b42e8b41a69699182ad0586dc6f053b661de7fe2b0a0941eaab87d41fa99e17a75267e8bd47b92b279cc6191c87830e391082bcca4f089d5825a16d31e57fc35aa6ca3cebca3747e314de65a58c0a84b3147e1bea40189a30a41498e5e0b96e2fabfebc3adf4a5d37095b49289e0003ba36f8d3990eb17a46b83b093914dafb2cee693097e10dee8d1513ca14403dc31af7af2e5e56fe9ee842ff840e6384c74bdf1059d42480155f0262f909f74350191c7975130245853f18fe48c79a4eeb3a3d5d06e5c7f89fad9a01dda403df5948e6e9c48b0991226e5bf47644f56ec203c30fe17393d3815e7c17ffd9c7000eb3130114e05140a9db21751d9e854a3d64d79ef6971dbc2a419e6a4ef8e6efca454aedf63e8a5df46f2934007210a13676c5a349b84f44248178e3ccc52a470c87ec0ccd02598ab6a638ce28fb06bc369591e596815df8b0b847f19e20c394633b887fd955716b18036fb326d02854cf298a7324a62f2a337ba4c4100e3f33937cf44bb5802d0e6c4e9603e24b23156cabc9bccd9359809998ab8dff52d765a696717848bf2b8ffc916616e7d7d971435416bdbb9804cd0a3fe6342d50dc218eab8b86c31e9cc556d9626fb66332945e1dfaf647863dec928d5af9e72e716af7ddb3bac84967eaf04a0b7a60173ccd28e350a5f4b61dcb053e3c2d35f7f883a87961d10da7df291fe660aaecf664013b28924f449d6a454d4e2e3260b585b43d5e64df534611b929bd0ab1644cb34fdb66e53a022d58c415101bc11b835e7a21956ace540c39919aa4e6928775b035e82903df4d1fa4d2bbd158c00f4292bf91bbbbb0c280f253b08476736be2c247a56265131fba468788fffefcc9cce1e9bdf2eee9ecdca11767426745ac020cafac556e4152ff7e78079535936b235d4f0f3c937eb9346f2e2240deb8b496596b831d000ba2369ce36044f996d18e0b73850f2edd20f24cd1b5afef21a1453deac2aa620eaeb89e026f892c8f2ce0643efd9497c6f682911ebf236df78a67fe1a66d61c90d1edae0b3263e548722a2a5ed3b2f05d046864771e2a106826b310b9e64c63ea10d3c7cc669d0f06061541f24684af75aa4686953440562ecab134c5f42f6e27ae3d2fbf0111e9728ab1bdf1dd5860553826778c6e8d6e7b96ba2ccd4943a3eaddab3dd8c21f3dab0341536675e1a7f26ea15618e2627491c68dfb0fbfe190420045c1a790c2e17667fc4ece133e9881db916741e65420d04495b695f3f8c1ace915d386c4ef3e76c48f53684cf30967c1aad070c3eb99ada39cf41205609858bdf2b90d8a4c5e782f5d418ffccf10c1b43ed1970036f02d92e302d03f9e80be3da4b833f97c09858fda24d24f78357709b5d3b03899a9ac38694abab097e138c1a8b001d548d95a05840d304eee9509e6fce6580b121fef1577832fcde0a3fc339ea5a0b21f4cb21ed743b7b2b340d66015d9c729b020e01f74f104c0f8ab613c15f8fa9b64fc9d4e4b967dfd2a363940e1757339ddbbc1fc6ba05b1201b19223462f3ca901e2d3402e74fbefac4cf6b5bec2c3dedd1b99f452d1a4cd676a9dc42d1d4b025d5962d8c21b1cf6730423a1e4c6ec52573a58075523419b8b9b90d638ccba8e3c8365e2412ccf3a5bc8a54dc0d927f2bcc5ade0dd0b0acc345121273fdaccf09699eccba6b4df3c70e8a4232dc631b8b2dbb211eac3da4e895153beac374860b2324022aba0005171cfe6d9825831da123818d6155604b8c3eedbc1ecd73bbb6f3d766a5c9f57ac3344e342dfef762ea4f803bb2206d4d6609289d03129718bcba754721c9d41856b3fd834b1b5d648737bdafe99df2f79f97873dab4a54e74ca06d834b57a5611b15a165be20399e8457311dc4d09f0312d8ae8c278ea4d3ca4688960083610b72dfeb88dadac1949cf9ebb498d8b67527099254e30f9552df6c36372194c44330704d7083e7ec2956de968f821ab71de626c5740c117e209a080a6fc0ff864f3bc9d8dc87078ee0c91bb45a2845abe24a6c4ea31868e1edd0a156b19cf81052240662f261d2b929b9eb632a5c94a51567267a5951c1930513d7d2064958d18adfd21c7d3a073d499a4b709b24c516c1620157a331e866d1a9f808e1c1a63c865d73622fcaa9a1f0c4d3e9fff83cb866f5a926b1f4c3d7203b18181e438da82e1a334b2f1228915616a126b65a3f856205401b08316c28e8ed19879eb8de046e564769d32c86c0a84d5207507a769137a48fac7309e3912f368852cf76bbb04253a13d6971d42d9c7981a63faff3e001627e3d2d24e6d79de8044abd646e3a1ba6c3adacb2057f7a1282bad55e963fc332126c7ee24762d59b0a21f95ded9ceb0c57b973cb9e29e6396cd64983f47f81afa641b5a58bb70a0ac82b69faf6b0e4331522c2dc868341b6a8b014c65f0d0a433cd7f203fcd5d792373391cba237b1123679db842382622e6673805c2dcc8f3bd2688edb228cb416993332e51e8222ace15e353229e608b2b006bd4e62b65641ec48dc8d1969b4f1f5c7aeed17a693d1bbc1a6fc46d3085462e50aed0dd540078f6fa7eba8dae650f1698a574e0c05393190033721eb97d98088a50d56d9d28b307fb19fcccda7ef1ae1df98a698eedbb60c5c038201802741337ff178591368e4150d867de5d1fc9ff22091cc20a296e43de59d8fcaf689f3476653f859db0eb0378c759eb4253ef28348e13c4f458e709054e0dbcfb5db24c8acfcbc2de5d0d2654c7f6c25c31c28a1a40904d91102ce8d655f8b91ed60b35ffb685df680c7fce832a15bf8fdb0ed12474bff42ce8b83568b227fc65b4290467e067c80a14ba63ded203cd5b89107114dfaed650bd3beeb5c8d093795e8dc0fc927c736dd3b884fa1fb71374efc5f8a5451da03bbb2a8a9b61d68d933fbf9beb5b11d543171c8e5c7ee6703c71478e228df253772a916cfa59a03930bc4c805349051552322b81f650a180895131cbf94ebe099584a222deb25726827e2dda813bd4cf4af545510825bb383585b369d3bbfd798cea8bf876b67f83492828f5b844246d1ab1687104ce931258ee5c487e433f963ec8d9461b47e5ebb4587e8de195a38827719806c7695c87a305660df3a6256e2e86e13998d64b9aa819f7ca7de2d9812715b11eb32eb0dc89ebaf60437a7353f498eb855fefb0827b5915652078aa340e4a6e7dfaf4b2e8791345839e264b6c2d578e54f3b19973bebd1a8a20305297f2d396ae1a0a129ce708e4b6cdeeef4aa4642968f7bebd1ffb580cd75f4404f1baf6ecae6b820c71b507ec6f61521a400643a0fc6473e7baf9ead3029c75e69f033d65bd8e501a4393d01c2c627f1a10a5275f10903dfa2ed6907583b5f3a19d457946915010be7ee0766998bccd460905f16771b73d23d657c1155ed93dd62fe7cbcf28a4f7bd6a1eaf4903acf9613f9750e8ed519192d39a7a233e65976338ed867c1009700ad91213ebc3ea711974d50c5bb559ad3d8fc5f02d351065ceb0562eca617fafc87f02f25055ca21be1a84eafa8479a6e36babc73683cd8003814e85f948beb03d4db27f20c8d08d03f86e4c05010459cc03f70f58f9a3c5a08c1d3f3ce767b631173d114b38959e6423db0e8403ac8597b3d6ed4bf0ce4789ba3381e604f93e0d6cc1018da6a8bb5c194d6522ff0d18f67832d97033ebcd9f18e80a81a0611fa2057a00837e5ea4866c310c1154b613efb2227e538bfc6e8b8468f941c70f47d1df904b9334056d18f64e8d9134f147021f11c65af824124441373c7d47007366e9b55a1e051a5120d68224aada21cbf779a722060543480c63c866aa025b8d5172e601468d752519e103d10d3a9da89491c7e92f6350440ad44e1f36f5657779ab0f2a4c9200a33e825d61229b3fbe4aae5c785eb370b508ec82627e86fe4a6798a11216bdc8f6bf4b9afd89235f1076d454481696fc25949573c22c9c7d56375b962eab63675e50e30b89d259c01a3873fa18b44f147145ef43bdb269b349125b99ac028ac00bdc57d37d1626109940eec84345e1949ddd9a04f3448521f60df4f30cd074713d8efd56e86cb1a8fb21c95ac4ba98b6e5f6dd2aba54a463fddd96c2aafd0a915f5a6a82684d215f6e9a458ab5cd0ec34011b2d3afeb50ec3393ea4643772aa5b7ffa62affa4c133e4250b1f7c3a2763d5c85c4b7eb7e83e08533ff1c5919642438f6df0308382574f655a7491d95d1ac9c865cff5a03876bbe072b20948ed64ff09f0d5f79e43f2cb10ad424394cd43cacf5ef39c5b3eb662a4dc3719a87a145b0d0d6593d63963c03a462447ca50781e8f17a6b77c0a7bcae87c3ab8cd7a32632cdbab22aa7ec3b0a12823b518260dbee381317d079f63435b86921e7b26936e";
    }
}

contract BirthVector4Part0 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea954426c3f4a1623dd933addcbbdee2f2524b37201756f90d57f9415a34496d818299293c8c5d200db0608cfe0e570a617767775630233236d2c66d3dfa9ec4d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c003bc3230af13299724348936e9b919b8982db9e35467a4baf29c309a1a506d39efb1828b8682baaae177becdd1f3d1c7a23405533b54efde6b5bafa63182ee3e260031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea3a80aa22354e7aa920f0360e55daa9c0e6a8573553f36ccf9ccc1b153cbcdaf82a6613327de1cf01a4ed4ef7c7659b8bb753c20946d1a2a90ac858b60d73c7599eb0bda7f577688d1977511fa41fb5c091dd68d2ea801a3ec83ec8f85c79c8203d1a7863f9b565f5e107d1b02afae5084899f8ef54c33024ccfd23c6c35398d21d9d3a577da84e40159c9e921dda8565233f40a279895940e6d3af305ca3c6e659d2a5e4739150d32a1d408a4f5ee82fbba97fb9cc45d8359789f867d4ae84785c819d3be990a46f3a478bb245cb7625800e04867489cb39829d21bebd015fc0acdf646379aca8bc401fd837f9c92b33db4a9ed3eb596a6410bbdcb267c5a06785df1c70ebb243f3e2a63838d1359abbd494a8246345af19d0e64084e69b911cb108d07a8f7bd5666a9531eb3e9f2b8539c8f346df2a07c73226f8372c73d42333061332250b007826e14f2f08381507ab59452cbca831226a0bb5d25c0fda62d6f86596e5687a2bc4e2226d78ea84eb0ca074fe468bf37c854c7fe7dd385b96e376718d05013282ed3143018864916bde013faed62c1c863f420de3d48bbdea8d861fbf33b94d122fe6aeb3e6891cd44382fe94722800977dec9715825a6ea32d254a1c6558b4ba2ece3d58d52094c50a0772134c1da5dcf282c0eaa108ba5f0de62d32087a7a0de1584da9cbe05406d8b5527d17cd253bb6b59d760f25c88effa3d58cacd389c7e37e02d40dfa8e1c13cc57c5031a4aaff3c81911d8ffe4ea5fcad333f685dfba28fe89cadb8f45f5a0d2dafd94299add2a222423a968b7e09e8918ab7a014c1b47bef1b9696fc35dd638eef738dc2272053adc2b788f98ecc26a8e0b11a8a3a1cf2f4b52168a66e9da1add2fd4c0cf4a40dc7fbc04e8a73195415aec7868ad1c0162bcf46861a91c359bef514f1f2644ed65baeabb370fd630d90fcfd0f1f87e2f9e04cb1e25735d8829a19f345060a4f0b06103b288bce21ec060f720561c084c297f5146bd9c72418f5c6c3aac8fc075aebb9a6927c183651f5a762a66454dd97258c2914190f14923f31a130dad17c25296d04c2d281be33b6ebf16bab34f9cef0826ffb724527adebbcba83c6b7810dba249ce9cd84f1fa398762b32c218ab43167c375da7a43fe4227e6f89e25bfe0e190fe6e09538bbe22185311a8849d327db479ad21f305185bb3119797801f387b6e6cd3bae94c55f7a8b47940e0da02b48e1f2375b2931591dc4506cce72f9ba733489f54ba20d2b74b02586baab02b47bbe7fd6d5f001213b3910117192202b80243b8f9565ec9ee49156530f71d58148515cdbfbc549da4840bf9607e42a982a28e06b51019a97c6b8dbf10e8b74818a404a6daf4aa0b43a5d78d311dd18d3e61b48740b3656f6e34a676f4e04baa57708426fff7def30ec7ac49cd2533e44344ee100a97e1d451ef85539f20a44d3bf2d83a2b5b73b3631dac99198cf1dcb8942700883e8e1028b98d00133588a67be85ff760769ad40249cb27a0504534014e68b8fe0ab0d92a637e2bcd1eb45928a7c199161582ad188c1e8bb7bf6c55c525777acdb8bae728437b666e64f0e151f360dd3d3e1686e6d22fbfebe2bab5b159ffef8eca8d91c82b7bef02bffd1f9bb2c1040ad5a84c803375ec42058f5c1bec7be35105d6ed4f7cc252dafb548e64e50ef7a4eda2b25c3da6b6fb4cad83978bba133afe6fd9f99c16d28e9d52826702298af59f1f4e589bac34fe325ffbd578177db986b3a27f34767ee866750917bc138a1ab99a729dc351c77166fd37a467d9a1ad82ce1297af65718ae26baeba4f46bcd5e714a41075327ceb0be59bb27979c470666bdf09001c483bbce1d52ad71b200772b77a7090a7a09a701738ea532a383536035596c203be700171879d424c8b13535084f80502847e7091c41d5bca8d0e7fa0b7c51dfbfe96ec0fa590d58fbadb650f118019b3154b1a34be4ca82bc3488ca349ca1541f5506d02911f1b44eb7db3b5d6e4680c2743acff3ad289e8a69586374b6890eee90a1b4b46828cf7eb88f6390c0ac5c7c9179d548a20008d6f05b1a99dd50ff23f2cff8f20efe0f27e075375f6b7139ce5e2cd76a3929da9741e5531b179d6d882d0976040dd069c8ce18ca4bf693ec680d79db056068e21f73c477acf12a5ae772b27f7feda7afb6a5b95d9f1776c359523b436302612dde753417bd5f26e9f3ed761273b9cbfb138189285970d62289a525dfe42d3e416f02880fc2a6d51d948207cecca3e2e8a2c88ee4b6e1d463a916b5a47ad49c93b577a7446ddc4fc04e23acc409c6f32961a758f07fd5e7bf7791f8d44d6a732d4d780f57a1d4eedd2d0228e95a729fcc05c1a20c9fab03c7edab1ea3a03095dd2113732cd554e8ed361029ef6e818ba25ca8bd5c12f5fb1fe0d173106e1f936b420edbb9dcaf4b44bc99e885f3e16fef0d3dcbc5dce826864953af28c81235f0b04c3ae458b1a82be190cd2a6ab398a7c82d597872d50dce9d3f8d08d5c4ffa55a781c6535f48c0a2e463a59bc615ede8f9080edc4b6b763de81b203f9a10681a1e60fb5685081bdbf8e85df2756763eed0bac2d2f831e8a6aac3f44c774cbde5f5ce377d2f8b6a362b00ee67343f5e25365a53e9b21305fbf6ec7ab4b4d56844f21e28c308ada4da5f52da33959ff86105ff93cdf00e59a807bdf928218751cf7f46301a1d57762499171f7390c65b3b8efb99c9ace9e8f539838ec1efd0e80ffc222698b4d0a03e33b7d17400cba211bdbd6b05cf53733cede6e079a6debe3d268bcb04954ce8811e694e66156dbac2c42f26603df06101c53cfe72c70f6a2c4f1aec46bec2c63ef89122cd5f3b1a518297bfea0ebee0a2123e65bacff43cb335fcf2baeeb4985705cecf4e5223ed8ec262cb59f6142f424ed353468d48ae7e0cc79c576affc2fbcf773c19bb05134cfa3d7ea5f04a624448ff2bf6c8f108c18016a473d6af9b9bdc15148395b8574a667b4ee6abb4815852cd4169d47d973f4fd320d94945a7cfe87b4960bd9b3d1bc617fb4ce02a00360b2be45885051c440570711bcb6700833fbd1c87850e76d192a3b98c54afbbfddc002afac9f84262801c580f9c9bde9461b83cf1f5bdf7683662d4a3856183e86c8512d9cdafaa050fb2ffafcf37c27131a6ea1e53e7eb04b9c1e7a46d63d7156f371cfb4e83561a086bd33a01d18d864583d88c45fb1ebfe01536e1c65e1a1d90d437da7c7db5bf22b78c256c763fb87ef064ff6d01478efdf7d4a86c7aec0ad79d2c016ce79ab8ad025a2b0502da55441148ce90348f32e3651fbb9b965adf5d53a0a7a4eb5dd4838ca856062da362193687b0bc80fe4023d189adb39898a48b02025fc9e7f97b4c171cf351b3f217b26bb51ea191f0f20147edc5cf29a6cf3b8e999014aaa63b200c822d6bbe989603746611f225a1b0f94a2a5c52220a0e51e117ac61e3b4410f4b64001c15d178997dbfb9b395c494856e70b0712bdb7c1c9f247c3e20914688cc4f2b0fe7af52e67b61d1ef1b850a835f29a71635a1ceb50e56a4bc9baaf2c40cf66e4e02b172cc5c7e57f4f06f03754451d2f85c1d3b9486b5909d55d9b23483cfd8b88bf6cbf6197eaa889bc531519912b50e2c17dba93f6df4571bf55202c087e84be8b9dfe058662c406c5c2ac510ab2be5314b94729b09465808dc7840cf37492d643c28a7b057675a55e68ce53898ef9412c4c2fc854d375126221ec68b29faeba648e6e41ab97abda831a2cde26270ba7afa5aafa49c337d458d0fb80bf02079ce47280e412df80b7d15f5b71bcc87a3158ba84861f85025d391618c0b307b86550c15d2e0420996de2f749903dfddc3af68de53eab4ad30c7a1110cec25a95c91cb943c8ad4332027027859f08138e61aa55160a6e072cb3b7e36e75aeb18050e8cbef40390614b3c063366c72d9c5629212410ec362338e5c2289cf23ee9386e11ed721bc567fce117d6793aa20a490478317194095914ff7ab189365bd1a7bf065e9d7abfe35c9e90f4c882fc1c0c1c16631bf797bd506d243bd37848a3dc256f4680ff13edfbc00fd190c516c65a493458ec48059de684ca08e2c8b0eee76dbfe64160abc38006ecb31a0fcb3520354b383963dd3f093c9bada9ad8f284e35db3fe6168b300e6cd75f45e6fc11fb471634c69ab5d7f3a73a9544c39cb340520e4cc0dcf625a9e1f810e9160c5282772ba9e9f34916f623b24710b605d11d33bfacb9e1e9941cdd11c1cb2e6d519e76294b671293cb31898c7936ba1293171fc5f07a67d34de4839e70a1140e082e5890e5d6fae305699ed494f8fffa4250a9f5d70d643a75dba478412a16e5fe6a7bb799f82bb0ffe6ed28774597ccd44dd01b8743caf7733167e5ed3c3bc68b383bf12602fbb7f1b89fce505fe04aca5888798c166a18e62b543741ef721dc43bf5387d4e284032bae2a91c283bcc2d85fbaf1dd677f37c52fa3b6af8f8b35a5ba39a0c740397fba805515107728cc4e1a50f8940a132e5e5c42dd15f7c0287178ed28cc8219a9a2063ecbb7b70246dd73ec74b1db4775b1cc6789538a2662e4ccb144c83831f07a98f0c7af4d98755b9fa7993113df899bb284b6f1637356db78f973443892a174c264d076de0fc1a07c636d7f52e7b6128308b1ccb8e1a21e26f29b1a521b4b665d0f52efe6dabb57b875dd7dee850a47078daf4a3aac17e932bca308e0815ae4d46f1a521517e60a669e0557d92fbb2d3870fa4a9842a4de19ea1ebb49ff79a3bbbece70943db233d35348ce4f8bbe84426761c11e5470786ed743fcac4cdeb2c053ae16606be4b238a690f58b06490d53a42798987520da8380ab00dd47be40069a317af567e4af17fde17f3179e6cfb429ef7872e44b8602826558486b890594168b103dacb0c36f65e7421319308eb4f1703908f33fc6fee1c10bb619b1ccefa02e5e3ba92211df297fe217686ffdd5f61c31d25179cc07476ccc7920a576cdb74d972db292ba26ed583ffcce8eb79d3b572ce74495e874d0cf0b4a4b32bf5e537d882dd6e6fa6759756f4b092943f38011b9b0729646a6905750861099121715d482277f40c3434131eedbc5e70d598661d52d0f8202ddb372a0ccf8a887a2b2348985a703c8b3cf74479aafff4ac8e2c1a017978caf32f5f2f0dfeaa3ab04ca1c2723176428457d3a441c64dded4fe72083b20ad8a315f01e5ca2d2abab3c4f5737886516413db88f2f6617ccc7cf4e9c8b7ed8b8a53458e5b2e9735ab869b866ca405a474e4161e5db446436e41d277e4e8f0e2554831f4624e588a3f07f4a9d4356210968c72b7b76f7af4bbe7eacf1a30477c4bd5e38448f7ad1da90442d6cddb6a7cb5629f7c7781563ffdf691fdf9e3ce080dc12d0472c542c39e03f94c5238e90e39fdb920d0f43c6f63d901d1023bfe434106f8fad9d9f9f5530ad260d2c0683ce341d9f032df3c9be279c52a3ce03ab77f97d475303aa4a8dc556260e8b34f4f872ae88eab2829d76f7fa14116075d329a12489e0871f7833a00082310322fecabc58839b765a66cd0c29efafff23d7942b6c28d0fba1d84a67b70fb5829ed8040b38571b5133ea0574c85ecad721dd676eaaf0757d72bc211457c34ae1a4164977eca761a6a1399268ef9df83c6d9d85923d9b09c58dc440d5927f19ba42765df0456246ae758b7c02bd81b8e9b46ab8934111803f5c2ad0b92dd9a6561659e18d81d14c1d0f0f69d8e426f9c078b9d841f22b224fbd5bf82443ac4381fb2009fd2e90bb3ac7c0760a06207c40fac94b0baa0070be27b3b0191bbbcf3cbbaee437c7f5b872c86e04ccf4a0deba63a55feba1832b0927ba06e3f2c25239c3adfb7af5e8b77d6016760628b3b07dd8189ef4032cfe9b9920555a874fe200fa6a149a0655ef37a88ff6d693eb9596bfd95db718d63d35b0e311d40d8c4798a20043261313ba6db8bd87ba1e9e956b0ac3530a73bde22a1233111537e0ec6a0cbca00b458c32ef1603565918cfb6a94b650bb5c371870fe09d07689bdae91f8c4916c8e7efe06b6eb71811113190c0d870faa99b6a1c527d1480e6796b573b775967c3609a4874d5577b6aac129726178ffa43ce49b1bf6921a79b5994a4af642021feaae82e7d620aa11fd01d06b5b77f4e8f0a7e222730f195ad757bff061a455054472eee12d928937db520926b5f797f74ce5c52e1921ce00145bd7842b0cb7bc15fa14ae83acededc969e776ec0c219d1ed623d1301c5b1666cdee41f26cdbba3ce80b7aad4a166a0b54723fa707b6798281f7632379ffdb2cc25ae2391011f2c15920915a45861ed9d16a6d2819f44887b164b1dbe4b9eea773dc812266af827d30ec94de05a3ba342c94582f1feb488538ce7703639021783b83ba9a4de0bf0e5804ee217ebc5e95157cc5140d5a1c42961d70e8dadafa532d596122d30033b5e4e6b8ea310eb060093643a49981195dbef1b63e70821604fc8e72c277e7869455de99635f48cfab2afb6ddf509a29978bff6a218794492a4dcfc999c88568842b3613baeab6ee63b10ae1ade01938919540b806f3b3741828e3ece4e621cb33875bc8f7ef34432623e942232992f0c3899a794a18be61badde1fa426d00b313260c252c865ef361e6aee3a46f892d1227de1566b162207996c57765204dfb769296b5b3be0feb5d3ab516dab69de09917b6b6e64c2e5b080bcf67d5f72c009aa9ae334e9219cdf0fbfc6b866e7d6acfaf948996369f1ec4569c2f537fa023dab16df9f87b535e8fcdc502333977c12335f53952976b2dd9475ff971c24953f38fb3bdfdf49fcc93a2ed251203c9d19b55c3379a48846c903d294acd039d3a2cb89464a4f5d357c05771acbbcaa521e660056c016f756ac2c732c017583bbda85ac222aa0214f0d5e70e94171fda3ebddfeeddb7db0f9507a8d0607889519970a185ac0ae7c417086bcde15ce2b1a1e1534d67777052686d416c2e2a241025c369c8a8086308602eb94b724508862ae85c3dd99d19ba2d8d31d22b9ad50a8e3d23096d704530fd4578c142e3eae05a55e85837002592d204990d066795fc35b1d69645e5f334eb7f1a13a7312c91269bc23c79d90a5f559269e8785d6fd93a77ac97887ddff0ee7bb5e4e04fdbbd526cf0e631f7909d7b22c11c097979a6d5d2d6c680cd6a629c001c78a37210632ac557a4146c17e773be6a1611a26b0b1c3dce5c66bd937b1d2d3188a3f82ba7e2b62c807c83281156d87a2281e2c208900deb21d9d2d36d6823e034d96f805d73185ffdb71df3880a3349e5ea44fb7bc762fefac5499093fc3be47acf72822f171f0b01f1504abdd846e6608e06bb40fa8dee772ab8e7ad1dbaa1c68ba84fc55eb3cd227604e1a0f70a52bf0634671cd325010e5bf1b282d364c27471b938e3a38bf701cf59dc29627b9ecf19885069ccd60650357e76d492e463348b01a8d6ed2fa27b45f98b08080404e231b3b680716b59e2688534401e9f3c81e1ced47a14caca2973a95ff4a4e9122d5fc2dded851df8f51b4662b337d893561e284ca14478770f950753f416b8ea430e727ee260809f09a40837eb52a5356e50649202201b5c9ce6f3beef3e5d97b09b8c531c3bbaab1c316904b0ed0876d27c9e6f66bfadc0b436ef8728f55b91733bbcc267d4197e03399c94e9827c8955b8b3489517a3967fd895e14b8859e6862db9ad7c89010abf16d70b8ff04790aa945b572d5ddb067e5a27a1022945678874c4899ce6b4448f76898c913c86b57573fed513fabc4a0c58a96e06eb7242f775b3f8fcf36bca32a6d0f706471bc7da14588c90804d21da3fd25e79b7c3e5f798b51e77d53fb6c52fab45c3b587161ab5d0fa70cb62c5383dc13542651228ec7e29da1ac9d251386a3bba2224b11d5664552b883cd9702c8f10a26ac2a13def42a024cc5ec0c9f497a3b63c48615687ac1f2310b578b0052d7ac9b3b89d24a4572878d75742ae22851314b1b1e9a13333f2d2fdb5e2017e5d9a84d5abdee23e9fa03280543b358e596c37df36a25b0a18b219c15b03b4a3c33a922eadcb6cd64632506f9ae9633185bc83becf251c266f2ef4ef498aa9ec1ccfea2c542eb2d90af5b8fbae8bec17edbd078277fd0c9fcbdd1e4e93818f24b7d69d58d3d83c6f67be2c969bc7976d1ed54a1f5a0fc34e8f79278b821f3555925c81b388144ca6bcaf89d54997ed9be263679a33f5ca167a6c028c6011c485f4f6aeb3e0678fcbfe77ea913555bc4cd127671f518c8eccb64a76d07a8f781b773cc8a9de3d9b80c827b285817a3c1eea554e25e812a6ef7634e056d325ac2bca4a1c3a00035b01388b4b7da9b8b3f65a990a7902ac1c2ddfe2265795ecd021bbdcdd413385994f53c890aaae0eb55e89d2ffe1414df9e448f50e96a319c5eb4de38f5ed42d9ac4e5207901d08dcbfc8519580887b2d5a5f208841fb9fa39224cadb890ea1d4bb6822b24feb638b2ec46b5a3bb86fda05277603be2a99938a3c6ac68827b73d569906ee8560c75fc645bedaac4e1848b52b542f26fae1e5620afeceeb632db68260f95e503ef25ec9f029119d6354b5928cfef6dd9539851385b181cc9cc33528baddb6f141dcc954780ec8f563c438b3b57096a81638ccdbc8a60b70737a60cc17887280750a2435da63dfcb6528f90b21fc84d9b6189b32db44c069375770aa1fcc5dc2af7b31bf852129b3c889f93c0173899ab75f4ccd3dc27c8187a5c964aa41276df647626e9c6f809a9fa44f19124f1e191f13e8d191134faa568de6fb11cd279f2b8db699685c0ddec1dcfefb0995d71709c6b67d30fe665891171c68c76082cd122bc5cef7274a6be6538dbc2e4ce129fa986dc2b03c0a10af2a1d8d209a36bd9f7e6b0b447456e462fa0f3e07b9353be89639c64321016a83accca02c71b6639fdb61b319cfcc1ca80cfabded0a28b56e8a3c88fbdca5d14b735bda40e277e070424fb306be16e8379ab6f66620a036a8e0055ebf3fa9cbd1b0ec564d53802c810cc41a8a61c54ad11302d1fbc550f97674985227bd558722fe88a366107fb5a21e19a4d76ca14fd16dfaacaf8b9ff336661b1d436d5f2eb2a345a966b94a634c8b252aefcb47d4c86756cb20f24c9594d035be5c4043966a53330c525d5a0f306238643ba2575e361f8d751a846d13ca2f0df11a27b9fb5b518d2a62e4206cabe4a3c9a621ffc3f2c1c4c7ed4bcd191d35f900e6fac54967ad54ecdb00871ba5b7679fc7f72561c0ed1ba82beaf8be613e68faa3f83f48472618fc7e0e8a84c1b5c62fc96b14e22ef31f350b940bb0db655ef2baec07b4f5fd2e4127bb934d4dc2fcd63e40ade5f892193b0b210c0f76955db7a64334233b6a6fbbec94d7724618336122df560e65151c4d69f96bcbfd8efd0dd5dd6576c316feca35539002202927074a82cb45463441c967f1cf4685da9a2956d5a62602e755f8042b17ac0fe8abdf1cd8ea11a6b60c4d8f6f86833bba8ba76f41323bd2915a02da3e6b77700c6dcfc4e216752fb372971d1dccdac69513fd15691419240a13c92c72d19b97c8f562edbe6cd9d937b4a49ceb03befd980c62e95e3d7b2d598a874f8cccf1da31a8a375fbbc80ec076bb91b703330a357b8ff26545f7e7d8595a73a535e1fe3aecdfcf6fcd413ce97f505d1ebd6b2112212b376db87926332da40d568b9fe45e40339c5fd888013fe4eef8e3447dcbe9bc1d72391492e080aa1140a1b79e41429fcc70cc65605288139e8c8f40d2ef26585852697ff161f9ca79149136456d5049c7516916357b33885fbdfd313e7032143693e3ddf4a3d1ae1409eda8d9b59692698fa4a749192ef91ca6895f196fcb8ff5ff2deacca8c782cee38911d929108ce2fec29ae409981bcc1993c91f73acf99ed3d2175557ecef26f2d6fbb7e4d73b3b794cf7b1d38f72e1c31e848fe4d377e4168caa0d6d54b11f0dda1c33dcc70d074135f895b49e49c0f12df0395b9799599e783eaa3cfdd68bc3762c67bcb8d4d2a3ea1dad1fac68363f8f5b958f6e9a5db81069e429c5a2f27e1d5a57de9109439a1ba3be724551e2a9547812534d4327f6c0705f6cd8bcbcfe9870f9502a8917a07c9989c8cc15f58697976acd420efc005b75b0a4e0456755181bac1d6b20a37d76f4da7404427d399bd31518c9c7477efe114b69519624eef5d2b7461ae56e29853f72f5eeaf7595280e6f229f0f09c6e4f2d9ebb4a956b7dabde3c29d179035dc41158325b9fb93bad0099dec46c46d9f0579e6f5cd4b5465244a00a99f1f5d7e9243c2caf93ecaf67555bff591b61fde779d7abf4463f52c65d5447d70622f1028cced5dfe12ae043d2ee9b584869c54c02da09df1b3354764d7c3f5217b257a2ff95b535f42857c3fdc2fc8accce73b4e72a3813814524ca16781f3cc22a063c7d229efcd5e2da05ae62d01a784fab0713512d2ca47b7800a7d5c55549029fca6ee32ae7fc5cd876eb1643c3aa548d2b0aac03dbb3b61d91e8823134a714c91820e5d87ab453d0baaf2635b69ac38a0582967a99e6f7edbd9e3d2d9970727d11e98e2cb70e85063ac0e44c2dae4f7633ccd6f06493f2dccb2ab50a979d6838f628deb8ee193b56287b207b44a91a1a00264a72b6201fda552fed747336eed076e92277229ad927a54eeeda7e3e9eebe657444f5e1520a7398c15841cabf618f71d38f741c8816c09bd981d58f71fd0f49cd21a8fd6b8ccf9014057d6ed8db4f92873fd4f91ee73d66ebbd3c2281bbc5c297f66ab95cf807a26f2f1721c2ce0280f72251b486b23c966700dffb78b7f9bf2499299a04ed055d83593769d248f2f7b71b6ec90ebf06f2f65efd41b0c9a3c108464e75ce787690c766501370c96a83991051fdcd186a566519bb2fa9df836f7690b5c99a633f0b6b432d6a92bbed42718a32b7d929f18c4be6482a98303455960d54227b7714948e75715bd432e2a594362794b55c0abf07b53bb97db497f9c444c046ae49ca55dc7ef20a4bc01ecd6c96495342f3bf56f9ca022da2212703d92d14162adbdc804edb99a7eef3061fa8a7944eef5c6d869cd95d0185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af653c114cf3410343d2107f955ad92960b98374927512ffee09288c83968ecb6c6200a3aa3e35fee0894b0eb17c2cd3361058c3f36ff21f8b62e08cffc07158c1d61fad5d81614f897da52fff4cf636e39c8c03416f1545a875531e7ba82c81abe9e55dee71057e4298d0f9cf5e43fd75ab6cad92fd197bac72984b3223ef741315c02b3f146aef6556ea40aac60425f1740f644bd9807e6d891b98902a223b386e286924eab81ddec75b1315a18fce756f29b79a215bfe505a3e6fb01e579e0984e3da3cf2d598763790f40947e1b419767497483c236b49094aa01d155a846c6f90868111037b51daac0f1e7fa745d2d0bb57034eacf5e54c3f206095a8dfd0108a516a97962c91582fb03f1cb6d67caabcf7c59408c2ee2e36c269e836d53a28e4bbac77d6c0ebe804e3974b6814821fac13722037e8e8e6371ac3c893b8277911e340b52cece27f58bf13d53e89ed8e5b75f27ec28833a4a331bdfb41d9a2b997504e8d0d6381e19759ec0152175ab91324d50b442ddd6fad2a487877baa3e6211f591319ec0f7f2b81a200060b942dc34e7251f90a39008276da497dd15e817ffa82c9fa424208c4eea8c67d6792294c135208ae87e686b7402a873414b6d0e66628f0708cf30e1859c4413f9cb968e8d9894580b7a618d54d753f8e562efcfda23d5a8a3b8f8864d50fb4fa592ac0b36419d72ac23d010111d3c19c9a6a68865b1b966d367d1be2f9580706c8c767c4162811b7abfa0340fdfdecefc34540effa7af6a52ea00d22fd46eef62ef9b2c45f8b0d6c8c39daac23fcd04f4f7f0d1e21a84abd4f7fca80266240776478964158720d6c80d7ccfb7f51b97f25a87dcc95828e595d25d914c7c5e7691e6b09ff5ffcdab5fea3c2131069f113de53788c23d54775643e48a464df38ee839c904adf099f44993198ee1977cdaf4a92ccb642958e71ba42b9be98d87d646a8e3b2632ef044020e3ed0d641d1d0e53bed148eb56a50391e7e7fc9114e6773f6eecd00843c6819e64b51d7b90c8e029934eb88510a13b760f61d60daf82cf3a4e5603b521dd897b6505f6a5c4e0b889346435e0ab22061080d835858afb20d07eab14586a7a8c61c591d45342828886a2cc09d5156c3a1a3138dbea44aa8a4cd3acb5ce35b28793de053056982e23e134099441646ac6e38f359875bb4d6a034a1f68aa5c1d73a83b42385cdac8ae3210773aed94097ad7f4c7dcb863ef6b3ad896b49089a1ca6143cd8b93443c7ed16153c9ae5855a533dbc61661e50ba2550b61d37cb85d751012558a63bf8d61bf3137f1bdfa3f9d2a828704cef4f67b9c3abe8c0ac8d82757b2759620bf6a17945ff4004c42663f01e10179a002c4065a0ded63b5d44fc78ac8a9b886d6cc49b53f26faff772499e1c419737d05ea86d4679dae99253e670f28a18551111bb28f87099409758569885d4cd5acd525450d4286a085cb5a68c23e1094729e61c74d48fbc507062d27dfacf4bd3f342b1efe788de2a6fd14b9be236e93349b89783dcefdecc250a15818d6eea04ee1e762ce0bf2fa74f7b54ae7fc528a45c74866b34c89985f1aa42e8390d93923c84414ee4f964e0b34007b84ca0aa10719e046dfec026a6e9214845a684426fc8833dfe1126ad881cd82b10e172327b4c8ab17eec1d048f450493c096274bde5fa7f3d5036fa2c7527df078c65f6a209425fb76a0eff734b5bae5b3c3fa2bd44943970e7a0c6bb61ed2471dec0cce8eb540b09e610caa9e3d327a14d449fa1733a5e5d4c1a3dfa35f860b04d953c9963332b2a26e7c73a1ed9d588581e982a3e608ca86aa84b5f252af3d573da940cbd8c0d22c45164820f0fc61607eaadc46baeb66092e9ef055680225d1eee682a8ec64c2f16bbcece501b19261de7a2195aacbc1c2df7f76aa721b012717b31c9125195294a46d25a10002d78592fc48d8a1a5687af650d48ce6ed9fd6f3c668c950e1c2c510bce07389a04b3acecc3e2c44b2c1770879f637d1c89f96105bc2db04b750c6dffc54d08a788eab0bdc70b9918f45a2b36a4e65fdfcdac7db5b12b5a99d974c8d6fb70bf2c0e82b94ff0d88150d62cf6addc32f9a1acf4e2108090d64c9edb895d453258b9d59e7d7b637457817f224cbf89c2158d499efde914b5cb2eec870db74eeb834aaa210c5997ea442a6a43a6e4d9fe95ed725a0d87cad503e656d33c3bc0f326c3cc46e5b089515812c44711ebc815f7d5842c092b406ce37080ac681d3e5ea862fa7b34f4735b1481ba96c32a087edb7d0a0506ee712ae9f9b94452809dc0b378a1ff2e0e7dd944d1ebcfc6c00db47eb3d49c3e659525deaf9e76ccca3359fafa909ce9a5208dc77ce1d71ea3f50afb52aab02f0ac850eb110c4c54826169137a64b78da3435ada453098cdeac30874355af0121c5043c6815a3544e9e5dc087866cfb8e9cd2ee52777b7458bd7d14f76afcd4c210364afe0daae7405117358982baf8f49131bf5d786eaeffa41792d21e2e2a3673256601fea3db3b6598df2c51bab9aae8e854b3c2f75ba60b8f660024a71e195dcd8342d0382f708ffe752335739819734d27bee5521de2d016089c56d2105b782a3d493442d00059b8b475c4455a7a2b7a60ff065058145accd91d0a17c6c0d7f83e4ed58c319809dfb4faa82034cd6d29ce2c54fb8ba5b5586a51feec71a32af5f0886d7d32066367de6633478e85cb0a4b6638d892be357c96912bac68a6e0054a206033943373c7017daba327f791b2a95ac102d60f1ca3ce423bc42e45085283b07aab580d545dc86ab148f726e10155dfc525cf3c5b4204ec383346560f2428c9473551702b69be8bae78601c129053abd9fdf09872eb739e3b93fbab966ce5ff17601e10a55832aad750fb135eb3959e578225ed15c2c286ba33dfcd9636fc26adba5df17f3511c101b5f5415b29345d20b8d8229db230bdda79ce6b80275b4fdfc8e9786885606873dcbd6b4a3b96d352a7d5990c8bfd7dfd6b97f76e03911349f5872e36933b7b87ab1d5ccba06c6e86717cfbff2171a1a765da3ad9d70dad21dd79ea8c8106f8da91bdf705382f893a2fc1bd50256018a0ccc01405efae320df084746e84c5e80bfc3d25de1c4d88eb9f3c320b4ddeadb35cb36b88a8d17c108b8a885a5fe79658eab481cc7704939344d5d96b59f3fac8f8c2c1173ec71185c4ab1c63ea4cd70c0ea8d080de64a903bde2b11918a5cc4e7ea2cff2b6fde0b2e53d5fb95191252af72e07c511739397963caade3a1a4d2e98749f525513b6883cc79859069596bdd081dd1ba20b82a4179151d81696d1689c9acae3c72434699143e355542ac25037fbb3ef6026812c941f2b73d5e816a28c5e90f01c5927f77cab22d910e8a5295d789ba7810972ae1f5327928d8d517ac06fdbec7183838e7dbbc7e2b9da762d0322ca2adeb1115297d31ddb530c80d73e68e852be13786bd4eabb770d9d4e73bc3488d83d9b76cbef87ef98c82167050adc0d3ff1735d604f147b8c025f7f7a682f9528ffec638b20fd731dabfe8bdd4f0aab609ec312ca9518d8fff48c46e42f527b40cce7a7fe0627486ac8f4ddc5c956559c6e6139c6b6a439f3e5866eff2140e9c8044652915c926c0396b34a9689986fcfe20ac1a07a4c0f407ab4d1fca1ce1a06f39945169a0bbd42447f91a3ccaf5412e292c494426b4397d448e9992b0d6bd354cb97d6def707312487f9af362a18a92ab30208ef7336e2be006b80e57f9606ade33981adab25970e1a8d40b150481200335963070d40d51a167236cf4c291d6872f0293b0de2541da5b8e67f8620f1a345e6217ac3634fc8f7ee95b581104f05ca4d071bab7e64afc817262a15d53507bd7ef522290a89f405ed58688d4b8e96bbfaed4d6c0e5fadfd2794e9b804193f6982953d96ccd2e680f11dee6c92fdb8c908f36352cfcf35fa5f1f9b080e03f4e1812a8e037e88e290cfa4ba415c906c632a8a4497157e698b786931cc86de7463bbffa18ce8f9040c0b956aeddaa7c68b2a3b4907b3ad4840fa9a9cbe9de305a10d9f15afd891ad48e5d00845bbbd9a58cac1ec56893e6822107ea5329ad95ca87877baf1118f648e73f8f3469a164010259d6266e3a5351eb955a84f9a6214a6e1632358593676901f5b21a8d518e829b551e0c399ed9a17b7736ca3627e9393190eeee2ba7767761b857242ac1f15897b2be4c22a33df983b18af6ca9bef23ab47c9dd13ddee948acb0cc90fe4e49a78f4d76ae7b41a8c184f238686b6c3d357b7eb1c9f9025c8b8c30b7aa94248c2762240f75ca1e834f23c2c7456306fdfa95e977e1ad17168b0f420a9c2be93685b6fc67585916ee06e3944162ed07768f848e7750115a21b60caafc17af2ce757f0933f85b40ce2636dc9024c2d2311237893f48f2b8e790184f692c8d0e604f7f56df27d7dfbacce4d2359119cfdb2b98ea210680b3c840519fc9bfaea487b45d22622e30ee2620538aebf6ac7d6392efd6c568fd3f18a50b64bd73d3dc2760905e3892c1d421a941c532399a1285bf632627d64fa27104b5ef9c0490036909c61b55114ae5bc8cfab39c6c5081c69682397fc525c18537658b739f98cb4e15635ca4b9ff5154c8104ef7fa5a7f4dc521faa7973200e10327f1e941cd8dd4de70708f38d5ab1bcd65f2cb0be3b0d74d535a6739cc377eab094b30b186418cca12301e5a29fcb55e7369056fadb9bd9bb9ea7a5553a80fd170603681151190aec187ed368ed666238abd9a48d97a6aa2b23dbc520a380f62059b8be7fdf74d8114efe4623eac9ecb4b631ca624dfdd1676c18dc791d6a8eba46cb5aefa0466eb0c7bc399f7469e361ca3c195e5747e39e135e266f0414d16bc8384c4f0ed2aa5542545410af4e14f13740bbca6130f37c4b5aaf1853e801516edf36036cd3c91a3da7fdacc0ef1c2ba912de1f665af7f17be6840d9358e1970be6f74e390e83b6d6e72634f9cba5c92c3624eb49dd94ab75ddcaabed7510da97837a2956e3cb5334d0834749da4e5cceeec9a3fc3856681f90b7cb12bbff87287c55a0e9aa8ee8c08a499f39ee3d6f998436497c62bbe63ee2e192e97a7b4a38e166a8d537238c0692baa2fa08942795366d2ba63bbe814e5c2e24c5977312f3ea21f41ff40544c3fc7a9962420bdf0dbbeb17eba4f912d608b60830054ea5d95a4db410e102a16d14bef14f4e5d2a861feb7fff691058146b6f41ed317a95f10b9b33a4f1495856805a68302a681b38ff1c2594e46569d4e773a696a55f51ec837f9c742e01ae88e644b6542b13673b9e9a8b267d0ecfcae214069d860876071dea84a93df7f2e2fb5492db706147655ece569033e0ee50600bbf4897fd127248d99461c8e377926841d09d479291b3d2f902535b9ebee625d654ab56c3a25b4912588c42e1e0f4478f47779acef17bbc309b1950f704eadaab5794f8da528e01f9a22d44e697b3d750e65d135e6bc99bcbf7228dfba60f75de703dab948cf492e61d05e5af16d749f7569ae6c14faa9edc907e976d715e11f5550af6cee9cbfa793afd996d7af2d4c8797a716052d442731c60dd42ad928eb8ac4da85722f7bb33a4a04c61285dddf1d465421a3b5fec8b37ddbabe183763d000da5cabc773d001f80b343d6428eba4ce31a3e0101c2e245d193a9e36e1b8a99960eb0bb56cb0ea951cabef7a40944186a79f6f7fb166b2c0ffe165f64ee34d513f03c42e0704758834d4dca37deae28104e6fa61a7a92b38dc18e3810f3a59e9eedd7b639d081c94170f4a9d92295b1f83fd27a0107094351873b3d204194f9f93f7c38fd992bbf848ae2f773263a5403e39d34d3f49dc4e20ec0db49d2b43da4dba9c156ea2cac7de0e8dcb5e3a8be7183804fb2c1a5ca4a0579d6ca0e1ed3455c008527008cbe9360d4a9183e7a5429673b5d24d73614aa422b80be477bf491b0d369368f78315ed21278035d2855ddfe18c1e7058fcddf1519d945910a4d5348b6d77bf188bf4e603d57a94a758c14dab31723457c0877e78609a528b1d8e1bab935a21c2e2908ef3f5cc64aedf9e9f1f60b49eb0344b8a6ec3b78ec97afacbe929d68d8f38aaa8739625a22f0bd575cc2e9be64af32f58cce69e2e64f4b9c93e60ee2d3b7f9ba8fd39b5bc94f4a788cc422212bd671d3986259d99c7ecbcf5751666c16bb0f5d43993806d871b14051e9f888a2e111a81300e0c188966594a6de87cbe7a0faea9c44e8a933dc000c2c878338fc811e8d0b99d69bd22cbfe2dd1a4b04f252e2d3c81c30b034eda43f28c9102ed497a0bfbebaf9722e220ac22e8834516440926e742e2cbc4de154ff3ae9eaf03f2f9f1bd3c930c75750a15a5358ef8cfc86f8181fa342099d9b825d7f8e45a20e7e2e95d443417d098420d62d120a5457fc614a74f3df5f84340ea57b5af28bc381255af087181cefbf35cfeba3812b867afb24e8bdcf759cea25a855d74e690ab26eb9389eb65d30a8d4c0bb0bdee60f4ad484fdaebac90745a4679f038628fabd57793027015354f850512f923b1dfb672971b802478cd8a2a746b383519ee1c26fa7172acd7cabf8db000efbbe4888ca78da9195aa1a18918d4a7aa00f70b12be757fc2900c77158a377065fbef79a05a6917b6f10373c6bd4381dc4ad20f3309be6aa8b306e772ba75e341d1aecb1eb48c7df02f14ae59a727a8b7044bf6cfad961c8f39410bc0f93e39e65f864401d2910ed60056aae170c1ad794829183ccb06fcd3f2c4c1b2846ff2537f6b70195adccf35f56471c5c0d63a9246c1a519e656841fb8a7d96c4c7e10d698dd38c4bfb7533673a13ef6e8e21da4700649a5c254ef82a0c9651d10b207edcf7348b073490f1891c4ae9aa265ff9c250d183bdb807385cc3899ef4026e61fcab01083e4df4e7893a3e5a1354a0a8fa258fe43fbe0575918127c8f2971428461dcb86ee15c1dbec962cb3b161bfe9421955e82dc4d60bf82fdc45c00845e7d2111762abf85b31962a52fb7f647e0f27fab581b336a1d6c49eaaa12ac0f9d456ef8851ab61de4e6ebedf96ab4ea27376f38c6ceba485195dac923155f38ab81060cc8e6771b9d646970a40877c022267801d1adf9bc531075dd8e169aaaf74a92ffa318aad7630cc9768d3bd25ecc17d12525cb2e6dbf74c00d4aac7628c52dc8853dbab871d4a740917124a0af63af8d5a11c6e8e4afb751d732d4210a7151fe6d08ad4349c8c35e4df87096825080e442d78b40dabdd8298dade135678a99bc9e923333be325113a6b378d4a1365837a8ce16bb9eef0c00b214639ee2e8b75d61d91d63e2651fa87f65bca536e99185d194fffb3bc23e2cd70d0a74394d416edc8b3a5b6ff0fece6ef66ca5378163895e254a82ec3669fa4221595fc7463a7b4dcff11b5970cf0120426263fb9c2493a4f8091a150badafba284f2a6c4b43fac83c69ef86ddc5ae05d3c642b44304c929563122d5aa7221bdf2e71b3350eb11cc744e797790e3ff6c162596ab82d581a45bf08c6cc80d0ddb7fa5a7af54d50b6912e1ccc109d0ba0dc02ca0729464e56e830edb5d39a375b0c51e0fc46115efaf9990938be3fe564c51e0e775a44e4b87cfa8e0091cdcf1e5ad5305bfe0fafe0a8527a3b8e37d7f12c2475a711e12d2da21bb70db5c54db47e87a474b834b68039ec6ed3123fe70ee4cd93ab26e81eb7bddd3ecae5b4e8ef1d34c392875b1259b1c9a284e1a9a163aa2ce6d3b6a770dda0a4624b5b65510165670fce603b26688bc4dd01048865f35b66e3fb9921bc3fe8a46862a5f377dc21d4a5221deae3e1794205665963758bae8fa31117a644eabb3a55823d78026f9e4c4b3fd82f73839bc61ecfa30cf9ec0f208cbce3aaeb32d5ce9a43e0032d6e1e4904a293ec442cf21d7f3e2a57caa405442e9fa3231b51403f10702e7ee9a494a12358a6cd38881f6116dd39fa0fd3d58faf2387b37915e6c3a4120ac90a39af9db7c8d2e00d476d0f94df1ca9249e5fb90672ef4fa30ef1b9df87093de9dcfef568ee13c2449b01995b31475331f88ab9587fa6bd2ba78a244ec5391406ac89c1c20310350861db41e46b5c70a94871f41850bfcaeb1372f007eeb87315781a9e5e84af279a1078f2e99ee2f597923c98961315a70b871008d6f32cdc692ee9c10c74fd0c7209c4c6d88b4af99b7e526639df36723cbbbbc45ffe6f2e7b2e400506eb217e1f8cdad609c8d72788133c281e27e42f1361f4ac8012a0dca886123e19f6217e10fb0b1ad10350d5c671e819a4eee73eed210409844886d23c5a23a7cff8f7dc3488bd12af7414d8a5f3bb6450b6c7e0ca73070c8fa87882a2d4eaf00a76a044211abc1f9fd868986c9b44b8a26679b399843e8be7398dadc9ea2a38551c9e64043687a09d1bcef3c767de88d18338decd94a3da3b4f06937d7c8eb9103d390e99b79bef7a822d9789817eebef5a3839ce4a23d3eeb8e623e581c8403367966eb10cd3536259503f8b899d5ad7b845ff4eae445a42e66029870f39cc44b970af25d7d968b265775c8499c36ad709d3ae3c310d6f958fd8773d32b26167e958e14266dd9e8b5b7c366e882c0e6fced9245db349e25f0820b97b20780a7e7282679676dd52925e8659cf6def972f1f53a210012ceb0d4951952f0d8437bdefab169cb6b4d0d9a6127a8739b31b5c7ef8d914bcee3daaa406c1a018d6771088f9049f8a0d8e5a3fa7f5cad76575f07f7dc9579ac9e3d207ae8bd30b4744e0038b9dd10888373c436a15498cbfe0b57dca75f5cac6e2621ea7a277953e29ad050314728ef5efd6e392c5352fd04f6a8a514d8d147db40f5dd1211ec75ab7abd144a3dd660321f5fccc7e00402d4920ac3a71d42135fe8955e2795dccc9056f95cde0cd1a29494f6f29a40f6c443eedf4b2d3f753ee98e4875540cb1d20a635fa2f72f50c3ac791861886d6ae77e0979d3bc6c677ca10e7681c8b12a526d740bc1744db3040fcafde4dd0d70150fdd81f7a9d66bf175438ccf6626a511a6e6b11f03167f85b9c0af97e6a7f65bc5abc1b1409c8873325e20561bc102499079691fd6d7a8c6ecd29046fea973592dfe0c937c0ae1b661975ed2494861d0f5c43cb1266ba1801ff629b4bc9a2d1fb51bf055450c60e710c83533f87db7ea3eb5f18e110707617cc84d72220e5515eab68372f68b8cf5785874f89b531659cecf66a3c63bfc39c3c232259133de844d957685b3776c451402c4527f511766ac58f1da474c7bf281c711667009e013ff19489225733a8eeb3d3083771af2fa60f74f11c405fb692e703ad092d2fb12151feeb18ce65dfc6e086b06f0aeda8158f7cf890c470aa87ae742399c2ecf2ffc7c66c69fb5048538db190f30646c0a774b60b6bee17457bde3810084d0637ab81db46cfb71a03408d324fc664b4d39f30e19c39234c7451dcfefe606eee2f6cc2a34068b1641201ea05a8bdbb31e256754c83ade5040de409676734f4c127b1a5df13f6267238499b6e221bda09dcd63fa635f02aedc2c0e3c87bec4c88f316a68b07102ddbcc1384975eecf1ea8c2d8adc24d992f38f73306d40c1cc0d2505f79b5b84cba8f00da4a8bef6e19580a0896d15392da5274715d5caa20e9578d9c5d2d44e3967da89f2acc21a89aabae66bbc146784675866199f64140dd339657004c02911ac296d14d6c1724d32abfc1de05810b777ae9cd04db9cd689cef50d49be0782a638137975f42c765625526b5896aebf1cd0d5c5e98669ce918b7b2e419ad0889c75602b2786f66da8d6a4b035d9ee8a8b1acbc7e43fd10a452549a6f242d785aaac2579a267d99e961d4002ad64652542f42af9d091a8b05707773bd75468b1c9a77e9a58c66be2a74cc341c77689b791fb38dcd9de5341cddbcdd32db610f1d7da73329441397cf26ab7ac87aa06500f691a103f372a9fbc7e9d575f4764108ef7cda458f09df7d8d8e33760cf491df2286a9527d30ca168e8d752af8f6b8a0d03e4292d041316b7df3b35704615d68150768a62bfdaa9b5485ae7ea65938504abe24576aa333d5026b8203098de18442322b7b275d57c982b2b313cdb1b7502d1f8e0d941de1c9414b54673c92e6894b9138447eddefcbe8a6cc861f1e25c5f165b0d7742c3612441084614dfa580972f302a7231c9b89d32f89a08e90b1fb05da811a652e05cea2b695942f7080819386d715133f926c68284bc35dab378f9a79f4c82ce8205923e90824a6db8aa56d3b588a0812602cdb405502471100898151bce56389c16e90c4ab4c7f04836ae608fc883a4a506e808a35f76b033279d549fd81c296307d3776abe02a6a1b2782f03f60132e4bb2d6bc2a3d9f75ec133acc22d1a4731064c4fedc932b0841468191fcbdeb827c61faa539266f90117e1525582e36b4e9673eb70ca2729505e3d7bbba15cc1e7beaeed5432b21ae1e8b57a71475060805772420d432b09bd767b9b2c3648183c01886d13d08bfb8f9541a06b66ebe8630d397926bedc6f388d345f4fabe83468bd5bce7b5987b7fb23704e19f5c6092819212b62d1f74aa1b3006c3db42b82fc7bb0d3dd2197555d8e785ca4a28cb7bb78d00e8792ed2fcc32ec1b36d2ced5bf07b774b043a38698e26454d863f4eb07f03a60f2770226d11b5b91e34751041e55d906f20da3003707f20b09a1f9addfeeb711afa48744d4eef7984056aae3c0e46983ef9b3c195e319cb963029eaeb4f3e611d4b1cd95fe919378056b9037802b8c1277afdb4f72a4f0bb3dfbd310f5b2d4d9b7e801c25da7af06e6e8a604aca61741927b7cb3f6d86dae370e17be4d791db33739eac73cce30a9c5fa3b1c52c32f13588608ff1141d5fda19224a0ad12b3bc5d4627f6cdf21035091a6d58ca1cfb21b1811e4eea467fd76fe3e87daa0f2435dc6a28f7697a2217c502986ba7ec7de59b906ff32d4d0603e7f4b99bbaf975f51a906801b0a05224f9b21550151569383181f1829a73961c229b22d89319e2f763f3625dfbaba72c22374e8045b45d9e9eebc2f3a5560a2c610fae55bfb282799f72968b89fa9e35e3f3076aa735bd534d805072b4f02222";
    }
}

contract BirthVector4Part1 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"02f66ade5a896611807c5681e42f7c132acec6a89099247ca2927ae1fd8d0f9715ed4f42501adf901d372e96d4330368e56691c4d082c3fc7ac4fb439d27bb49b28429b0d6530eb31e836984d210d2bbae5483e0a0a3beba953622cf905f50130ba8d2e0545d14ea40e27ba9da327082beaac9c112017a5aadc7711cdeb511a29877953a69272ab09ec67a53c6a1b5bc3a1924bb3f659810080c22fa296a4aeb8fb5836c9444a051829d33d85384dc15d0aa405613f4d3486b9a41273bb3725834d807528f8d0795db27c5379af33b3cdbd8fd7422c5e508964ddeb1db5ced0511fffb9564465934e516ff969d668e792bc28a3239cd48fcd58fc2c4710402b85f0d770f831ff312cbc708d73ecfd5982413079d2881aa8d466edc1a5a2c49b6ef5adf3bfc168b6742aa6ccbf06da0bd9c9e3dd0b364b745a1be66027071b14d0d18f4cb318e585d446efb2d410d58e138ced2981600f6a61a372bc46863bddefff5102ecfbcb75865bc7bc6b66a86c475c0fe3915cd78027c3822ba9594ae21fb47cbfe404361433992242cff70a107f5fa878f1b3cd25df2be3dbdae37693dcebe2b66049783f18a1d3e039f91250d047eb4098500db1cb58257946bff0f4bd5e754756106a94a55cc157b39a2321699b964bd713cff813f14e9977797ee24aca5c470d3adcd8ac7e25182a6935117d7b49a27899f09e85eb943d33a041796c338ac3a8399b0e64bfa7db437be65fa46cf85994485bcd590b0bdf697d1ae87e837195df2757edba518bd1fa050d45a33e9fd6b3d372ff7f6c19b9733ad5f5da54343dc7400319dc274647e1fad068491478e76db6ada13ff35f2a8256802a192b388df3ea63a9cc1a1e87510df44ce44919aaf8936252006d761ac90eefb39e277632d07546e4054e8cf5388068b51e53cd22befc42cdbfc388f49a5e24fea2613839ad173ac6bf812ba0b5f200f46cbb8bcec2d8477a52ccae69a09c8f5407328d3a6f52b2247f4b8d09e8ddc646ecfec39ffe6adf30e9f872270bd5eb2d1affbddef311f867428ee0c6c8fdf6f31503c54c94189d1563c1699829b185ff00cc9799cd9dd44fef3b35941106319015b8a968ae2195ce57a9aeae29c71705245cdd0932c4aefab97a6a93a5aa8471178b25ebba5ee8dfc97c7e3c104e26599e5198b5380c20b28c0716fe8478d962d60e8845a0ab32a955a2f8ccd8e18c99354b99b3eae7fb6b6adb4c88c8af1d4d1b1f325f53e4a30120e900cb8012a518192c74376c8b199c765660f887d3e9572700e2a8f2da86bfdc6d1aadac223541e43deca08758211b6cf7b2b9e62c4b1a81348b072350ab1f08deab366532cea60d9050d084194288ad7943b98d1cdc1010a9ad8a3a4243474a497b2a80344b0e7d1b2a6bc7b799a499284980f9b747f77bd7c5923312e20176a35fc69ba028127ab0145fe433bcb3f8a826369d268f8fbf5ef881f2ef3a85c62cb96f25104514dc36f8f8e9ba73e856288490b55889008241c11ddc0aad78646de384c58e9de4169fe5fae0fa57810bbb05128630f4eb4a952d49e81948759ae7321bfb1e0cc47caef4727e6441f526eebad00658170b724e2b4c99ea329535ec2d1d75bcb81f216aeb4b64a8c73c136df59c321bbf5b57a0dae0c5f592e8b3e0bb8675d92dd8935c319f7a4804654b2919f99eafcf8dcb8d1118b141d279b06d1fcd793ca81805b093e2c5ea61f455f22c2ac23fa1cc7cc0bd9c28b50874b5879b987fb0b86082bef0adf5e45952e238f50968a11e64213b166846ce35b8854c00cd4f7515dc017f70f9562b1def94ac1498802eb5fd39cb0684a0008f1b0c7a8e851c70f1f4059b1d1ceefc472b4fbcaa435c30de9036ecec58891010d496c9b5c10c8e84e770711d094c625bcb748de17ca8c209bca177fcbe7fe5b260805fae7d12732d25717e7d978d90744da480e7e55380e4051b46c039c1c1880278c071e2a854e165495ed546ba2d9d159c04a5885aa1b272217033af1b83c963f30556b773ece151066e831f2d2771dd88bbf5ed9d9f32cfd9554633d70f63b86529d6bfdc05856787e3dc912aef977afbf2705a55add5004119710cd417dbc7943e0d492cae20bc568dc13987e89c78cfb33f95aac207065e331da91f95a93411911b35af6783ea7e0bfb17c82a3d8aa8509909abc7262dffde167409fca296853784d6793b9b927b4e2d719cb41271c87859725c33aac7d2c973ee7f612aa0168808489c14b91e26f510384de9910bb0c907481c5638a8b735aefff332d35b45c8a2c9bb46b68abbf60b36957ea7b5a28cdfa7927319a86a452ac4b9367a44c435bf2a08cf4db84e69c567fe38ff9a20b3de08174e92e49399de183b4508c1ca2c28fc0a8169afbcd024fc570d8a5ae6be4f70eef8087fcfe69a99808d5dc339b100cbbff05522c08e2a3e802e256f064a01f2b219716d27b76437714aa05d41aa60199dffee79c583accb6e0d354f80873a670bc25d0e612b7e19070999fa8d13c38fd7b1efc93741d63b466732a05ea78e78555e878d757f2c1276bbb8aaa53e687d70dca5c96ba5177b9ffb48e6b08dbb66ff01fb16d21142b5d3a285726aec641c8c0a6a39f4bfbbcac433a03a26117f8fddb63d19b4c5a2ed172ebe4837ce5d8d26ea41d16957fab95b78215c9a1cd1887e31cffe661f6d4a9cd83da4fa7bac252257c49e90622b7028f8b2b742c56a77328c3ea104f11ca93ba7803b5d3330edfc77c70fbec4e4217a2c9305041e352d5f1d83c9dba8b2178f888b32ff842f5c09c846bf307032de0fdf26d19296d40e7ffb310ce8bb74dce3d9eb40afb426b6d40904cb69640b3c269aebbfdfee9cef110ad928791d332b7da9e06ce0d0d466c876bccc898a182275c64ef9ba3dd15d3bdbe4619bcc9a735968cddc505a355fa4cece44366f4a7935ab664dc633e542bd444482af58d07df16f22e622a19894c5404392f32b59ce992f34ca87d2b921def174d758a0445ff21c4cd08b62dc63461e744c2d8ac1078dd584690db6e78852ba43dda85ac1ac687d4c9d7cbcbba4589e3be921c83ca2f84d1a235acfc7d405c0341fa72e9418562ad3a72608879688b9d85766b75aedf5208feb16403fd75d3469445bccf98b4205c89909e4b4c486397aa39ea735378a4246606808abca14fb57166c019e135583d9789a1eea648a7f67a8161c51c8d90a800fcf27d61111736e2b279d5eb4d87813f95c42aac66f0479e41eae5f787f9f43b350fe3f06d7969e3297957d9200b0180212e45cd475fe7dcb726b9f21300bba9097a5171bbbd30109484bf0d1c915e724c76910bb6d25fc9392c9d1de844a4e82ff9f10c3f0ba84d6d3c9e0a94bf38d15843dd81b39f3d3dfec5df4a39d192363a3104decb0d3a3e50fdbcd7e699f29e19ef13eb0b0d8b239adefbf4189ddb5e1a150b2daac58437a8a74b6263f693b08db7447f11b883c40117e08ae00687f357dc5c34def963f3c9f5281fb7f5ed46808374a3c331c265ad8c48b9121e245dcb39f0ad81e27f254631518ab8c7582030b28137563a58d506c38b9377e0c3274350e48e3bf7e48fd1202564ede7bd86ac34600133acac583ae717c777401720522bfc541538b4751ad181032a31da2647cc9e6dfbdd311484e3d29ea276da455a9b6d135a3a1469d54fdb2988e5e17a7dc336e562b4a34519d442feb1e4333859252cc55f1222e79a3b5a4ede7ea15af1c50ca9846247d4c272c89bd8d41bf35eb2223533c54fbc936d39d0ac587bfab0172c6dc3f81323a87a2e10398f34055c0b5e9608fa719b466c5bcc4d47648a64dfb9e377c25951e175f6c70124eaafc3d86d1c8544228a28473e0616b91ee25a64dcf2dc5b8863cc7e3cf0e0c2514d1655f290be052ab230bcfe18608e08517c9cead83bbd0f56b024149b8137c673dfd1a2eab353415374a20494267ee5480a18ba98d741442ac46284d38c3a8b389b6d99f8fb1b170dc4d2ed89792308264ca6219116174494f3813419c0aa669202014958a8634e065a3cda6beade7e780ce16f4d2f2112806a3ac5d26e19281ddf7822a8b770e0cb4ff8b9c64490fdf17b568cd73db82d02eee18c2c4786ac630c05c5a4665437b140fc4697ad10f4cf26d79fef6a1d31931324b4c40808eefe5e90c572978e4f31b5d802b6c3df78bbfc1d4082fd890910b615a80d1af30799149f2d842fb35a071896f13bdec0455f613c78fc94847df198bdc1024968b5009a44aab0041e02935a5e2df83cbf5adce968db5e68ce0e295c4c5f6248d168ced76881aa39751e9d9a34095f299bc03192f04be044c2f5c892782a7f8445d328e3b131d80248db01e764bd4f8fe88d3f7fab24a0d13fb3cde4ac95b4380906059169e985e6ce6fca8da9c05fda7162d101a539dadb6b6391b0f07af990a02b6f15f165a696a341b21926dc9b47fc50b35b55c626440b62d0ff283f20e98fec3c7fea905e472909e5a2a975da833fba62498ceeb9183811bf2645e2ad2b0997a151b5ca31bd21d9725b344a5bd384723a978833e43052888278d702799c1a169ae9276333ec2c40b36915ae58f8ea1cb33670962f132a805aa0019cf2f99e80cc92e470a916644a712cde8dcfd83b912770cb48316227ede461fbb040fd2d8be6362340ff55a814c3692b8a249fdb4c8a3fc6d836e3fb6ae8d103bce0e989a1f103e6ba45c2a46cf1cfbb91500e24182c0e2aaa8b29aad4f5da7d37be8cda179deef1a02b6ddd0006ac7335be0cbaeaa87fd2d59c4a15deee9c0630c2c8f346327672503c71295cf76a672e143870938662de701cacfd0759a010cce8550c432ce6ae50bb310976e76331b04e5a30f82b761bcee2c67d3ea84aaa796c1c6fc686ab5e88039bd78aecc7fd3a02590c6b7bb1ba69a1b704eaea6003ced3d929edb9f08145e4b1adff98aef2519c7794fde42f277b29e067255e6f3b331002bda97342adff6c1b7409facf45fc05cb206e52dfe259f0fbc7281eb630910b7f6f3ae53cc578ea9b7c691e9e726cf91b3d5de07cd628b9de3d1bab6431856b42c14fb0c14be225c44a09fbe771db32a8abb637c6433415fb56bb23c71ef9ca7a733d5153b26855149a2d9c8d5e667210b093a7a87ebe2d20514e70ef4bc6f41c4a838e00cf24b55bdee471feaad89d5b2c716467e4c0c14dddf1c3ef420409f95b3011bd69dfb4f13007fbc63c2d4921579c57f0718a5294dfe2f20821f02f9c1d922b1e92860322e82ec53559b8ba9a6a8ef250c1f3b670af4329465e1e434fce2fdd504a9de06921f0c2c6de3b9c62891e8c119e44252d0e3caef90f454759ffe8c4c9443613faf1fbca5d5ca217e3940f345e0cea704492ff92b1e2f483148e23df829ccc4bdd487487521b5346159fbb6a063f087f30eb0477a93d4f200f15081994279c2e8ba291627633098fb88b7a4f8aff4857c83f91b43bff9d52f4127c5de588c31b83186674fcb9377e2585894ccd05b831dd4a0c1300fb3ab0ea8a5fa2aba175c303c26872bd73c48cfde6c7c9ebd711c8cb0b04f5d0a4fa303ce23ac4a759c009b1b807d36f5d2be39bdcbbc9d6c9483b1c05a2ff4ab314c9c2ce9d1b4ca980c52ba84e51344ed34c44f984b620d265a6b07da2c735e8607dedb0cc3d812bfab37594980585248bce325ed282676cac5cc3df84aa080d60f89ad84e42c12026a36d0bce32207c92ebbb6a69f24bf1559969de447b3347af9302f68a7f713c0aeb5fe5fab6008465f753a30b01c795bbfa4a43e57c5426f5064149fe60b8c150852abc2c5765e313fb87bf3a5e0a2606349892f719a8125c462c4a5dbf72e0a1bcaf67319ec40eee9a8da0284929dd47c95b8f1fe79e0d1d2ca77fc93a656eb4174942ec0b3b9191714b20ade48c658caf4af6509977afb0ca0ebf92f106aa4ecb26b4b3653935a2f574bea066b7e0ecaec1bedf21a7d649063d3f62a2dc3919cf6b1740a721c749efc9ea45f50390902181113331b0b329151a7b4802b32dfb71b1ad3a907d404080f8a8750b73e6fb5db80bf73e9de05719b56745414264243ae64cfaa853e182d934b590034b7225513be529efc9d45540d5bd6eb41ccafe4dafdbb624c0038ff060f8c818414ddff330a8d6a64029155c2f4fcbe847ebc951da633a16cb8c881e3030d76fae2779d1f8a032f85d9a6f16b84e37d5ec90e0b88f83f9dea45cc874c5cd6caa27579c3444a29c1ed829472afaf1bc27f9e82c4e2cd7ede294fad5ee7b9a7bb791aae8acb677978aeb38c90ca253f081e7438b1eb1358cee74e61b1c1bc9f7d70bac4baa6a29584468036754366c44e7dea20c7aa1409122c7f3b5017ab518c66690694ca202ddb27eb03bdb08b2a35f14274cffc6e0f693d0657b75514358579cff0076b4fa48424c975dc3da18fa8755bc41da8b5ee04e68a5676c1ca0b11b5fd6f14b48c850e1f6dbd032a4b0f44266f18ead037dfcd89cd740dc7a85c13154be93ff9a12848ea285e2d1a784ee3872bb96f7db1cfa8516eb3446b323d09f0807661bd46945247b5d6a535f8d388a21ade877cf9a1b2fe96daa1f8a096a26a8a22c54e6f936206e3062614db656c656edce8ea8c79a6362dc4d4744b21242afabc140300ccd21da2b456b2cd3a47980a9f740bd270ff3b5421f5492b4d780af487da148c77daa14e92982ad70d83da725d9ded4d44cd2dfc98078ac4cfb09304b18481fa9398cfbc4284ffa5375dd647434eb4230da0e842e55a01bcf741e819103e16d3c65653157b07a1287f5c283e67b9bc8114e16d4661097a145370e53569f9b67c049a10d72e3e1461b9cd440395283747b880266fed6ae5631418e32fa7606d0f35faaad9e75429eb3443bb151472e8e9398671ed2cffbe7febf3f4e7b968ed4b5f167c7f3b2d688b5a48ad2d7f404108d7946d83777204ff8675243c74d59bc630f1d36ffae2f53088a40281be6cf3d6b5467c1284b8cf09e0c99049e50c5c97a6351aba3822460b06ff2e67d66ea67c301b5653361c3bdb3ee2c8746d06935850d1415bf7930bc237a0f4ee2e63699378c0387d3dbd09a012d0e2bc04497796d02e71185e588ccb617f065418bfaba76d708bf6cb0690af3b9c5dd5eae397b3c0e9f021276e0e099f1deb5a83943003d35b358515b19d560cb03e91d75f346c1e9f7203c6e5b04606caf54e423a6fe35dca5437b30663d30028c7ffc31afeb3a1e9ba65492844d5d07a27f68e6a0cca6266eea9dae2b496ee41b3b65a13bdfc520a57a6ee87a295fdcd7580923450ffd909f61bf409a82a9dac4ddc03efc844dd7a91e5f31921a37aa498d00072ad6cddd70d112129f013be8a76aaecbb547d4c0a0aa2599ebb28a906b260c755fffe3bcd0fbc93883bc3bed907ed4fbd93c90c074b8320c16ae7738438867be05e4bd3691189784c33160d2dc43e926d66dfc079637f870050842199dfd9f0074b2dd32f7d8a5b878a54dee7b3a78da7a306a84c2899815e20e83190a2a90513f25fa639e5a0f5f5af1b927a9bfafc2b5fdb55a46e9a91bd50cef5d5abce4015dbe03c65f7849dbc22e59a1d7fddbb266bff33669ab173111d917f4dee10651133d149a8cae6095fa9091e03d5b5ab2504d0d4d6ba320e93e7cc24b675d8ea3a8e439ce7f984789a14a56459dccc487b8b12da89adcb3ff73c405242e102084723c0cf4a643e78d93ba28f5e08bf8ebd27b8324cc20cc96bd7387a9206db3fdcf64e3a12c0d77299dc5c2bc41790fd06a8addea063e1b2d3198d755e00103098bcb2c9af1bc32e084201c6bad4038ac8064e4ad6df5c2408df9cbb6bfd1c26eb88eaac4c491d4a6b7f44ffed64d71dfdd228395117930b6fa8b539da04b9468df5afce6f53d96a437d95d5f3fdb5a630672573c8bb3df3a903038f34ce819401ffd24a0650370866fe8d23e490611671fa0d7fabe3e4716edfe623b667465c12fc08827a25d3e7cdae8c77d70c8b087eeaeb8e026222a61029776ccd5ceedc48730c369788693f9f2231b95b43b54309b462472a7f83019b437b76e787de93317249d0f6d693834b1252633bfd2ceb24b3d206c9760bcb5500c1634f10e269f443dd62371b71c14c33e1fea8d8a0d5063a97f7453cbd80846750f59da6ba6678552be9d22551a26de4b4ec975585c65531004cb15d64a8e3387f1284875f3f92a8960760c6a362dd31776f679f46f3b9883765fccb0864429a43aaa5e651f77105e1993e55741c69f8e169a8f86ecb183824a1cb964bd84352dcba70834bc7a257a0bc857a7fc42003a489b62749c2d8d55e61aaf1c34b3dc399e3ea6ea31e06bce2bba0a608ee7bc77486c3d6572586a27bfff7f89a0d70e166168970bee153e1468ab8da51b66a963e5b0789a8c7116cbf5124bf14b7850e412e347658ad37278c87078b58bda0e308a30843683eae3900c7a5f61da23a095d9571a2a447cb28af7f95c4046e15876eef51aa9b53c67f9cfc87ea6cee0e09296d8e4d7c99fa74815b3453299770434637d3bd3bc3c1fc681a722e760cba5c191b45e6b621bd3961bd9f972cb137a1f882722bf260ec08ab85c3094bb6616e84ccb3505ab916c294ea689565f7409d4686c8fe9ff0471dbfe284ad79df21490b21b2ea814af869585ff07875278979be6d6dec345b2d663248cdb47282b010c73c717e0bfe75bc44b9af24d67f8726531e2d494d3f9229c24c71e31ba1a88fa694c203302938f2c36ccbfd4e43bbe9482bccd73da4aa821e7a4e10d2775fd5eeb1f6ea60d9bd9c6dac8a79cdb74d6210d5790ee350a2feac3040d33c8c3c2e16451cdc3158afed32fe018f80899f560c4d3663d22ccf78fd72df94e0f8a63f424659e5b7e1cc17848093abe7d8d58ddc8a6972e097231fa7a55a5c536b09e2fed192c51576ea39b14f6a7bc1735be63ff2b4a54a77a3811dd42df42c6576242d030bdb91b5cd04d724c16ea047166b377a9b3f474744f1990958f244c7e1459735dc00346f1342ff71713b3eac6d767f871a64902d95a521e15f86012d16e1c21ad486666920a29895f9043868def1a13851ce1d2e2316e98a90e7d1ccbc85745028f8bf4a4bcf29058eff29293ae3bbee52f86a5d7b2a9a6f10686ef49d4e4a858fef598032e6e9f6c06adbd2a2094a0e3b36602e9910559f27311e37a69d29e419c60dc128c65bc4cad9ae8b941b1b5cb6a3c8308ce2381c7d4f08e799b6bd8249677c625cd2c563b1366cfce604066ebd01135f360e465b3a725bd82d043cf1e759def2e00b41e457969917f9746816a46dc29e4885f1d9201da9f1da27f53a0331bc9d606adbb258f3cb8d4c5fed7649560d3594a5ff43f5ac90450a013b2dc89bd04ac0af5fe4d135e1353f585ae9fcf0a5f010f603833fc7e2c343b7837e3653db21e786610ca699ab3c6a0fa3ee5102c1558c7376bf066615ea0f9a061b4dbbaa6f638db07db36ca714eb579dbf0832dad2912bb742dc8f3b2c326dd0308361abf73dd8f14611ce551c649b43783c61144a11ec08ea6f1910bd9ea9ba4d090aad0f86b0368d8672b55530ebd82148445a69d99647c80d2c6f4a8936add01b0755ec7b8646336416cf027c4ad322603aa81ec9d6a1cf47a503eb69497f0a18a718a5aad4617298e987f08a586639115620b505fbe86a023bb099787fb5425de5987d601ba39745619183f59ededd244de8435a94e63fbcb14a70622bd9821c45a3cffebf14d19c774be89ec70d5fa41b562d5c363d0cbd02164e9ae3849b28cb3c759039ace23ef5fc02fc36f37660387362f428638cfa95d82c1abf964423b324c8b77c797280022a561ec56aea15e6f96553df4aa6dbb58f1b5dde4a10099992c4cecebbed8251157ee8a5e68d36a13965f02262191351c23f9d14f25b074d1533f861995d6523af9a4cf68fd95cf4134503c0f89ae612a59123db2e850588bb85f39c11c9f3b37f764a16d38b69fbc12a2fa0f6d48466259e8d3583aa0ea1525d186f2c851d42ae7e5629b106f5fc2e6ef84ac862743db1741baacbeeaf2626e33e9939e54484c8b482b3d1df477471346eceb1fe904da97507acdf9ea09545cb417071865c6bc18f812fcf5e6a5c893c3fe6b54764bb140d6b1764287b3d1b37b3d14117c705cf0549f80e7e54d0bd9a8db7cbcf73cf73961ee073df6dc545510c54fe2a60f72153b6d0371dbdd603a6c9c45e11bad46976c094d2ca9edbdfa95e7cdc9b563248a91a7fdf1f79536a3fbdacc012a1e4e6b328475c9ad02d9b1bd87f1a21a2fb61ffbfe92a221a929f05eb4cf0a95b9f7b8b49ed521bd31113a1e4d2bd287a437af77ed1d950022bc2bb5c0618add51f85211c3ef3a2480aa91de4573bb0a38a0aa769c235459452fce9bcb79cace6c93c95ceee20f7f7bdfafa3e91ecafaf8a142f774326791585f8cdff97f436d0983dfe37d5992baf0e2856f095fbca5eab2d8466ef8c82d7231664241082da89265c287d88e10d2d8b64b43fa091063b778dc082298a0bb397d3b0266e4ce434bc30fa7cb196c5e2dbfd67c043e97e9da333defa8384f5af0b436a00604ff0c5149b9b43c1131da87581043f6d8e8c889295233b2b3ba932fced1cff608d7f31a9c95924913023c8a923a4cb3282693e71dc0793922b3cac798ffc20c592fbee4d583e85d5a5b6a0ab4ac9be6581779be4ef5a07f5c637ab0c9c09b13dc55a9b853614f5ded57bf0847779e7d4e2604cbc78c42a47fc03a73c0a53998dc6b3c4a03a48a798e42d3a32c39a84c76b07be540fb599946d28eb5287ffa9deb27660084b3eb83f1e7b95066c0adc235dbbeb46900d7ff6feb5738e23a03eb817d7afefec4ec5b08d13a3e0d253d4071efbbf79689700f67db809957123a5ebd76830a31e88164a59ef9bd031b9b9a328c0e685ea185ced206fa36e5ecf302b5a05fc7753eaaf86e1bfc1460f22a095feb0ee1b6f61254db3820eae8a182daab9fdc1538f60c82971cf1dc159bc3289c272624f70d6598c720d511362a39ae5b0c1ffbb75de3a906aea843d97ecb4078a407018e0c069acd47b2e1a52e1fe0d0ba70376145fa2669ba5de7e40f5d811e23e196f52139d3a590104ff2ee70b50967401bb2ea34500fa7d2d86f61542cd0c8f429611203543979e8f6b211589ec19f3c7442ea93394dea30973b301b33382288a88366d0c0bb181d506937df5dbdc8b5391735ec3fdcd874cd41d8a97dbf71752594cfafb169145ad59f477bf12b144029791432ce698802ef7c96829132b246a5d02e8e9280ffe1d54185b2b143d5121cd7b47df46ea3bf4c3061526c2bb979ad4edb0ae9ecbb937570b9bef6ca7cfe4ea23d6abce968af48e1782d4f5e2915f542054459e9bb0565dfd6bc46d9ab410bffeb4bf5a10d3fac4c75edd495ab9b0262d183ecccff31b41753612ce61a8dde2279b00e1c25892a73754494c8e974abe5bcd8b6e78ea8ff95169cee646d4c301ca4cb312302f2c6a80e21f41af973a259182585d85120041c019d105f7229f6c15a6aa0750f0e5a24f8fe208d2d0602547678973653c274b917ab5ff5cf074c30d4aa441c91869d1d6c1fb8064a99bdbb780781df0d26cffca3a31bb686ac7ecabce788675ad2547f315a7b9a8919c9610c029e2181905302f5c42d670e137647e47f311abf8a967f0b84c295446773820b96a88eecda117a391383a88095df67ffc1e19f6572a9e16786e108968321b0b565c0238254fb935126be5b52ee0aeea644d5124d11249a2d3a978d958a5df2ce53789e2f0b8e6ea1c71987ca11860ddd46926c6148c49b11217015e47eb2029ea0f4f52e9506624a4dde89b3a744ff2c242df85f926c5b1d7f831777b28710c0def6d37f1c98f00c7f77728a6954251e5ad28c9e616e6a5158233b28c49c87ea463aabe85e29f36910d66b67804fa49107c1826d2340f5a6ccb2db7880be6dba99c5536f696603b1fe2ba464ec7d90ee05a9473da1042abb19a725bc018fde8b320556e51cd6be13b7a2a447efcf252de830aa17ae022ed512a57562b55425be70ea98a48a57b433d04ba84233fb1d813108f46246baf2af21ea2743a8974a597cfa9a822ea165dbd718df50657eed9ffc69dcf47aa70f763134714fd5a61edaa7c79adff4aefcb6e606d29da81913c53400f70619c6a4009d6f5af9979a1e4a2893d95114815b2ece69126374bfb01db075c6245033287fe7b0d3623d6cc223fa46834fdafa8e1e25d2016168ec191456d3ecab45cb00ed7381838fec38b1597fcd9f91f731d629d33455ff2087bb72f30db4e3e021c3aec381e51cf6c75ffb61934efe03e0c25c050f4719525b211056fcf814d0e53cbee1d6982141f13875204c8788a631d29f00ee156adabc2c2f6c27b5ce796d3d4a07b7bcdf05db43b82168f778b015429e001dfb30b4b17fd08b2286a3ae47d55021dc0563f05ff2eead6fb4f19ba7b8ce28bb822374d56466a872091d6c685643c01e4f0896fa49a62fa251d3664501bea6554d70a13e69a09c06f456513caf9764ec7f50cebcfe0faf643a72d5ce7b9aa277ce4044c1fdf13a35adf42cbba8591725d0799353bedafb731db17a381787a4bb37044efeff324c7577e7341b8e7726edaf8d2c3b519d953c3d919f130c6caf88345248703eb3d179e09c8d73cf6ca8db3a1caa0369e021a5d02446703c47eecc5b1644269a0281bf1a7dc32925e528d8f436819216d5f14ece7483e7bb2cc75ede3d02007b8d5a86226de4238ba225272f541d64b3152f92c721ca2d7c33f7d0115dd5ddedaa0fe02fcbff0a8196c80eeeb934c767793799dbcc1b58cf7cf783f5c5a5d53f6e8e8b68840a9852b1a507a1f653f7d9673ad70f1a836aa9862860f89d7a2f907dfb56b64c33814e14d71c79f693429500fa202dedca5cbf488068bf1d07de5567f098df74c74faee3959d27150b36ceebcfd910a78e97f748c7828a9453cc7293baaf717a494d2e0d9ee72749dacd38d64ac4a65a30de540a89157e9a34bd340146bf8681e89440feb9d953b563732d04c8dbbc24e9295b3b9a412213ebb728cfe82c0dceecc16be33fee61065bd82b9b08ba0f82a67470a4e36ea00fe6d35b6ad5bc107e6c640b9060b10aa774cbdfe662907c63a13d1d77e908625cf06896f9992b5ad40153922cbf8a1e1cb5bd295ffb5772c8c6d0f7f179d7d0eca24f6fc9fdac9037b3e99a9e44dc7ec5960354a62df294c19715e05e257ad2601df412060f03269e755603186b52ca373376f33d76ee0da8768dfc1dbf08997478067cb288775ae73184ed157d5405a729a89464423e695e316e80398261e3c600b43b9da87446342b88b0158f1aafe3b7a3da2e2e10e79694ecf8714c6b4056d634fb6b2a575907f4f7132cb8a53ded6e3afdd0b27c427672b3bd3daa223d859c5b477c2168ae10212e362b0c5f60c0b13dd40a09f20ddc6f4a128281ef42858fddafa2897311ab437d0c93b5082c97d2a3cfbbe2ce5d59d2a9051c645f3c86522716b78beed8f7ff63cce13743dea9e6c763c787857aca13f837b3d107b98717c8ab0cee88d3d582b58d165291a7835934647f09f09c9a2d14458d9953c5c1b6197534774d95f2239a728b77364fdb1217e3cb98fde69737e1c177a3c5115e15f64cf2c4918c3209fb8a2a40b736dbc71c39ccf2ca6f6b826c3151526d147e949e770556dc7aaec7ec8f96b44dda538b8fc35751d21aca0bb5c22e1876c59064817dd4d5888a257f9894b61790ed34029f4907e585128e4a05ea94994303c30a8f18d066b40d4cee630c26b0a93f2d12234aa8ef246d25a88f42033d2edefa6e97479f8c25bf185dbb13e27e6d42b957ba3c496c8e3eae3a4b82fa0cf3c8b6d9f1640f87b6ad8d5a99df79377a044f03b4c7b456ea739ac5ae990107415e22dac3fd214bbbf286a3c124a274454fe125faa7e486beddbaf3ddac2cc5f908eff76906afe80df62ad25a8033d9d668e37c6f5d9054f396efa3b9a9c139fb749587b5f7987d549fd0ec74702c63854dcf9df26f4256349b2421d06b789c94e6d5ed4ef629beaf03ccd5c72c3163c691b94837d66a59d4a6fef9b60b5e605d912f15828a2d4931baf7201ffdf94ab4157404159fa8032c2bd295fdf0f14d8045d1120d19bca57956b980ae66b6761c327ca722f3d983b94523fec62c7856b10502a5762ab77874939a19f097857d9efe7c642ca441297450b2a247ba89e4405f0540427bc386117c839df8d2b41628ab548014991762e15ce2024eb7086036571264cc749488d1ffe260cc644c8689dc18f9afaf9494f75c7e884028cca4470b69c6fe83712eb223be0f8d1b6bc0ee36d849e910e99da394a98be4174c83d41f1865fa8691c2f89aaecf9f27a3064e5c4064ae1b0ea4c6ee34ecd897aa3c0cf6a052d9e1cdfd30371357948efbe2febdd6a3faa8fca204222018b528e1804b48b163b1feab227dfc2371fca76361023ea4d771d979ef31e756c4c0db469db6e859f84fb75f3d765175a19a16da4480ce02bfff9ab83138e2df1720da26de78df04b24f98d496263839942d64c79349a9c4a09c58d39b23a249c9b70b5989bdf37823d8b7b04e75ed216e47a12996227aad59d80daefcabfe4b906102a4f43d997ce33ad6715bcab519710a7a8621647cca050b6e4f97bb902b8d4872adbb64cf2cc2fb4830f5865b1a306beb3d327c231fb3e7fecf78412c48781c98f4d2a91c5293e64448a658be60b8772b8c4f325549c1f78ea585c981112171b720c2a19338303796cd48cca7cf0163d83902e465efb477132676c268502ae3545552d9179d0b182007240fa6e7f97fb3994b130579eab8c89cf4c063b8a01e822f34608bd00c3024e6615b7f899a98da44134079123dfe73991e03987910a68fd32c692ea4645ec228362f8177ac50dcf9b303baa258b2ac7bf527edf142cae1419dfe4141128842bb3c677aa216ab42f4d196e373855011fc2176607704eed36440c5a009202eb14501ed2e25d99244ffa7ab873b3385fbdcb8dc711b3e30923335c9f5f47e17344fd6ac392709fde6621b7a5864c1ede7fe51ad559b85efe83188b439b8d78afc1a984d225dcdd4792a6f2521c0c031dface0f70c019872ab42f27720d974b395fae0bf310ca9184e7540fd53d12ea2790a515406089805e3f1078cc7924ef3398e9993214c99274f5e91f26ff09a430c03925739de2a9f170ffc1ad41810de9200e40f4c45c3298d9e150eb60fc5544b8871281add7fa2ac3e0562d2ad014cbc6e2c03d82247cfae080e35818bbd5f6e0bc59a1cf73925e57510e7f0d6b039e7bed2594c22d72ab9677398c9c046ca3d904f0847f2698b1784def27cadf60489fc5108f4b3692c352a534cb1957d0cb29bbf137d9b2ec3fbc8ee3035104f9fc6efa5832403ed11878f98f5c5731c8c52f163bbe32684d4b6403fbfe83b84e18fd312f573c687ddd2187a364cdb1cfc114a938d607fbcb0c3b04a947a3d6004a9cf0542b206a91d85f1ff7e68447713cf80ea10d122b5ae221cadce808a6888386d8b4f05c0b631b684769864a82f6f46f907a7a933c19e3c32fdead6df157eefabca076d7a3f5271e5efad30fbeba4994baf83e2b31463dc6a233424e0575c7aee50846f29d0aa20f33af5edd8fd1dc24a6fd020abc17dabbf0ebb2d037471e88427ec4d775e5573d616fa2be5839a1f45a75f75e598865cb14c912aa0794f88c5bf25a6d2838296a8958e83ffe6991c0a87f8bbaf1fe7c40fc3a944c5e75b771d2d503e5cda67d507e5ee7492c1297febe8b4e91ea6be7981a524d59fabb333dde799010e27fd78a8a3c123dac4ce42db93080d7be3fdb648817dea201a7a0df4464e1ab8cdd63de648f574d60f1a64ffc7a2c4b3e97dbd612c14fa9ca69512692d24f6c77c61d28e48819724db2012a503546e32a0a8a8d4b04cebe5b9b4470989c351596f28f71778b4bd06b04d4dc0bd66d4daa6636ee31e773af17569e66a165032ecd8593b90013a5f925afc929b2ca256b80f7252ad7e00c9c578c1de4fc302d6799c519464062fb93aaae639f5975c2763e39175344a6b8aa323684edbf7d4f7ced73c3efb30bd865cf19320ab0f808cfb5c31c83ee2cb8ad8827df9bd739dd3a3e139c1740598ae7c4367e5b65e24f224f411f3dda54412e45534d5fd566d4dea1874389efa26bf5c48e0aadc30ec9920c30790866c37aa5fd31c2e4a46e6ecdf632f084c67253ce2874196ce7c03dcc82880b62d6c07013b506f9d05b4e8d016e1e7f0f14de7301a66ea3dc1b991d8942a454d55a2f8249c96c4699fb7aebc72640390e58cce4cf7de15e009bd3a9d8abe4440f148a242a3b48561d4b7ebb4a7bb2a753f231c12f891beb2c8969d4efa08b79ef6a15241fe4f337fee6e2c05d4cfaa8810afec5e6e9928548bebc6e3fad4b28e1c436195dd650bfdcd7651ae20de075691d68e463664e4a30324edcaf1b14fae4bd04252ffb5e90cc51d963fe0193f948a92b8d26959265739284a860f57054cbf365e4fb7ff02a7ac7d7c9d0ad383ee8255ac5c45c0b418f02f0d32bf085740faeb1f2e94c70291e35b2363c486d2b2aed909ff58c9fe32edf40f267c732fe04416cb856144f1372b70fc2f4a492c6028fa43a51bd85875975bbe467e452b163feaabaf103e134fadb05ed5d7d65fb93b75bb9a956c2b70753239124f7c9227f8fce65819b582da1bc9ae42af200b7d763b0b766f0810a0719b3bd0956034a7ed966322db509994a1b0ad81a39bd14414a6e86a0d96f136d281a4de3c191bfae2efbdf15073caf28d03bfd9aac95c5cb202e5e31126c8d7d2d33eb86abd10589d4d323c6b82d2d1317ee31debaf5ed5494779aa64a100927322dc167a38bbff02da4a669911a2c43927fcd6975b06762f884c963c8be0a7f1261d11b73665a3cc5f824ff6864b16bf26b68b081bec446dd50a3f88c870fd6954fa5c31d55aaf5f3d5cec4016f7c2b68f698a39a54a725736e7599080fa7092af4c0b2b6ed56797ab27f798f5262f83afa202f8d1500300e981ad27637d550650be667730097b8a073e75d8e6309ac1e87d652e653b4e728ba2a213178cc331d3122a3528a1ba2ea606d7b5e5d343e8de58abd2d7bf442a5bb34c53d263a8a5ab843ea5b59fb8d06a6095b6972aaef942121d8e3bf4a891c1b0f904a709cc7b7aceefda9a854fa71b3aebe674096a1b003765a22c16d93adf84b4c46df693b1c1a4b4064b7e7da07db1d565a945d9138594d3ce6b7e6a863411c6581e5196a449f16b83c888d6c5e4993c7efbd84e985a37f2ed026b20f7aa03d03a66cea60c97f1672cace2ff1b30572d1b1d5063d7012a6faa03661f570050cdbc909ed04f8f14633853643415465564c6d6bd4b346ff0f230d0735529ae0adb8efec3200980c6baaecac2ec3312195a80ed4c326df61962378d1326c0fcf35fc57f89b297df6ecf34efd8686d66bb89ece06ed85ebb8a3bdae95506d633abdda0db4fba730b9355b95ee6c11a949823908618c9a297992f3eba8d9013ace31cd7305994ea5897da951c2f3a7491a8bfd83b88a6a0388490442cee6f633a8d32fd2d01a46805f4221ade28222e23aeb4f6c4af56fea78f0096b99a06e5459e025983ad9af696110a5e773eec099b42455eaf41afd7428b2ad7d62fb358df27d1545758c251686b7c30a121b49158260bd1373ff389b572f90bd57a5cb8fd8811e2613b7e30b03d1633eed73f4c3d13a5a4b77d87856adda0635ff83510f4da90d6a91facf0cb563c69c1a326024ce4e94fb8707a4db7d73352034ec190600f7c0a1dd4833f5dc015bf9ccb3edff7f990cbfff9c948c1e2405a501af81388e1345e3ef7663cf6f4aadd92547a40c9cd0b1bb05d3cac69e7c00f7b3e87f644424a64d2ecebe193600be0067f5e87ab97bc711f3e423c593f9e200bb4fb1cc61cb7c84b00cb2253ba3af2112f81a820be5aa3ba4f1bbcc1a3d9096b791de3671588449980318772c17e9ba660c6e28dfe5c500aec6fe281651d3358dada8fd07f1664024f0f452c983e8066b742da86f3fdc4c9c1a5839462098282b8f3ebde7a4d056edb6e3c3c599f7abf974e7c8ebe6743441756cfb0ff81dfdfda69c7ac67d177cef6ea0fd4a41968321e0133ebfda9c0f32600e1663ef9a58e3b75a9225fbb56670d94e166912df89aa4500564adb0e25d8857f2ad0da8002f7f733a3694dba5e3671cf60fb2baf8af4cf4ec84a5698b0a0361c2bf3243ba35dd6d4edc7dede6162c369dac7fa06d87058aae96451c18800b32ef3d0609fb5012832958f35a6a457eb19f70d2ba54d8bafa25306ccc039993eb505193094b2763de35c9627b68cc95c14539d392a535b039807503b16b255e2c1cb2fa0e117f13f04884df2b031084e44ae97600ae2c6998d96d69435a23c4867329ee1bb6417846689583f88a671dbc25bb110cad1e8dc8d8dc8a7a6f1ca6856fae17cea7326886dd0da171e4472d42af364b78717a072820e4c02b69109d1a898c9ce0a2a903043e05fe7a28f9cc3e936b2cb52e4c19ccca8767835e444a8a80bb9547d3b3bbab7771bee2e0f9a99e428b4868554376e5a5fcf167633a77482f53f56c149fc6f6d7312fe1b3946f5a0dd6e1020305c1c3065cf30559f7bbaa8cc0dc56fcefc0823ba516e3e4007f6e2365365050b9f0f3d012068438755f98057f5dbfec72a6247de9b3150dcd2e02ca086c7b3ec6b6e2473636d8f41efc7c60e65db7536cfb0641e52a31a9167f21acfa9afb87d02ccdc21b9743b9449c61da48c1725af0b15a9200c9b9fd60e72f71ab2451c958c32d298e363ebb6d376364253a2d455eef196134411b3b7edb9cd1d3529e3b61d699c38df9c22f251411db11ca26f6041bc82a6244837718b4fd20ad02839ce0d9d0941ee9ab50a1d8739a349111e28b2f3974071f307c9287cddaa7fe74f78522e46919a75c5a201911cc159af88174e358393f61033aba6c8be7a814638cefe8f0867f9ece860754515fb2a4de945ec40c848d1d883310d5142be511c99010d2058baa51f186bec10f582e506341cebda0b1c67b788d30382ffe47439041b8e321eb62cd9b3525ab1d14b11c0d3684e724d69d2f03666f082a7fc55242f1d1881d918e32a8c4717d93378becde2a65f1ab34a2111dd2c869fbf7ee27aee120f9597d5af458b3824bf78b8d47f2de6568d1e4b5eca48659a00a7e5016ea203f9462596037482da4198fa5e97bf451d7bcb1d4dbc4889e2881227c88c3bb2f54e9859f1e94eb59afef8b87cb0ec5894bb8f1953fea2ae92df90093f5e823421dbe56b61e9db5d1ba672c0738f4cd26bba1785491e3288e950a807b10a9e0c7dc8c9406a71299f310389d3fc9eeaf147e8bdd2c707ea40691edc33d745ad51dcecd6b9417ac713fd290be00034a3a7289e347d78e83f395b90ed436d471e3a60f41465d82aa5950e20101c4385541dd88880d8959a501eae887236c1e3609b86bd483cf8b74360644f71420fb716a9c65d7a6b9d80147b14377b9739a8fac63646da42e296a208645b9e531a45ccd7de97895e5715aed2f90600dca3b646770aa5b1cfe4f0a857614546acc8255c746527580416efa32da162ba9569f269e751d5c7a5e6ecde6f2959c7b35c744a43b4b84cfc306ad0b8970e0e8ad0e7374bbbb1eaa2c33db32e4ca1ed4689c825f9a911c98eb6c121425b51568a27da71616555c5efc76ec904b905c20bf2ea6f42f718930f3f95a037ad6e1662ed3a797ab65891896aad2b9d52152e9d2dc8f522fd905647a566c49cb9110c320bf0863a53a4b84879a136aba7cc9cef5cb894258e3e7602b5282f272a2e2d9f06c3a08e850ae405cdebf00670b4c36d5bdb2c1922ddb601ab4f3cea8e88bec102679a5f6805551f5bd04bf1c283b17675ef978ee0f5e803347c1a2b7acc64e50e9838f8dfcb1f6bb79626944082fe4c4057a7ea0ee2520249bef875cbeba76d04891bb6d366f91d66797a27d3901cb5f388c1f846431b461da3c1a939cd697903fa5bac0e2d5e9cdefa81648b74e3c5b8bde2d4dc30b53e3d0d4df205b1b9959890f75ae1792ccbecfdabe81ab3f8745b39f22816e99bfc2fb0ecd31be9a273cd5a9927677098470b48794c91c32247f653af8c45251b263c4f70a5e50642bb750bac298ae563cb23c636bbb2ae20a3a87cec92b1ec2f2b47eeea190d5f1bd6f2f2bb4498a5c528151f01a96d3e5535d3749ecb7995a58b1f58eaa379ab309a8e746104a5fb3965cd5dca8db14366f6aba16a951e68e4addc2cbee404b770a57e1129d2670f852595c247b75b8b6d327389f9be91044ad47d77810c5671da148f5d4e3768f695a7ada513419e94ebeadfa3d3d52fbbd0605c2b559a22566d4aa62a17174c3cace2a2b744808dd4c25c56f4df3fd6aaf30424e6cd9ba08b63a3814466ec74424beb93c32648e6896cb3d1446525b2a2a84a8e4634e3d11b42cb79032aa14a8c21d5d83e090d0257debf7802b3f81bdb5007f5580483526b823f822f335b3c78ff6a09019eefda27197ba3b658438d7fdefe432d823bd84300d392ed41e02dc3ba8484e0d75180c6e9888d854734b435c37c53a3d53bfe94e01431a6e477a66ac0ab35486bbe92bef753d4d5ec65432deaa26b11374bdcdcc1d47342eceaad066b6858331461c909fad0aa66941d2d0b24f4d7aad0a3eefdec112638be4354c1987af688d697e723fcf9f349032ac146f959c9db21d13b13bd989aa18758c429e1e7efa32b9c0f507d0faebc9b23c78dc680abd180c74169f94ec2aaf0d693819b499065d561de08e83733af984521197d298754bdd5bf637288db3e919a1ed78c9a27b84e1937fba378c3e225784c6d84ab48f989b512950e53fa6c9830ff9277fa3c597fe218b0adc27b8b4cb7c53b520567d1d6a757fbe50c1598014600678995c48be675a9eead793cec61c6ef1bf80a9401a2258efd445734fbed90fe27348066a7bd0057c4beda5e24dcea48a192fb7081471ed820107aeec5218ec452b76e601eaa341b1f5aef8c61e5c10ee6e550f5522345ed2fe4395ec1d9659d291fc9fe05105321159814aa07930e5abc360d843fcafbe9cf54e8c17ab3bf6208b590eb2653f0f4d35a85f96812aa3649396751c38af6330780e6500c56f35fcbdf85aef88f231a713683f52fdf90f956235ea35dabe4e7a1828c509a360fdefc8613936fcf3c34da873b74604c800e20a374d5451e45d06e43d8b61d94cb15465cd911fa410a4b0f0766579c75b72866553aeeda9f8474c4fdf873042c38518db63815e32e37fa9aea5669c9097166900d9ac326411bddb21f4883b596cdeae7f2237c805fda144715e87234fe759c7ed3b610e7e83b2275f8db01ed17474e02ccc03e81dba1cfd59aad7a27710b3855035e749981924f1579ccfca0c720a27acda8b76c6075c48302ea46fa20870b596bde1da4e53d3eb4a61ede2564ad9be4826b00ad7d0623aafb0062f4b7267b8fae41ad371c7fcae1b12690cc83e6ca8798eed9ff2ef14b9b414e6e1d66e39ccec1bfec0d24512ea5a3be37afcdb946bcdc9f10c46850a899a4655e4467b8c7860ffb16eb3602e566870896d87dcb0fed83f68038dc631894141183f7070c0716956b3bf478022c1644881dc0c30ee0da9d0cb9606e1a909c03491084e7d9af7793de10e37fca2df2df322ecf70f88f5b1ee3a3d0fe4e6e854997a4b216e7c45cc73dc591a2dfa2e37ca769642b800cf6ce3a65706827598dd37694c1df22703936765ce5ed0b6eb41c4014b271117ca8c488e7bb0e0af9d5c12a9f9d87c63840ad36231c68765d73d2e132d2fb77a45b2b51c86b40c27a7fa9c8ba1583ce117247e92ab2b686d6c1b84409e3de21d7b48e342177a5acbf0d9529cb965b9fd4f00e7a645b315fa0a6bf0792b04aa13c472ad3d91d7ea505e3a1058b1814fb4ddd6552f5fdcb1c64658a0f5a088804ab5fb0b93492645469f94fd61a2b94460d4d3aa40328620691324abdcc96cd42d93c3f6f29c8d13d63652d872124dfe6d610d722cf05bef0abd3f152d73394f2a82c0eebb30391d39d5d1897b6ac33c1de6add6f9883ee6f02ffdd37d350c6c596954843fa37ee512f596b57c3047519f30dbfe794581035512eae428e395396fd46356a4e07fc07b0e47b67470cd4326f3b243a78960162b83326ff738a7a01db90aee3926c6a2f36193e5b061cb8a2194d313f49b9017eb5e3d6dde4255eff361708248b1ba25a5b8711d1ada";
    }
}
