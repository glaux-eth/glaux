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
            IMPL = 0x515cb09D86E877D03A4eFd7cABA6de408d3b5C62;
            ENTRY = 0x4F0608B99569C1691E25a3837E2e8acC91fd3230;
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
        assertLe(IMPL.code.length, 22860);
        assertEq(IMPL.code.length, 22851);
        assertEq(R.code.length, 20775);
        assertEq(C.code.length, 21687);
        assertEq(V.code.length, 2058);
        assertEq(ENTRY.code.length, 6250);
        assertEq(IMPL.codehash, 0x676707f5bd1776d4b4d671d11a84265636dd73c042f5de0b6612fa93a4961304);
        assertEq(R.codehash, 0x7b694b0b144a6b8bbc080f81fae2a5e00ee4f4e611aa87e96a3c75e8c85e51b0);
        assertEq(C.codehash, 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351);
        assertEq(V.codehash, 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039);
        assertEq(ENTRY.codehash, 0xf11a3688c8ce5166c7a6cc53705824b96f67d1a6f9ee03a927c1e4f43a4be74c);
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
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea33b3de62f17d1076cd39f9b7979a657afad28b086dd46a94907d487813c6be7d9ffb939b7a1dfd2e6b3bda7eb4aae31315c544d4de8de914afa934645beafee2434ec3794d46f7c13372d7ea6e1c0cf4e00a55a16a08e12d8819dd523ac6569e2f7ac1fd1cfbe3643243ffe7538efd9ecea41279324e346c92aa642ebb4d488583ab7b83d6d0dd5d50eb62492dac68be01ecd86868f3952e5a35d4d24783b92b9bb864b6785e6e273a7719ab2eb2235b93833e9c6139bc658b85dfa068d6bda1105b8a6df13686d52e6a5c42100860240174db0e9fdf92655854fe894f5a77abca48f7830cc8a4ff7b97bfb69e3de845dd72e2882e63d9186f4cc7a80641366815850518e91c5d5f67c6b72cd78d11f8c0143f86cc4bb93c0e525a5d13db22d841ed384633c0a352f229cd063170b0295e3a6f673ee54fb86511470af2d5cc04e436787612a3734b37a1d51a24c39c85f3cced401214415af3d631bc32a4e7a5ec3ec06f5b46ee7461ff7c261630cd7650df1a9177feb6f04d67a58aa7444e3629e40e2bb5e0ed94d7e158aaea40d268830f580e70dbe87d6068a9a1f7ad1fdd21428d6dd5cf428f82e66f632fac1337d58d48e829aefa251fae14ca261a2994dcebadfdfe1e70a0544e37ccd367fbd2d5e873414973bcdc2d777bf682b2474f976b616b20e0a834194d0fb0943b4f6232063305af9b3c3b72dcf84d36e4a8c0fca00664c7377709a1e27e82366e56d6a712dbc359af775180022a38196beaa331bf53169a1b5b6736937cd3bf4cfb1efd82dd5308d3e86eb5598950b152c84bdd513bca349b69e638d926c014ff56d2940c7383578f80b485e66441d7898225f45d25909369cb5bc16505e3ed3bbf2df705c225b69dc146d5e65639605a8a66b0d63d071b71c86633ae70cd966d6611d60b32ba3d7e0400fc34991a576bbb9fe6071dd55aadc59cac8fd5582b6cf594db395294ac24f93ca2e082b87215a5f28996b042a2e0048eee170c8dc73b577da4192a31b4bcfad50df297af6bd010c71e9e943b19b312e35992a3912db314b4ac4a81893696078f7c97e39673ad7a497d790fef4e002b14e3e9f74838179ebcb96e6ee675271231dd32e01fbd58aec58636881ff7320ed2a100a5252d279f5a6abbdef051836727e352e966d9a759f57c7543c0d5c751380b495130b66c356ebf1058ccc1ea82988eb2f5097a157b12fad7013d5a864148b99d3bea7271ee134e11185ec84f9ba9318de1936314d28fcf0d14c22278d53cbe1cf79a7722596b0f9eae5a7c22e509fdacb2ee3af09982dddda0612a76d4890f812de8d0003455b0032eb2d181495796ab7a3888e3319a2d3895b8133351befe40130005b61855b441aff05babde086547a3a5183a497f64ed3d289cb7c59c7e82a81dd63e21a11a560fea73bc905c92c9040996822337a0a7f1321bac6e9289ad3043f8024da50e66bdbc77e484dccb262976a19935357511a6d5c81399a1c73c183fb9115b34958eae237f45850070e17835c6003d9c0c06f3b009e196d29cc7518e371c98c1f34b390cfd98745390ae2717046d7c5d909249e9e599e6aee52fd3267eb979334e21ba58ef8b8fac7267b710ad0c27873dd119e9f95f676172a07ed60d4d1b3b03a55fb85e0362c60935bdb5599cb175036c2cb0701e6ee22a3f8730b9e394f99492a6409b30529cd7edd68886f5aa98b82c545578e4195db0f24448a25f244bda787a2cb40db425ae34423e79f53859919a277ba0e1483da4e5a73ee674c547bd54edaf98ca95cbd43f1b2b1543a374ccb642234fa798434fff363edbec8bd10637253bbfe2376c3bc21f09202c3c3f0e1c67354cad5d96e323e451b2e49ab97489aef2feaaa4df4af50573b03d337251d64fd3c4a1441b45f5bd30a1a60926bc85c8676bb14062b39651543d0c6aaef08b471ee7ec90df16ea4ea7646cfe24c7e0586c0fb50df322e544edc17d134fe28d9601bd3cde8b91cd94937e5338d445d397b8b98110938ecf35e1f1308f757a6b190827b75c650e02d6fa909bae855196f1440ecc030bf07e882790d56329d903772036783d15431bf7c8e001318125e7e137b3e85892e6a441f104fdf6e7c6d85013d65d034a9cb843f6498f012e1d97ee7027b5636a6f569047b4d005c957c3e40f64deff0537d3b8b0c2123ff94111d83f99e4af22f04e494ecdd43af74e6fe66225b1ed0a1b36f89ed7a36775643138cfb9862114eb5dbb88534fd5621bb604c5c135188b735fbda55cfc2392eba089d6968105b691e827b0873ad426b0b8cce1cb32da64ba19c3e0638b4eaab43ae1c9c1f4eb0e96296d0f2e20c049da2fd6cdff8ebf9239f68afbe011e313b3b8bfbdaa39dca91d1cf03d281b623c081ff4430536e7f3b76f80a8a74d97c197fb0bd16064d0ee0768af5f2b119a7704c0ec116f19421189c7960e37b3fb694bdf51ad68c7106e49575a47faf85a35b3d2ee80422fd07a4c6501c35c8bec1d62cca81be4702d2e4e679f1dad021630a3270e69add69d2805bf61b82a03a4a8bb645a9d22c8d1aebb8acecc888d158cefb9e8834f32f1e1b842af912a2f9bf91f9593d1a67388f089325c77b263fa65f26865e15ea5b93910e4ffa564b5336602503d07ac024ce1da6385e2a2595c5d4f232eaa4905ab9867cfd164f4a1a2f2822fd12c6a40deedf2cfe775cb72e3dbe09787366abd3e9f4f25ad209ae91cec80bd198404ac34f42c741263ce509acdea0840d09ab08f6e8ca0fa02ce1bca3ee153854ad35bc7051b1f1b98dfbafbbc39d185d740171ba5409a844b1e53547147c1b23e2ddc7f803c40703acb8a095ad7817c66042206759ff19b2384b7b5f0fe20de6a9789ce6e17d52296b78a1278944bd75f0aef2f3b68dd0ad16d4bf57bc2d87c0e39ddbbce1b400efcf40d6107eb3dc43e802e182a70601ad491e316691aed8d72d8ed69cd983ffcc8e5a805ab426125e0b547444c1bcf167b076904ff42dff8ad211cb5c3510489103a23cebe607150065b7dfbf712564c65bb67a8ac5f92e2002416d0510cee11090b1deb7b63c401d878f009bcfee5a0bc7586939596f9a7961502c498b1e0ba8c5f5090459d676df9b7b2f4f712a9f6947b7c7e18057dbf641618342accb5da61206b88b76d45b4ceed2f033564671b4e17cef038b0f8569d5916f874a110129b6b7611a4651a40cb14ef0c8d9192b6ebf40a378df14e9ab5a015e2d5e6ba3ee8c062415f092cc53b175e62920ddf71f9992158dc868e7be471a5dfad3fc967b8b825c9c6d45d0c7f482bcabbba515e7a43f4d0d46145b3fac1ab7de4450d84f95b38932b490e4206cb718010f1ea906e9838afeaa17a782c5d15f4964e63b76a7dbfc9aa85228198d5f3272ad10b1896ace63a17f964eaa1c0c5ad47407f29579fbb739491d8b71b39e6a8538c186228f1569a5fb93d227c0a4904653848a4b3c8012d5d21f85ccc29dc25f62dd2574b71cfdd1912eed48ae004edc46c499262c0b4e575d037ad49d28902c5cb81de6f05649563fd401fbc425c18c1b90bd7350df3f4891bf597fb077622511906774fdff961f1994b913d6a2f4e58765de335bb5f531caba0497b6debbfe08b75c4cc77e91201e30b283445a0fb7473442512eae0aaed9b9502eaa41600bb5cb21427c170caa4dcb0c9468b822684e35cfd70f715f49cdef34067955770910812a353b5599044fb667b07b577c886a0d777c1f853bae9edb58ff09f6f700178e952be495fe71194d0a5c80b4f63c373de1cbc8ed6fd2caf3b82b2f0bfac8af51fe9eacb778e4b2033ad14094a8e1cfd8e80153ea45a74950c0fc2473a7bba4d1cee4a009722142824459815fde7b2f3630c69e618c1d97a36b117ebc34d2d8e09ee5b7e3d02fbc97152fcc97a971a97b4d25d3f087d701d33ad815d48dd88935f248dfede514e21175c86b65ff31eb697c15f50748a3aa6ebe6ce89c8a387ebac2f69386b91564c8d7d67abecf39b9f8074b0f3a4d553ef066939b87bb3cd793dd5d34780158e056dd1084a28607bf2b07ffb6e43d75f1c6da66a3b4a344425f22425e2311adb25abd9faedcbaef9dacaec7ac8cb4c7208873b99d618ed8bf63646fcd7945259012809ac4108f1d8af8f4a50a204a903c2d89d6a0e7d2e242f23629dd9c2b587e03bc69c9cf9354fced1f5dfbdc7a4ccd5d54ccf6095a2ded16e9be5c604b3135fa3270ccd6fcc8f3e0e207ffe87ee396c41432ca4d16ecb7589694b465be0a881a89f452871c174bbacab8f0c9f93599b79f23632625af0006ea565e25d82c7804c3297affbac3e37ba727a1d30a5eb6f5eec0c199f3e3d6f6e0072c13df4beb7c8abcf81a51dfe122b22b88a9c10a6a2eb2bd5dd2a5ca140d13ff042d56013255b2420142d1ba06d68acacbfb0f86274fe3b019eaaf964c32125a863b4555672df263415bd43bad07ebc8d3782026b79a8aac16be05452a0c32d08c70d8df796f2bd70092ce2328777675eaa5238e01f1482b34a9ce22f3c39bae918a3f5bf0ef8d1487b19ef3ca97be2c22dfa7fb99ec5ee334120338486c6285e86bd1983b6f8e54bf1796732ea1574c05637b17b9034bc8dc60c7a27f1cbab8a07d255c1033b18ed7d3f1403ec0fd83b89aec16f13c85f71cf341524a004427deada1d2e6faa64e4da680d38471410b2c7d139db4a203899b19e9dd9918b2facc8736baf9cfc28fb5e1de463e9054e852d622c503992bc5cc5df87f8117a9933e8d328cc8940dfe7405dc724f300bbfa62b8528e8e5393c879cb6174200932850efdba616b67cebbabf7d85efd98bbfed2ef97162b2f38e7739763c4201c75ca0ccd1aaf1cecbe1b8a29f36894eb14999be29aa61a0f2b1b37f87b8584cc870ff601dfd6afd49c06ec91b94fccaa9e7dd933ec95e110145bae00d5ac2a6c89fc93455e6cea03e5d428a078c5e52a63ae8cb6f9ccb0fe905dfdac755ae3f2a8efe3a6853ffe2a4d8d4a79a5da9f6677fdbe95db7720f4f6638a472250bb1319fa60c876f535b0c90d8b7f3b9e7bbe9855a46c2aa1655e983c08421ae42125af23746f4c0c01ab99c53849c2f1f1119c418f841e43d89a171c86a64a6f0b3b1c34b49947fd75f719789c36bff315533457cadb41058b91d195d090dd29a044cc1c94f9c26c69ae5a9491cabd2888a71360892ccdf3583c2c72f3a7fe4b3f6426a81464560cc3a669ef0f33ea5c57f7c9993de4c28de1b2e63ed71553e4f8d4f3c07e1a46d6daeb809781fd356d9041b151f2fb2a4a953989d00df3945fb24e830e2a7cbcf34b41b556076c0f0bb740205a520d1f6d1435b5e961a559ac739753dfe5bf753d569e35cde4485bce00a912105d2626b0e14d8b4df700484e5c9cff87c53b7a9fa643d63e06a6afb28bf6468ba52675ce43ffe78f4fbf947a0ce96733456bd91ec98b3a6d1c4e7ae09a8003f2ff35dbba0559dc4c928734d2df0188ed58d126f4ee67137b8bda59c3d589254ede8fdce919ffe87f220a14322f26c7ef505eed3070f59eb22e2dc12c132e2d77b8e7ad57460726cc414e8d28e3223498e591a87b3b3fc1e95f0e3a85d33c38253e8eff60ffe8f7d705fc982a8c9b759b1331feef779c6ea0e9d52185ea381ba3e086601e439b5198dde862f47facdec508631a01fadd082d7468907fb0775266c9ce79ca39bcb0cadc6878bc7435cd23c76cb94aabd9b2eaf23ae3165004fd84b9f3287e5e8a67d52640a530d12df4c110ae33c58a6c94992b453e503fadbda974ae158ff5098052bb1124cd552dd3502b50092dd74a95648b1026c64ce80d0f7feb5c5059134289e310d9d7a3cd54948f54972c1e365eb0c61c0f96acd4e29007ed367875bcf7bbbab8b683543040b753c29a4b614da4c4dfd1de9e74f81473281f20f44a8b2d0b5b9f798a8c05bea1624c76e0e405cd4e492b285ca5b593b6d844bf2d933619fa9abfa28550e47c0eb88f718e759c8bd7fec6ef3b522b3738e4da2a92983e77e76824f018026b1ebac2089615df76ab5a230f7f96d9a276dab4d7892dcdfeb61382acfaede4ebac1aea1be5b47a60392c1ca092c7315bf6e2297741aec53099be428fdbce84acb7c62c46a99f15d74ed9f1816101f8b3555cb4f90158381f7d74611999b0b99ffc33e8063b4951f9054a29f81029b5e3d21e75697726dfa63cc754a8f87e371d4fd5b0dbfa089529dd199e7a389abda8643e1e80b4c25c7879f8b2113811b71a18556f9dfc16dae924642934670d10863455289050eb94b10d571c0bf7933bdafe1111b51af1507cc87f12fba0df44b0cb610d32d40a7f09ca10a3d5d68ef7515d399458d5f91434190ecf6d19f43d68f13fe6510bc616b2071514739fbbe07d9ca84d62e0e2f86d74d10ff83e07573bb327bc9e81ca24969c926b2d2fe835c36e73c0e6933f1729cc445075a3890d87b09ea3e33102f2b03ee07e5b7bd78614f53094479eb4fff2e5607fa3e07f258e906df918de975d2c741c32a16b8c94605419d82988940c8d8e8e3569e556b9f06bd0f4ee933a04c61b429409a8ddd43ca852cda4acf9ef1b289da604f6ca2368f88171c6a7d68897d639635f838f42ecc2fd9a6891b3ef2c717b67c521091f7e32b2803830fb2674a1718a5fc06a09fdccc584c0efd4743d4935f838a7f857275399b7f55792bda00411d31985d3e6271e41c8cc3f3249f0999c4b3315200fa9a6b48c9a35186757fbd35357e41bd94900f1d950126029870cf2fb3493d9e7ce1e97cc404ac5b7304c526012adfafa75053f49b4e71f1c7738a03f767c647311cb6f65ec26374ccd658e3b9fddd35ac47c3b652c98dd80b85bf13cdea8a56faac8d5a0d78b0d0b35efded347645a2abbb0b8d222ae35275387139369a663d6d13dff85e1de508096d56dad89350bf62e47e0b67c7111ee3d8bcd9213042d592dcb43542be026877cfbaf526f02c7a440f45b992f49fb29d47d3613e3f4ec307d7945e819d64c8216ca5ba7d8abf6313f1bd1457832086bd9b5f2ec415ea084306805139329eed05a5272b1c6acf0e0dc9b226ca48db2bf336d4e4de3348babfae423be84beae8fa8e3ee2143ca4c16ee8f7b9f5afd6143016303af281683dd5b3961bbf588531a414983453ad46c72b90a140f0f09a312a806dfb01052f8c950a8479e62b377263a5dd01035320f2c6bce7453c29d093f94fb0680445f8e4a14b7490af94feeefb1af6a6cd7ae224846d04f165921497b6be45ac8d2b9778e6282693b440c2e4a386753eb978360425b1063ad0b0d15e85582435d8f5470dd90a9ea17774e637277bd5ce5a1d238a49fd14af537b01fc9826bcc610be52f1f7decbefb3a9f892586ddd274652a9f0976c665009968baab76d55db7fd850d0aeefea7dcc51bec7bcb8264fb1efc1913fc72f91232e748c3fdc1a1f64d14ece809153cb7f08ba68ed579c8198e6ab1a41272ecaa9441f8d5219ac2e9d0c7817ff12e0d823cdf6c82aa8ef723c652a27e7373e8cb79eb6bf5f65ac2a27010d2d6db2e9cc9dfc119100587892baaa661a91e11e3d4da221950372312d50733382ce71b831fc66c9029790ff9ebb1770c22fb6d693b72a55d1325cac4cea812f67d16e4293aad72bf96178ef4bd62d4ba7ba51ee9c60e4f428926c97ee7f93b35a1096f1a37be665933e90aeb5aeca5da5f126f2d86069b29ea427eeacbc5370b72dbc6bc816eb1a8c21aeb0f10c789969857ec267c05834d0deecf86959df939589309aa66fb9a83a16b374e52dd1b3e8fe490b42f6e2a4570e9ac7135f6d3a52424881a38464c757cc0668b0ff2d77f73c4d6333c0b6bfcad0a90ec71f170f5d88b3ec5026f0f3342f32fcef9a92d87171ee281202682935d214af17659f6f9db0645b6d4a3dedc30b201bbe2067b8a12f91bcb0c5414c7f2445e4c587ab51b69792cf38c3b9cdc2e155e869a084e6a9896bf94dd828ad9dd9d84d6e8b133a35580cdd128db8655144b2d2774191d24054cb16a60b024ce5cd93586cb281b034da3cfb863ee502aaca7e1204f9fcb1b85c686c0b80bd89275c70b2dc5a9d196746497529a6a7be3802bc8c00a9a9bc491a06ac98c718f9ec01d8868f2f3f8feece73c99f9db7db4b67150388b26b016bc520cec161d5cd6b1c5c127841f71ad6d3cdc3248cf2654e73a0ba87663c94c72ad4cd8cb5be062863576b6800dd71748d5f1e229b903d42845ab0ebb834b133a2e4ba66c8d71278ad90d2d944f1f28c46bb21ea485337da8e393c15d0bf234e9d07fad47f2e212b4ddd586374c66d788334b5227fb983bf402ea438fc540dfc493d924cd95f43fd0ecc51dcd227687cc8fd5456f5bffdb0446570b642ae78031bffc59120e3a560d1e057cad9f792048a69b987f60e320cc93dc0085958583a8e0b6ea6f794f28268b9be8de51071e36863bc36619072849cbb64224b921df5b630b9b252c1f38018033e3cf9dcbe286a2c5d950255d2b83d41c304f80d01581730b1ab0ee24b4d2867820a8b15c3218922c92bbbdc1fe80b2b733287ed2e135a8bf2f7701bc2f80c74ec2447a741ea0947fb9b887f0e29f8e8eb3ab19f4b458de7e290a7a14cf0b18a34ae5f17afb3454714f40af9f32dfac3a494c5ffb83b00eb9845524292d45a054cbdb22b3f9fe8d37b20502258634730882fd5ad3ed16db192ffa361d8fae8885e31d3d0f8961df72d80f3708847e3750e52098888ecd832d68e81f14be00623b0d11b96ac72140bfc170bb9fb1f1c7fce813f71319e95d9dbd2cb07feb5b093a63e6c4d7d21af2b2ef6102dc96de7c74b72479a950b5464758b803664ccd918785f1d0307d03163a1fd02140dc857f9116c8a32c6a658fb0cc1fa080882b8d5bf457148d561f53a033e2665d9132138ab302636e543b6c622151f112c62cf54b584f0e747c0fa95b01f8c98064cf28d94e1bdad5df954b09cfca50abc3f392eeebe8ec14b3904082e902ae7ba83a89e8a6d4d27dfc22fc6fdd8acd7e1dede48023e4a5dc23bf1d27a60ee36182776f9fb4db2aafa8ed205d2df8e57c2feae667a5153d7e1a0355606db745a50d06ed4ffe5bce495a75baf8a0e0ed77fd31670e37bf4e0ea5928267ab44f352b7488f0d02806ac80cd47aabebc13c4c0f6344c6764c91287654cea6e2d66108df55e57b179f7e37a8b04b1b717f551fbc5afce56eb301c8ae55b92825fe70dbb2fd0b4d3a8464bd44b89aa64b55325ab73b948794da47f4ec6c40cbb4fc4e8bef14f7396da0db1bea5fc22bdc89a8915c230b65e915dbbd47258e4f9c4b010afb3d5297101deb3387df73c7ea0bad9e4625e275cf8c49e86fb59df5ddd9b0889e6de64177b46ebb11fc6a92bd19015d198fc96474e2d7d95d05c35a8a227430477eafac5e7972385889268b0e876d905fa4c331b5e761ae0f2c1b599a2c38ad85dc6edf476e673dc2dc03872cdf47bc3036c9cc9a5c370fdae2fef080afd1f31a9dc95eb0b0d91a32a6d320ea40cf26deb808044e55e2586b65c2f17916e9711d37cd7d34ef99541ee3519ac6b357182aa5aa82d135fcd04390fc442222f4fc80e72b2a358afe260d09b68d80458420e89a3d4111fbbc0b40a9d49a71e7adbb62c4e3435915b7b5eaa8a5c742ad02507c669462396f106f0a337818d545afa68b47a4b1cd70287e2f70646b03a51ca4b846f9b8c3731071e65618631f8b9848e2dd687e73604ad3b2559d2de38390d764e3c8ccf3a128f981e447c6057c6ad129fcb94332563a7799873fcdb297234a673e3826869d0b9f9596d94e49c6bae4fc8136e3e8e5ca13e9b9637c467c83a29d3e6ff4975c1673717a4573bd995e4e18ba4945646a9ee69fb14f697897849f53e0561f92809e75e49a71f01681e4e3becfb7dd45ff09b4638c1df3028e91532b16d68ce48de0d3d695e2498c7063ea661c1c0bb6f312f09cb6d2cdf6a6c7fcf3a0a01b3f69a819ef209c0b2c2be99380c514d6c9e4af4e0d010f865f0e180460665135b2d38028b6ca67e716578c5ecfca9349be8e16a45142b97f43f53f8041838fa09d26bd0a8522edb0f439eb0711299c9e86122e686059d783ea68849ca547fa21f937a18ea4c375352cdfe7b0749a029e64908e47d1928f571c3c7cacb68823f146ee8ef59c25c1d951a7da9b7c217ccea03760b710c2e04b726b79f61ab86580d44c33b47741fdf8ce3f22cdef8a6d9f51a1e4a4eedca2b2713eb0b82b3b5c05528c968c9c95c906ca4768c140eae440f9ab051772e652dbb832a98f19c46e4552e93be47936def81f206843e7331e09c02101e7457a12232556d4bf08bb7b742ee96e6808fcca899ab5088ae3317a57661feafcb9f169de08eae4ab4d2493d3a04975ab4d045282bb631d16f3f73178fd438620d0aeb127c242af0066471c175dc41e5352f3c87b3408be4e5dfd0e9f34a2624bcba6803407f1b7397bcdba1cf8beee4a2a1d67feebaa1fde69dc0e8c3f65da0d57f2cde22e34ac5ef1bce46dfe9827edb59a73e50f1f2b7f51ca03d1c874e90d91709aa08ff6a02911550e9ecb45e29ed5661f03f4c217326ad4966e4b0ae737acf22f0fe36bde79bdc746aa195d35f4f59c5aa33267a06e99e2623d75d472a59f314fc0723ac718ebab482884ec49e202431f75b0ef4a3a7670a9b76f5497da4f64fec1c1d68cb34769e826abfbf12386eb03ff1d9911c5ed5df0ba66d625f71ac57592f30c63f8864d35c7ddd9b84e2e3800baf07e48ddfec21b781b4c049cbc46865d212a119bfe782f4b22fc71b8090f7b1ce7045e1ccbe1a0723512d9cdefdf8282637705d335c49c44268a82acc2d4b516a705ead9d9bd50c04670b2a13b484fffec3977510fd97203bfb353b1c779de7fb391cb72b2bfa813c1aca7207edae3b921830fe3fea76ed57c4376f5b91dbdc39c4b0c2196bd670385f580ad427b572122cf186ea25bc4141a8ad52d35485f082d970694c98cf250be228f50f090f6d491b0f79ba5941a54586fa858af169fa8340312150ece862462192ef4f849f3131264361dd96705fd29808a08f6c814391d05aa2b3be594a1858d6e9cc9416a323a1dc3427750185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af653b09882e010d0ff87aa92ad47e51fd70e981a73c1a03dec018188a8e20cfb3a5a6e73fc0790f1c779f13f4322410fa35b46622ebb9b1521df8c8a30ee1c597b4ae7ed8eb5398a5e0cb0a3f6c39dd514bb09b2a62a4d6be6ba0225b3003d90eb3611c1fe1398af1e2f20ec3bd8475de69a1f094c71844b1026226372d00fd958d1f475b42297ad1adbfad2a325eb687b78886a0bd78b9f12158cd79de46ef608790e05ea6c8d556c7c8df7075720c0be395936deafde521869ec4a4c1ff95aed9bb7e63a474ac9445a8a4ef8a6090f0cf595fb984f68f03afb05bc66c4b6d557d1f1b26f755da36b8afa2d1237f698a69ad3fade83effaf9243507e10cc1470f2250cbfdf1e68af4c14219811cc8973efb6141d67e1fa117e3d6e69f371ee36268eb97bae8868ee0948384ef9b54b579bec2184361693ec8fbee116a81fc17572c535601cf11956aa1e81b927f95b4fce40754e84f8d5f265c39b64d9f946d0c6c0b178caabdcae80777486501a8c7a2b5580a1e653af8f6f944736f4a23e65176fe872af8807ad3285f6d991ae8471ca9945270551f9fb8489684444b5e66cc06627035ce51d9a9e990829cdaa064df6317e4d310f49149a417fd96a017878d79572c0ea7a4254527122338525324a5dc1ad397142fc4aebf3453e23c328b480beb4a65586bcf3de06c1a1d2a0a39d620bcd70d3575ae1cd69baa7b27241f0bee07803c45351ed33036370d3cae7cd750c725d7e920a93703c891bd59f7251b7617be1279f73c5d77635839a79ff4ae10f99eb393cc4d5693f5cc2a83ea5ebbaede929783fb55723cce2955b05896d3463526f2f1dbc9e8a50c6900b6a3ee00048ac08bc96a09bf743025e76a5a8fba62fcba9a1856467642c4d1bdddc5de603ecdfb0c7b0d5195f04e7796cbbb5b4db0f02be6227f43580c2fe734077fee4d1e5ac34420347376484880e9c0eb74e0e5df6590541523e46ea71f3877163429cda8aff3f0f38a01ce24b1dd72b41b67a9a13d6d8e3e95950ec88eeed88ae042918ec1a3d0acfe3678c6a711ef59cf511729f3c517cdefd60dbb7b4b004f2ea753122a23c28ab2310440973b60274165ec46e6a9c5138c64b255a3302ac9b8f517b60ecc428eb6306c1efc324bb4e23c9951cad4421f3d0840dfc798e618a3edee178a8aeef99cae1256532046567ff87fb629fe133d4bc0fa5203c1a6f4c16e3566cb1de92ab9d3f0abe33914608449fcdd7e0f220128769e0ffc2223a87261c41efeb474cc0122500134f12a030647a78529fc6d3b5798c29c7b82501148d6f9a25833072939a455b2f5356c674b103ad523c77462a9704f7d74dd88b77539cec17e3b54463d9d8f1cc72045d1c433328d56af3893f5d8ef8f025921a8127297ede7d9502c77837908c91c0df7b4e3cf26d618d474ffb259c283321cdbb8aedbd6f3cd7271b5be61d499320f05ed215626a094f4134141ca2eb2982c614b6ceb343b3a73109817b04b51a93080f252de2e6bf81e89dc288eea800170e0effdd6aa276383015a4a212bec1b374e4b32b09422b1047df2bdbbe11ae0d882eed16d1c7d152d12d162bd3d4d29c64406cce9a16c559ac2a2f5811f9763249c7ef1509cdb3aba0df1f68a51774b7a4719d1f5f4c193732e4cc5db921c79eba26b61ccb51e4844e189686bd60a77c4d5cf76f72884143edf0bc0fa296f4f88e6898b67184a0bf307b0b0069accb7e1ceb813bbc5ac75f8a1c86b95b7d6b29f305937dc6dabe3d90727a84fa03a16ce668b28fb1ca9d239d96664472a831e0f4575fd53b316f612b654b3a85039a39c7cb2f3d104d4194a0a6f35ed2689cfe321aba22615851fe9bff8f7fd36c0475bf73068fbeac6c9d6b4ef92f2b2c45a90ee3a4f1e03673e9bf84adb6453482ba4480c8102d42941b91e82a6c2ae187acfc7ce23a6dca402604e2ba7364f677c737dccca4d903b083f926e45c799343c6a74ea0d382727b65dac997f94275a29c092225d20f0e058b5fd8b56142616be14a30592628b03d9d6b4f9e8c7314d76e190e50544db1df6058e8189b5c930742a4f03f839c3b8bfeae6cf4e664f45d49b568e4b6f12866c2a473fe446c330cce0ff7ba9fbd4f58c9872959972409e792a7c2727296f03da4fe88857f2427223a72d2a8de0e6d7fad8da6659f5f51e447894bdd26ce534733073813f787bf8e02ce2fdd2f7b8f3503245ce6b3b12ab7ca804914e737cd2f7df351043caa07d114df5bc0ce6c171147ba3282f68d1454d6867249f9099a98ec9f4c2b7e068eb7de24d2d5b1bc2a82d0f09dfc23a62bc3f14bdba4aa89a79f1771d62c8e80f0a341fc178408dddac79e445a583c506f3580ad0940a2a1da21debaa19a86e64a683fd34d68b4a13195788cdc04648b3d0f754bbbcdcede450de533b5e06109ae485625e84c299649d185c7af767d61b0fb81edbd8d92e712c81be258a0864dd5dba417834c21ac9c7df2875b78d0c6bf48b9df115a53b247463d64377e15f431c268f667c816e2e645f3a418fde9635f9cad31726402db4395ab4f13c87ae10851d3d5c1751a5a577222e04bef68736d359151057312f6d633bffb9879783af861ce3056c732ab94498ce49282401777678d1e2a0358b693267c7882602d87819396f0880e1ed1c145f8b2b5bf14228e8d81697191811fb49f105be8bdd121259b214459c7d48518c818d5441cdec332a474f8b033fba87c08bdba62cd1725305cda10af4649d968ac77160343d9b40535bff5747b8997c84720a1bfe578687439bc16cd33ec3eac5d18e67d15d1d37c5662a2977c0925653674732e9b28bfe1ff46d7a39d4a8eacdc477b2d6154a725e1613093815ca45a06ca9573d44c7882a6f7d5fdf894be5380d927b0dd6e47349475006335af10b9db04cb1fcc98a5eb57b29598c1b152d87a1ed25b7d530bbd5fa39ac80b2daab0028aab2bdfc1837c69fc24d447800ae927d0c9cfb97388086d6d80863de894f1421cb0796fbd9a62b389dda43760a589b9872c6158fd7755f392f00790e362cfa7c3d613679a32d402b42430db2504d762a8cab99b83f5037d0cc5623bc49375e71f33a960abdd13c52a7416347f223ff9b62882906adb009406c7eeab7e7e38082553c171551f1fb9cfe78cc5848fc1cce9db874eff22a2c6b0f1751188c1947af0887dcdd895496400e784b61e49770fde05c66db613070afa1f771a0e7e6fb53bbb3b8352b280e1f2d596f0cfdb52286e79366cdb9e6012a85a6ac201ba50fc488374b7b3a857a0e20555b22f7d7a5a68b1c570afc5e40f51d51c620c0f879b692908299e149ce41bec867c72a9f4ef513f47068d20a2b6b14be5d30bb0254e18630806456d3540d28c0f3b775347621870490e2fa08481345c88d7149a045749f175c7526a8e449af4754d6faec5913db0361997633899987e96d2a943ea7c44cf616d7c4b2f977a66a0ed2b144799cbfb9c1b9ad728123121f3028d86189b13940555a9280e23adff98f1a78b2db6501a658d6ab3606326d6f179351bd9f56a3478ba5e45ffec4825d600490509ee10fd3405ed1716bab5590a65d04d5cf4e4a4f6fbd30c674f1c68b017a37745ffb175e42641c66b23b3383e99f562a327292cd3fca8e05e1822673aaf5df0aec4ab91d35afe2a8eeb1172abe38f882d97b95e9bbfc11391d7cb205e8e85a9501bc45c76055b9aa2387b14d1d07f33d844e4b011cc404800710651e7f29538d168400c29b362ad15da4661fe571cabf647c4eee466c9e5cf2c094a9b45b304b26297dc82e06db656c2bb5d3c7b62771ddb2f38b24999bd18baf2889bd0fa66e3d9da050d19dfe88dec5c5d683727259469f621a7eb525f14e2f0cc371390c03401daf89daad599b28ce3c44508eaf7a0a17091f3d445e7a7f270e0f5f37991e49a9fe35402517a17f1a8dfa2ec1f1c080e1bac75ccf5c892f20f082b4ffdc2185b4f151fb6f0173d71b4d0aaa6790823ac1599c29f94b7ba49d4eb895dbd156167efa9a0efa4cbed41cbc98cec01a1c17952d6e6cbabf87a7e26b55eb6185ee441aabe6d8b40809eef9ab0deff7709beaf7573c6fad4925628546e9b4b81d62fa705bfaee00ddb26de3e612936ba990ab84061c8b4cc2239270d81d925d0767e4b74d1b3013d340b6ac5166a1f57abfc630d31e9dcb429926298c3bfc6345bad3a3b2216e42445519f49a10d05e4ef3245497883b527449639354b2396419d1260334ae0f740147afdbc67e3366938bb55a7fcfe04a1808f6220f26ead6c01ebc7c8ed2a5d5f086af0f58b74139507a7a323151a0aa847900b010f88e260f5f78555b009a06e793fa68c0d99a83b0c8d228aeccda281842990a48a294bef9a4f13ec4217aac22fffbfa8f598b34a0fd892e6e11e7afe84a73fd1e8bed2f411d7a2733e725a93822eabaee7d31edeccf7bb5f678e00179fcd85054b7117a534fbba980b139d5c219e03df1fa3f417e0c764be37b93bc07fbf04de1c3f8d01f9888fc3b7ff05b60192d0845abaef59fd0da098a72f8355b49f0d2a10aabcdd92385328c51455a3eca4e4a1dbb6741e3b527734cd6a6ddaef6f505fb59501c7a8c53576fcac9a891468dc1d1de7b2c2c22ee1f6fdb6fecad3da1c79d5cb142315b07074eb52a58eafb5a01da1d0dc76f622257589dc13a72a78adbdeb009388bcd56ffa57fef773096b6bb17504eadb57ad5e3dcd14619d11e0d06abc05a0637d4f034ea7049e3bad93e281e01ec50b1734f2b2d25fe2546b24cb64fa7d9c88e6460d6ec431473c642e083f1bbdca4ce77b3e18690f75f129139d0e3e4d495c3c125cec8b6d4be59570d7f5f62f65b3b4cfd9412eb1ef08cf7ca594bf6da8c4d80d4b40fb18bd613d6b6d19765251492ddb9fd9a404caeaf4d8443549e876b526f892d11613b722344ce6e3c008531e80b6ecce2ab954a691c9c980baad25b9498741cd838f5bf1c9c70fcbf42acc44f90fed72e44a318b9d21e3b2a50c2df5eaabc9b99c9325f6b88729ddc5dbe41db43dbb63d0cf4730990946b65443aa0df5ee61b13627b444fff3b72d25b2a90fe22fb09d51057decae6cd57938c0a81045574855eafe7561e72fd34f683264dfe57f447cf2f06d3e1ff76967800c6457dd0b11dfd17c66a26566a560bddd40cea92433969365c8273342866a197b0087d767c9cde04229104af85c2be2993bd5352b03f681ed2b2bfba2790bbe080fda5dccda1d43300bb1330b02605252ceea5d0663ff0cc3d912115050852fbd69a99b0fff594fceddd16a3309c0f90941e0e27d455e7d4e88f750e1e7df3b3d7708372aadcd6edcb396ba60f1015cc301335fb767bf7913c476622237676e345e3684b248359a7ccf0a44a041a7e3297bb20a56d561a80d1abcd7ea193ec7c887e3791cf1d1b60cd373ffb590227ab94f1750a6f4ebcbb8110b56f93c81c2d8febf848bb21584695aea713beedb421258458f81578261057d8cc1063d91160a2605c1be379eb727ac772cce0e69938750c379d7275fe6a109c1d2577eec912415870d91e96b12d9146614418bf263b7f5c306da0ca89cfbdad964b03165203790c6552d656bcca8abb688d309d59019f7ca8249e63547cad89e223b5c12a3c1cfc6a03f3372d222e346284842d68b893227a511419cc73afc9a5e5300f7610d0187278cce896af93af51a1ff5e93e7a3d0b9fafdda203ceac74fc7a9efcdef58cf0ff9054780e69e3ce1fdaacbe3b0cd558203476edb2e7de844fc4667df7ad973477cb8d31f8b18a7d13baac726bc6ff16ddbe41fd0fb5aa50b11c3ed7f959dfd66711e304dac82a0dcdf39f53feef44b90623792b46b42313b131b09a95c1ff65b3770648fc21f418d039acad4f23362c36c72d92761315190d498af64dfb2fcdfa11f799034b9800831e85dd6674eebfb4fbb73582b4391eaf958231ace860c5bab55f31364fd93207826c3ef4d3b4d8d5832e477ca59ca5aef31def2aa76f71ca96394435472cb9520fd6c25fc7063612883d11803c47e8c161be703175599229aabcd705a42a0dd1822e83f7edaa7376b48fa895b2e687d5c3609990c7d050f6ebb908162103a400db0e79ab29d212ac21334797ecdc4c75ce82b6337819ae6d2578c7dc8519232500adc6942c4b0a7c0b558be5bc336f8c5a388ce5b30e9613c8e85dd0606d44060b480fc93e3aebd12375c3770264f812950c3f96736fda9ba3f287db423c4f1c04bb615c4350007264e1cdef8a40305d97e8e97e84f2a84176ed3665d8778e0984ced3feb526c2377af18fcbd8019b60cb73a5a1c963a911ada456e4cf5ee5db5270070974e1512a88ad88f972a13140449903544e30b9538e6b42fcda1cfdfcf9365dc52da8fb06a0fed16d507df2705bcbd6a7a7ea918e730aff4f69c59d8e508e36d812f8cb0594ea2abd4daf5c5031987fe33d433137c0785f333fdd64d9e2ba62a9f480a0181a323ebb843491cca15bfaea4fba3ad92ad40b2ba32747dc9dc5490981978ada9d81e697ebe551b31c6f8bdbd9e24e214f6b4fbdf557f965882cc8088a9e5939c2a326111a07b570d56f8258f5c5c414e33df99f614d1fa328310633a95e285393a3f4e50e60fff83fd2024b9dd8dd70b6ddb33d9ea2574c1f0084f13296fe358a005dfa38b09ffdc07493fc7a7512515b8c4c1f459cfbb26966027b1bc36094de3609a76b399b2b201697cb5754dc96ffad61f765b77ea68377c52117ff2b3469e2e8c6682b816ff8401b36802b2c4c0173f8016401222ccc14de684668b68513c9ec8a6ed34a7aa5e8b5b5286ddea0127512499ea4112b856f938197a929ac809bf6da7da9bc543fc001a04eb17cff790f23466d298ab3558f721aebf9c9a0ceadea1721378a40c0d633c949a11cda6b6f1be5b91aec49699773d826bd86ea472763c0c2973a7697d0f3239b36eab21fc48fe1ae083a53c24c122256436114c863534ef7991a5e342af5f89a32be565c590db2667aef192d73b2aee44b35c5afca3777c6d64b5f0e655101efbdee91225e5318382bac1a2294165081af83ac357f57e4f63d4a178e2a812e945d3ca6704e19f8fa3f061d0fa06dd5a5f1336b56c64a3f57b1d146c86fcc40e0a182423c76e95a851108d03b6f4049e9d37a8c4325bcbdb80c006b69f5d0554bfa40334e8cb234f32f3b5aa67c4a5a4c4b0f2a28a3d71326dab8c18569180cd482eaf98714ef2010aba777e249f7d10547fd4309590426927041dc3a4ff906c8e6012464a1847393e3d9a0be068d90974f0a3977fc0344f2f3eb76b64601a365990c8385961ff75ce6b856fde1dee0657a3565fde399affa902a99ea137dd08a750e63adb22324cca0c5e335cd17e18ec82cc18bc354006f52a0b7df3f9cecef934214b02be8ea6b4cba350559078d73d16698b414839eba8c56bcdacdbbd90ce98e6feed9f71006cd62db9186b6c3d49a63d40ddede339ef9d572e1bf2bd549bec7c9a94fd6bb7379f448e5f811ec9969e3922ea4b5dcb5b209074c29c50e6d0bb90f8ef29db10133ad7786329587dc3185151db86a08f4cf10bf3737502c2b70c50cab5acd3d5ab7af14f22b6e3b636f0ef56f30a050e1850df2c746d2783023549c0edda2e8a463cb570d6a29b8d5c0ef325d174fd67ebc2b07c133f4b540477c245fa76b9cc1cf11f3e33205f92d704957ba71ee988c1db45c9d1bda60c1bd67a4d6154796106b1dfe6addd8a86605042cee96d78e75de9594e9215226c843e4ea8519ce61aa1d3e0244e133b4578258564db05118741d5e3d36d865de03114bbe3f56eba726e195f4eb92eb4f1e024a1dd23f789d888237df0c478904fdbbe321230a3d3623948a7230c2a63076284cc043a60ec874567f1f1c5c944b84e5eb2cfb72d2dcdb8acc8bc0bdd5cb33d46b7a00e3a83d253088a6df9440fcb006e442c63bba9afbd05c08bcf117bb311c24c4696a81203b1d21be2647438305361eaa82ad660263948759b6d55c1a5e04fb88266a80277ab287696e54144a91a08fe00e041abf6709ceb7b258042cf75c092e8f07957e3a6e413754853a0a093fdf66d6d191a052455ecc52d617e07ed9c3c33c1118474998fb2073b7130c294acecd34801d1b5672f84e3aa5acfde745c8542a0cd106b6471e3748cf6002a0944a40d801f8d3960d510fbacc41aa62165264185fa2026efc7abc755044cd46e9ffa94a412e14b1eb77220e5c168223aaa0f1510a3b01050a86ba0acf7ee309529e704fded3f107e7b163479029c0fd436ba36ea1419e2ec909307835a74b938d2d7495df3194471a07ee58ab0ec3351a2f74eecef5b7e62958f805c5bdc308630ff3b588f56eadf2c069a7500921b0cb75739f8b3a6ad7f7874e234aaaf337072a7520895fe2adbd290fe9357554940dfbd079fd454f3cdb24a3687707b67acd9476cbeb5051d7ac41cd776c3dacb528d13ccb09418f5b66929040bddc0b5d0d1708a060ead73e65cc57504d041cff9494cc56700d3fc0a10434d8b813fec9fd733d51ed3045b37778a47b5da86bab48ff890f716a5865981cde4d22ade48d101a9d6c4caa37eae5c9ea2abc313009d1ef8f3ffb7fc6fced0029f13e5537e1bcd91079c4d79bd11b92793a4382843cf1f69512d821f30fe2f7b68fcabae904be1b7e700c14f52e0d5db38ee8df14efa3c61ca6a932929dbb6a8db7f3b1653cca1ed36f06a01b1bb51d391cb02900861ff1fdb9464ba0afd582e1c611e37d660709c4de3c4517896866987ac6c7f79016d68b07ad0730ad108495c9d0613dbdeec7be00c7f93a65017d0ede643bff28618c648301f95f33720230530a637c6f9ed8f020d876b5c899e7c244200019065f2a162b62f56cc87182d5583535f4a9594905269eee893b314d7780cbe37d0ce6259709935312216060168dc3ce682a5ee8b0c0c6fd2b4b570b4f21e8c990e0b40020673a933ddb5e1afd09d7dcc5d99010b8f110f7dbb459b9654e52f1dbe22ae8f7daeedd2d318532313d89a9701cc5865207dc40cbce06579b218be734df3fbfbed4c61ca132ef389208a37159ee0e718b68cf5fb5e28d684b83a5b7d9c36ec62ea8212a4bc3932c7e17c1c459119eb6d09eb64bca544aefc8df2566d7a3dd841e44427269ad8187941b7c69eca471bce1f56896e8b140b4c5d3ef1fe360fb657c3ec9217c04ae67af08d2e5224c01757512ab4964e68f03f6109d5e5f970ca989b2ecf954307cf0e55b2b08c5ad8f77f3d9f081c16cdd1bc70f0bd98de1fafaaa656fc556ec50c6a073fd707fece134f220112d443b2c1987a77b763fa7c118c7effa27eed85e975275779e074dab578223a7e2142a850d939d91e7769bcab81010aa13d767b8daffa9216bd02821ad6360bb031bea78c173cd2f0ac7b999f8f2b77d781c7c1d3b0d7f7959019fb91d74662d8680ee7e2d6df721a1ddb736dd80c9d22beb46cb004c23220a74e1f34235e86c10f8581e29904454c08e3822b14ef3863b828189ddba32f95652911efaa19ba0a663202004623baf24a57392024b978fe1c52eb97be6827b73549d05ab9a91a9d676022dd23ffb305a4406498294cd1bc96e102b37dc2231504999bcaa4f378ba6d029a8a8d96a784b8be6a3244e647329a65cd0497c5132dd5c39ce1ba91ee03fade200138e08595a562d304c9c3a4a7de463982438003ab2b82bc56658cf32e19db087fbb15e9ec5b216f6f53cd9a0a81e4037c0dd8829429062512536d82948a3653d137d8bec8b1285369d3d2bb8cefa5e115e74a293643fb64a40f1f2831a7a37b2df7eec23a25d00e6ad88e20ced497f9dc7bc29bf3b3e41139f9d8d9c63333749ff251289987bc68911f5f9fdd201a1228dc6991642ed1bdfd1b7038a51e014e02feee84cefd19a37ecc0e580d2afaa912bf94dc089961fccea503810f00f4dd7b7fc2fb911669425d788972f2e3a5f27750ab66a91107210ae08916ff6ea74ab2828de9d78798784a58decf9f16296d7d4d4dc821838b618a2bf939f41c12341f7d5165ec7310fadb07c0a6d97d11240e5ebfc39a7f653f006d16ad38c4c07664ffd96abb033ec7c8c2f351a93a2fdaa2dca2838a7449fba2d9ec5d266a2a9aa0b3962ab0fad0fda0754fe981ea749d9e44145b4d96ef0f44f8ea70ee049a1ea4ec1e7130adbc261a63e71550c62c9f590a157cec40016119a3ac8722b919527ded807aa08941cc6214b103d462f1e3042bd629e163fbb2473463842c0b248f7b9bd25ff7affd7368ea3f9d0976861b3f1b34ce077f30dbc39e0615d99aa439d97b182908d1d6ad6ffb0d3aa3b81e95bd4206716584ec7cfe8424db137765e2b05b8c99dfa7023a25e1c598b143af1b88dd0f53444e810bbe9cab44d2fe8b18a6e44e5620f2862218c2f663855a37f5799687c6263c5855d1bd5eb4c347a87634494554fa312fed72bf38cd2f6f8bf28f3a715dcdcc98903b520216ad960b8e229561acc37645ee469b576924f84f8484bcc7c829a05d870556fb58b43e5e812d6d1415ca95a123af200e2498c0b90758d63a5b00b2a0f489edf53fb8906a386e339132ff8160e7248537da8910cf6c2bb94c6b0134fe290286bec64763ef809a937723c40eec28baa71ae335b8537ab02943ee5fc63c431e320f28f655dde5cfdd4af46fac9579fe564151132d359310349f050b493b542d3ca6da1b292ed167812b24d400e9fb0998491160b258a69768ecec2a6363d030e0857bea483c2d41d8912ddb21138f968385348cce5d237d92ab9affa190441b873244d4ef0270902442de852c6436c10453009489242723abadc7eeebfdaa8d89ee6b9b27b4d24c1303df83288f0544f9c5f7930245a4bab4fdd49c23a484bdf46a75571b1c59fb2ea2b945b5db31166e59495d100179eb9c33d8b776a25abf1c6c11074cfe5bc7dce238753534ffc5181e3a8c039523b989273af1cd333d8ae05ae82813f0229f3248a584ddfcad0f5fd18db687594a74646a8295ab7ca6def9b02a24c4332b3e972ca7db6c432fa28c610fae55bfb282799f72968b89fa9e35e3f3076aa735bd534d805072b4f02222";
    }
}

contract BirthVector3Part0 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea954426c3f4a1623dd933addcbbdee2f2524b37201756f90d57f9415a34496d8100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c003bc3230af13299724348936e9b919b8982db9e35467a4baf29c309a1a506d39efb1828b8682baaae177becdd1f3d1c7a23405533b54efde6b5bafa63182ee3e260031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea3a47d142967bc464a4caf71efb8fb64f059e5e677471d9db0cdaaa98ee8625f03caa495b23da26bf0d65fc6e123f82945d6a07c654dfe9d640b0683262244ce9a004527020515a908df8739cf170f2658c06f23e1738cd114ca3b41ca4239501986afffd01f6be1c7ad0867f7d175033b1cb109e810e08f2db10dcbff0631b56a7c9556386e1a8f15bfb5866f3bf115a428d9fcf4605edce18da5246e439646f6c284de032e2bc3e06435674b2c3063eaad47a5f12bdeabe15a8b013ae72341f5db498d08d661939a2febf1adef6f18ad14a270b5874952f2b525814177c1aad7c63336ffa6f3d4e59408a75a296c747d4d7d90a89c63d8379748a4475e25cbbbbb4027cfba677b35d3049727dfe8fc0fefd7e2f6b46f0298e7c6e05cce9d3f8831351ae42cb50d2db76527ae5e022256fb2b94d1040cecffa368054d25bd87650b02801d9e8a7e388106664e2708c3b9f40568948f1a95eac8b135875601890d43a05f5256482a7ce38db2d3984e717a7ce2ff74e893f41e3e4132ba30f499f09cef17c037eee6bde8e79d8def62c0d40dae629b887c543cd372f4618b30a09efd714bbc21dec74e2534b8771d7077efaef117040a8bb944978054926dc089d3780c2648b22d720e35f8c44c49de4045b10c484e37740725a59775d2321d4b3b6cd63a0c98953fe51ab029c2ffa20c5ed121d8d3e55661fb2a3baee6cefb3686530d0f33762b76d2c628566872edf4f89463b0006a7890f3c56936f20b9d0287bf7560e7b49f3e11218caa63ee8bedca477b5d70b73395bceb900be49d72b9e5148db519ef23d339d8e8c30dde7a36621daf3ad9d9736e745ca0861ed5de99a99bc5c5f9ae27a3a5f70af7cc2031b9dc38b9db02268d613d8a45554b4226d0e149d14b59debf4131806254cb09f2fac32e0821d49f0b598dee069e36300cdf2112b59a715c99d7c0e434994055c377b7bf7d84fe48361b1ab5944104353e8298027701a96dfb79e3340303c99a05a97fbb9f20b588c58a0a3ae377f990ab0318b88ec291615e6f6994f3f2f714452a4bd637704b8d45b6886aee72a8faea7433792f340f109bbe8e5cdecf04da24663c04c4c1e4a6c7e77c21018416352e2e0c6c0b236a47c142864a8df87c934a53939cf2984414dae30f4c3bddec699ce92fe26cff95c2bb55c62a0e075ca85a800dcb6bb2039247f2b9f5ab05b94917a7b7f75f98a97bd8bccc423f277121cc2970e634c71fa69051d28ff8210dec910425afe351a096965d95ed674f78ee9c6b6d7fc0ca46b60b0baf8bb4271699a8b0028dcc2a4a41a7a566689ab14fe40bbc2ad594070550fd16e9df51abfe977bc0156774b9035a90035a74422000f13b4fa9de8cc1d1b57c318620be9b4b26f3e2c9fee20859a148ae48550542bd0f91c6855d0edaa56d54abf7dff096ba6194d1caceed3be12253a1122232c4b58d17df8ac47e47a655936407af48372133ebb5821776e09374c618e62ccb554d7034c3d11557dffb6833e848957e05c7d9cde944fa203095dcc953ce1d0cc223f8e6411c7754639483bec3883c8bd9d69f840390a5f676617b63b0452dfce3d689dc4f5ccfe2fe3eda1fbcf0224946a9a6059c7108bd74fc6b1fc8e6ce405345416b667709e016916780e0d027d2bbc24a0557fc8dbc38ca84dec5dc54d34fe8ee27d3b829dc30726530cb927a243765ca076c22d17474b1ae61dd17c34859bd0776673e9da46e16f74eced6fd675a6c9a8fe6799ba0a83313c0c732609266c94b6bcf6bd3d6a5cca2047b90f0e20d57aff450f0d1b5e99d4b19fbab9e6fd0531104ac3375904b462df385db7599c2ba038c31649f0f0c0fa8392dd48b592996c721802d37b5711aaf13af5f7c189f8c904941fbd6b6aba9fd746cc8c0e72cb3a7d28165c4277c8cc7c9c34332fe8e7e8436e3452d5eebb98a634b224400e13846f34ff19e41995bf0c84abac7af93dcfcc93509ced49c82ff1509396e2375c957e43cf5d258d30bd4e117c85476727e0ccc998941d39fb88366090330f32e793f22e9300eae4ab9dd46332df1f75f9440bf5f518e091a3328355428d0f037ab7509a20eed468d04ddd61927ef5c0fb8faec207a8c330e2ba1a0e58c3e07bee8a85f7ddf41ccda1dfa9c62a88711c576cc8626ec808c8898e0fff89a6f8d50f8b632203a41e50e00061545c8eda286f1aa62ef3ea293c2862e942c422f1cb4f7a23f32b53acf21a1ade38ba722e1915a06d74a0c8aa2f9c59544fa13b2d6954b1e8a71e5fe8d5ae6c25f4debbe7ac94513392ac8197ba2d39a0b5288b2e36bac78dda49f6b667037ea995d0a5819d037dcf44776563bf95d898b90ee424b8494fe6c6034f8454cd422d7d536ae73fa109f97739696e36e40f19f1cdd3a46c6237e3d3562136efe9db6b3feddca7e0f215acccc63e12109da1b6e06a778d6f8be7ca8eb8245f9e8dc993a066e57040f894d5051fd8a3c4d3f2a14a1ee11fd0634babe10cfcca77cf5b6884f74d1c44c7d2eda49d147021a22eba5286de85272f6fb8ec6014bcc052017359d9fc66cabb34fa7104bc3d4fb58328d506e813bde594f76953d7362002230ccb4e21d93553ea6bf61b5f537a6f64682b54ab431d6e296d4b6764c5a2ca7d6089acb7d647e5d2b7f3dac7c77030ce56d819a99165568d53e9933786b27121d694139db2dbba6d2ee995bd4a474ee1f13cbe68e50d566fdaf715b440e7103eb11ee160f236841ae9aced04fa1933143e83ba2c0812875e1f3a8b4710ac267b6967ad3bfa13607472a3f922bf729366d50bd209d913d7a3c53caeeb9b5ccdd12f994d16ad346a15f354da41bdec990615738c7d5ac5928274e75e76e217d135189bad6f3dcfd9465ebd73c45fc917528d6f0f799906ae5d2446780beb89e2938e745c4e17777573057b903163c48c6cbeb3cc043df83350210210cb2ee25cc55a710005d0f7cba0cd3702b8c32eeed1195392f39a6ce06f687b721988272c54fb0a669749167405ab7e7c72374f1efae79ea3337cbf5d9c8525f8130ee1d1cd41ce2a03ede8a43daa62ab29c6ddd74bce71519d3203859b22d0d9d319d55f0e3a05e40c1d43b8bea61d9bfb1691d4b253b2abaa18126685dc8470a6f0417752203a453de90be7b5ec92a1c088a1836266ba184d3c6afe78be736dada1669dd4a48df6102ba68f89c3e058d5dee6abf88d2a46576b5fc31a72ce0d3c396cb9e1ff42ea023ea00faf1e4892771adf8ec6e832f314fa207b7dab6104d13d6e0799c851deb1bdd995b793179241590745529fea04e736da038d854fccdffac16ba577b0d59eb3e2262a92b06aa18fd2cc4d9ce3a594a1a5ccc0a42c04047e2749fa15d80f40f1f3ce02cd2e954f73d4424a256965a8d4da865b474a8972b2595f34f1896d16495e15f3bc890293879709f409aa59888034f616f9c3619f46cc31b395c49dd3f4fbc77272fac516f7c897e9749ca774cb74a9ffd5f62e4d98cfc2e95e1194c4dc5413354909f1b1050e3c2fd3f461248ef4844f1bd1ef78c7dc6bca87e5de8ea60ad12d284cc14c4e078414b4bab2e0f7684bf109ab7af837a44b421ed98b991157a6c9c2781303612ed4eb0a51f85526c9e56fe46c4aaed81bb9c1ebeefb2e0ee35de71abf4e5d1fb7a2533569812283ed4b6bc22b8f3b5a01553a687a83a5404528997c61b02a304cf3d2b74953ace55ba13e19e77d164ad465d22542f6c83bdeec9e561742220dfb9afcab67e3a92e2c296c4fcd2bae2be6f163c313061fc3eb4cb1c9ac72c8118ecaf77c9c0e0f002df180c3d28c13d4a6bd5d7df24633bd6269bc3b9b9f989825fe8bf5faccef64ae13600da61b4664fe984f7e9c159df95e178d436114639e5253e5e7e521128fe05ea8c301e7dd33a177ef01754e956f660fa817ad23cd903c029a235cac1813e39fd2d8c2aa4fa71493dc400c29b4806625e93f3352c62f614f9f4f27530472f11633e0d7ce8abdec054f3b1087647b7803cdf66b8082d5cefc83658c92aea24e270ab6405a087e117eecb704e907c02361828bdf3e5877011e1214d9a49a34b80df90238b31d5d8a3a14e6e7ae94efe762763939c10a72597d16f6223ec09ac9fd0ebcd1e39732ebe0ed94867d5e39b66213945fbda212e07905c650a742ab8a72fe86a75775969ba2f93743c900678284d43cf8d86be71c64150298b35999512c4e52a1e4bac8127cdc07dc6dd8b5bfc37e219b159b83c4565fa2896c7a9d5040e8b993985ff97a286acd929d576f69461f86edbba2018e11ebfe8f7816b3eea6b83b4e80f01f360ace2d7fb2b4101a1fd3cbb0137f2cd928730a31cdf27a716aedd7033efda15fce7aa3f711d3ac421e5a6659b2d595a6748c58935f6e629ce207107bddf11185ac8ce8e4c0fdf2687ecbf10517539272921649b619390536bdb66a0f0f2fe66118278d925d0316d200fade958862eac8d1e3629db8c8abe5eb9754df66e7ffe36581bb73f8ad69e62885a66d9e38cfe59ea54449feff0d631b84f179b14aaa54e2c84e75a58ba709e6638b1c17a2ec04270376927e2ce932508d2f6f12c3ea08afac56de6ba438582ba8b3525b8c4807573a5cbc9a2c8346dbc2a26f74ac653754b47484fa10f77e6711a9b92dfee909f9269e90cca7f939d074279976b72bd0ee5a88172d1fa5511405eb27e1e2ba7f358e7d950c1472dce7e7afe04a6fc7e473f853811be960c9dff61a004ebb1ab0e0d60161acf9b630b4dc765cf61cd3b98cec855a8654b449d357537651d0e12ce8975f2459de465e6835073603f6e5e3e6017e1e3044d15cb8e6c37c4f3b78dad55d550023fa3f491c7b4e6e4d0022f97b71d032f363824c36d03eec01c7fa74af6432f287c243d9576bb9cf92294ff91e74a52a8da6d3a0d6e9c8453c6cc616559aac5e77a48c315c1735dd06d7fcab685885defa25b35b5457ad6508c927c4248a94578d306446c25168425bc38315ec98bc1c630cef916f75324a01bed3b737a67f72e8fbfd5762e220f7c46f1cb9db1f120e53a024eae6aaa0d040e1f94143dffdd58be624c2648ccd85c15cef516245e668ae0104cff4284846fe9fdbac031a586522ab550197b6b360ab3851c73a4bb8da084f4b4465143f4efbdd2cff2a65b74d67c2da1622b7559db44e4ccb96adbe73f1939ef148a7304f45f05182c05fa2608e1b3a69fee315376699a5df201bfc3ca9b70d09e716b888422ac5fc3fbae86e9fb092015acdac68f420822a89d0e4492615b4622c17be172ca6df03277917813be3e3109df9245e9dcf6bd827d87bbe6db7d0b095e66de69868acb4bdb1344a5a0a095bccb78865f1fce3c6b29a8f4a0080a041461a9dbea175d4402d0ca9d0afcb54301b8d47eec2a8fa0d2ab55cc1a19a5323d43309511596720c96f5f68b23075ea64f77be93e0b5c4756edd80b60a301a541943bb4748ff82e7859d165ba78b24bfc7b3f9d3041f434bdecf16c92c51fd165d8ff9b08790530b4b1c49dc04ffa05bdaa59437ce4fce1afc425d682e2c04c33eafc627b9767d4c3cfea96058f7de8a92dbce38bd76ef353d3c9151c7d4aaa47c97b2582ba641414da30bfb50939557696a3c1fdc343d762c75f674862e171b41362cb85de7811f17801c5db28e87ae197a115f3dab5e907fcfa4254fe71befd3a2ca5ecc573c8ecd4d37890d908ec13e3654a9b3d99be004035105bf8a2c4e155e6bcc2827293b3fd9777ddc07ffd1af761e809aeb9318ad8d209201decd352929df013f675e6d3f4a2da6204ead39c35eaaed34a9867f950c7abe8c38640f004db2742597225efb2f8ab168f743bc91a4799f6a7b25dae916a00dda925827b092dcd5d00f837375ca773f7fb3131864465a294c6e0ff7b032fad9d8a19efd8a95fe9caeeea5a13a78484af18c1a45bed2acd0e7bd9ec90471eb92993b46a6c4fef3473372c8996369cd0a0b7e3b20b0756084e6ecac8e2f3e51cfabddb0c81408f3c2ff2cc8637f1850ed14b067cfb6750799037cf804c0d034c7c64537d09aa37b0a738176f45c84aa0171428f7de7db417b163b7a1053c44e4bdc3df0d4571a7a05f41c0e49823704b0597fd97269ae4ffdc3f89b62b2dafc09f456147d2787ab1723cf3ce7900b0c4b3884ba1051b9394b06a9657642c7f2eb2023dea7e83a0fcafb30619ecdd799d750f80df59a30eadb39995f69f049216524d6c7cac30bb707e204c94aa7fd421e31d9c23c7638a3af50c4dfbd0ca2535dae76c94dd29b1a2114cec9c38b3ada0d8472c0e176d945d24a73a63f50ef127d2a798dbf45e46b3d551932671d2196df6b4c178aace543eed5c5dc8642bf086fc21ad78e23f50c265c09038fc4ecf63c11d2ca89724d4dfe3661a0bfa9ce2fc2b46225143284d82e9024f154dd866745a6a096008be5ed72a0391a785576727ba61650b95b4a9714568d905271ca7b677c4ed9174b3c95228951e153675434d2f2ac6c4a3b5e6271667ca6582561358290d0421e02d49bb2ab2e665bd55d90b4eb2b83cc956ef3b59899660b00e0271ad19555f5ee1e84519537044ee5321e7085f7da2261f7c92e9935a31b10f48da6cd7b63934bee41cacbf07d681ca499ab543799c2368e7df1f466fa3bdf4461e3900bbbdc9015fb026db0badc413bbec38c479efa7ab7a387921b7ff3caf324d7f91055b7b9a03a21fa9a67604d81dcce66d5e74a015c7b7a0b6b61bcbb5f1df9ff100ca5403856aa86e47a011d37c7456df8ec61bbed13d67d8f1c06ed25154421b1e947e3bee6b9302d6cf3304e2da7abeb8450ab532b0c0581fc2fc38d90f00abe63c97b4609da541cd96784c023ece6d76dce85197a90d40d04331b42be7d452fb6341e36ed2d9ca6dd45f4a0361a5f6bc657fe1e23de3672c01f1bf98e5ad4ef586b4f8cb20479c3e223f414c748920f48597d139c68431c545b1549305b815e162491dadfab782e2b19d15a463c6faaa332624561092f7389b1df6372f9d85c92c763d31070b9dbc7f304232a6bb839ae1fba4901ca91962165f971c216ee59d2b10bc51aee30454d8ba46827defabc48ac72b3c37a2bc568baa0709492e4ba5cc76022d7f683fe86327acf489073f30e97b7ca6116d1bc363acb037dcfeb02e88284520828ae8235c8281021acc4d320343dc4f4e61222d10518399ab1f1afc534f7361dcb68fcf58eab45104967df7c73da6a4520035a9bee477a7392b4f7b4633653d1ceccfcdccaae805eec3dfaec36d13fe5dea59dd0925316e0d15a47a5cd15f7ced7f00c828db8cae36b3dca9f9375c36fb759f51f109362d942bd439f7a257c5619bca35e88da700f8d49b5f73583779b7878cc01ed5c324bbc271995009ae73cf924718839708359018a5057c863a58902fab9bdebe1b3e6d812464df8432c0ad5165ee94905ef420ed523d50cf4ff5285c00a8b4307ceb87ca2c92d0e6a2490cb9e361171796e235a556d1d4081724cf1aef5165d7914a62ac7929db167fc7116bc245e98d4eeee7f69530c9528f6dc710a1cd8b92000b78cd2723dfd5ce67fcefd5c92dc836a10eaa6f00c28797a6c5d88f15b1ea285512ac45d5959226e9522d7b76d5914af2d314c41afaedf7d264cab18bc7caeda930a2fd5287d1979934e45c2d59ac3b48628478538c204e6acc3ede569bfb504601ab1de564dee1fd8953e346cf5563bb191760a632c328988a4c0d249da1bdbebfcb17e803a77a9d1013f74362b8419258a9ed0cc7cc8a651edb5c5943ca890b1afe27e9903c9f49334c80f1332282d9aa1f38d4e13cefc7df5c6ec095ec71e497d05ec392b2237b3d2366e8f64dceafc573ce938e655eac92070b0cd8bf451a15b8c39008503146e2bc6cc02a3f7076d07ad2f76e3fb71c1a9e813642238c30e60fd83a97799cd0df87608895ee0a802fd8cc769222df57563ac390571a16042a3f514c07ae538506ccb048045fcc625cf8a4447ccd5c3813741d414f2ef9a882cb86d644a285baad8314ba9ae9c0fc890cbc677a96e307578282e1563af20c50e515ec2440dff568797c8e4813d1d7f8c1b18d4f6b78c70d4ba9920d9a993947ad7c69e8d4dfeb6caadc3e54a6314c2664db77e9f6e0a8da9822e7fc7b476271586fee6ee1a2a979d92e9670428754048896a9e67d4c57e54153bdcf8285aa5ece138f2d1f587ac0fafa467c8fbfc8cf3e244890139db4402a6a8610a7238bf57dc335aa844fbda580c0d38fa4b2b6d53c25b8bc312940b9572defffee016c904e65733b2cb4e280777b2224ca969ecd13aea9d4338e9f7364f2ab44edf72c4377ffa7094724ae647e1f8a319cfb80f371f1b878b62c596d37cafa022dfc7258b2a17cb0998ee02b9bbf6e6e8a703ab9f77cc8186d531ab87fcc5787fc55d8cde14a4df09098b1092641b52fda0254121819532d5c06c92dbfe64d9fb3bc7b9483bbaf27f251e1ad6d62f19f59a84b5abfaae5c2da1620328995712e421eda2f183f9e07d2362fb12b1dd2183bf91708cbab2b069b85dcb9a61e83dfbbea5b72bdc7604aaa50dd9b7e530f424e32a6dd109fa801f997612484abb1bc87f7df082f5f506bae85c0e797ef6c560f3ee7d0930790bda3ad86db478d8b5b6970b59711d748d49cd7d0cebd2b3ebfbb9116964da741d99e3edfa1abdc70ec367842f966b4b1c217b8e086b9b03bff2274ebf297da729f1b572a56f0bc50c31b12891f341061c11e032390f082cd44715157c40ab24d18cb7eef90f9b8a0bb267b46dff83504bf7cb0e9385ce667035f099d46a51d2c9296e4c90160d96b252238d2092093749fdb625dc68bfe4404986abb309c089d87f96a6e2c36136fb0a211bf5edf57eadb5bfce89c0f53228a5b29deab205342cc30f4e49f95732050b12ed8191474ed61ab22ccd52a7623343a7db5ef151e36591ef73699dfa374f2e64bed43d08a42101598f790a883b40063cbd4053288ad0e1ce8749cbaec8380c0aa00754a314c74c08037273b6a366d2ae2137118443460603032b3f64038117cebe701b3e36508e72a9c1b5b4d74a3e174c9b244fc7e70c8c3337b384b7b9dff29d78446be24f7d3319f05675a65c2ef8ee45a23e15a9819b356a2acbbd91fb43d38e3626218e8e1aad512b7c0f9be7d4134b30bba5fbe49e5720315d85065d30e3ce26c3b30eca3b1c91839637ab757dff8a76d78c0acc968a83f2ea0943c2ca42d2cfd49045bbc9aad8e0f05a7ba588dd7dd2fd4b740cb3aec32496d963cdf824d8c9433854e812d742c072246ce264e619e2663df7b7acdc03d30415fbe14016cbd46d04982ad6519c472033b02f6236f58cfa890a840c9b4e8ff4944c8817a719ac35cfb6c5914fd51feee6a2fb04e0c423da0ada7d74f2f84f2b5c6881d10d55eefba937ca189ca99e466986c8e3dc8aa21a0714cc6bfaa0af00cb363a63714766effbdd95896437056f2587aed3f8cef5353afe6950150df1bb9517f43bce605f07f3012ee1cfad830920916b6a0f1932914bc9f4c19469f675b84840de5fcc54119d1183d9a33f3d852d8f9ea19d6941689ad63ade126416c545a4d847fe1524645e466af8b2135977f87fa428a150b61b8389982c59884c9b12717aedc5c18c8db89fce5e59d87c101044a59a493a227a2a49f5c28b360006fd448bc63ed5dea50974f7c69794362007583f6375f6aa9eab1b8bb6a17e046b77d34ca61ca4118d24ba90f97b55148d6f6d02ea9dc7fbba28f0f4a9e49b72e68444fa4090007e0f16f96cb6461c2a6e480b0bf65a1ce20805cab7f929c09a7e73802e95859ac1b0d982899d6551fa5131af96abbe82b3ca8661c44142cf3a16cfa506ee60c72aa6ba4335cdea73c700fb72ddf3034d410185521a491746a0bafe7d0b3fc02519f0e12888c4b2fd965d27b89f792166c08aa0df65f2c801f04e57b3c5d3211d7a7e825f5364edd56793579de03f04ba16da2692a84fa6da500c0ea165459748d6b5ecca706f5963657633781beba0e7aba8f30a2d7740b9bb13ec5394f059bdb5b3ce9f9615204275e8506a391adb01f67d710d510d6b2bb25a25c81ff80a49e8e6b8476b43262925af58a7c439a14669de23298b7b2fb3811b82ec73a0ea35929c0c0f5c79a3a25d3c409f9b1f81195d7877c93e94d8a8188eab9754070e0a8d656d3c2373e677f64e12d46028534efd3228af6feae15e0f0bd065a9eeded360f48c22f35400466a0487b16878f654266ed546518205ec37764b4d1cc9569b3a02130752d7b6708b9555dffae1e42fc88b8f93fa9e7aff01dacc734cd90b27db5bb2594ef13d541f03ea34a53417eef94079e30a1d97cfc1376aba7a262ffac0aee98092455702cc82eaddc49de2d297cfe3b9511dfaf126e29cf31d0d34459e80804b19d9bfe76d29c142f99f02ce34c06086dd5ecd8ad49c9656bbd46ae02995686480c0b39ac4eb246bcdbb1e37c47d1103668d9b6b424d329ce1cc9ba0006c52b86580953676ec0259a0221a0285dc8c5446aec824b455e29ee5bd1cdb8c67eb339dce0e7b69ad117d5411718ee5cdc00f8f0e62af1ea475db6e8d31bcd7b6ef55fdb65f0bd4593c41fba7c62e94b73fc1f221b2a8734ca3e4bf64d35a6a0ffcd05f76d232e94723cc82eaa5ce29906e34fe5fec70ef6b524c0690b9118150c0650da663946a45f070b745cc494cbae333b2abeed5cf4fa16ea2322150fb95abfa22b920eb2bc179f92717c7df8e8cee963899eddff775ca2fb984d95f9f59625fae81e7cecb9eccba79e41f4046c1a9e1827900287b9203465bcb7007817d343cb149a6722bea8b0d2a40d48c959f1c28649bfa5bc95ab5352df0c32739acce937e7aeb81d0fcac2992b522583a8f878d0b9569888b4f4a5832d6ba360e62f8ac5ea672b4033c6505061e141436bb0a4069e3a5b8a3b8c0eca02ca2f56ab92a8ff20f9eb8559850428fbe373dbd3d07cd127eab48595abbb53ca057d9deffb278b13126871757c085316c08e515a6c446c5934112eac1bfbaa91a98db046ff290a50e2ae7e27ace1f5bf78bc11664e9103dc90e616d4ad594a1858d6e9cc9416a323a1dc3427750185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af6530b65736bd53b2d123b3c3c92f7be70deef06bec4614939cf246b1f9ffc9ac9726fb7ef9ed549aee0170381abdbd96cd75b26dd81887a3d721bee70abc0e1b6d63276f4a28e5f64b3ebb38537e37b07497af7b8f88272821add6f91d7952015037977e83b0970ec38ce90ec33c988891709d9ca3491f3939253c6ff4b4dc9fc4461238f32b1dfc63260476cb5c0fc2931eb837b1e3cf4086b150059ee0594da641f3d33d44d642a18eeaa854f55cb7b6ad2411601a1144bd6ab8ee4c53d35c04a2808e6da0e496bd4633f679d55cee277b6d9de01b613dcb0dd7f8e4a3fff55c4764648052f41f344faa58138ea936a3367b36fb957d8e073edc394b79bdcb14e8f256b9f541ccac8eb30751f2e0f85320fdb456d3d052820c245b34a4c45bc64c8e846eb71f045fd487b77a080d36187a2926a38a9926c54892b3cc810b39be6fa6f54e93bbd93b316fc8698f7b0a966f3abfa8ca512b784ecac802a366fe758b6e2dd0e1c677678fc7d0c32ecc83633d1f15b420b26d43ac813908750ec8f4667d29021e6557cb9025188e7f47192ac5019025bf29f6011f62055bfb6b9c03ff24730ab4670b2bc0ccaf28ee4db449bad65baeaa543492393753a0229bd5253aa6742b190915fb16c405cf1440c43fb14467bb4ee287a90340fbb38f2a66bcfd3453dad414563b7b00e3101c7370c96ea1d2b5785dc8584d4363d59ad0a2a1a5967780772459872f5253d169eee083e91129c8ca5e4e8e745ef7c416fb4b2c669691a66d932b404c6c8f147b1aa471dff900e446fa49b6f5acf2d9fdc0880435fe57ab9984db795b67355b8629cb168f139dfc05c7da01b08205e3876ccfe290e89727a511c4fdc0dab5ca19102fd19134f13e4e88e8bd6bc2e35d8aadc5dd637a8105316441574ce2af26fca1a1fce3e8bd23ad1abb4fe33d65fb967d1ef602aebe7e9d0a90cfc2213fb9eea5995f1eb9bcdb5fc2282188edbdfe45245b02d420e6acb13466610544233812fbe6e5fe9f31376c566c733ab4f3e6d221fa74ff65a7157c2357d3930aa19d7e8bb1a7a4b9bd96361e8f11cd1ce444294a72fca5f8cae0d45340d22bc2263c424bc8917d9ecdd67d624d5c315dba11ade4a0b86ab113f49cb8a5f0a47e47cfcb63014750dadfa2b96f810b9cbe85de8015de6a56234b9976ae98a08a2bc3fecb77ed3c1098c5c5b006947548ec36f9b7c979fb455e801668edadbc6521e0039b434a350de6e9f6165186b120b42fadd18beb9c34d4bb4bb4eb9b3ee91c68bc93171ed9da3721bd3e490eb70711eb9b59142af14c001dbd67336325f62132789178ca984e9d6c7ccf422aba389823d67333c5597c62a667146c44875b4c52c23092c9834a555668d15d32c6aae0911f4148591465aaaab947f83d26f34f889013b7ab34a11f9acd5ba4ec94ed4c0dee923a7b31ca24c2325b9fcc2804d29a3c20637b0ce882884ad07e80ce572fe0a6ad07fcaf9eb8398ffdb49aae5b55d7f1f61acb91d87b2623460ab31e2b252f69fed62c3f0e4bd13594fcfbd5b6aa422077d1f5b16c31fe22330eccd3e05fec2a3af6122d547207246fdfc17562bd6722d790c6d4c54dc6fa8ffe5a3416e222fc29a23be3abfa2d37940bf7e67dd5de116482377da3fa926005f110eac040b9957709940e064dbdf79a98592cc0b082e529e0ce616dfdee9a3455b2ae6c119a0ad704017cfd0d385219d20830f8bf68fb1f91c63a50d9acecf839fd520b59292fa625f394132d44b0f7ec4c79612547553aa72bd3a51d0a8a37c6e9122d8a9d4c9ed4305093b390c96bce92b8dfb8d1fad3a9e4a649d457b278cbf4c7726d2aa6b55b50b9d9ad67a0f101c70302e64fe019910da995b35a2a141f1d30dcf2b8cc28d8f966b31632ebb30dc47f0cb5d66591598358a58ab851114aca2c62e581578497af008106c9842aad8dbd45d02106e95f0c1d43e5ae9662f67395ba98959ddf55a2e957409bbc164868373d30c288b0de6321440623b8b3f51e46d04dbb1629f87686edfbde725d1c8025ef205e0338b030aec1a2edf7a0c4d41443078df84ffdd165efbaba9da577ce9b8069cafaa4b3b4db56638f8ca7d240b466993117499f08e81694ee301ca605af168c13c7987c8b7bc565a84718ec4153ed38d95d22e495bc80b869e3e8996eb8591a85789b0d941fb87b298307c20ac1ec31443bc9f7ab1af1879a801ff1468f603972794652ce4f3bd1f4292df157f595f796d426462c90726e0cd8b980aa3dafdf165f1510d50ca30a34ca9856ac4cf98018452449d14a78361afb5a48d965873d8745b4354d02bd8ce5ba6dfa91fce1c3edd86817284a4238a29c43d0197109c37acd4ebaf75f91e140eb41d41de655f78039f8dcfa7e8c540609db649816ab13fbd97aa31db9175761829b0bd598280775fe1bfcfd234fbb1f8a509eb4c37a2f147a2e81596d8ee1883b94537c1786d8029058136574908f9595a8e5f581bc403c79429e8ab01d438f6f637d0066c33624c0d22584d4a737db914b0d54a01c4128e4c3a134fec3e8c2316042fac964f462bf9858bc695845feee784991b35fd6db1cb2b58de6f0560dc99acb7d98935260b24419b8fd754ce093dd82f13d4b395a7fcf2974fafab0e174b4f4a115b3ca8611c5320cf636de3ac275e247aedf9f6ddd8057983a64a9565864ff5e5f1c31fe2ded8d058241fb56cd0f1ae8274e95b1bbc97769209f5e22cbc230f3226e842070201ca10b68540697fdae3fc459f4bd36fd1d523e0e23d64ef5c7caec7d5c000caa07f8acafc656155e00c439f72daa537231aef097f509593964e832343fca157c3ced392ca4c70d7956814b155da72a77d04b25498250f074274817a6119b68511c160e1312f30733f7a9c0bd1b993407be0e717e8d3c293ac60b29c48296294998b22913eb83789e19256c7d7fdf89399d66e5fbd51c7fc6159af0a2449fde0bc1919f08d03598886d42242364f60df8c7c189576ec118b955bbeb5a198033c736aba927f9c1c3f862245c241c48eee2f5057abd8835bed59b9b5ca14f26be59705fd259984ae5bb64d754075d3267ab83e46a52faa48f550d37e3b1a24d36dd01d6ba830920c323ce22cfaeb51a3a0f3b43044da51ddbb55a515e1965b6aadef48e4dce7c452b4768476cb047177fa41b9493a15771ad781760f0ef12093bc7d2fd60514e2937af5958c75c3a50f420f9f8613414c9f4a6dae84ba159f278d5665e64ab92ae79885b4eea2a19881b8e619f5d04dc7f58092919623ce7673e63424208e104bf5b8e059eb452c03c91ae09788dd940d25847efb72e18b9b81cdb7e1775fd6b84bae6751e490eb8017cd793f115578e3f7890232ce2d8a07ecccc3ed4d2de8514805c4fe5f51797c3bce848d6f3566ddb7e9a858ad0248695912b6f896656f9a358e7c93889110de8482d74db27b6e949bcfa9519bf58b6bbfcb71dbc90f965e81fe06f8f1ef956ed21316c8f5518095605dd28fa66f3e147f624bf45b7a27c30973b6503fb52d2d5398e04d84fc3f66bc8f71a50ee79a097504d3ea85d945a730d83c5dae746e6d6c84834a199879364bf160fbbf8a0ad463056fe6cecba8b7b00c52b78ce8224fce9f3577f94504f19867718b728fc45ffc9ddcbb87c76bc71b7254d34c82d584570533d7c46718ab3b1586d4a48c827fb642faa20a4b16de4e8ef3110648e8ae990b68d2621a72b0747e378d09163e86ec95d8c4f5411b3c3e1c5ffc2625c14ef8020a278e4d96fc291f3d32c7efc510773a9afcf45feb2217fca7871d38cba6d2999e5e292c574a561ec02e4da5cfbfb6b6b040230088873986e639f133060879f4782a2e608631e62358f968a8d10ed63ae3162bf0373636e37ee2bccb412f24f000bbc1438454dee36a6a27c831e618bdf96e0d2c5fb65b65647fd5353b67b665002998ed02feba2a51af70f249787c90c9e25976aebe3e7ac538ddba804d8d708e6c7483677011773d983a64fff4f14cf1e26554b777e84ef949049f05c74aa6292b1d8b9bd60538f28dda3961787f4212d0c79705b176bd621a7cd8d8673c0f5374f30320aff9bcf597f47caea31cef4575e293621807eeef6ebd39cb34ea20ea1d0e72c1f31c635d7dfd327a6f27fb6c0b9ec18369460ecb92f7c4806f8ca7ad8ee846d9ffaa1f0cd3c921d5d7a10afb248bb80b4c023681873739a7771680aa9b1a5a52269d0cca95f113d29e0def4eb5a196d8788dade265db58b2e0db2c6763e6823ae35e4d6b63b58a59c44fc58dd3a4fd778f4d414eb7d084718896237e8aae70c54f8f1ecb35ded3f5944771beb531c3b694f9a1673013bd5ff5b154ce197e0a3243a7674f3943ee84b111893b2e9a9b2c12dea429b59673fb52c2a93b05efe7def24fb442533cd5d687d4572e23fe0e49ba3d95b970c71ec239f3b8840a59100288169c5d1606023125376aea276745e2181babad6fc2d7a11188f89ff51c630cfa12bcfe5a3707a31cbaf4e5c028ae963329d18eded050ef3f8df8e6b8c1958562ff0f0e39154668894d1fc10fa859efc4b6fdd27a6555e540529a7dfc02e3948c21b2aa5f094234b22c694a24b1c68bd89d4bd7b7fcd4d9c747fd5b218ecef1be2cd0bbc7a24100ca7e4ae395b71a508ec91eae0a67ddea2dcb0163e3972dd0610d2e1ddb35227bc1c4045f7c7e58bda1d7dba537815d04350a0ad0c177f1c8cc9baccb650336985f6253801f60a85103f1ceeee0122b0c145fd937a109c1d11e9c7c521cf2f97537c7c6cb89646abf6fea13c7b155f2b015ff915686a8df447f75691c71898eac0fd2a6d8e284a9651018d1c8ec650de11df7c286933bfe7cecb17975f26139fae9111e895d27c2cc3f1ca446a0178b030fbb3b57841d9fa35c980c1cd87cd8537859bb81d4832b02c712a63a95c7a91a836658da795e4f4a780bab22ecc4487ef8e926363dc848eff3f761eb10bef194196f4040004eeca74da2f119d0f5021af070e5ee83a61e7e40794794d4de8657b9c7d7691df14d7f35694689d84edd70fd3df3d4e097cdfc5ca978f48fbebabfea63227801adb616d2a28fe78777a409c48f68364fc1e4a26450a61f8fac1cf501f2e8f558993a06eb7e2c60414bdc79e736d7a13ae2afad1cd0cbdeb15810be2c8254f70ee747792207645d999ee1fb6d037ad59778440501494a64c11c6656425cc1d52d209cebe15481933ce0f2eda39d38d3756351b68412218b743e2334704ca48c2494b6d14863c26358072cae2bc2497bb79e3a212fdb96ad5e71981f85084b8995e9828d35b020286c8da75e91cafe55e82ff39f3803e619f3802c83217e1a40544ac6d9240e82b9198311c47f13cbd11f250a45c60fc45e2c5f7f880477b136750ff12dfb381225b6e67683cbdec975d66c5f1f1728b5d80a4ab480bbdd455bb4906aa4bfdd4c94d2117c5579a1e8e6fc0bbaee792239e22739aa00b26ecbce2f5906958ed7eb5841c172e63d914243f7148df857590c0c35dcdbe26befbb621623a08a57531e21ddbca2c793872013a24e032b3dfbbdf4bf2560038c321ffa16687a2bc73c5ed8ae32052a376a34635daea693640f690d7c1f471c7f78603cba38f5fdbac4234212a64970c6c4807fe3d4ef9527e3723b7b926e6eceae390377cb754899d723b86ce6bc5a8000cd4e18123773aff069f86c4580ad2872dc2e99b262a0f5f77e9c3c60ebe763f7a92fff6ce388e3efdf49f4337ddc997db9588fb879a02693c2c52b8a1e4a0dbaa6e2206826d748170c8ca1decd67d3552b284cd5d092a61d02ccf2e33697ef9e395cf8c98c9bd3218c0dc8f29695a046668bb75e86df3febb7d41eb2e1687ddf9a0325d4b9a38e79a1c7750dc6eb9d6a57fdb173297bf4ba6a41e12ab1544616521efc9673dbd3cadf847b65f3e77b14442d0f349d4f59b469edca7ce4dcdfbf730290febe330358a26f46283fc136e6c976e7c6d2604a1496505ec0aea8f6f1c7aecf656fe58bb4dd6d6f030f37398ead6c9eaad21b0ceb2e009182b14e1a9be2d3e341b361d06d563017f5571f5b555b46aa7677351b957c68522e53347f3f00054c0c94d8f1b3796a4ea9b429acb72e534b8e2f97b87742e3ab67527fd45a515481259c4f99b285f69aa54e9ee0c134fe7bd4b1b779ea33d7d98403f3a5d7dc85ab46c0a386fcb2621585d7d163c330d741a829a5eb7a52f2fc706687f7700a4b3f0fadb7846d6c95f01ea951fe750223a7ccfe5d491659e64d1774dc5f8f7e06b3e74e622d1826e14cd7a9e6c76a2556355aa482067dbe22dc6651cded4c395992f179ec8460fcabc4a44ff15f9004745da63f908af808ef8dff21d6eb8e07cabf0f4a063b8ac58c72a4515be335e4ebd2dc638a7946e69bb867247e77063fde9206e0e2bba2a7ba16d62ab22ac489dafad786cd6f8ce741905e4a4e58b631c59eacb4c674c3b1ce2543122e8ba6727ed65380e99875c05281e001149c7fead6d515be00f90e05e0d4eda34e87c0cfc2be0f9f193fee278217bc0526f811fd153266faf7c9504391179e54a5be90b4023962259820543889aac7c8ef2185d181cbc8d2b311b542bb9f053ecd0401fe8cd71820fbdb7df57887430fe969b7804a61c203acc41d6127295725b94d41ea91c598fad3f4ce908884f4ed922b4280deb5a891bcca6d36103c7d4c794caa4a062a204d8dc5137608cc61f2f95a920e42bd46229705f09397961b816a0020a62bce2f11fd475542f98c125217dba5c5870d4411c5c551b982b6fe70f357c6de69a97bb61556109cf5ecfa0373d715940b92ac58f9f3fe32e2b31ac2747f1332f284e00460d99095284dd82e1564f98d5d0ff2efadb97b3c1052f451c6ed27a0bf199684cfd1f1a25cd42c795d08fe857532bd28b613cadc67772e77b160975be420e42eebd3ef20f80d1572cb62a9eaa2b532ab6441fbdf94ffdd82840e7d55796e5fc24c34e64af1ab3adb0cb355f1c6ba98fb1af559afa01239e18a547ba974320341fbe050e845adaed4802f9b5a375c9645f8d8e51aaccca4de4b0f4a542c1f88bba620c753d618abedaeedd787a442a598ee09becfb7bc5ad5ce992edfc2dd8f94f75411b67f061c2a8cf812d186e5f2c9a057d356a1bb2a780cba0bbab6dea847560be4839b8ddc976f56b2ae79212a238a46a5a5f34f4cb79c556eec7d7f7a162cfaa6b8ab7fe702782c7829ccff8420d200abb12196a0a46042cc9fde96334791c8568ae0bd419d7cbb7631b54a0f1c0812381908408126feebda0ccf30e27b6438918d8db89078522f8207dc7f09d1efb015b6bc5ab0dc3aaf0370b4fec122bed0fa1672cecccb24f4eb5cb0dbef62c4b2bd4cb0a45821504d1a0f93c01fb57f3f70dc9f3622587d754b8842f09c5a07412be31d43749062bf5ae9a6e1ce26ea9caf90dfc14d8f5802a2692ff208c018ab22f6007856316d4c9dd0f518a434980c0cfc0a698146b05212ed5ccaef1a6cc048e07e6b6e081e2dae4ba6da4176088442e70a0521e34bbb2a18bd9a27c7aca87e3c8e1f61439ebdf2a661cdf8f943c1de07a59a4b61f849efac83f87bc6372aec3d8ba639e0384bd5c57e498e0949b0a82dd0b918354c360365a0313454f50ead673ae1d75d4926df59b5a75dd7eae1814ca63579c76c685077a1bee546108e50759ad0e68620a50b7ed996523146b19f9540b352f0a4325b7709dc3bdab7f945ed954634b11b905fd991c8f5f3a5662bb23722635b71deab6361baa798122f5347f2f84932f8c713f66e62deba1b2f7abee727a38450a815485402c800a1caa0596354aa88da1a301f500fc9ce5ee1b2ab91423d76b16ad530905f1d5bc973482eb9337778a3e9798d0f98e9d023e632dbf7136f75fc1347e1b2f98e8045f08aefd86129c8c99648f2e296884b720785c4d1293cdc7575616d9b8c0d77a3b2ae41275a2944f3b65f6e3be14d232d085f312e9d8ffa379447c684b8995895b67ace5f2cfcc55f2b92f2b8c08b3a8a5428f819124ef91ba2f8b142a26e98308510b8d8a479e7551b79e83fdcf4c3a8c5129be47410348a2dc3f394daf69470449d24fc5a33c5ec997fd89f642453e62acaa3f0055530b541ca9bc87d2e1edc7800f152a978aeffa921fb8dd91c1a4c62dae26ffefb3a03ad372f3076cdeacc0678f48c593cf2a68f8a3db476e8f0d8347048396e0ee7e8b5f7a23f1ca608e34d171bdecfbfabd0d17e6fa0b5bba7ff8b2d006d949178a4bfc00f89ebc399c7d12d958c3ea68993db165c872ea4a803eca94d04d99fd0d5dcbce4615ff89c58919e451e1a93647f6f094d81f90b5210748f8c53889c931078be5958ab1b4a0ae6974cd8781b321da2253fb8c0f8273c1d7ef775fca7fdd53c799d7e33bc6eccbf20e6ac67f401969bf86296d74c18b65cd4734a98955ffa7e58c356d64314f69804ee274dc6c13261f528a2548e5be190d62a5df01b2849aa583df2a56fa08da652db98b05e57a3bbb7518c92a77ae50f6b0f4d03e4de8af89f43d9da51e550cc4b8795d438a42cd1c481b7bece513575a4643b5518642af4b57ab6235130adc068ee988dea0f938e9cbbe3d2ad3e595a6f1ff0fdc54b94a509d3aa0e23ec64013df9ad22e5c7c0d05e73dc46ddbfedb98315951f12e4121c92cd213d431b9d940a181d2b79e67627091a85aa907a87352957a5ef996207a49115a732ec82c09bafe03a4286499a0bee3dc3859a4c58e8fa21d0f70f0f7d2dfcc01eb3d5f8c9cec27a7d68706985a3d36b1235a6bfbda3ed5994de5075da595a753a51a89c7f7cef151130e9d07df50aafff220cfd3b36cb50b88c0cd056cfe1220fd70c9705075a88b1517a58e3fbc7e64a08e3200c57928df834ad6d41112d1bf8037b2e97a2d7f81b267b0a88068e00e6e7006baccfe80818379aea985bfa4d6ee3fbb9535bc2902a3dd156677a8d6b65d772c83ba6e08e3f933bee9d4bf3ea3c394e2ac06b5aee95d409eadfb30c2d1a7554ef443d3d1a86799e1a6efca5a628bd93063608c71bdfd9d2ad1fbcad27bac6314bc4d6c90545a6cb7ff679e3ed96b69b096cc4ad8229ff3fe49e60cc2743f9a037c09ff912e0ea2d79e357068c469ca88cfc5be76b1855040dc79ee41ec195da6e18a538acc61ae1b2b70bcab715305106caa99aa1d4e463abfe201a35b6acf8bed58cf817f5eccf685533ae22e33b2ab9454e599dbb8567f9026335687add93e40df00706f961254169ce7198e317755608b303d5936890a650cfb93f5176a8aa1917adb437af87dd4687a6c7f1ff914947c13322ee00dfccf11b947b86f77d06eafb535c80b15bfcb1646cd4592a021c9e05d8026b2162389207e29cc1949c9671c4e46591b1b0cb615330a146ebf0ec2a20646c127aba5017e20b345f3389ffe305e8613f7206fda0cc4e169c19dca67f3ceb4a78575a1a67e0025fe324a5d3c85b29c9b90e0874346e834b192eca70990935e338781a681dba6afb8aafc3cdbcdd3c5ecf0d6b576b8649d93c712160863132d0294542e7858ee1e4e7204a3880d4c44cc13e4329b1dc55192ec8383be1c0436b7883bbaa0a89416f1289a8008d36ec3dcf7a4464eb9154b1bb599dafe7d0a22c8b8e83fe5ab19b40df8a32cb4c22e093a674494b5f6701d7563cd0dce2e60e6300b58b47837fed2e94e52378b5a5903e8a6374261aa66c07f42cd196fc95d143171a47033c3bd3ac8a584d19acfdad0623d168898ca2e1b8bf10faf1b3f1fc22c89bf7b6432916d068589e4c7fd2e044bf773e18a94a0874c530852d35b40bc095e2c520da978b953ea1b0e43d0f4d7c26a722bbfee4367a69fc455f0db7a62b747d8c3d71f6bdeaf9916aba9d3eff1af0d8db656a4a88e9d3d40fa7ee6dcd10d88f5ba5f048e8b629171325ade085bbf6d15d41efb42e391c0a2e13c52c681ad8f8be043ffdabcde5ec75c26737c9a4f3e1c44c958988e50353bce9ef85c8a17631a6b30a6baefcb985cfbc6437f4e81a1622f4e7e13bba412c05edd5d18cca9b71cc40796fcfd73a17de212e5dcb1e066c7ee7d8fdd5a08ed8b2de2a2ea71095f7b16e5cc2da73310b4a0a2795fc402574d36cb03332408d8bf8ba6bdce2955bd3810f6fa676ff8c8613ba695c915ee7f38f190b31f4e904023fe3d96ee7478291b009f15e3d29be6fea4b42efe7ddba269c847f6b410f0397f621ac2223c90b2022546fbafc99a22fedb6f0da66d2c03ad52c8010a66ac1d044d834cc32c7cdb8eb4e15ece434d5bea301af14105c99d7625c1d1ec607c9eb3015df4976fc14815170ddc8d65a64cef9dfc5e1b564fb27d66690e0b1304aa3177cebe8e25490b8b57c38befbee3ef0b122c50a46f0b0873c11348e50fe6ba29370c1d19cf6ba03f6a55d035b65ff8ff17063705788063c42a131027e70ca4f47f0dd386f72ffb1d4fd995bc1064973620460e1cecb2a7869f7194ea194867eff28409c919d18e3d49a9d07a4b58b0be69873d474cc6ef9a2e6b09286ccfdf5e37fda2916f0b977de682f398fef6ee4eb039ac3d76bbc99d1f6e28e48eeae7d85b5f4d90f7b6536e349a1d60a734388a4e60e9847689e43ad70bcdb6e20bba3bc3a219d51c1d069dd6e945046676d5eb35bb8be8067d86fec3d930d2db23fa755c4ad4f0826bb05dd101c1b951f01abfde3688c76ed4e75b7544a4b3b96ef580ae46a4d9618207ee585a1c04ca6cd3074211cd36a0a960ef99af2eb735d9e94749de56d188bfd748d1336280ba9c0ca27512bc97790762fc4d082ba0d8639cd7fe3a4038d220f29501454446e79503571d36b407acda7759534ef157111bbf8cffbe4e2770c5282eab30de15af2b32de1fba48e78f6c56c7e7cc1dee34b754775c9942537db484d661398b8ab8ae78151c1d57909097d7d71ce7b52eaef401cbd057cee778ac1e63194f44bb995d0ecea7047fdbb823ddba9f72315bdf7bdd8685056b76d9f1d804228efd75ec3541e4d77d4e16fff79feec2704dd65459a821734e86b7d07c44c3111cbe76669234d72a26b18955ea1d25a9de42df3a1aa20f289e3f3076aa735bd534d805072b4f02222";
    }
}

contract BirthVector3Part1 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"02f66ade5a896611807c5681e42f7c132acec6a89099247ca2927ae1fd8d0f971512deb55f45295feeb10ea119a2586f392e5ed849e769cb0da80164591d3f7aba4f5e0266eb9e56a0a4c398f9fad1306d018b8ae3deb21cf6f9d12f8d89dc584d21bed89caf636c9f1d6b7b0529a3422e874015ed8cadc22ac23033d82d642bf9c20b0cf74e6e88b6e034162d0419ecd21652c7d78c15e34e0894998620eda9526235470f4dc3fd56a620d590715eabd8aa2793badf3534c84a6d727f47dbc32f37e673a4645691fc68d18d761799df7d855be50d817bc5c0246903dd1c8182fd9090fdcc359c10b8229ad90aedb9aaa45ccf92d9b83a50ce9cd04fe7b6504cbbdd0b888666481e92413aa1b45da3c3110f51f5fb6c651e986138618547719bccb4dff96bd3670e8e3646dbc9350e2fba56faf68c02d7affe8e1bf4049187154d63f0998bbab656e1f32b75dc5b413da13b78cfd88c1adfefb12f427d046b3d43b48f58e11d1c9554981b00a718640065ec86ac39f0027697ef188d254e7e668b7dd1b43620ac532bf5a278cf37bfd3bc1c01da6224cc218418824c90a7ab2062c2ec0c4a08bd89298917a4841e4c374fa11f49fce3439e05700417bfedc0fc7e9fb046aaeedaaacea02c3ec00a0372b0488ed3e477e95928798c669521e81563a42a6b2acd97a8c1b6e2babd31adccf25b74bd64dba4c84f9d267c38720164c656506928ddf53c6edb257c544beede2afcceb99d4e604b4a81ee9907def380d184bee958edca41f602cf38fc1a58bd76799694f303543c633c54354e6815c3c8c6341382e831ef423b4ba8c9b524ee6732e963bba306d1148fb0419de9f10fb232faa58aaec118c220cd55c034ab7dbdcdfaa2f79199ecfaa8a2236bfc0554f3e0b451df9ce0494d19ad9d5b99823e737a1e8ef720e9e21597da6cd9b9f713d2392db4e53dfc9fae1cd698a18b4da6dc18bd96c4fb9025ea0c656e3781f7310fca8774bf7de38411e39cdca3ccceb57e6c680f785efb358c2b6dd8a33aa50feb9f494b318419007e94fb3d3ee27c14a37ff8f08753f62847839f53d553a7839e0999da147f98db23588207cbab4545ce77d2531e0f06fa3ea455cba3fa591ed3c2de5c1c9cf798da98eb19f98b63248e9d68c576ee8f12b44a4fcc9cce1730bff93fb86a5f52fa2b64217774644066eafd62c13a764afa412016e46ac8742672c92f798963e1c73cf28e10bc37d4883cf69a8f27c2fab5ba825a321b032886700536566448aefa30e66454acfebce399d69d5ba125a77099b78821ea2e4b1ca47dae1d349f2b9422a1246ad054ae3447b8aae28e0662a29d0b05933fdcca13e9114fc0e8f1dabca70d7c12c234c487fc4d3f2aaeb90ba9e248d5fde2c2be48734f40b926dc34e76af71f9cd47c473a4b36c98f4bf1e349c416981aad9cf1a6d93f0bff4ed3d4f8adf982a242b2a28333e7b2a3e497f3a8a779daec6e2feff10a43441a51a462480f2657768f4eee5e25428d7010eda765138adcd6d660b9c649eb9b6e1397dda423f01cc634cb0f41c066b6acbe3d5a8b768c240190adf33165b15a6236c02aeb15e568b79562a283f14e2805cfb0d9f68742d630ab1f456107979a24dfa5997c1003e11dcee8c98568f7a0c80a33190e0ddb97bdcea6446befee0a2ebe7f0739621cb113237963ef62071a7cba7d27c34d2c4256d98445b9ffb0cbf9cda8f3b1633a5b02ad35099efa372b647d56343b91fbb4171482e1fdffbdea89f6cf380a17b6a6c1d520f9ff7a475adbcf8df6a608174e2e42b69e45b3e2a46ed6e8f311fcb34a8cbe025dd7a91755a783f323709df6734aea9a8958aa5e78fa0a1e41dd11487752c9df09c590df9d0e1771dd2d02d0a4aa9b7e46e8ef0c50c0938e08159f5d6d169788749d43f65917f5099d8c2093f4d3534fdcbf61c525a83a02f2c7deaa17754e132c8cf6e46ac723b7c3fd7fcb24072930eb02bb4b48d3b14e0963c5a70099c22e5774b965bcf66d541bc88e97429b22302e9d95b41b1792fdd03fde02fa5d566c799de61363d199582826acb94529108f55ac8bbe4392df97dcf249701096397cd7c7540b6302479996da0f6972f37031494ef8d7e6a91857463f151d5d14fd2ebf1d809acd670b8691812a38c3a5eac8bdb23fa22de188fc6360743f3e1b810afde3dcc9681ba777bdf1c8a7547b8310e6e3ba4f223029b341117c3cf6d10c476f064a10f88c1bcf19a91d3bf8782b572000e777a730d76863bed5720bb2561f3458de71457714badd4f2922801383acfb2bde998a3b67dae1204e0ce6ba71cf204ca8b0137d95b4c1cdb6bf172d063851a6f0fd2f10e0ebbccd9fbf536ae2c05c267d2793f25abbe17ff753d30085fd6406fe38462549fcc86d4827aee20f8fea874cdaa394278a9174aaef866fc00c694f46160aa26d652ba151fe5a4a2dcd7211e24b37a275790462321f118d6c4318e0cb4e4423277acb3affe9af5733d3be80ef9160abb799b3e03122d8783929400f44f1a9e8ad89b62c7a439a885327e55e09ffdeff58e30ff8d5bcaaa19ad92997bfdf21c16e058167067b0938a806903ef675da157d71c8f4233ad53787133e809229534862282c28c704bd49cf4a1af12080fdf217afd4cfafb43d0bf8b612b4726f6dfc1710b120d012bfbc12cec499063abc5f533a4b45765661819a4c831e07ed7ff4e1a9b599cda8ffb9cc7f9defaf38a04e5f6c5a2fd2d311fc43597ca750751ebee631f744df6a5e97c16e01a09526889cfb7ec056b58c81e562fee06b1cb1e6dba34e219c79f21c5e90af958bffd021af27b61cfed2e5d404b8a815899226f6ce78b9f8470b4071032e202fc04db9d96728911b7a547917f5ac8ec1a64fd46a85bbc9e6d6267b1b41bc310cd8a6633274374ee5beba318a6ad696f4ecd1bd7d30bfe5c4edad07658d9f478e7d9a2390ffbc712c9d6248a1af48d620895e790e28b51a31f0dd5b2d93e3af9b5fca400dd1ee9d11cfc7f2653241715dfe96f12c00d493652f05056feb09b49900c5badb8e4bb73dd2fdd0a2cb8d3cb84f9af6dcb1a7bac1473dfb261ba974cfb0431dab1ffc3a486b81d19d7d468960550bae7331c1fba6a755fe6c9b79c7c93023499bbd13a23d5a4b0077a4383125ece890b1e36ecb9e417da6787965f866aa3a6eb2892b5fd2f775516d4f4317cfc0c33a132966d6bab8e8e46ba16a5e152ea731d5cec709ef37a2c4dac8cb28980f4d5ee144910c47d50b7a7b7a695396b34a38399a711526fe28a2255f79a3441c763604e01bc9aa53d2da6a5410f5bb8cebad7a8ce6785f101218fb596660733eb1b73193e5c12a5b4072a91b196ff688635525673e095e5e190068c9ba87b4ad4bc8f0bc1e124384c595f8439e0ca1938ddec925823faab05b90072309faff6c076176e605a81c3f28eb34c2e5e67eb1d3407304dd36f19acbeca037fbc721702c738c4418c4efa181a0eb138b85f0815b164bbf0f0df87a69c0d0631ce65ec083636da837190e0672b26b819be7ac5c43ab676de5f0e501f48c904856b3090b6675388d81df4bf9a66f9fd70c644517d34600f71e6d455ea6508cce58d498ba3b1b76773978d18ab79724546534c7a6dd8fd5aa442d2e7570d4d672b02858347b39c4fbd6c9c8cd9bd5b1ffcc910fe3bafccd62de6b083d95b72f08c9bd18321c8edc02fc910bd4ecc49c1cc44988339230cb3289b0f18ae4c2fc44eeb7c4ae8a599ed844a1e3d718b5d346142ce50d47ccfe0ba21e49420189134ebde9644495c937d42d938948ff5f7dc450bd1b56652170e014f2ec230fc3e17886be830d0505eef67bd350c5480bc3650584fc31dfe3c11e3fea6d12207f5c65e71fc794e59dec41445b577b1e40c299adc273e76619bd9f8c7676aa01d917def887c6bf0ded75e9cf0a6cd22ceef8df178c3c4f4c65a70d9d39794787394c2902c9588c872a91ad796d313927675cd8e11f91419960d587a66767f2fca538a7c7df98a857f7aac16f203b80dd09fa37e83e2c23f6dfc311f1514a2cf737bdc5472ca10cf6a2a10fbf9d0ee9ae11994e91d2e9262db268475edf1844db1a28b9da2012e6649353c5bd3d94b27883fcbdb391de83cdf7238006df94ea21fc678b215ada279fb2392df277993f69ecd8f257ccd8411e33bd9673a567759e1aeac2b8699dbe7f33f4570da484e4f562394edd811e268b659cb62bac99537c8fe8adec1bfa305f88491126ede95ffccd02aca976650dc6a674a4ddcad5a62510ff0c66358e638c3a7183b0ca106c2d7b3f86905c6b1efc335246da14c157ee77bb8481be86653188f890bb7361e7adbdb3b3018a38e080de5f8bb5bb1a3cbccecc4cb452bcfbc17458274520af12a10bf2e70950f00c434e45de8b8125457fc93394e83d96308d11c9448afbd6b1e21099e361d5bd4a0752d95cacf326640c13c14a076a74a2c3f433ac5e7d4c73108a980d2875c97ff5ce7f0ec5080aba173158b1e72b0c3ec94fa89e40f0b77ef305baa48877a1e34b71eb5c39a14b880f92908686633bbf0277b6b1161322918fc8ac4386c5bae769588b6b73934a806da138381ebcc394913513b0a55254de6f0fe05339152b2c951433308caf42831148e6256a200432e083b7859a791ef8dd29a3edaec2c402eef5de563e7f7a34c0a9c46fd9ce11579c22c8941281a826b12fc4927cc6c53cbd60c0a6178898c358bbd3f64a31f9ad34657f72477ed4e1accc8d339942f1e8e544943ffae4454dd818c16dbef6003d854b76a80d284aac5948b9f8359d5143c08fc892b628f73e1bfbeb92833d19e1937c2eb4ea118406e4ac59809c6e5d65df938aff571c61e6fb84fa2e6e74cf42ec4b43093669eb235961db193a5313f83215b3439ef28cf109c34098bd91b46f4223bdd8c6c9fd6bdae2b0edf8fe05e227d4f1e4eef10bf7585bd17e1bc55007e0bf56f98692f3d2442b6d2f2a1e8474f7076ffbf7ea5a5cd3f89841fe7de816ff121bce43a4aafbc18517ff1666c23aca0ca4996853832dc23cb87175ff0965e69e6e3170ff8e18636f2fdccc156b339009e9bf49697910a2a7889dc25f023bced26e8ca3adf4e038313fc192f971e49c3a3515f76f870786c3c3e946f1e1d0a10c642dd2ba5bb623c2a1ee5141916801812b6ad53259c2ab97554788e21bda00f57661c65502c73ca99a0113dbd739a14e7c8ecb0b0d2a245758c3e8c6b3c9350ec477cc6801600ec5bb18ed01664ad0e924e9f8c2b16608ae8ce0c0cc90cb8c7715f08ae5ce29de079920ec495853211665618a4f9b2d10b29d2b566392f02a2adde4c3cad3aad908b7af069f5b8db54a864bfe5a194a1017f66f589d4840870f23cadfc43bae4e51e411051e880ce9beb4e29440212f291c7fbde672cf97728d21bc3eaeaa79e9cf52f3755397ac8506aba6d4be5f77148c35c40d7081e6cd3b7ba770db87bf5574e5e5310a0dd616bdec2ca54f031530b41a32e1accf3618bd976a4fb5a7c96e165121dadd78027f14019d2f509b4c9f6d5e442abec819322f8e671f4a8083af6c65c13d5c32a5b9c9849e42dbf2d3ff19e94b771f21411facffbbe99de946da9abceac48426288c910a37fd003384f526673d2ee1b1a9c510ef067618ade65af5e4681628e96af6ca86dbbe9240c3baa599dda8f131374fbb9ca4257a7bb4f873a271ce2a8cf47cf98e334ed61e8a37378b8eed5294bbe6fc1b06e00bbbc3bff30d57e367b18a57701c747e74c049d7a2c10758d016d5309c6ee2e1322fa99baea448ae28aa4b729feb137a5ae209e4fc910aadfd6b11b97a1e1b072ea33c8d0fb288f562763aabd45dc9d582dc9063426bfd4f3a78fa0a066700026cc9e1f347e18db3224d8006529da7541424bfa8c7bf933a612001b1c29ac92251386045f7a7b392b53cbe6620041859d9efd50015f971166b0f3092f577b222f90a0b3047a39b947bd7546d9ef5035d3b2ac2fae059e094fa557a1337b9170afe50bb61df35eac1aa82205b2d73cab948fd5fc5fbf67ced3285023648b368d9146c4aa9012b973c0313823225cd15d09a983518729ec0d81511089976c751b4b668ed42c5eee44d9362a862196734e21edcbd284567f84d1343514c74d3b24c473434fa3ae3541f7586cad60b93ab2fd540a8d901cb6de6452bd6bbffc4699277470cf28046a25d42a04f3722083e18de9b88380db8f84502336e96b312ebdcc7aa1e2f5d97c2e3f55eb854e0cb991700c8d5ba6d1599f683edc9aee779a1153cb27b56468df00d847bf23a63c2c92b73dfc6e16c9a7d8f23106bdeedb9910c41d0fdc915fd0f06411f3b502dbfced802f53aadf1b21e055584fe4ae4853345b089ee540695a58e94184950ac52d94695de6347222338da6344908f268f26095d84515d7b6004e263cb842656c2c1a33d7934035e05686ab7a90c55e532c7c14e1a89fa1ae5f42d71143dc3e37248500ec0460e7dd19833f8c59edc86ccfa6c8594624493667a8e0e821f5685a893cece4bb57f870dfcebd220824ca7df60e2865900b18cfe943dd5f46c8b5a92b5a98d304160bfe883a90ce9de7f97ed4bc72ff93294ac1d8bd3e414fb095dd8cfa5ac3de6b14e530c1e1279c2516c0ccd0b1a38789f4c90d1a11a51c029f31a55188e86c6a458000580806dff86a4b5785e20ea87ae82a761316411af757a5c261ff873c0c553ab898ee550a3039f69109f52cc41b389177c6a3e84064cfc27d27df7e9bc9e2167f5fe7d0799f74ded53bb7196a10a317d8019c78ebd30c6d84c667c9523cf227417f8a3c9340f30b1e49238a7413cfdc1443a0a0eac222328fb9b4c3656c598d903a563d4967953b220249820c0fa6417ded7f16be58f8d3c7252436872471155c8ea4f3dfe8f50e314a75a6c1963fe717be03a787ef66fbe4bf4515d9869ca6269479a863235b0fd204721182a1279372391d22ae3ec2a6ec6b26a11b0ad1d99b948b59fbb5b853946a14e1b54200a19dfb32e414876d4f2c59482e096d758fa20cd4bb91c8376afe8fad78e3310e7ad986818e37905bc774297dfa7ff41eb90f36a957d41dbc520b39132bf5177ad058f7e0472c58be17621fcf72c05d1bd2479bb2c59c7495d426ca3f49fc26398b1ab94efef924dcd1ad0759eccb8fbc7f2cd51a8392b44c5c3e0befec56d77266c3be809f432e0740fc16f988b187057be1bbbf76fd678274df341574894594537efeb3e3fc27973090cba6c64aad1a4075b438630928817c18973cd0fee577000f646d6aab18008fd664d18c0a3ff8bbdeaef78d1293c2146fd33bed56371f340058b6b045a1848c0c0d06d2c5cca27b188edda1826fabf65b42883d9be8faaba27f4d2c19c93c8d7d2a8dd1a66339e111e44d1c290e103aaab671f6b38133dfff0f153fdf3d0389c18c842a05348771804e05fad2d271fec8ffe2135b4e0fba20d314d61c0c0dcfaa45bbd052486275ce1fafb84fc57c68e909cd5f42a04aae2218c5758aa3c84a5a171a7f57cee7063a603c3284f091e0de23f4f86d5db96da3137fe678c4da7f063b4dc5f3057f431413b24e166face5bfc30adfbdadd2a1a005509092e51255ca70a9e627ab734260e295f8a2beddd440e064c434a63e7ba4398bf7f96c1ac7eb381d5a2c44cceb5db170c280d330c8eac60f4ef49806dc98a1a072b10f3d5bc437a557aab6d375723c79c880abf5ff23ff7c5746af7b2fbee54ac23f5b48ac8802607da6ab80c99a6db19a65c0253ab2dcf061cfe8baf604281110f74dc60d12bf57e90d130b1b04c05b9ac9e46c4dafd7159d7d23a854f3a2c9a2f9dacb5ff4101e04aa31174febe73cbd09394333549f1119653e1573ec592a17fbee5b22231e1552c9890fb8a03c4c4353ca24e4d2ee0aa8be3b145087496819bb96004087595cb3da49bb8276e5e441b0d65ac8ed8eba343397cc3bd897d76661a7ff2ff5a38bb785d5354f86123816ef893f6e4e6f6bfd9589a98be55f930e83f00d22ef492ef342e4419270dcad1da9593784d4b3ef79b425b8bd66ce99bdaddb84a5774fa06eda02a352bfdf2815b21997b01de4670406d8aa5a59fe47482c31a0f070912c8b6951a607ddaefcc935b84386d7a5f018d16d0bfc0dfe347a0d9e4af38f1452dd3d1871646e26a3b284eb14c88b4ac4a07b41a6d9d360255b52fe9d3f80b272000fa9e2e058f707b5d7b2f14aa116c7f5bb0357eb30df589d2dc054b6feef31200eb860db8aaa2f3ddeaff2c331c9475d94f9af44f2eae2073a570a74dd7bdb2c8c4bc98209faa424d2edce54ad771431e570bc4d216e215a270c3be55ace0f9e9d54b976bd76e95ce71c3f2074eaf94ddbd5769fc314df0306d211712c4494f7484d859e76b8bd02e8d5d69346df80ffea856eca71b43e7c20429d40ee300592e3f57c2a3ad759736071ea919680d5522c729f0a295ec2fe3c183cc10bc1f115954c7b1c5dd63d9d7f9309bebcd6386e8682d9e00551717189faf1666ce3933f3e0123f6001e52178d8fc1398e0ce0a422562b003da6a611730069acee6b72b021eb0708cff9aaa9a4dfd65ee6d529eb3cb13b67beaa8bb478a3b6a535e402b957cae0011193de6fdb47957c7230a45252ea41f61dc2515c0066613d04c16908c86903cae34c460357003de92e050d4d1a3c79baaf6810173ddebb1852f43ad3e154374618a6427abdd7e187107fac2ffe8672ed75b5a471a08f08af5e9d60cc33076cd4ff1b33173ec02e302b6fa79f3562f6771b8858d815e2750cb77d69e642b081827066b4e0850e74a8d094b32327c596aebf88831697d7f64f43208b5783cb5f0d3daad5e30c4b6ec41d5b73f6534959a2f2c918ac8363d4723b1c52d366554005b0903ab1d1bd5e16c5f02d38bf880a682224776b36558376ddf906f1179c25be71fdfd28069f4e848029dfcbf638c0a201bab39cf46d4c861d4d8f7c026f186a1564298a1dc8da1f738aa734c168f63352a186f709dc0d9b49c9594ef3e9cd0d33780a4a684d06c2453db980f4cae815be50174b3e6350af356a3f73940889b238c1f0998b16d0f7fb8fe04f031774be4bcd664cd3e492e0d4ba2f4feacfe8bc9266a25367c3e5e3ff5f7970ad37142b01e2b9d6a12f02e9add8c99a3e80dde6f44b8717470b96b04fb36de9fc3ee21cd519da4f14cd431a7a89b2133dce53e904504028447ab205e1742db4c1f6e4f3a74abc60f234046133bfea367a90c054f8118587a159493e39f9da1febd91b8d9f8c3f059e44b181b0ea7ba6d1eaad9f8fdffc2fda03683facb278ea3b0c8529e94b1843da789790201947b078a7098da411b05a1dfa7db9e91d747ba1a01a3b411aac0e7e603fae4986bd7004611fc62d1765265971ebf6907f50b9e0b880f8ea8d7858094c1e857bceb9779d7917e2084d5bece56f924368a1f84c61af14c9abf11c091844c762bfc6b01fb7e4190eb7fe15478cff1aa07b73c92ea3e97cdf0cf4c3771924b9400d6feaf75fa47e3fabab096f7dcc50175cee6c26da0c031a6802d923af8144f4e2ecfec11357be6c6f5a2538ecd071c4fca0cd011138514dd82b2c31a3bc952b8c6c6f60a1cf63182eac0eba878bd480f58799fa9e5908b193aaa4b3a55d5044706eaa12e4e36720893536402a196b39cd07b4c2a14ea92c5d60706d764005e24a5ded64d5c09d55011e9184c663da170dbb0f96b004b07635c844d2b07234746b105896bf379ccc00cb47653a74c334b64374759ef877b6de4e2e140a2df5d9bca9adf0b604326ffa02d3aad6bd9e053df3f9023efc153159bbdd273acfff13769e53ee68dd378c78a4ae15e312fb1e82fb26a0a1a026def2906af2be5ff64ebe979664a99b926198025aff92684b2ac6de40d12e4625139300e095895d3202955d5a516b6181a8e631897eb86302f4288e152aa046842cce684eb9e79ee1ccb2fc3ff445adb46cc43618e4c466ff2ca8486bca3f726afa71a7d18196d4d517981bf37a8d563e0d042ab811b6a6d91433e6246aeaeb5e5952f9ba778ba4ba2a77e44cf803065efb6a20f5db8f23c1ebabfaee14b4d25009ba172278dc3d6f82663f6047faba1bf8d8ebbc83afea9c2e83622018b4a216e5dcd1a4652288c175cdc7a1dfd474278d933cc486582d094cf521bfd463a68b4091fac746e8fc14712f8903a4e01122903f17949ecba52c0a61ec1ead1b45cd14171cfded3819cec095be32801a6a3da8f6913dc4e508a36dfaebea1f8415ec55ebf454f9399bb3df6283e588260291ef0070860fde5b8180a51b126fabb2e402be2ac7fd00fc8abd92da638ccbd1a8bbbdb5e2c3b831e9b211747926d9e8269d2ce94a4d4d70575407fa5691e3b7c68cdcb178191e9d7fd7ee925fe7ccc2ab9560dc661b0bd1e17458d9cd0400c624f0e4459123b29f08c2fa76f1f27b6e01905977957c48ac3ca560cb0e2d09eed6fce7eba0f14485785134c38d9aca0fd2b68b861c41ebefb375633356bdd9d039c5a706de669870f39e75b58d7270fafc2857f57ec7f1ba304f00fcaff0b8ab954fc15a064b25eceaa3a50783c41672765d0b816440f9b546371d1f30c9ef2c5ebac7b73951719b597df78742859a72337b60c6e349c4de108cf82e653b2cf1199f2e15478d5dab24e0a4eeb214b5ebbb3091c3826329af8c8d384af40de8bf07e028fde7890e36b1eaaeb00cd1f2f40bf6b4634ef305344db71f6cd7cef591f9c11be3cfe3c39a80642550a2bf1612389d5f95fde57428ea220dfe2e80b4c1c9ccbf02583a21785e4356724c6508890566693f9d7963d84c064abc52868d14ca89631a7d736d07a3a278857f2f7060847e020a8c8840244913cb31453693f57358274d957c994fae20d75b0399b617d8d74b98372c3cbd6872f9437a78a636377f24ad7ec6cc3444eb0595925f379d3e38246ba8f7aef1593e421efc58f576e82bd0badd9ac4bb326fd1217c161f6e44c093fcaf0ca28915198b8dd6e770992a57b407a13c2f444fd2f63cd92ded9b556bdb557a36ecc6c7f0c6c4c6306c2913e9e56ff925f486ab902a02833cf69d55a0bdaa9836783cc5ce9d210a55053936f2243848da8d97ae381317d079f63435b86921e7b26936e";
    }
}

contract BirthVector4Part0 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"0000000001e3f1a5b8fe894df4100b5cadeb27f7dc6498eaaaf6e500cfc6b27aec7d2b22de4a647c52b4bed78317c776c6bfc4c32425c04cf20ad05be02466bae194af1aea954426c3f4a1623dd933addcbbdee2f2524b37201756f90d57f9415a34496d818299293c8c5d200db0608cfe0e570a617767775630233236d2c66d3dfa9ec4d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c003bc3230af13299724348936e9b919b8982db9e35467a4baf29c309a1a506d39efb1828b8682baaae177becdd1f3d1c7a23405533b54efde6b5bafa63182ee3e260031d722e06bbe65e63f939a67a6580534e2dd94f8404c042a00355c4f62370ea3bcd85c031a335785a7d5e012768ed4aa0bd28b054fc70b173da309b5f85bba2fc9d717b253f6ab598afb497de22b795b8fd0f73c691d7902f189af94fd36149c666cc7efdbd46a0a97ad6e3c2c8648a2f16c381604a497f5b1e0713e3384cbb0eff9cce3889da601ad53ab3d9c192e7c5ba021cee196acc081c1c6c659a1fb2266c81eedb86a15b232769f6964e9e3dc711f87ddacc436537e29e2256c2788b8ba76ac04e5ae25f3c60f3f253c8712f21246b768c8de3256b9bc2f5f1249ae1593a856315543d84b4decc696cfd39d679a2000b7e64fce7cb6de0d82738441ae74a160976c78112ae07877b3ec609e8040a2ea3d1a53ad79732e3c819ac052804c640b2eb880c31c6f4d733ae1f3146510fb2dc412fc6c47f0cadeed1fd1a7af2c8824ef5c56309d5a7028554a980eefb6482d6cf20658dc7d24b2865fbe991fd7f846a5d69cede2eed29902cc4c24a23b29ec5f6e99f752d1d0289853531555d5c20451ea46c64666ed2113c0f3eddb7614d28f2785f7e63f84da1be400c1ea6377f1f4e48ff09b430076a564b6cda99a9997fe3a1603ca2918289231ac3e8fc883523d907d11ae721ce24098908037df8e3d300f3844be338bed715f335f08a43c77097e1716c4e13ec7c9ea816766ab1296cbf776735e1d44ffdf08948c8f07c02067ced387fa314b4c95a337db2c58aea3627c220f753dc7d4cf069a8baa6fdced3b22f06dbb5df155de687ac62b18231785bc35b4f1dd19cc7f93770bf00fa7917526e31583d9818324cfdeb830390ce5563793b83914213c8236e6aa7efa25d4c96f44a9cac2e0b6027029e392544782696adbe04f78d2f86eaf278a057e3aa2e511cb44e5a57f8d3694102cb03a162281b12e6349e767b00c0cb09871581d9d67af4844663bc72ad2c6d7fa5de3e021c6754d859ca7c4dfe52390ae69a37a9d60f8833f2eced6e8710a0b22c447cdd4fca28e760069a70f63702391587ebeee6bb910c4afc216b32605ac2e5f1dca60c4246cfd3ed94f7bb33ec87c14dd2553688e2531806bfb87c3589536e2f9aca62a49d5be5c664d1e8ea39ab7892b16380d6da3fcbb0a5512734978e8f41e624945e8d7463af525e6cc620a2086962e0f909fff38502ba099e1b2342a4d8e59c1f03460877e3a9c250d04bb60305418cf7a497720cbfc3b439037c64f21ee11a6d2ca96fc0dcd693105784afc50fb018eabf47b913b587ddf8664699d46e60005bc40a6e30df3db44f54b581a85bad02884a41fb2ff681c1653171148687ee28410495fb5f6f918a9671c424500ed28e7ad5e70426e7ee387f1d1e27df1462129ea6d4569879f432787a095d67814da97d934dbca449c45e984af635e83bd673464e3fd06f539c79cca84bdbb88b0d004aa04e09d776ca10b53f2674dc039c5af0029c0adb416c8c3a531f0bf9f438a4dce59bc7e0acd25bcc549618b8514aedfc9f281d821924fabb07a8a706802c3b6a0c7f09b1c1089b14ac412b5731450825da6f7712dcdf352a586baebc628c99e9b29948c10515063ee2a18aa141127c9f15674eb86211afe59518b845360b40e700e8489bc3421c6d485db242e3dc99cb903b658d566a1e5acc7b479f47a6285b36b77afd20b47ac0ce563764687018ffe2d18887b8fdf044161de88625ad5a76f3a0e00c463bf9102192ce3efcbdf04de773a096fb5d35f4388531c5436ce5891d7378d3184cdda4c1b0003f38def81faa2908cced30039fde05005904409734a54b2a88f065dbda535ef63084a927f91906ddde5b5261cb3fa42e3fac3994fba11a879e0dcbc98bfb27910f716696098245bc88e0b3098ef0cc35604a6f96cd90daed58800279c2f98712eda274ba1514558e115cb882ea58327b3da159f6265766bbb41edaa75605a4a371322a26bdf82c3e448ad8f59a950bd79154c3af46e9ca1137460307854becfb6260e530484f4109b19200cb3155360d3bf1003640ea0045ebfef8e2f0c9772057c0cd168e6075344871b1145ea2a965cb7d357305a453ea968890692e7e04347e3398872fcbd36077c582992e5903652db88b7505fadcaff73643a916cf1806eebefb44f65d081e89fdd19cba46265b84e43e1558bfd563fbc9ab298bf2fe83bbf11d903eae0009e0ffdf128e613249b6763ed6af47d677c397f66c15c3255743a6be8c1fb2b8caafeafdb70829b5ded31ebb8aa4e7040f767476b603c34b731ac4fbde76c3db663d139a48690d298c935613d1de80538f7038b3b6388135211440e3e15d58c60fb5be6692641c6519eff8897686893cc44546355703c9fdf950e812f6334fa23430da978b641235d1a124396adae256084765d765259036dbc60acdaa23cda68ed0199b2843274de517ec55ab4c3de262803e0ce6276181893b97e47922bd2b0a19da5c5f89a0f489e35886f9b83b9071065a10c1bccd14ed6d7d7c464d5adfaea3e8aa47ad5f9866b676149a459cd11f4e9ec948978b2e3f6ca5078799b2ed0e17c173867e5ebd923b5868a5cdfaf59b3420950bbe9343751719776f407a19226d798117d2d95e1633e877e9ab1f1638a04f6f2509e073e34d9c5817036c5075234d45f91cdd8fc6717cefcd86d8a07bf813ea0f33d39250ce465784c9ecc8f82ef0dce7e8c6c4ea91df7870482eab554acfb01134808d5c13954a8206c578826f33f9eb88d6996f6719747392693178ad49ed6af415e325f4cfd94a0f3ca03ff15874c0bcc36260e199b4a48200aefa304baf16cfd3b2223efe572ed7cd638d2a00e4da19463824ecc607dd36a91e9afd648cea6ea2e2ee53cb416e79c000666999019dfa345ac64473106127e59e73ea7d28accf97019931798a18c6cbdf660b11d710362c49d643a2fb89d3e25651933502413e941c867f1817f3e651b6e8db98287cccf389d92ac5beb09993db53e29dc33b824dfa96af2c3577d4718b0a1549022ff4b5d0c8c7d57ddf30422b85ae641c97cba78fd38dbcc7e2fe807a473a728f48c83da70fae58f93b0adedbbc0a3886371334657d48a0127c9290c8370abdcb099a50051c63feb860d7ed24a03f0bc289338ab0e4dd704e60ef5133d2b22cc3b6433b823d0564efc6b7a7c91f2186dff7e6ce585adc2b945e5c0cfb99d1ca06f64293351a9578f147ef9ee8002c2f00eadd40276f7fa95bdd59008d5382a7ed62bba744bda621f8c4dbd32c8ec7372f46a2d43934cb1fdd711294e6b55c32f8647dfb2af60edf1ead1ccca9b74779ca7c387231a9fcafb86128a1cc037dfb79de339e44b5a4903b49287e2bb84af8785eb0e027a571c294cc20875e42019f4704cb2799134e01ca0ddff7069e31a446ad0e7fd751276e6d5e2b6fd987f9ba7349590196957ecf0022b46b73d4d5c6d8d23461c47aa9a1eb0971076223326ea849c7c1840d5e9630d585fbc242cdc380f9e3e0241550a484635ee63f67b8c916e3181aaf89cf8c7fede87ae1a06ffbbf972228fdc4d1a567bafce9e47a1ce5697e4d78b89680ae72f517ba93a80afdf68d603369b73cedb1ce4df8f7686301eddc116dd0733b2d9ae1d83da3dba55554534319bace3f1174c032d6b3636f5eaddef98945258b111b6d26cf9e2db83bbd40c69a5e99da15315a485dda504d8c464a093b104fd91da5c0ebdd713a53c0c84f43c53cad7ee33425684c746f1c22fe88744131ffaf0adf4f17020bbf37ccc9fd5de995c296fdc3bd2be434c22222976d456de4c93943aeff105666d51dfd29971205027d305895791828f2cf7cfcb4ef7a3eee123ecce0952ab8b9fc61f8b4a61751c7da0db0c3715909f78129256ffa18df4d64e8a46fc42cf96fee0a400193994e14e8bebe5446d2df2ef47abd38029c089213050b7df3b3237553d38824f1cbe3f921e0b2f280d4107ef4b839e38934d9341824215a29a91b5415710993b166bfded3b8df9e27e0a48fe52d38bc63e278651771e99fc2174263628ac1108fc7e5a8606e390953650a5deba284dcb2516f2c16d6dfcd76faac383c66ae35335bb074e2c3ad115110b4792ce615078eb7249c0e3e8df848ed31201a11e9c8d51a58f16e8a6e76b7a7e538e6e5fd8e23f5cbecb6ee1dd1cf00dc6718ae51f504260220b57882a28cb25c1d30c3e5a43a44d877b951dc45db3802d5beb77e16a4f64cb905c467c79f4e592db4c10df56a559b4cacf1ce29a44a2dcc1a96963b36f8b6e2883ecc5ce09c98e5b6dc6caa0c7eda48ff0e49f9e363d4419e524b4365a17618001f0c5e659d199ca4ab19b2c8dfc64b3847b893d1ca12f0f3ae29e26248d4b6bbd12da73dd6695c88848670f22daf112cc9a74200b7613b36ff69d8e4c6793b918cafa59e0a1318d4dcb5b95f1abbb0dca00ef06caf861b4bd0cd363058ed1b748ac79d42ac22eef7299fb5cbd20c95fbabbe3735817d38e50ad618d4d81dda7a6cfa16c2bf1ee3cfd1ec070a17ce18a7f4c1dc54f04e5ac59ed4811e32d42fadf27b10e55503afabc62e4c866a680035ce55a167738dd78844d0faed9678702f40161e3b00fe0c1150b63179bd1a1b98d49de525d2fa69478e95e76023bc33ee9523c428d7cab6ab21703ae8d16c7427d20afcbfa366d211c85f7f0ac59d3fdc64242c914de40eb5e3a3466e221565c5736f5baa9f58472aeb73215a6c6289912e979577029ab8e27dbf7a93b63ff073254105113a9a774d6abe87cdfd519c451de6474e1ca752ce8ab32cd9361a1064c27bc0ff7608785f2eab485f7b529ed9130eab24ad56d70cd896a00634d940c8ee442acc55442df486b7afcf75368314ec3f64342a66f98a23ff211466db42c6855daf60ede8c0aacf7da4687e636a28a4760f671d8351b62279abcdb7984663ecfb66a76c1e7ca649948ecff37de75b0d1242529bc2319f55217bd5795238c67c21b1add4e7d1adab01526752bb243abbd9f02dea787175192b9be5fb7ad7ee003f55c6ba81661f4390c11683e8bb4736555bc9500ed13090b0a6d9b68d218bb42439dd1a74813db00fd52d8424e8931580ceb83a3cd7d21fbf91373efd6eed48191139d2ce51f16507b0f983fde4e647a554e17bc58fdb083c8dd5f7039c830348d68ea65b46b10628d7ee8e1b0afceb90305da1a7c289f282f226ec6cbf4821a51a77f874214e26171f5aad52b92d29d26b3517b42f3480018b9f2e177c8f1fbdb8d577e8e15c709fd09db4466b5a0ed93bec8e4adda905b1791b06ccb38ddd302a5accb41afd6540b215ed2feb4973a3c1f6fed29ea1431a7e21b492a16d876dbb6be4ff2c4fd58cab8bdf879e790d659dfe76377604b4eb2d82ed6f727604859eeb6ef140922e6d25a9997f81c03e7476395cd3baac7934bb9d62daf2f161c7daed5e045ef799ea5e6e502cdcdabb798f4d8d26c0e7064bc82195c5ec306d114e08299847542205feb7e397f0fa9f111412ff31495d62f22f1497c2b0820c681eff22ab9309b67862151f72e5786ca5c812ba57f494e0554db0cae8e7db93840f4ac6aae17050df9b7c382ca619f711da17a8e7865dbd0af2ee92b47467590f346e0cc42d34fb48675b48074428413a9d2fdb70606a379eff78b720e07911063b61b059575a776d29ca1e66da95b8d964cc0c4c05cadb013d6b09e64d3ddd26aa0ae383fc797ac033a4a852274ca772ecfb5846b73dfd4ea658b5fc85d28b01c04aa65bd6239fbb1275752daeb5bfe418b5d3eb70f40bcc4c95d3996523d36dc3b8dd19faf1cdb79c17f8c84fc1546869189916a4476aa06f8c6327bef88b698e8d9c7545f40d3030d26f47c96efb25edbe14cae7d1255d0704382fa5135dc5365227d05b5f49e323e93aa94ff5fb231b5cfc7e929cf29280ac9f80519f38e8c45ac75048c82b478dc24e7306234d0fff65523e83501c4bb18016466d3ec9d3f6f0770ba3985d92ab8dc485f8c54a923d108bbc657b579f87118980af0eb07c173660ac3abf51121a8d0451d26f92d1f5c7327d6b58be982e43086c25f4d635427df4873f31a335b476b27ab2d51b8df419d57b5a40bd70633bac47b22e462d514b1345eae1f832918e45240485782874cc3c7338b50f636ede6956550ae0d06da36598597743f75a2f119b81567e0ba20c5b11be7a92ee16f80285186378291be5cac626fd4ca4dd327187971e82968c2204ca1b8f08aab4cd97ccaf7b2c929f7d7ef9655577e2fa920cc762604f786fd6a531be75f50daa7c31e8471c64434900446606f675b5e0d00e9460eb0b75421e201c761223291becdc7ac06763eeeaf49d5ef44e1165610daec26c87c661b92c11f16f8b707903b504f66664fe352cf20c088934901e2b14fbb24f02c633b045e66e3ffe140d88533e945bb8ca69a99e095980a691bb52556816492423ecb55b93d71a2cb4b9a498a93aa045bef15975b0e0870d0e4b6fcf7005ef320dd3d88d16c2a568e0672c3df91f6d28208e3b2d6bc8109c2139d13995958154517c045e505d7fee9712ed2461272075215ac7ec008184f2aafaf1e3d83c2923f5e2189f5481a3344102ed50e1d541d1f9d4979ed0019f944e8257b52690ba11281e1a975eed0a439187e9bc592c5e97a3e41f026c62e6d6342d73ad9bf803b1f95092d67c17e685dea623acaba1b8db747789736b7180501073a212f5b0d211dcf24719b2474b89b8dbf3bbcecb24dc73383e463b84afa9a1fc885a9a8c96cd322ae7c7c4224f9454d3c03207ef70aadfb2b8b12a4b36c5272504318d9c0fe1c65cd039a8fb903e63c610559a89f0d0293c327012c8d15214a6bc191862a9f2f8df52eab681129c9cfd38120c62fbd8a10657a183ab7a972b32cdbb799433b491d4643274a785e9ad6b7b4f2a30f51b726fc19943b33dc3a2e05dbfbd850d2db4dac65ec87e9027ae9491bca7fe9a84580b9b959f90ee734fb497a167dd8d6ee86a313e4c8f0b477e54df9f43145fe82efe97b92ea43ad4a6972f25d984421d1ffce67cb6da8c8a7f8ba4a12dec8b16f396bbc2efb017feeef42564c0ed098e9fc9fbe0f5cf20484cd23207fcb700612cfc29bc90326723d46a039e33b71056e5374a7a5c1da4f3cf2d94392f1d1aa6918f5cef8cef27b79303b6df30c0a513a9af01c8e9a36525fd1a4a17e8516916853e63f6a40ee905445ae5e1872f7e152fce3f3e718e6344e3453fa9013f0ead5d6201592632a7876ef9e115aad03045494bed8d9f3bfabd1a2ed4a4f995ca64ba8f2f449efe549532cebb15a37b01b6ceca04dc3303d99bf623a7049e4dd9fe3d26588d294c1e18406cf006865ee3bb50887c67f1abc083696fc0cd1c4dc8e4d0e948aa9254d65bc9a9e993e01e179667a09c596b7018b992c9c5f595621cfffcc63eb88eb151974c40e2260023c5a0d3bf9adb12a674862a752f1950c90e5bb07d5805d4f7dcb1e59bed92aa00b21b564654b85369d0f6feb7a3b79586305414ba048c0d82015957f159a4045951652f7a94963673843b6cf2c7211f2a4a0d9a5a806e9092155ad6fadf236996901b65dbf901e13ddb843a76b7d518a1d8a31fa2d8380fc70894a757200d31c04888f084b2f07d0b9ad7433a26b74971561449ec47903a2ead81682da1ab6af725800db43428e10a44c83e818801c647852ee63fbd6f83e0c917c330654064d2fbe618d7c395c0e0a982814fa1dd8f6c903bb2eda7aae904e8283e4e1bd68b8a21f07684082f3109babc1e104927ee3c8fa271c0cce317d5623dff6f8f8d365da5ac267eb383fa7d29790016f300fe4dd093ee19e5914b63033c10ab48ef99a0e9f97cdac456a8b14f1201de01ab2655cfe1c771dd1387c7d824830444b2cb5dd8806c120ecfbc9dba09a8d2efed83c57e06a38b8347993b3c42db847414f3b8d5d563881bba250de5f75e3362ad22b956fbd2c9b0dd3dc62ede5a7d67a3b18cc3046e5bd5d92bbb71c1b307f2e65a0638fa00899d32775354d9e9c44f3b17cf63cb894588aa28b7cb6025ac3e11e08a3296445e331b867bbeb37d235e4e08e4e0265d470803b232e42f39e9cbc9910bc14b17db15de4ddbf84cbfae8dc1638d4da8aecfc921565c6ce53e9e20056c0cbedcaa5ee26ce3dcf0f7f1c968f940f8b65a8b7ebe93ddb6299c90b754d895eedc0a0398050ac3520d930ae89b8ca61eeabe0740c35eb5631ea4e0095b0a1e10e0d9166c916fd2e45c255b7a3637fb22cd7c66da183377ee4d96389248acd93253956db292e8be7cbef4050d833e2d21e8c935144b6ee0d1b5c2381c65b15b85976e0a543bcafc5062f0e7fd4c7775a76ef7f4dffb41e56f196b7af74af99c995a858e58d89bc4f9a32ba406f8439562748c88443fb2a0b3d2ac9f688ffe378c37aa3c9b42b28bb83ee3d1fa3ec1d31c3eac303e176fa2c127c9a99b9cb9eaef21d2cd240c0661b5d10f624b29489c6e16302d9789e5d7c6baba48d9b4053d92a50abba9aca272e0224accad1a39bb6b6c79c03210164212ee466ba28150f8fef56597fc878aff5412dcae450bd57244d86f2b0fbaadd79d75adc29fb7cf2ce2d69f9c9841df412ffe70bfc21811759ffe9506a356b56a1a338384dfa7ddbe3ee77e4326c65f13f27f1cd2d87fc8175f67e137ec23a15aa1cdfdc99f1a78f598fcfc0eb5a13aa0bdae65a4cb3d5cc5bd6dcebc3e74d674851336c51df1c58ca11f0fbe9598c3a39da2ce5d9abbb9a5a75e21e9a93ace585afc35e2475adb47d1507ce19b77ff72c497d7c787adf3a5a50bcea05c807506a9fc49443cfaeb4b97e7b1aef5c3189ec998575eb9cbb4ea7231eae8632c53f3e0e76048c6ae211751fbc3a3d5a375e7fac6c4d535382261fd402608fed4195eca9e6a38aef8871eddf78aea7e657645e2bcc72d170fe6d10ec40e95d56ebe1103298662438cedc8e816f443d5c2b99969dcd53bebc9b3098794cf9fd32c2afa24234c74941f1cd611527e109d5398cd68d61dc6cbbc6f3ae2f7a687e9928ed2e717dcd21307057b00a49e6d3465cbcce9f2b09f40a2970c04c84df5a13ee8d11c5ba9ccd3fbd6c1e899afa417a16599a5051ada31959101322f6b6f01bddc39443dda64cbb388ae06e93eb8e672dc1776128875ed13e980424276cee1c170a9c72eb80c016dec5d0cc68af2c0b4f45166fdcb1286e8af2a58b6b18053f3e8d3da5fa39912e87d13c25bda73d4e3d2447cc8660b473a2225f5bda4c8c226500066a897287e78f249716629c376946e3436fbb414cc3cd61a542aa3045028a6ea4d08a148cb71e7d8a4200a924563cd8ae6f946ed9900d514bb8b31ce69750022f2c8f99f5aced642c4530ecfa32cf2168e0eec79b909d8b164b751c3d88809ec825eb98bf64380a302e6b448919587bc7ac07d9a9c825809e32d9613436fef09f2f6dfce14b494d8117eee106d111f5dad3570552e8c81106877ce6b57cfcca04b9ff29a4c59eda19f459c5ae30c8a597a8f44f8d6281a1f380d7f2d4a6c3b16504845f399b268a98ead1607767702b7a6d0a80d32ef6ab3d3610009889e23a215fc16ba9d77e6c48afe23a4002c5f26276929330b67d9edb65322969caba4900d7dd4d57823703825ac3c7ebc68b0bb764ebb32a5445aa008ec0833bf37b1fc838d934cdd9d0edac43d8a68716ac67d7a2a61cb7f008e9ac07dd1f35869ff50bcf8893651bc022aab350102f600f6f2ddfb296e8a8e7b11a4ce463b2c3f96c35b45a25e2828a4eec21db386b380c85c96c3d01afd1784e774627454ded736e85bb74c8d659749022141778ba9446211b8fb593966ae1ee591733e68a56808a9a9b69614d8b33bf10c6f7fe22028cdeaeaf00bfe6969b4a8753b9b7b1f8c3ee77349842cda04145e6ae26c59e2454ce8b08e821f030190e7f41f1a0426b23dc7b6c5977844092e956ca2855b78e3a9adbe7226f22c629d67a332202e1a461a0a588dbcaaaf6c8eb44ac52082da4a23b56781344f1dc0859ce5b35aeb122d160055c0c937196b3573288277829e1bea1dd43daa7a592817a54fdc4f3dc961393e54ffb7c57a92446d2c0a5e59ece68ae0a653c396117c09c714d7a7c18a40bc190ed0c923353650f792dd9f5163e9d5a366383c7720dc796704985ad5cd72682533e1b27e90d58f3e33addbfc1ec1af8a14b6124789b9e9f1261410f45da78d686c607b93f90339951dec4bd72e09dd595639d075b63606d34ce5ba1aa3617b42229d01a3ed94011c7ce156e526108d72330312470ad25f72e1ea7112fbdd9d9f9b0c3ca8fb86e236dfa11c503d6912beaafad140e4c2ec84dc105d73ae311c4ac5faacc6b4ff81ee31ae59336e5aa65cd7a0764ac9b1010d28e6bdd60fa654d6b9c494ca684f409a9cf7e1b33c715e7e9dcf68cf05b76dec4b29e57f68a758854f2c295cd01128d7e0f8cace9fdee4818e8cbf7aaa7f51f2477a7333efb7ac69acab5e7da6e31989fff9582dfd1836b5e64d2812f6eb6ed76b806e6f0002714a4565ec0552e2def38187344c25d672a5d47b159593ec2afdf7b8f49b3a5b5327dabad7655a323f58a708ee20c81a1d5f75c54f5bcb8851f3f945885c285de5eb984b151f8d3617eceb2c5fe09ee400c9b889b920a24473fa1f5cb562818b9152cfa826efe48dbfe1355d74cc7d329feba1f258c1f281698e3d32f673725a04834ed223ed72bf94ab30c57ca4465cff99cbf97556f7c0ad477b1aa4ea8782aa01c3dc58bae136e41c83b2c80a2835f4b3f36bb6395ac9b9c3f3c738afd8028c1f5a67b929bfaf5b19fc4ee48b64006e41876b1812a240113794c4fcb92cd76db44899b698e7b312a99c6de2ea1e608d61e0143eda014d6899f9436922385303c4c1f130f006795f9d4318979e41cc35d9cfa2328b6e1dde18013483db8b9d0a6ff899ca0e8501ea2827f5bddf8ca8b1757db7ee5e84a7ca85d3aa016b79edd0cdd912592766192d330d5734c22eb57ea5803a2bd11d1c7c39e84bb2b4f9ceea4bb24be5522693bf6a2e9cbd506078013c4175fa0ac961fb1ef6ce584c377f1f0fc05e1af390c7068f466ebddeab8fd1104dde074b47ae2d650da8c526de1f5bf78bc11664e9103dc90e616d4ad594a1858d6e9cc9416a323a1dc3427750185fe023567149beb1b6679c2c73b303195d9b10c4c6517f427f5f16e767af653ed5fcf346fb2131a3bf0cba908b6b4b1f839c61d8b049e5138679c0230647e1334a2aac3d11ce9782443316fd22a7e23da593a6a15a6a8bbf793eb18cee9b1a0135e5819402544d03a9995fa0556ebbfa223e3d463700c8a1ad098dc99ebcb33b6d0a2ae6cf81e9c4702e9d8d2f8dd9999206c75140f621603d9eb2a8c8e7bc617aaf7f68c376220fa2b2bdaf01913af10a9c5899f6ead476aec7b4994678248f1db3e1f5f2f221000894916c26f17bb6964ac4bdb347e657f49adf401590b7bd0a7faec689aa14570c6254571a81af6540f884aa950891d2d235aa53354835adedf1c57bcfd2e30db6a6e3ce0d567f56a0c179430d7dc6c3a99a6607fef78d61ab074fc54db2fbda5fc308209a1427793df10f9ce32b7dc3fbcc94f80ad2529e19c24767a2792713f0056b64a2866cffe3ef6092904433e03fd2f87a783efa8031297fe96c2c5434bae1610416b6f150de0ea71f9cc466393b4c3e327fd0fcb03285456f4a1c06db34034b8650ef306cd5be2850fabc9dc10d66b32f9a9e4d0d646048c8b01ac72c338812c5467303c05375dbc8ede665f5daccddc171ff7f92ad2520ccea864b047958684aca7ec266e48f9c3f7d202fa96ad277d1d637b993c5af655626284ca9c6bf2c59a975720ac416a8a56b138a4fb611fb11ec3bac2f927724eb52060b2f8fdf41a0f5af6e313576d2bc51766e645e8718865b956ed7be66a72e089aa86a7bec4216d6c88e82cb750690b3d178a98ce9f4b4271eafffda9686a41c50dcef1152e4c7e677eb71f851f2bda07f7f05e741a0c427841e82dea62af87c09033fc1a0946ff5e9cd59939db1bdb5d87e416bc0cf586ce8f923820b11f198efbbfcdb592fb79e376c940430382df8ac10f917f3d495411f42045f159d0084fd968e4055c2449e7c7152d60f45114e1e0afa50e29df6f04c5e9c5df4ac9f80dcd6b6668fdf07b43e343accb7a42e73d89006e9a808f9335f2c908daf95b6ac32d2bd3a45db87378d9c33273fa8db1bc8e6a6073f51f56fcff9ad5e88227eae0778437b0cc8565e771d8819683407ec82e83c3e4f30d2c02632dec21e239e9631556822c9554fc7eb3d1094b5e9704b765799cc25a21412717406c413ad1ce565bf56047425a7125451fde7357967dcebd0ee21440fc2f29a695ae8f98c7349dcc5997990df2ddf530059a48422f9ac276294de137c5397690c0f7755d80316d3fa639ac7ead7af3b48aed7f3ea123a765e2ed56d2f6cd7793629916980dabb4a98ce0de77b07de2aac3604f14ad9e005a448fbf8772169d58a6fbb8882b01d2bb34dd41d97cae5a24d3886385d80d4e07f6fc5491e8ae6d624e10d607ff56d76658fac07d987248aab6ad1a8efc8fc53c319d117299a7afc11f86ea8dfa34ef40171e37ea60d24e3b075fbb5ac47f43b6b6bf7255d2335d370b42406f58acce67631c4bf88dc1be13716c50687c7e2c107574b6f2c0e434b1a9202116a776135d2ec8c934a39886762c4b8a7b6c4a9fef44c5ef17743bbbfaa2873b7a6506fdf9eef485424e6ce3b73160b0f7ef63ccf634b78d7c22463daee27e1cc4383f42920f6dbac7c943793ec9ebc263256620b855013e859ced4056dcee9a89c6b235b9d21663122156a2d0daf6a2be4dea9a408df3b46db006432a773a227879422dd2be2a97f1325db1ea3080d6111979d6b6acd1cb059c7890f7b5c4168279946a8b4ddd7786389a939189a2397e690d0d520288fbeef5bd5bf71c3e549998fc1808df250ecf31722c3c6a385cca59a055a41632a929711bbb56422d0c1d7ea8622eba84ad6564c7c24353c95a1b7953f3d1c13475a2b181f2114e02b7e34d8d0e10e7f4e1ed5d7de9c0617325949e9a9153ce6af9805d0a687cf5c82dee7c089062fe00a0d73eb87103deefe72150a92763ce51a258149e12b09d1b58f02bd98dcca4164f9916eee86a5b353601f5ef26fd5fdc28dee6e3773b4146b8f783d58ccf3f36dbfec4c87539e13a4a745726ac36b88c5368d0315458d213a28b4a2c599f5c40c4a6dc75da51ee76594f67eeb1622db149d6e96f0d72ff0613ea03d4d4006a1ac6cf76dfab412398ce7ecb40dcf0e2c2c5f31132144ea1c767757ac9f02132c7ef8522e14261ce1ce7f731a901262755cd78fd68e864ac3c6afbbafc7bb20f752f999e71ad3940592fe4fe0c8e6dfd088ee0a41bb6bf776d9750647ce5233d2d0af36e97050fd218de6f4f9457498b2c1927b35340cd29eac315ec5f91c900c4815617dbcf1e31d9a059b184638670332e733324c0a459fab4f60ff1b150a1255f102262a5d0b8e720930e49fd2cffbcd57d2ac9e1d793310123ef28cb88a4d9adc94304a19919d66ac5b06fc834f766f03fa200779a46ed0027f779862cadef053cc28bcdcf2af4664c86123b50682ccbf909441ab5491caabbdaff7ad78d2aef0b50a92e546931614086ec14e90c73b7f0309cbf4ccaa71f7041cd147dc1d183ee5c411ad65e5aa0fb70eb695be425946285ea885725aaa2b6afd50d549486568c5c2fad60a26f9dc812c121ad9fba1d6177c938eba15276b3a3c1a7c97a294715535040477060e2531a5eb071345ceb093800bdd2df405354952990c93baee17475c3118e0a3ebb0250ba56cfe9b930ad82ef98f4eec3fdcabdca879c9e2c2bbb1603f48ab8620024dc7194ad63ac41c8ce4f3f6f1f81fd21515d38a671f580f546d99caf310218a5923bc9a922aa783dbbfe366085cd5efdca6d855f7bc54af0c3fc8b8b6f0e61663b43b1b6be11c4e3e5b8ed65775145d3a7130e7a5b5f14db0ed7ef218bb9c1f447691fe2d51457d911d37756197aed6be5fefb568bbb8cebbb839f0829a3c22e331963eacf2db00032b4c50ca71b24d1222b7460ce916b871d982859cae5ff51b39c7fd185ff88f664f869c7649f397255a9873f41a62f8ba0c36ab3452e9a751afef1046632f2e0c6011f814a3b9c1c7bae4b351f971ed51f88ebb96d1beb449bd63331c17e3c4bbb14ecb43501abd51c5d6665b441bd1c79221930762cc4c7ffb1e8de8ee18ab9a1ad956704d9aeb079aa9fea83517d863c2409d36d160d05feca0410fc6bc1c387e9ea1f3adf0a280adacb04538864ee4afa1cf41d44f09d569415480bf26759b915bd43ae71cf148a6fefb0c5593d8d6b932b7aeb5ca57e91b8d11f2804b5ca6671b8c431022242dc8031e4f29f30c8caa12183140eef5e54d7e7dbacea5d23db2356ce9fbedace0439d54d6ddbc57f072fc998a01b5a1e8d7548e0c5e10b856033c8e26ff691f2e872f0fda611218ae6de100d4b33db3b8e155adfe5cded0607bc2ca83805b4a1297787c4dcc0ee873778a7594628b4226831743bc626550323509d79154b04e2a2bf9fb2a8feb464e19e3ead9532a34f2be0870e83514a53a6a31bdb0b0f79e9262c8f9c7ee135951b9fabe5d4fc0ef95518c27b20c6be434a61fcfb9ef0ee3855783d2640592aff55836fcf844308a8c0837d459ec9fad1e61bbfa370a1542f0805334edad93be55d41e797de7456720c932595373325803c2a98b2095b3a2824a94d3bee6acfc45e529f034c2eaf5b4982d184999b22f5205177a1d9913db0fb6dfe10592c343b7dae8503116664e92953edbb32bcb19d049aac1c2d899b1c633c87fb3603bdcc1e1fb29e44df1fc0accd33db73ff02a514ae4741cd9fea51a34ebce432f203a83974b4a58c5d4586690146bbc98403f0cbc164873b16853bc95091ce31c564c478b4534acea54bd4dac23a8a4b3b4d298ef5796c20958161ed9d713a784c17e18c78b06a66b2a41b55a6306d5c574393aa79d593edd76bdebb2e9e5df78cd256cc429926d162ad396ca2f69dd4971e5de9568a4306f1a3ac6812f87f338b1c9f3a06ab2b6effcd4ab50023ba18c9a98250470ca1eb270bbc76aab1ce7a80003f96493092585bfb1b5283b1c47d473eb1169772a4bcd7c69b8466b730f52d1f192b6d640a08b60430d743b947df8266aa1f30b175fe190f3cd52c9a287d652c7805f245104911517dcd7d08c2f2bca84c0e854316f6e7eab1d195551c7c242688d72c13997cccc6c2e0ac481960a431c5dcbfff2282be7d100c1edd3c122d422e7f38e913d03c0c55b209c39743f8de45aab3623489054c76c5a575cf6e54d63b1284578eaf8d485f364f9c87e539ddbdbc7bc21b638ec1b596a12b1b4b3d93be82e0e15cb7eeec69de354815500ec38cdd9492e35e638ba00e9aaa7eed4b8041fa31de11ed23a570ea217752a94fbec60053d24ecf660bdb42edab40077ef1c67e4753b223608ac77801237cef92cd90ef134ff847a4ca04d7434aeb910fdf9521a065fdda515222cfccef55f895fd92a487efed688bca34dcb71780c948c53d2ed31418be18bd06dd1a911258041af46476cced9e5a50090a570b23089aff944dc6f72752fef0fb52fcfa888141aa763c508368a6ce9f01299c9d6bd2fa89c15b34b1bd9229c099bf692b4f0b6cf8c4fbc488f25c5c540b00a34e327598e0d566e261c05289031901d5a7aceb07d2988448e9e22a3caabf56be294e2cf0b4c31dba5b1e9bcbc76b65b4f5a79edcbdd27e19fc22246d8ffadd91a52d8decdbaae6aedbec84150bddf6b0764b627fe1367b570e2afa2ec84201d7b9913f40e30fd33fa0555396be9362a59c5756fd65629f5c74829ae9a10f2f0ae6500b78ef0e20082a367a398875534348b537b8f3a7a2d307f1ba04938037528dfee4782678aa2f260a97a4903d48e32fb67ff0c3a03547fff45da4ce35acc687af03ce5ff71b1a460a1f5c79c8b406a50641b9f5fef3525d493d8a3029a42f4887a89f16b0ea6083427ea690558b223ad798cee970a73e02bf923fc96b72f08ac3171139e84277623eba5f8e2f96f4641791c03550d466619efda6f0e69890d7e5b4d8307436e8ecf31b97b704ca3cb044ad0be068a7488b665c45afe6809c2b2a962b2fe5d7a46ca8dd967a190ed71759b493e70c9faef4de88f88242e38b62255a30301a6d759482e8cf3ac065171bb298703b4c8c8ffce8747eb7bec94528713a843fb014db5f8e77c7a695aff49cf92a6e7b20971094bad05db07f65851dcffc62ad80bf4489ba69b8a579620cf520379815e2f338b84989049e50338d1c2efc9e00fa4042db5d8226587bf0caaacb05b665e1809c485b1dc1cc6f820800e4b73cdd275fe9cd92d29e1f5890d5417bdd71734cca5bf22e5abfc63ca9623807460e93e3dea1eff03fb338ffbebfc72d3f045ad59ccf701e356d855da95bd907f06ebbb6e44172476ff7e80a2971e8ddd7abffdde453a1ea078fa72259db2a4a11ceac449a466e53f8c8359269e394245646331bf7109ec2c9e0532c7f0b6240070e1a9a76744223cd0b254162d115e4d458d8322c363a99f84f966fb37d6fd703fd0f8378ed39c4e2c1929edb5117e6653a6f872bd50f6e11de53164368b9178456df622dc51260a9b7219220b9f0fe575efcde724ad0504c2428112ddd1279c8ae533137d075078825c4e1d0c0d0ab396aabdc8bbe8aaf63c72c5b561e7fcf7fd90807573b9a22201072d9b244857e48aada9118bbf94b8a8dac73e1a2938c0e02ee41b8d93ea89df923c704a54e5b713a90e24c4a2928423fc7f076cc769cf01a2a7229049b077b2ad8fa89e8baf3a3f8b5f6894d58f13115b25b088fe977a00f038f1097d2f8eb9c123ad9c938a777842029de4190f2cb6b3b4161f4f8a386cd13703bf33495971d9a5196855d7fd4a2a8aaa0acf8a5481b0e29f3c00611f24217ea66c13660a38c2b486e740f28edb5f373056fa0ab912b35fa440e1900a38b9f10d18bd9493600fdf4cdcfa302e227bac12a93bb2351fc62b642952da231d63a3ef4a0b412bfd07b98e94a48ad649ac4d79f25aa835228220bb4ba27d8435c802dc8530df2d99de912c91215c9d30d0ba502eb383c5014a17f38c6a495d3c30c47c14bcbcfdd1f0d699f29378426ebadb279da7f5d5bb21f1a5a006a3f9395fcb4476950a4dbfd3d0d1d9af9e5f7dc421bce505ec4956e1f00a81fc72ee86ab368533db06e7ef005db03fb02817475c23b39b03fcd673ed1063abce4d7cdea6b41c5703b78af5e3a27bce12c1ea47786efdb88345d73f683cd15e9a6367a845cf8276a06d60e4a73d53ffe3111bee24df68db9aa81d317cbd03828cd6de06993603f661e4642fb5b9691f0a3f62cb2c3532b742346ab8dcc69bc1231f2b615d37ffd07b358f1cb647a7080729d1fb15281a81f3900418f8e6a946d207df426404a9daf9067cee20fa829490dd5365387c9e05c64bde9fce7cad236bbb2fb01dbe34264c53e58e7869d0738cff847d93af58fb865e40fb434619984149d4865e2c0659185d81948fe782e4d181d0a9aa1ee33bb13a0f8b33cbe753ba4332481bb06b508beb58dc3a121d91ed46ae0c22bae92e23db689a1dc4cb706eff8e53b9147a1466f76a7fe9da92787dc7b07a631d0fc7119ca44e9179a254eb9cc43edaa2494abe49c4e58df73d3dce985384185cc4074d4be88fd3a59853653b95792c818e7c847d5acbee658ac5fa07616391875f1675804fddcb5db479476c5147cb8cdce17ae7e1df251807df82c2f449bf728fbaceac6eaafa1d65e956407f50df07d2521382942071fe7bca5a5e1a895c07ef718214957ebce1e13422e904a1f091442b1e16fa184608816a34b28c9c03cbb99143b6de0299b88585dcf34d55b715c60c23645e8de33640ef85a27f996c34257242abe0ddc2c03ec587445c513b5dc2deeb450822ac81762cd84caa05219a118fe980cb2cb60603a20a698131ed4419c306eb6532d91953771494a734c37a448a152d9078aa68d6646ae1dd4b363dc1b0b5ae04e7fea1fd31b6bfc59824d774ef7cd657f5ef7fa461b3dd1736d6ca7296cfbcf0ce373581073852c40ce1dc7e2a49468346c9da1e2ea59986f085a939f24c8abe4ae12ba1558117d14dde0ec3091f602ddbf949efa82295b23e02fa5ee472e330d6172da0796bb24df36650dc99221d12c8220e5299c4c1e59ddd2444b6eab251f83e1e471543e2c2d2066a56b3e58bc5cf6a3bac53dad3dc83712a754f4ef304371ed8783abe4890dc443a9f38801f19192a162bba3f32ce43983f9fbf2a7fcf4c5f3cb6e0466cfb54c4ab153d124daa7a396daba1aaeea475f3ac394e2e5b434e6ba9297e988a1b6d5d59c6a976dc32d78e70b456216afa96fd0e38ccb7901650d61739dc2a23b65535ec91b57ff0c1f1e0717eb919d7b7187b303c3ceaaf74a93610ec513ef0a64b5465db29ad8d60fc19dcb848dbb120fad7154564ac3691f16603fee023f02b091c3a1dbb25ab1d48ea48ac46f7d97456b79c891d13242886e32489c2aa51cec9f70ec87f7a9722fd7a84a42be19917ad5dd77096919ae250683c2d2406d796750d3608c64a8cb7e16d57b80187c32419656b4505edec69fad2a38c437dfd9b418620d9311610403f6bd48bea800c25e02df0b58630b0aee176bc765e10c5ca239a05f0f432a705f9f98130f3216918c1e9197ed7c7c3ed18bdd51d603ee1b3d8e4821d16f892fa9ccf301123c183e767d0d1f09301ca08540cd8dbabc60279364c603c9c333148ec2cb6ecf89cbfc500ce97a3b20b87ac4fe6e11cc01ef0bc0f5ceb655f7d8bdab47dbe0abfd43a5881e202d018663e779afb6f30b9c9a65d9e4bc2d364ca559197940d1043b78eebb71b30cdd7103df75d3b2238d4faa6badc63ee7eacf548b528bb242bc75194145c1d86581e0b9bd0ae3cb35a7d93fdf024dd032aad97aa570ee63886c3e334342e5f6655c0b8361e970380ded866eef385ab8b3fc6b570e5c0f655a790cb1db42d1b09a6019003ee9e17245f2d27cc92197cad1cb394ce618207c3055a4f5feeabfd5b147c18e4d67c997a51f51b48722069aa382cd9bbaec61f53eedf92aef33e5f30085e2320139d68f1af8c5840e1b7a083c12f819d2f0a332758441c5e0e6fc4071403a121181be0273737799f822dfd192b7181903884f45896656e3c13f07fb91162104ecd267c231b326e5790e60fc1adf4b324f5304be30487e65d169b2cbb6eb5151c71542360c0085eb1515cc0049b5fca83bbf5962c02f333a7ce4fbbaa285594715b34b9fdb16548b5346800e49b010d700bbdd53c963f507ee9b4b9a733fc91509e0c218ff00d607e1180ba57cfa126e0df61278e63838adea513940953a370d8349b8927a344c04f920cde8966c4a05c27325826e953d733f9cede371f4700e612ba75da1744e1c4a853566646d41a00d75da88aeb3f96a229ed5aa0314af975eef3b558cc12310cdd4f5d1c193eb407aacc8051f992d75b039c9ff50dc4103521fcfdd172327d1e82b43b08b7db2886f3476601713bc4657cb0db2032922f9738d37ffc5171054b33b6bf67833c93bfb4ee8b4c4449fd9ffefbe13c47f9aa602eb7b1ef40e50b7380ac0dc419b59a0da3c643a715f58dc8b8787af72ed147101f6bb676dbbe1927368712c3c728cb8802ba874b7b8863d2f07eefd9f4a8293a20d73accd1e2e51294875e24e5373da13ec88d09ec669db2f0af24eb6109320a8e1a2ce5b9aa8b252b6d2bd65ff659c79a9e1afe4f52337f69fa9e367da8739793a2a7615f99893cdfef19642614aadd0303236e8ae606f29f6e743c2903b568d3d3734817a53e26923c54940fa013bc981950a0306f6446400c2fd13d6ad050c92fa73175706a487562385a6f8aa151c613dafb7c9020b37d653eac571b9f0cac62187b1f856635073a125dc5503791d909ec42eb52c85289f409e631afd5a54bafe01991985d245b3dd7a337b8e3de5e31939f9ce477319c4919082f0f867ffbcd99569c6468e4c61020f041f97743c55e2dbe3339e4c2342bfe14296892d0fec77eeebb70abffc9453a111fa370b7f6feae5292350bafdea30006c66524419760efe3f97740ead2998af73926aa33064d5f9438bea43c437cefab7f3ef59ac684bea660e08e1ca8372744b84875f8e86f91f99b8c78e0c2b69a9172bcb77ec0484950087f4b9e5df62fd87b384df190124cf66e966f7bd86c422dd6c981836c212ec18d9708414c8c677c1141349a99d758131398e1911696760dde43ee48d3be1d3a6d96f4b8e737ef3f01e25d98f62304d3ffcb43c588d6a8bf032db9cb984c501d0eec8a89b44b01553b610f295847710d31d11dff2b6c256b1857ac3ecc223948990f7924b5e9822d634c65c7f38e7e165f1b7ee3f71b1681098b5af98673298bedb88201ec949f9d6da412da8beac0962cad15fb19db2c9edd391315ac4439ee5eb47023810264f19b6d946e4dbca09d05b9b5fa8a18687d4afb38cadec28feeb23372675a88bba5038aac7255a56caa3be955b104f6e98a3439374d309491d5b07ebb5ee5c1368bfaea27d4bd857711e6438f26562bae8fbf9e1091afbcf82f23b4c3f72965faa230cbe34d1082fc3aebe51c58b7ce6ea2523f30053643b0b1be5b93a1afcb890ae72b214435eaf1f75bc82d7ffb6a6102a166363d04857cc624401282dfa10f9397cf67301d7255a399e46bf061f59bfc587e097f334a23d65243b6ce15b6c6b77e353ba64ab14bf07cc152d6fec7eb00c438f4b48a2042cfbca007279a72ed998f26714c9fdc060ccc604c773877782fa925afd115acee69748330812ad5672c26c77865d49ef1b750050ad82d46bd9332e39c9e4dd6afc703d5aa53f1fd0f24dea80e0a9006c7d2c8bfd1c21c5db5fc4593d154f5f07dfc258978d7f532d80bb5013d002b19eee04c0cd07b9add8e87c481d057cea3ceaec033d981392c0a4ad15077cd46cdd97aca4b8bf1489ec0fee81afe7bf74ed0fe9100465d2edb618826db1f588d06f7cdfa31c81a4f8dc0df7066745434dcd58d10bb08b8137194c2f8179bd2788a462b54f93e8ef93172073e46ead729f075fb835459720c8a7b2628ce8e5a0ac87d6a5fe9cb0474e1d144b4e838f09480aa1cd146bdf3a1104c1425ae1ad620cb7e3dfd89d1078c339dc0dbfa1777f280091f21e30f7975e1313e20428f855ea3a3b8001e68a255c3c45981331a40b519f69701a55d07fbb04839531807ed5d43d97e4823e1e5660f050094607df8730c8f796047b46ed97b8d9841a5517231a66b913b0b5994908f25d21580c1ec995dbdbba0844585fcabeb7ec17b5124906efd7ec381786733a71d6c42daf520825e7e7d7a6dcc08d55424a3279c3c267370d2f12b95c481fb05dfdb8385a9efd9b53b1b789874b6fc77fcd76f59de519322a0b07b296bd36c24a38b572b698d701ab92f3b38625079baa9beae1ee06d0aa90eb110435d51cc32895da0cced7a83bd6f4e24b2cb0afebde4c904dc81a7f447053b68e4776215704390a4b6704b8584e1d14876664a57aeddca86f425cbc05b889a81e6ae3c8ffcf84e4a1dd71b1ad4c70b34c11aa73f7728fe18b420b251caec1a53931de095dbd82ce47292d51bf046bc0b93549e1d3ac50d545a8020596b8876a77fc11a940ccfc4733741d69f7ae4ac16641bdde26ad35ee51926b76f917a848d60e207426b37ebe6591656f19bde4e2686f98f952e4c10bdd58dbdc533a5dd397cb4c06c411e1ac5a8381af209aa4385673c40bcc5685124bc323d2ce72f6a8574cf0c14ffb7599cc9840ecd40f093d8cce51f01e0f809e4de5d0915457f3e3981af8d8c4db4df676521a434c1bc4e9655591e6489458ced757ec13c91214e4c58fbd9251e3b8f8485ebd5688ffd47d33a016938d783e336e6a7660e7eea251af0e8e63d496c42cb7d9c74dbb83f6683b5322f347721548212c6d463415fa86335e16a20c82bd8ba830135a90fa338389d30125ae2776344f0a9c41c191cd61b67e1f72d24ab201806fc4fa1f687dc20b3abc01d3294f1d5713641ca1edddd47beae42b769d7324fa473dfaa210c7c79ce365d41dda8cb8ec95535a1c91e288c6d4f16a83b77ff553213612aa5668ebb1591ef21fa8dcb08f2751701c85eeb1631d9921a9a96cba7df9c9dd498229f77c8885ec4994c187dbe80516b5316ab14ea1be302e73f5c8d3a16de237";
    }
}

contract BirthVector4Part1 {
    fallback(bytes calldata) external returns (bytes memory) {
        return hex"02f66ade5a896611807c5681e42f7c132acec6a89099247ca2927ae1fd8d0f9715da6fb10fe0eff9e9f341bf6914111077937c6e0f5d81f6c315845aee8046222cde698ace24108778265b895299be6f76fc0ea0012914f944e2e710a17c2e4e2bbf005516349c0f44f01321aa5a7739df0b67143ec2a08f8649a8091312a03db1df6b19723902a4852992057bdb28c2ef7200cc5e0838fdb1f9863e74451ecd224145ad124bcca81d498ac251c6405a96abb9ec5ce15f7f657767c43e39689a5c3265f065201a2bac5ba87f7c7fa760a04e9619a2c63639875ddb885756e902860b1da19377d878fae525693a4a679335f3819a8edecad9a1ea08342e8a3148e76f11789eefe365a4eada500eb8ff6093c4d465fa96fa5437af904c2d68c070ea434d7e8bc315a8f30f8de52e8e9c6357e898dd4999c8f90e66bbf2de41670f5a45e5c89c5f828c084a34cb7815aadf458e2e2fe9f1ed432833f34daa512bb6529ade21aee411c75ac21a936011f462794f764a9e2a5cabcc04fe053f88b3ffd1f822279900ed9343405982bc28dfbd84121b72a730aa5e90623820afcf497ddb3cd01b8437d3f79126499150d50e62d60c2d84a9f5de9478237c270a7f346ba451d9136d41d4d9919effab2e6e7699b4d7efd0fdd339d81bb28938dacefb3d30a70f40ec47a859b891a4724448af2a261b963844491ca11dc5fa23fe306fd54236479e96d146f9fe2f4766e27536e2464c2364d57ab8d7f706cd2cadeb461534393825cef96c8a0f9259b618e6bdd272046cee3e1cc3bc94f6520ca8cfe5ceee3980d08b091348aa66baf1d1a4c84ad5b7e8f4a4c9e4a7cc8fcea202f106d89111539eff05506186065759d598cdf65d3b8d5470286715bc01ec98dc4fcbc22f60e7d016ad0c1f3bfece3556fd6d15d97c62e573b17c09a0edff2102613a325b1e83659b9115b66981cdc462e58c31a9fe55158f5fa05eead83de3ba1bfe5e74e45221c51bf5cd836cc974e943671b493441f1b3f34a8f72f6f8fd50642b32a863cb1859567c9973233ffe2504d04177ebc8a9142abcb0517098f2b58b3fd31f658040cd5655d3c75401c1f444b201fc1043669dc72777c8277a180696de9244c800fd6164b0f870a357d9e490a1f3be2f5d61b52545046551ff095c168fdc2ef9f374b21507bb0fcdad919926a7dc85bca6e9e1344316c233e69e7348f7469e06aaacc5333c31d125d0f091033aef07b640dbce5e61a310860224c5099674d41e4944be7f9ee529fa56ad8f7c9d6cf6a1cea7676432f24d402a4d194b67a35040b219ec1f64108eeb2616b3bdcda83e7d347d90bf389a8428e648c0e80fe14a3e12aefe1870b6bbeca8dea4a9b2739e1e68753d9796eaf20408279b0d25cff30505bb5f5c98aae4050b39ad8b9f26970116ed2c34a6fcd2a34463e82e85afc0afbfeb9a29d7903b89aa94c7d27942f518db015805def38b6d7edd4a7d40fb1bd88af446437b1c2ed059ef77115ca50fbe93fe2aa003f16224d1095c4819a1623130e0b88155cd4d10e4bcd39881a24cf307bedaa4b8916fd0ba9c7f118d069dca1309e9917c2249b60e01b1d0ceb674ced6d2a6127ad613349bc4ab022bb02486aa2b4816ee273ffff29b3c35134dba23dd41d85cd3cc50ff40786de0ef0d981114ed455ed45372fa960fbc85a5b665fc036ca8baec05885f6767e7af17ce776dd49307697904f0f25bd241917c44f5606bb403cd3c61a8a201e6bfc9836b060a608228da9c62eecb51114a65b13653d37ab9d3ec78b1a457da7f4b6e061f8e8d32590e55a70dd917ded8b8db6d43d98bdb67a4809d4d98e1f7dd0bc2f0498fd1ff28e38f0ccf02f14b132bdd7829fb86d5697950f1a625cada2a64e51280b3a7cf0ad7061292c4ac9697bf230d42079f06f24dd9e8493c1f71894a788a3e7a513b5f9fc2991878f90beff0a5813a2b3e6ee4b6f7432dbc463b5b4927a42ac4e8e3b8ee1e0088cd99c92bcb9d1e59cc69de5bb866c24d9ac4d69223fe505a435cffd290cb24428fd1c4c73467a2c09e860d67ab1e6cc66c8e5a1f089552a7fc885951c4eda18d68ed8498fef26b288b4035ddf18d95c4a07f2a489a9d201d20d9258b6bfc0475261de12b143dd9f55a4d7f0beaa4f229b311496dbe1a5cc2350b73fb1a89238527a5a9b62b5fef686502e06335a83ae530d7587f7f3673894e13d3f2b7b323ad5938c5fdbbe9922914b9319ca4684799d06d80654bcc58076bb4bb63c40dc3d018f65742c07b98a7aabe9c5a07816dc59c9a801b65c1a31087e29808589529270ad23ea77294fc5a483249162dcc79990601476439d7844b0702e54f726d73cc474309f46811e940ad9d95a8d36e0790ba6f74b20f102b85230a0eeced04d237dab5dae37c0b66f5855707a99849a6120ae966a8d86f3a40578f75f3fd4c0e97220e002893e84212a95280eb39894df05e7858fc84e69b53f5c150572f932c11479db85b1f31509fdca50a5c543d97365d7c0754c1708d64e8293e1e05ea4870e10ef54f53a78e7d4645d75eca637536cc6feb7d88f67583cb016e46e956a7eca35e1629e1968040594f54df5c3b74576f9a72681b2722b3ad01af74413acba331cead9cdc3d95bdd68e597fb58bb4477ee9b065483437b12fe7219eefd3efb7d613bdedb019483c2a6171f38aa918f1820fcd3890e6d3b92cce61e3ec023d2117716cd495943c583498aa152cd64349b471d55202a2791f7245527f239b2f07154785a70bdbcf59ee774c09fc98ebab7c98b7d8c628844d5b0ada0f2e61970742a12e6a8d48226e5e6116b77fe98f5a71f3fe95dbd19ecf65f93ff53c536033bd034ae0a9074a292ec39991cbba58e2f23bf9fb615fec1ccf691c1df3ca284fca1c20c0f47e23cfbeb520f715d36d1ae2598f5d304d016310cf4f6604a7b22f79601a02be2c095a5b3bf0a980eadf4ee44d11b7b643765cd5a5480e38a090c3287f69823372803b441fac3f0243f159b1c70b35821d40fd49cd6b062ba82e1d0b62aad44510075065d5b6bc7076eecbb8768e8d6565a7f67718c87f1f82c345736e59fdb88b6b54e65a8b4ee64487fde6d8b2728cffb9450a018a1fe7d5d7129dd43ad16e41c3e86d45d5031d911eebe02d9bac01819c56652fdee3d649a73a8904194d585fbae15080d1571cd73d8ffcb8b3eb445f83d25b5fe3d02f29f368ce444e75448b0ac9581f3c83546f9209977f802504485df5b7ec97103c736a417cccc3d4a72b79c8a74a52cdf8490951a762b1ebfd41dc37320a7f0275c9bd3acb187f405ed4b07747e83b7eda4ca9e3cec1fe99fbeea40034235ea8789608511230f6fdaa1ddcc7614f9c7bb6ea046ece8bed22aa62379343248ff91504289ce88bf5775c864f25536ffe17992cbcaa949eac562c7a8b900a6f8bd8c23502778cb0b344c32a32c08ec9a68bc6abe6e74b1f74b813440ebc14e5f8a37c43ea4ea1f9f3f3f537f84e85aa723d413c638d2cc10cd70f5430ba01cda563b9b13e3102fec2f052bfed87602d6ca205c1c6f78a05060622d70739830eb92ff019a73e0dd76d9b2df21c2885a232230f26ca4475e855b83c19143da3e53fa9fab9274b3d99135296b7b50ac243f9bbd262b405f59aa6bc6c7ec3b32f5ce3b39409b30f1367eda011b9f49fc4aab041d86cfd493eb58ab3bcb3fce462571484dbb5daa035abd119cb79890d4662d162acf9eeb3cdf903518d1d98363f5e5536bfd5930fbdbbcd5cb032e71d777910b1eb0231b369d1001fa80729142032b34f6ab821d3a9c48f6b42b460275b26f368404863ba619d8b2e6f2033293be007ef45558c20f03e7c00856902cd2a827945620b40dce1c4bf711371b62cb4a35efb22544a9677203b86081ee66410374de411b2ba1fa26d34f82d32a103ec40a5363d56d83596ceb0be8a365a53dcd659cabbc0856caa8b5aaac16af901b0a92a29a04a8ff8368bf500d89c02a33e8f47db571a492638ef452d7ae943fd097e986340eea3ebdb9e000865bfa10c3cbf28295ed0fd7fd2573ff5c0690c21f253d5883abe3fa4c0dcea034b5bad5378e1b8c5928f1c91c341425b7e2a6e2c8522330c66099a719585f7a52ff4bc79c412b062fb9e1f86e68b89d7cca44b887de6c9d2c52a16d7d0fc2e255708461433cc6cafe14441840ae0a4b4724c4385cd4f27a046c28f634b09ee3e2dc964e2c7539c8b2c7919945b650e0c7689be8f3aa6e4ca81779a18026f6325f4837a89a18a386750249d44c0bec80193e929fa0d237fbfb7b71659f6bba2e048a2aa9fcb3794c10354c34400d4a23c2f9c944f706fccc2e5abbd8027dcc7a1350d1ebf779fec7fefbd9e0e261cf5987cd08d36b66b68a9c5be91ecee1433d685131b9c3803d3b43d6ed9a17e1c97177859aa61d437dfdd8e9be3f1838b15f77f0e86a250665b89e55ea2781f6f356e9867be620d11912388d2c6798692767ab512f9d4655abb60a19e1de353afa183be463d7b2347e58b0f0bc43dfaeaf9f5bd26bc33493beac3720eb4b3790254e2da07c72678f479539f050965d4d96b93aa529beb0955749beeaf516adcf766c5cbc12e6f4bb32544c1454f0b1f5638792271f7cdf92650963ae45439e9cabae2ceaa8d256786c09ba5afc65790c20a3d6293a0e6661bca5260d431c67d0e8c2aaee8d48498ed6e858ad0ddace823280951a9d4e470b71c118d8fa103eb6c75e5a4766d71008098ae7f3b3100f8504113c6be5f7ee2666a147c5b3cac2d89d37cc8005e95585d008883be41e05bf208cea7a91715a2e08e4c621e727f4d2f0c1c8e8d67bfab34d798d27f28ec00a4617e59d06c96d1b18b7843e9dff155d7e898564188bb115ed6226917e6b006ea46fe7cf4a4cb0f07a63a4f17139f4bb555112bc56c3928957079e3aafedfe46de16d9ce6a7a5a50a43158320a6ca092f7d3ff893fe6e3893c5763ed255d0c6330761dc1c1f227c310154b22d641e5440520defa7df2bc33675eb2621716ee4fcf845a1604521946d5319a806f8bb4747228f389bf512d8b430c8c4f0e01d0d21b369ee15a678a4d4fec3d8dda3f94b81f6aaf257e8c93d2cb0696449cb40374647d0fc28002cf652034c5a3d993f50d5dc8ff847cb0c8597e4321465941df1889c8d5448f0c077c6b2416eaa9989b40b406fee72bb7ab8a80f611876f99e6a3fc5e5fa9254a8a984525c84015341529f845f3bed0c150d548c65af0ee106ac33ace18fb503eb68a2cdc5be02689cbea0c72974ab9eb6f0e79ca5477bd87cbf8595a308a2a85d0a070e6b654c01ec548065f5de516e0dd7390adaa68fa50363f967a8cdb8e1f0bac958db437e107ddbe7ad8f1c0074e6af286fe4a9345f2b3f9d527d530273dfdccfec7727dec0a3ad0917abb4744e9841867016e4e8384c7728df8449e523d649e25a72e0e87800ce1bd45aad08262ca6e39955e050581b5abc80e99e88d004dce085478aef3f26dd073adfd17cfdfab9e5f199687362f0fb24ff842aa9ceab7675d267375fbd1008bcff4af93a78f869840a7fbce6955b8e443881bdb3b98491f42a8364d0709cd0b747022d1c0d506fbcdc0631a6caad94bc96df481c0966d4588e3391a23e8a45ebc41262d9e010b22279093ad325f590df176b3154286158d5c47fd088ee61a155fd0fb77f9374d8c7b6b843cff67639d12759de9f1bc512516c49978f4b1c56789db0973de663cbdd5747553fc69288fa1b769f2a01369fb36d5db3ef3c5f8e29c898041152c8dae27c10c9c06c52f8afa496aa7ed449a1acc0b97eb76b2f729af478f826b3ce098a9b774d6620f40c21b5710b508d93e7bc16b8e7fffc124621e1d6114ab793c4fbb01f0c3896920fe332fd571d7b2d4f90732f7a1e526893d02ce10abd8f08f31d3b397f14c8c6b8983b406a4fd496a5384dc4616be456f85977b7095c8df4000761a6b601cc902998e07aad3d7c4ee0f42dfee951f494d4f6d87cef8a148d52a9be3f7ab632d80f6335f11ed2a3149f6ce87ef83432e1513f41989ae23f74bdac20f1bf70b9871728df583b6e53fe23482e64fb149347b86eb416004178c66b0c0d21e96d81da5cd1bd8f87a41ee8c50fe30178ae41babf22691ee6716147ee4fb45d9a5ac7552513d2046cdbbafb42a01281576569a3e2a8d7fbd851e6fcd0e4205a95d2a9ad3877e2a89336262ca5793db3b5b105b7877175e30ba064ec710020e0969e446e74b2f2d8291ddb55234e965684fa355d87c91c87c3bf1d6a4c343c9fc10b02383cb89fbeb8966da16b54e78b6fe40311d01c820fea9da32d17ba4d244cb4fc7dc4e3dafb47c32b96bdf3c9e086a88294d34a0a3aa72c44a3d7820f2e17ed4a996708489f2e9aabbdb6fe921b487b500e687d77c8ba3a9f14cbeeb04e6eb9c750181b1709a27fb3a0f2f2d3db26af44f75731cdf8fb0c521dba486a28d940bd102192035a4c0c033e17b1b00663500942da9d4123187dbc50e8feff3cee10ca76650f6363d8a57704d3907630907b2cf3a4e315024e26207effacfd2fec261a41beffd727472768b93cd144e7999617d997475b8bb4326f331bdc69d96d0cea9fbaaa526788cbaec50fe3fd70174c5ad2a948dcfc3dba682f698b01ff81b2d0f6dd95717ee1d08ca508ac171a459abbeeacce8bba03cdbc29ed5a1ded4a2e12c0031bbd8c3aa40bf4b9c371737e80edbc97bd72f65660e860a2750e12b4dd44b8332016ccf8468841fc03568c59b1eb3ca6d50c7e390e46421c163194fca12858e04d8e9aef2e0c975623572c67685e01a6f14292b14e76aa031ca5e9a86cd8d764573a45db3ac70fe5fa325e03337b4a2f721147bef4f5551bb95580e0a48bbae544d9bd8735fd5a9243a9a3700ecd4e0835e940190f73006b8647ecab293d8e6e04fe343c84cc761b109f29030f4deb049c30f092c4dae7b6deb5762ab57d85491a4ba6e56eda8f3636f0155b2df11dedeadcea42fd29dccc57804b96275b72cdc17784e7ad50abee1428ac0518984572266456721c4552d5bb50e6c460611bc37ea72dd4e89146ae9deb7c7650b08cf0ae2e906be5de1bb64739b698c39c9182e4b972fcbcea4b2f4bb9ae69077a10194e305856be5c886c1a2dd5f57eee0b88994e010711d645e4de5624942ef35be4927c21cd9f6beb2480311f7f940e09e3fc458a72db84c3d63e5f3176da809d0239d2c98e599719aacbe344261d8291ad7aef6b9be33d9a292e75b0a8df965976c6de870bf49abdf88f760165f4273a863fc7c30aeb413b7519b3ef162b12d20bd85776ec80f632a052036679ac1eaa2ab85cec6d7c1faac001c240030e1ebf1aaf564d2c2508a93e3b3f381f0127997849a2298ffd803cfbd65f784ae33735f8b5c2165ee05e6ac974e5ca66cf017d4a5296fbb265aec276fd19e60be4ae85e0d04ad4e010db189fcec1fc76f97fefa084ec988a64c63b3391ad72ff7c5549fe71280a4247a2d67715ac958230708bf3c36d072a711531bebb8485650eea3f300c543bd6e98001b09469dec3c6bf93e10a83b9bbf0f8f84e1863b7f8ecd0306a66e25142a5485546dcbae920430b029a00abbee56c44270dd2da16c851ef61e94cb93a3bb61a2a58c9719249732593b811c631e73d051ac6cc59f729286d50541b5ca230e17be57d6fd392c2085547103e0e11ec84acd17aaf293347c557efc771f30cf4f09510ee1819d4be0d0bc8b1c2935637c050c710e39e1055f9f622125de9a5451d4e8e1cf98689481689bc2b14f1a59992587a3f90f9318bfce7df8897df6dc9b59bafdf413716646b7f6ee24b91c60d632d6fc316f7a37b2e2d8a51d043ed3b7495117802e27a59903b22a788bfed23787b9a76745043cc1a2d63f3010f766ea0b54302afc923557674af48046584e8464d73e51d62d6acb3a3e70e8178b737e34088e5889eef8229cca1571a9d2918d4e4042935a600f8e871e6f414638fbdcd28874d86402aa81175dee71815fad6520ddbccca8abb6a38c19bbec1f46403a217847dd8b4d9b9f48c7c6f998184ebccd0de10e9e9ff7992fd36b26cd0fa0634fcb3c9cd44c1d9636d5f2e6e206bb96c664bc37b0ae8a3de822048a4e8685cd7dbc554850a2c3fdfd8b9477bb5cf696792f32503cad974c0d028328cfb769ffd1beaf38b6ad2591506532e0113ddc516543b899529cca71cd5a3d5104819c2110d5080ae9cdef7c987c2a10e02ec8546ab742f1bd5de729267d9d650edb37e66837affc7883105144247fddc1899218029c0bf061088f935b0578c0e6e7fd1a3ec3dcbbeb7a748ce4f6df897d10011ee64c949448a33d91faa59073999373ed9844ceb4cf546d83dc6147ce2d4c731e68220d3764f90c455a48deab4f27b213e01b21e986ee94b3de7b30f7421f015a0c848f071a4b20683e6f674eb732e7595beab97df00303055e31d84ee5c32c3c33927d6ad96d86aca5716a7572938c68035d693396173d3965f8ab6c37498364f02b178e27af7a44bdcc615b36c520df6d04fced22b2e34fe38f816365bd0e67640e6f807e7e1f6eba8ee5e33418404bfdbd2fcab395d5890f75b920a4e8121ba3a3c81149131029adddb5ae9e51a4e9ef11c82d9d4e56df2d271c759791ef774f8eb736aa80b20f0e71092c31ebb2afb0dd18bfd8611a5e180cd47be9817850691b3ee6980d811c50207ef3a7fcafd6bd74eed7b63b6982066f93f5341c197eef0273f8dc674c9d63870610a2099e766cc20b4be2f00c93ad172db359af0d65c8e24d8a6495f3a71b138cac6f06f72fb57ebc0f8a2a24f58a10e70b0c8e847bbc20d3451cee8ff17013408da228e8f7d4538558a53208900037a4a172ddeba5db631c5512636797ce41c397e191db3b729c4c5c4ddff850e002355d80872451f49c053d1fca6d4af5a01f08c26e1c04a60fffdb91c1138670d0cf9385fe8330e34abba9ac82e46f5ba41a76f483cc597ef2d4990e52a9b7c65e7466bd196070e027f62114f1e1996b0b75e121a7ec369170155b9e90cb9c2bf91683c7772804034ad2f221954e0510745d52d171d8257b76b9577dca36702b824d0b933e15e2233abe12c1554893f56617b362852723e4a45fee1aa8e760ea419159ca58b9d04867553efc5fa6077cf4984239b1677b6cdb6c5fc12e50f274517ec2c585b20c0817a15934620dbb66317486e36336cb4dbcfa04a1ba3cdd869b9d8b14ca1b6dadbd131764607fb66ef707daf441b468e76fe2bc365b5ed3c01316d13a87058ea3ce9615a648b8dfd0d363dfb24fc73c18812a355b018043b61c14d42c6189718ec7855c8d912a1475e84b5723036ec3f74398e0641a042aa1e4cc47813ef14841f5f302c761d4afb6093b923c0fc5df86d58f4da91b11f7e6d7764aa5e30c8f5156ce91a551d08b9eba9275fdde8b5546b07d28d367bd118a77f7cc603d42c37f71eca5e552cec798d212020c84de084cdc9194f2841b69809d2febef6115ebb5d934033ddbd90a0dbfbb96dfe32228ed3cb21386fbec6701cc14db6e53df4dbc3bc0e1f3ad9a3b3c4524a89247e4452a8ea797e533e391b9fdf2216a8814ef9d1aaecbfbb396a268e7ccad0734108bffbec85ac500ff5fde5f3d228db3d37c6f9f260e495e4143f9c299553b6b9d6a9d02bc0ceecc14fe550f290cf4712577987c71161280008f6e96145fa3f802c9984112390d8cca87956576048d08e8ac2e7cd47150b2dc570eaf143a30be6c940d44f174fc839ba727bced7ebfff2a3fd4d86d635a5f74d8bd8f289ed077236cbbe8920f12fa516cf718773c9f5bd02b812a2d9bf74f87731d99b899cc7b0de113becb2189fa9a11252f089a9902486a4cb12dbb1b44446ef2c82d1e93d3af9ec4ff321eb319a97f17d338b145716326c91828962e83f7d6acd0dbca942ad918c8ca09b12b7c94da928c1f23a0f9cdb926c79e61ffb92b19b978b3c0dcd224023516920b1feb42c0542dd93c933d2de16f63695dcf6f45688096bbe972353175a7740795e9adae9974497615d7e16dda292f6486f16ad01b801e51b21aedfedf1c21c8f7c166ac294f997e5b37b7c34bd4cedb227ef145716ee231cf105b1f3964bb089d9a40126b1c90d1ad723a7e3277a9109aa442be34e6024a787ab2365194b83c2f97303d8fc31cf1ec439388724dda82e194ae2e4002195066e6bf8bfe0b6517342090bff9e24e6c3e6c906cc2f0be3afda4c6ec311fe8588b79f9eaf99c488bb01a4ec0f94169666a9828ac9f2a8fc9c06ac3c6baf10e36839f46bc72438f2da7b6b5fcd608a7747ddf6f43cee205d039d8d61b5f0fcc6675cbea3efe1773e123fff561e78498cffcaa4b7fe761c2896a3c60520a69dc225af87fa9dad468399b88550872991bbc0a70ee76f9f53664b55a1e4ccd2ac1e16ba4af30da3bde898fb99a4887b6d4213629707a20ccbc295406e72b041e6b7581c3a06da7470b946ab09d37d6db908ff8646db06db898bc9ce5e94e2c56b4eb98f6a1c40d854eab394a8736fd88c53e6eef1911bba1a21d01edec8b63a95c95780fbbe89e2943c0b8d44c7db8df7ef6765b2ed719f079e37451f8979f240d4cd60ce2ee71820035c646114c9375c48615d6949a9fa2d0cf0e174c1017cba2d96623ba1200f337ea658d5db339ad8a249089ef5e20f8c8f4c4db774d269c5fe3d4b24ee49274f7bdd3be7ef5d0c48707f79472709d40c7ebcf1ffd48b65eb41a38daf7c49f9e47d8bb3805217f2229e8e83918181768edb2fc8a3fed00aef3d49da2f24b8fbbd5f892700656d8af2d24f119898edd8b31322c54cae6fcd954da450fcb80c05dc527df4607f8cb7aa25601b7e8efd5c9a268c8157e47c67af46a1ca9ce7deafe36325c888e35db029f5b924ed6ff4c246d69d89040e56d6a811239005c1423385560fe969449eebb556b506c820c569e480b77f1c5405fa2c6507d0466f54be7f21b4aa86c97b05001de4ea42a93776e85be38ae7af49eec53c0d27bee78674c82601f565bbade2c428033b8bfc512bb6bb8fdd6be5bf87fc0e099d43d4dfa747a9f6ac356f76af25effc3c59ea77dec500a030b0e3ad7f54b234ff9155d68ad8435534500fa7d2d86f61542cd0c8f429611203543979e8f6b211589ec19f3c7442ea93394dea30973b301b33382288a88366d07e256d7e96d6cdc881ec44ff23a8f61b18395b114d2fd13de3849b781f9d12982d6fb0ed66c88feb8b1045610f7bb3309f72e6250c91caa004ff48e55bed5ed1144ccf8ac403911b449f8c1d099aa772f6fd7323074c8b38125f702d0251fb165919446d0cb41a0e9f1e14366c360e86bf407ff0462af75f01aad0f693eb86851938ee98a80962226860ae483faf0bb2b9fa4dc759397893f9b79b460dc44442b11c86459b2e3848243a5bd7715183e11d4188adc342f26cd1b9f6a7d78bccfcd4e6a0e8e588cfd7bcee1ee68f95deba8f316ff5a5b922df3103816f563fce7f814681d298a9b3b5918a006ec84a2210bb72c5f3f52616f1260b6abc5e69a8d0bb193dd1bed0a501199084b76391bfd8b3c0757a1c97a20758e01f415d420bd27373516fdbd55a815fb0563bd0c9aa15d0dc96560a78f77a7fc4f66058305fd479e1c8d19c738cecc545b7eb6a55bdec091db39d254c96718ae8289d3194f460e30eb19fee2eb5add5288a8c254556aa4785ef5961bfb3eb008788749c7eadfa8d3d19a1698856189635c8a873e3f5b22a9434c13189bc1bea3cf220f7a2564565b4e65d9890e202fbdf3e591299f8fc88d0d578955ee0ffd72fa5a9d9ef8edeb66c6cb5a9e12336acf59e2e440a313fc20d99781f775d345b971d88c86b0bdcd2d60349a072b469a93a506309eb944ba2da9ddc1b86947a58862dc91087e53748f54315296c5b550681d28fa6b9a51f4a9adaf0c2e0e388a41ac11606b5ee79d14693131fe730a4fedcba63a3df2b8c548295a83d1ab3b77ea1e5c15dd95dda21d423dddbf369f08d2fc43177bad1b0eb5c92e88c5710e2990e8e25be55a7995cbec7930f547c147d1d39151bf0c05f0164128a4a5aaea096e3b06c1708c9c55d56b44db42f0128374a3fc4e0f6136bd7b74842a3c4741b172cfee5cb37235216df8b6ed26413e98cfcdf4521e8862b4452063a2ce44d83c6dfa1f9d1a8fd0178872993ec7ed7fd4984b3cd9782a0090977a0f8415b8de6a6af1b244e2dd8b9d778c381ff68a6b1449da290cdf0b51a4a9b6093ce53d688bbc4d1a9b18ce21589e643ce4bd4d7c81084dd1b725c192dead3233f09e4b394576cb17d60de0337a091cd285fa3e78a87c8abc2833491ca1b251a6fd5ec7dcf38c13c2f99a741efaf2c4280d52311703085433ce47c4083216bf70614fa1186f9fca05d5d67c908eaf0112183c3c5967092627fa9240fccc3e5dbe5cf1ca1b15f22b1f359b200b4a80a53a2e11e4ecf4fbe818a30c3bdba2cccbf0b68de734108fd59fb5b360ad2245d50341c88ff5ab2871d4e64c063467aebfb2a7a0223d69b06ffd09809713db9e8afa74175750c795278719189d0c03f8777bce7f0deb2a3796f27ae554eca967b1ee4ef76761aa2786e50a24be4f3734d0a5771df894b393122fb9beba460148c46babf8ab7edbd9c66c3dbba37ebd0f5ba4811d177c838a27593306cfd4d6f0ae01c661d812d3ad8482edaca93524e678fdc9f7c6deed8fa1f73469874f135145030e9f58fc763b30cc7f2bc72d1d63cac16985cd4264635fee77d898c900c8f322bf24171b426b4645b26b4a776344f7f25eb4be4b7ccca26b89e7f6ac32d2d85b76e23c635c0de7c5e84703729705f1b36494dc073e453253779bceb700c8c5740675e9a11487644ad9033e9ce77c1a64a94afce87a3c718150d39223edd92eca6a2ee3fc2c63f624979bd0c2b7d12721cb4f3dd1f242b94cd865096b9c127ac105f326c9fc1bada5b94b2c7e1b92fd0701596df7f08739c3d7558400705124a951b5304fd660f7de18f6aeb4cded05340f184ed19cd0229ce19e76ed51e526c4ab78232404c2301d2cb42509b8b5a4c325b74740bf4ae414f33dc50e304597466f6bc967bf5b57ed48d773b364252bfd95ccad4bee8b4f33952c285c0a063e80e02840813167da2657cf2680dcbc73d67a57e96a61fe2194ea1afa6b5b14f6c223dab3841e145bd7febb5a091962a51a9bfa090301ebe6a063e455236ae0a4fc729334ffeeba29ece60731437a5479e4df2d5ab620133af44a3d2524cf44656f9c1f5702de60a72ab8db94dbfe9c82dc8eb29c03b26534bdbf29b693a071a1a93671810af91fb008cf69a9a322f88c796d68eb3b438fd5a3069149572c9a38684ff5172cf216b9be3c589cc1e6e30811d71bbe8f912c0a1abd421cdce3e004a8649759fd07bdc19689c551082bed7ff8b6cc2c8f756190b7c398d15262408ed985ae35f897acf24ddd33497f4a175b9343e6f4441e91534ecabdf2ea1300f9ff31e9df071ad188845ca25f798fa0489eddad8261f30b1fc20722f55c31052958744b856cf763dc43f63f608d1d40fd65f65650eb555d7218f4cab9baeee57f0aa65a0c0a6092df86437c3aa602f44cda5cd485ffddcaa860f5eb4f5fcbafc796679085b104ac793a597f472c60312336e0c1e5adb28eb4cb8d9960000d7567abcdeeed7c48ebe64ba4ff426b45291cf902ce939cdd81885405880cdd23a829c452adf17ed7987bb1b591cbc04f697e370a7b38226adde38bd53627fcb92380ef9fd8c921167a70885e7c668c1ef3ea5815f7d012aa462f0956798c185c280baf85722f2923afe79bbfcfbc07c2a7133d405d29ee044964c9a8265bc4088b011f1183aeb822b1281362d3b8b7dd7aea387165bc49b93cad5a6777df8db7069c447fa9c7a526dbfe55bad121adf35c7c73392f395d5268a62966b51ec065e1112dcd122ed8f2c597d2427397efad33f06092938a4177d788a935a48519c70675250742254899a2ba4a2f83998b145aaeca920d6607af1e4f1f322eddd1320eaf424aadc51c775606bcce7a85ff88e62b3a737c996e341c6e928bafdf5bbbea429c2993c693387f061f1f6b69ee69169d9e92f82aa44fb7134617b516cb239677755ea5b3bdf19ed49a79ae54dc27ee6ca3c689bb77bc94652ca0ab6344df890ea6bfcabfc746c638fcb8c0dfd0de020e3aec614951664e28fe3a6c67b7d208e2fc71ead8c0cd3eaf12dda3e94cd429f8714e9eff5ae4d986b4a4068a8b61cfbfe472f40e9530af28a99d707d5850c4484788bc94f8d1c6d781dcbc18316cba34556cde841b3c3a4ebfa4bb351e39d312a4559b9d809c03066fef53cc52dd4d788ca2637fa41560204442ed666d46ab31d9ecf43a14a967d2f72aeba7ff61ab2b0ac95627cd6a043e5d74de866f29a47ac9bc667deafb130f392bc6aa93097638138e215f76a1a69e27eb2b59ec3935a4c6613e1c3d05fbe0cd1df6ad5a633f542254370c9b0bf5009edd444a8066fe913e496946c498dd292f705d9645c183b91760e860b6cf140b2edf438da42afd289f5c3c6a3debb3391d8bc986ff127de84395501fb07019d644c11675ad7de35126428872c30769d7245ab99f8207a779743f5a6d0b8f17beb3ea5b3f8463a4edc25f8395189d067d18f51079370c97b0a85c3e02a170d7625aa3cadff7e841b9f71d0b25afdd18db4b56f2aeb92c7f3137e53f3b7c58fa53896368e422b6c8b49803476114200112d4e8d249efc52afed684ebdfa14001adb0b87a17927d976d61781b94fd367c8f0273bdfbb4880486fa839161b56187795fcf9ed276c1dfff305337d7e742ad445b621483f7189596903016d6fcdd4d531c1735611c09e3d4048df2396e80fdd6940a7f0fa7e1b62c38a38204435f927dd45a9d3766e76231235f114259733272e96d9b1ef13e6f2c863550a9bc76cacd85fe1fef6eef9fe53b9cdd60a367fd72a745740368c09db656d4d3dfeea9d517fc7268a114ba1a458499502a56826e6523848617ba18b186aef77846bb1a0f5cf9141ef97e6987ed7f66fef50c2e1effc612b10b4b6e4979dd2b7655b0443bbad2efeca7131701f125972d9efa862398a00c41273e8ddce86ee7b4db99012c8a31f7db3dba0525cecd32fa9e46269f0b3457fa80513c5e9230f399501ab3c24ca3e57ed27fb8569370ca73aad6d35418f78a4abe61d37a72c174c9e9727d2c26534bc12c350b567905a2cd333c8692ba7e4c08c27a1d9c1de59979104be98dc7199948d509300eb4bb803e954a39e7a427eafef8f5293aef850cc1484bf6b2d1d5ea59e8f77f82a90fdf0494afba372ddb3fd187d8dcf0345bf1dfc966e3c306b25b297346768e523a786a76191f0ed269f4aa45a08b22fa2aca63cfb9a791ef421ecedb97dd8e4fd00a2309865f1ef6ddb3d462b49676bfc7710566afcd1fc797f32eb8db7a6c7f7437e639d2bf7f9a8e6637861396f64df1fc106bb0662a287cbc84e9691562e22d4c430c65ea39f927e70cd76db9d81b2f8b3b564d85705067c0b59509370a25c8728376c37bc48d4d8410507a6c4e50282344511c06777d4f4419697f95aada8c5705b0ea5a8e7d37dec24df8e52279410a4cc8a3b642554393d5cd17595a7ef5b41ed02baafb8be704a3b1e7fc6f9363e152be013946c2ad91729e29607bbd9caa72d32e406b2ae9fed7f5bda4eac6b2ffb4140eb59907886b37357e7f9329c154aa8271a0a44a653e0ab6098ff56b40d2eee2d1776767868421783c1bb64a2678b8e013135f3303f7d0d6d866a1a6fde1c8a6192caeac20fedde2b237ddf54cecbd7d3d3ceb3480b7d26a193f4ca5c79368be977fa9f96d8b02eb0d3a4e4e71fd0da935e49eda55e5ac7933b6d6276c1e164b9b98ce5e425e6887977671765a69d14fa631952f9a0998bfa9baeafdbf01d5abf66cf45253133dda7b19f502794712e6d63a714fa627660b2c625efa9e0c87f02cfee1dc0312b93ccfa1b418a41ee27e6250da4401044cf7af617b6b1bc62dfe241c8d36048709580aed6b296267562653306e20d8ed666f90361e5322e35156a749c353c7dd528503312455226e8b5d7ba68297e08ee94b04d7f9079b25dcf2c4e09d79a68d01a84739b1935711e5f7e781ea9800ea215d1f23b29ff56b9d3b62cb469420f2e0495a7482088549351b95e24da7823e1c50c9c090f39c4e798d833e9000573295ea14fd301812c6a835627b5743e20cf46ab71616e96abc44c14ae692685ed48d448a7012e44dd6fd2b104db0ccf0d682543e9d6c99d5aa2b2f7b6969731634bade0f7dca0b2c056cd8cf9fbead820b6efae7ef90312633ffd8926fecefcc951bc9b61da7b5a17ccc3fd8bd9b450b632fe0e12ba3e60584219c56c1ffae6afa6a27560aa17d63aad8dc8ab1016beda5ecd266790bd0dcc472476a34ce2eeb2ea7c2d1799a1a9e21ac653a142e48d85808433a9be19a2a2041701dac1a18493295d550ec0c2ddc350d8f4b681faeeefe6b12c73735c2c00bd05dede506b488082660f6135d7079eeb9b94ad727896a50135743cc6c802cc473cf3196e186e8bb20f4fff1ca6ad69a510a234c57361e808f725c9b1b1d9e7dfb214ee0d94571b385b88a6d513132e771747a122728d0e4f9163509a41f8e6deafc47fb5267c38b8386ded2f7bd577416de03cdb4245cbc395c035ad544f00f4aeaef76b50db1518f2690d6c017d21af4560455187a5efec3576776f30925475dd4084990e25665f9475fa18b5dd49121b69b2a6d8415418bac7e156ae6b011ac2b41f811142fdd17a12939809605b122b46da123d3b165378d884f3258c93b32658607ae64383c0fb1beb29aa2fc851feb0afcf407c526a28d627daf69dcb3268439fd3766e1c09c4eb22acd459fdf34ab1cf698651c31ab4c4a768816b08b779b8eae9408b6c24d34c96deb048db3bc068ccaf93fa2e0c3fad23230f982d2350c20766b01dfb1a0829b54f85cf8953cd004a2d76d9c0ef0c3df37e5139844df494c72afc8ae8a7a95298ce2278fc83b86e108bfd8af9e167df2b2d8303d7ba21d737ab6317d7d287c0681e51c279a20ac937a950217d9338cb8560431ff7514f82820e89c0d4d41bc6590e32d49787cca75b33ff61bbab2d43ea349f55065573e134ca7766d66ceadcabaac01a53fc873703ce9e786f1ab1583f90611bb2d3ff0734cdf827099d9a0040e59f3fcdeeb8b10f8c0debb541fe01cc0981c60121dc6a491f65c078a879b4a843dfaf70259bc7a28bc5cbd06930a435ba2e9cb8a877414dc3772c227ad8e1fce3d46af047011cdffdfe001b885a5111671ffc969d35bd8184bac2800bb02bb5a3508485ba96fd0c3f1695f40582319f905365f47766b040dacd9040cf1e9d630db31452b868836e0138e253606b3322a82486eb9e497f326689be68df24172c995327c6bc98172d9e318b7c63a4b48c510608f0f754832bff9ef973cbd4d5f14688f6a6d109e58f127522600e281abd28c735e4a6553b840a2251b406fcd22b5c14cf64a8559a395e493e3a0ba6b54ea49f8fdd6088d448f9631d819cb0e5609e67c11a977b210c8049dc133b506b35510bbd2e8a336e6f9810eaaed8a49272cbeb0b8db3b248be1caa50e9b1386c6eb453e45c12ec1963abb8f8c9729a1cb26e1cd6067524ff6f9ae08b1ab6a0fb01acf010a299714b29da690e2f4ab03ced7bc81a0ce0b0d4503bb6703cd028792300678277b80bcad59639f15ce9cee9b8c8b9d96bdc19586184bdb222e1043492b2b951ce18c65eb3d32de1b87b6cf520343917c68800a4ac531079e845858100f9459b2d67dfe7655c57c1318e2b8edbfa8eccf666bde521c95a7cea7de28817853923ab53d0913a3b54c409d8ef65b2490b13b2733e973de56ae71ccb27570e0ecb74043388fcc675fc95a482cb31f8bdba4d4b86237210a0a6765875fecbfede7c4c5955e05b3838c2a7e5b34674bae08d8474f10951aed0e9ab7d3b8fddfedbbf4f0b225438745df9f7904ea08d653cafcd1c75ed952bb0fea0c19a97986a5845ac487b3c4e0a943e57483fc3cb096181258698b074d74149ece89b201822f1f64576d1a3509529e58d5960e3511e402445ce84be64cbb23275bc5ca4bde369d88227b196e239521fed22c632e52e12395a39f204e84b47eb12b879b62e8daf916fa4fcaa8bb9a6ef5e171c2e2a8873ecfde5b685301872d621e45187a255887ef41345159650ca69e45d4acc7c6eb7ae752e6a461cbaaa2ce26078aa84dc94d14518498d0349b0a44d3bcc0e6fefe6166e20b835d03c0f4e2bc71b6de8d61b6561837cb7aca2bf6ae8a10175f18e9ced0e7aa449f770f51923d8d62b29ec45274efc1ad5891777b9720e09666e61d85c198a789161adb14bb16f153f1df4bdaf83b65c049eda0315eb9ac517748497749d8eeb1d5173a8e6b026ce1b9c149ef2596bda81f2f071964ed8de0abc051dc4c96be868692e9ed9ce75cf12e6d18700dd68f246cbaabbb8a8944698429e930da040ce5152774ef90699f02b63e310ef6a06ede17454f4c117b9116bb10b42221e2202b91bfa88470c1c3327d32c1264432887b68b824aedd194bd5c37da966106e8617bcc653ae89e6e42215daac6dd4572560892701c378fc7482c53cc1b3bb377ec713bfcba47552b7f5046c6252490d9e97f9203cec375f53f9040ca453d0443f3d81126d2784156cda1a35fd9ab7341b518153b745e198aa45c183257d401db057ff850020bc03bb1a00d40e8b32427008aacef73313ba55a8f56e2dd357e6f1e0fd1f5ff3a7b5fe7cc031f8d1b542063450935e3670b82579ac755876eb06b09ed96979b5b6a5ad523d1c82cef256c624e78f537f1cb1e0a69f10cce506c9bccd3c8877b6268ee2075cd433150bf2e48ef27aa9bd061f3bbf2aa3ce7ab56ed33a57afda562e6ce5d7d7c1858b2d26f7ea4a7917180692bd7b826634a6625ae545d175455695c5894e02602f1c1435ce15ec1eb7c0bbfd88baac97e6cc8dab018a646c1f211071caa0f6692cf55790e32cce695067029f4ea7880d98c38cd0c0df14b30223000d91da9b04373ef7fa55c38f41200e4eb0cf3be8afc0dc0034f411d39b50164b24b3394f29a7ce1e2d95069f6e9c49bd26ee42aa0244508be66c7b6b1360b08253ec4bbdff1bf2e9ac6dc9c0a4d6a80c053463a13940cf951ed427249321217c3f83b583fd9dd690d563abe824741e9966be6b8b9dfdc9b7c7a68273d97c1c842f9e4787e539ce969a1f476bc484f3232eb04985d6838a9959b62689c56df4f1f7cf855704459ba28aa35c45b5f890c9858f6f51fd8ccdcc490689a788597d0f104aa93377e0ee7f7258945c0fb56b999b290477ed7131c3c7782c65d3b48127a742592f5a96142bfa7ac2bb26c6eac5e71a3d692d1106ce72181022caba2f8a5d7534b520e627f09d64703d901afe9707dfaf6916bcfffe78ab3459799e50c0157a4fa2adab152437bb1dce96efaf9e47ee978e112496452f16eb347c7ae5a8d716df124fedd1e20f6e4308100331215b4870ba658bbe54ff30d29744a901b386d9a6b9bfee28284df23de298c6ea8c1c645299f170f745430b5f12c401e12411f0e65e5e1f8767c7672fb91c65baea9c4b1a870fcbba30af05d4558d22f2a9040ce5d62fe85a6e4047da68e9a4371b75f6b06349ee76165eb23f956ae7b68f97fe4795f1e7a6c87b864e3af99aa830821bba4d6ae41d8af6453d2de3912faa31b8ac63455f1f93530fd895cd2cc8b966faf2769ba0c3c900601d424716eafff1fd7884b65bc4897e1e89176256f2603bf5c5c27a6cdd90a10d520e2fd85b2ae3bac011439a59c54ad415b392de83c8908e439878e3083167a92091d531e5662a58ac70dcfec7517160e23b0b3d3a3b34f01e0e12a0d40c3cf5ac69b7ef0c36427f68007542c231092c8141156a28f9e3dd4d81c509624369f6d3b5dc45c70e8b9a8f41eaaa9447a7d5e3f01534f952f116e3d59fbea4b2482e1deb96fc55f38757b080f20493b477fb2ee88cc0d6f1b0189f5e297b6eeb2ecb5ce4c38ee1fa96c3d5aca53694bbb124df786eb4f28d0431aeedaca8c4253a77b15d29bf323db162fca49bc72d3ecf1fbac6cc4bfb73d3cf0a5ee0a0fae3d1c15b50b236530eefa416452f08834a03ca4b7c3655d0fcbb1845894c452757f987894dd313249bdfda97e8a3037b7ff2fa4cdd5c1987bc89c5b6b8adf178e0cb09adc2fae6315319d7e622a537c3b9fb8eccc983da9b21dd225a12faac5b78c150c73a929554118f636fe096ded70f9b2d485a3ecbe6d6f7cfccf2f2a64f8c805e51c56c3a8598799f87a5280379b73e08ad61bf5fcf4e10d31ccb87bb6876ec7f2c3171e8bba5e557982444ce03fef3dc1c9aee3456d9b9c6770549d1c26176087c27b4c9984e453693cd1620bc10e75df4ac5ed7d41538780a79c1fa192b05a566420b5848c06f3249d8da7e4ed68b062e09c323242445584a8e9c4ebc9b036f1a04568995428273c3935459349b065559207c8892e993a39a317f672a71d43d6fbe4fcdb6c44dd84aa30bd5c380d46a116045418bc2f61f0f1c249a702f50f06bd6afa7d8f0774b8bad5bac7bbe082bf3ef6a7bce6c3fac3d33d31c039c610b43fcffc2de14ab42ac3dff12f82b7e7448c0d51a78fde2ace79bf167c8edb6cf2a43c16ddf184d8cf81ed140706c37683e29315cc9a66623d2afb7cf6032380a30cfcdbb7dea72c1cf0068cb11e8d984b29d5dfaf0152fcff0d5a2796465b0a9355de9f4dcfd5ac84234eb0a8976ab823b72c3f2d19550a322973513a98ea4411ce59bd79994bb47c5ce67f404f851e0d8b9965d11ad81dd40d235ecb226ec2304b2ce3b2f3c662909c2d4887cecc309d655852deda52a3ea83f335e57bc59a4cce89b73d4c181bd2913e094a4736ebe21103f59ace8dee897d63967ce5183f0a7586a1d54aa686c4fdbb9940d890d16ddaddc132c560ed5b861dafa004aa3f03a8d8f619d8eefef0b1260ae4d40423efce95b88aa449269eff16b1905fe1f914d796d00bddcdee7555e2dbdc1bcc49e10c5d9a0a9bc34883e51aae286fc8cf6c580d85a0ba9f1ba5a344fc600bd8cb68c010f604e3ca86cfd6800e0a6142b420b2e132700ec46c02bc4670f23534290fb96f792fe355a2b3ba77c29bda3bd177863d7ac124fb0f3b12aa1e432996a43e542833fa1283a67eed3c1cf3f34e26826bad20f61b57de60383c23c1cc242f4364812d9078d36fa40637c34d07dbf136932e0dbb72bac6e86bf22a438eb562d9b9a142e5ac20003a1e38bedbd691099d78858bbe20350a3e73d158574aab902b9b536b2d380cb225ee930edf890d2760c1c0ca3a0e2d690d20bd0360f15aa5c378eb27f74ee4209c4044feb8ebdfccc626473ac780f72c88cee583545e7a038b315e319ae28eaaf202771c96fc2885146bfdc2a83c65655fc3b9ef5aaaecf45e8cf2ca4c1b79bd01df13f8532695c8c6ed654bc6425d902c20dd957a1a55bac1846c5b716912e9850b2c6f73e13d25c62cf4ae2170b88390a79bc5798b0dc2b397061d5a75f7d585673a127baefbaa5b85a68dc0ec716a166d8b8f8db62752477e838757df429e48f88c5d37b372d70f7d837490da2ccfef0bd8eecac701e2f53504dc6fe914037e6be4b3522ac29b26e5ce770670c4f4fc336259839e998849e1af4bedd20004ce51da44e991029af2e6e55f9549339cf9f14058475b6e3f701e3cda81533c7375351cb69a71950b2867c63655898a952a38a9f462078784be0a6814857083db6f4abfe3cd45074d99235b2780f8ae6b9c64ac5f1131767dc80bceb6fa981d07ae5af689f38cc4326a272cba0962436b425407d6c552875ddeec9789169fc97f3203a9cedd2d85a2e44d2534c3dd849ca225faa30dcd5f867fe4bee8300a8dd70f2672d775661d6cb2bc4308236834da1e89a49001668d06a2f1ea2a4c6dfd56e87b5db7707ef86746c78405c2c071b4ca72268cbad2dfe2dc2e5dfc45da997441da3ea315a8374e0e09738b98363a23533153b39b937d170333740b89d73672b28bfacc6f6961d7aa663b701169c04bd920f956536cc68b44ae7ff213f2bead2dfbd816fdf8c1fb7cd094d2c2ed31ecd922b638f9429f4aaccaf3c8bdf521481fbe7a75cd4326f3b243a78960162b83326ff738a7a01db90aee3926c6a2f36193e5b061cb8a2194d313f49b9017eb5e3d6dde4255eff361708248b1ba25a5b8711d1ada";
    }
}
