// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CoreTestBase} from "./GlauxV060Core.t.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {GlauxChecks} from "../src/GlauxChecks.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {GlauxDigest as D} from "../src/lib/GlauxDigest.sol";
import {GlauxCommit} from "../src/lib/GlauxCommit.sol";
import {GlauxState} from "../src/lib/GlauxState.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import "../src/lib/GlauxConstants.sol" as G;
import "../src/upgrades/GlauxCoreReplacementV2.sol" as U;

abstract contract ReplacementFixture is CoreTestBase {
    string internal constant ART = "GlauxCoreReplacementV2.sol:GlauxCoreReplacementV2";
    uint40 internal constant UNTIL = 4000000000;
    bytes32 internal constant HASH = keccak256("message");
    bytes32 internal constant POLICY = keccak256("policy");
    address internal a;
    address internal core;
    bytes32 internal root;
    bytes32[4] internal ids;
    bytes32[4] internal slots;
    bytes32 internal config;
    uint32 internal epoch = 1;

    function setUp() public virtual override {
        super.setUp();
        core = vm.deployCode(ART, abi.encode(F, C, V));
        ids[0] = GlauxCommit.keyId(bytes32(uint256(1)));
        ids[1] = GlauxCommit.keyId(bytes32(uint256(2)));
        root = GlauxCommit.pqRoot(epoch, ids);
        for (uint8 i; i < 3; ++i) {
            slots[i] = keccak256(key(i));
        }
        config = GlauxCommit.commitC(3, slots, GlauxCommit.commitX(root, 0));
        a = clone(config);
        setWord(a, G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED | 7, config));
        setWord(a, G.PQ_ROOT_SLOT, uint256(root));
        upgrade(core, 1);
    }

    function key(uint8 i) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(3), vm.addr(11 + uint256(i)));
    }

    function wrap(bytes32 h) internal view returns (bytes32) {
        return D.wrapFor(a, h);
    }

    function read(uint256 slot) internal view returns (bytes32) {
        return vm.load(a, bytes32(slot));
    }

    function state() internal view returns (uint256) {
        return uint256(read(G.STATE_SLOT));
    }

    function pq() internal view returns (bytes memory) {
        return abi.encodePacked(epoch, ids);
    }

    function opening() internal view returns (bytes memory) {
        return abi.encodePacked(uint8(3), slots[0], slots[1], slots[2], pq(), bytes32(0));
    }

    function proof(uint8 i, bytes32 digest) internal returns (bytes memory) {
        bytes32 pk = bytes32(uint256(i) + 1);
        bytes memory sig = new bytes(G.SLH_SIG_LEN);
        vm.mockCall(
            V,
            abi.encodeCall(GlauxSlhVerifier.verifyPure, (abi.encodePacked(pk), "", abi.encodePacked(digest), sig)),
            abi.encode(true)
        );
        return abi.encodePacked(i, pk, sig);
    }

    function pair(bytes32 digest) internal returns (bytes memory) {
        return bytes.concat(proof(0, digest), proof(1, digest));
    }

    function upgrade(address target, uint32 n) internal {
        bytes32 policy = state() & (G.UPGRADED | G.MODE_PQ) != 0 ? read(G.INIT_POLICY_SLOT) : bytes32(0);
        bytes32 d = D.upgradeDigestFor(a, target, target.codehash, n, UNTIL, root);
        invoke(a, abi.encodePacked(G.SEL_UPGRADE, hex"00", n, UNTIL, target, target.codehash, pq(), pair(d)));
        moduleRecord(a, target, n, target.codehash, policy);
    }

    function migration(address m) internal returns (bytes memory) {
        return migration(m, m == address(0) ? bytes32(0) : POLICY);
    }

    function migration(address m, bytes32 policy) internal returns (bytes memory) {
        bytes32 h = m == address(0) ? bytes32(0) : m.codehash;
        bytes32 d = wrap(keccak256(abi.encode(G.MIGRA_TYPEHASH, root, m, h, policy)));
        return abi.encodePacked(G.SEL_MIGRA, hex"00", pq(), m, h, policy, pair(d));
    }

    /// @dev The real return guard checks all eight slots. Also catch writes restored before return.
    function guarded(bytes memory wire) internal {
        uint256 beforeState = state();
        bytes4 selector = bytes4(wire);
        vm.record();
        if (selector == G.SEL_EXEC4337) vm.prank(G.ENTRYPOINT);
        invoke(a, wire);
        (, bytes32[] memory writes) = vm.accesses(a);
        for (uint256 i; i < writes.length; ++i) {
            uint256 slot = uint256(writes[i]);
            assertTrue(slot != G.MODULE_SLOT && slot != G.MODULE_HASH_SLOT && slot != G.PUBLISHED_SLOT);
            if (slot == G.INIT_POLICY_SLOT) assertTrue(selector == G.SEL_MIGRA || selector == G.SEL_PQ_MODULE);
        }
        assertEq(state() & G.LOCK, 0);
        assertNotEq(read(G.PQ_ROOT_SLOT), bytes32(0));
        if (beforeState & G.MODE_PQ != 0) {
            assertEq(state() >> 40, beforeState >> 40);
            assertLe(state() - beforeState, 1);
        }
    }

    function one(address target, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"01", target, hex"00", uint32(3000000), uint24(data.length), data);
    }

    function relay(bytes memory sig, bytes4 expected) internal {
        bytes memory input = abi.encodeCall(GlauxAccount.isValidSignature, (HASH, sig));
        vm.expectCall(C, abi.encodeWithSelector(GlauxChecks.relaySignature.selector, input, address(this)));
        assertEq(invoke(a, input), abi.encode(expected));
        (bool ok, bytes memory result) = a.staticcall(input);
        assertTrue(ok);
        assertEq(result, abi.encode(expected));
    }

    function locked(bytes memory sig) external view {
        require(msg.sender == a && state() & G.LOCK != 0);
        assertEq(U.GlauxCoreReplacementV2(payable(a)).isValidSignature(HASH, sig), bytes4(0x1626ba7e));
    }
}

contract GlauxCoreReplacementV2Test is ReplacementFixture {
    function testLayoutAndDirectCalls() public {
        (bool ok, bytes memory ret) = core.staticcall{gas: 30000}(abi.encodeWithSelector(G.SEL_LAYOUT));
        assertTrue(ok);
        assertEq(ret, abi.encode(G.CORE_LAYOUT));
        failed(core, bytes.concat(G.SEL_SPEND), G.BadState.selector);
        failed(core, abi.encodeCall(GlauxAccount.isValidSignature, (HASH, "")), G.BadState.selector);
        PackedUserOperation memory op;
        vm.prank(G.ENTRYPOINT);
        assertEq(U.GlauxCoreReplacementV2(payable(core)).validateUserOp(op, HASH, 1), 1);
        bytes memory init = bytes.concat(vm.getCode(ART), abi.encode(F, C, address(0)));
        address deployed;
        bytes memory reason;
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
            reason := mload(0x40)
            mstore(reason, returndatasize())
            returndatacopy(add(reason, 32), 0, returndatasize())
            mstore(0x40, add(add(reason, 32), and(add(returndatasize(), 31), not(31))))
        }
        assertEq(deployed, address(0));
        assertEq(reason, abi.encodePacked(G.BadState.selector));
    }

    function testDirectPqExtensionReverts() public {
        vm.expectRevert(G.BadState.selector);
        U.GlauxCoreReplacementV2(payable(core)).v2PqExtension();
    }

    /// @dev The registry answers only in its own storage: in an account frame the same slots would be account storage.
    /// It takes no value, and it bounds an operation before reading the root that ends it.
    function testRegistryPortGuards() public {
        failed(a, abi.encodeCall(U.GlauxCoreReplacementV2.v2ExtensionOf, (a, root)), G.BadState.selector);
        failed(core, abi.encodePacked(U.SEL_V2_REVOKE_PQ_EXT), G.BadEncoding.selector);
        vm.deal(address(this), 1);
        (bool ok, bytes memory out) = core.call{value: 1}(abi.encodePacked(U.SEL_V2_ENROLL_PQ_EXT));
        assertFalse(ok);
        assertEq(out, abi.encodePacked(G.BadState.selector));
    }

    function testRuntimeIdentity() public view {
        bytes memory code = core.code;
        assertLt(code.length, 20000);
        for (uint256 pc; pc < code.length; ++pc) {
            uint8 op = uint8(code[pc]);
            if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
            else require(op != 0xf4 && op != 0xf2 && op != 0xff);
        }
    }

    function testUpgradeBeforeMigration() public {
        second(2);
    }

    function testUpgradeAfterMigration() public {
        guarded(migration(MOD));
        second(2);
    }

    function testSkipUpgrade() public {
        guarded(migration(MOD));
        second(3);
    }

    function second(uint32 n) private {
        bytes32 scheme = read(G.PQ_SCHEME_SLOT);
        bytes32 schemeHash = read(G.PQ_SCHEME_HASH_SLOT);
        uint256 beforeState = state();
        address next = vm.deployCode(ART, abi.encode(F, C, V));
        assertNotEq(core, next);
        upgrade(next, n);
        vm.expectCall(core, hex"", 0);
        vm.expectCall(next, abi.encodeWithSelector(G.SEL_LAYOUT), 1);
        assertEq(invoke(a, abi.encodeWithSelector(G.SEL_LAYOUT)), abi.encode(G.CORE_LAYOUT));
        assertEq(a, GlauxCommit.create2Address(config, GlauxCommit.initHash(IMPL)));
        assertEq(state(), beforeState);
        assertEq(read(G.PQ_ROOT_SLOT), root);
        assertEq(read(G.PQ_SCHEME_SLOT), scheme);
        assertEq(read(G.PQ_SCHEME_HASH_SLOT), schemeHash);
    }

    function testPublishBothRecords() public {
        bytes memory data = bytes.concat(G.SEL_PUBLISH, opening());
        uint256 k = (1 << 48) | 1;
        setWord(a, G.PUBLISHED_SLOT, k);
        failed(a, data, G.Duplicate.selector);
        setWord(a, G.PUBLISHED_SLOT, 0);
        guarded(data);
        assertEq(uint256(read(U.V2_PUBLISHED_SLOT)), k);
        failed(a, data, G.Duplicate.selector);
        failed(a, bytes.concat(data, hex"00"), G.BadEncoding.selector);
        failed(a, bytes.concat(G.SEL_PUBLISH, hex"02"), G.BadEncoding.selector);
        failed(a, bytes.concat(G.SEL_INIT), G.BadState.selector);
        failed(a, hex"12345678", G.BadState.selector);
    }
}

abstract contract CurveFixture is ReplacementFixture {
    function sign(uint256 secret, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(secret, d);
        return abi.encodePacked(r, bytes32(uint256(s) | uint256(v - 27) << 255));
    }

    function vote(bytes32 digest, uint8 i) internal view returns (bytes memory) {
        return sign(11 + uint256(i), wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, digest, i, slots[i]))));
    }

    function curve(bytes32 digest, uint8 n, bytes32 salt) internal view returns (bytes memory) {
        bytes memory h = abi.encodePacked(n == 3 ? uint8(4) : uint8(20), key(0), key(1), slots[2]);
        if (n == 4) h = bytes.concat(h, slots[3]);
        return bytes.concat(h, GlauxCommit.commitX(root, salt), vote(digest, 0), vote(digest, 1));
    }

    function sig(bool user) internal view returns (bytes memory) {
        bytes32 h = user
            ? keccak256(abi.encode(G.USEROP_TYPEHASH, HASH, UNTIL))
            : keccak256(abi.encode(G.MESSAGE_TYPEHASH, block.chainid, HASH, UNTIL));
        return abi.encodePacked(UNTIL, curve(wrap(h), 3, 0));
    }

    function execution(bytes memory calls) internal view returns (bytes memory) {
        return abi.encodePacked(G.SEL_EXEC4337, config, uint16(0), calls);
    }

    function prefundOperation() internal returns (PackedUserOperation memory op) {
        op.sender = a;
        op.callData = execution(one(address(0xabba), ""));
        op.signature = sig(true);
        vm.warp(UNTIL + 1);
        vm.deal(a, 2 ether);
    }

    function spend(bytes memory calls, bytes32 callsHash, bytes32 salt) internal view returns (bytes memory) {
        bytes32 d = wrap(keccak256(abi.encode(G.SPEND_TYPEHASH, block.chainid, uint64(7), UNTIL, callsHash)));
        return abi.encodePacked(UNTIL, curve(d, 3, salt), calls);
    }

    function callHash(address target, bytes memory data) internal pure returns (bytes32) {
        return
            keccak256(abi.encode(keccak256(abi.encode(G.CALL_TYPEHASH, target, 0, uint32(3000000), keccak256(data)))));
    }
}

contract GlauxCoreReplacementV2ValidationTest is CurveFixture {
    function validate(PackedUserOperation memory op) private returns (uint256) {
        vm.prank(G.ENTRYPOINT);
        return GlauxAccount(payable(a)).validateUserOp(op, HASH, 0);
    }

    function testPrefundAndValidationData() public {
        PackedUserOperation memory op = prefundOperation();
        uint256 beforeBalance = G.ENTRYPOINT.balance;
        vm.expectCall(core, abi.encodeCall(GlauxAccount.validateUserOp, (op, HASH, 1 ether)), 1);
        vm.prank(G.ENTRYPOINT);
        uint256 data = GlauxAccount(payable(a)).validateUserOp(op, HASH, 1 ether);
        assertEq(data, uint256(UNTIL) << 160);
        assertEq(G.ENTRYPOINT.balance, beforeBalance + 1 ether);
        assertEq(a.balance, 1 ether);
        guarded(op.callData);
    }

    function assertNoPrefund(bytes memory callData) private {
        PackedUserOperation memory op;
        op.sender = a;
        op.callData = callData;
        op.signature = sig(true);
        vm.deal(a, 2 ether);
        uint256 beforeBalance = G.ENTRYPOINT.balance;
        vm.expectCall(core, abi.encodeCall(GlauxAccount.validateUserOp, (op, HASH, 1 ether)), 1);
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxAccount(payable(a)).validateUserOp(op, HASH, 1 ether), 1);
        assertEq(a.balance, 2 ether);
        assertEq(G.ENTRYPOINT.balance, beforeBalance);
    }

    function testNoPrefundInPqMode() public {
        guarded(migration(address(0)));
        assertEq(state() & G.MODE_PQ, G.MODE_PQ);
        assertNoPrefund(execution(hex"00"));
    }

    function testNoPrefundForWrongSelector() public {
        assertNoPrefund(hex"12345678");
    }

    function testNoPrefundForShortCalldata() public {
        assertNoPrefund(hex"123456");
    }

    function testInvalidOperation() public {
        PackedUserOperation memory op;
        op.callData = execution(hex"00");
        op.signature = sig(true);
        assertEq(validate(op), uint256(UNTIL) << 160);
        op.signature = bytes.concat(op.signature, hex"00");
        assertEq(validate(op), 1);
        op.signature = sig(false);
        assertEq(validate(op), 1);
        op.signature = sig(true);
        op.callData = execution(hex"01");
        assertEq(validate(op), 1);
        op.callData = execution(hex"0001");
        assertEq(validate(op), 1);
        op.callData = abi.encodePacked(G.SEL_EXEC4337, config, uint16(1), hex"00");
        assertEq(validate(op), 1);
        vm.prank(G.ENTRYPOINT);
        failed(a, op.callData, G.BadConfig.selector);
        op.callData = abi.encodePacked(G.SEL_EXEC4337, HASH, uint16(0), hex"00");
        assertEq(validate(op), 1);
        vm.prank(G.ENTRYPOINT);
        failed(a, op.callData, G.BadConfig.selector);
        op.callData = hex"12345678";
        assertEq(validate(op), 1);
        guarded(migration(address(0)));
        op.callData = execution(hex"00");
        assertEq(validate(op), 1);
        vm.prank(G.ENTRYPOINT);
        failed(a, op.callData, G.BadState.selector);
    }
}

contract GlauxCoreReplacementV2SpendTest is CurveFixture {
    function testRelayDuringLockedSpend() public {
        bytes memory signature = sig(false);
        relay(signature, 0x1626ba7e);
        bytes memory callback = abi.encodeCall(this.locked, (signature));
        guarded(bytes.concat(G.SEL_SPEND, spend(one(address(this), callback), callHash(address(this), callback), 0)));
        assertEq(uint40(state()), 8);
        vm.warp(UNTIL + 1);
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, signature), bytes4(0xffffffff));
    }

    function testEntryBatchAllowsSelfSpendButStopsOnMigration() public {
        bytes memory spendWire = bytes.concat(G.SEL_SPEND, spend(hex"00", keccak256(""), 0));
        guarded(execution(one(a, spendWire)));
        assertEq(uint40(state()), 8);
        bytes memory calls = bytes.concat(
            one(a, migration(address(0))), abi.encodePacked(address(123), hex"00", uint32(10000), uint24(0))
        );
        calls[0] = 0x02;
        vm.prank(G.ENTRYPOINT);
        failed(a, execution(calls), G.BadState.selector);
        assertEq(state() & G.MODE_PQ, 0);
    }

    function testMalformedSignaturesAndCalls() public {
        bytes memory s = sig(false);
        s[5] = 0xff;
        invalid(s);
        s[5] = 0x04;
        s[6] = 0;
        invalid(s);
        s[6] = 0x02;
        invalid(s);
        s = sig(false);
        s[5] = 0x14;
        invalid(s);
        bytes memory valid = spend(hex"00", keccak256(""), 0);
        failed(a, bytes.concat(G.SEL_SPEND, valid, hex"00"), G.BadEncoding.selector);
        valid[valid.length - 1] = 0x01;
        failed(a, bytes.concat(G.SEL_SPEND, valid), G.BadEncoding.selector);
        valid[valid.length - 1] = 0;
        valid[valid.length - 2] ^= 0x01;
        failed(a, bytes.concat(G.SEL_SPEND, valid), G.BadAuth.selector);
        failed(a, abi.encodePacked(G.SEL_SPEND, UNTIL), G.BadEncoding.selector);
    }

    function invalid(bytes memory s) private {
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, s), bytes4(0xffffffff));
    }
}

contract GlauxCoreReplacementV2UpdateTest is CurveFixture {
    function change(uint8 op, uint16 nonce, bytes32 old, bytes32 salt) private returns (bytes memory) {
        uint8 i = op == G.OP_REPLACE ? 2 : 3;
        bytes memory candidate = key(4);
        bytes32 subject = op == G.OP_REMOVE ? bytes32(0) : keccak256(candidate);
        bytes32 d = wrap(D.configStructHash(nonce, op, i, subject, salt));
        bytes memory blockData = abi.encodePacked(curve(d, op == G.OP_REMOVE ? 4 : 3, old), op, i, root, old, salt);
        slots[i] = subject;
        if (op != G.OP_REMOVE) return bytes.concat(blockData, candidate, sign(15, d));
        return blockData;
    }

    function testConfigAndStagedUpdates() public {
        bytes memory replace = change(G.OP_REPLACE, 1, 0, HASH);
        failed(a, bytes.concat(G.SEL_CONFIG, replace, hex"00"), G.BadEncoding.selector);
        guarded(bytes.concat(G.SEL_CONFIG, replace));
        assertEq(GlauxState.updateNonceOf(state()), 1);
    }

    function testAddRemoveAndSpend() public {
        bytes memory add = change(G.OP_ADD, 1, 0, HASH);
        bytes memory remove = change(G.OP_REMOVE, 2, HASH, POLICY);
        bytes memory data =
            bytes.concat(G.SEL_UPDATE_SPEND, hex"02", add, remove, spend(hex"00", keccak256(""), POLICY));
        guarded(data);
        assertEq(GlauxState.updateNonceOf(state()), 2);
        assertEq(GlauxState.nonceOf(state()), 8);
        assertEq(state() >> 64, uint256(GlauxCommit.commitC(3, slots, GlauxCommit.commitX(root, POLICY))) >> 64);
    }

    function testDisabledUpdates() public {
        bytes memory base = bytes.concat(G.SEL_CONFIG, curve(HASH, 3, 0));
        failed(a, bytes.concat(base, hex"04", new bytes(97)), G.BadConfig.selector);
        failed(a, bytes.concat(base, hex"05", new bytes(97)), G.BadState.selector);
        failed(a, base, G.BadEncoding.selector);
        failed(a, bytes.concat(G.SEL_UPDATE_SPEND, hex"00"), G.BadEncoding.selector);
    }
}
