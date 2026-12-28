// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PolicyFixture, PolicyEntryPoint} from "./GlauxClassicalPolicyValidator.t.sol";

import {Execution, IUserOpExecution, IModule} from "../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import "../src/lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../src/lib/GlauxDigest.sol";
import {GlauxState} from "../src/lib/GlauxState.sol";
import {Glaux7579Adapter} from "../src/modules/Glaux7579Adapter.sol";
import {
    GlauxClassicalPolicyValidator as Policy,
    IClassicalPolicySentinel as Action,
    PolicyKey
} from "../src/modules/GlauxClassicalPolicyValidator.sol";

contract GlauxClassicalPolicyValidatorWindowsTest is PolicyFixture {
    function test_aggregateAndPairRollIndependently() public {
        _pre(_single(PAYEE, 80, ""));
        _reject(_single(PAYEE, 1, ""), Policy.WindowCapExceeded.selector);
        vm.warp(NOW + 1 hours);
        _pre(_single(SECOND, 20, ""));
        _reject(_single(SECOND, 1, ""), Policy.WindowCapExceeded.selector);
        vm.warp(NOW + 1 days);
        _pre(_single(PAYEE, 80, ""));
        _reject(_single(SECOND, 1, ""), Policy.WindowCapExceeded.selector);
        vm.warp(NOW + 25 hours);
        _pre(_single(SECOND, 20, ""));
    }

    function test_ringFullAndLoweredLimit() public {
        for (uint256 i; i < 8; ++i) {
            _pre(_single(PAYEE, 1, ""));
        }
        _reject(_single(PAYEE, 1, ""), Policy.WindowFull.selector);
        _admin(abi.encodeCall(Policy.setAssetRule, (address(0), address(0), 1)));
        _reject(_single(PAYEE, 1, ""), Policy.WindowCapExceeded.selector);
        vm.warp(NOW + 1 days);
        _pre(_single(PAYEE, 1, ""));
    }

    function _tokenCall(bytes4 sel, uint256 n) private view returns (bytes memory) {
        return _single(address(token), 0, abi.encodeWithSelector(sel, PAYEE, n));
    }

    function test_zeroFirstAndReservationSurvivesExpiry() public {
        bytes memory approve = _tokenCall(0x095ea7b3, 80);
        bytes memory revoke = _tokenCall(0x095ea7b3, 0);
        bytes memory pay = _tokenCall(0xa9059cbb, 1);
        token.setAllowance(1);
        _reject(approve, Policy.ApprovalOutstanding.selector);
        token.setAllowance(0);
        _pre(revoke);
        _pre(approve);
        vm.warp(NOW + 3 days);
        _reject(approve, Policy.ApprovalOutstanding.selector);
        _reject(pay, Policy.WindowCapExceeded.selector);
        _pre(revoke);
        vm.warp(NOW + 4 days - 1);
        _reject(pay, Policy.WindowCapExceeded.selector);
        vm.warp(NOW + 4 days);
        _pre(pay);
    }

    function test_strictTokenEncoding() public {
        bytes memory transfer = abi.encodeWithSelector(bytes4(0xa9059cbb), PAYEE, uint256(1));
        _reject(_single(address(token), 1, transfer), Policy.UnsupportedCall.selector);
        _reject(_single(address(token), 0, bytes.concat(transfer, hex"00")), Policy.UnsupportedCall.selector);
        _reject(_single(PAYEE, 0, transfer), Policy.UnsupportedCall.selector);
        _reject(_tokenCall(0x01020304, 1), Policy.UnsupportedCall.selector);
        transfer[4] = 0x01;
        _reject(_single(address(token), 0, transfer), Policy.UnsupportedCall.selector);
        _reject(_single(address(0), 1, ""), Policy.UnsupportedCall.selector);
        _reject(_single(address(999), 1, ""), Policy.NotAllowed.selector);
    }
}

contract GlauxClassicalPolicyValidatorQueueTest is PolicyFixture {
    function test_claimWindowAndHash() public {
        Execution memory leg = Execution(PAYEE, 500, "");
        bytes memory payload = _queue(1, leg);
        bytes memory second = _queue(2, leg);
        bytes memory late = _queue(3, leg);
        bytes memory wrong = _claim(1, Execution(SECOND, 500, ""));
        assertEq(_valid(wrong, 1), 1);
        _reject(wrong, Policy.UnknownSpend.selector);
        assertEq(_valid(payload, 1), uint256(NOW + 1 hours) << 208 | uint256(NOW + 3 hours) << 160);
        PackedUserOperation memory op = _op(payload, 1);
        op.signature = _signature(keccak256(payload), 1, NOW, NOW + 3599);
        assertEq(_validate(op), 1);
        vm.warp(NOW + 3599);
        _reject(payload, Policy.NotExecutable.selector);
        vm.warp(NOW + 1 hours);
        _pre(payload);
        _reject(payload, Policy.UnknownSpend.selector);
        vm.warp(NOW + 3 hours);
        _pre(second);
        vm.warp(NOW + 3 hours + 1);
        _reject(late, Policy.NotExecutable.selector);
    }

    function test_freezeOnlyLeavesCancel() public {
        bytes memory claim = _queue(1, Execution(PAYEE, 500, ""));
        bytes memory proposal = _proposal(2, bytes32(uint256(1)));
        assertNotEq(_valid(_freeze(), 1), 1);
        assertNotEq(_valid(proposal, 1), 1);
        assertNotEq(_valid(_cancel(1), 1), 1);
        _pre(_freeze());
        _reject(_freeze(), Policy.Frozen.selector);
        _reject(claim, Policy.Frozen.selector);
        _reject(proposal, Policy.Frozen.selector);
        _reject(_single(PAYEE, 1, ""), Policy.Frozen.selector);
        assertEq(_valid(_freeze(), 2), 1);
        assertEq(_valid(claim, 1), 1);
        assertNotEq(_valid(_cancel(1), 2), 1);
        _pre(_cancel(1));
        assertEq(_valid(_cancel(1), 2), 1);
        _admin(abi.encodeCall(Policy.unfreeze, ()));
        _pre(proposal);
        _reject(proposal, Policy.UnsupportedAction.selector);
        _reject(_proposal(3, 0), Policy.UnsupportedAction.selector);
        vm.warp(type(uint48).max);
        _reject(_proposal(3, bytes32(uint256(1))), G.Overflow.selector);
    }

    function test_rejectInvalidLegsAndActions() public {
        bytes memory approval =
            _queue(1, Execution(address(token), 0, abi.encodeWithSelector(bytes4(0x095ea7b3), PAYEE, uint256(1))));
        bytes memory nested = _queue(2, Execution(sentinel, 0, abi.encodeCall(Action.emergencyFreeze, ())));
        bytes memory unknown = _queue(3, Execution(address(123), 500, ""));
        vm.warp(NOW + 1 hours);
        _reject(approval, Policy.UnsupportedCall.selector);
        _reject(nested, Policy.UnsupportedCall.selector);
        _reject(unknown, Policy.NotAllowed.selector);
        _reject(_action(hex"01020304"), Policy.UnsupportedAction.selector);
        bytes memory funded = _single(sentinel, 1, abi.encodeCall(Action.emergencyFreeze, ()));
        _reject(funded, Policy.UnsupportedAction.selector);
        assertEq(_valid(funded, 1), 1);
        assertEq(_valid(_single(PAYEE, 1, ""), 2), 1);
        assertEq(_valid(_proposal(4, bytes32(uint256(1))), 2), 1);
        Execution[] memory list = new Execution[](2);
        list[0] = Execution(PAYEE, 1, "");
        list[1] = Execution(sentinel, 0, "");
        assertEq(_valid(_batch(list), 1), 1);
        _reject(_batch(list), Policy.UnsupportedCall.selector);
    }
}

contract GlauxClassicalPolicyValidatorFeeTest is PolicyFixture {
    function test_skewAndBudget() public {
        PackedUserOperation memory op = _op(_single(PAYEE, 1, ""), 1);
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 1_000_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(uint256(1));
        assertNotEq(_validate(op), 1);
        assertEq(_validate(op), 1);
        uint48 next = NOW + 1 days;
        op.signature = _signature(keccak256(op.callData), 1, next, next + 3601);
        assertEq(_validate(op), 1);
        op.signature = _signature(keccak256(op.callData), 1, next, next + 3600);
        assertNotEq(_validate(op), 1);
        assertEq(_read(_slot(ns, 0) + 5), uint256(FEE) << 48 | next);
        op.paymasterAndData = abi.encodePacked(address(123), uint256(0));
        assertNotEq(_validate(op), 1);
        op.preVerificationGas = type(uint256).max;
        assertEq(_validate(op), 1);
        op.paymasterAndData = new bytes(52);
        assertEq(_validate(op), 1);
    }

    function test_associatedStorage() public {
        bytes memory claim = _queue(7, Execution(PAYEE, 500, ""));
        PackedUserOperation memory op = _op(claim, 1);
        op.gasFees = bytes32(uint256(1));
        op.preVerificationGas = 100;
        vm.record();
        assertNotEq(_validate(op), 1);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(policy));
        uint256 base = _slot(ns, 0);
        uint256 hook = _slot(ns, 2);
        uint256 queue = _slot(keccak256(abi.encode(ns, uint64(1), uint256(7))), 4);
        assertGt(reads.length, 4);
        for (uint256 i; i < reads.length; ++i) {
            uint256 s = uint256(reads[i]);
            assertTrue(s == hook || s == queue || s == queue + 1 || (s >= base && s <= base + 6));
        }
        assertGt(writes.length, 0);
        for (uint256 i; i < writes.length; ++i) {
            assertEq(uint256(writes[i]), base + 5);
        }
        op = _op(_cancel(7), 2);
        op.gasFees = bytes32(uint256(1));
        op.preVerificationGas = 100;
        vm.record();
        assertNotEq(_validate(op), 1);
        (reads, writes) = vm.accesses(address(policy));
        for (uint256 i; i < reads.length; ++i) {
            uint256 s = uint256(reads[i]);
            assertTrue(s == hook || s == queue || (s >= base && s <= base + 6));
        }
        assertGt(writes.length, 0);
        for (uint256 i; i < writes.length; ++i) {
            assertEq(uint256(writes[i]), base + 6);
        }
    }
}

abstract contract PolicyDefenseFixture is PolicyFixture {
    function _proof(bytes4 action, uint256 id, uint40 until) internal view returns (bytes memory) {
        bytes32 hash = keccak256(
            abi.encode(DEFENSE_TYPEHASH, address(policy), block.chainid, account, ns, uint64(1), action, id, until)
        );
        (bytes32 r, bytes32 s) = vm.signCompact(12, GlauxDigest.wrapFor(account, hash));
        return abi.encodePacked(r, s);
    }
}

contract GlauxClassicalPolicyValidatorDefenseTest is PolicyDefenseFixture {
    function test_directFreezeReplayAfterUnfreeze() public {
        uint40 until = uint40(NOW + 1 hours);
        bytes memory key = _key(12).material;
        bytes memory freeze = _proof(Action.emergencyFreeze.selector, 0, until);
        policy.guardianEmergencyFreezeDirect(account, ns, until, key, freeze);
        _admin(abi.encodeCall(Policy.unfreeze, ()));
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianEmergencyFreezeDirect(account, ns, until, key, freeze);
        _pre(_single(PAYEE, 1, ""));
    }

    function test_directCancelReplayAfterRequeue() public {
        uint40 until = uint40(NOW + 1 hours);
        bytes memory key = _key(12).material;
        bytes memory cancel = _proof(Action.cancelLargeSpend.selector, 9, until);
        _queue(9, Execution(PAYEE, 500, ""));
        policy.guardianCancelLargeSpendDirect(account, ns, 9, until, key, cancel);
        _queue(9, Execution(SECOND, 600, ""));
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianCancelLargeSpendDirect(account, ns, 9, until, key, cancel);
        assertNotEq(_valid(_cancel(9), 1), 1);
    }

    function test_directDefenseWhilePausedWithoutFunds() public {
        _pre(_proposal(9, bytes32(uint256(42))));
        _admin(abi.encodeCall(Policy.setPaused, (true)));
        vm.deal(account, 0);
        uint40 until = uint40(NOW + 1);
        bytes memory key = _key(12).material;
        bytes memory freeze = _proof(Action.emergencyFreeze.selector, 0, until);
        bytes memory cancel = _proof(Action.cancelLargeSpend.selector, 9, until);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianCancelLargeSpendDirect(account, ns, 10, until, key, cancel);
        vm.prank(SECOND);
        policy.guardianEmergencyFreezeDirect(account, ns, until, key, freeze);
        vm.prank(PAYEE);
        policy.guardianCancelLargeSpendDirect(account, ns, 9, until, key, cancel);
        assertEq(account.balance, 0);
        _admin(abi.encodeCall(Policy.setPaused, (false)));
        _reject(_single(PAYEE, 1, ""), Policy.Frozen.selector);
        _reject(_cancel(9), Policy.UnknownSpend.selector);
        vm.warp(until + 1);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianEmergencyFreezeDirect(account, ns, until, key, freeze);
    }
}

contract GlauxClassicalPolicyValidatorDefenseContextTest is PolicyDefenseFixture {
    function _expectDefensesUnauthorized() private {
        uint40 until = uint40(NOW + 1 hours);
        bytes memory key = _key(12).material;
        bytes memory freeze = _proof(Action.emergencyFreeze.selector, 0, until);
        bytes memory cancel = _proof(Action.cancelLargeSpend.selector, 9, until);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianEmergencyFreezeDirect(account, ns, until, key, freeze);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.guardianCancelLargeSpendDirect(account, ns, 9, until, key, cancel);
    }

    function test_directDefenseAfterForcedValidatorRemoval() public {
        _queue(9, Execution(PAYEE, 500, ""));
        _lock();
        vm.prank(account);
        Glaux7579Adapter(payable(account)).forceUninstallModule(1, address(policy), "");
        _unlock();
        assertEq(policy.installedValidatorNs(account), ns);
        _expectDefensesUnauthorized();
    }

    function test_directDefenseAfterForcedHookRemoval() public {
        _queue(9, Execution(PAYEE, 500, ""));
        _module(4, false, true);
        assertEq(policy.installedHookNs(account), ns);
        _expectDefensesUnauthorized();
    }

    function test_directDefenseAfterUpgrade() public {
        _queue(9, Execution(PAYEE, 500, ""));
        _state(G.ANCHORED | G.ROTATED | G.UPGRADED);
        _expectDefensesUnauthorized();
    }

    function test_directDefenseStaleNamespace() public {
        _queue(9, Execution(PAYEE, 500, ""));
        setWord(account, G.MODULE_SLOT, GlauxState.packModule(adapter, 2));
        _module(1, true, false);
        _module(4, true, false);
        assertNotEq(policy.installedValidatorNs(account), ns);
        _expectDefensesUnauthorized();
    }

    function test_directDefenseMalformedContext() public {
        _queue(9, Execution(PAYEE, 500, ""));
        bytes memory query = abi.encodeCall(Glaux7579Adapter.validatorContext, (address(policy)));
        vm.mockCall(account, query, abi.encode(ns));
        _expectDefensesUnauthorized();
        vm.mockCall(account, query, abi.encode(ns, uint256(0)));
        _expectDefensesUnauthorized();
        vm.mockCall(account, query, abi.encode(ns, uint256(1) << 64));
        _expectDefensesUnauthorized();
    }
}

contract GlauxClassicalPolicyValidatorInputTest is PolicyFixture {
    function test_signatureBoundsAndDomain() public {
        PackedUserOperation memory op = _op(_single(PAYEE, 1, ""), 1);
        assertEq(policy.validateUserOp(op, 0), 1);
        bytes memory good = op.signature;
        op.signature = "";
        assertEq(_validate(op), 1);
        op.signature = new bytes(13);
        assertEq(_validate(op), 1);
        op.signature = abi.encodePacked(uint8(1), NOW, NOW + 1, vm.addr(11));
        assertEq(_validate(op), 1);
        op.signature = bytes.concat(good, hex"00");
        assertEq(_validate(op), 1);
        op.signature = good;
        op.signature[13] ^= 0x01;
        assertEq(_validate(op), 1);
        op.signature[13] ^= 0x01;
        op.signature[0] = 0x03;
        assertEq(_validate(op), 1);
        op.signature[0] = 0x01;
        op.callData = _single(PAYEE, 2, "");
        assertEq(_validate(op), 1);
    }

    function test_strictExecutionEncoding() public {
        assertEq(_valid(hex"00", 1), 1);
        bytes memory pay = _single(PAYEE, 1, "");
        assertNotEq(_valid(bytes.concat(IUserOpExecution.executeUserOp.selector, pay), 1), 1);
        pay[pay.length - 1] = 0x01;
        assertEq(_valid(pay, 1), 1);
        assertEq(_valid(_single(PAYEE, 0, abi.encodeCall(IModule.onInstall, (""))), 1), 1);
        assertEq(_valid(_batch(new Execution[](0)), 1), 1);
        Execution[] memory list = new Execution[](1);
        list[0] = Execution(PAYEE, 1, hex"1234");
        bytes memory data = _batch(list);
        data[164] = 0x01;
        assertEq(_valid(data, 1), 1);
        data = _batch(list);
        data[196] = 0x01;
        assertEq(_valid(data, 1), 1);
        data = _batch(list);
        data[data.length - 1] = 0x01;
        assertEq(_valid(data, 1), 1);
    }

    function testFuzz_signedMalformedCalldataNeverReverts(bytes memory data) public {
        _valid(data, 1);
    }
}

contract GlauxClassicalPolicyValidatorCurvesTest is PolicyFixture {
    function _rotate(PolicyKey memory key) private {
        _admin(abi.encodeCall(Policy.setOperatingKey, (key)));
    }

    function _digest(PackedUserOperation memory op, uint64 generation) private view returns (bytes32) {
        return _hash(generation, 1, keccak256(op.callData), NOW, NOW + 1);
    }

    function test_typedSecpAndRotation() public {
        PackedUserOperation memory op = _op(_single(PAYEE, 1, ""), 1);
        PolicyKey memory key = PolicyKey(4, abi.encodePacked(vm.addr(11)));
        _rotate(key);
        assertEq(_validate(op), 1);
        (bytes32 r, bytes32 s) = vm.signCompact(11, GlauxDigest.eip712TypedDigestFor(account, _digest(op, 2)));
        op.signature = abi.encodePacked(uint8(1), NOW, NOW + 1, key.material, r, s);
        assertEq(_validate(op), uint256(NOW) << 208 | uint256(NOW + 1) << 160);
        _rotate(key);
        assertEq(_validate(op), 1);
    }

    function webauthn(bytes32 d, bytes calldata ad, bytes calldata fields) external pure returns (bytes32) {
        return GlauxDigest.webauthnMessage(d, ad, fields);
    }

    function test_rawAndWebAuthnP256() public {
        (uint256 x, uint256 y) = vm.publicKeyP256(20);
        bytes memory material = abi.encodePacked(x, y);
        PackedUserOperation memory op = _op(_single(PAYEE, 1, ""), 1);
        bytes memory header = abi.encodePacked(uint8(1), NOW, NOW + 1, material);
        _rotate(PolicyKey(1, material));
        (bytes32 r, bytes32 s) = vm.signP256(20, GlauxDigest.wrapFor(account, _digest(op, 2)));
        op.signature = abi.encodePacked(header, r, s);
        assertEq(_validate(op), uint256(NOW) << 208 | uint256(NOW + 1) << 160);
        _rotate(PolicyKey(2, material));
        assertEq(_validate(op), 1);
        bytes memory ad = new bytes(37);
        ad[32] = 0x05;
        bytes memory fields = bytes('"origin":"https://example.org"');
        (r, s) = vm.signP256(20, this.webauthn(GlauxDigest.wrapFor(account, _digest(op, 3)), ad, fields));
        op.signature = abi.encodePacked(header, uint8(ad.length), ad, uint16(fields.length), fields, r, s);
        assertEq(_validate(op), uint256(NOW) << 208 | uint256(NOW + 1) << 160);
    }
}

contract GlauxClassicalPolicyValidatorEntryPointTest is PolicyFixture {
    PolicyEntryPoint private constant EP = PolicyEntryPoint(G.ENTRYPOINT);

    function setUp() public override {
        super.setUp();
        deployCodeTo("EntryPoint.sol:EntryPoint", G.ENTRYPOINT);
    }

    function _handle(bytes memory data, uint8 role, uint48 start, uint48 end)
        private
        returns (bool ok, bytes memory result)
    {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        PackedUserOperation memory op;
        op.sender = account;
        op.nonce = EP.getNonce(account, uint192(uint160(address(policy))) << 32);
        op.callData = bytes.concat(IUserOpExecution.executeUserOp.selector, data);
        op.accountGasLimits = bytes32((uint256(490_000) << 128) | 1_510_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1) << 128) | 1);
        op.signature = abi.encodePacked(policy, ns, uint64(1), _signature(EP.getUserOpHash(op), role, start, end));
        ops[0] = op;
        vm.prank(SECOND, SECOND);
        return G.ENTRYPOINT.call(abi.encodeCall(PolicyEntryPoint.handleOps, (ops, payable(SECOND))));
    }

    function test_guardianAfterRevertingOperatorExecution() public {
        _pre(_proposal(7, bytes32(uint256(1))));
        bytes memory payload = _single(PAYEE, 81, "");
        (bool ok,) = _handle(payload, 1, NOW, NOW + 1);
        assertTrue(ok);
        assertEq(PAYEE.balance, 0);
        assertEq(_read(_slot(ns, 0) + 5) >> 48, FEE);
        bytes memory reason;
        (ok, reason) = _handle(_single(PAYEE, 1, ""), 1, NOW, NOW + 1);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA24 signature error"));

        // AA24 covers every validator rejection. The same operation passes once only the 24h operating cap is raised.
        uint256 snapshot = vm.snapshotState();
        _admin(abi.encodeCall(Policy.setFeeCaps, (FEE, 2 * FEE, 2 * FEE)));
        (ok,) = _handle(_single(PAYEE, 1, ""), 1, NOW, NOW + 1);
        assertTrue(ok);
        assertEq(PAYEE.balance, 1);
        assertTrue(vm.revertToState(snapshot));

        (ok,) = _handle(_freeze(), 2, NOW, NOW + 1);
        assertTrue(ok);
        _reject(payload, Policy.Frozen.selector);
        (ok,) = _handle(_cancel(7), 2, NOW, NOW + 1);
        assertTrue(ok);
        _reject(_cancel(7), Policy.UnknownSpend.selector);
        assertEq(_read(_slot(ns, 0) + 6) >> 48, 2 * FEE);
    }

    function test_entryPointEnforcesSignedBounds() public {
        bytes memory pay = _single(PAYEE, 1, "");
        (bool ok, bytes memory reason) = _handle(pay, 1, NOW + 1, NOW + 2);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        (ok, reason) = _handle(pay, 1, NOW - 2, NOW - 1);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA22 expired or not due"));
        (ok,) = _handle(pay, 1, NOW, NOW);
        assertTrue(ok);
        assertEq(PAYEE.balance, 1);
    }
}
