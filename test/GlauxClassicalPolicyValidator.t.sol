// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {GlauxCold} from "../src/GlauxCold.sol";
import {GlauxEntry} from "../src/GlauxEntry.sol";
import {Execution, IERC7579Account, ModuleInit} from "../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import "../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../src/lib/GlauxState.sol";
import {GlauxCommit} from "../src/lib/GlauxCommit.sol";
import {GlauxDigest} from "../src/lib/GlauxDigest.sol";
import {Glaux7579Adapter} from "../src/modules/Glaux7579Adapter.sol";
import {
    GlauxClassicalPolicyValidator as Policy,
    IClassicalPolicySentinel as Action,
    PolicyKey,
    ValidatorInit,
    HookInit,
    AssetRuleInput
} from "../src/modules/GlauxClassicalPolicyValidator.sol";
import {CoreTestBase} from "./GlauxV060Core.t.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "./lib/GlauxEncoder.sol";

interface PolicyEntryPoint {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function getNonce(address account, uint192 key) external view returns (uint256);
}

contract PolicyTestTarget {
    uint256 private outstanding;

    function setAllowance(uint256 n) external {
        outstanding = n;
    }

    function allowance(address, address) external view returns (uint256) {
        return outstanding;
    }

    function isModuleType(uint256) external pure returns (bool) {
        return true;
    }
    function onInstall(bytes calldata) external payable {}
}

abstract contract PolicyFixture is CoreTestBase {
    uint48 internal constant NOW = 1_800_000_000;
    address internal constant PAYEE = address(0x1001);
    address internal constant SECOND = address(0x1002);
    uint128 internal constant FEE = 2_100_000;
    string internal constant ART = "GlauxClassicalPolicyValidator.sol:GlauxClassicalPolicyValidator";
    bytes32 internal constant OP_TYPEHASH = keccak256(
        "ClassicalPolicyOp(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,uint8 role,bytes32 userOpHash,uint48 validAfter,uint48 validUntil)"
    );
    bytes32 internal constant DEFENSE_TYPEHASH = keccak256(
        "ClassicalPolicyDefense(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,bytes4 action,uint256 id,uint40 validUntil)"
    );
    Policy internal policy;
    address internal account;
    address internal adapter;
    address internal sentinel;
    PolicyTestTarget internal token;
    bytes32 internal ns;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(NOW);
        policy = Policy(vm.deployCode(ART, abi.encode(F)));
        sentinel = policy.SENTINEL();
        adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        token = new PolicyTestTarget();
        _bootstrap(false);
    }

    function _key(uint256 id) internal pure returns (PolicyKey memory) {
        return PolicyKey(3, abi.encodePacked(vm.addr(id)));
    }

    function _init(uint256 tag) internal view returns (bytes memory) {
        if (tag == 1) return bytes.concat(hex"01", abi.encode(ValidatorInit(_key(11), _key(12), FEE, FEE, 2 * FEE)));
        AssetRuleInput[] memory rules = new AssetRuleInput[](5);
        rules[0] = AssetRuleInput(address(0), address(0), 100);
        rules[1] = AssetRuleInput(address(0), PAYEE, 80);
        rules[2] = AssetRuleInput(address(0), SECOND, 80);
        rules[3] = AssetRuleInput(address(token), address(0), 100);
        rules[4] = AssetRuleInput(address(token), PAYEE, 80);
        return bytes.concat(hex"04", abi.encode(HookInit(1 hours, 2 hours, rules)));
    }

    // Seed a pinned, non-upgraded clone. All installation callbacks go through the real adapter.
    function _bootstrap(bool reverse) internal {
        account = clone(bytes32(uint256(reverse ? 2 : 1)));
        vm.deal(account, 10 ether);
        setWord(account, G.STATE_SLOT, G.ANCHORED | G.ROTATED);
        setWord(account, G.MODULE_SLOT, GlauxState.packModule(adapter, 1));
        vm.store(account, bytes32(G.MODULE_HASH_SLOT), adapter.codehash);
        ModuleInit[] memory list = new ModuleInit[](2);
        list[reverse ? 1 : 0] = ModuleInit(1, address(policy), address(policy).codehash, _init(1));
        list[reverse ? 0 : 1] = ModuleInit(4, address(policy), address(policy).codehash, _init(4));
        bytes32 commitment = keccak256(abi.encode("glaux.7579.bootstrap.v1", bytes32(0), keccak256(abi.encode(list))));
        vm.store(account, bytes32(G.INIT_POLICY_SLOT), commitment);
        Glaux7579Adapter(payable(account)).bootstrapModules(0, list);
        ns = policy.installedValidatorNs(account);
        assertEq(ns, policy.installedHookNs(account));
        assertNotEq(ns, bytes32(0));
    }

    function _state(uint256 st) internal {
        setWord(account, G.STATE_SLOT, st);
    }

    function _lock() internal {
        _state(G.ANCHORED | G.ROTATED | G.LOCK);
    }

    function _unlock() internal {
        _state(G.ANCHORED | G.ROTATED);
    }

    function _admin(bytes memory payload) internal {
        _lock();
        vm.prank(account);
        invoke(address(policy), payload);
        _unlock();
    }

    function _module(uint256 tag, bool install, bool force) internal {
        _lock();
        bytes memory data = install ? _init(tag) : abi.encodePacked(uint8(tag));
        vm.prank(account);
        if (install) IERC7579Account(account).installModule(tag, address(policy), data);
        else if (force) Glaux7579Adapter(payable(account)).forceUninstallModule(tag, address(policy), data);
        else IERC7579Account(account).uninstallModule(tag, address(policy), data);
        _unlock();
    }

    function _single(address target, uint256 amount, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7579Account.execute, (bytes32(0), abi.encodePacked(target, amount, data)));
    }

    function _batch(Execution[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7579Account.execute, (bytes32(uint256(1) << 248), abi.encode(calls)));
    }

    function _action(bytes memory data) internal view returns (bytes memory) {
        return _single(sentinel, 0, data);
    }

    function _freeze() internal view returns (bytes memory) {
        return _action(abi.encodeCall(Action.emergencyFreeze, ()));
    }

    function _cancel(uint256 id) internal view returns (bytes memory) {
        return _action(abi.encodeCall(Action.cancelLargeSpend, (id)));
    }

    function _proposal(uint256 id, bytes32 hash) internal view returns (bytes memory) {
        return _action(abi.encodeCall(Action.proposeLargeSpend, (id, hash)));
    }

    function _claim(uint256 id, Execution memory leg) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(sentinel, 0, abi.encodeCall(Action.claimLargeSpend, (id)));
        calls[1] = leg;
        return _batch(calls);
    }

    function _pre(bytes memory data) internal returns (bytes memory) {
        vm.prank(account);
        return policy.preCheck(G.ENTRYPOINT, 0, data);
    }

    function _reject(bytes memory data, bytes4 reason) internal {
        vm.expectRevert(reason);
        _pre(data);
    }

    function _queue(uint256 id, Execution memory leg) internal returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = leg;
        _pre(_proposal(id, keccak256(abi.encode(calls))));
        return _claim(id, leg);
    }

    function _slot(bytes32 outer, uint256 index) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(account, keccak256(abi.encode(outer, index)))));
    }

    function _read(uint256 slot) internal view returns (uint256) {
        return uint256(vm.load(address(policy), bytes32(slot)));
    }

    function _hash(uint64 gen, uint8 role, bytes32 opHash, uint48 start, uint48 end) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(OP_TYPEHASH, address(policy), block.chainid, account, ns, gen, role, opHash, start, end)
            );
    }

    function _signature(bytes32 opHash, uint8 role, uint48 start, uint48 end) internal view returns (bytes memory) {
        bytes32 d = GlauxDigest.wrapFor(account, _hash(1, role, opHash, start, end));
        (bytes32 r, bytes32 vs) = vm.signCompact(10 + role, d);
        return abi.encodePacked(role, start, end, vm.addr(10 + role), r, vs);
    }

    function _op(bytes memory data, uint8 role) internal view returns (PackedUserOperation memory op) {
        op.sender = account;
        op.callData = data;
        op.signature = _signature(keccak256(data), role, NOW, NOW + 1 days);
    }

    function _validate(PackedUserOperation memory op) internal returns (uint256) {
        vm.prank(account);
        return policy.validateUserOp(op, keccak256(op.callData));
    }

    function _valid(bytes memory data, uint8 role) internal returns (uint256) {
        return _validate(_op(data, role));
    }
}

contract GlauxClassicalPolicyValidatorTest is PolicyFixture {
    function test_metadataAndTags() public {
        assertTrue(policy.supportsGlauxNamespace());
        assertTrue(policy.isModuleType(1));
        assertTrue(policy.isModuleType(4));
        assertFalse(policy.isModuleType(2));
        assertEq(policy.P256_SOFT(), F);
        assertEq(sentinel.code, hex"00");
        assertEq(policy.isValidSignatureWithSender(account, 0, ""), bytes4(0xffffffff));
        for (uint8 i; i < 5; ++i) {
            bytes memory bad = i == 4 ? bytes("") : abi.encodePacked(i);
            if (i == 1) continue;
            vm.expectRevert(Policy.InvalidModuleTypeTag.selector);
            policy.onInstall(bad);
            vm.expectRevert(Policy.InvalidModuleTypeTag.selector);
            policy.onUninstall(bad);
        }
        vm.expectRevert(Policy.InvalidModuleTypeTag.selector);
        policy.onUninstall(hex"0100");
        bytes memory creation = bytes.concat(vm.getCode(ART), abi.encode(address(0)));
        address deployed;
        assembly ("memory-safe") { deployed := create(0, add(creation, 32), mload(creation)) }
        assertEq(deployed, address(0));
    }

    function test_installContextAndUpgradedRefusal() public {
        bytes memory data = _init(1);
        vm.expectRevert(Policy.InvalidInstallation.selector);
        vm.prank(account);
        policy.onInstall(data);
        vm.store(account, bytes32(G.MODULE_HASH_SLOT), 0);
        vm.expectRevert(Policy.InvalidInstallation.selector);
        vm.prank(account);
        policy.onInstall(data);
        _state(G.ANCHORED | G.LOCK | G.UPGRADED);
        vm.expectRevert(Policy.Unauthorized.selector);
        vm.prank(account);
        policy.onInstall(data);
        vm.expectRevert(Policy.Unauthorized.selector);
        vm.prank(account);
        policy.setPaused(true);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.unfreeze();
    }

    function test_hookSlotAndWrongTag() public {
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        vm.prank(account);
        IERC7579Account(account).installModule(4, address(token), "");
        _module(1, false, false);
        _module(4, false, false);
        bytes memory data = _init(1);
        vm.expectRevert(Policy.InvalidInstallation.selector);
        vm.prank(account);
        IERC7579Account(account).installModule(4, address(policy), data);
        data = _init(4);
        vm.expectRevert(Policy.InvalidInstallation.selector);
        vm.prank(account);
        IERC7579Account(account).installModule(1, address(policy), data);
        _lock();
        vm.expectRevert(Policy.NotInstalled.selector);
        vm.prank(account);
        policy.setPaused(true);
        vm.expectRevert(Policy.NotInstalled.selector);
        vm.prank(account);
        policy.unfreeze();
        _reject("", Policy.NotInstalled.selector);
        vm.expectRevert(Policy.NotInstalled.selector);
        vm.prank(account);
        policy.postCheck("");
    }
}

contract GlauxClassicalPolicyValidatorIsolationTest is PolicyFixture {
    function test_malformedGenerationAndHookProbe() public {
        bytes memory query = abi.encodeCall(Glaux7579Adapter.validatorContext, (address(policy)));
        vm.mockCall(account, query, abi.encode(ns, uint64(0)));
        assertEq(_valid(_freeze(), 2), 1);
        vm.clearMockedCalls();
        vm.mockCall(
            account, abi.encodeCall(IERC7579Account.isModuleInstalled, (4, address(policy), "")), abi.encode(uint256(2))
        );
        assertEq(_valid(_freeze(), 2), 1);
    }

    function test_forceHookReplacementFailsClosed() public {
        bytes memory pay = _single(PAYEE, 1, "");
        assertNotEq(_valid(pay, 1), 1);
        _module(4, false, true);
        vm.prank(account);
        IERC7579Account(account).installModule(4, address(token), "");
        assertEq(_valid(pay, 1), 1);
    }

    function test_independentReinstallsBothOrders() public {
        _bootstrap(true);
        bytes memory pay = _single(PAYEE, 1, "");
        assertNotEq(_valid(pay, 1), 1);
        uint256 base = _slot(ns, 0);
        uint256 hook = _slot(ns, 2);
        uint256 beforeState = _read(base + 2);
        _module(4, false, false);
        assertEq(_read(base + 2), beforeState);
        assertEq(policy.installedHookNs(account), 0);
        assertEq(_valid(pay, 1), 1);
        _module(4, true, false);
        uint256 beforeHook = _read(hook);
        _module(1, false, false);
        assertEq(_read(hook), beforeHook);
        assertEq(policy.installedValidatorNs(account), 0);
        assertEq(_valid(pay, 1), 1);
        _module(4, false, false);
        _module(1, true, false);
        _module(4, true, false);
        assertEq(uint64(_read(base + 2)), 3);
        assertEq(uint64(_read(hook)), 5);
        _module(1, false, false);
        _module(4, false, false);
        _module(4, true, false);
        _module(1, true, false);
        assertEq(uint64(_read(base + 2)), 5);
        assertEq(uint64(_read(hook)), 7);
    }

    function test_forceRemovalOrphansOldState() public {
        _admin(abi.encodeCall(Policy.setAssetRule, (address(0), address(0x9999), 10)));
        _pre(_single(PAYEE, 80, ""));
        _pre(_proposal(1, bytes32(uint256(1))));
        _pre(_freeze());
        _admin(abi.encodeCall(Policy.setPaused, (true)));
        _module(4, false, true);
        _module(1, false, true);
        _module(1, true, false);
        assertEq(_valid(_freeze(), 2), 1);
        _module(4, true, false);
        assertEq(uint64(_read(_slot(ns, 0) + 2)), 2);
        assertEq(uint64(_read(_slot(ns, 2))), 2);
        _pre(_single(PAYEE, 80, ""));
        _reject(_single(address(0x9999), 1, ""), Policy.NotAllowed.selector);
        _reject(_cancel(1), Policy.UnknownSpend.selector);
    }
}

abstract contract PolicyRootFixture is PolicyFixture {
    function _rootSpend(address target, bytes memory payload) internal virtual;

    function _exerciseRoot() internal {
        _rootSpend(address(policy), abi.encodeCall(Policy.setAssetRule, (address(0), address(99), 50)));
        _rootSpend(address(policy), abi.encodeCall(Policy.removeAssetRule, (address(0), address(99))));
        _rootSpend(address(policy), abi.encodeCall(Policy.setOperatingKey, (_key(13))));
        _rootSpend(address(policy), abi.encodeCall(Policy.setGuardianKey, (_key(14))));
        _rootSpend(address(policy), abi.encodeCall(Policy.setFeeCaps, (5, 10, 15)));
        _rootSpend(address(policy), abi.encodeCall(Policy.setDelayConfig, (2 hours, 3 hours)));
        _rootSpend(address(policy), abi.encodeCall(Policy.setPaused, (true)));
        _reject(_single(PAYEE, 1, ""), Policy.Unauthorized.selector);
        _rootSpend(address(policy), abi.encodeCall(Policy.setPaused, (false)));
        _pre(_proposal(7, bytes32(uint256(42))));
        _rootSpend(address(policy), abi.encodeCall(Policy.rootEmergencyFreeze, ()));
        _reject(_single(PAYEE, 1, ""), Policy.Frozen.selector);
        _rootSpend(address(policy), abi.encodeCall(Policy.rootCancelLargeSpend, (7)));
        _rootSpend(address(policy), abi.encodeCall(Policy.unfreeze, ()));
        _pre(_single(PAYEE, 1, ""));
        _rootSpend(account, _single(PAYEE, 500, ""));
        assertEq(PAYEE.balance, 500);
        assertEq(_read(_slot(ns, 0) + 3), 10);
        assertEq(_read(_slot(ns, 0) + 4), 15);
        assertEq(uint64(_read(_slot(ns, 0) + 2)), GlauxAccount(payable(account)).isPqMode() ? 3 : 5);
        assertEq(uint48(_read(_slot(ns, 2)) >> 64), 2 hours);
    }
}

contract GlauxClassicalPolicyValidatorRootTest is PolicyRootFixture {
    function _seat(uint8 i) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(4), vm.addr(i + 1));
    }

    function test_classicalThreshold() public {
        bytes32[4] memory hashes;
        for (uint8 i; i < 3; ++i) {
            hashes[i] = keccak256(_seat(i));
        }
        _state(GlauxCommit.withCommitment(G.ANCHORED, GlauxCommit.commitC(3, hashes, GlauxCommit.commitX(0, 0))));
        _rootSpend(account, abi.encodeCall(IERC7579Account.uninstallModule, (1, address(policy), hex"01")));
        _rootSpend(account, abi.encodeCall(IERC7579Account.installModule, (1, address(policy), _init(1))));
        _exerciseRoot();
    }

    function _rootSpend(address target, bytes memory payload) internal override {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(target, 0, 1_000_000, payload);
        uint40 expiry = type(uint40).max;
        uint64 nonce = uint64(GlauxState.nonceOf(GlauxAccount(payable(account)).state()));
        bytes memory opening =
            abi.encodePacked(uint8(4), _seat(0), _seat(1), keccak256(_seat(2)), GlauxCommit.commitX(0, 0));
        bytes memory votes;
        for (uint8 i; i < 2; ++i) {
            bytes32 vote = GlauxDigest.spendVoteStructHash(
                block.chainid, nonce, expiry, GlauxRef.callsHash(calls), i, keccak256(_seat(i))
            );
            (bytes32 r, bytes32 s) = vm.signCompact(i + 1, GlauxDigest.eip712TypedDigestFor(account, vote));
            votes = abi.encodePacked(votes, r, s);
        }
        invoke(account, abi.encodePacked(G.SEL_SPEND, expiry, opening, votes, GlauxEncoder.calls(calls)));
    }
}

contract GlauxClassicalPolicyValidatorPqTest is PolicyRootFixture {
    EPqOpening private reserve;
    bytes32 private root;

    function test_reserveThreshold() public {
        _state(G.ANCHORED | G.MODE_PQ);
        reserve.pqEpoch = 1;
        for (uint8 i; i < 4; ++i) {
            reserve.keyIds[i] = keccak256(abi.encode(_pk(i)));
        }
        root = GlauxRef.pqRoot(1, reserve.keyIds);
        vm.store(account, bytes32(G.PQ_ROOT_SLOT), root);
        _rootSpend(account, abi.encodeCall(IERC7579Account.installModule, (4, address(policy), _init(4))));
        _rootSpend(account, abi.encodeCall(IERC7579Account.installModule, (1, address(policy), _init(1))));
        ns = policy.installedValidatorNs(account);
        assertEq(ns, policy.installedHookNs(account));
        _exerciseRoot();
    }

    function _pk(uint8 i) private pure returns (bytes32) {
        return keccak256(abi.encode("reserve", i));
    }

    // Only the two SLH verdicts are mocked, each pinned to the exact digest, public key and signature.
    function _proof(uint8 i, bytes32 d) private returns (EPqSig memory sig) {
        sig = EPqSig(i, _pk(i), new bytes(GlauxEncoder.SLH_SIG_BYTES));
        bytes memory input = abi.encodeWithSignature(
            "verifyPure(bytes,bytes,bytes,bytes)", abi.encodePacked(sig.pk), bytes(""), abi.encodePacked(d), sig.sig
        );
        vm.mockCall(V, input, abi.encode(uint256(1)));
        vm.expectCall(V, input, 1);
    }

    function _rootSpend(address target, bytes memory payload) internal override {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(target, 0, 1_000_000, payload);
        uint40 expiry = type(uint40).max;
        uint64 nonce = uint64(GlauxState.nonceOf(GlauxAccount(payable(account)).state()));
        bytes32 digest = GlauxDigest.pqSpendDigestFor(account, root, nonce, expiry, GlauxRef.callsHash(calls));
        invoke(account, GlauxEncoder.opPqSpend(expiry, reserve, _proof(0, digest), _proof(3, digest), calls));
    }
}

contract GlauxClassicalPolicyValidatorGuardTest is PolicyFixture {
    function _forbidden(address target, bytes memory data) private {
        vm.expectRevert(abi.encodeWithSelector(Policy.ForbiddenTarget.selector, target));
        _pre(_single(target, 0, data));
    }

    function test_targetScreenAndRootLock() public {
        bytes[] memory admin = new bytes[](10);
        admin[0] = abi.encodeCall(Policy.setAssetRule, (address(0), PAYEE, 1));
        admin[1] = abi.encodeCall(Policy.unfreeze, ());
        admin[2] = abi.encodeCall(Policy.setOperatingKey, (_key(13)));
        admin[3] = abi.encodeCall(Policy.setPaused, (false));
        admin[4] = abi.encodeCall(Policy.setGuardianKey, (_key(14)));
        admin[5] = abi.encodeCall(Policy.setFeeCaps, (1, 1, 1));
        admin[6] = abi.encodeCall(Policy.setDelayConfig, (1 hours, 2));
        admin[7] = abi.encodeCall(Policy.removeAssetRule, (address(0), PAYEE));
        admin[8] = abi.encodeCall(Policy.rootEmergencyFreeze, ());
        admin[9] = abi.encodeCall(Policy.rootCancelLargeSpend, (0));
        for (uint256 i; i < admin.length; ++i) {
            _forbidden(address(policy), admin[i]);
            vm.prank(account);
            failed(address(policy), admin[i], Policy.Unauthorized.selector);
        }
        _forbidden(adapter, "");
        _forbidden(account, "");
        assertEq(_valid(_single(address(policy), 0, admin[0]), 1), 1);
        assertEq(_valid(_single(account, 0, ""), 1), 1);
        for (uint256 i = 1; i <= 3; ++i) {
            address module = address(new PolicyTestTarget());
            bytes memory data = i == 3 ? bytes(hex"1234567800") : bytes("");
            vm.prank(account);
            IERC7579Account(account).installModule(i, module, data);
            _forbidden(module, hex"12345678");
        }
        vm.expectRevert(Policy.Unauthorized.selector);
        vm.prank(account);
        policy.preCheck(account, 0, "");
        vm.expectRevert(Policy.Unauthorized.selector);
        vm.prank(account);
        policy.preCheck(PAYEE, 0, "");
        vm.expectRevert(Policy.Unauthorized.selector);
        vm.prank(account);
        policy.preCheck(G.ENTRYPOINT, 1, "");
    }

    function test_postCheckAndMalformedMode() public {
        bytes memory data = _single(PAYEE, 1, "");
        bytes memory context = _pre(data);
        vm.prank(account);
        policy.postCheck(context);
        _admin(abi.encodeCall(Policy.setPaused, (true)));
        vm.expectRevert(Policy.StateChanged.selector);
        vm.prank(account);
        policy.postCheck(context);
        _admin(abi.encodeCall(Policy.setPaused, (false)));
        data[5] = 0x01;
        _reject(data, Policy.UnsupportedCall.selector);
        assertEq(_valid(data, 1), 1);
    }
}

contract GlauxClassicalPolicyValidatorConfigTest is PolicyFixture {
    function test_ruleAndKeyInvariants() public {
        _lock();
        vm.startPrank(account);
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setOperatingKey(PolicyKey(4, abi.encodePacked(vm.addr(12))));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setGuardianKey(_key(11));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setOperatingKey(PolicyKey(3, new bytes(20)));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setOperatingKey(PolicyKey(1, new bytes(63)));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setFeeCaps(2, 2, 1);
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setDelayConfig(1, 1);
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setAssetRule(address(123), address(0), 1);
        vm.expectRevert(Policy.NotAllowed.selector);
        policy.removeAssetRule(address(0), address(123));
        policy.removeAssetRule(address(token), address(0));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setAssetRule(address(token), SECOND, 1);
        policy.setGuardianKey(PolicyKey(0, ""));
        for (uint160 i = 1; i <= 28; ++i) {
            policy.setAssetRule(address(0), address(i), 1);
        }
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setAssetRule(address(0), address(29), 1);
        vm.stopPrank();
        _unlock();
        assertEq(_valid(_freeze(), 2), 1);
    }

    function test_badInitialRules() public {
        _module(4, false, false);
        AssetRuleInput[] memory rules = new AssetRuleInput[](2);
        rules[0] = AssetRuleInput(address(0), address(0), 1);
        rules[1] = rules[0];
        _badRules(rules);
        _badRules(new AssetRuleInput[](0));
    }

    function _badRules(AssetRuleInput[] memory rules) private {
        bytes memory data = bytes.concat(hex"04", abi.encode(HookInit(1 hours, 1, rules)));
        vm.expectRevert(Policy.InvalidConfig.selector);
        vm.prank(account);
        IERC7579Account(account).installModule(4, address(policy), data);
    }
}
