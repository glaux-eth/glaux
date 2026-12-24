// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {Execution, IERC7579Account, IUserOpExecution, ModuleInit} from "../../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {Glaux7579Adapter, GlauxExecution} from "../../src/modules/Glaux7579Adapter.sol";
import {GlauxDefiSessionValidator as Defi} from "../../src/modules/GlauxDefiSessionValidator.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {MigraPreseedKit} from "../base/MigraPreseedKit.sol";

interface DefiEntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function getNonce(address account, uint192 key) external view returns (uint256);
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// @dev Deploy separately to keep the chain fixture out of each test contract's runtime.
contract DefiEntryPointV07 {
    constructor() {
        bytes memory code = ChainCode.ENTRYPOINT_V07_RUNTIME;
        assembly ("memory-safe") { return(add(code, 32), mload(code)) }
    }
}

contract DefiExecutionDriver {
    function validateThenExecute(PackedUserOperation calldata op, bytes32 hash, bytes calldata change)
        external
        returns (bytes memory failure)
    {
        uint256 result = GlauxAccount(payable(op.sender)).validateUserOp(op, hash, 0);
        require(uint160(result) == 0, "validation failed");
        (bool changed,) = msg.sender.call(change);
        require(changed, "step failed");
        try IUserOpExecution(op.sender).executeUserOp(op, hash) {
            revert("execution should fail");
        } catch (bytes memory reason) {
            return reason;
        }
    }

    function executeTwice(PackedUserOperation calldata op, bytes32 hash) external returns (bytes memory failure) {
        uint256 result = GlauxAccount(payable(op.sender)).validateUserOp(op, hash, 0);
        require(uint160(result) == 0, "validation failed");
        IUserOpExecution(op.sender).executeUserOp(op, hash);
        try IUserOpExecution(op.sender).executeUserOp(op, hash) {
            revert("ticket consumed twice");
        } catch (bytes memory reason) {
            return reason;
        }
    }
}

contract DefiFixtureToken is ERC20 {
    constructor() ERC20("Fixture", "FIX") {}

    function mint(address owner, uint256 amount) external {
        _mint(owner, amount);
    }
}

contract DefiFixtureRouter {
    uint256 public calls;
    bytes32 public lastRoute;

    error RouteFailed();

    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external returns (uint256[] memory amounts) {
        require(path.length == 2 && amountIn >= amountOutMin && block.timestamp <= deadline);
        require(ERC20(path[0]).transferFrom(msg.sender, address(this), amountIn));
        require(ERC20(path[1]).transfer(to, amountIn));
        ++calls;
        amounts = new uint256[](2);
        amounts[0] = amountIn;
        amounts[1] = amountIn;
    }

    function route(bytes32 data) external payable {
        if (data == bytes32(0)) revert RouteFailed();
        lastRoute = data;
        ++calls;
    }

    function disallowed() external payable {
        ++calls;
    }
}

abstract contract DefiSessionFixture is CoreTestBase {
    DefiEntryPoint internal constant EP = DefiEntryPoint(G.ENTRYPOINT);
    uint48 internal constant NOW = 1_800_000_000;
    uint48 internal constant UNTIL = NOW + 1 hours;
    uint256 internal constant SIGNER = 12345;
    bytes32 internal constant ID = keccak256("defi session");
    bytes32 internal constant ROUTE = keccak256("arbitrary router method");
    bytes32 internal constant HASH = keccak256("fixed domain-test op hash");
    address internal constant GUARDIAN = address(0x600D);
    bytes32 internal constant BATCH = bytes32(uint256(1) << 248);
    uint128 internal constant FEE = 2_100_000;

    Defi internal defi;
    address internal adapter;
    address internal account;
    DefiFixtureRouter internal router;

    function setUp() public virtual override {
        super.setUp();
        vm.warp(NOW);
        defi = Defi(vm.deployCode("GlauxDefiSessionValidator.sol:GlauxDefiSessionValidator"));
        adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        router = _deployRouter();
        address entryPoint = vm.deployCode("GlauxDefiSessionValidator.t.sol:DefiEntryPointV07");
        assertEq(entryPoint.codehash, ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK);
        vm.etch(G.ENTRYPOINT, entryPoint.code);
        account = _newAccount(bytes32(uint256(1)));
        _create(account, _config(ID));
    }

    function _newAccount(bytes32 salt) internal returns (address result) {
        result = clone(salt);
        vm.deal(result, 10 ether);
        ModuleInit[] memory list = new ModuleInit[](2);
        list[0] = ModuleInit(1, address(defi), address(defi).codehash, hex"01");
        list[1] = ModuleInit(4, address(defi), address(defi).codehash, _hookInit());
        bytes32 commitment = keccak256(abi.encode("glaux.7579.bootstrap.v1", bytes32(0), keccak256(abi.encode(list))));
        setWord(result, G.STATE_SLOT, G.ANCHORED | G.ROTATED);
        setWord(result, G.MODULE_SLOT, GlauxState.packModule(adapter, 1));
        vm.store(result, bytes32(G.MODULE_HASH_SLOT), adapter.codehash);
        vm.store(result, bytes32(G.INIT_POLICY_SLOT), commitment);
        Glaux7579Adapter(payable(result)).bootstrapModules(0, list);
    }

    function _hookInit() internal pure returns (bytes memory) {
        return bytes.concat(hex"04", abi.encode(GUARDIAN));
    }

    function _deployRouter() internal returns (DefiFixtureRouter) {
        return DefiFixtureRouter(vm.deployCode("GlauxDefiSessionValidator.t.sol:DefiFixtureRouter"));
    }

    function _config(bytes32 id) internal view returns (Defi.SessionConfig memory c) {
        c.id = id;
        c.signer = vm.addr(SIGNER);
        c.validAfter = NOW;
        c.validUntil = UNTIL;
        c.maxCallValue = 1 ether;
        c.maxTotalWei = 1.5 ether;
        c.maxCalls = 4;
        c.permissions = new Defi.Permission[](2);
        c.permissions[0] = Defi.Permission(address(router), DefiFixtureRouter.swapExactTokensForTokens.selector);
        c.permissions[1] = Defi.Permission(address(router), DefiFixtureRouter.route.selector);
    }

    // Model the caller and core lock of a threshold spend for setup and administrative tests.
    function _root(address host, address target, bytes memory data) internal {
        uint256 state = GlauxAccount(payable(host)).state();
        setWord(host, G.STATE_SLOT, state | G.LOCK);
        vm.prank(host);
        invoke(target, data);
        setWord(host, G.STATE_SLOT, state);
    }

    function _create(address host, Defi.SessionConfig memory c) internal {
        _root(host, address(defi), abi.encodeCall(Defi.createSession, (c)));
    }

    function _rejectConfig(Defi.SessionConfig memory c, bytes memory reason) internal {
        uint256 state = GlauxAccount(payable(account)).state();
        setWord(account, G.STATE_SLOT, state | G.LOCK);
        vm.expectRevert(reason);
        vm.prank(account);
        defi.createSession(c);
        setWord(account, G.STATE_SLOT, state);
    }

    function _rejectRoot(address target, bytes memory data, bytes4 reason) internal {
        uint256 state = GlauxAccount(payable(account)).state();
        setWord(account, G.STATE_SLOT, state | G.LOCK);
        vm.prank(account);
        failed(target, data, reason);
        setWord(account, G.STATE_SLOT, state);
    }

    function _single(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(IERC7579Account.execute, (bytes32(0), abi.encodePacked(target, value, data)));
    }

    function _route(uint256 value) internal view returns (bytes memory) {
        return _single(address(router), value, abi.encodeCall(DefiFixtureRouter.route, (ROUTE)));
    }

    function _batch(uint256 first, uint256 second) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(router), first, abi.encodeCall(DefiFixtureRouter.route, (ROUTE)));
        calls[1] = Execution(address(router), second, abi.encodeCall(DefiFixtureRouter.route, (ROUTE)));
        return abi.encodeCall(IERC7579Account.execute, (BATCH, abi.encode(calls)));
    }

    function _op(address host, bytes memory data, uint256 nonce) internal pure returns (PackedUserOperation memory op) {
        op.sender = host;
        op.nonce = nonce;
        op.callData = bytes.concat(IUserOpExecution.executeUserOp.selector, data);
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | 1_500_000);
        op.preVerificationGas = 100_000;
    }

    function _sign(PackedUserOperation memory op, bytes32 id, bytes32 hash, uint256 signer) internal view {
        (bytes32 ns, uint64 generation) = Glaux7579Adapter(payable(op.sender)).validatorContext(address(defi));
        (bytes32 r, bytes32 vs) = vm.signCompact(signer, defi.userOpDigest(op.sender, id, hash));
        op.signature = abi.encodePacked(address(defi), ns, generation, id, r, vs);
    }

    function _signed(bytes memory data, uint256 nonce) internal view returns (PackedUserOperation memory op) {
        op = _op(account, data, nonce);
        _sign(op, ID, EP.getUserOpHash(op), SIGNER);
    }

    function _validate(PackedUserOperation memory op, bytes32 hash) internal returns (uint256) {
        vm.prank(G.ENTRYPOINT);
        return GlauxAccount(payable(op.sender)).validateUserOp(op, hash, 0);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        EP.handleOps(ops, payable(GUARDIAN));
    }

    function _reject(PackedUserOperation memory op, string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(DefiEntryPoint.FailedOp.selector, 0, reason));
        _handle(op);
    }
}

contract GlauxDefiSessionSwapTest is DefiSessionFixture {
    function test_routerSwapAndArbitrarySelector() public {
        string memory artifact = "GlauxDefiSessionValidator.t.sol:DefiFixtureToken";
        DefiFixtureToken input = DefiFixtureToken(vm.deployCode(artifact));
        DefiFixtureToken output = DefiFixtureToken(vm.deployCode(artifact));
        input.mint(account, 100);
        output.mint(address(router), 100);
        vm.prank(account);
        input.approve(address(router), 100);
        address[] memory path = new address[](2);
        path[0] = address(input);
        path[1] = address(output);
        bytes memory swap = abi.encodeCall(DefiFixtureRouter.swapExactTokensForTokens, (100, 99, path, account, UNTIL));

        _handle(_signed(_single(address(router), 0, swap), 0));
        assertEq(input.balanceOf(account), 0);
        assertEq(output.balanceOf(account), 100);

        // A native (unwrapped) operation also goes through the same hook and policy.
        PackedUserOperation memory nativeOp = _op(account, "", 1);
        nativeOp.callData = _route(1 ether);
        _sign(nativeOp, ID, EP.getUserOpHash(nativeOp), SIGNER);
        _handle(nativeOp);
        assertEq(router.calls(), 2);
        assertEq(router.lastRoute(), ROUTE);
        assertEq(address(router).balance, 1 ether);
    }
}

contract GlauxDefiSessionPolicyTest is DefiSessionFixture {
    function test_nonAllowlistedTargetRejected() public {
        DefiFixtureRouter other = _deployRouter();
        bytes memory data = _single(address(other), 0, abi.encodeCall(DefiFixtureRouter.route, (ROUTE)));
        _reject(_signed(data, 0), "AA24 signature error");
        assertEq(other.calls(), 0);
    }

    function test_nonAllowlistedSelectorRejected() public {
        bytes memory data = _single(address(router), 0, abi.encodeCall(DefiFixtureRouter.disallowed, ()));
        _reject(_signed(data, 0), "AA24 signature error");
        assertEq(router.calls(), 0);
    }

    function test_selfCallCannotInstallPermissionOrExecute() public {
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.permissions[0].target = account;
        _rejectConfig(config, abi.encodeWithSelector(Defi.ForbiddenTarget.selector, account));

        PackedUserOperation memory op = _signed(_single(account, 0, abi.encodeCall(Defi.unfreeze, ())), 0);
        bytes32 opHash = EP.getUserOpHash(op);
        vm.expectRevert(GlauxExecution.SelfTarget.selector);
        _validate(op, opHash);
    }

    function test_entryPointCannotBeAllowlisted() public {
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.permissions[0].target = G.ENTRYPOINT;
        _rejectConfig(config, abi.encodeWithSelector(Defi.ForbiddenTarget.selector, G.ENTRYPOINT));
    }

    function test_validatorAndAdapterCannotBeAllowlisted() public {
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.permissions[0].target = address(defi);
        _rejectConfig(config, abi.encodeWithSelector(Defi.ForbiddenTarget.selector, address(defi)));
        config.permissions[0].target = adapter;
        _rejectConfig(config, abi.encodeWithSelector(Defi.ForbiddenTarget.selector, adapter));
    }

    function test_delegatedTargetRejectedAfterPermissionWasGranted() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        vm.etch(address(router), abi.encodePacked(hex"ef0100", address(_deployRouter())));
        _reject(op, "AA24 signature error");
    }

    function test_perCallAndBatchValueCaps() public {
        _reject(_signed(_route(1 ether + 1), 0), "AA24 signature error");
        _reject(_signed(_batch(1 ether, 0.5 ether + 1), 0), "AA24 signature error");

        // The per-call cap allows individually compliant legs whose sum fits the lifetime budget.
        _handle(_signed(_batch(1 ether, 0.5 ether), 0));
        assertEq(address(router).balance, 1.5 ether);
        _reject(_signed(_route(1), 1), "AA24 signature error");
        assertEq(router.calls(), 2);
    }

    function test_sessionCallCapCountsZeroValueCallsAndBatchLegs() public {
        _handle(_signed(_batch(0, 0), 0));
        _handle(_signed(_route(0), 1));
        _reject(_signed(_batch(0, 0), 2), "AA24 signature error");
        _handle(_signed(_route(0), 2));
        _reject(_signed(_route(0), 3), "AA24 signature error");
        assertEq(router.calls(), 4);
    }

    function test_sessionsHaveIndependentPermissionsAndBudgets() public {
        DefiFixtureRouter other = _deployRouter();
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.maxCalls = 1;
        config.permissions[1].target = address(other);
        _create(account, config);
        PackedUserOperation memory wrong = _op(account, _route(0), 0);
        _sign(wrong, config.id, EP.getUserOpHash(wrong), SIGNER);
        _reject(wrong, "AA24 signature error");

        PackedUserOperation memory allowed =
            _op(account, _single(address(other), 1, abi.encodeCall(DefiFixtureRouter.route, (ROUTE))), 0);
        _sign(allowed, config.id, EP.getUserOpHash(allowed), SIGNER);
        _handle(allowed);
        _handle(_signed(_batch(1 ether, 0.5 ether), 1));
        assertEq(other.calls(), 1);
        assertEq(router.calls(), 2);
    }

    function test_rejectsTryModesShortCalldataAndOversizeBatch() public {
        bytes memory data = _route(0);
        data[5] = 0x01;
        _reject(_signed(data, 0), "AA24 signature error");
        _reject(_signed(_single(address(router), 0, hex"123456"), 0), "AA24 signature error");
        Defi.SessionConfig memory c = _config(bytes32(uint256(2)));
        c.maxCalls = 9;
        _create(account, c);
        Execution[] memory calls = new Execution[](9);
        for (uint256 i; i < calls.length; ++i) {
            calls[i] = Execution(address(router), 0, abi.encodeCall(DefiFixtureRouter.route, (ROUTE)));
        }
        PackedUserOperation memory op =
            _op(account, abi.encodeCall(IERC7579Account.execute, (BATCH, abi.encode(calls))), 0);
        _sign(op, c.id, EP.getUserOpHash(op), SIGNER);
        _reject(op, "AA24 signature error");
    }
}

contract GlauxDefiSessionSignatureTest is DefiSessionFixture {
    function test_entryPointEnforcesWindowAndValidationReturnsPackedBounds() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        bytes32 hash = EP.getUserOpHash(op);
        uint256 bounds = (uint256(NOW) << 208) | (uint256(UNTIL) << 160);
        vm.warp(NOW - 1);
        assertEq(_validate(op, hash), bounds);
        _reject(op, "AA22 expired or not due");
        vm.warp(UNTIL);
        _handle(op);
        PackedUserOperation memory expired = _signed(_route(0), 1);
        hash = EP.getUserOpHash(expired);
        vm.warp(UNTIL + 1);
        assertEq(_validate(expired, hash), bounds);
        _reject(expired, "AA22 expired or not due");
        assertEq(router.calls(), 1);
    }

    function test_replayRejectedByEntryPointNonce() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        _handle(op);
        _reject(op, "AA25 invalid account nonce");
        assertEq(EP.getNonce(account, 0), 1);
        assertEq(router.calls(), 1);
    }

    function test_signatureBindsCallDataAndNonce() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        op.callData = bytes.concat(IUserOpExecution.executeUserOp.selector, _route(1));
        _reject(op, "AA24 signature error");

        op = _signed(_route(0), 1);
        op.nonce = 0;
        _reject(op, "AA24 signature error");
        assertEq(router.calls(), 0);
    }

    function test_wrongSignerAndNonzeroNonceKeyRejected() public {
        PackedUserOperation memory op = _op(account, _route(0), 0);
        _sign(op, ID, EP.getUserOpHash(op), SIGNER + 1);
        _reject(op, "AA24 signature error");

        op.nonce = 1 << 64;
        _sign(op, ID, EP.getUserOpHash(op), SIGNER);
        bytes32 hash = EP.getUserOpHash(op);
        assertEq(_validate(op, hash), 1);
    }

    function test_crossChainDigestSeparationEvenWithIdenticalUserOpHash() public {
        PackedUserOperation memory op = _op(account, _route(0), 0);
        _sign(op, ID, HASH, SIGNER);
        assertEq(uint160(_validate(op, HASH)), 0);
        vm.chainId(block.chainid + 1);
        assertEq(_validate(op, HASH), 1);
        _sign(op, ID, HASH, SIGNER);
        assertEq(uint160(_validate(op, HASH)), 0);
    }

    function test_crossAccountDigestSeparationEvenWithIdenticalNamespaceAndUserOpHash() public {
        address other = _newAccount(bytes32(uint256(2)));
        _create(other, _config(ID));
        assertEq(defi.installedValidatorNs(account), defi.installedValidatorNs(other));
        PackedUserOperation memory op = _op(account, _route(0), 0);
        _sign(op, ID, HASH, SIGNER);
        op.sender = other;
        assertEq(_validate(op, HASH), 1);
        _sign(op, ID, HASH, SIGNER);
        assertEq(uint160(_validate(op, HASH)), 0);
    }
}

contract GlauxDefiSessionEntryPointTest is DefiSessionFixture {
    function test_bundleRechecksLifetimeValueAfterBothOpsValidate() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _signed(_route(1 ether), 0);
        ops[1] = _signed(_route(1 ether), 1);
        EP.handleOps(ops, payable(GUARDIAN));
        assertEq(EP.getNonce(account, 0), 2);
        assertEq(address(router).balance, 1 ether);
        assertEq(router.calls(), 1);
        _handle(_signed(_route(0.5 ether), 2));
        assertEq(address(router).balance, 1.5 ether);
    }

    function test_bundleRechecksLifetimeCallsBeforeExecution() public {
        _handle(_signed(_batch(0, 0), 0));
        _handle(_signed(_route(0), 1));
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _signed(_route(0), 2);
        ops[1] = _signed(_route(0), 3);
        EP.handleOps(ops, payable(GUARDIAN));
        assertEq(EP.getNonce(account, 0), 4);
        assertEq(router.calls(), 4);
    }

    function test_failedExecutionRollsBackCallsAndKeepsFeeDebit() public {
        Defi.SessionConfig memory c = _config(bytes32(uint256(2)));
        c.maxCallValue = 0;
        c.maxTotalWei = FEE;
        c.maxCalls = 1;
        _create(account, c);

        bytes memory fails = _single(address(router), 0, abi.encodeCall(DefiFixtureRouter.route, (bytes32(0))));
        PackedUserOperation memory op = _op(account, fails, 0);
        op.gasFees = bytes32((uint256(1) << 128) | 1);
        _sign(op, c.id, EP.getUserOpHash(op), SIGNER);
        _handle(op);
        assertEq(router.calls(), 0);
        assertEq(EP.getNonce(account, 0), 1);

        op.nonce = 1;
        op.callData = bytes.concat(IUserOpExecution.executeUserOp.selector, _route(0));
        _sign(op, c.id, EP.getUserOpHash(op), SIGNER);
        _reject(op, "AA24 signature error");

        op.gasFees = 0;
        _sign(op, c.id, EP.getUserOpHash(op), SIGNER);
        _handle(op);
        assertEq(router.calls(), 1);
    }

    function test_feeCeilingAndPaymasterConfiguration() public {
        PackedUserOperation memory op = _op(account, _route(1 ether), 0);
        op.gasFees = bytes32(uint256(type(uint128).max));
        _sign(op, ID, HASH, SIGNER);
        assertEq(_validate(op, HASH), 1);
        address sponsor = address(0xDEAD);
        op.paymasterAndData = abi.encodePacked(sponsor, uint128(20_000), uint128(20_000));
        _sign(op, ID, HASH, SIGNER);
        assertEq(_validate(op, HASH), 1);

        Defi.SessionConfig memory c = _config(bytes32(uint256(2)));
        c.sponsor = sponsor;
        _create(account, c);
        _sign(op, c.id, HASH, SIGNER);
        assertEq(uint160(_validate(op, HASH)), 0);
        op.paymasterAndData = abi.encodePacked(sponsor);
        _sign(op, c.id, HASH, SIGNER);
        assertEq(_validate(op, HASH), 1);
    }
}

contract GlauxDefiSessionLifecycleTest is DefiSessionFixture {
    function test_directGuardianFreezeBlocksAdmissionAndOldSignaturesAfterUnfreeze() public {
        PackedUserOperation memory op = _signed(_route(0), 0);

        vm.expectRevert(Defi.Unauthorized.selector);
        vm.prank(vm.addr(SIGNER));
        defi.emergencyFreeze(account);

        vm.prank(GUARDIAN);
        defi.emergencyFreeze(account);
        _reject(op, "AA24 signature error");

        vm.expectRevert(Defi.Unauthorized.selector);
        vm.prank(account);
        defi.unfreeze();
        _root(account, address(defi), abi.encodeCall(Defi.unfreeze, ()));

        // Even reusing the ID in the new epoch cannot revive an old signed operation.
        _create(account, _config(ID));
        _reject(op, "AA24 signature error");
        _handle(_signed(_route(0), 0));
        assertEq(router.calls(), 1);
    }

    function test_revokeRequiresRootAndCannotReuseIdInSameGeneration() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        vm.expectRevert(Defi.Unauthorized.selector);
        vm.prank(account);
        defi.revokeSession(ID);
        _root(account, address(defi), abi.encodeCall(Defi.revokeSession, (ID)));
        _reject(op, "AA24 signature error");
        _rejectConfig(_config(ID), abi.encodePacked(Defi.InvalidConfig.selector));
    }

    function test_reinstallingHookInvalidatesAllPreviousSessions() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        _root(account, account, abi.encodeCall(IERC7579Account.uninstallModule, (4, address(defi), hex"04")));
        _reject(op, "AA24 signature error");
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (4, address(defi), _hookInit())));
        _create(account, _config(ID));
        _reject(op, "AA24 signature error");
        _handle(_signed(_route(0), 0));
    }

    function test_reinstallingValidatorChangesAdapterAndSessionGenerations() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        _root(account, account, abi.encodeCall(IERC7579Account.uninstallModule, (1, address(defi), hex"01")));
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (1, address(defi), hex"01")));
        _create(account, _config(ID));
        _reject(op, "AA24 signature error");
        _handle(_signed(_route(0), 0));
    }

    function test_forceReinstallingBothModulesInvalidatesAllPreviousSessions() public {
        PackedUserOperation memory op = _signed(_route(0), 0);
        _root(account, account, abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (4, address(defi), "")));
        _root(account, account, abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (1, address(defi), "")));
        _reject(op, "AA24 signature error");
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (1, address(defi), hex"01")));
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (4, address(defi), _hookInit())));

        // The new installation starts without sessions, even for an operation signed over its live context.
        _reject(op, "AA24 signature error");
        _reject(_signed(_route(0), 0), "AA24 signature error");
        _create(account, _config(ID));
        _reject(op, "AA24 signature error");
        _handle(_signed(_route(0), 0));
        assertEq(router.calls(), 1);
    }

    function test_unlockedSelfAndUnboundHookCallsRejected() public {
        vm.expectRevert(Defi.Unauthorized.selector);
        vm.prank(account);
        IERC7579Account(account)
            .execute(bytes32(0), abi.encodePacked(address(router), uint256(0), DefiFixtureRouter.disallowed.selector));
        vm.expectRevert(Defi.InactiveSession.selector);
        vm.prank(account);
        defi.preCheck(G.ENTRYPOINT, 0, "");
        _root(account, account, _single(address(router), 0, abi.encodeCall(DefiFixtureRouter.disallowed, ())));
        assertEq(router.calls(), 1);
    }
}

contract GlauxDefiSessionInputTest is DefiSessionFixture {
    function test_validatorRejectsMalformedUserOperations() public {
        PackedUserOperation memory op = _op(account, _route(0), 0);
        (bytes32 r, bytes32 vs) = vm.signCompact(SIGNER, defi.userOpDigest(account, ID, HASH));
        op.signature = abi.encodePacked(ID, r, vs);

        vm.prank(account);
        assertEq(uint160(defi.validateUserOp(op, HASH)), 0, "valid operation");

        op.sender = address(0);
        vm.prank(account);
        assertEq(defi.validateUserOp(op, HASH), 1, "sender mismatch");

        op.sender = account;
        op.nonce = 1 << 64;
        vm.prank(account);
        assertEq(defi.validateUserOp(op, HASH), 1, "nonzero nonce key");

        op.nonce = 0;
        op.signature = bytes.concat(op.signature, hex"00");
        vm.prank(account);
        assertEq(defi.validateUserOp(op, HASH), 1, "trailing signature byte");
    }
}

contract GlauxDefiSessionGuardsTest is DefiSessionFixture {
    function test_metadataAndModuleTypeTags() public {
        assertTrue(defi.supportsGlauxNamespace());
        assertFalse(defi.isModuleType(2));
        assertFalse(defi.supportsInterface(0xffffffff));
        assertEq(defi.isValidSignatureWithSender(account, HASH, ""), bytes4(0xffffffff));
        failed(address(defi), abi.encodeCall(Defi.onInstall, ("")), Defi.InvalidModuleTypeTag.selector);
        failed(address(defi), abi.encodeCall(Defi.onInstall, (hex"02")), Defi.InvalidModuleTypeTag.selector);
        failed(address(defi), abi.encodeCall(Defi.onUninstall, (hex"02")), Defi.InvalidModuleTypeTag.selector);
        failed(address(defi), abi.encodeCall(Defi.onUninstall, (hex"0100")), Defi.InvalidModuleTypeTag.selector);
    }

    function test_installRequiresAdapterContextPinAndBaseCore() public {
        bytes memory install = abi.encodeCall(Defi.onInstall, (hex"01"));
        _rejectRoot(address(defi), install, Defi.InvalidInstallation.selector);

        uint256 state = GlauxAccount(payable(account)).state();
        setWord(account, G.STATE_SLOT, state | G.LOCK | G.UPGRADED);
        vm.prank(account);
        failed(address(defi), install, Defi.Unauthorized.selector);
        setWord(account, G.STATE_SLOT, state);

        vm.store(account, bytes32(G.MODULE_HASH_SLOT), bytes32(0));
        vm.prank(account);
        failed(address(defi), install, Defi.InvalidInstallation.selector);
    }

    function test_malformedInitDataAndGuardianRejected() public {
        _root(account, account, abi.encodeCall(IERC7579Account.uninstallModule, (4, address(defi), hex"04")));
        _root(account, account, abi.encodeCall(IERC7579Account.uninstallModule, (1, address(defi), hex"01")));
        _rejectInstall(1, hex"0100");
        _rejectInstall(4, hex"04");
        _rejectInstall(4, bytes.concat(hex"04", abi.encode(address(0))));
        _rejectInstall(4, bytes.concat(hex"04", abi.encode(account)));
    }

    function _rejectInstall(uint256 typeId, bytes memory data) private {
        bytes memory install = abi.encodeCall(IERC7579Account.installModule, (typeId, address(defi), data));
        _rejectRoot(account, install, Defi.InvalidConfig.selector);
    }

    function test_freezeBlocksRefreezeCreationAndHookAdmission() public {
        bytes memory freeze = abi.encodeCall(Defi.emergencyFreeze, (account));
        vm.prank(GUARDIAN);
        invoke(address(defi), freeze);
        vm.prank(GUARDIAN);
        failed(address(defi), freeze, Defi.Frozen.selector);

        bytes memory create = abi.encodeCall(Defi.createSession, (_config(bytes32(uint256(2)))));
        _rejectRoot(address(defi), create, Defi.Frozen.selector);
        vm.prank(account);
        failed(address(defi), abi.encodeCall(Defi.preCheck, (G.ENTRYPOINT, 0, "")), Defi.Frozen.selector);
    }

    function test_unknownRevocationAndDuplicatePermissionRejected() public {
        bytes memory revoke = abi.encodeCall(Defi.revokeSession, (bytes32(uint256(2))));
        _rejectRoot(address(defi), revoke, Defi.InactiveSession.selector);
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.permissions[1] = config.permissions[0];
        _rejectConfig(config, abi.encodePacked(Defi.InvalidConfig.selector));
    }

    function test_hookRejectsForeignSendersValueAndContext() public {
        // An installed executor or a fallback caller reaches the hook with its own address as the sender.
        vm.prank(account);
        failed(address(defi), abi.encodeCall(Defi.preCheck, (address(0xBAD), 0, "")), Defi.Unauthorized.selector);
        vm.prank(account);
        failed(address(defi), abi.encodeCall(Defi.preCheck, (G.ENTRYPOINT, 1, "")), Defi.Unauthorized.selector);
        vm.prank(account);
        failed(address(defi), abi.encodeCall(Defi.postCheck, (hex"01")), Defi.StateChanged.selector);
    }

    function test_hookRejectsUnsupportedModeWithBoundSession() public {
        bytes memory data = _route(0);
        data[5] = 0x01;
        failed(address(this), abi.encodeCall(this.chargeThenCheck, (data)), Defi.UnsupportedCall.selector);
    }

    /// @dev One external call keeps both steps in the same transaction when the profile isolates top-level calls.
    function chargeThenCheck(bytes calldata data) external {
        PackedUserOperation memory op;
        vm.prank(account);
        uint256 key = defi.executionGasCost(ID, op);
        vm.prank(account);
        defi.chargeExecution(ID, 0, key);
        vm.prank(account);
        defi.preCheck(G.ENTRYPOINT, 0, data);
    }
}

contract GlauxDefiSessionExecutionTest is DefiSessionFixture {
    function setUp() public override {
        super.setUp();
        address driver = vm.deployCode("GlauxDefiSessionValidator.t.sol:DefiExecutionDriver");
        vm.etch(G.ENTRYPOINT, driver.code);
    }

    function _blocked(bytes memory step, bytes4 errorSelector) private {
        PackedUserOperation memory op = _op(account, _route(0), 0);
        _sign(op, ID, HASH, SIGNER);
        assertEq(DefiExecutionDriver(G.ENTRYPOINT).validateThenExecute(op, HASH, step), abi.encodePacked(errorSelector));
    }

    function test_freezeBetweenValidationAndExecution() public {
        _blocked(abi.encodeCall(this.freezeStep, ()), Defi.Frozen.selector);
        assertEq(router.calls(), 0);
    }

    function freezeStep() external {
        require(msg.sender == G.ENTRYPOINT);
        vm.prank(GUARDIAN);
        defi.emergencyFreeze(account);
    }

    function test_frozenTicketCannotAuthorizeReplacementSessionAfterUnfreeze() public {
        _blocked(abi.encodeCall(this.replaceAfterFreezeStep, ()), Defi.StateChanged.selector);
        assertEq(router.calls(), 0);
    }

    function replaceAfterFreezeStep() external {
        require(msg.sender == G.ENTRYPOINT);
        vm.prank(GUARDIAN);
        defi.emergencyFreeze(account);
        _root(account, address(defi), abi.encodeCall(Defi.unfreeze, ()));
        Defi.SessionConfig memory replacement = _config(ID);
        replacement.signer = vm.addr(SIGNER + 1);
        _create(account, replacement);
    }

    function test_pendingTicketCannotAuthorizeSessionAfterHookReinstall() public {
        _blocked(abi.encodeCall(this.reinstallHookStep, ()), Defi.StateChanged.selector);
        assertEq(router.calls(), 0);
    }

    function reinstallHookStep() external {
        require(msg.sender == G.ENTRYPOINT);
        _root(account, account, abi.encodeCall(IERC7579Account.uninstallModule, (4, address(defi), hex"04")));
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (4, address(defi), _hookInit())));
        _create(account, _config(ID));
    }

    function test_expiryBetweenValidationAndExecution() public {
        _blocked(abi.encodeCall(this.expireStep, ()), Defi.InactiveSession.selector);
        assertEq(router.calls(), 0);
    }

    function expireStep() external {
        require(msg.sender == G.ENTRYPOINT);
        vm.warp(UNTIL + 1);
    }

    function test_delegationBetweenValidationAndExecution() public {
        _blocked(abi.encodeCall(this.delegateStep, ()), Defi.PolicyViolation.selector);
    }

    function delegateStep() external {
        require(msg.sender == G.ENTRYPOINT);
        vm.etch(address(router), abi.encodePacked(hex"ef0100", address(_deployRouter())));
    }

    function test_targetInstalledAsModuleBetweenValidationAndExecution() public {
        address target = vm.deployCode("GlauxDefiSessionValidator.sol:GlauxDefiSessionValidator");
        Defi.SessionConfig memory config = _config(bytes32(uint256(2)));
        config.permissions[0] = Defi.Permission(target, Defi.revokeSession.selector);
        _create(account, config);
        PackedUserOperation memory op =
            _op(account, _single(target, 0, abi.encodeCall(Defi.revokeSession, (config.id))), 0);
        _sign(op, config.id, HASH, SIGNER);
        bytes memory step = abi.encodeCall(this.installTargetStep, (target));
        assertEq(
            DefiExecutionDriver(G.ENTRYPOINT).validateThenExecute(op, HASH, step),
            abi.encodeWithSelector(Defi.ForbiddenTarget.selector, target)
        );
    }

    function installTargetStep(address target) external {
        require(msg.sender == G.ENTRYPOINT);
        _root(account, account, abi.encodeCall(IERC7579Account.installModule, (1, target, hex"01")));
    }

    function test_forceRemovingHookBetweenValidationAndExecution() public {
        _blocked(abi.encodeCall(this.removeHookStep, ()), Defi.InvalidInstallation.selector);
        assertEq(router.calls(), 0);
    }

    function removeHookStep() external {
        require(msg.sender == G.ENTRYPOINT);
        _root(account, account, abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (4, address(defi), "")));
    }

    function test_wrappedExecutionTicketIsSingleUse() public {
        PackedUserOperation memory op = _op(account, _route(0), 0);
        _sign(op, ID, HASH, SIGNER);
        assertEq(
            DefiExecutionDriver(G.ENTRYPOINT).executeTwice(op, HASH),
            abi.encodePacked(Glaux7579Adapter.InvalidTicket.selector)
        );
        assertEq(router.calls(), 1);
    }
}

contract GlauxDefiSessionMigrationTest is MigraPreseedKit {
    function test_migraGatesInstallationAndDiscardsClassicalSessions() public {
        Defi defi = Defi(vm.deployCode("GlauxDefiSessionValidator.sol:GlauxDefiSessionValidator"));
        address adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        address router = vm.deployCode("GlauxDefiSessionValidator.t.sol:DefiFixtureRouter");
        bytes32 salt = keccak256("post-MIGRA salt");
        ModuleInit[] memory list = new ModuleInit[](2);
        list[0] = ModuleInit(1, address(defi), address(defi).codehash, hex"01");
        list[1] =
            ModuleInit(4, address(defi), address(defi).codehash, bytes.concat(hex"04", abi.encode(address(0x600D))));
        bytes32 initsHash = keccak256(abi.encode(list));

        Defi.SessionConfig memory c;
        c.id = keccak256("prior session");
        c.signer = vm.addr(12345);
        c.validUntil = UNTIL;
        c.maxCalls = 1;
        c.permissions = new Defi.Permission[](1);
        c.permissions[0] = Defi.Permission(router, DefiFixtureRouter.route.selector);
        bytes32 classicalNs = _seedClassicalSession(adapter, salt, list, defi, c);

        bytes32 opening = keccak256(abi.encode("glaux.7579.bootstrap.v2", salt, initsHash));
        migrate(adapter, activationPolicy(block.chainid, opening));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        Glaux7579Adapter(payable(a)).validatorContext(address(defi));
        _rejectStaleAdministration(defi, c);
        Glaux7579Adapter(payable(a)).bootstrapModules(salt, list);
        (bytes32 liveNs,) = Glaux7579Adapter(payable(a)).validatorContext(address(defi));
        assertNotEq(liveNs, classicalNs);
        assertEq(_validateSession(defi, c.id, router), 1);
        _createWithReserve(defi, c);
        assertEq(_validateSession(defi, c.id, router), uint256(UNTIL) << 160);
    }

    function _rejectStaleAdministration(Defi defi, Defi.SessionConfig memory c) private {
        uint256 st = GlauxAccount(payable(a)).state();
        setWord(a, G.STATE_SLOT, st | G.LOCK);
        bytes32 id = c.id;
        c.id = keccak256("stale namespace cannot accept a fresh ID");
        vm.expectRevert(Defi.InvalidInstallation.selector);
        vm.prank(a);
        defi.createSession(c);
        c.id = id;
        setWord(a, G.STATE_SLOT, st);
    }

    function _createWithReserve(Defi defi, Defi.SessionConfig memory c) private {
        bytes memory data = abi.encodeCall(Defi.createSession, (c));
        uint32 gasLimit = 1_000_000;
        bytes32 callHash = keccak256(abi.encode(G.CALL_TYPEHASH, address(defi), uint256(0), gasLimit, keccak256(data)));
        uint64 nonce = uint64(GlauxState.nonceOf(GlauxAccount(payable(a)).state()));
        bytes32 digest = GlauxDigest.pqSpendDigestFor(a, root, nonce, UNTIL, keccak256(abi.encode(callHash)));
        bytes memory head = abi.encodePacked(G.SEL_PQ_SPEND, UNTIL, pq(), pair(digest));
        invoke(a, abi.encodePacked(head, uint8(1), address(defi), uint8(0), gasLimit, uint24(data.length), data));
    }

    function _validateSession(Defi defi, bytes32 id, address router) private returns (uint256) {
        (bytes32 ns, uint64 generation) = Glaux7579Adapter(payable(a)).validatorContext(address(defi));
        PackedUserOperation memory op;
        op.sender = a;
        op.callData = abi.encodeCall(
            IERC7579Account.execute,
            (bytes32(0), abi.encodePacked(router, uint256(0), DefiFixtureRouter.route.selector, bytes32(uint256(1))))
        );
        bytes32 hash = keccak256("migration op");
        (bytes32 r, bytes32 vs) = vm.signCompact(12345, defi.userOpDigest(a, id, hash));
        op.signature = abi.encodePacked(address(defi), ns, generation, id, r, vs);
        vm.prank(G.ENTRYPOINT);
        return GlauxAccount(payable(a)).validateUserOp(op, hash, 0);
    }

    function _seedClassicalSession(
        address adapter,
        bytes32 salt,
        ModuleInit[] memory list,
        Defi defi,
        Defi.SessionConfig memory c
    ) private returns (bytes32 ns) {
        // Use the fixture's guarded account words as test setup to model the hostile delegatecall.
        uint256 st = GlauxAccount(payable(a)).state();
        address vandal = address(uint160(uint256(vm.load(a, bytes32(G.MODULE_SLOT)))));
        bytes32 classicalPolicy = keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(list))));
        setWord(a, G.MODULE_SLOT, GlauxState.packModule(adapter, 1));
        vm.store(a, bytes32(G.MODULE_HASH_SLOT), adapter.codehash);
        vm.store(a, bytes32(G.INIT_POLICY_SLOT), classicalPolicy);
        Glaux7579Adapter(payable(a)).bootstrapModules(salt, list);
        setWord(a, G.STATE_SLOT, st | G.LOCK);
        vm.prank(a);
        defi.createSession(c);
        setWord(a, G.STATE_SLOT, st);
        assertEq(uint160(_validateSession(defi, c.id, c.permissions[0].target)), 0);
        ns = defi.installedValidatorNs(a);
        setWord(a, G.MODULE_SLOT, GlauxState.packModule(vandal, 1));
        vm.store(a, bytes32(G.MODULE_HASH_SLOT), vandal.codehash);
        vm.store(a, bytes32(G.INIT_POLICY_SLOT), bytes32(0));
    }
}
