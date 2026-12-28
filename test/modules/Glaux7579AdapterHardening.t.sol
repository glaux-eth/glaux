// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {HandlerMock, MockEntryPoint, ModuleFixture, RegistryMock, SmartSessionsMock} from "./Glaux7579Adapter.t.sol";
import {IERC7579Account, IUserOpExecution, ModuleInit} from "../../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {Glaux7579Adapter} from "../../src/modules/Glaux7579Adapter.sol";

/// @dev Exercise an adapter entry point with its authorized caller while another call holds the guard.
contract AdapterNestedCall {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function callAs(address account, address caller, bytes calldata payload) external {
        VM.prank(caller);
        (bool ok, bytes memory result) = account.call(payload);
        if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }

    function reenter(address account, address caller, bytes memory payload) public {
        bytes memory callback = abi.encodeCall(this.callAs, (account, caller, payload));
        VM.prank(account);
        IERC7579Account(account).execute(bytes32(0), abi.encodePacked(address(this), uint256(0), callback));
    }

    function reenterWithTicket(PackedUserOperation calldata op, bytes32 hash) external {
        require(MockEntryPoint(payable(G.ENTRYPOINT)).validate(op, hash, 0) == 0);
        reenter(op.sender, G.ENTRYPOINT, abi.encodeCall(IUserOpExecution.executeUserOp, (op, hash)));
    }
}

contract Glaux7579AdapterReentrancyTest is ModuleFixture {
    bytes32 private constant OP_HASH = keccak256("wrapped operation");
    AdapterNestedCall private callback;
    HandlerMock private handler;

    function setUp() public override {
        super.setUp();
        callback = new AdapterNestedCall();
        handler = new HandlerMock();
        ModuleInit[] memory inits = new ModuleInit[](3);
        inits[0] = _init(1, address(smart), "");
        inits[1] = _init(2, address(smart), "");
        inits[2] = _init(3, address(handler), abi.encodePacked(handler.write.selector, hex"00"));
        _configure(true, 1, inits);
    }

    function _rejectNested(address caller, bytes memory payload) private {
        vm.expectRevert(Glaux7579Adapter.Reentrant.selector);
        callback.reenter(address(account), caller, payload);
    }

    function _singleCall() private view returns (bytes memory) {
        return abi.encodePacked(address(target), uint256(0), target.ping.selector);
    }

    function testRejectsNestedExecute() public {
        bytes memory data = _singleCall();
        _rejectNested(address(account), abi.encodeCall(IERC7579Account.execute, (bytes32(0), data)));
        vm.prank(address(account));
        account.execute(bytes32(0), data);
        assertEq(target.calls(), 1);
    }

    function testRejectsNestedExecuteUserOpWithValidTicket() public {
        PackedUserOperation memory op = _generic(_native(abi.encodeCall(target.ping, ()), 0), true);
        vm.expectRevert(Glaux7579Adapter.Reentrant.selector);
        callback.reenterWithTicket(op, OP_HASH);
        assertEq(ep.run(op, OP_HASH, 0), 0);
        assertEq(target.calls(), 1);
    }

    function testRejectsNestedExecuteFromExecutor() public {
        bytes memory data = _singleCall();
        _rejectNested(address(smart), abi.encodeCall(IERC7579Account.executeFromExecutor, (bytes32(0), data)));
        vm.prank(address(smart));
        account.executeFromExecutor(bytes32(0), data);
        assertEq(target.calls(), 1);
    }

    function testRejectsNestedValidateUserOp() public {
        PackedUserOperation memory op = _generic(_native(abi.encodeCall(target.ping, ()), 0), false);
        _rejectNested(G.ENTRYPOINT, abi.encodeCall(Glaux7579Adapter.validateUserOp, (op, OP_HASH, 0)));
        assertEq(ep.validate(op, OP_HASH, 0), 0);
    }

    function testRejectsNestedBootstrapModules() public {
        ModuleInit[] memory inits = new ModuleInit[](1);
        SmartSessionsMock next = new SmartSessionsMock();
        inits[0] = _init(2, address(next), "");
        core.configure(address(impl), 2, true, _policy(SALT, inits));
        _rejectNested(address(this), abi.encodeCall(Glaux7579Adapter.bootstrapModules, (SALT, inits)));
        account.bootstrapModules(SALT, inits);
        assertTrue(account.isModuleInstalled(2, address(next), ""));
    }

    function testRejectsNestedInstallModule() public {
        SmartSessionsMock next = new SmartSessionsMock();
        bytes memory payload = abi.encodeCall(IERC7579Account.installModule, (2, address(next), ""));
        _rejectNested(address(account), payload);
        core.unlockedSelf(payload);
        assertTrue(account.isModuleInstalled(2, address(next), ""));
    }

    function testRejectsNestedUninstallModule() public {
        bytes memory payload = abi.encodeCall(IERC7579Account.uninstallModule, (2, address(smart), ""));
        _rejectNested(address(account), payload);
        core.unlockedSelf(payload);
        assertFalse(account.isModuleInstalled(2, address(smart), ""));
    }

    function testRejectsNestedForceUninstallModule() public {
        bytes memory payload = abi.encodeCall(Glaux7579Adapter.forceUninstallModule, (2, address(smart), ""));
        _rejectNested(address(account), payload);
        core.unlockedSelf(payload);
        assertFalse(account.isModuleInstalled(2, address(smart), ""));
    }

    function testRejectsNestedSetRegistry() public {
        RegistryMock registry = new RegistryMock();
        bytes memory payload = abi.encodeCall(Glaux7579Adapter.setRegistry, (address(registry)));
        _rejectNested(address(account), payload);
        core.unlockedSelf(payload);
        SmartSessionsMock next = new SmartSessionsMock();
        vm.expectCall(address(registry), abi.encodeCall(registry.check, (address(next), 2)), 1);
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, address(next), "")));
    }

    function testRejectsNestedSetAggregator() public {
        bytes memory payload = abi.encodeCall(Glaux7579Adapter.setAggregator, (address(smart), address(smart).codehash));
        _rejectNested(address(account), payload);
        core.unlockedSelf(payload);
        assertTrue(account.isAggregatorAuthorized(address(smart)));
    }

    function testRejectsNestedMutableFallback() public {
        _rejectNested(address(this), abi.encodeCall(handler.write, ()));
        HandlerMock(address(account)).write();
        assertEq(handler.lastSender(), address(this));
    }
}

contract Glaux7579AdapterDelegationTest is ModuleFixture {
    function _delegateTo(address implementation) private returns (address delegated) {
        delegated = makeAddr("delegated module or registry");
        bytes memory designator = abi.encodePacked(hex"ef0100", implementation);
        vm.etch(delegated, designator);
        assertEq(delegated.code, designator);
        assertEq(delegated.codehash, keccak256(designator));
    }

    function testRejectsDelegatedModuleEvenWithExactDesignatorPin() public {
        address delegated = _delegateTo(address(smart));
        assertTrue(SmartSessionsMock(delegated).isModuleType(2));

        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(2, delegated, "");
        core.configure(address(impl), 1, true, _policy(SALT, inits));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        account.bootstrapModules(SALT, inits);

        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, delegated, "")));
        assertFalse(account.isModuleInstalled(2, delegated, ""));
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, address(smart), "")));
        assertTrue(account.isModuleInstalled(2, address(smart), ""));
    }

    function testRejectsDelegatedRegistryEvenWithExactDesignatorPin() public {
        RegistryMock registry = new RegistryMock();
        address delegated = _delegateTo(address(registry));
        RegistryMock(delegated).check(address(smart), 2);

        _configure(true, 1, new ModuleInit[](0));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.unlockedSelf(abi.encodeCall(Glaux7579Adapter.setRegistry, (delegated)));

        core.unlockedSelf(abi.encodeCall(Glaux7579Adapter.setRegistry, (address(registry))));
        vm.expectCall(address(registry), abi.encodeCall(registry.check, (address(smart), 2)), 1);
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, address(smart), "")));
    }
}
