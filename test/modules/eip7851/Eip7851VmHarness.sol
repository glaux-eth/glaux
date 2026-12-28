// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {CoreTestBase} from "../../GlauxV060Core.t.sol";
import {GlauxEntry} from "../../../src/GlauxEntry.sol";
import {GlauxActivation} from "../../../src/lib/GlauxActivation.sol";
import {GlauxState} from "../../../src/lib/GlauxState.sol";
import {Glaux7851ShellCode, Glaux7851Migration} from "../../../src/modules/Glaux7851Migration.sol";
import {Glaux8151VouchModule} from "../../../src/modules/Glaux8151VouchModule.sol";

contract ActivationCodeProbe {
    function migrated() external view returns (bool) {
        return GlauxActivation.migrated(GlauxState.loadState());
    }
}

/// @dev local EVM simulation, not a fork activation. A real 7702 pointer supplies dispatch.
/// Only the raw code observed by the simulated protocol changes to ef0101.
contract Eip7851VmHarness {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    mapping(address => address) public pending;
    mapping(address => address) private disabled;
    mapping(address => uint256) public charged;

    function raw(address authority) public view returns (bytes memory) {
        address target = disabled[authority];
        if (target != address(0)) return abi.encodePacked(hex"ef0101", target);
        return authority.code;
    }

    function canOriginate(address authority) public view returns (bool) {
        bytes memory code = raw(authority);
        return code.length == 0 || (code.length == 23 && bytes3(code) == 0xef0100);
    }

    function authorize(address authority, address delegate) external returns (bool) {
        if (!canOriginate(authority)) return false;
        VM.etch(authority, abi.encodePacked(hex"ef0100", delegate));
        return true;
    }

    /// @dev CALL with one stack word. SSTORE enforces the static-context halt.
    /// The caller's rollback discards the journal. Gas here is a model, separate from host EVM overhead.
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length == 128) return _recover(input);
        address target = address(uint160(abi.decode(msg.data, (uint256))));
        bytes memory code = raw(msg.sender);
        if (target == address(0) || code.length != 23 || (bytes3(code) != 0xef0100 && bytes3(code) != 0xef0101)) {
            assembly ("memory-safe") { invalid() }
        }
        address previous = pending[msg.sender];
        if (previous == address(0)) previous = disabled[msg.sender];
        charged[msg.sender] += previous == target ? 100 : 9100;
        pending[msg.sender] = target;
        return "";
    }

    function endTransaction(address authority) external {
        address target = pending[authority];
        if (target == address(0)) return;
        disabled[authority] = target;
        delete pending[authority];
        VM.etch(authority, abi.encodePacked(hex"ef0100", target));
    }

    /// @dev Shape of precompile output, including successful calls with zero return bytes.
    function recover(bytes32 hash, uint256 v, bytes32 r, bytes32 s) external view returns (bytes memory) {
        (bool ok, bytes memory output) = address(this).staticcall(abi.encode(hash, v, r, s));
        require(ok);
        return output;
    }

    mapping(address => bytes32) private readers;

    function instrument(address authority) external {
        address target = disabled[authority];
        require(target != address(0));
        TransientReader reader = new TransientReader(target);
        readers[authority] = address(reader).codehash;
        VM.etch(authority, address(reader).code);
    }

    function _recover(bytes calldata input) private view returns (bytes memory) {
        (bool success, bytes memory result) = address(1).staticcall(input);
        require(success);
        if (result.length == 0) return "";
        address signer = abi.decode(result, (address));
        if (canOriginate(signer)) return result;
        if (signer.codehash != readers[signer]) return "";
        bytes32 slot = keccak256(abi.encodePacked(keccak256("EIP-8151 vouch"), input));
        // Only the instrumented account in the vouch tests has this host-side TLOAD window.
        (bool ok, bytes memory reply) = signer.staticcall(abi.encodeCall(TransientReader.readTransient, (slot)));
        if (ok && reply.length == 32 && abi.decode(reply, (uint256)) != 0) return result;
        return "";
    }
}

/// @dev Instrumentation solely for observing account-local EIP-1153 storage during a subcall.
contract TransientReader {
    address private immutable ANCHOR;

    constructor(address anchor) {
        ANCHOR = anchor;
    }

    function readTransient(bytes32 slot) external view returns (uint256 value) {
        assembly ("memory-safe") { value := tload(slot) }
    }

    fallback(bytes calldata data) external payable returns (bytes memory ret) {
        bool ok;
        (ok, ret) = ANCHOR.delegatecall(data);
        if (!ok) assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
    }
}

library SimulationShell {
    function code(address logic, address anchor, address host) internal pure returns (bytes memory) {
        bytes memory prefix = Glaux7851ShellCode.prefix(logic, anchor);
        // STOP costs zero. Use it for measuring the prefix without instrumentation overhead.
        if (host == address(0)) return bytes.concat(prefix, hex"00");
        // MSTORE the PUSH20 word, CALL the host, fail closed, or halt at pc 0xa3.
        return abi.encodePacked(prefix, hex"5f525f5f60205f5f73", host, hex"5af160a3575f5ffd5b00");
    }
}

contract Glaux7851MigrationSim is Glaux7851Migration {
    bytes32 private immutable SIM_HASH;

    constructor(address account, address checks, address anchor, address vouch, address shell, address host)
        Glaux7851Migration(account, checks, anchor, vouch, shell)
    {
        SIM_HASH = keccak256(SimulationShell.code(address(this), anchor, host));
    }

    function productionShellHash() external view returns (bytes32) {
        return super._expectedShellHash();
    }

    function _expectedShellHash() internal view override returns (bytes32) {
        return SIM_HASH;
    }
}

abstract contract MigrationFixture is CoreTestBase {
    address internal constant A = 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf;
    address internal constant VOUCH = address(0x8151);
    address internal constant SHELL = address(0x7851);
    address internal anchor;
    address internal logic;
    Eip7851VmHarness internal host;

    function setUp() public virtual override {
        super.setUp();
        vm.chainId(31337);
        vm.warp(100);
        anchor = clone(bytes32("anchor"));
        host = Eip7851VmHarness(vm.deployCode("Eip7851VmHarness.sol:Eip7851VmHarness"));
        deployCodeTo("Glaux8151VouchModule.sol:Glaux8151VouchModule", abi.encode(V, V.codehash), VOUCH);
        _simulation(address(host));
        require(host.authorize(A, SHELL));
        vm.deal(A, 1 ether);
    }

    function _simulation(address model) internal {
        logic = vm.deployCode(
            "Eip7851VmHarness.sol:Glaux7851MigrationSim", abi.encode(IMPL, C, anchor, VOUCH, SHELL, model)
        );
        vm.etch(SHELL, SimulationShell.code(logic, anchor, model));
    }

    function _vector(string memory name) internal view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile("test/vectors/eip7851/eip7851.json"), string.concat(".", name));
    }

    function _moduleVector(string memory name) internal view returns (bytes memory) {
        bytes memory birth = _vector("moduleBirth");
        bytes32 expected;
        assembly ("memory-safe") { expected := mload(add(birth, 217)) }
        return _vector(VOUCH.codehash == expected ? name : string.concat(name, "Coverage"));
    }

    function _packet(bytes memory birth, bytes memory canary) internal pure returns (bytes memory) {
        return
            abi.encodeCall(Glaux7851Migration.migrate, (abi.encodePacked(hex"01", uint16(birth.length), birth, canary)));
    }

    function _migrate(bytes memory birth) internal {
        bytes memory data = _packet(birth, _vector("canary"));
        vm.prank(A);
        assertEq(invoke(A, data).length, 0);
        assertEq(host.pending(A), anchor);
        assertEq(host.raw(A), abi.encodePacked(hex"ef0100", SHELL));
        host.endTransaction(A);
        assertEq(host.raw(A), abi.encodePacked(hex"ef0101", anchor));
    }
}
