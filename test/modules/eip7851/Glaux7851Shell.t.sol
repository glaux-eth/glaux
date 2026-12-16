// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Glaux7851Shell, Glaux7851ShellCode} from "../../../src/modules/Glaux7851Migration.sol";
import {Glaux7851AccountFactsLens} from "../../../src/modules/Glaux7851AccountFactsLens.sol";
import {Glaux8151VouchModule} from "../../../src/modules/Glaux8151VouchModule.sol";
import {Eip7851VmHarness, SimulationShell} from "./Eip7851VmHarness.sol";

contract Glaux7851ShellTest is Test {
    function _walk(bytes memory code, bool shell) private pure {
        uint256 jumps;
        uint256 destinations;
        uint256 found;
        for (uint256 pc; pc < code.length; pc++) {
            uint256 op = uint8(code[pc]);
            if (op >= 0x60 && op <= 0x7f) {
                pc += op - 0x5f;
            } else if (op == 0xa7) {
                ++found;
                assertEq(pc, 0x7e);
            } else if (shell && op == 0x57) {
                assertEq(code[pc - 2], bytes1(0x60));
                uint256 target = uint8(code[pc - 1]);
                assertEq(code[target], bytes1(0x5b));
                jumps |= 1 << target;
            } else if (shell && op == 0x5b) {
                destinations |= 1 << pc;
            }
        }
        assertEq(found, shell ? 1 : 0);
        assertEq(destinations, jumps);
        if (shell) assertEq(jumps, (1 << 0x35) | (1 << 0x37) | (1 << 0x64) | (1 << 0x68));
    }

    function test_bytecode() public {
        address logic = address(0xa75b);
        address anchor = address(0x5ba7);
        bytes memory production = address(new Glaux7851Shell(logic, anchor)).code;
        bytes memory sim = SimulationShell.code(logic, anchor, address(this));
        assertEq(production.length, 127);
        for (uint256 i; i < 126; i++) {
            assertEq(production[i], sim[i]);
        }
        _walk(production, true);
        _walk(vm.getDeployedCode("Glaux7851Migration.sol:Glaux7851Migration"), false);
        _walk(vm.getDeployedCode("Glaux7851AccountFactsLens.sol:Glaux7851AccountFactsLens"), false);
        _walk(vm.getDeployedCode("Glaux8151VouchModule.sol:Glaux8151VouchModule"), false);
    }

    function test_shellReplyChecks() public {
        address logic = address(0x3333);
        address account = address(0x4444);
        vm.etch(account, SimulationShell.code(logic, address(1), address(0)));
        vm.etch(logic, hex"00");
        bytes memory magic = abi.encode(keccak256("glaux.eip7851.migrate.ok.v1"));
        for (uint256 i; i < 4; i++) {
            bytes memory data = abi.encode(i);
            if (i == 0) vm.mockCall(logic, data, abi.encode(bytes32(0)));
            if (i == 1) vm.mockCall(logic, data, bytes.concat(magic, hex"00"));
            if (i == 2) vm.mockCallRevert(logic, data, hex"123456");
            if (i == 3) vm.mockCall(logic, data, magic);
            vm.prank(account);
            (bool ok, bytes memory ret) = account.call(data);
            assertEq(ok, i == 3);
            assertEq(ret, i == 2 ? bytes(hex"123456") : bytes(""));
        }
    }
}

contract Eip7851VmTest is Test {
    Eip7851VmHarness internal host;
    address constant A = address(0xaaaa);

    function setUp() public {
        host = new Eip7851VmHarness();
    }

    function _attempt(uint256 item, bool readonly) private returns (bool ok) {
        vm.prank(A);
        bytes memory ret;
        if (readonly) (ok, ret) = address(host).staticcall{gas: 150000}(abi.encode(item));
        else (ok, ret) = address(host).call{gas: 150000}(abi.encode(item));
        assertEq(ret.length, 0);
    }

    function test_exceptionalHalts() public {
        assertFalse(_attempt(1, false));
        vm.etch(A, hex"0001");
        assertFalse(_attempt(1, false));
        vm.etch(A, abi.encodePacked(hex"ef0201", address(1)));
        assertFalse(_attempt(1, false));
        vm.etch(A, abi.encodePacked(hex"ef0100", address(1)));
        assertFalse(_attempt(1, true));
        assertFalse(_attempt(1 << 160, false));
        assertEq(host.pending(A), address(0));
    }

    function recordAndRevert() external {
        require(_attempt(123, false));
        revert("discard");
    }

    function test_replacementAndRollback() public {
        assertTrue(host.authorize(A, address(2)));
        assertTrue(_attempt((1 << 160) | 2, false));
        assertEq(host.charged(A), 9100);
        assertTrue(_attempt(2, false));
        assertEq(host.charged(A), 9200);
        vm.expectRevert("discard");
        this.recordAndRevert();
        assertEq(host.pending(A), address(2));
        assertTrue(_attempt(3, false));
        assertEq(host.raw(A), abi.encodePacked(hex"ef0100", address(2)));
        host.endTransaction(A);
        assertFalse(host.canOriginate(A));
        assertFalse(host.authorize(A, address(1)));
        assertTrue(_attempt(3, false));
        assertEq(host.charged(A), 18400);
        assertTrue(_attempt(4, false));
        host.endTransaction(A);
        assertEq(host.raw(A), abi.encodePacked(hex"ef0101", address(4)));
    }
}
