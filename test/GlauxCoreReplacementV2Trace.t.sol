// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {CurveFixture} from "./GlauxCoreReplacementV2.t.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import "../src/lib/GlauxConstants.sol" as G;

contract GlauxCoreReplacementV2TraceTest is CurveFixture {
    function testValidationOpcodeTrace() public {
        PackedUserOperation memory op = prefundOperation();
        vm.startDebugTraceRecording();
        vm.prank(G.ENTRYPOINT);
        uint256 data = GlauxAccount(payable(a)).validateUserOp(op, HASH, 1 ether);
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertEq(data, uint256(UNTIL) << 160);
        uint256 hops;
        for (uint256 i; i < steps.length; ++i) {
            require(steps[i].opcode != 0x42, "timestamp");
            if (steps[i].opcode == 0xf4) {
                address dst = address(uint160(steps[i].stack[1]));
                assertEq(dst, hops++ == 0 ? IMPL : core);
            }
        }
        assertEq(hops, 2);
    }
}
