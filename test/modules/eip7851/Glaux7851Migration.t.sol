// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigrationFixture, Glaux7851MigrationSim} from "./Eip7851VmHarness.sol";
import {GlauxAccount} from "../../../src/GlauxAccount.sol";
import {GlauxChecks} from "../../../src/GlauxChecks.sol";
import {Glaux7851Migration, Glaux7851Shell} from "../../../src/modules/Glaux7851Migration.sol";
import "../../../src/lib/GlauxConstants.sol" as G;

contract Glaux7851MigrationTest is MigrationFixture {
    function test_realMigrationAndRelayedSpend() public {
        _migrate(_vector("birth"));
        assertFalse(host.canOriginate(A));
        assertFalse(host.authorize(A, address(123)));
        assertEq(GlauxAccount(payable(A)).state(), G.ANCHORED | G.MODE_PQ | 1);
        (bool ok,) = A.call{value: 1}("");
        assertTrue(ok);
        failed(A, abi.encodePacked(G.SEL_INIT), G.BadState.selector);
        failed(A, abi.encodePacked(G.SEL_SPEND), G.BadState.selector);
        bytes memory spend = _vector("transfer");
        vm.prank(address(0x9876));
        invoke(A, spend);
        assertEq(A.balance, 1 ether + 1 - 12345);
        assertEq(address(0xBEEF).balance, 12345);
        assertEq(GlauxAccount(payable(A)).state(), G.ANCHORED | G.MODE_PQ | 2);
    }
}

contract MigrationStateTest is MigrationFixture {
    function test_dirtySlots() public {
        uint256[8] memory slots = [
            G.STATE_SLOT,
            G.PQ_ROOT_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.INIT_POLICY_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PUBLISHED_SLOT
        ];
        for (uint256 i; i < 8; i++) {
            setWord(A, slots[i], type(uint256).max);
        }
        _migrate(_vector("birth"));
        assertEq(GlauxAccount(payable(A)).state(), G.ANCHORED | G.MODE_PQ | 1);
        assertEq(GlauxAccount(payable(A)).pqRoot(), bytes32(_vector("root")));
        for (uint256 i = 2; i < 8; i++) {
            assertEq(vm.load(A, bytes32(slots[i])), bytes32(0));
        }
    }

    function test_vouchAtBirth() public {
        _migrate(_moduleVector("moduleBirth"));
        moduleRecord(A, VOUCH, 1, VOUCH.codehash, 0);
    }

    function test_installLater() public {
        _migrate(_vector("birth"));
        invoke(A, _moduleVector("install"));
        moduleRecord(A, VOUCH, 1, VOUCH.codehash, 0);
    }

    function test_prefixGas() public {
        _simulation(address(0));
        bytes memory data = _packet(_vector("birth"), _vector("canary"));
        vm.prank(A);
        invoke(A, data);
        uint256 gasUsed = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("migration through STOP", gasUsed);
        emit log_named_uint("migration with modeled SETSELFDELEGATE", gasUsed + 9100);
        // Use --isolate for transaction gas including calldata. The optimized run also budgets
        // one non-refunded 7702 authorization if the shell is installed in this transaction.
        emit log_named_uint("including one authorization before refunds", gasUsed + 9100 + 25000);
        // Unoptimized coverage has a different verifier and gas profile.
        if (IMPL.code.length <= 24576) assertLt(gasUsed + 9100 + 25000, 16_777_216);
        assertEq(vm.load(A, bytes32(G.STATE_SLOT)), bytes32(G.ANCHORED | G.MODE_PQ | 1));
    }
}

contract MigrationBirthTest is MigrationFixture {
    function _reject(bytes memory birth, bytes4 error) private {
        bytes memory data = _packet(birth, _vector("canary"));
        vm.prank(A);
        failed(A, data, error);
        assertEq(host.pending(A), address(0));
        assertEq(vm.load(A, bytes32(G.STATE_SLOT)), bytes32(0));
    }

    function test_birthGrammar() public {
        bytes memory birth = _vector("birth");
        _reject(bytes.concat(birth, hex"00"), G.BadEncoding.selector);
        birth[0] = 0x03;
        _reject(birth, G.BadEncoding.selector);
        birth[0] = 0;
        birth[4] = 0x02;
        _reject(birth, G.BadConfig.selector);
        birth[4] = 0x01;
        birth[133] = 0x01;
        _reject(birth, G.BadConfig.selector);
    }

    function test_oneKeyAndDuplicates() public {
        bytes memory birth = _vector("birth");
        assembly ("memory-safe") { mstore(add(birth, 69), mload(add(birth, 37))) }
        _reject(birth, G.BadConfig.selector);
        assembly ("memory-safe") {
            mstore(add(birth, 69), 0)
            mstore(birth, 8138)
        }
        _reject(birth, G.BadConfig.selector);
    }

    function test_moduleRestrictions() public {
        bytes memory birth = _vector("birth");
        birth[248] = 0x01;
        _reject(birth, G.BadConfig.selector);
        birth = _moduleVector("moduleBirth");
        birth[248] = 0x01;
        _reject(birth, G.BadConfig.selector);
        birth[248] = 0;
        birth[185] ^= 0x01;
        _reject(birth, G.BadConfig.selector);
        birth[185] ^= 0x01;
        birth[184] ^= 0x01;
        _reject(birth, G.BadConfig.selector);
    }

    function test_badPossession() public {
        bytes memory birth = _vector("birth");
        birth[birth.length - 1] ^= 0x01;
        _reject(birth, G.BadAuth.selector);
    }

    function test_zeroVerdict() public {
        vm.mockCall(C, abi.encodePacked(GlauxChecks.checkBirthProofs.selector), abi.encode(uint256(0)));
        _reject(_vector("birth"), G.BadState.selector);
    }
}

contract MigrationCanaryTest is MigrationFixture {
    function _reject(bytes memory canary, bytes4 error) private {
        bytes memory data = _packet(_vector("birth"), canary);
        setWord(A, G.STATE_SLOT, 777);
        vm.prank(A);
        failed(A, data, error);
        assertEq(host.pending(A), address(0));
        assertEq(vm.load(A, bytes32(G.STATE_SLOT)), bytes32(uint256(777)));
    }

    function test_noCalls() public {
        _reject(_vector("transfer"), G.BadEncoding.selector);
        bytes memory canary = _vector("canary");
        canary[canary.length - 1] = 0x01;
        _reject(canary, G.BadEncoding.selector);
        canary[canary.length - 1] = 0;
        canary[0] ^= 0x01;
        _reject(canary, G.BadEncoding.selector);
    }

    function test_rootExpiryAndChain() public {
        bytes memory canary = _vector("canary");
        canary[13] ^= 0x01;
        _reject(canary, G.BadState.selector);
        canary[13] ^= 0x01;
        vm.warp(2_000_000_001);
        _reject(canary, G.BadState.selector);
        vm.warp(100);
        vm.chainId(31338);
        _reject(canary, G.BadState.selector);
    }

    function test_readbackAndNonce() public {
        vm.mockCall(anchor, abi.encodeCall(GlauxAccount.pqRoot, ()), abi.encode(bytes32(0)));
        _reject(_vector("canary"), G.BadState.selector);
        vm.clearMockedCalls();
        vm.mockCall(anchor, abi.encodePacked(G.SEL_PQ_SPEND), "");
        _reject(_vector("canary"), G.BadState.selector);
    }
}

contract MigrationGuardsTest is MigrationFixture {
    function test_selfAndShell() public {
        bytes memory data = _packet(_vector("birth"), _vector("canary"));
        vm.prank(logic);
        failed(logic, data, G.BadAuth.selector);
        (bool success, bytes memory reply) = A.call(data);
        assertFalse(success);
        assertEq(reply.length, 0);
        vm.etch(A, abi.encodePacked(hex"ef0100", logic));
        failed(A, data, G.BadAuth.selector);
        vm.prank(A);
        failed(A, data, G.BadState.selector);
        vm.etch(A, abi.encodePacked(hex"ef0100", SHELL));
        vm.etch(SHELL, bytes.concat(SHELL.code, hex"00"));
        vm.prank(A);
        failed(A, data, G.BadState.selector);
    }

    function test_envelope() public {
        bytes[4] memory bad = [bytes(hex"01"), bytes(hex"02000100"), bytes(hex"010000"), bytes(hex"01ffff00")];
        for (uint256 i; i < 4; i++) {
            vm.prank(A);
            failed(A, abi.encodeCall(Glaux7851Migration.migrate, (bad[i])), G.BadEncoding.selector);
        }
    }

    function test_pins() public {
        address[4] memory pins = [IMPL, C, anchor, VOUCH];
        bytes memory data = _packet(_vector("birth"), _vector("canary"));
        for (uint256 i; i < 4; i++) {
            bytes memory saved = pins[i].code;
            vm.etch(pins[i], bytes.concat(saved, hex"00"));
            vm.prank(A);
            failed(A, data, G.BadState.selector);
            vm.etch(pins[i], saved);
        }
    }

    function test_badDeployment() public {
        bytes memory code = vm.getCode("Glaux7851Migration.sol:Glaux7851Migration");
        address other = vm.deployCode("Glaux8151VouchModule.sol:Glaux8151VouchModule", abi.encode(C, C.codehash));
        bytes[5] memory cases = [
            abi.encode(IMPL, C, anchor, address(0), SHELL),
            abi.encode(IMPL, C, anchor, other, SHELL),
            abi.encode(address(0), C, anchor, VOUCH, SHELL),
            abi.encode(IMPL, C, anchor, VOUCH, address(0)),
            abi.encode(IMPL, C, address(0xBEEF), VOUCH, SHELL)
        ];
        for (uint256 i; i < cases.length; i++) {
            bytes memory init = bytes.concat(code, cases[i]);
            address deployed;
            assembly ("memory-safe") { deployed := create(0, add(init, 32), mload(init)) }
            assertEq(deployed, address(0));
        }
    }

    function test_productionShellPin() public {
        address production = address(new Glaux7851Shell(logic, anchor));
        assertEq(Glaux7851MigrationSim(logic).productionShellHash(), production.codehash);
        assertNotEq(SHELL.codehash, production.codehash);
    }

    function test_productionPreforkRollback() public {
        logic = vm.deployCode("Glaux7851Migration.sol:Glaux7851Migration", abi.encode(IMPL, C, anchor, VOUCH, SHELL));
        address production = address(new Glaux7851Shell(logic, anchor));
        vm.etch(SHELL, production.code);
        (bool ok,) = A.call{value: 1}("");
        assertTrue(ok);
        bytes memory data = _packet(_vector("birth"), _vector("canary"));
        vm.expectCall(anchor, _vector("canary"));
        vm.prank(A);
        bytes memory result;
        (ok, result) = A.call{gas: 16_700_000}(data);
        assertFalse(ok);
        assertEq(result.length, 0);
        assertEq(vm.load(A, bytes32(G.STATE_SLOT)), bytes32(0));
        assertEq(vm.load(A, bytes32(G.PQ_ROOT_SLOT)), bytes32(0));
        assertEq(A.code, abi.encodePacked(hex"ef0100", SHELL));
    }
}
