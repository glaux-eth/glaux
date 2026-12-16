// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../../src/lib/GlauxState.sol";
import {GlauxAccount} from "../../../src/GlauxAccount.sol";
import {MigrationFixture, Eip7851VmHarness} from "./Eip7851VmHarness.sol";
import {Glaux7851AccountFactsLens as Lens} from "../../../src/modules/Glaux7851AccountFactsLens.sol";
import {
    GlauxPqAccountFactsLens as Base,
    UnsupportedAccount,
    ProbeGasTooLow,
    IGlauxAccountPqViews as Views
} from "../../../src/modules/GlauxPqAccountFactsLens.sol";

contract ShadowLens is Lens {
    Eip7851VmHarness private immutable HOST;

    constructor(Base base, Eip7851VmHarness host, bytes32 pin) Lens(base, pin) {
        HOST = host;
    }

    function _indicator(address account) internal view override returns (bytes memory) {
        return HOST.raw(account);
    }
}

// Foundry rejects non-7702 versions and truncated 0xef01 code at etch time.
// Escape that prefix without changing the length checked by the production lens.
contract DetectorLens is Lens {
    constructor(Base base, bytes32 pin) Lens(base, pin) {}

    function _indicator(address account) internal view override returns (bytes memory code) {
        code = super._indicator(account);
        if (bytes2(code) == 0xee01) code[0] = 0xef;
    }
}

contract CustomShell {
    function install(Eip7851VmHarness host, address anchor, address module, bytes32 root) external {
        GlauxState.storeState(G.ANCHORED | G.MODE_PQ);
        GlauxState.storePqRoot(root);
        GlauxState.storeModule(module, 1, module.codehash);
        // Model the terminal SETSELFDELEGATE (0xa7) with the harness journal.
        (bool ok,) = address(host).call(abi.encode(anchor));
        require(ok);
    }
}

contract Glaux7851LensTest is MigrationFixture {
    Lens internal lens;
    Base internal base;

    function setUp() public override {
        super.setUp();
        base = Base(vm.deployCode("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsLens", abi.encode(IMPL)));
        lens = Lens(
            vm.deployCode("Glaux7851AccountFactsLens.sol:Glaux7851AccountFactsLens", abi.encode(base, VOUCH.codehash))
        );
    }

    function test_preWrittenModule() public {
        lens = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host, VOUCH.codehash)));
        vm.etch(SHELL, type(CustomShell).runtimeCode);
        CustomShell(A).install(host, anchor, SHELL, bytes32(_vector("root")));
        host.endTransaction(A);
        assertTrue(lens.isEcdsaDisabled(A));
        assertTrue(GlauxAccount(payable(A)).isPqMode());
        _unsupported();
        vm.store(A, bytes32(G.MODULE_HASH_SLOT), VOUCH.codehash);
        _unsupported();
    }

    function _unsupported() private {
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
        vm.expectRevert(UnsupportedAccount.selector);
        lens.factsOf(A);
    }

    function test_pinnedModuleAndProbes() public {
        lens = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host, VOUCH.codehash)));
        _migrate(_moduleVector("moduleBirth"));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.PostQuantumOnly));
        vm.mockCall(A, abi.encodeCall(GlauxAccount.module, ()), abi.encode(VOUCH));
        _unsupported();
        vm.clearMockedCalls();
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ | G.UPGRADED));
        _unsupported();
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.MODE_PQ));
        _unsupported();
    }

    function test_zeroPin() public {
        vm.expectRevert(G.BadConfig.selector);
        new Lens(base, 0);
    }

    function test_liveShadowAndBase() public {
        Lens shadow = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host, VOUCH.codehash)));
        assertFalse(lens.isEcdsaDisabled(A));
        assertEq(uint8(lens.labelOf(anchor)), uint8(Base.PqAccountLabel.Classical));
        assertEq(keccak256(abi.encode(lens.factsOf(anchor))), keccak256(abi.encode(base.factsOf(anchor))));
        assertEq(uint8(lens.labelOf(address(0))), uint8(Base.PqAccountLabel.NotStated));
        _migrate(_vector("birth"));
        assertTrue(shadow.isEcdsaDisabled(A));
        (Base.PqAccountLabel label, Base.PqAccountFacts memory direct) = shadow.getPqAccountFacts(A);
        assertEq(uint8(label), uint8(Base.PqAccountLabel.PostQuantumOnly));
        assertEq(direct.pqKeyCommitment, bytes32(_vector("root")));
        assertEq(uint8(shadow.labelOf(A)), uint8(Base.PqAccountLabel.PostQuantumOnly));
        Base.PqAccountFacts memory facts = shadow.factsOf(A);
        assertEq(facts.pqKeyCommitment, bytes32(_vector("root")));
        assertEq(facts.pqScheme, "SLH-DSA-SHA2-128s");
        assertEq(facts.upgradeAuthorities[0], A);
        assertEq(facts.classicalAuthorities.length, 0);
        assertEq(facts.classicalCosigners.length, 0);
        assertEq(facts.pqKeyIndex, 0);
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.Classical));
        vm.expectRevert(UnsupportedAccount.selector);
        lens.factsOf(A);
    }

    function _flip(address target) private {
        vm.prank(A);
        invoke(address(host), abi.encode(target));
        host.endTransaction(A);
    }

    function test_eip7851DetectorCases() public {
        string memory json = vm.readFile("test/vectors/eip7851/detector-cases.json");
        string[] memory cases = vm.parseJsonKeys(json, ".cases");
        assertEq(cases.length, 9);
        lens = Lens(vm.deployCode("Glaux7851Lens.t.sol:DetectorLens", abi.encode(base, VOUCH.codehash)));
        for (uint256 i; i < cases.length; ++i) {
            string memory path = string.concat(".cases.", cases[i]);
            bytes memory code = vm.parseJsonBytes(json, string.concat(path, ".code"));
            address account = address(uint160(0x785100 + i));
            // Keep the live 7702 designator visible to the base lens.
            if (bytes2(code) == 0xef01 && (code.length != 23 || bytes3(code) != 0xef0100)) code[0] = 0xee;
            vm.etch(account, code);
            bool disabled = vm.parseJsonBool(json, string.concat(path, ".expected.ecdsaDisabled"));
            assertEq(lens.isEcdsaDisabled(account), disabled, cases[i]);
            // Neither disabled delegate in the fixture is a pinned Glaux clone.
            bool delegated = vm.parseJsonBool(json, string.concat(path, ".expected.callsExecuteDelegate"));
            Base.PqAccountLabel label =
                delegated && !disabled ? Base.PqAccountLabel.Classical : Base.PqAccountLabel.NotStated;
            assertEq(uint8(lens.labelOf(account)), uint8(label), cases[i]);
        }
    }

    function test_rawIndicators() public {
        vm.etch(address(77), abi.encodePacked(hex"ef0201", anchor, hex"00"));
        assertFalse(lens.isEcdsaDisabled(address(77)));
        lens = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host, VOUCH.codehash)));
        _flip(VOUCH);
        assertTrue(lens.isEcdsaDisabled(A));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
        _flip(anchor);
        assertTrue(lens.isEcdsaDisabled(A));
        vm.store(A, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED));
        bytes memory mode = abi.encodeCall(Views.isPqMode, ());
        bytes memory root = abi.encodeCall(Views.pqRoot, ());
        vm.mockCall(A, mode, hex"01");
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
        vm.mockCall(A, mode, abi.encode(true));
        vm.mockCall(A, root, abi.encode(bytes32(0)));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
        vm.mockCall(A, mode, abi.encode(false));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.Classical));
        vm.mockCall(A, mode, abi.encode(true));
        vm.mockCall(A, root, abi.encode(bytes32("root")));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.PostQuantumOnly));
        vm.expectRevert(ProbeGasTooLow.selector);
        lens.labelOf{gas: 80000}(A);
        vm.etch(IMPL, hex"00");
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
    }
}
