// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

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

    constructor(Base base, Eip7851VmHarness host) Lens(base) {
        HOST = host;
    }

    function _indicator(address account) internal view override returns (bytes memory) {
        return HOST.raw(account);
    }
}

contract Glaux7851LensTest is MigrationFixture {
    Lens internal lens;
    Base internal base;

    function setUp() public override {
        super.setUp();
        base = Base(vm.deployCode("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsLens", abi.encode(IMPL)));
        lens = Lens(vm.deployCode("Glaux7851AccountFactsLens.sol:Glaux7851AccountFactsLens", abi.encode(base)));
    }

    function test_liveShadowAndBase() public {
        Lens shadow = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host)));
        assertFalse(lens.isEcdsaDisabled(A));
        assertEq(uint8(lens.labelOf(anchor)), uint8(Base.PqAccountLabel.Classical));
        assertEq(keccak256(abi.encode(lens.factsOf(anchor))), keccak256(abi.encode(base.factsOf(anchor))));
        assertEq(uint8(lens.labelOf(address(0))), uint8(Base.PqAccountLabel.NotStated));
        _migrate(_vector("birth"));
        assertTrue(shadow.isEcdsaDisabled(A));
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

    function test_rawIndicators() public {
        vm.etch(address(77), abi.encodePacked(hex"ef0201", anchor, hex"00"));
        assertFalse(lens.isEcdsaDisabled(address(77)));
        lens = Lens(vm.deployCode("Glaux7851Lens.t.sol:ShadowLens", abi.encode(base, host)));
        _flip(VOUCH);
        assertTrue(lens.isEcdsaDisabled(A));
        assertEq(uint8(lens.labelOf(A)), uint8(Base.PqAccountLabel.NotStated));
        _flip(anchor);
        assertTrue(lens.isEcdsaDisabled(A));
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
