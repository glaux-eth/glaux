// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigraPreseedKit} from "../base/MigraPreseedKit.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxActivation} from "../../src/lib/GlauxActivation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {
    DailyAssetLimit,
    DailyCall,
    DailyConfig,
    DailyPayload,
    DailyRule,
    GlauxPqDailyModule,
    IDailyPqVerifier
} from "../../src/modules/GlauxPqDailyModule.sol";
import {
    GlauxPqPolicyModule,
    IPqPolicyVerifier,
    PolicyConfig,
    PolicyRule
} from "../../src/modules/GlauxPqPolicyModule.sol";

/// @dev Stands for a correct verifier: the thief really does hold the keys of the signer set that it planted.
contract AcceptAllModuleVerifier is IDailyPqVerifier, IPqPolicyVerifier {
    function verifyDailyAuthorization(uint32, bytes32, bytes32[] calldata, uint256, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.verifyDailyAuthorization.selector;
    }

    function verifyPolicyOperation(bytes32, bytes32, bytes calldata) external pure returns (bytes4) {
        return this.verifyPolicyOperation.selector;
    }
}

/// @notice P2-1: signer sets written before MIGRA must give no authority after it.
contract GlauxPqModulePreseedTest is MigraPreseedKit {
    bytes32 private constant OPENING = keccak256("owner secret, revealed only by activate");
    address private constant PAYEE = address(0x1001);

    address private verifier;

    function setUp() public override {
        super.setUp();
        vm.warp(1_700_000_000);
        verifier = address(new AcceptAllModuleVerifier());
    }

    function deployDaily() private returns (address) {
        DailyRule[] memory rules = new DailyRule[](1);
        rules[0] = DailyRule(address(0), bytes4(0), PAYEE, 1 ether, 1 ether);
        DailyConfig memory config = DailyConfig(verifier, address(0), 1, 1, 1 days, 1 ether, 1 ether);
        return vm.deployCode("GlauxPqDailyModule.sol:GlauxPqDailyModule", abi.encode(config, rules));
    }

    function deployPolicy() private returns (address) {
        PolicyRule[] memory rules = new PolicyRule[](2);
        rules[0] = PolicyRule(address(0), address(0), 1 ether);
        rules[1] = PolicyRule(address(0), PAYEE, 1 ether);
        PolicyConfig memory config = PolicyConfig(verifier, 1 ether, 1 ether, 1 hours, 1 days);
        return vm.deployCode("GlauxPqPolicyModule.sol:GlauxPqPolicyModule", abi.encode(config, rules));
    }

    function keys(string memory label) private pure returns (bytes32[] memory k) {
        k = new bytes32[](1);
        k[0] = keccak256(bytes(label));
    }

    /// @dev A zero-price daily operation signed by the holders of `signers`.
    function dailyOperation(bytes32[] memory signers) private view returns (PackedUserOperation memory op) {
        DailyPayload memory p;
        p.validUntil = uint40(block.timestamp + 1 hours);
        p.calls = new DailyCall[](1);
        p.calls[0] = DailyCall(PAYEE, 1 ether, "");
        p.limits = new DailyAssetLimit[](1);
        p.limits[0] = DailyAssetLimit(address(0), bytes4(0), PAYEE, 1 ether);
        op.sender = a;
        op.callData = abi.encodeCall(GlauxPqDailyModule.executeDaily, (p));
        op.signature = bytes.concat(hex"00", abi.encode(signers, bytes("")));
    }

    function validate(PackedUserOperation memory op) private returns (uint256) {
        vm.prank(G.ENTRYPOINT);
        return GlauxPqDailyModule(a).validateUserOp(op, 0, 0);
    }

    function expectInactive(PackedUserOperation memory op) private {
        vm.prank(G.ENTRYPOINT);
        failed(
            a,
            abi.encodeCall(GlauxPqDailyModule.validateUserOp, (op, bytes32(0), 0)),
            GlauxActivation.NotActivated.selector
        );
    }

    /// @dev Keying by the policy hash would not help: `policy` is as public as the epoch once MIGRA is pending.
    function testPreseededDailySignersHaveNoAuthorityAfterMigra() public {
        address module = deployDaily();
        bytes32[] memory planted = keys("thief");
        bytes32 plantedRoot = keccak256(abi.encode(planted));
        bytes32 rootTag = keccak256("glaux.pqDaily.signerSetRoot");
        bytes32 policy = activationPolicy(block.chainid, OPENING);
        seed(keccak256(abi.encode(rootTag, MIGRA_EPOCH)), plantedRoot);
        seed(keccak256(abi.encode(rootTag, MIGRA_EPOCH, policy)), plantedRoot);
        seed(openingSlot(), keccak256("guess"));

        migrate(module, policy);
        PackedUserOperation memory op = dailyOperation(planted);
        expectInactive(op);
        failed(
            a, abi.encodeCall(GlauxPqDailyModule.activate, (keccak256("guess"))), GlauxActivation.NotActivated.selector
        );

        GlauxPqDailyModule(a).activate(OPENING);
        vm.prank(G.ENTRYPOINT);
        failed(
            a,
            abi.encodeCall(GlauxPqDailyModule.validateUserOp, (op, bytes32(0), 0)),
            GlauxPqDailyModule.NotConfigured.selector
        );

        // Only the set installed by the reserve validates.
        bytes32[] memory owned = keys("owner");
        reserveSelfCall(0, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (owned)));
        assertEq(validate(op), 1);
        assertEq(uint160(validate(dailyOperation(owned))), 0);
    }

    function testPreseededPolicyAuthorityIsNotLoadedAfterMigra() public {
        address module = deployPolicy();
        bytes32 planted = keccak256("thief authority");
        bytes32 policy = activationPolicy(block.chainid, OPENING);
        seed(keccak256(abi.encode(keccak256("glaux.pqPolicy.authority"), MIGRA_EPOCH)), planted);

        migrate(module, policy);
        bytes memory view_ = abi.encodeCall(GlauxPqPolicyModule.policyState, ());
        failed(a, view_, GlauxActivation.NotActivated.selector);

        GlauxPqPolicyModule(a).activate(OPENING);
        (uint32 epoch, uint64 generation, bytes32 authority, bool frozen) = GlauxPqPolicyModule(a).policyState();
        assertEq(epoch, MIGRA_EPOCH);
        assertEq(generation, 0);
        assertEq(authority, bytes32(0));
        assertFalse(frozen);

        bytes32 owned = keccak256("owner authority");
        reserveSelfCall(0, abi.encodeCall(GlauxPqPolicyModule.setAuthority, (owned)));
        (, generation, authority,) = GlauxPqPolicyModule(a).policyState();
        assertEq(generation, 1);
        assertEq(authority, owned);
    }

    /// @notice An opening revealed on one chain does not activate the copy on another.
    function testActivationBindsTheChain() public {
        address module = deployPolicy();
        bytes32 policy = activationPolicy(block.chainid, OPENING);
        vm.chainId(block.chainid + 1);
        seed(openingSlot(), OPENING);
        migrate(module, policy);
        failed(a, abi.encodeCall(GlauxPqPolicyModule.activate, (OPENING)), GlauxActivation.NotActivated.selector);
        failed(a, abi.encodeCall(GlauxPqPolicyModule.policyState, ()), GlauxActivation.NotActivated.selector);
    }
}
