// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigrationFixture} from "./Eip7851VmHarness.sol";
import {GlauxAccount} from "../../../src/GlauxAccount.sol";
import {GlauxSlhVerifier} from "../../../src/GlauxSlhVerifier.sol";
import {IERC7579Account, ModuleInit} from "../../../src/interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../../../src/interfaces/PackedUserOperation.sol";
import {GlauxActivation} from "../../../src/lib/GlauxActivation.sol";
import {GlauxCommit} from "../../../src/lib/GlauxCommit.sol";
import "../../../src/lib/GlauxConstants.sol" as G;
import {GlauxDigest as D} from "../../../src/lib/GlauxDigest.sol";
import {Glaux7579Adapter} from "../../../src/modules/Glaux7579Adapter.sol";
import {
    DailyAssetLimit,
    DailyCall,
    DailyConfig,
    DailyPayload,
    DailyRule,
    GlauxPqDailyModule,
    IDailyPqVerifier
} from "../../../src/modules/GlauxPqDailyModule.sol";
import {
    GlauxPqPolicyModule,
    IPqPolicyVerifier,
    PolicyConfig,
    PolicyRule
} from "../../../src/modules/GlauxPqPolicyModule.sol";

/// @dev Accepts any signature for the pre-seeded signer set so only GlauxActivation stands in the way.
contract AcceptAllEip7851Verifier is IDailyPqVerifier, IPqPolicyVerifier {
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

/// @dev Minimal namespace-aware executor used to verify pre-migration adapter storage isolation.
contract Eip7851ExecutorThief {
    receive() external payable {}

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 2;
    }

    function onInstall(bytes calldata) external pure {}

    function steal(address account) external {
        IERC7579Account(account).executeFromExecutor(bytes32(0), abi.encodePacked(address(this), uint256(0.5 ether)));
    }
}

/// @notice Regression tests proving EIP-7851-migrated EOAs require post-migration activation while native PQ clones do not.
contract Glaux7851ActivationPreseedTest is MigrationFixture {
    uint40 private constant UNTIL = 2_000_000_000;
    bytes32 private constant OPENING = keccak256("eip7851 post-migration owner secret");
    bytes32 private constant SALT = keccak256("eip7851 7579 bootstrap secret");
    address private constant PAYEE = address(0x1001);

    address private verifier;
    bytes32 private pqRoot;
    bytes private pqOpening;
    bytes32 private pk0;
    bytes32 private pk1;

    function setUp() public override {
        super.setUp();
        vm.warp(1_700_000_000);
        verifier = address(new AcceptAllEip7851Verifier());
        pqRoot = bytes32(_vector("root"));
        bytes memory canary = _vector("canary");
        pqOpening = _slice(canary, 9, G.PQ_OPENING_LEN);
        pk0 = bytes32(_slice(canary, 9 + G.PQ_OPENING_LEN + 1, 32));
        pk1 = bytes32(_slice(canary, 9 + G.PQ_OPENING_LEN + 1 + 32 + G.SLH_SIG_LEN + 1, 32));
    }

    function _slice(bytes memory data, uint256 start, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = data[start + i];
        }
    }

    function _deployDaily() private returns (address) {
        DailyRule[] memory rules = new DailyRule[](1);
        rules[0] = DailyRule(address(0), bytes4(0), PAYEE, 1 ether, 1 ether);
        DailyConfig memory config = DailyConfig(verifier, address(0), 1, 1, 1 days, 1 ether, 1 ether);
        return vm.deployCode("GlauxPqDailyModule.sol:GlauxPqDailyModule", abi.encode(config, rules));
    }

    function _deployPolicy() private returns (address) {
        PolicyRule[] memory rules = new PolicyRule[](2);
        rules[0] = PolicyRule(address(0), address(0), 1 ether);
        rules[1] = PolicyRule(address(0), PAYEE, 1 ether);
        PolicyConfig memory config = PolicyConfig(verifier, 1 ether, 1 ether, 1 hours, 1 days);
        return vm.deployCode("GlauxPqPolicyModule.sol:GlauxPqPolicyModule", abi.encode(config, rules));
    }

    function _keys(string memory label) private pure returns (bytes32[] memory k) {
        k = new bytes32[](1);
        k[0] = keccak256(bytes(label));
    }

    function _dailyOp(address account, bytes32[] memory signers) private view returns (PackedUserOperation memory op) {
        DailyPayload memory p;
        p.validUntil = uint40(block.timestamp + 1 hours);
        p.calls = new DailyCall[](1);
        p.calls[0] = DailyCall(PAYEE, 0.5 ether, "");
        p.limits = new DailyAssetLimit[](1);
        p.limits[0] = DailyAssetLimit(address(0), bytes4(0), PAYEE, 0.5 ether);
        op.sender = account;
        op.callData = abi.encodeCall(GlauxPqDailyModule.executeDaily, (p));
        op.signature = bytes.concat(hex"00", abi.encode(signers, bytes("")));
    }

    function _proof(uint8 i, bytes32 pk, bytes32 digest) private returns (bytes memory) {
        bytes memory sig = new bytes(G.SLH_SIG_LEN);
        vm.mockCall(
            V,
            abi.encodeCall(GlauxSlhVerifier.verifyPure, (abi.encodePacked(pk), "", abi.encodePacked(digest), sig)),
            abi.encode(true)
        );
        return abi.encodePacked(i, pk, sig);
    }

    function _pair(bytes32 digest) private returns (bytes memory) {
        return bytes.concat(_proof(0, pk0, digest), _proof(1, pk1, digest));
    }

    function _setPqModule(address account, address m, uint32 epoch, bytes32 policy) private {
        bytes32 d = D.pqModuleDigestFor(account, pqRoot, epoch, m, m.codehash, policy);
        invoke(account, abi.encodePacked(G.SEL_PQ_MODULE, pqOpening, m, m.codehash, policy, _pair(d)));
        moduleRecord(account, m, epoch, m.codehash, policy);
    }

    function _reserveSelfCall(address account, uint64 nonce, bytes memory data) private {
        uint32 budget = 2_000_000;
        bytes32 call_ = keccak256(abi.encode(G.CALL_TYPEHASH, account, uint256(0), budget, keccak256(data)));
        bytes32 d = D.pqSpendDigestFor(account, pqRoot, nonce, UNTIL, keccak256(abi.encode(call_)));
        bytes memory head = abi.encodePacked(G.SEL_PQ_SPEND, UNTIL, pqOpening, _pair(d));
        invoke(account, abi.encodePacked(head, uint8(1), account, uint8(0), budget, uint24(data.length), data));
    }

    function _activationPolicy(address account, bytes32 opening) private view returns (bytes32) {
        return keccak256(abi.encode("glaux.module.activation.v1", block.chainid, account, opening));
    }

    function _openingSlot() private pure returns (bytes32) {
        return keccak256("glaux.module.activation.opening.v1");
    }

    function _validateDaily(address account, PackedUserOperation memory op) private returns (uint256) {
        vm.prank(G.ENTRYPOINT);
        return GlauxPqDailyModule(account).validateUserOp(op, bytes32(0), 0);
    }

    /// @notice Pre-migration EOA storage in epoch 1 (both signer root and max generation) must not carry over after EIP-7851 migration.
    function test_preseededDailyStorageBlockedAfterEip7851Migration() public {
        address module = _deployDaily();
        bytes32[] memory planted = _keys("pre-migration thief");
        bytes32 plantedRoot = keccak256(abi.encode(planted));

        // Simulate an earlier EIP-7702 delegate pre-seeding GlauxPqDailyModule epoch-1 slots before migration.
        bytes32 rootSlot = keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), bytes32(uint256(1))));
        bytes32 genSlot = keccak256(abi.encode(keccak256("glaux.pqDaily.authorityGeneration"), bytes32(uint256(1))));
        vm.store(A, rootSlot, plantedRoot);
        vm.store(A, genSlot, bytes32(uint256(type(uint64).max)));
        vm.store(A, _openingSlot(), keccak256("wrong guess"));

        _migrate(_vector("birth"));
        assertEq(GlauxAccount(payable(A)).state() & G.ROTATED, 0);
        assertTrue(GlauxAccount(payable(A)).isPqMode());

        bytes32 policy = _activationPolicy(A, OPENING);
        _setPqModule(A, module, 1, policy);

        // Before activation, validateUserOp with the pre-seeded signer set must revert NotActivated.
        PackedUserOperation memory thiefOp = _dailyOp(A, planted);
        vm.prank(G.ENTRYPOINT);
        failed(
            A,
            abi.encodeCall(GlauxPqDailyModule.validateUserOp, (thiefOp, bytes32(0), 0)),
            GlauxActivation.NotActivated.selector
        );
        failed(
            A,
            abi.encodeCall(GlauxPqDailyModule.activate, (keccak256("wrong guess"))),
            GlauxActivation.NotActivated.selector
        );

        // Legitimate post-migration activation isolates pre-migration slots cleanly.
        GlauxPqDailyModule(A).activate(OPENING);
        vm.prank(G.ENTRYPOINT);
        failed(
            A,
            abi.encodeCall(GlauxPqDailyModule.validateUserOp, (thiefOp, bytes32(0), 0)),
            GlauxPqDailyModule.NotConfigured.selector
        );

        // Installing signers succeeds despite the pre-seeded type(uint64).max generation in bare epoch 1.
        bytes32[] memory owned = _keys("post-migration owner");
        _reserveSelfCall(A, 1, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (owned)));
        assertEq(_validateDaily(A, thiefOp), 1);
        assertEq(uint160(_validateDaily(A, _dailyOp(A, owned))), 0);
    }

    /// @notice Pre-migration EOA storage in GlauxPqPolicyModule epoch-1 slots is isolated after EIP-7851 migration.
    function test_preseededPolicyStorageBlockedAfterEip7851Migration() public {
        address module = _deployPolicy();
        bytes32 planted = keccak256("pre-migration thief authority");

        vm.store(A, keccak256(abi.encode(keccak256("glaux.pqPolicy.authority"), bytes32(uint256(1)))), planted);
        vm.store(A, keccak256(abi.encode(keccak256("glaux.pqPolicy.frozen"), bytes32(uint256(1)))), bytes32(uint256(1)));
        vm.store(
            A,
            keccak256(abi.encode(keccak256("glaux.pqPolicy.authorityGeneration"), bytes32(uint256(1)))),
            bytes32(uint256(type(uint64).max))
        );

        _migrate(_vector("birth"));
        bytes32 policy = _activationPolicy(A, OPENING);
        _setPqModule(A, module, 1, policy);

        failed(A, abi.encodeCall(GlauxPqPolicyModule.policyState, ()), GlauxActivation.NotActivated.selector);

        GlauxPqPolicyModule(A).activate(OPENING);
        (uint32 epoch, uint64 generation, bytes32 authority, bool frozen) = GlauxPqPolicyModule(A).policyState();
        assertEq(epoch, 1);
        assertEq(generation, 0);
        assertEq(authority, bytes32(0));
        assertFalse(frozen);

        bytes32 owned = keccak256("post-migration owner authority");
        _reserveSelfCall(A, 1, abi.encodeCall(GlauxPqPolicyModule.setAuthority, (owned)));
        (, generation, authority,) = GlauxPqPolicyModule(A).policyState();
        assertEq(generation, 1);
        assertEq(authority, owned);
    }

    /// @notice Pre-migration v1 adapter storage on an EOA cannot grant executor authority after EIP-7851 migration.
    function test_preseeded7579AdapterBlockedAfterEip7851Migration() public {
        address adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        Eip7851ExecutorThief thief = new Eip7851ExecutorThief();
        ModuleInit[] memory emptyInits = new ModuleInit[](0);
        bytes32 opening = keccak256(abi.encode("glaux.7579.bootstrap.v2", SALT, keccak256(abi.encode(emptyInits))));
        bytes32 policy = _activationPolicy(A, opening);

        // Pre-seed the v1 namespace that migrated() == false would have selected.
        bytes32 legacyNs = keccak256(abi.encode("erc7579.glaux.v1", true, uint32(1), policy));
        bytes32 slot = keccak256(abi.encode(address(thief), keccak256(abi.encode(uint256(2), legacyNs))));
        vm.store(A, slot, address(thief).codehash);

        _migrate(_vector("birth"));
        _setPqModule(A, adapter, 1, policy);

        failed(address(thief), abi.encodeCall(Eip7851ExecutorThief.steal, (A)), Glaux7579Adapter.InvalidPolicy.selector);

        Glaux7579Adapter(payable(A)).bootstrapModules(SALT, emptyInits);
        assertFalse(IERC7579Account(A).isModuleInstalled(2, address(thief), ""));
        failed(address(thief), abi.encodeCall(Eip7851ExecutorThief.steal, (A)), Glaux7579Adapter.InvalidModule.selector);
    }

    /// @notice Native n = 0 CREATE2 clones (non-0xef01 bytecode, ROTATED == 0) still do not require activate().
    function test_nativePqCloneRemainsUnmigratedAndWorksWithoutActivate() public {
        address daily = _deployDaily();
        address nativeClone = clone(bytes32("native-pq-only"));
        assertTrue(bytes2(nativeClone.code) != 0xef01);

        // Native n = 0 PQ birth state: ANCHORED | MODE_PQ, ROTATED clear, initPolicyHash zero.
        setWord(nativeClone, G.STATE_SLOT, G.ANCHORED | G.MODE_PQ);
        setWord(nativeClone, G.PQ_ROOT_SLOT, uint256(pqRoot));
        setWord(nativeClone, G.MODULE_SLOT, uint256(uint160(daily)) | (uint256(1) << 160));
        setWord(nativeClone, G.MODULE_HASH_SLOT, uint256(daily.codehash));
        setWord(nativeClone, G.INIT_POLICY_SLOT, 0);

        bytes32[] memory owned = _keys("native pq owner");
        _reserveSelfCall(nativeClone, 0, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (owned)));
        assertEq(uint160(_validateDaily(nativeClone, _dailyOp(nativeClone, owned))), 0);

        // Native n = 0 clone also keeps using the v1 7579 bootstrap path without v2 activation.
        address adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        ModuleInit[] memory emptyInits = new ModuleInit[](0);
        bytes32 v1Policy = keccak256(abi.encode("glaux.7579.bootstrap.v1", SALT, keccak256(abi.encode(emptyInits))));
        _setPqModule(nativeClone, adapter, 2, v1Policy);
        Glaux7579Adapter(payable(nativeClone)).bootstrapModules(SALT, emptyInits);
        assertFalse(IERC7579Account(nativeClone).isModuleInstalled(2, address(0x1234), ""));
    }
}
