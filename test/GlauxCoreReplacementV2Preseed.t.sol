// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigraPreseedKit} from "./base/MigraPreseedKit.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {GlauxCommit} from "../src/lib/GlauxCommit.sol";
import {GlauxDigest as D} from "../src/lib/GlauxDigest.sol";
import "../src/lib/GlauxConstants.sol" as G;
import "../src/upgrades/GlauxCoreReplacementV2.sol" as U;

/// @dev Accepts every proof.
contract AcceptAllVerifier is U.IPqCoreVerifier {
    function verifyCoreSpend(uint8, bytes32, bytes32, uint8, bytes calldata) external pure returns (bytes4) {
        return this.verifyCoreSpend.selector;
    }

    function verifyCoreMessage(uint8, bytes32, bytes32, uint8, bytes calldata) external pure returns (bytes4) {
        return this.verifyCoreMessage.selector;
    }
}

/// @notice P1-2: extension state written before the upgrade must give no authority under the replacement core.
contract GlauxCoreReplacementV2PreseedTest is MigraPreseedKit {
    // The account slots that held the extension record before it moved to the storage of the replacement core.
    bytes32 private constant WORD = bytes32(uint256(keccak256("glaux.v2.pqExt.word")) - 1);
    bytes32 private constant VERIFIER_HASH = bytes32(uint256(keccak256("glaux.v2.pqExt.verifierHash")) - 1);
    bytes32 private constant KEYS_ROOT = bytes32(uint256(keccak256("glaux.v2.pqExt.keysRoot")) - 1);
    bytes32 private constant BOUND_ROOT = bytes32(uint256(keccak256("glaux.v2.pqExt.boundPqRoot")) - 1);
    bytes32 private constant KEYS = keccak256("extension keys");
    address private constant THIEF = address(0x7117ef);
    uint8 private constant SCHEME = 9;
    uint8 private constant THRESHOLD = 2;

    address private core;
    address private verifier;

    function setUp() public override {
        super.setUp();
        core = vm.deployCode("GlauxCoreReplacementV2.sol:GlauxCoreReplacementV2", abi.encode(F, C, V));
        verifier = address(new AcceptAllVerifier());
    }

    function seedExtension(uint32 extEpoch) private {
        uint256 word = uint160(verifier) | uint256(SCHEME) << 160 | uint256(extEpoch) << 168 | uint256(THRESHOLD) << 200;
        seed(WORD, bytes32(word));
        seed(VERIFIER_HASH, verifier.codehash);
        seed(KEYS_ROOT, KEYS);
        seed(BOUND_ROOT, root);
    }

    /// @dev One ether to THIEF, authorized only by whatever verifier the account has enrolled.
    function theft() private pure returns (bytes memory) {
        bytes memory calls = abi.encodePacked(uint8(1), THIEF, uint8(8), uint64(1 ether), uint32(100_000), uint24(0));
        return abi.encodePacked(U.SEL_V2_PQ_SPEND, UNTIL, uint24(1), hex"00", calls);
    }

    function assertRefused() private {
        failed(a, theft(), G.BadState.selector);
        assertEq(THIEF.balance, 0);
        assertEq(a.balance, 5 ether);
    }

    function extension() private view returns (bool active, uint32 extEpoch) {
        (active,,,, extEpoch,,,) = U.GlauxCoreReplacementV2(payable(a)).v2PqExtension();
    }

    /// @dev Last word of the registry record. Called by signature so that this file also builds against the old source.
    function registeredRoot(bytes32 pqRoot) private returns (bytes32 bound) {
        bytes memory record = invoke(core, abi.encodeWithSignature("v2ExtensionOf(address,bytes32)", a, pqRoot));
        assertEq(record.length, 7 * 32);
        assembly ("memory-safe") { bound := mload(add(record, 224)) }
    }

    function enrollment(uint32 n, bytes32 pqRoot, bytes memory opening, bool signed) private returns (bytes memory) {
        bytes32 d = D.wrapFor(
            a,
            keccak256(
                abi.encode(U.V2_ENROLL_PQ_EXT_TYPEHASH, pqRoot, n, verifier, verifier.codehash, SCHEME, THRESHOLD, KEYS)
            )
        );
        bytes memory head =
            abi.encodePacked(U.SEL_V2_ENROLL_PQ_EXT, n, verifier, verifier.codehash, SCHEME, THRESHOLD, KEYS);
        bytes memory zero = new bytes(G.SLH_SIG_LEN);
        bytes memory proofs = signed
            ? pair(d)
            : abi.encodePacked(uint8(0), bytes32(uint256(1)), zero, uint8(1), bytes32(uint256(2)), zero);
        return bytes.concat(head, opening, proofs);
    }

    /// @notice The reported exploit, with MIGRA before the upgrade.
    function testPreseededVerifierHasNoAuthorityAfterMigraAndUpgrade() public {
        seedExtension(1);
        migrate(address(0), 0);
        upgrade(core, 1);
        (bool active, uint32 extEpoch) = extension();
        assertFalse(active);
        assertEq(extEpoch, 0);
        assertRefused();
    }

    /// @notice The same slots, with the upgrade before MIGRA.
    function testPreseededVerifierHasNoAuthorityAfterUpgradeAndMigra() public {
        seedExtension(1);
        upgrade(core, 1);
        bytes32 d = D.wrapFor(a, keccak256(abi.encode(G.MIGRA_TYPEHASH, root, address(0), bytes32(0), bytes32(0))));
        invoke(a, abi.encodePacked(G.SEL_MIGRA, hex"00", pq(), address(0), bytes32(0), bytes32(0), pair(d)));
        assertRefused();
    }

    /// @notice A planted epoch of uint32.max must not stop the reserve from enrolling its own verifier.
    function testPreseededEpochCannotLockOutEnrollment() public {
        seedExtension(type(uint32).max);
        migrate(address(0), 0);
        upgrade(core, 1);
        invoke(a, enrollment(1, root, pq(), true));
        (bool active, uint32 extEpoch) = extension();
        assertTrue(active);
        assertEq(extEpoch, 1);

        // Positive control: the same spend is accepted once the reserve has enrolled this verifier.
        invoke(a, theft());
        assertEq(THIEF.balance, 1 ether);
    }

    /// @notice Before the upgrade the hostile module can call the registry as the account. It still needs the PQ pair.
    function testRegistryRequiresReservePair() public {
        vm.mockCall(V, abi.encodePacked(GlauxSlhVerifier.verifyPure.selector), abi.encode(false));
        bytes memory wire = bytes.concat(enrollment(1, root, pq(), false), root);
        vm.prank(a);
        failed(core, wire, G.BadAuth.selector);

        // A pair of its own only opens a record under its own root.
        bytes32[4] memory own;
        own[0] = GlauxCommit.keyId(bytes32(uint256(1)));
        own[1] = GlauxCommit.keyId(bytes32(uint256(2)));
        own[2] = keccak256("thief key");
        bytes32 ownRoot = GlauxCommit.pqRoot(1, own);
        wire = bytes.concat(enrollment(1, ownRoot, abi.encodePacked(uint32(1), own), true), ownRoot);
        vm.prank(a);
        invoke(core, wire);
        assertEq(registeredRoot(ownRoot), ownRoot);
        assertEq(registeredRoot(root), bytes32(0));

        migrate(address(0), 0);
        upgrade(core, 1);
        assertRefused();
    }

    /// @notice An enrollment signed for one account cannot be registered by another caller.
    function testRegistryBindsTheCallingAccount() public {
        bytes memory wire = bytes.concat(enrollment(1, root, pq(), true), root);
        // Only the digest wrapped for `a` is mocked. The digest of another caller reaches the real verifier.
        vm.prank(address(0xbeef));
        failed(core, wire, G.BadAuth.selector);
        assertEq(registeredRoot(root), bytes32(0));

        // Positive control: the same bytes are accepted from the account that the reserve signed for.
        vm.prank(a);
        invoke(core, wire);
        assertEq(registeredRoot(root), root);

        failed(core, abi.encodePacked(U.SEL_V2_ENROLL_PQ_EXT), G.BadEncoding.selector);
    }

    /// @notice `_extension()` must fail closed with BadState if the registry staticcall reverts or returns short data.
    function testExtensionReadFailsClosedOnBadRegistryReply() public {
        migrate(address(0), 0);
        upgrade(core, 1);

        bytes memory query = abi.encodeWithSignature("v2ExtensionOf(address,bytes32)", a, root);
        vm.mockCallRevert(core, query, hex"");
        vm.expectRevert(G.BadState.selector);
        U.GlauxCoreReplacementV2(payable(a)).v2PqExtension();

        vm.clearMockedCalls();
        vm.mockCall(core, query, hex"00");
        vm.expectRevert(G.BadState.selector);
        U.GlauxCoreReplacementV2(payable(a)).v2PqExtension();
        vm.clearMockedCalls();
    }
}
