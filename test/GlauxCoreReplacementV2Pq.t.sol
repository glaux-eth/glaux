// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ReplacementFixture} from "./GlauxCoreReplacementV2.t.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {GlauxChecks} from "../src/GlauxChecks.sol";
import {GlauxSlhVerifier} from "../src/GlauxSlhVerifier.sol";
import {GlauxActivation} from "../src/lib/GlauxActivation.sol";
import {GlauxCommit} from "../src/lib/GlauxCommit.sol";
import {GlauxDigest as D} from "../src/lib/GlauxDigest.sol";
import {GlauxState} from "../src/lib/GlauxState.sol";
import "../src/lib/GlauxConstants.sol" as G;
import "../src/upgrades/GlauxCoreReplacementV2.sol" as U;

contract SchemeActivationFixture {
    function activate(bytes32 opening) external {
        if (!GlauxActivation.reveal(GlauxState.loadWord(G.INIT_POLICY_SLOT), opening)) {
            revert GlauxActivation.NotActivated();
        }
    }

    function activeSpace() external view returns (bytes32) {
        (, uint32 epoch) = GlauxState.unpackModule(uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT)));
        return GlauxActivation.space(epoch);
    }
}

// Stateless stand-in for a larger SLH parameter set. The test proof is the independently derived digest.
contract ExtensionVerifier is U.IPqCoreVerifier {
    function verifyCoreMessage(uint8 scheme, bytes32 d, bytes32 keys, uint8 threshold, bytes calldata proof)
        external
        pure
        returns (bytes4)
    {
        return valid(scheme, d, keys, threshold, proof) ? this.verifyCoreMessage.selector : bytes4(0);
    }

    function verifyCoreSpend(uint8 scheme, bytes32 d, bytes32 keys, uint8 threshold, bytes calldata proof)
        external
        pure
        returns (bytes4)
    {
        return valid(scheme, d, keys, threshold, proof) ? this.verifyCoreSpend.selector : bytes4(0);
    }

    function valid(uint8 scheme, bytes32 d, bytes32 keys, uint8 threshold, bytes calldata proof)
        private
        pure
        returns (bool)
    {
        return scheme == 9 && keys == keccak256("keys") && threshold == 2 && proof.length == 32 && bytes32(proof) == d;
    }
}

abstract contract ReserveFixture is ReplacementFixture {
    function certificate(bool classical) internal returns (bytes memory) {
        bytes memory old = classical ? opening() : pq();
        bytes32 prev = root;
        ids[2] = GlauxCommit.keyId(bytes32(uint256(3)));
        root = GlauxCommit.pqRoot(++epoch, ids);
        bytes32 change = wrap(keccak256(abi.encode(G.PQCERT_TYPEHASH, prev, root)));
        bytes32 addition = wrap(keccak256(abi.encode(G.PQCERTKEY_TYPEHASH, prev, root, uint8(2), ids[2])));
        return abi.encodePacked(hex"01", old, ids, pair(change), proof(2, addition));
    }

    /// @dev First of the three words that the replacement core keeps for this account under `pqRoot`.
    function recordSlot(bytes32 pqRoot) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(a, pqRoot)));
    }

    function rotate(bool classical) internal {
        guarded(bytes.concat(G.SEL_PQ_CERT, certificate(classical)));
        assertEq(read(G.PQ_ROOT_SLOT), root);
        (bool active,,,,,,,) = U.GlauxCoreReplacementV2(payable(a)).v2PqExtension();
        assertFalse(active);
    }
}

contract GlauxCoreReplacementV2ReserveTest is ReserveFixture {
    function testMigrationAndScheme() public {
        guarded(migration(MOD));
        checkScheme(1, POLICY);
        bytes32 d = D.pqModuleDigestFor(a, root, 2, MOD, MOD.codehash, HASH);
        guarded(abi.encodePacked(G.SEL_PQ_MODULE, pq(), MOD, MOD.codehash, HASH, pair(d)));
        checkScheme(2, HASH);
        d = D.pqSpendDigestFor(a, root, 7, UNTIL, keccak256(""));
        guarded(abi.encodePacked(G.SEL_PQ_SPEND, UNTIL, pq(), pair(d), hex"00"));
        assertEq(uint40(state()), 8);
    }

    function checkScheme(uint32 n, bytes32 policy) private view {
        assertEq(uint256(read(G.PQ_SCHEME_SLOT)), GlauxState.packModule(MOD, n));
        assertEq(read(G.PQ_SCHEME_HASH_SLOT), MOD.codehash);
        moduleRecord(a, core, 1, core.codehash, policy);
    }

    function testMigrationActivatesSchemeAndRotationRequiresNewOpening() public {
        address scheme = address(new SchemeActivationFixture());
        setWord(a, G.STATE_SLOT, state() | G.ROTATED);
        assertEq(state() & G.MODE_PQ, 0);
        assertEq(read(G.INIT_POLICY_SLOT), bytes32(0));

        bytes32 opening = keccak256("migration opening");
        bytes32 policy = activationPolicy(opening);
        guarded(migration(scheme, policy));
        assertEq(read(G.INIT_POLICY_SLOT), policy);
        bytes memory query = schemeCall(abi.encodeCall(SchemeActivationFixture.activeSpace, ()));
        bytes memory activate = schemeCall(abi.encodeCall(SchemeActivationFixture.activate, (opening)));
        failed(a, query, GlauxActivation.NotActivated.selector);
        guarded(activate);
        bytes32 initialSpace = abi.decode(invoke(a, query), (bytes32));

        bytes32 nextOpening = keccak256("rotation opening");
        bytes32 nextPolicy = activationPolicy(nextOpening);
        bytes32 d = D.pqModuleDigestFor(a, root, 2, scheme, scheme.codehash, nextPolicy);
        guarded(abi.encodePacked(G.SEL_PQ_MODULE, pq(), scheme, scheme.codehash, nextPolicy, pair(d)));
        assertEq(read(G.INIT_POLICY_SLOT), nextPolicy);
        failed(a, query, GlauxActivation.NotActivated.selector);
        failed(a, activate, GlauxActivation.NotActivated.selector);
        guarded(schemeCall(abi.encodeCall(SchemeActivationFixture.activate, (nextOpening))));
        assertNotEq(abi.decode(invoke(a, query), (bytes32)), initialSpace);

        d = D.pqModuleDigestFor(a, root, 3, address(0), bytes32(0), bytes32(0));
        guarded(abi.encodePacked(G.SEL_PQ_MODULE, pq(), address(0), bytes32(0), bytes32(0), pair(d)));
        assertEq(read(G.PQ_SCHEME_SLOT), bytes32(GlauxState.packModule(address(0), 3)));
        assertEq(read(G.PQ_SCHEME_HASH_SLOT), bytes32(0));
        assertEq(read(G.INIT_POLICY_SLOT), bytes32(0));
    }

    function activationPolicy(bytes32 opening) private view returns (bytes32) {
        return keccak256(abi.encode("glaux.module.activation.v1", block.chainid, a, opening));
    }

    function schemeCall(bytes memory data) private pure returns (bytes memory) {
        return abi.encodePacked(G.SEL_UPGRADE, uint8(1), data);
    }

    function testClassicalCertificate() public {
        rotate(true);
        assertEq(state() >> 64, uint256(GlauxCommit.commitC(3, slots, GlauxCommit.commitX(root, 0))) >> 64);
        guarded(bytes.concat(G.SEL_PUBLISH, opening()));
    }

    function testCertificateDuringMigration() public {
        bytes memory cert = certificate(false);
        bytes memory tail = migration(address(0));
        bytes memory wire = bytes.concat(G.SEL_MIGRA, cert);
        bytes memory body = new bytes(tail.length - 5);
        assembly ("memory-safe") { mcopy(add(body, 32), add(tail, 37), mload(body)) }
        guarded(bytes.concat(wire, body));
        assertEq(read(G.PQ_ROOT_SLOT), root);
        assertEq(read(G.PQ_SCHEME_SLOT), bytes32(0));
    }
}

abstract contract ExtensionFixture is ReserveFixture {
    address internal verifier;
    bytes32 internal constant KEYS = keccak256("keys");
    uint8 internal constant SCHEME = 9;
    uint8 internal constant THRESHOLD = 2;

    function setUp() public virtual override {
        super.setUp();
        verifier = vm.deployCode("GlauxCoreReplacementV2Pq.t.sol:ExtensionVerifier");
    }

    function enroll(uint32 n) internal returns (bytes memory) {
        bytes32 d = wrap(
            keccak256(
                abi.encode(U.V2_ENROLL_PQ_EXT_TYPEHASH, root, n, verifier, verifier.codehash, SCHEME, THRESHOLD, KEYS)
            )
        );
        bytes memory head =
            abi.encodePacked(U.SEL_V2_ENROLL_PQ_EXT, n, verifier, verifier.codehash, SCHEME, THRESHOLD, KEYS);
        return bytes.concat(head, pq(), pair(d));
    }

    function revoke(uint32 n) internal returns (bytes memory) {
        bytes32 d = wrap(keccak256(abi.encode(U.V2_REVOKE_PQ_EXT_TYPEHASH, root, n)));
        return abi.encodePacked(U.SEL_V2_REVOKE_PQ_EXT, n, pq(), pair(d));
    }

    function message(uint32 n) internal view returns (bytes memory) {
        bytes32 d = wrap(keccak256(abi.encode(U.V2_PQ_MSG_TYPEHASH, root, n, SCHEME, KEYS, block.chainid, HASH, UNTIL)));
        return abi.encodePacked(hex"01", UNTIL, d);
    }

    function extended(uint32 n, address target, bytes memory data) internal view returns (bytes memory) {
        bytes32 calls =
            keccak256(abi.encode(keccak256(abi.encode(G.CALL_TYPEHASH, target, 0, uint32(3000000), keccak256(data)))));
        bytes32 d = wrap(
            keccak256(
                abi.encode(
                    U.V2_PQ_SPEND_TYPEHASH, root, n, SCHEME, KEYS, block.chainid, uint64(uint40(state())), UNTIL, calls
                )
            )
        );
        return abi.encodePacked(U.SEL_V2_PQ_SPEND, UNTIL, uint24(32), d, one(target, data));
    }

    /// @dev The root bound by the record that the replacement core keeps for this account under `pqRoot`.
    function registered(bytes32 pqRoot) internal view returns (bytes32 bound) {
        (,,,,,, bound) = U.GlauxCoreReplacementV2(payable(core)).v2ExtensionOf(a, pqRoot);
    }

    function checkExtension(bool active, uint32 n) internal view {
        (bool live, address v, bytes32 pin, uint8 scheme, uint32 actual, uint8 threshold, bytes32 keys, bytes32 bound) =
            U.GlauxCoreReplacementV2(payable(a)).v2PqExtension();
        assertEq(live, active);
        assertEq(actual, n);
        assertEq(bound, active ? root : bytes32(0));
        if (active) {
            assertEq(v, verifier);
            assertEq(pin, verifier.codehash);
            assertEq(scheme, SCHEME);
            assertEq(threshold, THRESHOLD);
            assertEq(keys, KEYS);
        }
    }
}

contract GlauxCoreReplacementV2ExtensionTest is ExtensionFixture {
    function testBoundRootAndRevocation() public {
        guarded(enroll(1));
        guarded(migration(address(0)));
        checkExtension(true, 1);
        bytes memory previous = message(1);
        relay(previous, 0x1626ba7e);
        bytes memory callback = abi.encodeCall(this.locked, (previous));
        guarded(extended(1, address(this), callback));
        assertEq(uint40(state()), 8);
        bytes memory oldSpend = extended(1, address(123), "");
        bytes32 oldRoot = root;
        rotate(false);
        // The record is keyed by the root: the new root starts empty and the old record stays under the old root.
        checkExtension(false, 0);
        assertEq(registered(oldRoot), oldRoot);
        assertEq(registered(root), bytes32(0));
        failed(a, oldSpend, G.BadState.selector);
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, previous), bytes4(0xffffffff));
        guarded(enroll(1));
        checkExtension(true, 1);
        assertEq(registered(root), root);
        guarded(extended(1, address(123), ""));
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, message(1)), bytes4(0x1626ba7e));
        bytes memory revocation = revoke(2);
        guarded(revocation);
        checkExtension(false, 2);
        uint256 slot = recordSlot(root);
        assertEq(uint256(vm.load(core, bytes32(slot))), uint256(2) << 168);
        assertEq(vm.load(core, bytes32(slot + 1)), bytes32(0));
        assertEq(vm.load(core, bytes32(slot + 2)), bytes32(0));
        failed(a, revocation, G.BadState.selector);
        failed(a, revoke(3), G.BadState.selector);
        failed(a, extended(2, address(123), ""), G.BadState.selector);
    }

    function testEnrollmentWritesNoAccountStorage() public {
        bytes memory wire = enroll(1);
        vm.record();
        invoke(a, wire);
        (, bytes32[] memory writes) = vm.accesses(a);
        assertEq(writes.length, 0);
        checkExtension(true, 1);
    }

    function testExtensionLock() public {
        guarded(migration(address(0)));
        guarded(enroll(1));
        failed(a, extended(1, a, bytes.concat(U.SEL_V2_ENROLL_PQ_EXT)), G.BadState.selector);
        failed(a, extended(1, a, bytes.concat(U.SEL_V2_REVOKE_PQ_EXT)), G.BadState.selector);
        failed(a, extended(1, a, bytes.concat(U.SEL_V2_PQ_SPEND)), G.BadState.selector);
        assertEq(uint40(state()), 7);
    }
}

contract GlauxCoreReplacementV2VerifierTest is ExtensionFixture {
    function testMalformedAndInvalidVerdicts() public {
        guarded(migration(address(0)));
        guarded(enroll(1));
        bytes memory wire = extended(1, address(123), "");
        guarded(wire);
        failed(a, wire, G.BadAuth.selector);
        vm.mockCall(verifier, U.IPqCoreVerifier.verifyCoreSpend.selector, hex"1234");
        failed(a, wire, G.BadState.selector);
        vm.mockCall(verifier, U.IPqCoreVerifier.verifyCoreSpend.selector, abi.encode(uint256(1)));
        failed(a, wire, G.BadState.selector);
        vm.mockCallRevert(verifier, U.IPqCoreVerifier.verifyCoreSpend.selector, hex"");
        failed(a, wire, G.BadState.selector);
        vm.etch(verifier, hex"00");
        failed(a, wire, G.BadState.selector);
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, message(1)), bytes4(0xffffffff));
        vm.warp(UNTIL + 1);
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, message(1)), bytes4(0xffffffff));
    }

    function testEnrollmentGrammarAndAuthority() public {
        bytes memory wire = enroll(1);
        failed(a, bytes.concat(wire, hex"00"), G.BadEncoding.selector);
        wire[61] = 0x01;
        failed(a, wire, G.BadConfig.selector);
        wire[61] = 0x02;
        wire[28] ^= 0x01;
        failed(a, wire, G.BadState.selector);
        wire[28] ^= 0x01;
        wire[97] = 0;
        failed(a, wire, G.BadEncoding.selector);
        wire[97] = 0x01;
        wire[226] = 0x01;
        failed(a, wire, G.BadAuth.selector);
        wire[226] = 0;
        wire[226 + G.PQ_SIG_LEN] = 0x04;
        failed(a, wire, G.BadEncoding.selector);
        wire[226 + G.PQ_SIG_LEN] = 0x01;
        wire[227] ^= 0x01;
        failed(a, wire, G.BadAuth.selector);
        wire[227] ^= 0x01;
        vm.clearMockedCalls();
        vm.mockCall(V, GlauxSlhVerifier.verifyPure.selector, abi.encode(false));
        failed(a, wire, G.BadAuth.selector);
        vm.mockCall(V, GlauxSlhVerifier.verifyPure.selector, abi.encode(uint256(2)));
        failed(a, wire, G.BadState.selector);
        setWord(core, recordSlot(root), uint256(type(uint32).max) << 168);
        failed(a, wire, G.Overflow.selector);
    }
}
