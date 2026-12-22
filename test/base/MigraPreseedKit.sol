// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxDigest as D} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import "../../src/lib/GlauxConstants.sol" as G;

/// @dev The hostile module of a thief who holds two classical keys. The core runs it by DELEGATECALL and compares the
/// eight guarded slots only when the frame returns, so inside the frame it can forge those as well.
contract StorageVandal {
    function write(bytes32 slot, bytes32 value) external {
        assembly ("memory-safe") { sstore(slot, value) }
    }

    /// @dev Present the account as already migrated to `target`, run `payload` in that frame, then restore the record.
    function forge(address target, uint32 epoch, bytes32 policy, bytes calldata payload) external {
        uint256 st = GlauxState.loadState();
        uint256 word = GlauxState.loadModuleWord();
        bytes32 hash = GlauxState.loadWord(G.MODULE_HASH_SLOT);
        bytes32 oldPolicy = GlauxState.loadWord(G.INIT_POLICY_SLOT);
        GlauxState.storeState(st | G.MODE_PQ);
        GlauxState.storeModulePolicy(target, epoch, target.codehash, policy);
        (bool ok, bytes memory ret) = target.delegatecall(payload);
        GlauxState.storeState(st);
        GlauxState.storeModulePolicy(address(uint160(word)), uint32(word >> 160), hash, oldPolicy);
        if (!ok) assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
    }
}

/// @notice A classical v0.6.0 clone with a two-key PQ reserve whose two stolen curve keys have installed StorageVandal.
/// @dev Curve signatures are real. Each SLH-DSA proof is a mock of the pinned verifier for one exact input.
abstract contract MigraPreseedKit is CoreTestBase {
    uint40 internal constant UNTIL = 4_000_000_000;
    // The hostile installation takes module epoch 1, so MIGRA lands on epoch 2.
    uint32 internal constant MIGRA_EPOCH = 2;
    bytes32 private constant NEW_SALT = keccak256("rotated configuration salt");

    address internal a;
    bytes32 internal root;
    bytes32[4] internal ids;
    bytes32[4] internal slots;

    function setUp() public virtual override {
        super.setUp();
        ids[0] = GlauxCommit.keyId(bytes32(uint256(1)));
        ids[1] = GlauxCommit.keyId(bytes32(uint256(2)));
        root = GlauxCommit.pqRoot(1, ids);
        for (uint8 i; i < 3; ++i) {
            slots[i] = keccak256(curveKey(i));
        }
        bytes32 config = GlauxCommit.commitC(3, slots, GlauxCommit.commitX(root, 0));
        a = clone(config);
        setWord(a, G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED, config));
        setWord(a, G.PQ_ROOT_SLOT, uint256(root));
        vm.deal(a, 5 ether);
        installVandal();
    }

    // ------------------------------------------------------------------------------------------ classical thief

    function curveKey(uint8 i) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(3), vm.addr(11 + uint256(i)));
    }

    function curveVote(uint8 i, bytes32 digest) private view returns (bytes memory) {
        bytes32 d = D.wrapFor(a, keccak256(abi.encode(G.VOTE_TYPEHASH, digest, i, slots[i])));
        (bytes32 r, bytes32 vs) = vm.signCompact(11 + uint256(i), d);
        return abi.encodePacked(r, vs);
    }

    /// @dev SET_MODULE through SEL_CONFIG, signed by two of the three curve keys and by no PQ key.
    function installVandal() private {
        address m = address(new StorageVandal());
        bytes memory triple = abi.encodePacked(m, m.codehash, bytes32(0));
        bytes32 d = D.wrapFor(a, D.configStructHash(1, G.OP_SET_MODULE, 0, keccak256(triple), NEW_SALT));
        bytes memory head =
            abi.encodePacked(G.SEL_CONFIG, uint8(4), curveKey(0), curveKey(1), slots[2], GlauxCommit.commitX(root, 0));
        bytes memory fields = abi.encodePacked(G.OP_SET_MODULE, uint8(0), root, bytes32(0), NEW_SALT);
        invoke(a, bytes.concat(head, curveVote(0, d), curveVote(1, d), fields, triple));
        moduleRecord(a, m, 1, m.codehash, 0);
    }

    function seed(bytes32 slot, bytes32 value) internal {
        invoke(a, abi.encodeCall(StorageVandal.write, (slot, value)));
        assertEq(vm.load(a, slot), value);
    }

    // ------------------------------------------------------------------------------------------ PQ reserve

    function proof(uint8 i, bytes32 digest) private returns (bytes memory) {
        bytes32 pk = bytes32(uint256(i) + 1);
        bytes memory sig = new bytes(G.SLH_SIG_LEN);
        vm.mockCall(
            V,
            abi.encodeCall(GlauxSlhVerifier.verifyPure, (abi.encodePacked(pk), "", abi.encodePacked(digest), sig)),
            abi.encode(true)
        );
        return abi.encodePacked(i, pk, sig);
    }

    function pair(bytes32 digest) internal returns (bytes memory) {
        return bytes.concat(proof(0, digest), proof(1, digest));
    }

    function pq() internal view returns (bytes memory) {
        return abi.encodePacked(uint32(1), ids);
    }

    function migrate(address m, bytes32 policy) internal {
        bytes32 h = m == address(0) ? bytes32(0) : m.codehash;
        bytes32 d = D.wrapFor(a, keccak256(abi.encode(G.MIGRA_TYPEHASH, root, m, h, policy)));
        invoke(a, abi.encodePacked(G.SEL_MIGRA, hex"00", pq(), m, h, policy, pair(d)));
        moduleRecord(a, m, MIGRA_EPOCH, h, policy);
    }

    function setPqModule(address m, uint32 epoch, bytes32 policy) internal {
        bytes32 d = D.pqModuleDigestFor(a, root, epoch, m, m.codehash, policy);
        invoke(a, abi.encodePacked(G.SEL_PQ_MODULE, pq(), m, m.codehash, policy, pair(d)));
        moduleRecord(a, m, epoch, m.codehash, policy);
    }

    function upgrade(address target, uint32 n) internal {
        bytes32 d = D.upgradeDigestFor(a, target, target.codehash, n, UNTIL, root);
        invoke(a, abi.encodePacked(G.SEL_UPGRADE, hex"00", n, UNTIL, target, target.codehash, pq(), pair(d)));
    }

    /// @dev A reserve spend whose only call re-enters the account.
    function reserveSelfCall(uint64 nonce, bytes memory data) internal {
        uint32 budget = 2_000_000;
        bytes32 call_ = keccak256(abi.encode(G.CALL_TYPEHASH, a, uint256(0), budget, keccak256(data)));
        bytes32 d = D.pqSpendDigestFor(a, root, nonce, UNTIL, keccak256(abi.encode(call_)));
        bytes memory head = abi.encodePacked(G.SEL_PQ_SPEND, UNTIL, pq(), pair(d));
        invoke(a, abi.encodePacked(head, uint8(1), a, uint8(0), budget, uint24(data.length), data));
    }

    // ------------------------------------------------------------------------------------------ activation

    /// @dev The commitment signed in MIGRA, written out independently of GlauxActivation.
    function activationPolicy(uint256 chainId, bytes32 opening) internal view returns (bytes32) {
        return keccak256(abi.encode("glaux.module.activation.v1", chainId, a, opening));
    }

    function openingSlot() internal pure returns (bytes32) {
        return keccak256("glaux.module.activation.opening.v1");
    }
}
