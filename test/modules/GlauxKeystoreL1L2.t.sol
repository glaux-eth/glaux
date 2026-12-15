// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {
    GlauxKeystoreAnchor,
    ISlhVerifier,
    KeystoreBirth,
    CheckpointUpdate,
    PqVote
} from "../../src/modules/GlauxKeystoreAnchor.sol";
import {
    GlauxL2KeystoreAdapter,
    IL1StateRootOracle,
    CheckpointOpening
} from "../../src/modules/GlauxL2KeystoreAdapter.sol";

// Tests of the opt-in L1 keystore anchor and of its L2 state-proof mirror.
//
// Signatures use the declared double below, which accepts the digest-bound filler that the synthetic bundles of
// scripts/tools/verify_l1_l2_proof.py use: the tests check the order of the checks and the values bound into each
// digest, not PQ security. The real verifier is exercised on a recorded vector and as the anchor's pinned backend.
//
// Every commitment is recomputed here from flat `abi.encode` words and literal tags, independently of the library
// the contracts share. The anchor accepts a step only when the double sees a signature over the same digest, so an
// accepted step also proves that both computations agree.
//
// State and storage proofs come from a Merkle Patricia trie builder over real RLP. A proof with a defect is built
// with the defect inside the hashed nodes, so the walk reaches the check under test instead of a hash mismatch.

// ================================================================================================== doubles

/// @notice Deterministic stand-ins for SLH-DSA keys and signatures. They bind the digest and give no security.
library KeystoreFixtures {
    function pk(uint16 n) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("glaux.l1-l2.fixture.pk", n));
    }

    /// @dev Key number zero is a vacant seat.
    function keyId(uint16 n) internal pure returns (bytes32) {
        return n == 0 ? bytes32(0) : keccak256(abi.encodePacked(pk(n)));
    }

    /// @dev A 7,856-byte filler: one hash of the key and the digest, repeated and cut.
    function signature(bytes32 key, bytes32 digest) internal pure returns (bytes memory sig) {
        bytes32 word = keccak256(abi.encodePacked("glaux.l1-l2.fixture.sig", key, digest));
        sig = new bytes(7856);
        assembly ("memory-safe") {
            let p := add(sig, 32)
            for { let o := 0 } lt(o, 7840) { o := add(o, 32) } { mstore(add(p, o), word) }
            // The last 16 bytes, followed by the zero padding of the allocation.
            mstore(add(p, 7840), and(word, shl(128, not(0))))
        }
    }
}

/// @notice MOCK ONLY: NO CRYPTOGRAPHIC SECURITY.
/// @dev Accepts exactly `KeystoreFixtures.signature` for the empty context and a 32-byte message. `mode` injects
/// malformed answers: 1 reverts, 2 returns 64 bytes, 3 returns the word 2. Storage does not change the code hash.
contract KeystoreSlhDouble is ISlhVerifier {
    uint256 public mode;

    function setMode(uint256 value) external {
        mode = value;
    }

    function verifyPure(bytes calldata key, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        uint256 current = mode;
        if (current == 1) revert("verifier down");
        if (current == 2) {
            assembly {
                mstore(0, 1)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (current == 3) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        if (key.length != 32 || ctx.length != 0 || m.length != 32 || sig.length != 7856) return false;
        return keccak256(sig) == keccak256(KeystoreFixtures.signature(bytes32(key), bytes32(m)));
    }
}

/// @notice Test oracle: the test publishes the state roots. `mode` 1 reverts and 2 returns 64 bytes.
contract KeystoreOracleDouble is IL1StateRootOracle {
    mapping(uint256 => bytes32) internal roots;
    uint256 public mode;

    function set(uint256 l1BlockNumber, bytes32 root) external {
        roots[l1BlockNumber] = root;
    }

    function setMode(uint256 value) external {
        mode = value;
    }

    function l1StateRoot(uint256 l1BlockNumber) external view returns (bytes32) {
        uint256 current = mode;
        if (current == 1) revert("oracle down");
        if (current == 2) {
            assembly {
                mstore(0, 1)
                mstore(32, 0)
                return(0, 64)
            }
        }
        return roots[l1BlockNumber];
    }
}

// ================================================================================================== RLP

/// @notice Canonical RLP and hex-prefix encoding.
library KeystoreRlp {
    function nib(bytes32 key, uint256 index) internal pure returns (uint256) {
        return (uint256(key) >> (252 - 4 * index)) & 0x0f;
    }

    function header(uint256 len, uint8 base) internal pure returns (bytes memory) {
        if (len < 56) return abi.encodePacked(uint8(base + len));
        if (len < 256) return abi.encodePacked(uint8(base + 56), uint8(len));
        return abi.encodePacked(uint8(base + 57), uint16(len));
    }

    function str(bytes memory data) internal pure returns (bytes memory) {
        if (data.length == 1 && uint8(data[0]) < 0x80) return data;
        return abi.encodePacked(header(data.length, 0x80), data);
    }

    function list(bytes memory payload) internal pure returns (bytes memory) {
        return abi.encodePacked(header(payload.length, 0xc0), payload);
    }

    /// @dev A 32-byte string, such as a node hash.
    function word(bytes32 value) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0xa0), value);
    }

    /// @dev An integer: its big-endian bytes without leading zeros, as a string.
    function integer(uint256 value) internal pure returns (bytes memory) {
        uint256 len;
        for (uint256 v = value; v != 0; v >>= 8) {
            ++len;
        }
        bytes memory out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[len - 1 - i] = bytes1(uint8(value >> (8 * i)));
        }
        return str(out);
    }

    /// @dev Hex-prefix path of `count` nibbles of `key` from nibble `from`: flag 0/1 extension, 2/3 leaf.
    function hexPrefix(bytes32 key, uint256 from, uint256 count, bool leaf) internal pure returns (bytes memory out) {
        out = new bytes(1 + count / 2);
        uint256 flag = leaf ? 2 : 0;
        uint256 next = from;
        if ((count & 1) == 1) {
            out[0] = bytes1(uint8(((flag + 1) << 4) | nib(key, from)));
            next = from + 1;
        } else {
            out[0] = bytes1(uint8(flag << 4));
        }
        for (uint256 i = 1; i < out.length; ++i) {
            out[i] = bytes1(uint8((nib(key, next) << 4) | nib(key, next + 1)));
            next += 2;
        }
    }
}

// ================================================================================================== anchor fixture

abstract contract KeystoreFixture is Test {
    address internal constant IMPLEMENTATION =
        address(uint160(uint256(keccak256("glaux.test.keystore.implementation"))));
    bytes32 internal constant PROFILE_HASH = keccak256("glaux.test.keystore.profile");
    uint256 internal constant START = 1_700_000_000;

    /// @dev The tracked state of an enrolled account: its current head and the predecessor of that head.
    struct Wallet {
        address account;
        bytes32 c;
        uint16[4] seats;
        bytes32[4] keyIds;
        bool modePq;
        uint32 pqEpoch;
        bytes32 pqRoot;
        uint64 epoch;
        bytes32 checkpointHash;
        bool prevModePq;
        uint32 prevPqEpoch;
        bytes32 prevPqRoot;
        bytes32 prevCheckpointHash;
    }

    /// @dev One signed step, ready to submit or to damage.
    struct Packet {
        CheckpointUpdate update;
        PqVote[2] quorum;
        PqVote[] possession;
        uint16[4] seats;
        bytes32 commitment;
        bytes32 pqRoot;
    }

    KeystoreSlhDouble internal verifier;
    GlauxKeystoreAnchor internal anchor;
    bytes32 internal initHash;
    uint256 internal l1ChainId;
    address[] internal enrolled;

    function setUp() public virtual {
        vm.warp(START);
        l1ChainId = block.chainid;
        initHash = GlauxCommit.initHash(IMPLEMENTATION);
        verifier = new KeystoreSlhDouble();
        anchor = new GlauxKeystoreAnchor(verifier, address(verifier).codehash, IMPLEMENTATION, PROFILE_HASH);
    }

    // ------------------------------------------------------------------------------------------ bytes

    function _seats(uint16 a, uint16 b, uint16 c, uint16 d) internal pure returns (uint16[4] memory s) {
        s[0] = a;
        s[1] = b;
        s[2] = c;
        s[3] = d;
    }

    function _ids(uint16[4] memory seats) internal pure returns (bytes32[4] memory ids) {
        for (uint256 i; i < 4; ++i) {
            ids[i] = KeystoreFixtures.keyId(seats[i]);
        }
    }

    function _copy(bytes32[4] memory a) internal pure returns (bytes32[4] memory b) {
        for (uint256 i; i < 4; ++i) {
            b[i] = a[i];
        }
    }

    /// @dev The first `len` bytes of `data`.
    function _cut(bytes memory data, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = data[i];
        }
    }

    /// @dev A copy of `data` with the low bit of byte `index` flipped.
    function _flip(bytes memory data, uint256 index) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[index] = bytes1(uint8(out[index]) ^ 0x01);
    }

    // ------------------------------------------------------------------------------------------ commitments

    function _tag(string memory name) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("glaux.l1-anchor.v1.", name));
    }

    function _domainFor(uint256 chainId, address anchorAddress, address account, bytes32 c)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(_tag("DOMAIN"), uint32(1), chainId, anchorAddress, account, PROFILE_HASH, c, initHash)
        );
    }

    function _domain(address account, bytes32 c) internal view returns (bytes32) {
        return _domainFor(l1ChainId, address(anchor), account, c);
    }

    /// @dev The three words of S = (modePq, pqEpoch, pqRoot).
    function _state(bool modePq, uint32 pqEpoch, bytes32 pqRoot) internal pure returns (bytes memory) {
        return abi.encode(modePq, pqEpoch, pqRoot);
    }

    function _enrollCommitment(bytes32 d, bytes memory s) internal pure returns (bytes32) {
        bytes32 history = keccak256(bytes.concat(abi.encode(_tag("BIRTH"), d), s));
        return keccak256(bytes.concat(abi.encode(_tag("ENROLL"), d, uint64(0), history), s));
    }

    /// @dev Action 2 with the hash of the all-zero module triple for a mode change, action 1 with a zero policy
    /// otherwise.
    function _stepCommitment(bytes32 d, uint64 sequence, bytes32 prevCommitment, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes32)
    {
        bool migra = s0[31] != s1[31];
        bytes memory tail = migra
            ? abi.encode(keccak256(abi.encode(_tag("POLICY"), address(0), bytes32(0), bytes32(0))))
            : abi.encode(bytes32(0));
        return keccak256(
            bytes.concat(
                abi.encode(_tag("STEP"), d, sequence, prevCommitment),
                s0,
                abi.encode(migra ? uint8(2) : uint8(1)),
                s1,
                tail
            )
        );
    }

    function _consentDigest(bytes32 d, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(_tag("CONSENT"), d, commitment));
    }

    function _voteDigest(bytes32 d, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(_tag("AUTHORIZE"), d, commitment));
    }

    function _possessionDigest(bytes32 d, bytes32 commitment, uint8 index, bytes32 id) internal pure returns (bytes32) {
        return keccak256(abi.encode(_tag("POSSESSION"), d, commitment, index, id));
    }

    function _headWord(bytes32 d, bytes32 commitment, uint64 writtenAt) internal pure returns (bytes32) {
        return keccak256(abi.encode(_tag("HEAD"), d, commitment, writtenAt));
    }

    // ------------------------------------------------------------------------------------------ votes

    function _sign(uint16 keyNumber, uint8 index, bytes32 digest) internal pure returns (PqVote memory vote) {
        vote.index = index;
        vote.pk = KeystoreFixtures.pk(keyNumber);
        vote.sig = KeystoreFixtures.signature(vote.pk, digest);
    }

    /// @dev Votes of the two lowest occupied seats.
    function _pair(uint16[4] memory seats, bytes32 digest) internal pure returns (PqVote[2] memory votes) {
        uint256 n;
        for (uint8 i; i < 4; ++i) {
            if (seats[i] != 0 && n < 2) votes[n++] = _sign(seats[i], i, digest);
        }
    }

    /// @dev One proof, in ascending seat order, per successor ID absent from the wallet's vector.
    function _incoming(Wallet memory w, Packet memory p, bytes32 d) internal pure returns (PqVote[] memory proofs) {
        PqVote[] memory found = new PqVote[](4);
        uint256 n;
        for (uint8 j; j < 4; ++j) {
            bytes32 id = p.update.newKeyIds[j];
            if (id == bytes32(0) || id == w.keyIds[0] || id == w.keyIds[1] || id == w.keyIds[2] || id == w.keyIds[3]) {
                continue;
            }
            found[n++] = _sign(p.seats[j], j, _possessionDigest(d, p.commitment, j, id));
        }
        proofs = new PqVote[](n);
        for (uint256 i; i < n; ++i) {
            proofs[i] = found[i];
        }
    }

    // ------------------------------------------------------------------------------------------ enrollment

    function _hybridBirth(uint16[4] memory seats) internal pure returns (KeystoreBirth memory b) {
        b.n = 4;
        for (uint256 i; i < 4; ++i) {
            b.slotHashes[i] = keccak256(abi.encodePacked("glaux.l1-l2.fixture.slot", uint8(i)));
        }
        b.keyIds = _ids(seats);
    }

    function _nativeBirth(uint16[4] memory seats) internal pure returns (KeystoreBirth memory b) {
        b.keyIds = _ids(seats);
    }

    function _birthCommitment(KeystoreBirth memory b) internal pure returns (bytes32) {
        bytes32 x = GlauxCommit.commitX(GlauxCommit.pqRoot(1, b.keyIds), bytes32(0));
        if (b.n == 0) return GlauxCommit.commitPqBirth(x, b.module, b.moduleCodeHash, b.initPolicyHash);
        return GlauxCommit.commitC(b.n, b.slotHashes, x);
    }

    /// @dev The wallet a birth derives and the consent of its two lowest seats, in the domain of `anchorAddress`.
    function _enrollmentAt(address anchorAddress, KeystoreBirth memory b, uint16[4] memory seats)
        internal
        view
        returns (Wallet memory w, PqVote[2] memory consent)
    {
        w.c = _birthCommitment(b);
        w.account = GlauxCommit.create2Address(w.c, initHash);
        w.seats = seats;
        w.keyIds = _copy(b.keyIds);
        w.modePq = b.n == 0;
        w.pqEpoch = 1;
        w.pqRoot = GlauxCommit.pqRoot(1, b.keyIds);
        bytes32 d = _domainFor(l1ChainId, anchorAddress, w.account, w.c);
        w.checkpointHash = _enrollCommitment(d, _state(w.modePq, 1, w.pqRoot));
        consent = _pair(seats, _consentDigest(d, w.checkpointHash));
    }

    function _enrollment(KeystoreBirth memory b, uint16[4] memory seats)
        internal
        view
        returns (Wallet memory w, PqVote[2] memory consent)
    {
        return _enrollmentAt(address(anchor), b, seats);
    }

    function _enroll(uint16[4] memory seats) internal returns (Wallet memory w) {
        KeystoreBirth memory b = _hybridBirth(seats);
        PqVote[2] memory consent;
        (w, consent) = _enrollment(b, seats);
        anchor.enroll(w.account, b, consent);
        enrolled.push(w.account);
    }

    // ------------------------------------------------------------------------------------------ steps

    /// @dev A step of `w` to the given successor, signed in the domain `d`.
    function _packet(Wallet memory w, uint16[4] memory seats, bool modePq, uint32 pqEpoch, bytes32 d)
        internal
        pure
        returns (Packet memory p)
    {
        p.seats = seats;
        p.update.prevCheckpointHash = w.checkpointHash;
        p.update.newEpoch = w.epoch + 1;
        p.update.prevKeyIds = _copy(w.keyIds);
        p.update.newModePq = modePq;
        p.update.newPqEpoch = pqEpoch;
        p.update.newKeyIds = _ids(seats);
        p.pqRoot = GlauxCommit.pqRoot(pqEpoch, p.update.newKeyIds);
        p.commitment = _stepCommitment(
            d,
            p.update.newEpoch,
            w.checkpointHash,
            _state(w.modePq, w.pqEpoch, w.pqRoot),
            _state(modePq, pqEpoch, p.pqRoot)
        );
        p.quorum = _pair(w.seats, _voteDigest(d, p.commitment));
        p.possession = _incoming(w, p, d);
    }

    function _rotation(Wallet memory w, uint16[4] memory seats) internal view returns (Packet memory) {
        return _packet(w, seats, w.modePq, w.pqEpoch + 1, _domain(w.account, w.c));
    }

    function _migration(Wallet memory w) internal view returns (Packet memory) {
        return _packet(w, w.seats, true, w.pqEpoch, _domain(w.account, w.c));
    }

    /// @dev Submits the step and advances the tracked wallet.
    function _publish(Wallet memory w, Packet memory p) internal {
        anchor.publishCheckpoint(w.account, p.update, p.quorum, p.possession);
        w.prevModePq = w.modePq;
        w.prevPqEpoch = w.pqEpoch;
        w.prevPqRoot = w.pqRoot;
        w.prevCheckpointHash = w.checkpointHash;
        w.modePq = p.update.newModePq;
        w.pqEpoch = p.update.newPqEpoch;
        w.pqRoot = p.pqRoot;
        w.keyIds = _copy(p.update.newKeyIds);
        w.seats = p.seats;
        w.epoch = p.update.newEpoch;
        w.checkpointHash = p.commitment;
    }

    function _rotate(Wallet memory w, uint16[4] memory seats) internal {
        _publish(w, _rotation(w, seats));
    }

    function _migrate(Wallet memory w) internal {
        _publish(w, _migration(w));
    }

    function _expectPublish(bytes4 err, Wallet memory w, Packet memory p) internal {
        vm.expectRevert(err);
        anchor.publishCheckpoint(w.account, p.update, p.quorum, p.possession);
    }

    // ------------------------------------------------------------------------------------------ records

    /// @dev The stored record equals the tracked wallet, in the raw slot layout and through the view.
    function _assertRecord(Wallet memory w, uint256 writtenAt) internal view {
        uint256 base = uint256(keccak256(abi.encode(w.account, uint256(0))));
        assertEq(uint256(anchor.checkpointSlot(w.account)), base, "slot formula");
        bytes32 head = _headWord(_domain(w.account, w.c), w.checkpointHash, uint64(writtenAt));
        assertEq(vm.load(address(anchor), bytes32(base)), head, "head word");
        assertEq(vm.load(address(anchor), bytes32(base + 1)), w.checkpointHash, "checkpoint hash");
        assertEq(vm.load(address(anchor), bytes32(base + 2)), w.pqRoot, "PQ root");
        assertEq(vm.load(address(anchor), bytes32(base + 3)), w.c, "birth commitment");
        uint256 packed = uint256(w.epoch) | (writtenAt << 64) | (uint256(w.pqEpoch) << 128);
        if (w.modePq) packed |= uint256(1) << 160;
        assertEq(uint256(vm.load(address(anchor), bytes32(base + 4))), packed, "packed word");
        _assertView(w, writtenAt);
    }

    function _assertView(Wallet memory w, uint256 writtenAt) internal view {
        (bytes32 pqRoot, uint64 epoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt) =
            anchor.checkpointOf(w.account);
        assertEq(pqRoot, w.pqRoot, "view root");
        assertEq(uint256(epoch), uint256(w.epoch), "view epoch");
        assertEq(modePq, w.modePq, "view mode");
        assertEq(checkpointHash, w.checkpointHash, "view checkpoint");
        assertEq(uint256(updatedAt), writtenAt, "view time");
    }
}

// ================================================================================================== anchor flows

contract GlauxKeystoreAnchorFlowTest is KeystoreFixture {
    function test_enrollmentInstallsBirthBoundHead() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory b = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(b, seats);
        bytes32 d = _domain(w.account, w.c);

        // The account is the CREATE2 address of the birth commitment through the deterministic deployment proxy.
        bytes32 creation = keccak256(GlauxCommit.cloneInitCode(IMPLEMENTATION));
        assertEq(w.account, address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), G.NICK, w.c, creation))))));
        assertEq(anchor.domainSeparator(w.account, w.c), d, "domain");

        vm.expectEmit(address(anchor));
        emit GlauxKeystoreAnchor.Enrolled(
            w.account,
            w.checkpointHash,
            _headWord(d, w.checkpointHash, uint64(START)),
            w.c,
            false,
            b.keyIds,
            uint64(START)
        );
        anchor.enroll(w.account, b, consent);

        assertEq(uint256(w.epoch), 0, "enrollment is revocation epoch zero");
        _assertRecord(w, START);
    }

    function test_nativeBirthEnrolsInPqMode() public {
        uint16[4] memory seats = _seats(7, 8, 0, 9);
        KeystoreBirth memory b = _nativeBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(b, seats);
        anchor.enroll(w.account, b, consent);
        assertTrue(w.modePq, "a native PQ birth starts in PQ mode");
        _assertRecord(w, START);

        // A rotation keeps PQ mode.
        vm.warp(START + 12);
        _rotate(w, _seats(7, 8, 10, 9));
        assertTrue(w.modePq);
        _assertRecord(w, START + 12);
    }

    function test_genesisAndSequentialCheckpoints() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        bytes32 d = _domain(w.account, w.c);
        _assertRecord(w, START);

        // Epoch 1: one incoming key at seat 2.
        vm.warp(START + 12);
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        assertEq(p.possession.length, 1, "one incoming key");
        vm.expectEmit(address(anchor));
        emit GlauxKeystoreAnchor.CheckpointPublished(
            w.account,
            1,
            p.commitment,
            _headWord(d, p.commitment, uint64(START + 12)),
            w.checkpointHash,
            false,
            2,
            p.update.newKeyIds,
            uint64(START + 12)
        );
        _publish(w, p);
        _assertRecord(w, START + 12);

        // Epoch 2: two incoming keys, proven in ascending seat order.
        vm.warp(START + 24);
        p = _rotation(w, _seats(5, 2, 4, 6));
        assertEq(p.possession.length, 2, "two incoming keys");
        assertEq(uint256(p.possession[0].index), 0);
        assertEq(uint256(p.possession[1].index), 3);
        _publish(w, p);
        _assertRecord(w, START + 24);

        // Epoch 3: keys that only move need no proof.
        vm.warp(START + 36);
        p = _rotation(w, _seats(4, 5, 2, 0));
        assertEq(p.possession.length, 0, "moved keys");
        _publish(w, p);
        _assertRecord(w, START + 36);

        // Epoch 4: the migration latches PQ mode on the unchanged reserve.
        vm.warp(START + 48);
        bytes32 root = w.pqRoot;
        _migrate(w);
        assertTrue(w.modePq);
        assertEq(w.pqRoot, root, "the migration keeps the root");
        _assertRecord(w, START + 48);

        // Epoch 5: a rotation in PQ mode.
        vm.warp(START + 60);
        _rotate(w, _seats(4, 5, 11, 0));
        assertEq(uint256(w.epoch), 5);
        assertEq(uint256(w.pqEpoch), 5);
        assertTrue(w.modePq);
        _assertRecord(w, START + 60);
    }

    /// @dev The account as sender has no authority; a stranger with the PQ quorum does.
    function test_senderEqualToAccountHasNoAuthority() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        bytes memory honest = p.quorum[0].sig;

        p.quorum[0].sig = new bytes(G.SLH_SIG_LEN);
        vm.prank(w.account);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidSignature.selector);
        anchor.publishCheckpoint(w.account, p.update, p.quorum, p.possession);

        uint16[4] memory seats = _seats(20, 21, 0, 0);
        KeystoreBirth memory b = _hybridBirth(seats);
        (Wallet memory other, PqVote[2] memory consent) = _enrollment(b, seats);
        consent[1].sig = new bytes(G.SLH_SIG_LEN);
        vm.prank(other.account);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidSignature.selector);
        anchor.enroll(other.account, b, consent);

        p.quorum[0].sig = honest;
        vm.prank(address(0xB0B));
        _publish(w, p);
        _assertRecord(w, START);
    }

    function test_anchorFitsCodeSizeLimits() public view {
        uint256 runtime = address(anchor).code.length;
        assertGt(runtime, 0, "anchor not deployed");
        assertLe(runtime, 24_576, "anchor runtime above EIP-170");
        bytes memory initcode = abi.encodePacked(
            vm.getCode("GlauxKeystoreAnchor.sol:GlauxKeystoreAnchor"),
            abi.encode(address(verifier), address(verifier).codehash, IMPLEMENTATION, PROFILE_HASH)
        );
        assertLe(initcode.length, 49_152, "anchor initcode above EIP-3860");
    }
}

// ================================================================================================== anchor steps

contract GlauxKeystoreAnchorStepTest is KeystoreFixture {
    function test_modeDowngradeReverts() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        _migrate(w);
        bytes32 d = _domain(w.account, w.c);

        // A rotation that clears the mode, then the unchanged reserve with the mode cleared.
        _expectPublish(
            GlauxKeystoreAnchor.ModeDowngrade.selector, w, _packet(w, _seats(1, 2, 4, 0), false, w.pqEpoch + 1, d)
        );
        _expectPublish(GlauxKeystoreAnchor.ModeDowngrade.selector, w, _packet(w, w.seats, false, w.pqEpoch, d));
        _assertRecord(w, START);

        // A native PQ birth cannot leave PQ mode either.
        uint16[4] memory seats = _seats(7, 8, 9, 0);
        KeystoreBirth memory b = _nativeBirth(seats);
        (Wallet memory native, PqVote[2] memory consent) = _enrollment(b, seats);
        anchor.enroll(native.account, b, consent);
        _expectPublish(
            GlauxKeystoreAnchor.ModeDowngrade.selector,
            native,
            _packet(native, _seats(7, 8, 10, 0), false, 2, _domain(native.account, native.c))
        );
    }

    function test_replayAndEpochOrderRevert() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));

        _expectPublish(GlauxKeystoreAnchor.NotEnrolled.selector, _stranger(), p);

        p.update.newEpoch = 2;
        _expectPublish(GlauxKeystoreAnchor.NonSequentialEpoch.selector, w, p);
        p.update.newEpoch = 0;
        _expectPublish(GlauxKeystoreAnchor.NonSequentialEpoch.selector, w, p);
        p.update.newEpoch = 1;

        p.update.prevCheckpointHash = keccak256("glaux.test.keystore.fork");
        _expectPublish(GlauxKeystoreAnchor.StaleCheckpoint.selector, w, p);
        p.update.prevCheckpointHash = w.checkpointHash;

        _publish(w, p);

        // The same packet again, then with the new predecessor and the old sequence.
        _expectPublish(GlauxKeystoreAnchor.StaleCheckpoint.selector, w, p);
        p.update.prevCheckpointHash = w.checkpointHash;
        _expectPublish(GlauxKeystoreAnchor.NonSequentialEpoch.selector, w, p);
        _assertRecord(w, START);
    }

    /// @dev Neither counter wraps: a full 64-bit sequence or 32-bit reserve epoch admits no successor.
    function test_exhaustedCountersAdmitNoSuccessor() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        bytes32 d = _domain(w.account, w.c);
        uint256 base = uint256(anchor.checkpointSlot(w.account));
        uint256 packed = uint256(vm.load(address(anchor), bytes32(base + 4)));

        vm.store(address(anchor), bytes32(base + 4), bytes32(packed | type(uint64).max));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        p.update.newEpoch = 0;
        _expectPublish(GlauxKeystoreAnchor.NonSequentialEpoch.selector, w, p);
        p.update.newEpoch = type(uint64).max;
        _expectPublish(GlauxKeystoreAnchor.NonSequentialEpoch.selector, w, p);

        vm.store(address(anchor), bytes32(base + 4), bytes32(packed | (uint256(type(uint32).max) << 128)));
        vm.store(address(anchor), bytes32(base + 2), GlauxCommit.pqRoot(type(uint32).max, w.keyIds));
        _expectPublish(GlauxKeystoreAnchor.InvalidStep.selector, w, _packet(w, _seats(1, 2, 4, 0), false, 0, d));
        _expectPublish(
            GlauxKeystoreAnchor.InvalidStep.selector, w, _packet(w, _seats(1, 2, 4, 0), false, type(uint32).max, d)
        );
    }

    function test_quorumSeatRules() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        PqVote memory first = p.quorum[0];
        PqVote memory second = p.quorum[1];

        p.quorum[1] = first;
        _expectPublish(GlauxKeystoreAnchor.InvalidQuorum.selector, w, p);
        p.quorum[0] = second;
        _expectPublish(GlauxKeystoreAnchor.InvalidQuorum.selector, w, p);
        p.quorum[0] = first;
        p.quorum[1] = second;

        second.index = 4;
        _expectPublish(GlauxKeystoreAnchor.InvalidQuorum.selector, w, p);
        second.index = 3;
        _expectPublish(GlauxKeystoreAnchor.InvalidKey.selector, w, p);
        second.index = 2;
        _expectPublish(GlauxKeystoreAnchor.InvalidKey.selector, w, p);
        second.index = 1;

        first.pk = KeystoreFixtures.pk(9);
        _expectPublish(GlauxKeystoreAnchor.InvalidKey.selector, w, p);
        first.pk = KeystoreFixtures.pk(1);

        _publish(w, p);
        _assertRecord(w, START);
    }

    /// @dev A vote for another anchor, chain, account, birth commitment or digest type does not authorize.
    function test_wrongDomainReverts() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Wallet memory other = _enroll(_seats(4, 5, 6, 0));
        uint16[4] memory next = _seats(1, 2, 7, 0);
        bytes4 refused = GlauxKeystoreAnchor.InvalidSignature.selector;

        _expectPublish(refused, w, _packet(w, next, false, 2, _domainFor(l1ChainId, address(0xA11CE), w.account, w.c)));
        _expectPublish(
            refused, w, _packet(w, next, false, 2, _domainFor(l1ChainId + 1, address(anchor), w.account, w.c))
        );
        _expectPublish(
            refused, w, _packet(w, next, false, 2, _domainFor(l1ChainId, address(anchor), other.account, w.c))
        );
        _expectPublish(
            refused, w, _packet(w, next, false, 2, _domainFor(l1ChainId, address(anchor), w.account, other.c))
        );

        Packet memory p = _rotation(w, next);
        PqVote[2] memory honest = p.quorum;
        p.quorum = _pair(w.seats, _consentDigest(_domain(w.account, w.c), p.commitment));
        _expectPublish(refused, w, p);
        p.quorum = honest;

        // The same signed packet on a fork with another chain ID.
        vm.chainId(l1ChainId + 1);
        _expectPublish(refused, w, p);
        vm.chainId(l1ChainId);
        _publish(w, p);
        _assertRecord(w, START);
    }

    function test_stepShapeRules() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        bytes32 d = _domain(w.account, w.c);
        bytes4 step = GlauxKeystoreAnchor.InvalidStep.selector;
        bytes4 reserve = GlauxKeystoreAnchor.InvalidReserve.selector;

        // A rotation advances the reserve epoch by exactly one and installs a valid reserve.
        _expectPublish(step, w, _packet(w, _seats(1, 2, 4, 0), false, 1, d));
        _expectPublish(step, w, _packet(w, _seats(1, 2, 4, 0), false, 3, d));
        _expectPublish(reserve, w, _packet(w, _seats(1, 0, 0, 0), false, 2, d));
        _expectPublish(reserve, w, _packet(w, _seats(1, 2, 1, 0), false, 2, d));

        // The migration preserves the reserve byte for byte.
        _expectPublish(step, w, _packet(w, _seats(1, 2, 4, 0), true, 1, d));
        _expectPublish(step, w, _packet(w, _seats(1, 2, 3, 0), true, 2, d));
        _expectPublish(step, w, _packet(w, _seats(0, 0, 0, 0), true, 1, d));

        // The predecessor opening must reproduce the stored root.
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        p.update.prevKeyIds[2] = KeystoreFixtures.keyId(9);
        _expectPublish(GlauxKeystoreAnchor.InvalidOpening.selector, w, p);
        p.update.prevKeyIds = _ids(_seats(0, 0, 0, 0));
        _expectPublish(GlauxKeystoreAnchor.InvalidOpening.selector, w, p);
        _assertRecord(w, START);
    }

    /// @dev A wallet at an address that never enrolled.
    function _stranger() internal pure returns (Wallet memory w) {
        w.account = address(0x51A);
    }
}

// ================================================================================================== anchor proofs

contract GlauxKeystoreAnchorProofTest is KeystoreFixture {
    function test_possessionRules() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        bytes4 refused = GlauxKeystoreAnchor.InvalidPossession.selector;
        PqVote[] memory honest = p.possession;
        assertEq(honest.length, 1, "one incoming key");

        p.possession = new PqVote[](0);
        _expectPublish(refused, w, p);
        p.possession = new PqVote[](2);
        p.possession[0] = honest[0];
        p.possession[1] = honest[0];
        _expectPublish(refused, w, p);
        p.possession = honest;

        honest[0].index = 3;
        _expectPublish(refused, w, p);
        honest[0].index = 2;
        honest[0].pk = KeystoreFixtures.pk(9);
        _expectPublish(refused, w, p);
        honest[0].pk = KeystoreFixtures.pk(4);

        // A signature over the step vote is not a possession proof.
        bytes memory sig = honest[0].sig;
        honest[0].sig = KeystoreFixtures.signature(honest[0].pk, _voteDigest(_domain(w.account, w.c), p.commitment));
        _expectPublish(GlauxKeystoreAnchor.InvalidSignature.selector, w, p);
        honest[0].sig = sig;
        _publish(w, p);

        // The migration introduces no key and takes no proof.
        Packet memory m = _migration(w);
        m.possession = honest;
        _expectPublish(refused, w, m);

        // Key 3 left the reserve in the first step: bringing it back needs a fresh proof.
        Packet memory back = _rotation(w, _seats(1, 2, 4, 3));
        assertEq(back.possession.length, 1, "a reintroduced key");
        assertEq(uint256(back.possession[0].index), 3);
        _publish(w, back);
        _assertRecord(w, START);
    }

    function test_signatureAndVerifierFailures() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        Packet memory p = _rotation(w, _seats(1, 2, 4, 0));
        bytes memory sig = p.quorum[1].sig;
        bytes4 refused = GlauxKeystoreAnchor.InvalidSignature.selector;

        p.quorum[1].sig = _cut(sig, G.SLH_SIG_LEN - 1);
        _expectPublish(refused, w, p);
        p.quorum[1].sig = bytes.concat(sig, hex"00");
        _expectPublish(refused, w, p);
        p.quorum[1].sig = _flip(sig, 100);
        _expectPublish(refused, w, p);
        p.quorum[1].sig = sig;

        for (uint256 mode = 1; mode <= 3; ++mode) {
            verifier.setMode(mode);
            _expectPublish(GlauxKeystoreAnchor.VerifierFailed.selector, w, p);
        }
        verifier.setMode(0);

        // The verifier is checked against its pinned code hash on every use.
        bytes memory code = address(verifier).code;
        vm.etch(address(verifier), abi.encodePacked(code, hex"00"));
        _expectPublish(GlauxKeystoreAnchor.InadmissibleVerifier.selector, w, p);
        vm.etch(address(verifier), hex"");
        _expectPublish(GlauxKeystoreAnchor.InadmissibleVerifier.selector, w, p);
        vm.etch(address(verifier), code);

        _publish(w, p);
        _assertRecord(w, START);
    }

    function test_constructorPinsVerifierAndProfile() public {
        bytes32 pinned = address(verifier).codehash;

        vm.expectRevert(GlauxKeystoreAnchor.InadmissibleVerifier.selector);
        new GlauxKeystoreAnchor(verifier, keccak256("glaux.test.keystore.other-code"), IMPLEMENTATION, PROFILE_HASH);
        vm.expectRevert(GlauxKeystoreAnchor.InadmissibleVerifier.selector);
        new GlauxKeystoreAnchor(ISlhVerifier(address(0xDEAD)), keccak256(""), IMPLEMENTATION, PROFILE_HASH);
        vm.expectRevert(GlauxKeystoreAnchor.InadmissibleVerifier.selector);
        new GlauxKeystoreAnchor(ISlhVerifier(address(0)), bytes32(0), IMPLEMENTATION, PROFILE_HASH);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidProfile.selector);
        new GlauxKeystoreAnchor(verifier, pinned, address(0), PROFILE_HASH);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidProfile.selector);
        new GlauxKeystoreAnchor(verifier, pinned, IMPLEMENTATION, bytes32(0));

        assertEq(address(anchor.SLH_VERIFIER()), address(verifier));
        assertEq(anchor.SLH_VERIFIER_CODE_HASH(), pinned);
        assertEq(anchor.PROFILE_HASH(), PROFILE_HASH);
        assertEq(anchor.INIT_HASH(), initHash);
    }

    function test_hybridBirthRules() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory b = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(b, seats);

        vm.expectRevert(GlauxKeystoreAnchor.AccountMismatch.selector);
        anchor.enroll(address(0xBAD), b, consent);

        b.n = 2;
        vm.expectRevert(G.BadEncoding.selector);
        anchor.enroll(w.account, b, consent);
        b.n = 5;
        vm.expectRevert(G.BadEncoding.selector);
        anchor.enroll(w.account, b, consent);
        b.n = 4;

        bytes32 slot = b.slotHashes[1];
        b.slotHashes[1] = bytes32(0);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidBirth.selector);
        anchor.enroll(w.account, b, consent);
        b.slotHashes[1] = b.slotHashes[0];
        vm.expectRevert(GlauxKeystoreAnchor.InvalidBirth.selector);
        anchor.enroll(w.account, b, consent);
        b.slotHashes[1] = slot;

        bytes32 id = b.keyIds[1];
        b.keyIds[1] = b.keyIds[0];
        vm.expectRevert(GlauxKeystoreAnchor.InvalidReserve.selector);
        anchor.enroll(w.account, b, consent);
        b.keyIds[1] = bytes32(0);
        b.keyIds[2] = bytes32(0);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidReserve.selector);
        anchor.enroll(w.account, b, consent);
        b.keyIds[1] = id;
        b.keyIds[2] = KeystoreFixtures.keyId(3);

        anchor.enroll(w.account, b, consent);
        _assertRecord(w, START);
        vm.expectRevert(GlauxKeystoreAnchor.AlreadyEnrolled.selector);
        anchor.enroll(w.account, b, consent);

        // Three curve slots derive another account.
        b.n = 3;
        (Wallet memory three, PqVote[2] memory threeConsent) = _enrollment(b, seats);
        assertTrue(three.account != w.account, "the slot count is committed");
        anchor.enroll(three.account, b, threeConsent);
        _assertRecord(three, START);
    }

    function test_nativeBirthRules() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory b = _nativeBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(b, seats);

        // No module with a policy, a module without a code hash, a module with the hash of empty code.
        b.initPolicyHash = keccak256("glaux.test.keystore.policy");
        vm.expectRevert(GlauxKeystoreAnchor.InvalidBirth.selector);
        anchor.enroll(w.account, b, consent);
        b.module = address(0xBEEF);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidBirth.selector);
        anchor.enroll(w.account, b, consent);
        b.moduleCodeHash = keccak256("");
        vm.expectRevert(GlauxKeystoreAnchor.InvalidBirth.selector);
        anchor.enroll(w.account, b, consent);

        b.moduleCodeHash = keccak256("glaux.test.keystore.module-runtime");
        (Wallet memory native, PqVote[2] memory nativeConsent) = _enrollment(b, seats);
        assertTrue(native.account != w.account, "the module triple is committed");
        anchor.enroll(native.account, b, nativeConsent);
        assertTrue(native.modePq);
        _assertRecord(native, START);

        // A damaged consent is refused like any other vote.
        b.moduleCodeHash = keccak256("glaux.test.keystore.second-runtime");
        (native, nativeConsent) = _enrollment(b, seats);
        nativeConsent[1].index = 0;
        vm.expectRevert(GlauxKeystoreAnchor.InvalidQuorum.selector);
        anchor.enroll(native.account, b, nativeConsent);
    }

    /// @dev The double and the real verifier answer the anchor's exact call with one word, 0 or 1, and never
    /// accept each other's signatures.
    function test_realVerifierParityWithDouble() public {
        address real = deployCode("GlauxSlhVerifier.sol:GlauxSlhVerifier");
        assertEq(ISlhVerifier.verifyPure.selector, GlauxSlhVerifier.verifyPure.selector, "interface selector");

        string memory json = vm.readFile("test/vectors/slh-diff/positive.json");
        assertEq(vm.parseJsonString(json, ".cases[0].id"), "pos/k0/d0/det", "recorded case");
        assertTrue(vm.parseJsonBool(json, ".cases[0].expected"), "a positive case");
        assertEq(vm.parseJsonBytes(json, ".cases[0].ctx").length, 0, "empty context");
        bytes memory key = vm.parseJsonBytes(json, ".cases[0].pk");
        bytes memory m = vm.parseJsonBytes(json, ".cases[0].m");
        bytes memory sig = vm.parseJsonBytes(json, ".cases[0].sig");
        assertEq(key.length, 32, "key length");
        assertEq(m.length, 32, "digest length");
        assertEq(sig.length, G.SLH_SIG_LEN, "signature length");

        assertEq(_answer(real, key, m, sig), 1, "the real verifier accepts the recorded signature");
        assertEq(_answer(address(verifier), key, m, sig), 0, "the double refuses a real signature");
        assertEq(_answer(real, key, m, _flip(sig, 4000)), 0, "the real verifier refuses a damaged signature");

        bytes memory filler = KeystoreFixtures.signature(bytes32(key), bytes32(m));
        assertEq(_answer(address(verifier), key, m, filler), 1, "the double accepts its filler");
        assertEq(_answer(real, key, m, filler), 0, "the real verifier refuses the filler");
    }

    /// @dev With the real verifier pinned, fillers fail as invalid signatures, not as a verifier failure.
    function test_anchorPinnedToRealVerifierRefusesFillers() public {
        address real = deployCode("GlauxSlhVerifier.sol:GlauxSlhVerifier");
        GlauxKeystoreAnchor pinned =
            new GlauxKeystoreAnchor(ISlhVerifier(real), real.codehash, IMPLEMENTATION, PROFILE_HASH);
        assertEq(address(pinned.SLH_VERIFIER()), real);
        assertEq(pinned.SLH_VERIFIER_CODE_HASH(), real.codehash);

        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory b = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollmentAt(address(pinned), b, seats);
        vm.expectRevert(GlauxKeystoreAnchor.InvalidSignature.selector);
        pinned.enroll(w.account, b, consent);

        (bytes32 pqRoot,,, bytes32 checkpointHash,) = pinned.checkpointOf(w.account);
        assertEq(pqRoot, bytes32(0), "nothing enrolled");
        assertEq(checkpointHash, bytes32(0), "nothing enrolled");
    }

    /// @dev The answer to the anchor's call shape: the key, the empty context, the 32-byte digest, the signature.
    function _answer(address target, bytes memory key, bytes memory m, bytes memory sig)
        internal
        view
        returns (uint256)
    {
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeCall(ISlhVerifier.verifyPure, (key, "", m, sig)));
        assertTrue(ok, "the verifier reverted");
        assertEq(ret.length, 32, "one return word");
        return uint256(bytes32(ret));
    }
}

contract GlauxKeystoreAnchorLiveTest is KeystoreFixture {
    address private constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    function test_bareCloneCanEnrollAndPublish() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        _deployBareClone(w);
        GlauxAccount live = GlauxAccount(payable(w.account));
        assertEq(live.state(), 0);
        assertEq(live.pqRoot(), bytes32(0));
        anchor.enroll(w.account, birth, consent);
        _assertRecord(w, START);

        _rotate(w, _seats(1, 2, 4, 0));
        _assertRecord(w, START);
    }

    function test_liveMatchingBirthCanEnroll() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _nativeBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        _deployClone(w);
        anchor.enroll(w.account, birth, consent);
        (bytes32 root,, bool modePq, bytes32 commitment,) = anchor.checkpointOf(w.account);
        assertEq(root, w.pqRoot);
        assertTrue(modePq);
        assertEq(commitment, w.checkpointHash);
    }

    function test_liveRotatedReserveRejectsBirthConsent() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        _deployClone(w);
        bytes32 rotatedRoot = GlauxCommit.pqRoot(2, _ids(_seats(1, 2, 4, 0)));
        vm.store(w.account, bytes32(G.PQ_ROOT_SLOT), rotatedRoot);
        assertEq(GlauxAccount(payable(w.account)).pqRoot(), rotatedRoot);
        vm.expectRevert(GlauxKeystoreAnchor.AccountStateMismatch.selector);
        anchor.enroll(w.account, birth, consent);
    }

    function test_liveModeMismatchRejectsBirthConsent() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        _deployClone(w);
        vm.store(w.account, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | G.MODE_PQ));
        vm.expectRevert(GlauxKeystoreAnchor.AccountStateMismatch.selector);
        anchor.enroll(w.account, birth, consent);
    }

    function test_nonCloneRuntimeRejectsMatchingState() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        vm.etch(w.account, vm.getDeployedCode("GlauxAccount.sol:GlauxAccount"));
        vm.store(w.account, bytes32(G.PQ_ROOT_SLOT), w.pqRoot);
        assertEq(GlauxAccount(payable(w.account)).pqRoot(), w.pqRoot);
        vm.expectRevert(GlauxKeystoreAnchor.AccountStateMismatch.selector);
        anchor.enroll(w.account, birth, consent);
    }

    function test_publishMatchesLivePredecessor() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        _deployClone(w);
        _rotate(w, _seats(1, 2, 4, 0));
        _assertRecord(w, START);
    }

    function test_publishCatchesUpToLiveSuccessor() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        _deployClone(w);
        Packet memory rotation = _rotation(w, _seats(1, 2, 4, 0));
        vm.store(w.account, bytes32(G.PQ_ROOT_SLOT), rotation.pqRoot);
        _publish(w, rotation);
        _assertRecord(w, START);
    }

    function test_publishRejectsDivergedLiveState() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        _deployClone(w);
        Packet memory rotation = _rotation(w, _seats(1, 2, 4, 0));
        bytes32 otherRoot = GlauxCommit.pqRoot(2, _ids(_seats(5, 6, 7, 0)));
        vm.store(w.account, bytes32(G.PQ_ROOT_SLOT), otherRoot);
        _expectPublish(GlauxKeystoreAnchor.AccountStateMismatch.selector, w, rotation);
        _assertRecord(w, START);
    }

    function test_enrollRejectsMalformedLiveState() public {
        uint16[4] memory seats = _seats(1, 2, 3, 0);
        KeystoreBirth memory birth = _hybridBirth(seats);
        (Wallet memory w, PqVote[2] memory consent) = _enrollment(birth, seats);
        _deployClone(w);
        bytes memory stateCall = abi.encodeCall(GlauxAccount.state, ());
        bytes memory rootCall = abi.encodeCall(GlauxAccount.pqRoot, ());

        vm.mockCall(w.account, stateCall, "");
        vm.expectRevert(GlauxKeystoreAnchor.AccountStateMismatch.selector);
        anchor.enroll(w.account, birth, consent);
        vm.clearMockedCalls();

        vm.mockCall(w.account, rootCall, abi.encode(w.pqRoot, bytes32(0)));
        vm.expectRevert(GlauxKeystoreAnchor.AccountStateMismatch.selector);
        anchor.enroll(w.account, birth, consent);
    }

    function test_publishRejectsMalformedLiveState() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        _deployClone(w);
        Packet memory rotation = _rotation(w, _seats(1, 2, 4, 0));
        vm.mockCall(w.account, abi.encodeCall(GlauxAccount.state, ()), hex"01");
        _expectPublish(GlauxKeystoreAnchor.AccountStateMismatch.selector, w, rotation);
        vm.clearMockedCalls();

        vm.mockCall(w.account, abi.encodeCall(GlauxAccount.pqRoot, ()), "");
        _expectPublish(GlauxKeystoreAnchor.AccountStateMismatch.selector, w, rotation);
        _assertRecord(w, START);
    }

    function _deployBareClone(Wallet memory w) private {
        // The account getters only need storage. Use the actual runtime and the deterministic clone creation path.
        vm.etch(IMPLEMENTATION, vm.getDeployedCode("GlauxAccount.sol:GlauxAccount"));
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        (bool ok,) = NICK.call(bytes.concat(w.c, GlauxCommit.cloneInitCode(IMPLEMENTATION)));
        assertTrue(ok);
        assertEq(w.account.codehash, anchor.CLONE_RUNTIME_HASH());
    }

    function _deployClone(Wallet memory w) private {
        _deployBareClone(w);
        vm.store(w.account, bytes32(G.PQ_ROOT_SLOT), w.pqRoot);
        vm.store(w.account, bytes32(G.STATE_SLOT), bytes32(G.ANCHORED | (w.modePq ? G.MODE_PQ : 0)));
    }
}

// ================================================================================================== proof fixture

abstract contract KeystoreProofFixture is KeystoreFixture {
    uint64 internal constant L1_BLOCK = 21_000_000;
    /// @dev An account with no record on the anchor, for worlds made of fabricated anchor storage.
    address internal constant GHOST = address(0xA11CE);

    // Defects of a proof node on the target path. Each is hashed into its parent.
    uint256 internal constant D_NONE = 0;
    uint256 internal constant D_LEAF_VALUE_LONG_FORM = 1; // value with a long-form length under 56 bytes
    uint256 internal constant D_LEAF_LIST_LEADING_ZERO = 2; // list length with a leading zero byte
    uint256 internal constant D_LEAF_LIST_OVERRUN = 3; // list length one byte past the node
    uint256 internal constant D_LEAF_TRAILING = 4; // one byte after the list
    uint256 internal constant D_LEAF_EMPTY_VALUE = 5;
    uint256 internal constant D_LEAF_BAD_FLAG = 6; // hex-prefix flag 6
    uint256 internal constant D_LEAF_PADDING = 7; // even path with a nonzero pad nibble
    uint256 internal constant D_LEAF_PATH_FLIP = 8; // last nibble differs from the key
    uint256 internal constant D_LEAF_PATH_SHORT = 9; // path two nibbles short of the key
    uint256 internal constant D_EXT_OVER_LEAF = 10; // an extension that leads to a leaf
    uint256 internal constant D_EXT_PATH_FLIP = 11; // extension nibble differs from the key
    uint256 internal constant D_EXT_EMPTY_PATH = 12; // extension without nibbles
    uint256 internal constant D_EXT_BAD_CHILD = 13; // extension with an empty child
    uint256 internal constant D_BRANCH_OVER_LEAF = 14; // a branch with a single child
    uint256 internal constant D_BRANCH_TRUNCATED = 15; // sixteen items
    uint256 internal constant D_BRANCH_EXTRA_ITEM = 16; // eighteen items
    uint256 internal constant D_BRANCH_VALUE = 17; // a value in the seventeenth item
    uint256 internal constant D_BRANCH_BAD_CHILD = 18; // a one-byte child
    uint256 internal constant D_BRANCH_SINGLE_BYTE_ITEM = 19; // 0x8105 as a child
    uint256 internal constant D_BRANCH_EMBEDDED_PATH_CHILD = 20; // an embedded leaf with the wrong path length

    struct Trie {
        bytes32[] keys;
        bytes[] values;
        bytes32 target;
        uint256 defect;
        bytes[] proof;
        uint256 used;
    }

    struct Proofs {
        bytes[] account;
        bytes[] slot;
    }

    KeystoreOracleDouble internal oracle;
    GlauxL2KeystoreAdapter internal adapter;

    function setUp() public virtual override {
        super.setUp();
        oracle = new KeystoreOracleDouble();
        adapter = new GlauxL2KeystoreAdapter(
            oracle, l1ChainId, address(anchor), address(anchor).codehash, PROFILE_HASH, initHash
        );
    }

    // ------------------------------------------------------------------------------------------ trie

    /// @dev Root of the secure trie over `keys` (already hashed) and the hashed nodes on the path to `target`,
    /// root first. Every value is at least 32 bytes, so every node is referenced by hash.
    function _prove(bytes32[] memory keys, bytes[] memory values, bytes32 target, uint256 defect)
        internal
        pure
        returns (bytes32 root, bytes[] memory proof)
    {
        Trie memory t;
        t.keys = keys;
        t.values = values;
        t.target = target;
        t.defect = defect;
        t.proof = new bytes[](70);
        uint256[] memory members = new uint256[](keys.length);
        for (uint256 i; i < keys.length; ++i) {
            members[i] = i;
        }
        root = keccak256(_node(t, members, 0));
        proof = new bytes[](t.used);
        for (uint256 i; i < t.used; ++i) {
            proof[i] = t.proof[i];
        }
    }

    /// @dev The node over `members`, whose keys share their first `depth` nibbles. A node on the target path
    /// takes its proof position before its children are built.
    function _node(Trie memory t, uint256[] memory members, uint256 depth) internal pure returns (bytes memory node) {
        bool onPath = _holdsTarget(t, members);
        uint256 position;
        if (onPath) position = t.used++;
        uint256 defect = onPath ? t.defect : D_NONE;
        if (members.length == 1) {
            node = _leafNode(t, members[0], depth, defect);
        } else {
            uint256 shared = _sharedNibbles(t, members, depth);
            if (shared == 0) {
                node = _branchNode(t, members, depth, defect);
            } else {
                bytes memory child = _node(t, members, depth + shared);
                node = KeystoreRlp.list(
                    abi.encodePacked(
                        KeystoreRlp.str(KeystoreRlp.hexPrefix(t.keys[members[0]], depth, shared, false)),
                        KeystoreRlp.word(keccak256(child))
                    )
                );
            }
        }
        if (onPath) t.proof[position] = node;
    }

    function _leafNode(Trie memory t, uint256 member, uint256 depth, uint256 defect)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 key = t.keys[member];
        if (defect >= D_EXT_OVER_LEAF && defect <= D_BRANCH_OVER_LEAF) {
            return _wrappedLeaf(t, key, t.values[member], depth, defect);
        }
        bytes memory path = KeystoreRlp.hexPrefix(key, depth, 64 - depth, true);
        bytes memory value = KeystoreRlp.str(t.values[member]);
        if (defect == D_LEAF_VALUE_LONG_FORM) {
            value = abi.encodePacked(bytes1(0xb8), uint8(t.values[member].length), t.values[member]);
        }
        if (defect == D_LEAF_EMPTY_VALUE) value = hex"80";
        if (defect == D_LEAF_BAD_FLAG) path[0] = bytes1(uint8(path[0]) | 0x40);
        if (defect == D_LEAF_PADDING) path[0] = bytes1(uint8(path[0]) | 0x01);
        if (defect == D_LEAF_PATH_FLIP) path[path.length - 1] = bytes1(uint8(path[path.length - 1]) ^ 0x01);
        if (defect == D_LEAF_PATH_SHORT) path = _cut(path, path.length - 1);
        bytes memory payload = abi.encodePacked(KeystoreRlp.str(path), value);
        if (defect == D_LEAF_LIST_LEADING_ZERO) {
            return abi.encodePacked(bytes2(0xf900), uint8(payload.length), payload);
        }
        if (defect == D_LEAF_LIST_OVERRUN) {
            return abi.encodePacked(bytes1(0xf8), uint8(payload.length + 1), payload);
        }
        if (defect == D_LEAF_TRAILING) return abi.encodePacked(KeystoreRlp.list(payload), bytes1(0x00));
        return KeystoreRlp.list(payload);
    }

    /// @dev A malformed one-nibble extension, or a single-child branch, above the honest leaf one nibble deeper.
    /// The leaf follows its wrapper in the proof.
    function _wrappedLeaf(Trie memory t, bytes32 key, bytes memory value, uint256 depth, uint256 defect)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory inner = KeystoreRlp.list(
            abi.encodePacked(
                KeystoreRlp.str(KeystoreRlp.hexPrefix(key, depth + 1, 63 - depth, true)), KeystoreRlp.str(value)
            )
        );
        t.proof[t.used++] = inner;
        bytes memory ref = KeystoreRlp.word(keccak256(inner));
        if (defect == D_BRANCH_OVER_LEAF) {
            bytes memory payload;
            for (uint256 nibble; nibble < 16; ++nibble) {
                if (nibble == KeystoreRlp.nib(key, depth)) payload = abi.encodePacked(payload, ref);
                else payload = abi.encodePacked(payload, hex"80");
            }
            return KeystoreRlp.list(abi.encodePacked(payload, hex"80"));
        }
        bytes memory path = KeystoreRlp.hexPrefix(key, depth, 1, false);
        if (defect == D_EXT_PATH_FLIP) path[0] = bytes1(uint8(path[0]) ^ 0x01);
        if (defect == D_EXT_EMPTY_PATH) path = hex"00";
        if (defect == D_EXT_BAD_CHILD) ref = hex"80";
        return KeystoreRlp.list(abi.encodePacked(KeystoreRlp.str(path), ref));
    }

    function _branchNode(Trie memory t, uint256[] memory members, uint256 depth, uint256 defect)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory payload;
        bool spoiled;
        for (uint256 nibble; nibble < 16; ++nibble) {
            uint256[] memory sub = _withNibble(t, members, depth, nibble);
            bytes memory item = hex"80";
            if (sub.length != 0) {
                item = KeystoreRlp.word(keccak256(_node(t, sub, depth + 1)));
                if (defect == D_BRANCH_EMBEDDED_PATH_CHILD && _holdsTarget(t, sub)) item = hex"c22001";
            } else if (!spoiled && defect == D_BRANCH_SINGLE_BYTE_ITEM) {
                item = hex"8105";
                spoiled = true;
            } else if (!spoiled && defect == D_BRANCH_BAD_CHILD) {
                item = hex"05";
                spoiled = true;
            }
            payload = abi.encodePacked(payload, item);
        }
        if (defect == D_BRANCH_VALUE) payload = abi.encodePacked(payload, hex"01");
        else if (defect != D_BRANCH_TRUNCATED) payload = abi.encodePacked(payload, hex"80");
        if (defect == D_BRANCH_EXTRA_ITEM) payload = abi.encodePacked(payload, hex"80");
        return KeystoreRlp.list(payload);
    }

    function _holdsTarget(Trie memory t, uint256[] memory members) internal pure returns (bool) {
        for (uint256 i; i < members.length; ++i) {
            if (t.keys[members[i]] == t.target) return true;
        }
        return false;
    }

    function _withNibble(Trie memory t, uint256[] memory members, uint256 depth, uint256 nibble)
        internal
        pure
        returns (uint256[] memory sub)
    {
        uint256 n;
        for (uint256 i; i < members.length; ++i) {
            if (KeystoreRlp.nib(t.keys[members[i]], depth) == nibble) ++n;
        }
        sub = new uint256[](n);
        n = 0;
        for (uint256 i; i < members.length; ++i) {
            if (KeystoreRlp.nib(t.keys[members[i]], depth) == nibble) sub[n++] = members[i];
        }
    }

    /// @dev Number of nibbles from `depth` that all members share. The keys are distinct.
    function _sharedNibbles(Trie memory t, uint256[] memory members, uint256 depth) internal pure returns (uint256 n) {
        bytes32 first = t.keys[members[0]];
        while (true) {
            uint256 nibble = KeystoreRlp.nib(first, depth + n);
            for (uint256 i = 1; i < members.length; ++i) {
                if (KeystoreRlp.nib(t.keys[members[i]], depth + n) != nibble) return n;
            }
            ++n;
        }
    }

    /// @dev A path next to `target`: one that shares its first byte, which puts an extension and a second branch
    /// on the target path, or one under another child of the root branch.
    function _neighbour(bytes32 target, bool sharesFirstByte) internal pure returns (bytes32 path) {
        bytes32 seed = keccak256("glaux.test.keystore.neighbour");
        for (uint256 i;; ++i) {
            assembly ("memory-safe") {
                mstore(0, seed)
                mstore(32, i)
                path := keccak256(0, 64)
            }
            if (sharesFirstByte ? path[0] == target[0] : (path[0] >> 4) != (target[0] >> 4)) return path;
        }
    }

    /// @dev A trie that holds `value` at `target`, alone or with the two neighbours, and the proof of `target`.
    function _trie(bytes32 target, bytes memory value, bool neighbours, uint256 defect)
        internal
        pure
        returns (bytes32 root, bytes[] memory proof)
    {
        uint256 n = neighbours ? 3 : 1;
        bytes32[] memory keys = new bytes32[](n);
        bytes[] memory values = new bytes[](n);
        keys[0] = target;
        values[0] = value;
        if (neighbours) {
            keys[1] = _neighbour(target, true);
            keys[2] = _neighbour(target, false);
            values[1] = KeystoreRlp.word(keccak256("glaux.test.keystore.neighbour.shared"));
            values[2] = KeystoreRlp.word(keccak256("glaux.test.keystore.neighbour.other"));
        }
        return _prove(keys, values, target, defect);
    }

    // ------------------------------------------------------------------------------------------ worlds

    function _slotPath(address account) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(keccak256(abi.encode(account, uint256(0)))));
    }

    function _anchorPath() internal view returns (bytes32) {
        return keccak256(abi.encodePacked(address(anchor)));
    }

    function _accountLeaf(bytes32 storageRoot, bytes32 codeHash) internal pure returns (bytes memory) {
        return KeystoreRlp.list(
            abi.encodePacked(
                KeystoreRlp.integer(1),
                KeystoreRlp.integer(0),
                KeystoreRlp.word(storageRoot),
                KeystoreRlp.word(codeHash)
            )
        );
    }

    /// @dev The anchor's storage trie content: the five words of every enrolled record, read from its storage.
    function _anchorStorage() internal view returns (bytes32[] memory paths, bytes[] memory values) {
        uint256 count = enrolled.length;
        paths = new bytes32[](count * 5);
        values = new bytes[](count * 5);
        for (uint256 a; a < count; ++a) {
            uint256 base = uint256(anchor.checkpointSlot(enrolled[a]));
            for (uint256 i; i < 5; ++i) {
                bytes32 stored = vm.load(address(anchor), bytes32(base + i));
                require(stored != bytes32(0), "fixture: empty record word");
                paths[a * 5 + i] = keccak256(abi.encodePacked(base + i));
                values[a * 5 + i] = KeystoreRlp.integer(uint256(stored));
            }
        }
    }

    /// @dev Publishes, for `blockNumber`, a state root under which the anchor account has this leaf.
    function _publishAccount(bytes memory accountLeaf, uint64 blockNumber) internal returns (bytes[] memory proof) {
        bytes32 stateRoot;
        (stateRoot, proof) = _trie(_anchorPath(), accountLeaf, true, D_NONE);
        oracle.set(blockNumber, stateRoot);
    }

    /// @dev Proofs of the head word of `account` in the anchor's real storage.
    function _liveProofs(address account, uint64 blockNumber) internal returns (Proofs memory p) {
        (bytes32[] memory paths, bytes[] memory values) = _anchorStorage();
        bytes32 storageRoot;
        (storageRoot, p.slot) = _prove(paths, values, _slotPath(account), D_NONE);
        p.account = _publishAccount(_accountLeaf(storageRoot, address(anchor).codehash), blockNumber);
    }

    /// @dev Proofs in a world whose anchor storage holds `slotValue` at the head slot of `account`.
    function _syntheticProofs(
        address account,
        bytes memory slotValue,
        bool neighbours,
        uint256 defect,
        uint64 blockNumber
    ) internal returns (Proofs memory p) {
        bytes32 storageRoot;
        (storageRoot, p.slot) = _trie(_slotPath(account), slotValue, neighbours, defect);
        p.account = _publishAccount(_accountLeaf(storageRoot, address(anchor).codehash), blockNumber);
    }

    // ------------------------------------------------------------------------------------------ openings

    function _opening(Wallet memory w) internal view returns (CheckpointOpening memory o) {
        o.birthCommitment = w.c;
        o.revocationEpoch = w.epoch;
        o.prevCheckpointHash = w.prevCheckpointHash;
        o.prevModePq = w.prevModePq;
        o.prevPqEpoch = w.prevPqEpoch;
        o.prevPqRoot = w.prevPqRoot;
        o.modePq = w.modePq;
        o.pqEpoch = w.pqEpoch;
        o.pqRoot = w.pqRoot;
        (,,,, o.updatedAt) = anchor.checkpointOf(w.account);
    }

    /// @dev A fabricated step head at `epoch`.
    function _syntheticOpening(uint64 epoch, bool modePq) internal pure returns (CheckpointOpening memory o) {
        o.birthCommitment = keccak256("glaux.test.keystore.synthetic.birth");
        o.revocationEpoch = epoch;
        o.prevCheckpointHash = keccak256(abi.encode("glaux.test.keystore.synthetic.prev", epoch));
        o.prevPqEpoch = uint32(epoch);
        o.prevPqRoot = keccak256(abi.encode("glaux.test.keystore.synthetic.root", epoch));
        o.modePq = modePq;
        o.pqEpoch = uint32(epoch) + 1;
        o.pqRoot = keccak256(abi.encode("glaux.test.keystore.synthetic.root", epoch + 1));
        o.updatedAt = uint64(START);
    }

    /// @dev The head word an opening commits to, recomputed from flat words.
    function _headOf(address account, CheckpointOpening memory o) internal view returns (bytes32) {
        bytes32 d = _domain(account, o.birthCommitment);
        bytes memory next = _state(o.modePq, o.pqEpoch, o.pqRoot);
        bytes32 commitment = o.revocationEpoch == 0
            ? _enrollCommitment(d, next)
            : _stepCommitment(
                d, o.revocationEpoch, o.prevCheckpointHash, _state(o.prevModePq, o.prevPqEpoch, o.prevPqRoot), next
            );
        return _headWord(d, commitment, o.updatedAt);
    }

    function _headValue(address account, CheckpointOpening memory o) internal view returns (bytes memory) {
        return KeystoreRlp.integer(uint256(_headOf(account, o)));
    }

    // ------------------------------------------------------------------------------------------ mirror

    /// @dev Proves the current head of `w` at `blockNumber` and applies it.
    function _apply(Wallet memory w, uint64 blockNumber) internal {
        CheckpointOpening memory o = _opening(w);
        Proofs memory p = _liveProofs(w.account, blockNumber);
        adapter.applyL1CheckpointProof(w.account, blockNumber, o, p.account, p.slot);
    }

    function _applySynthetic(address account, CheckpointOpening memory o, bool neighbours, uint64 blockNumber)
        internal
        returns (Proofs memory p)
    {
        p = _syntheticProofs(account, _headValue(account, o), neighbours, D_NONE, blockNumber);
        adapter.applyL1CheckpointProof(account, blockNumber, o, p.account, p.slot);
    }

    function _expectApply(bytes4 err, address account, uint64 blockNumber, CheckpointOpening memory o, Proofs memory p)
        internal
    {
        vm.expectRevert(err);
        adapter.applyL1CheckpointProof(account, blockNumber, o, p.account, p.slot);
    }

    function _assertMirror(Wallet memory w, uint256 writtenAt, uint256 blockNumber) internal view {
        (bytes32 pqRoot, uint64 epoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt) =
            adapter.effectiveState(w.account);
        assertEq(pqRoot, w.pqRoot, "mirror root");
        assertEq(uint256(epoch), uint256(w.epoch), "mirror epoch");
        assertEq(modePq, w.modePq, "mirror mode");
        assertEq(checkpointHash, w.checkpointHash, "mirror checkpoint");
        assertEq(uint256(updatedAt), writtenAt, "mirror time");
        (,,,, uint64 provenAt, uint32 pqEpoch,) = adapter.mirrors(w.account);
        assertEq(uint256(provenAt), blockNumber, "mirror block");
        assertEq(uint256(pqEpoch), uint256(w.pqEpoch), "mirror reserve epoch");
        _assertStateWithBlock(w.account, pqRoot, epoch, modePq, checkpointHash, updatedAt, provenAt);
    }

    function _assertUnset(address account) internal view {
        (bytes32 pqRoot, uint64 epoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt) =
            adapter.effectiveState(account);
        assertEq(pqRoot, bytes32(0));
        assertEq(uint256(epoch), 0);
        assertFalse(modePq);
        assertEq(checkpointHash, bytes32(0));
        assertEq(uint256(updatedAt), 0);
        assertFalse(adapter.isRevokedOrMigrated(account, 0));
        _assertStateWithBlock(account, bytes32(0), 0, false, bytes32(0), 0, 0);
    }

    function _assertStateWithBlock(
        address account,
        bytes32 root,
        uint64 epoch,
        bool modePq,
        bytes32 commitment,
        uint64 updatedAt,
        uint64 provenAt
    ) private view {
        (bool ok, bytes memory result) =
            address(adapter).staticcall(abi.encodeCall(adapter.effectiveStateWithBlock, (account)));
        assertTrue(ok);
        assertEq(result, abi.encode(root, epoch, modePq, commitment, updatedAt, provenAt));
    }
}

// ================================================================================================== mirror flows

contract GlauxL2KeystoreAdapterFlowTest is KeystoreProofFixture {
    /// @dev Anchor storage, an L1 state root over it, and the mirror advanced by account and storage proofs.
    function test_endToEndAnchorToMirror() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        Wallet memory b = _enroll(_seats(4, 5, 6, 0));
        _assertUnset(a.account);

        // The enrollment head.
        CheckpointOpening memory o = _opening(a);
        Proofs memory p = _liveProofs(a.account, L1_BLOCK);
        vm.expectEmit(address(adapter));
        emit GlauxL2KeystoreAdapter.L1CheckpointApplied(a.account, 0, a.checkpointHash, a.pqRoot, false, L1_BLOCK);
        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, o, p.account, p.slot);
        _assertMirror(a, START, L1_BLOCK);
        assertFalse(adapter.isRevokedOrMigrated(a.account, 0), "nothing revoked at enrollment");

        // Two rotations on L1. Only the tip is proven.
        vm.warp(START + 12);
        _rotate(a, _seats(1, 2, 7, 0));
        vm.warp(START + 24);
        _rotate(a, _seats(1, 8, 7, 0));
        _apply(a, L1_BLOCK + 2);
        _assertMirror(a, START + 24, L1_BLOCK + 2);
        assertTrue(adapter.isRevokedOrMigrated(a.account, 0), "epoch 0 is revoked");
        assertTrue(adapter.isRevokedOrMigrated(a.account, 1), "epoch 1 is revoked");
        assertFalse(adapter.isRevokedOrMigrated(a.account, 2), "epoch 2 is current");

        // The migration latches PQ mode for every local epoch.
        vm.warp(START + 36);
        _migrate(a);
        _apply(a, L1_BLOCK + 3);
        _assertMirror(a, START + 36, L1_BLOCK + 3);
        assertTrue(adapter.isRevokedOrMigrated(a.account, 3));
        assertTrue(adapter.isRevokedOrMigrated(a.account, type(uint64).max));

        // The other account is untouched until its own head is proven.
        _assertUnset(b.account);
        _apply(b, L1_BLOCK + 3);
        _assertMirror(b, START, L1_BLOCK + 3);
    }

    function test_staleAndRollbackEpochsRevert() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        vm.warp(START + 12);
        _rotate(a, _seats(1, 2, 7, 0));
        CheckpointOpening memory first = _opening(a);
        Proofs memory firstProofs = _liveProofs(a.account, L1_BLOCK);
        bytes32 firstRoot = oracle.l1StateRoot(L1_BLOCK);
        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, first, firstProofs.account, firstProofs.slot);

        // The same head again.
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, a.account, L1_BLOCK, first, firstProofs);

        vm.warp(START + 24);
        _rotate(a, _seats(1, 8, 7, 0));
        CheckpointOpening memory second = _opening(a);

        // A newer head needs a later block than the mirrored one.
        Proofs memory secondProofs = _liveProofs(a.account, L1_BLOCK);
        _expectApply(GlauxL2KeystoreAdapter.StaleL1Block.selector, a.account, L1_BLOCK, second, secondProofs);
        secondProofs = _liveProofs(a.account, L1_BLOCK - 1);
        _expectApply(GlauxL2KeystoreAdapter.StaleL1Block.selector, a.account, L1_BLOCK - 1, second, secondProofs);
        secondProofs = _liveProofs(a.account, L1_BLOCK + 5);
        adapter.applyL1CheckpointProof(a.account, L1_BLOCK + 5, second, secondProofs.account, secondProofs.slot);
        _assertMirror(a, START + 24, L1_BLOCK + 5);

        // The older head, still valid under its own state root, cannot roll the mirror back.
        oracle.set(L1_BLOCK + 9, firstRoot);
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, a.account, L1_BLOCK + 9, first, firstProofs);
        _assertMirror(a, START + 24, L1_BLOCK + 5);
    }

    function test_sameCheckpointRefreshesOnlyL1Block() public {
        Wallet memory w = _enroll(_seats(1, 2, 3, 0));
        vm.warp(START + 12);
        _migrate(w);
        _apply(w, L1_BLOCK);
        _assertMirror(w, START + 12, L1_BLOCK);

        vm.warp(START + 24);
        _apply(w, L1_BLOCK + 2);
        _assertMirror(w, START + 12, L1_BLOCK + 2);

        CheckpointOpening memory opening = _opening(w);
        Proofs memory p = _liveProofs(w.account, L1_BLOCK + 2);
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, w.account, L1_BLOCK + 2, opening, p);
        p = _liveProofs(w.account, L1_BLOCK + 1);
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, w.account, L1_BLOCK + 1, opening, p);
        _assertMirror(w, START + 12, L1_BLOCK + 2);
    }

    function test_differentCheckpointAtSameEpochReverts() public {
        _applySynthetic(GHOST, _syntheticOpening(1, true), false, L1_BLOCK);
        CheckpointOpening memory other = _syntheticOpening(1, true);
        other.pqRoot = keccak256("different reserve");
        Proofs memory p = _syntheticProofs(GHOST, _headValue(GHOST, other), false, D_NONE, L1_BLOCK + 1);
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, GHOST, L1_BLOCK + 1, other, p);
    }

    /// @dev Even a proven later head cannot clear PQ mode on the mirror.
    function test_modePqLatchNeverClears() public {
        _applySynthetic(GHOST, _syntheticOpening(1, true), false, L1_BLOCK);
        assertTrue(adapter.isRevokedOrMigrated(GHOST, type(uint64).max));

        CheckpointOpening memory classical = _syntheticOpening(2, false);
        Proofs memory p = _syntheticProofs(GHOST, _headValue(GHOST, classical), false, D_NONE, L1_BLOCK + 1);
        _expectApply(GlauxL2KeystoreAdapter.ModeDowngrade.selector, GHOST, L1_BLOCK + 1, classical, p);
        (, uint64 epoch, bool modePq,,) = adapter.effectiveState(GHOST);
        assertEq(uint256(epoch), 1);
        assertTrue(modePq);

        _applySynthetic(GHOST, _syntheticOpening(2, true), false, L1_BLOCK + 1);
        (, epoch, modePq,,) = adapter.effectiveState(GHOST);
        assertEq(uint256(epoch), 2);
        assertTrue(modePq);
    }

    /// @dev One leaf, and a branch, an extension, a branch and a leaf: both storage shapes verify.
    function test_syntheticWorldsVerify() public {
        Proofs memory p = _applySynthetic(GHOST, _syntheticOpening(1, false), false, L1_BLOCK);
        assertEq(p.slot.length, 1, "a single leaf");
        assertEq(p.account.length, 4, "branch, extension, branch, leaf");

        address second = address(0xB0B0);
        p = _applySynthetic(second, _syntheticOpening(3, false), true, L1_BLOCK);
        assertEq(p.slot.length, 4, "branch, extension, branch, leaf");
        (, uint64 epoch,,,) = adapter.effectiveState(second);
        assertEq(uint256(epoch), 3);
    }
}

// ================================================================================================== mirror guards

contract GlauxL2KeystoreAdapterGuardTest is KeystoreProofFixture {
    function test_unknownL1StateRootAndOracleFailuresRevert() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        CheckpointOpening memory o = _opening(a);
        Proofs memory p = _liveProofs(a.account, L1_BLOCK);

        // A block without a root, and a root of zero.
        _expectApply(GlauxL2KeystoreAdapter.UnknownL1StateRoot.selector, a.account, L1_BLOCK + 1, o, p);
        bytes32 root = oracle.l1StateRoot(L1_BLOCK);
        oracle.set(L1_BLOCK, bytes32(0));
        _expectApply(GlauxL2KeystoreAdapter.UnknownL1StateRoot.selector, a.account, L1_BLOCK, o, p);
        oracle.set(L1_BLOCK, root);

        oracle.setMode(1);
        _expectApply(GlauxL2KeystoreAdapter.OracleFailed.selector, a.account, L1_BLOCK, o, p);
        oracle.setMode(2);
        _expectApply(GlauxL2KeystoreAdapter.OracleFailed.selector, a.account, L1_BLOCK, o, p);
        oracle.setMode(0);

        bytes memory code = address(oracle).code;
        vm.etch(address(oracle), abi.encodePacked(code, hex"00"));
        _expectApply(GlauxL2KeystoreAdapter.OracleFailed.selector, a.account, L1_BLOCK, o, p);
        vm.etch(address(oracle), code);

        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, o, p.account, p.slot);
        _assertMirror(a, START, L1_BLOCK);
    }

    /// @dev Every field of the opening is bound by the proven head word.
    function test_openingMustMatchProvenHead() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        vm.warp(START + 12);
        _rotate(a, _seats(1, 2, 7, 0));
        Proofs memory p = _liveProofs(a.account, L1_BLOCK);

        for (uint256 field; field < 11; ++field) {
            CheckpointOpening memory o = _damaged(a, field);
            _expectApply(GlauxL2KeystoreAdapter.CheckpointMismatch.selector, a.account, L1_BLOCK, o, p);
        }
        _assertUnset(a.account);

        CheckpointOpening memory honest = _opening(a);
        assertEq(_headOf(a.account, honest), vm.load(address(anchor), anchor.checkpointSlot(a.account)), "stored head");
        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, honest, p.account, p.slot);
        _assertMirror(a, START + 12, L1_BLOCK);
    }

    function test_constructorRejectsInvalidConfig() public {
        bytes32 anchorHash = address(anchor).codehash;
        bytes4 invalid = GlauxL2KeystoreAdapter.InvalidConfig.selector;

        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(
            IL1StateRootOracle(address(0xDEAD)), l1ChainId, address(anchor), anchorHash, PROFILE_HASH, initHash
        );
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, 0, address(anchor), anchorHash, PROFILE_HASH, initHash);
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, l1ChainId, address(0), anchorHash, PROFILE_HASH, initHash);
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, l1ChainId, address(anchor), bytes32(0), PROFILE_HASH, initHash);
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, l1ChainId, address(anchor), keccak256(""), PROFILE_HASH, initHash);
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, l1ChainId, address(anchor), anchorHash, bytes32(0), initHash);
        vm.expectRevert(invalid);
        new GlauxL2KeystoreAdapter(oracle, l1ChainId, address(anchor), anchorHash, PROFILE_HASH, bytes32(0));

        assertEq(address(adapter.L1_STATE_ROOT_ORACLE()), address(oracle));
        assertEq(adapter.L1_STATE_ROOT_ORACLE_HASH(), address(oracle).codehash);
        assertEq(adapter.L1_CHAIN_ID(), l1ChainId);
        assertEq(adapter.L1_KEYSTORE_ANCHOR(), address(anchor));
        assertEq(adapter.L1_ANCHOR_CODE_HASH(), anchorHash);
        assertEq(adapter.PROFILE_HASH(), anchor.PROFILE_HASH());
        assertEq(adapter.INIT_HASH(), anchor.INIT_HASH());
        assertEq(adapter.MAX_NODE_BYTES(), 1024);
    }

    function test_adapterFitsCodeSizeLimitsAndSlotFormula() public view {
        uint256 runtime = address(adapter).code.length;
        assertGt(runtime, 0, "adapter not deployed");
        assertLe(runtime, 24_576, "adapter runtime above EIP-170");
        bytes memory initcode = abi.encodePacked(
            vm.getCode("GlauxL2KeystoreAdapter.sol:GlauxL2KeystoreAdapter"),
            abi.encode(address(oracle), l1ChainId, address(anchor), address(anchor).codehash, PROFILE_HASH, initHash)
        );
        assertLe(initcode.length, 49_152, "adapter initcode above EIP-3860");

        bytes32 slot = keccak256(abi.encode(GHOST, uint256(0)));
        assertEq(adapter.checkpointSlot(GHOST), slot, "adapter slot");
        assertEq(anchor.checkpointSlot(GHOST), slot, "anchor slot");
    }

    /// @dev The honest opening of `w` with one field changed.
    function _damaged(Wallet memory w, uint256 field) internal view returns (CheckpointOpening memory o) {
        o = _opening(w);
        bytes32 other = keccak256("glaux.test.keystore.other");
        if (field == 0) o.birthCommitment = other;
        if (field == 1) o.revocationEpoch += 1;
        if (field == 2) o.revocationEpoch = 0;
        if (field == 3) o.prevCheckpointHash = other;
        if (field == 4) o.prevModePq = true;
        if (field == 5) o.prevPqEpoch += 1;
        if (field == 6) o.prevPqRoot = other;
        if (field == 7) o.modePq = true;
        if (field == 8) o.pqEpoch += 1;
        if (field == 9) o.pqRoot = other;
        if (field == 10) o.updatedAt += 1;
    }
}

// ================================================================================================== RLP and proofs

contract GlauxL2KeystoreAdapterRlpTest is KeystoreProofFixture {
    /// @dev The reject vectors of the offline verifier's strict decoder, and the other encoding errors, each as
    /// the root node of the state trie.
    function test_nonCanonicalRlpRejected() public {
        bytes4 rlp = GlauxL2KeystoreAdapter.InvalidRlp.selector;
        _expectRootNode(rlp, hex"8105"); // a byte below 0x80 encodes as itself
        _expectRootNode(rlp, hex"b801ff"); // long form for a payload under 56 bytes
        _expectRootNode(rlp, abi.encodePacked(hex"b90040", new bytes(64))); // length with a leading zero byte
        _expectRootNode(rlp, hex"8000"); // a string, with a trailing byte
        _expectRootNode(rlp, hex"c280"); // payload past the end
        _expectRootNode(rlp, hex""); // no item
        _expectRootNode(rlp, hex"80"); // the node of the empty trie proves nothing
        _expectRootNode(rlp, hex"f900"); // length bytes past the end
        _expectRootNode(rlp, hex"c000"); // a byte after the list
        _expectRootNode(rlp, hex"c28105"); // a non-canonical item inside the list
        _expectRootNode(rlp, hex"c28201"); // an item past the end of the list
        _expectRootNode(rlp, hex"d2808080808080808080808080808080808080"); // eighteen items
    }

    function test_nodeSizeAndShapeRejected() public {
        bytes4 node = GlauxL2KeystoreAdapter.InvalidNode.selector;
        _expectRootNode(node, new bytes(1025)); // above the node bound, refused before hashing
        _expectRootNode(GlauxL2KeystoreAdapter.InvalidRlp.selector, new bytes(1024)); // at the bound, decoded
        _expectRootNode(node, hex"c180"); // one item
        _expectRootNode(node, hex"c3808080"); // three items
        _expectRootNode(GlauxL2KeystoreAdapter.InvalidPath.selector, hex"c28080"); // an empty path
        _expectRootNode(GlauxL2KeystoreAdapter.InvalidPath.selector, hex"c3c18080"); // a list as path
    }

    /// @dev A truncated branch, a missing node, an unused node and an empty proof.
    function test_truncatedBranchAndIncompleteProofsRejected() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        CheckpointOpening memory o = _opening(a);
        Proofs memory p = _liveProofs(a.account, L1_BLOCK);
        bytes[] memory accountNodes = p.account;
        bytes[] memory slotNodes = p.slot;
        assertEq(accountNodes.length, 4, "branch, extension, branch, leaf");
        assertGe(slotNodes.length, 2, "the record has five words");
        bytes4 incomplete = GlauxL2KeystoreAdapter.IncompleteProof.selector;

        bytes memory rootNode = accountNodes[0];
        accountNodes[0] = _cut(rootNode, rootNode.length - 1);
        _expectApply(GlauxL2KeystoreAdapter.NodeHashMismatch.selector, a.account, L1_BLOCK, o, p);
        accountNodes[0] = rootNode;

        // A node below the root is at least 32 bytes long.
        bytes memory second = accountNodes[1];
        accountNodes[1] = hex"c0";
        _expectApply(GlauxL2KeystoreAdapter.InvalidNode.selector, a.account, L1_BLOCK, o, p);
        accountNodes[1] = second;

        p.account = _take(accountNodes, 3);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.account = _append(accountNodes, accountNodes[0]);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.account = new bytes[](0);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.account = new bytes[](66);
        _expectApply(GlauxL2KeystoreAdapter.InvalidNode.selector, a.account, L1_BLOCK, o, p);
        p.account = accountNodes;

        p.slot = _take(slotNodes, slotNodes.length - 1);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.slot = _append(slotNodes, slotNodes[0]);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.slot = new bytes[](0);
        _expectApply(incomplete, a.account, L1_BLOCK, o, p);
        p.slot = slotNodes;

        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, o, p.account, p.slot);
        _assertMirror(a, START, L1_BLOCK);
    }

    function test_tamperedLeafValueAndWrongStorageKeyRejected() public {
        Wallet memory a = _enroll(_seats(1, 2, 3, 0));
        Wallet memory b = _enroll(_seats(4, 5, 6, 0));
        CheckpointOpening memory o = _opening(a);
        Proofs memory p = _liveProofs(a.account, L1_BLOCK);
        bytes4 hashMismatch = GlauxL2KeystoreAdapter.NodeHashMismatch.selector;
        bytes4 wordMismatch = GlauxL2KeystoreAdapter.CheckpointMismatch.selector;

        // A changed byte in the storage leaf, then in the account leaf.
        uint256 last = p.slot.length - 1;
        bytes memory leaf = p.slot[last];
        p.slot[last] = _flip(leaf, leaf.length - 1);
        _expectApply(hashMismatch, a.account, L1_BLOCK, o, p);
        p.slot[last] = leaf;
        last = p.account.length - 1;
        leaf = p.account[last];
        p.account[last] = _flip(leaf, leaf.length - 1);
        _expectApply(hashMismatch, a.account, L1_BLOCK, o, p);
        p.account[last] = leaf;

        // The valid proof of another account's head does not follow this account's key.
        Proofs memory other = _liveProofs(b.account, L1_BLOCK);
        _expectApply(hashMismatch, a.account, L1_BLOCK, o, other);
        // This account's proof does not open another account's checkpoint.
        _expectApply(wordMismatch, a.account, L1_BLOCK, _opening(b), p);
        _expectApply(wordMismatch, b.account, L1_BLOCK, o, other);

        // A consistent world whose head slot holds another word.
        bytes memory forgedWord = KeystoreRlp.integer(uint256(_headOf(a.account, o)) ^ 1);
        Proofs memory forged = _syntheticProofs(a.account, forgedWord, false, D_NONE, L1_BLOCK + 1);
        _expectApply(wordMismatch, a.account, L1_BLOCK + 1, o, forged);

        adapter.applyL1CheckpointProof(a.account, L1_BLOCK, o, p.account, p.slot);
        _assertMirror(a, START, L1_BLOCK);
    }

    /// @dev Applies with a one-node account proof whose hash is published as the state root.
    function _expectRootNode(bytes4 err, bytes memory node) internal {
        oracle.set(L1_BLOCK, keccak256(node));
        Proofs memory p;
        p.account = new bytes[](1);
        p.account[0] = node;
        _expectApply(err, GHOST, L1_BLOCK, _syntheticOpening(1, false), p);
    }

    function _take(bytes[] memory nodes, uint256 count) internal pure returns (bytes[] memory out) {
        out = new bytes[](count);
        for (uint256 i; i < count; ++i) {
            out[i] = nodes[i];
        }
    }

    function _append(bytes[] memory nodes, bytes memory node) internal pure returns (bytes[] memory out) {
        out = new bytes[](nodes.length + 1);
        for (uint256 i; i < nodes.length; ++i) {
            out[i] = nodes[i];
        }
        out[nodes.length] = node;
    }
}

// ================================================================================================== trie nodes

contract GlauxL2KeystoreAdapterTrieTest is KeystoreProofFixture {
    uint256 internal constant A_HONEST = 0;
    uint256 internal constant A_RICH = 1; // a two-byte nonce and a nonzero balance
    uint256 internal constant A_NONCE_LEADING_ZERO = 2;
    uint256 internal constant A_NONCE_WIDE = 3; // nine bytes
    uint256 internal constant A_BALANCE_LEADING_ZERO = 4;
    uint256 internal constant A_BALANCE_WIDE = 5; // thirty-three bytes
    uint256 internal constant A_ROOT_SHORT = 6;
    uint256 internal constant A_CODE_SHORT = 7;
    uint256 internal constant A_THREE_FIELDS = 8;
    uint256 internal constant A_FIVE_FIELDS = 9;
    uint256 internal constant A_NOT_A_LIST = 10;
    uint256 internal constant A_CODE_OTHER = 11;

    function test_malformedLeavesRejected() public {
        bytes4 path = GlauxL2KeystoreAdapter.InvalidPath.selector;
        bytes4 rlp = GlauxL2KeystoreAdapter.InvalidRlp.selector;
        _expectDefect(path, false, D_LEAF_BAD_FLAG);
        _expectDefect(path, false, D_LEAF_PADDING);
        _expectDefect(path, false, D_LEAF_PATH_SHORT);
        _expectDefect(GlauxL2KeystoreAdapter.PathMismatch.selector, false, D_LEAF_PATH_FLIP);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidNode.selector, false, D_LEAF_EMPTY_VALUE);
        _expectDefect(rlp, false, D_LEAF_VALUE_LONG_FORM);
        _expectDefect(rlp, false, D_LEAF_LIST_LEADING_ZERO);
        _expectDefect(rlp, false, D_LEAF_LIST_OVERRUN);
        _expectDefect(rlp, false, D_LEAF_TRAILING);
        _assertUnset(GHOST);
    }

    function test_malformedExtensionsRejected() public {
        _expectDefect(GlauxL2KeystoreAdapter.InvalidNode.selector, false, D_EXT_OVER_LEAF);
        _expectDefect(GlauxL2KeystoreAdapter.PathMismatch.selector, false, D_EXT_PATH_FLIP);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidPath.selector, false, D_EXT_EMPTY_PATH);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidNode.selector, false, D_EXT_BAD_CHILD);
        _assertUnset(GHOST);
    }

    function test_malformedBranchesRejected() public {
        bytes4 branch = GlauxL2KeystoreAdapter.InvalidBranch.selector;
        _expectDefect(branch, false, D_BRANCH_OVER_LEAF);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidNode.selector, true, D_BRANCH_TRUNCATED);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidRlp.selector, true, D_BRANCH_EXTRA_ITEM);
        _expectDefect(branch, true, D_BRANCH_VALUE);
        _expectDefect(branch, true, D_BRANCH_BAD_CHILD);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidRlp.selector, true, D_BRANCH_SINGLE_BYTE_ITEM);
        _expectDefect(GlauxL2KeystoreAdapter.InvalidPath.selector, true, D_BRANCH_EMBEDDED_PATH_CHILD);
        _assertUnset(GHOST);
    }

    function test_walksEmbeddedBranchAndStorageLeaf() public {
        CheckpointOpening memory o = _syntheticOpening(1, false);
        bytes32 path = _slotPath(GHOST);
        uint256 selected = KeystoreRlp.nib(path, 63);
        bytes memory branch;
        for (uint256 i; i < 16; ++i) {
            bytes memory child = hex"80";
            if (i == selected) child = hex"c22005";
            if (i == (selected ^ 1)) child = hex"c22006";
            branch = abi.encodePacked(branch, child);
        }
        bytes memory root = KeystoreRlp.list(
            abi.encodePacked(
                KeystoreRlp.str(KeystoreRlp.hexPrefix(path, 0, 63, false)),
                KeystoreRlp.list(abi.encodePacked(branch, hex"80"))
            )
        );
        Proofs memory p;
        p.slot = new bytes[](1);
        p.slot[0] = root;
        p.account = _publishAccount(_accountLeaf(keccak256(root), address(anchor).codehash), L1_BLOCK);

        // The inline path resolves to integer 5 and reaches the head-word comparison.
        _expectApply(GlauxL2KeystoreAdapter.CheckpointMismatch.selector, GHOST, L1_BLOCK, o, p);
        _assertUnset(GHOST);
    }

    /// @dev A well-formed root branch with two hashed children, none of them under the key's first nibble.
    function test_branchWithEmptyKeySlotRejected() public {
        uint256 selected = KeystoreRlp.nib(_slotPath(GHOST), 0);
        bytes32 sibling = keccak256("glaux.test.keystore.sibling");
        bytes[] memory nodes = new bytes[](1);
        nodes[0] = _hashBranch(selected ^ 1, sibling, selected ^ 2, sibling);
        _expectSlotProof(GlauxL2KeystoreAdapter.PathMismatch.selector, nodes);
        _assertUnset(GHOST);
    }

    /// @dev A 63-nibble extension and a branch consume the whole key, so a further branch has no nibble left.
    function test_branchBelowFullKeyRejected() public {
        bytes32 path = _slotPath(GHOST);
        uint256 last = KeystoreRlp.nib(path, 63);
        bytes32 sibling = keccak256("glaux.test.keystore.sibling");
        bytes[] memory nodes = new bytes[](3);
        nodes[2] = _hashBranch(0, sibling, 1, sibling);
        nodes[1] = _hashBranch(last, keccak256(nodes[2]), last ^ 1, sibling);
        nodes[0] = KeystoreRlp.list(
            abi.encodePacked(
                KeystoreRlp.str(KeystoreRlp.hexPrefix(path, 0, 63, false)), KeystoreRlp.word(keccak256(nodes[1]))
            )
        );
        _expectSlotProof(GlauxL2KeystoreAdapter.InvalidBranch.selector, nodes);
        _assertUnset(GHOST);
    }

    /// @dev The slot value is one canonical RLP integer, nonzero and at most 32 bytes.
    function test_storageValueRules() public {
        bytes4 value = GlauxL2KeystoreAdapter.InvalidStorageValue.selector;
        _expectSlotValue(value, hex"80"); // zero is absence
        _expectSlotValue(value, hex"00"); // a zero byte
        _expectSlotValue(value, abi.encodePacked(bytes1(0xa0), bytes32(uint256(1)))); // leading zero bytes
        _expectSlotValue(value, abi.encodePacked(bytes1(0xa1), bytes32(type(uint256).max), bytes1(0x01))); // 33 bytes
        _expectSlotValue(value, hex"c0"); // a list
        _expectSlotValue(value, hex"0101"); // a trailing byte
        _expectSlotValue(GlauxL2KeystoreAdapter.InvalidRlp.selector, hex"8101"); // a non-canonical byte

        // Canonical integers that are not the head word.
        bytes4 word = GlauxL2KeystoreAdapter.CheckpointMismatch.selector;
        _expectSlotValue(word, hex"05");
        _expectSlotValue(word, abi.encodePacked(bytes1(0x9f), bytes31(keccak256("glaux.test.keystore.short"))));
        _assertUnset(GHOST);
    }

    /// @dev The anchor account is the four-field list with canonical integers and the pinned code hash.
    function test_accountRules() public {
        bytes4 account = GlauxL2KeystoreAdapter.InvalidAccount.selector;
        _expectAccount(account, A_NONCE_LEADING_ZERO);
        _expectAccount(account, A_NONCE_WIDE);
        _expectAccount(account, A_BALANCE_LEADING_ZERO);
        _expectAccount(account, A_BALANCE_WIDE);
        _expectAccount(account, A_ROOT_SHORT);
        _expectAccount(account, A_CODE_SHORT);
        _expectAccount(account, A_THREE_FIELDS);
        _expectAccount(account, A_FIVE_FIELDS);
        _expectAccount(GlauxL2KeystoreAdapter.InvalidRlp.selector, A_NOT_A_LIST);
        _expectAccount(GlauxL2KeystoreAdapter.AnchorCodeHashMismatch.selector, A_CODE_OTHER);
        _assertUnset(GHOST);

        _applyAccount(GHOST, A_HONEST);
        _applyAccount(address(0xB0B0), A_RICH);
        (, uint64 epoch,,,) = adapter.effectiveState(address(0xB0B0));
        assertEq(uint256(epoch), 1);
    }

    // ------------------------------------------------------------------------------------------ cases

    function _expectDefect(bytes4 err, bool neighbours, uint256 defect) internal {
        CheckpointOpening memory o = _syntheticOpening(1, false);
        Proofs memory p = _syntheticProofs(GHOST, _headValue(GHOST, o), neighbours, defect, L1_BLOCK);
        _expectApply(err, GHOST, L1_BLOCK, o, p);
    }

    /// @dev Applies with these storage proof nodes under an honest account proof of their root.
    function _expectSlotProof(bytes4 err, bytes[] memory nodes) internal {
        Proofs memory p;
        p.slot = nodes;
        p.account = _publishAccount(_accountLeaf(keccak256(nodes[0]), address(anchor).codehash), L1_BLOCK);
        _expectApply(err, GHOST, L1_BLOCK, _syntheticOpening(1, false), p);
    }

    /// @dev A branch with hashed children at nibbles `a` and `b`, every other slot and the value empty.
    function _hashBranch(uint256 a, bytes32 refA, uint256 b, bytes32 refB) internal pure returns (bytes memory) {
        bytes memory payload;
        for (uint256 i; i < 16; ++i) {
            bytes memory child = hex"80";
            if (i == a) child = KeystoreRlp.word(refA);
            if (i == b) child = KeystoreRlp.word(refB);
            payload = abi.encodePacked(payload, child);
        }
        return KeystoreRlp.list(abi.encodePacked(payload, hex"80"));
    }

    function _expectSlotValue(bytes4 err, bytes memory slotValue) internal {
        Proofs memory p = _syntheticProofs(GHOST, slotValue, false, D_NONE, L1_BLOCK);
        _expectApply(err, GHOST, L1_BLOCK, _syntheticOpening(1, false), p);
    }

    /// @dev A world with the honest head of `account` in storage and the account leaf of `kind`.
    function _accountWorld(address account, CheckpointOpening memory o, uint256 kind)
        internal
        returns (Proofs memory p)
    {
        bytes32 storageRoot;
        (storageRoot, p.slot) = _trie(_slotPath(account), _headValue(account, o), false, D_NONE);
        p.account = _publishAccount(_accountCase(kind, storageRoot), L1_BLOCK);
    }

    function _expectAccount(bytes4 err, uint256 kind) internal {
        CheckpointOpening memory o = _syntheticOpening(1, false);
        Proofs memory p = _accountWorld(GHOST, o, kind);
        _expectApply(err, GHOST, L1_BLOCK, o, p);
    }

    function _applyAccount(address account, uint256 kind) internal {
        CheckpointOpening memory o = _syntheticOpening(1, false);
        Proofs memory p = _accountWorld(account, o, kind);
        adapter.applyL1CheckpointProof(account, L1_BLOCK, o, p.account, p.slot);
    }

    function _accountCase(uint256 kind, bytes32 storageRoot) internal view returns (bytes memory) {
        bytes32 codeHash = address(anchor).codehash;
        bytes memory nonce = KeystoreRlp.integer(1);
        bytes memory balance = KeystoreRlp.integer(0);
        bytes memory root = KeystoreRlp.word(storageRoot);
        bytes memory code = KeystoreRlp.word(codeHash);
        if (kind == A_RICH) {
            nonce = KeystoreRlp.integer(0x0102);
            balance = KeystoreRlp.integer(1 ether);
        }
        if (kind == A_NONCE_LEADING_ZERO) nonce = hex"820001";
        if (kind == A_NONCE_WIDE) nonce = abi.encodePacked(bytes1(0x89), bytes1(0x01), bytes8(0));
        if (kind == A_BALANCE_LEADING_ZERO) balance = hex"820001";
        if (kind == A_BALANCE_WIDE) balance = abi.encodePacked(bytes1(0xa1), bytes1(0x01), bytes32(0));
        if (kind == A_ROOT_SHORT) root = abi.encodePacked(bytes1(0x9f), bytes31(storageRoot));
        if (kind == A_CODE_SHORT) code = abi.encodePacked(bytes1(0x9f), bytes31(codeHash));
        if (kind == A_CODE_OTHER) code = KeystoreRlp.word(keccak256("glaux.test.keystore.other-anchor"));
        bytes memory payload = abi.encodePacked(nonce, balance, root, code);
        if (kind == A_THREE_FIELDS) payload = abi.encodePacked(nonce, balance, root);
        if (kind == A_FIVE_FIELDS) payload = abi.encodePacked(payload, hex"80");
        if (kind == A_NOT_A_LIST) return payload;
        return KeystoreRlp.list(payload);
    }
}
