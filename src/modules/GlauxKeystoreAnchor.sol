// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxCommit} from "../lib/GlauxCommit.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxAccount} from "../GlauxAccount.sol";

/// @notice The only external function of the pinned SLH-DSA-SHA2-128s verifier (FIPS 205 Algorithm 24).
interface ISlhVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @notice The committed tuple S = (modePq, pqEpoch, pqRoot). The root is `GlauxCommit.pqRoot(pqEpoch, keyIds)`.
struct KeystoreState {
    bool modePq;
    uint32 pqEpoch;
    bytes32 pqRoot;
}

/// @notice The birth opening that derives an account address. `n` is 3 or 4 for a hybrid birth, which commits to
/// the first `n` slot hashes, and 0 for a native PQ birth, which commits to the module triple. The reserve has
/// epoch one and a zero configuration salt.
struct KeystoreBirth {
    uint8 n;
    bytes32[4] slotHashes;
    address module;
    bytes32 moduleCodeHash;
    bytes32 initPolicyHash;
    bytes32[4] keyIds;
}

/// @notice One indexed SLH-DSA vote: reserve seat, 32-byte public key and 7,856-byte signature.
struct PqVote {
    uint8 index;
    bytes32 pk;
    bytes sig;
}

/// @notice One checkpoint step. The predecessor fields must equal the stored head. The successor is either a
/// reserve rotation (same mode, `newPqEpoch` one above the stored epoch, a new vector) or the migration to PQ
/// mode (`newModePq` set, epoch and vector unchanged).
struct CheckpointUpdate {
    bytes32 prevCheckpointHash;
    uint64 newEpoch;
    bytes32[4] prevKeyIds;
    bool newModePq;
    uint32 newPqEpoch;
    bytes32[4] newKeyIds;
}

/// @notice Type tags and commitments of the L1 keystore anchor. Every hash is Keccak-256 of a canonical
/// `abi.encode` that starts with a distinct tag.
library GlauxKeystoreHash {
    uint32 internal constant VERSION = 1;
    uint8 internal constant ACTION_RESERVE_CERT = 1;
    uint8 internal constant ACTION_MIGRA = 2;

    bytes32 internal constant DOMAIN = keccak256("glaux.l1-anchor.v1.DOMAIN");
    bytes32 internal constant BIRTH = keccak256("glaux.l1-anchor.v1.BIRTH");
    bytes32 internal constant ENROLL = keccak256("glaux.l1-anchor.v1.ENROLL");
    bytes32 internal constant CONSENT = keccak256("glaux.l1-anchor.v1.CONSENT");
    bytes32 internal constant STEP = keccak256("glaux.l1-anchor.v1.STEP");
    bytes32 internal constant AUTHORIZE = keccak256("glaux.l1-anchor.v1.AUTHORIZE");
    bytes32 internal constant POSSESSION = keccak256("glaux.l1-anchor.v1.POSSESSION");
    bytes32 internal constant HEAD = keccak256("glaux.l1-anchor.v1.HEAD");
    bytes32 internal constant POLICY = keccak256("glaux.l1-anchor.v1.POLICY");

    /// @dev The twelve static words of a step commitment, in signing order.
    struct StepPreimage {
        bytes32 tag;
        bytes32 domain;
        uint64 sequence;
        bytes32 prevCommitment;
        bool prevModePq;
        uint32 prevPqEpoch;
        bytes32 prevPqRoot;
        uint8 action;
        bool nextModePq;
        uint32 nextPqEpoch;
        bytes32 nextPqRoot;
        bytes32 policyHash;
    }

    /// @notice D = H(DOMAIN, version, l1ChainId, anchor, account, profileHash, c, INIT_HASH).
    function domainOf(
        uint256 l1ChainId,
        address anchor,
        address account,
        bytes32 profileHash,
        bytes32 birthCommitment,
        bytes32 initHash
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN, VERSION, l1ChainId, anchor, account, profileHash, birthCommitment, initHash)
        );
    }

    /// @notice C0 = H(ENROLL, D, uint64(0), historyHash, S0) for an enrollment at the birth state, whose history
    /// is H(BIRTH, D, S0) with no later step folded in.
    function enrollCommitment(bytes32 d, KeystoreState memory s) internal pure returns (bytes32) {
        bytes32 history = keccak256(abi.encode(BIRTH, d, s.modePq, s.pqEpoch, s.pqRoot));
        return keccak256(abi.encode(ENROLL, d, uint64(0), history, s.modePq, s.pqEpoch, s.pqRoot));
    }

    /// @notice Ci = H(STEP, D, uint64(i), Cprev, Sprev, action, Snext, policyHash). A mode change is the migration,
    /// which commits to the all-zero module triple. Any other step is a reserve certificate with a zero policy.
    function stepCommitment(
        bytes32 d,
        uint64 sequence,
        bytes32 prevCommitment,
        KeystoreState memory prev,
        KeystoreState memory next
    ) internal pure returns (bytes32) {
        StepPreimage memory p;
        p.tag = STEP;
        p.domain = d;
        p.sequence = sequence;
        p.prevCommitment = prevCommitment;
        p.prevModePq = prev.modePq;
        p.prevPqEpoch = prev.pqEpoch;
        p.prevPqRoot = prev.pqRoot;
        p.action = ACTION_RESERVE_CERT;
        p.nextModePq = next.modePq;
        p.nextPqEpoch = next.pqEpoch;
        p.nextPqRoot = next.pqRoot;
        if (prev.modePq != next.modePq) {
            p.action = ACTION_MIGRA;
            p.policyHash = keccak256(abi.encode(POLICY, address(0), bytes32(0), bytes32(0)));
        }
        return keccak256(abi.encode(p));
    }

    /// @notice Enrollment vote H(CONSENT, D, C0).
    function consentDigest(bytes32 d, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(CONSENT, d, commitment));
    }

    /// @notice Step vote H(AUTHORIZE, D, Ci).
    function voteDigest(bytes32 d, bytes32 commitment) internal pure returns (bytes32) {
        return keccak256(abi.encode(AUTHORIZE, d, commitment));
    }

    /// @notice Incoming-key proof H(POSSESSION, D, Ci, uint8(j), newIds[j]).
    function possessionDigest(bytes32 d, bytes32 commitment, uint8 index, bytes32 keyId)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(POSSESSION, d, commitment, index, keyId));
    }

    /// @notice Head word W = H(HEAD, D, Ci, uint64(writtenAt)).
    function headWord(bytes32 d, bytes32 commitment, uint64 writtenAt) internal pure returns (bytes32) {
        return keccak256(abi.encode(HEAD, d, commitment, writtenAt));
    }
}

/// @notice Opt-in canonical L1 keystore anchor: one PQ-authorized checkpoint chain per enrolled account.
/// @dev Immutable and permissionless, with no administrative write path. `msg.sender` never carries authority:
/// whoever submits, the account included, must supply two SLH-DSA-SHA2-128s signatures of the stored reserve over
/// a digest that binds the chain, this anchor, the account, the predecessor checkpoint and the exact successor.
///
/// A record is installed once, from the birth opening that derives the account address through the deterministic
/// deployment proxy. A deployed account must have the pinned clone runtime. An initialized clone must match the
/// birth opening at enrollment and one endpoint of the step at publication. Consumers opt in explicitly.
///
/// Storage: `anchors` is at slot zero. For an account, `checkpointSlot(account)` holds the head word W, a
/// full-width commitment to the checkpoint and its write time, which a destination proves with one storage proof
/// and opens against the published step. The next four slots keep the checkpoint hash, the full PQ root, the birth
/// commitment and the packed (revocationEpoch, updatedAt, pqEpoch, modePq) word for enforcement.
contract GlauxKeystoreAnchor {
    struct AnchorRecord {
        bytes32 head;
        bytes32 checkpointHash;
        bytes32 pqRoot;
        bytes32 birthCommitment;
        uint64 revocationEpoch;
        uint64 updatedAt;
        uint32 pqEpoch;
        bool modePq;
    }

    /// @notice Per-account records, at storage slot zero. A zero head means the account is not enrolled.
    mapping(address => AnchorRecord) public anchors;

    ISlhVerifier public immutable SLH_VERIFIER;
    bytes32 public immutable SLH_VERIFIER_CODE_HASH;
    /// @notice The opaque commitment to the deployment profile bound into every domain.
    bytes32 public immutable PROFILE_HASH;
    /// @notice The clone creation hash of the pinned account implementation.
    bytes32 public immutable INIT_HASH;
    /// @notice The runtime code hash of the clone of the pinned implementation.
    bytes32 public immutable CLONE_RUNTIME_HASH;

    event Enrolled(
        address indexed account,
        bytes32 indexed checkpointHash,
        bytes32 head,
        bytes32 birthCommitment,
        bool modePq,
        bytes32[4] keyIds,
        uint64 updatedAt
    );
    event CheckpointPublished(
        address indexed account,
        uint64 indexed revocationEpoch,
        bytes32 indexed checkpointHash,
        bytes32 head,
        bytes32 prevCheckpointHash,
        bool modePq,
        uint32 pqEpoch,
        bytes32[4] keyIds,
        uint64 updatedAt
    );

    error InadmissibleVerifier();
    error InvalidProfile();
    error AlreadyEnrolled();
    error NotEnrolled();
    error InvalidBirth();
    error AccountMismatch();
    error AccountStateMismatch();
    error InvalidReserve();
    error StaleCheckpoint();
    error NonSequentialEpoch();
    error InvalidOpening();
    error ModeDowngrade();
    error InvalidStep();
    error InvalidQuorum();
    error InvalidKey();
    error InvalidPossession();
    error InvalidSignature();
    error VerifierFailed();

    /// @param slhVerifier The SLH-DSA-SHA2-128s verifier, pinned by address and runtime code hash.
    /// @param slhVerifierHash The expected runtime code hash of `slhVerifier`.
    /// @param implementation The account implementation whose clone creation hash derives every address.
    /// @param profileHash A nonzero commitment to the deployment profile.
    constructor(ISlhVerifier slhVerifier, bytes32 slhVerifierHash, address implementation, bytes32 profileHash) {
        if (!GlauxState.admissible(address(slhVerifier), slhVerifierHash)) revert InadmissibleVerifier();
        if (implementation == address(0) || profileHash == bytes32(0)) revert InvalidProfile();
        SLH_VERIFIER = slhVerifier;
        SLH_VERIFIER_CODE_HASH = slhVerifierHash;
        PROFILE_HASH = profileHash;
        bytes memory initCode = GlauxCommit.cloneInitCode(implementation);
        INIT_HASH = keccak256(initCode);
        bytes32 runtimeHash;
        assembly ("memory-safe") {
            // The first ten creation bytes copy and return the remaining runtime.
            runtimeHash := keccak256(add(initCode, 42), sub(mload(initCode), 10))
        }
        CLONE_RUNTIME_HASH = runtimeHash;
    }

    // ------------------------------------------------------------------------------------------ writes

    /// @notice Install the initial commitment C0 of an account, once, at revocation epoch zero.
    /// @dev The birth opening must reproduce `account` and hold at least two distinct key IDs. Two of them sign
    /// H(CONSENT, D, C0). A hybrid birth starts in classical mode and a native PQ birth in PQ mode.
    function enroll(address account, KeystoreBirth calldata birth, PqVote[2] calldata consent) external {
        AnchorRecord storage r = anchors[account];
        if (r.head != bytes32(0)) revert AlreadyEnrolled();
        _requireReserve(birth.keyIds);
        KeystoreState memory s = KeystoreState(birth.n == 0, 1, GlauxCommit.pqRoot(1, birth.keyIds));
        bytes32 c = _birthCommitment(birth, GlauxCommit.commitX(s.pqRoot, bytes32(0)));
        if (GlauxCommit.create2Address(c, INIT_HASH) != account) revert AccountMismatch();
        if (account.code.length != 0) _requireLiveState(account, s);
        bytes32 d = _domain(account, c);
        bytes32 commitment = GlauxKeystoreHash.enrollCommitment(d, s);
        _requirePair(birth.keyIds, consent, GlauxKeystoreHash.consentDigest(d, commitment));
        r.birthCommitment = c;
        _store(r, d, commitment, s, 0);
        emit Enrolled(account, commitment, r.head, c, s.modePq, birth.keyIds, r.updatedAt);
    }

    function _requireLiveState(address account, KeystoreState memory s) private view {
        (uint256 liveState, bytes32 liveRoot) = _liveState(account);
        if (liveState == 0 && liveRoot == bytes32(0)) return;
        if (((liveState & G.MODE_PQ) != 0) != s.modePq || liveRoot != s.pqRoot) revert AccountStateMismatch();
    }

    function _liveState(address account) private view returns (uint256 liveState, bytes32 liveRoot) {
        if (account.codehash != CLONE_RUNTIME_HASH) revert AccountStateMismatch();
        liveState = _readWord(account, GlauxAccount.state.selector);
        liveRoot = bytes32(_readWord(account, GlauxAccount.pqRoot.selector));
    }

    function _readWord(address target, bytes4 selector) private view returns (uint256 word) {
        bool ok;
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(gas(), target, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0)
        }
        if (!ok) revert AccountStateMismatch();
    }

    /// @notice Advance the checkpoint of an enrolled account by exactly one revocation epoch.
    /// @dev Two seats of the stored reserve sign H(AUTHORIZE, D, Ci). Every key ID absent from the stored vector
    /// adds one proof over H(POSSESSION, D, Ci, j, newKeyIds[j]), in ascending seat order. PQ mode never clears.
    function publishCheckpoint(
        address account,
        CheckpointUpdate calldata update,
        PqVote[2] calldata quorum,
        PqVote[] calldata possession
    ) external {
        AnchorRecord storage r = anchors[account];
        if (r.head == bytes32(0)) revert NotEnrolled();
        if (update.prevCheckpointHash != r.checkpointHash) revert StaleCheckpoint();
        if (uint256(update.newEpoch) != uint256(r.revocationEpoch) + 1) revert NonSequentialEpoch();
        KeystoreState memory prev = KeystoreState(r.modePq, r.pqEpoch, r.pqRoot);
        if (GlauxCommit.pqRoot(prev.pqEpoch, update.prevKeyIds) != prev.pqRoot) revert InvalidOpening();
        KeystoreState memory next = _successor(prev, update);
        if (account.code.length != 0) {
            (uint256 liveState, bytes32 liveRoot) = _liveState(account);
            if (liveState != 0 || liveRoot != bytes32(0)) {
                bool liveModePq = (liveState & G.MODE_PQ) != 0;
                bool matchesPrev = liveModePq == prev.modePq && liveRoot == prev.pqRoot;
                bool matchesNext = liveModePq == next.modePq && liveRoot == next.pqRoot;
                if (!matchesPrev && !matchesNext) revert AccountStateMismatch();
            }
        }
        bytes32 d = _domain(account, r.birthCommitment);
        bytes32 commitment = GlauxKeystoreHash.stepCommitment(d, update.newEpoch, update.prevCheckpointHash, prev, next);
        _requirePair(update.prevKeyIds, quorum, GlauxKeystoreHash.voteDigest(d, commitment));
        _requirePossession(update.prevKeyIds, update.newKeyIds, possession, d, commitment);
        _store(r, d, commitment, next, update.newEpoch);
        _emitPublished(account, update);
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice The storage slot of the head word of `account`, for an L1 storage proof.
    function checkpointSlot(address account) public pure returns (bytes32) {
        return keccak256(abi.encode(account, uint256(0)));
    }

    /// @notice The checkpoint state of `account`. All zero when the account is not enrolled.
    function checkpointOf(address account)
        external
        view
        returns (bytes32 pqRoot, uint64 revocationEpoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt)
    {
        AnchorRecord storage r = anchors[account];
        return (r.pqRoot, r.revocationEpoch, r.modePq, r.checkpointHash, r.updatedAt);
    }

    /// @notice The domain D of `account` on this chain and anchor for a birth commitment.
    function domainSeparator(address account, bytes32 birthCommitment) external view returns (bytes32) {
        return _domain(account, birthCommitment);
    }

    // ------------------------------------------------------------------------------------------ rules

    function _domain(address account, bytes32 birthCommitment) private view returns (bytes32) {
        return
            GlauxKeystoreHash.domainOf(block.chainid, address(this), account, PROFILE_HASH, birthCommitment, INIT_HASH);
    }

    /// @dev The birth commitment c. `commitC` refuses a hybrid slot count other than 3 or 4.
    function _birthCommitment(KeystoreBirth calldata birth, bytes32 x) private pure returns (bytes32 c) {
        if (birth.n == 0) {
            if (!GlauxState.validModuleTriple(birth.module, birth.moduleCodeHash, birth.initPolicyHash)) {
                revert InvalidBirth();
            }
            return GlauxCommit.commitPqBirth(x, birth.module, birth.moduleCodeHash, birth.initPolicyHash);
        }
        c = GlauxCommit.commitC(birth.n, birth.slotHashes, x);
        for (uint256 i; i < birth.n; ++i) {
            bytes32 slotHash = birth.slotHashes[i];
            if (slotHash == bytes32(0)) revert InvalidBirth();
            for (uint256 j; j < i; ++j) {
                if (birth.slotHashes[j] == slotHash) revert InvalidBirth();
            }
        }
    }

    /// @dev Two to four distinct nonzero key IDs among the four positions. Vacancies are allowed.
    function _requireReserve(bytes32[4] calldata ids) private pure {
        uint256 occupied;
        for (uint256 i; i < 4; ++i) {
            bytes32 id = ids[i];
            if (id == bytes32(0)) continue;
            ++occupied;
            for (uint256 j; j < i; ++j) {
                if (ids[j] == id) revert InvalidReserve();
            }
        }
        if (occupied < 2) revert InvalidReserve();
    }

    /// @dev The only two steps: the migration keeps the reserve byte for byte, and a rotation keeps the mode and
    /// advances the 32-bit reserve epoch by exactly one without wrapping.
    function _successor(KeystoreState memory prev, CheckpointUpdate calldata update)
        private
        pure
        returns (KeystoreState memory next)
    {
        if (prev.modePq && !update.newModePq) revert ModeDowngrade();
        next.modePq = update.newModePq;
        next.pqEpoch = update.newPqEpoch;
        next.pqRoot = GlauxCommit.pqRoot(update.newPqEpoch, update.newKeyIds);
        if (next.modePq != prev.modePq) {
            if (next.pqRoot != prev.pqRoot) revert InvalidStep();
        } else {
            if (uint256(next.pqEpoch) != uint256(prev.pqEpoch) + 1) revert InvalidStep();
            _requireReserve(update.newKeyIds);
        }
    }

    /// @dev Occupied seats 0 <= a < b < 4 of the opened reserve. Both keys are bound before either verifier call.
    function _requirePair(bytes32[4] calldata ids, PqVote[2] calldata votes, bytes32 digest) private view {
        uint256 a = votes[0].index;
        uint256 b = votes[1].index;
        if (a >= b || b > 3) revert InvalidQuorum();
        bytes32 idA = ids[a];
        bytes32 idB = ids[b];
        if (
            idA == bytes32(0) || idB == bytes32(0) || GlauxCommit.keyId(votes[0].pk) != idA
                || GlauxCommit.keyId(votes[1].pk) != idB
        ) {
            revert InvalidKey();
        }
        if (!GlauxState.admissible(address(SLH_VERIFIER), SLH_VERIFIER_CODE_HASH)) revert InadmissibleVerifier();
        _requireSignature(votes[0], digest);
        _requireSignature(votes[1], digest);
    }

    /// @dev Exactly one proof, in ascending seat order, for each nonzero successor ID absent from all four
    /// predecessor positions. A moved ID needs none and a reintroduced ID needs one.
    function _requirePossession(
        bytes32[4] calldata prev,
        bytes32[4] calldata next,
        PqVote[] calldata proofs,
        bytes32 d,
        bytes32 commitment
    ) private view {
        uint256 used;
        for (uint256 j; j < 4; ++j) {
            bytes32 id = next[j];
            if (id == bytes32(0) || id == prev[0] || id == prev[1] || id == prev[2] || id == prev[3]) continue;
            if (used == proofs.length) revert InvalidPossession();
            PqVote calldata proof = proofs[used++];
            if (proof.index != j || GlauxCommit.keyId(proof.pk) != id) revert InvalidPossession();
            _requireSignature(proof, GlauxKeystoreHash.possessionDigest(d, commitment, uint8(j), id));
        }
        if (used != proofs.length) revert InvalidPossession();
    }

    /// @dev Pure SLH-DSA with the empty context on the exact 32-byte digest. The verifier must answer with exactly
    /// one word, 0 or 1.
    function _requireSignature(PqVote calldata vote, bytes32 digest) private view {
        if (vote.sig.length != G.SLH_SIG_LEN) revert InvalidSignature();
        address verifier = address(SLH_VERIFIER);
        bytes memory input = abi.encodeCall(
            ISlhVerifier.verifyPure, (abi.encodePacked(vote.pk), "", abi.encodePacked(digest), vote.sig)
        );
        bool ok;
        uint256 verdict;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            verdict := mload(0)
        }
        if (!ok || verdict > 1) revert VerifierFailed();
        if (verdict == 0) revert InvalidSignature();
    }

    /// @dev Writes the head word and the enforcement fields of one checkpoint together.
    function _store(AnchorRecord storage r, bytes32 d, bytes32 commitment, KeystoreState memory s, uint64 epoch)
        private
    {
        uint64 writtenAt = uint64(block.timestamp);
        r.head = GlauxKeystoreHash.headWord(d, commitment, writtenAt);
        r.checkpointHash = commitment;
        r.pqRoot = s.pqRoot;
        r.revocationEpoch = epoch;
        r.updatedAt = writtenAt;
        r.pqEpoch = s.pqEpoch;
        r.modePq = s.modePq;
    }

    function _emitPublished(address account, CheckpointUpdate calldata update) private {
        AnchorRecord storage r = anchors[account];
        emit CheckpointPublished(
            account,
            r.revocationEpoch,
            r.checkpointHash,
            r.head,
            update.prevCheckpointHash,
            r.modePq,
            r.pqEpoch,
            update.newKeyIds,
            r.updatedAt
        );
    }
}
