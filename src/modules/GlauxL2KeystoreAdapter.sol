// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxKeystoreHash, KeystoreState} from "./GlauxKeystoreAnchor.sol";

/// @notice A source of authenticated Ethereum execution state roots on the destination chain.
/// @dev Returns zero for any block it has not authenticated. With a reorg-coupled oracle, consumers must wait
/// for the destination block to finalize before treating an imported checkpoint as irreversible.
interface IL1StateRootOracle {
    function l1StateRoot(uint256 l1BlockNumber) external view returns (bytes32);
}

/// @notice The preimage of a head word of the L1 anchor. The predecessor fields are ignored for the enrollment
/// head, which has revocation epoch zero.
struct CheckpointOpening {
    bytes32 birthCommitment;
    uint64 revocationEpoch;
    bytes32 prevCheckpointHash;
    bool prevModePq;
    uint32 prevPqEpoch;
    bytes32 prevPqRoot;
    bool modePq;
    uint32 pqEpoch;
    bytes32 pqRoot;
    uint64 updatedAt;
}

/// @notice Opt-in L2 mirror of the L1 keystore anchor, advanced only by Ethereum state proofs.
/// @dev Anyone can submit. A submission opens the head word of an account, proves the pinned anchor account under
/// an authenticated L1 state root and proves the head word in the anchor's storage. Both proofs are Keccak-256 Merkle
/// Patricia inclusion proofs as `eth_getProof` returns them, decoded with a strict canonical RLP reader. Anything
/// malformed, absent, unused or oversized reverts.
///
/// The L1 block number strictly increases, the revocation epoch never decreases and PQ mode never clears.
/// A later proof of the same checkpoint refreshes only the L1 block number. The pinned anchor verifies every
/// step, so intermediate checkpoints need no replay. A proof authenticates the head at one point in history.
///
/// Short trie nodes are embedded in their parent. A storage word with enough leading zero bytes can have a short
/// leaf, because its RLP integer omits those bytes.
contract GlauxL2KeystoreAdapter {
    struct Mirror {
        bytes32 pqRoot;
        bytes32 checkpointHash;
        uint64 revocationEpoch;
        uint64 updatedAt;
        uint64 l1BlockNumber;
        uint32 pqEpoch;
        bool modePq;
    }

    /// @dev Position of a trie walk: the key and the number of nibbles consumed.
    struct Walk {
        bytes32 key;
        uint256 pos;
        bool afterExtension;
    }

    struct ShortPath {
        uint256 offset;
        uint256 nibbles;
        uint256 odd;
        bool leaf;
    }

    /// @notice The largest accepted proof node.
    uint256 public constant MAX_NODE_BYTES = 1024;
    /// @dev At most one node per consumed nibble and one terminal leaf.
    uint256 private constant MAX_PROOF_NODES = 65;
    /// @dev An RLP item is packed as payload offset, payload length shifted by 32 and LIST_FLAG for a list.
    /// `item >> 32` is the shape: the payload length, plus LIST_SHAPE for a list.
    uint256 private constant LIST_FLAG = 1 << 64;
    uint256 private constant LIST_SHAPE = 1 << 32;

    /// @notice The mirrored state per account. A zero checkpoint hash means nothing was proven yet.
    mapping(address => Mirror) public mirrors;

    IL1StateRootOracle public immutable L1_STATE_ROOT_ORACLE;
    bytes32 public immutable L1_STATE_ROOT_ORACLE_HASH;
    uint256 public immutable L1_CHAIN_ID;
    address public immutable L1_KEYSTORE_ANCHOR;
    bytes32 public immutable L1_ANCHOR_CODE_HASH;
    bytes32 public immutable PROFILE_HASH;
    bytes32 public immutable INIT_HASH;

    event L1CheckpointApplied(
        address indexed account,
        uint64 indexed revocationEpoch,
        bytes32 indexed checkpointHash,
        bytes32 pqRoot,
        bool modePq,
        uint64 l1BlockNumber
    );

    error InvalidConfig();
    error OracleFailed();
    error UnknownL1StateRoot();
    error StaleCheckpoint();
    error StaleL1Block();
    error ModeDowngrade();
    error InvalidRlp();
    error InvalidNode();
    error InvalidBranch();
    error InvalidPath();
    error PathMismatch();
    error NodeHashMismatch();
    error IncompleteProof();
    error InvalidAccount();
    error AnchorCodeHashMismatch();
    error InvalidStorageValue();
    error CheckpointMismatch();

    /// @param oracle The state root oracle, pinned by address and by its runtime code hash at deployment.
    /// @param l1ChainId The chain ID of the anchor's chain.
    /// @param anchor The L1 keystore anchor.
    /// @param anchorCodeHash The runtime code hash of the anchor, immutables included.
    /// @param profileHash The anchor's profile hash.
    /// @param initHash The anchor's clone creation hash.
    constructor(
        IL1StateRootOracle oracle,
        uint256 l1ChainId,
        address anchor,
        bytes32 anchorCodeHash,
        bytes32 profileHash,
        bytes32 initHash
    ) {
        bytes32 oracleHash = address(oracle).codehash;
        if (
            !GlauxState.admissible(address(oracle), oracleHash) || l1ChainId == 0 || anchor == address(0)
                || anchorCodeHash == bytes32(0) || anchorCodeHash == keccak256("") || profileHash == bytes32(0)
                || initHash == bytes32(0)
        ) revert InvalidConfig();
        L1_STATE_ROOT_ORACLE = oracle;
        L1_STATE_ROOT_ORACLE_HASH = oracleHash;
        L1_CHAIN_ID = l1ChainId;
        L1_KEYSTORE_ANCHOR = anchor;
        L1_ANCHOR_CODE_HASH = anchorCodeHash;
        PROFILE_HASH = profileHash;
        INIT_HASH = initHash;
    }

    // ------------------------------------------------------------------------------------------ sync

    /// @notice Advance the mirror of `account` to a checkpoint proven in the L1 anchor's storage.
    /// @param account The account whose head word is proven.
    /// @param l1BlockNumber The authenticated L1 block whose state root authenticates both proofs.
    /// @param opening The preimage of the head word.
    /// @param accountProof The hashed state trie nodes from the root to the anchor account, in order.
    /// @param storageProof The hashed storage trie nodes from the root to the head word, in order.
    function applyL1CheckpointProof(
        address account,
        uint64 l1BlockNumber,
        CheckpointOpening calldata opening,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    ) external {
        (bytes32 commitment, bytes32 head) = _open(account, opening);
        _requireForward(account, l1BlockNumber, opening, commitment);
        bytes32 storageRoot = _anchorStorageRoot(_l1StateRoot(l1BlockNumber), accountProof);
        bytes memory value = _mptValue(storageRoot, keccak256(abi.encodePacked(checkpointSlot(account))), storageProof);
        if (_storageWord(value) != head) revert CheckpointMismatch();
        _advance(account, l1BlockNumber, opening, commitment);
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice The mirrored checkpoint state of `account`. All zero when nothing was proven yet.
    function effectiveState(address account)
        external
        view
        returns (bytes32 pqRoot, uint64 revocationEpoch, bool modePq, bytes32 checkpointHash, uint64 updatedAt)
    {
        Mirror storage m = mirrors[account];
        return (m.pqRoot, m.revocationEpoch, m.modePq, m.checkpointHash, m.updatedAt);
    }

    /// @notice The mirrored checkpoint and its proof's L1 block. All zero when nothing was proven yet.
    function effectiveStateWithBlock(address account)
        external
        view
        returns (
            bytes32 pqRoot,
            uint64 revocationEpoch,
            bool modePq,
            bytes32 checkpointHash,
            uint64 updatedAt,
            uint64 l1BlockNumber
        )
    {
        Mirror storage m = mirrors[account];
        return (m.pqRoot, m.revocationEpoch, m.modePq, m.checkpointHash, m.updatedAt, m.l1BlockNumber);
    }

    /// @notice Whether L1 has moved past the reserve a consumer knows at `localEpoch`, or latched PQ mode.
    function isRevokedOrMigrated(address account, uint64 localEpoch) external view returns (bool) {
        Mirror storage m = mirrors[account];
        return m.modePq || m.revocationEpoch > localEpoch;
    }

    /// @notice The anchor storage slot of the head word of `account`.
    function checkpointSlot(address account) public pure returns (bytes32) {
        return keccak256(abi.encode(account, uint256(0)));
    }

    // ------------------------------------------------------------------------------------------ mirror

    /// @dev A later block can advance the epoch or prove the existing commitment again.
    function _requireForward(
        address account,
        uint64 l1BlockNumber,
        CheckpointOpening calldata opening,
        bytes32 commitment
    ) private view {
        Mirror storage m = mirrors[account];
        if (m.checkpointHash == bytes32(0)) return;
        if (opening.revocationEpoch < m.revocationEpoch) revert StaleCheckpoint();
        if (opening.revocationEpoch == m.revocationEpoch) {
            if (commitment != m.checkpointHash || l1BlockNumber <= m.l1BlockNumber) revert StaleCheckpoint();
            return;
        }
        if (l1BlockNumber <= m.l1BlockNumber) revert StaleL1Block();
        if (m.modePq && !opening.modePq) revert ModeDowngrade();
    }

    /// @dev Recomputes the checkpoint commitment and the head word W from the opening, in this account's domain.
    function _open(address account, CheckpointOpening calldata opening)
        private
        view
        returns (bytes32 commitment, bytes32 head)
    {
        bytes32 d = GlauxKeystoreHash.domainOf(
            L1_CHAIN_ID, L1_KEYSTORE_ANCHOR, account, PROFILE_HASH, opening.birthCommitment, INIT_HASH
        );
        KeystoreState memory next = KeystoreState(opening.modePq, opening.pqEpoch, opening.pqRoot);
        if (opening.revocationEpoch == 0) {
            commitment = GlauxKeystoreHash.enrollCommitment(d, next);
        } else {
            KeystoreState memory prev = KeystoreState(opening.prevModePq, opening.prevPqEpoch, opening.prevPqRoot);
            commitment =
                GlauxKeystoreHash.stepCommitment(d, opening.revocationEpoch, opening.prevCheckpointHash, prev, next);
        }
        head = GlauxKeystoreHash.headWord(d, commitment, opening.updatedAt);
    }

    function _advance(address account, uint64 l1BlockNumber, CheckpointOpening calldata opening, bytes32 commitment)
        private
    {
        Mirror storage m = mirrors[account];
        if (m.checkpointHash != bytes32(0) && opening.revocationEpoch == m.revocationEpoch) {
            m.l1BlockNumber = l1BlockNumber;
            return;
        }
        m.pqRoot = opening.pqRoot;
        m.checkpointHash = commitment;
        m.revocationEpoch = opening.revocationEpoch;
        m.updatedAt = opening.updatedAt;
        m.l1BlockNumber = l1BlockNumber;
        m.pqEpoch = opening.pqEpoch;
        m.modePq = opening.modePq;
        emit L1CheckpointApplied(
            account, opening.revocationEpoch, commitment, opening.pqRoot, opening.modePq, l1BlockNumber
        );
    }

    // ------------------------------------------------------------------------------------------ L1 state

    /// @dev The oracle must still run its pinned code and answer with exactly one nonzero word.
    function _l1StateRoot(uint64 l1BlockNumber) private view returns (bytes32 root) {
        address oracle = address(L1_STATE_ROOT_ORACLE);
        if (!GlauxState.admissible(oracle, L1_STATE_ROOT_ORACLE_HASH)) revert OracleFailed();
        bytes memory input = abi.encodeCall(IL1StateRootOracle.l1StateRoot, (uint256(l1BlockNumber)));
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), oracle, add(input, 32), mload(input), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            root := mload(0)
        }
        if (!ok) revert OracleFailed();
        if (root == bytes32(0)) revert UnknownL1StateRoot();
    }

    /// @dev Proves the anchor account and returns its storage root. The account is the four-field list of nonce,
    /// balance, storage root and code hash, and its code hash must be the pinned one.
    function _anchorStorageRoot(bytes32 stateRoot, bytes[] calldata proof) private view returns (bytes32) {
        bytes memory account = _mptValue(stateRoot, keccak256(abi.encodePacked(L1_KEYSTORE_ANCHOR)), proof);
        (uint256[17] memory items, uint256 count) = _decodeList(account);
        if (
            count != 4 || !_isUint(account, items[0], 8) || !_isUint(account, items[1], 32) || items[2] >> 32 != 32
                || items[3] >> 32 != 32
        ) revert InvalidAccount();
        if (_word(account, uint32(items[3])) != L1_ANCHOR_CODE_HASH) revert AnchorCodeHashMismatch();
        return _word(account, uint32(items[2]));
    }

    /// @dev A storage value is one canonical RLP integer: 1 to 32 bytes without a leading zero byte.
    function _storageWord(bytes memory value) private pure returns (bytes32) {
        (uint256 start, uint256 len, bool isList) = _rlpItem(value, 0, value.length);
        if (isList || start + len != value.length || len == 0 || len > 32 || uint8(value[start]) == 0) {
            revert InvalidStorageValue();
        }
        return bytes32(uint256(_word(value, start)) >> (8 * (32 - len)));
    }

    // ------------------------------------------------------------------------------------------ trie

    /// @dev The value stored under `key` in the secure trie with this root. Every proof node is used exactly once.
    function _mptValue(bytes32 root, bytes32 key, bytes[] calldata proof) private pure returns (bytes memory) {
        Walk memory w = Walk(key, 0, false);
        bytes32 expected = root;
        uint256 n = proof.length;
        if (n > MAX_PROOF_NODES) revert InvalidNode();
        for (uint256 i; i < n; ++i) {
            bytes calldata raw = proof[i];
            if (raw.length > MAX_NODE_BYTES || (i != 0 && raw.length < 32)) revert InvalidNode();
            bytes memory node = raw;
            if (keccak256(node) != expected) revert NodeHashMismatch();
            (uint256 item, bool leaf) = _walkNode(w, node);
            if (leaf) {
                if (i + 1 != n) revert IncompleteProof();
                return _slice(node, uint32(item), item >> 32);
            }
            expected = _word(node, uint32(item));
        }
        revert IncompleteProof();
    }

    /// @dev Follow embedded children within the authenticated node. Only a hash consumes the next proof entry.
    function _walkNode(Walk memory w, bytes memory node) private pure returns (uint256 item, bool leaf) {
        (uint256[17] memory items, uint256 count) = _decodeList(node);
        while (true) {
            ShortPath memory path = _checkNode(node, items, count, 64 - w.pos, w.afterExtension);
            if (count == 17) {
                item = items[_keyNibble(w.key, w.pos)];
                if (item >> 32 == 0) revert PathMismatch();
                ++w.pos;
                w.afterExtension = false;
            } else {
                for (uint256 k; k < path.nibbles; ++k) {
                    if (_nibbleAt(node, path.offset, k + 2 - path.odd) != _keyNibble(w.key, w.pos + k)) {
                        revert PathMismatch();
                    }
                }
                item = items[1];
                if (path.leaf) return (item, true);
                w.pos += path.nibbles;
                w.afterExtension = true;
            }
            if (item >> 32 == 32) return (item, false);
            (items, count) = _decodeEmbedded(node, item);
        }
    }

    /// @dev Check node structure, including the embedded descendants already present in the witness.
    function _checkNode(
        bytes memory node,
        uint256[17] memory items,
        uint256 count,
        uint256 remaining,
        bool afterExtension
    ) private pure returns (ShortPath memory path) {
        if (count == 17) {
            _checkBranch(node, items, remaining);
            return path;
        }
        if (count != 2 || afterExtension) revert InvalidNode();
        path = _shortPath(node, items[0], remaining);
        uint256 shape = items[1] >> 32;
        if (path.leaf) {
            if (shape == 0 || shape >= LIST_SHAPE) revert InvalidNode();
        } else if (shape != 32) {
            if (!_isEmbedded(shape)) revert InvalidNode();
            _checkEmbedded(node, items[1], remaining - path.nibbles, true);
        }
    }

    function _checkBranch(bytes memory node, uint256[17] memory items, uint256 remaining) private pure {
        if (remaining == 0) revert InvalidBranch();
        uint256 occupied;
        for (uint256 c; c < 16; ++c) {
            uint256 shape = items[c] >> 32;
            if (shape != 0) {
                if (shape != 32) {
                    if (!_isEmbedded(shape)) revert InvalidBranch();
                    _checkEmbedded(node, items[c], remaining - 1, false);
                }
                ++occupied;
            }
        }
        if (occupied < 2 || items[16] >> 32 != 0) revert InvalidBranch();
    }

    /// @dev An embedded child has a one-byte list prefix and at most 30 payload bytes.
    function _isEmbedded(uint256 shape) private pure returns (bool) {
        return shape > LIST_SHAPE && shape <= LIST_SHAPE + 30;
    }

    function _checkEmbedded(bytes memory node, uint256 item, uint256 remaining, bool afterExtension) private pure {
        (uint256[17] memory items, uint256 count) = _decodeEmbedded(node, item);
        _checkNode(node, items, count, remaining, afterExtension);
    }

    function _shortPath(bytes memory node, uint256 item, uint256 remaining)
        private
        pure
        returns (ShortPath memory path)
    {
        uint256 pathLen = item >> 32;
        if (pathLen == 0 || pathLen >= LIST_SHAPE) revert InvalidPath();
        path.offset = uint32(item);
        uint256 first = uint8(node[path.offset]);
        // Hex-prefix flags: 0 and 1 for an extension, 2 and 3 for a leaf. An even path has a zero pad nibble.
        if (first > 0x3f || ((first & 0x10) == 0 && (first & 0x0f) != 0)) revert InvalidPath();
        path.odd = (first >> 4) & 1;
        path.leaf = first > 0x1f;
        path.nibbles = 2 * (pathLen - 1) + path.odd;
        if (path.leaf ? path.nibbles != remaining : (path.nibbles == 0 || path.nibbles >= remaining)) {
            revert InvalidPath();
        }
    }

    function _keyNibble(bytes32 key, uint256 index) private pure returns (uint256) {
        return (uint256(key) >> (252 - 4 * index)) & 0x0f;
    }

    /// @dev Nibble `index` of the bytes of `data` that start at `offset`.
    function _nibbleAt(bytes memory data, uint256 offset, uint256 index) private pure returns (uint256) {
        uint256 b = uint8(data[offset + index / 2]);
        return (index & 1) == 0 ? b >> 4 : b & 0x0f;
    }

    // ------------------------------------------------------------------------------------------ RLP

    /// @dev Decodes `data` as exactly one list of at most 17 items, with no trailing bytes.
    function _decodeList(bytes memory data) private pure returns (uint256[17] memory items, uint256 count) {
        (uint256 pos, uint256 len, bool isList) = _rlpItem(data, 0, data.length);
        uint256 end = pos + len;
        if (!isList || end != data.length) revert InvalidRlp();
        return _decodeItems(data, pos, end);
    }

    function _decodeEmbedded(bytes memory data, uint256 item)
        private
        pure
        returns (uint256[17] memory items, uint256 count)
    {
        uint256 pos = uint32(item);
        return _decodeItems(data, pos, pos + (item >> 32) - LIST_SHAPE);
    }

    function _decodeItems(bytes memory data, uint256 pos, uint256 end)
        private
        pure
        returns (uint256[17] memory items, uint256 count)
    {
        while (pos < end) {
            if (count == 17) revert InvalidRlp();
            (uint256 start, uint256 itemLen, bool itemIsList) = _rlpItem(data, pos, end);
            items[count++] = start | (itemLen << 32) | (itemIsList ? LIST_FLAG : 0);
            pos = start + itemLen;
        }
    }

    /// @dev The payload of the canonical RLP item at `pos`, which must end at or before `end`. A byte below 0x80
    /// encodes as itself, a length uses the short form below 56 bytes and a long length has no leading zero byte.
    function _rlpItem(bytes memory data, uint256 pos, uint256 end)
        private
        pure
        returns (uint256 start, uint256 len, bool isList)
    {
        if (pos >= end) revert InvalidRlp();
        uint256 prefix = uint8(data[pos]);
        if (prefix < 0x80) return (pos, 1, false);
        isList = prefix >= 0xc0;
        len = prefix - (isList ? 0xc0 : 0x80);
        start = pos + 1;
        if (len > 55) {
            start += len - 55;
            if (start > end || uint8(data[pos + 1]) == 0) revert InvalidRlp();
            len = 0;
            for (uint256 i = pos + 1; i < start; ++i) {
                len = (len << 8) | uint8(data[i]);
            }
            if (len < 56) revert InvalidRlp();
        }
        if (start + len > end || (len == 1 && !isList && uint8(data[start]) < 0x80)) revert InvalidRlp();
    }

    /// @dev Whether the packed item is a canonical RLP integer of at most `maxLen` bytes.
    function _isUint(bytes memory data, uint256 item, uint256 maxLen) private pure returns (bool) {
        uint256 shape = item >> 32;
        return shape <= maxLen && (shape == 0 || uint8(data[uint32(item)]) != 0);
    }

    function _word(bytes memory data, uint256 offset) private pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 32), offset))
        }
    }

    function _slice(bytes memory data, uint256 offset, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), offset), len)
        }
    }
}
