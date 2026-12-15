// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {IValidator} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext
} from "../interfaces/IGlauxNamespaceAware.sol";
import "../lib/GlauxConstants.sol" as GlauxConstants;
import {GlauxState} from "../lib/GlauxState.sol";

/// @dev Core views that stay reachable while the account is locked.
interface IGlauxAccountState {
    function state() external view returns (uint256);
    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash);
}

/// @dev Envelope length and signature scheme the validator must match.
interface IStarkEnvelopeAggregator {
    function SIG_PREFIX_LENGTH() external view returns (uint256);
    function SCHEME_ID() external view returns (uint8);
}

/// @notice ERC-7579 validator (module type 1) for daily post-quantum operations proven in a StarkBatchAggregator
/// batch (docs/pq-stark-aggregator-spec.md).
/// @dev The aggregator proves that the keys named in a per-operation signature signed the operation. It does not
/// know which keys an account trusts. This validator binds the two: it names the pinned aggregator only when every
/// key of the signature is enrolled for the calling account and the signature meets the account's threshold.
/// Batch membership stays with the aggregator, which EntryPoint consults for the whole group.
///
/// Glaux7579Adapter reaches a validator with CALL from the account and has already removed its 60-byte envelope
/// (validator[20] || namespace[32] || generation[8]), so `op.signature` here is the canonical per-operation
/// signature alone. EntryPoint hands the aggregator the full signature, and the aggregator skips the same 60 bytes.
///
/// Enrollment is stored per account and per adapter namespace. The namespace commits to the mode, the module epoch
/// and the signed policy of the account, so a new module epoch starts without any enrolled key.
/// @custom:security `setSignerSet` requires the account's core spend lock, held during a classical root or PQ
/// reserve spend. The adapter's ERC-4337 execution path leaves this bit clear.
contract GlauxStarkDailyValidator is IValidator, IGlauxNamespaceAware {
    /// @dev Up to four enrolled key identifiers in strictly ascending order. Entries from `count` on are zero.
    struct SignerSet {
        bytes32[4] keyIds;
        bytes32 signerSetRoot;
        uint8 count;
        uint8 threshold;
        uint64 generation;
        bool installed;
    }

    struct SignerSetView {
        bytes32[] keyIds;
        bytes32 signerSetRoot;
        uint8 threshold;
        uint64 generation;
        bool installed;
    }

    uint256 private constant SIG_VALIDATION_FAILED = 1;
    /// @notice Length of the Glaux7579Adapter envelope. The pinned aggregator skips exactly this prefix.
    uint256 public constant ENVELOPE_LENGTH = 60;
    uint8 public constant SCHEME_ID_SLH_DSA = 1;
    uint8 public constant SCHEME_ID_P2SPX = 3;
    /// @notice Signature scheme pinned from the aggregator (`1` = SLH-DSA-SHA2-128s, `3` = P2SPX-C-GL8-128s).
    uint8 public immutable SCHEME_ID;
    uint256 public constant MAX_ENROLLED_KEYS = 4;
    /// @notice The largest threshold, and the largest signer count of one aggregated operation.
    uint256 public constant MAX_SIGNERS = 2;

    /// @dev Static head of the canonical per-operation encoding: four value words and two array offsets. The
    /// keyIds length word follows it, then the keys.
    uint256 private constant HEAD = 192;
    uint256 private constant KEYS_AT = HEAD + 32;
    /// @dev The head, the keyIds length word, one key and the path length word.
    uint256 private constant MIN_LENGTH = KEYS_AT + 64;
    uint256 private constant MAX_DEPTH = 16;

    address public immutable AGGREGATOR;
    bytes32 public immutable AGGREGATOR_HASH;

    // The final hash preimage starts with the account for ERC-7562 storage association.
    mapping(bytes32 namespace => mapping(address account => SignerSet)) private sets;
    /// @notice The namespace of the account's latest installation, zero after an uninstall.
    /// @dev The adapter exposes no context during an uninstall or while the account is locked, so the two
    /// administrative entry points resolve the record through this pointer. Validation never reads it.
    mapping(address account => bytes32 namespace) public installedNamespace;

    event StarkSignerSetInstalled(
        address indexed account,
        bytes32 indexed namespace,
        uint64 generation,
        bytes32 signerSetRoot,
        uint8 threshold,
        bytes32[] keyIds
    );
    event StarkSignerSetChanged(
        address indexed account,
        bytes32 indexed namespace,
        uint64 generation,
        bytes32 signerSetRoot,
        uint8 threshold,
        bytes32[] keyIds
    );
    event StarkSignerSetUninstalled(address indexed account, bytes32 indexed namespace, uint64 generation);

    error InvalidConfiguration();
    error InvalidInstallation();
    error InvalidSignerSet();
    error NotInstalled();
    error Unauthorized();

    /// @param aggregatorHash Runtime code hash of the audited aggregator. Its immutables are part of that code, so
    /// the envelope length and scheme checked here hold for as long as the pin does.
    constructor(address aggregator, bytes32 aggregatorHash) {
        // An aggregator that skipped another prefix would decode other bytes than this validator checks.
        if (
            !GlauxState.admissible(aggregator, aggregatorHash)
                || IStarkEnvelopeAggregator(aggregator).SIG_PREFIX_LENGTH() != ENVELOPE_LENGTH
        ) revert InvalidConfiguration();
        uint8 schemeId = IStarkEnvelopeAggregator(aggregator).SCHEME_ID();
        if (schemeId != SCHEME_ID_SLH_DSA && schemeId != SCHEME_ID_P2SPX) revert InvalidConfiguration();
        SCHEME_ID = schemeId;
        AGGREGATOR = aggregator;
        AGGREGATOR_HASH = aggregatorHash;
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 1;
    }

    /// @notice The enrollment of `account` under `namespace`.
    function signerSet(address account, bytes32 namespace) external view returns (SignerSetView memory current) {
        SignerSet storage set = sets[namespace][account];
        current.keyIds = new bytes32[](set.count);
        for (uint256 i; i < current.keyIds.length; ++i) {
            current.keyIds[i] = set.keyIds[i];
        }
        current.signerSetRoot = set.signerSetRoot;
        current.threshold = set.threshold;
        current.generation = set.generation;
        current.installed = set.installed;
    }

    /// @param data abi.encode(bytes32[] keyIds, uint8 threshold): one to four nonzero key identifiers
    /// (keccak256 of each public key) in strictly ascending order, and a threshold of one or two.
    /// @dev A record left behind by a forced uninstall is replaced as a whole.
    function onInstall(bytes calldata data) external payable {
        (bytes32[] memory keyIds, uint8 threshold) = abi.decode(data, (bytes32[], uint8));
        bytes32 ns = _installNamespace();
        (uint64 generation, bytes32 root) = _store(sets[ns][msg.sender], keyIds, threshold);
        installedNamespace[msg.sender] = ns;
        emit StarkSignerSetInstalled(msg.sender, ns, generation, root, threshold, keyIds);
    }

    /// @dev Clears the latest installation. The generation survives, so it never repeats within a namespace.
    function onUninstall(bytes calldata) external payable {
        bytes32 ns = installedNamespace[msg.sender];
        SignerSet storage set = sets[ns][msg.sender];
        uint64 generation = set.generation + 1;
        delete sets[ns][msg.sender];
        set.generation = generation;
        delete installedNamespace[msg.sender];
        emit StarkSignerSetUninstalled(msg.sender, ns, generation);
    }

    /// @notice Replace the signer set of the caller's latest installation during a core spend.
    function setSignerSet(bytes32[] calldata keyIds, uint8 threshold) external {
        (bool ok, bytes memory result) = msg.sender.staticcall(abi.encodeCall(IGlauxAccountState.state, ()));
        if (!ok || result.length != 32 || uint256(bytes32(result)) & GlauxConstants.LOCK == 0) revert Unauthorized();

        bytes32 ns = installedNamespace[msg.sender];
        SignerSet storage set = sets[ns][msg.sender];
        if (!set.installed) revert NotInstalled();
        (uint64 generation, bytes32 root) = _store(set, keyIds, threshold);
        emit StarkSignerSetChanged(msg.sender, ns, generation, root, threshold, keyIds);
    }

    /// @notice Returns the pinned aggregator and the signed expiry when the per-operation signature is canonical
    /// and names at least `threshold` keys, all enrolled for the calling account in its live namespace.
    /// @dev Reads only the caller's context, the caller's record and the aggregator code. Every failure returns
    /// SIG_VALIDATION_FAILED, never a revert.
    function validateUserOp(PackedUserOperation calldata op, bytes32) external view returns (uint256) {
        if (op.sender != msg.sender) return SIG_VALIDATION_FAILED;
        (bool live, bytes32 ns) = _liveNamespace();
        if (!live) return SIG_VALIDATION_FAILED;
        SignerSet storage set = sets[ns][msg.sender];
        if (!set.installed || !GlauxState.admissible(AGGREGATOR, AGGREGATOR_HASH)) return SIG_VALIDATION_FAILED;

        bytes calldata sig = op.signature;
        (uint256 keyCount, uint256 validUntil) = _decode(sig);
        if (validUntil == 0 || keyCount < set.threshold || !_enrolled(set, sig[KEYS_AT:KEYS_AT + keyCount * 32])) {
            return SIG_VALIDATION_FAILED;
        }
        return uint256(uint160(AGGREGATOR)) | (validUntil << 160);
    }

    /// @notice ERC-1271 is not supported: an aggregated signature authorizes user operations only.
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @dev The namespace of the calling account, read from its adapter. The call fails for a caller without a
    /// context, for a locked account and for an account whose live namespace does not hold this validator.
    function _liveNamespace() private view returns (bool live, bytes32 ns) {
        (bool ok, bytes memory ret) =
            msg.sender.staticcall(abi.encodeCall(IGlauxValidatorContext.validatorContext, (address(this))));
        live = ok && ret.length == 64;
        ns = bytes32(ret);
    }

    /// @dev A locked account refuses the context query. Its pinned adapter then holds the context of the pending
    /// installation, and holds none outside one.
    function _installNamespace() private view returns (bytes32 ns) {
        bool live;
        (live, ns) = _liveNamespace();
        if (!live) {
            (address adapter,, bytes32 adapterHash) = IGlauxAccountState(msg.sender).module();
            if (!GlauxState.admissible(adapter, adapterHash)) revert InvalidInstallation();
            uint64 generation;
            (ns, generation) = IGlauxInstallContext(adapter).installContext(msg.sender, address(this));
            if (generation == 0) revert InvalidInstallation();
        }
    }

    /// @dev Writes all four key slots, so no key of a previous set survives.
    function _store(SignerSet storage set, bytes32[] memory keyIds, uint8 threshold)
        private
        returns (uint64 generation, bytes32 root)
    {
        uint256 count = keyIds.length;
        if (threshold == 0 || threshold > MAX_SIGNERS || count < threshold || count > MAX_ENROLLED_KEYS) {
            revert InvalidSignerSet();
        }
        bytes32 previous;
        for (uint256 i; i < MAX_ENROLLED_KEYS; ++i) {
            bytes32 id;
            if (i < count) {
                id = keyIds[i];
                if (id <= previous) revert InvalidSignerSet();
                previous = id;
            }
            set.keyIds[i] = id;
        }
        root = keccak256(abi.encode(keyIds));
        set.signerSetRoot = root;
        set.count = uint8(count);
        set.threshold = threshold;
        set.installed = true;
        generation = ++set.generation;
    }

    /// @dev Accepts exactly the encodings StarkBatchAggregator decodes after the envelope, with the supported
    /// scheme: abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path) with fixed offsets, exact
    /// length, clean static words, one or two keys and at most MAX_DEPTH path elements.
    /// @return keyCount The number of keys, which start at KEYS_AT.
    /// @return validUntil The signed expiry, or zero for a rejected signature. A zero expiry is itself rejected.
    function _decode(bytes calldata sig) private view returns (uint256 keyCount, uint256 validUntil) {
        uint256 len = sig.length;
        if (len < MIN_LENGTH) return (0, 0);
        keyCount = _word(sig, HEAD);
        if (_word(sig, 128) != HEAD || keyCount == 0 || keyCount > MAX_SIGNERS) return (0, 0);
        uint256 pathOffset = KEYS_AT + keyCount * 32;
        if (len < pathOffset + 32) return (0, 0);
        uint256 pathCount = _word(sig, pathOffset);
        if (
            _word(sig, 160) != pathOffset || pathCount > MAX_DEPTH || len != pathOffset + 32 + pathCount * 32
                || _word(sig, 32) > type(uint32).max || _word(sig, 64) != SCHEME_ID
        ) return (0, 0);
        validUntil = _word(sig, 96);
        if (validUntil > type(uint48).max) validUntil = 0;
    }

    function _word(bytes calldata sig, uint256 offset) private pure returns (uint256) {
        return uint256(bytes32(sig[offset:offset + 32]));
    }

    /// @dev `keys` holds the 32-byte key identifiers of the signature. They must be nonzero and strictly
    /// ascending, like the enrolled ones, so one pass over the enrolled keys decides membership of all of them.
    function _enrolled(SignerSet storage set, bytes calldata keys) private view returns (bool) {
        uint256 count = set.count;
        uint256 cursor;
        bytes32 previous;
        for (uint256 at; at < keys.length; at += 32) {
            bytes32 id = bytes32(keys[at:at + 32]);
            if (id <= previous) return false;
            previous = id;
            do {
                if (cursor == count) return false;
            } while (set.keyIds[cursor++] != id);
        }
        return true;
    }
}
