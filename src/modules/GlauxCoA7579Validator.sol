// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {IERC7579Account, IUserOpExecution, IValidator} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext
} from "../interfaces/IGlauxNamespaceAware.sol";
import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";

/// @dev The reviewed runtime implements both checks with the CoA wire format and verdict semantics.
interface IGlauxCoaPolicyVerifier {
    function checkSmallPolicy(uint8 domainCount, bytes calldata oldPolicy, bytes calldata newPolicy, uint8 minBlocking)
        external
        view
        returns (bool accepted, uint8 reasonCode, uint16 witnessMask);
    function checkSmallPolicyExact(
        uint8 domainCount,
        bytes calldata oldPolicy,
        bytes calldata newPolicy,
        uint8 minBlocking
    ) external view returns (bool accepted, uint8 reasonCode, uint16 witnessMask);
}

/// @dev Core views accessible even during a locked installation.
interface IGlauxCoaAccount {
    function state() external view returns (uint256);
    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash);
}

/// @notice Enforces conservation of authority on rotations of seats enrolled in this validator.
/// @dev Native Glaux authority and the adapter's registry have separate authorization paths. The incumbent quorum
/// attests to domain identities and assignments. Both pins identify reviewed runtimes without proxy indirection.
contract GlauxCoa7579Validator is IValidator, IGlauxNamespaceAware {
    uint8 private constant SAFETY = 1;
    uint8 private constant EXACT = 2;
    uint256 private constant SIG_VALIDATION_FAILED = 1;
    uint256 private constant MAX_CALL_DATA = 1224;
    uint256 private constant MAX_SIGNATURES = 260;
    uint256 private constant ROTATE_HEAD = 23 * 32;
    uint256 private constant HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    bytes32 private constant ROTATE_DOMAIN = keccak256("GlauxCoa7579.Rotate.v1");
    bytes32 private constant USER_OP_DOMAIN = keccak256("GlauxCoa7579.UserOp.v1");

    struct Roster {
        uint8 threshold;
        uint8 count;
        address[4] keys;
        uint8[4] domains;
    }

    struct Config {
        bytes32 activePolicyHash;
        bytes32 domainUniverseRoot;
        uint64 generation;
        uint64 epoch;
        uint8 domainCount;
        uint8 minBlocking;
        uint8 mode;
        uint96 maxOpFeeWei;
    }

    struct Rotation {
        uint64 expectedEpoch;
        uint48 validUntil;
        Roster oldRoster;
        Roster newRoster;
    }

    address public immutable ADAPTER;
    bytes32 public immutable ADAPTER_HASH;
    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_HASH;

    // Slot 0. The final hash preimage starts with the account for ERC-7562 storage association.
    mapping(bytes32 namespace => mapping(address account => Config)) private configs;

    event CoaRotated(
        address indexed account,
        bytes32 indexed namespace,
        uint64 generation,
        uint64 newEpoch,
        bytes32 oldHash,
        bytes32 newHash
    );

    error InvalidConfiguration();
    error InvalidInstallation();
    error InvalidEncoding();
    error InvalidRoster();
    error InvalidEpoch();
    error InvalidDeadline();
    error InvalidIncumbent();
    error InvalidQuorum();
    error VerifierFault();
    error AuthorityConcentrationDetected(uint8 reasonCode, uint16 witnessMask);

    constructor(address adapter, bytes32 adapterHash, address verifier, bytes32 verifierHash) {
        if (!GlauxState.admissible(adapter, adapterHash) || !GlauxState.admissible(verifier, verifierHash)) {
            revert InvalidConfiguration();
        }
        ADAPTER = adapter;
        ADAPTER_HASH = adapterHash;
        VERIFIER = verifier;
        VERIFIER_HASH = verifierHash;
    }

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 1;
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    /// @notice ERC-1271 returns failure. Quorums authorize rotations and their user operations.
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @param data Canonical ABI encoding of the domain universe root, domain count, floor, mode,
    /// maxOpFeeWei and initial roster. A zero cap allows sponsored operations or a zero maxFeePerGas.
    function onInstall(bytes calldata data) external payable {
        if (msg.value != 0 || data.length != 15 * 32) revert InvalidEncoding();
        // All fields are static and the decoder reverts on dirty words, so the exact length makes the data canonical.
        (bytes32 root, uint8 count, uint8 floor, uint8 mode, uint96 maxOpFeeWei, Roster memory roster) =
            abi.decode(data, (bytes32, uint8, uint8, uint8, uint96, Roster));
        if (root == 0 || count == 0 || count > 12 || floor > count || (mode != SAFETY && mode != EXACT)) {
            revert InvalidConfiguration();
        }
        if (!_validRoster(roster, count)) revert InvalidRoster();
        if (!_pinnedAccount()) revert InvalidInstallation();
        (bytes32 ns, uint64 generation) = IGlauxInstallContext(ADAPTER).installContext(msg.sender, address(this));
        if (ns == 0 || generation == 0 || generation <= configs[ns][msg.sender].generation) {
            revert InvalidInstallation();
        }

        bytes memory policy = _policy(roster);
        Config memory config = Config(keccak256(policy), root, generation, 0, count, floor, mode, maxOpFeeWei);
        _requirePolicy(config, policy, policy);
        configs[ns][msg.sender] = config;
    }

    /// @notice Leave the last generation as a tombstone. The adapter revokes the live context.
    function onUninstall(bytes calldata data) external payable {
        if (msg.value != 0 || data.length != 0) revert InvalidEncoding();
    }

    /// @notice Rotate to the proposed roster with the incumbent quorum and the configured conservation check.
    /// @dev A locked core spend cannot expose the live validator context and fails with NoModule.
    function rotate(
        uint64 expectedEpoch,
        uint48 validUntil,
        Roster calldata oldRoster,
        Roster calldata newRoster,
        bytes calldata rotationSigs
    ) external payable {
        if (msg.value != 0 || rotationSigs.length > MAX_SIGNATURES) revert InvalidEncoding();
        if (
            keccak256(msg.data)
                != keccak256(
                    abi.encodeCall(this.rotate, (expectedEpoch, validUntil, oldRoster, newRoster, rotationSigs))
                )
        ) {
            revert InvalidEncoding();
        }

        bytes32 ns = _liveNamespace();
        if (ns == 0) revert G.NoModule();
        Config storage stored = configs[ns][msg.sender];
        Config memory config = stored;
        if (expectedEpoch != config.epoch) revert InvalidEpoch();
        if (validUntil == 0 || block.timestamp > validUntil) revert InvalidDeadline();

        Rotation memory rotation = Rotation(expectedEpoch, validUntil, oldRoster, newRoster);
        if (!_validTransition(rotation, config.domainCount)) revert InvalidRoster();
        bytes memory oldPolicy = _policy(oldRoster);
        bytes memory newPolicy = _policy(newRoster);
        bytes32 oldHash = keccak256(oldPolicy);
        bytes32 newHash = keccak256(newPolicy);
        if (!_isIncumbent(config, oldHash)) revert InvalidIncumbent();
        if (!_quorum(oldRoster, _rotationDigest(ns, config, rotation, oldHash, newHash), rotationSigs)) {
            revert InvalidQuorum();
        }
        _requirePolicy(config, oldPolicy, newPolicy);

        stored.activePolicyHash = newHash;
        uint64 newEpoch = ++stored.epoch;
        emit CoaRotated(msg.sender, ns, config.generation, newEpoch, oldHash, newHash);
    }

    /// @notice Validates only a wrapped, single-call rotation and its separate incumbent UserOp quorum.
    /// @dev The adapter has stripped the validator, namespace and generation prefix. EntryPoint enforces the returned
    /// expiry. Validation reads no timestamp and writes no storage.
    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash) external view returns (uint256) {
        if (op.sender != msg.sender) return SIG_VALIDATION_FAILED;
        if (op.nonce >> 64 != uint256(uint160(address(this))) << 32) return SIG_VALIDATION_FAILED;
        if (op.callData.length > MAX_CALL_DATA || op.signature.length > MAX_SIGNATURES) return SIG_VALIDATION_FAILED;

        (bool canonical, Rotation memory rotation, bytes calldata rotationSigs) = _decodeCall(op.callData);
        if (!canonical || rotation.validUntil == 0) return SIG_VALIDATION_FAILED;
        bytes32 ns = _liveNamespace();
        if (ns == 0) return SIG_VALIDATION_FAILED;
        Config memory config = configs[ns][msg.sender];
        if (!_withinFeeCap(op, config.maxOpFeeWei)) return SIG_VALIDATION_FAILED;
        if (rotation.expectedEpoch != config.epoch || !_validTransition(rotation, config.domainCount)) {
            return SIG_VALIDATION_FAILED;
        }
        if (!_validateRotation(ns, config, rotation, rotationSigs, op.signature, opHash)) return SIG_VALIDATION_FAILED;
        return uint256(rotation.validUntil) << 160;
    }

    function _withinFeeCap(PackedUserOperation calldata op, uint96 maxOpFeeWei) private pure returns (bool) {
        bytes calldata sponsor = op.paymasterAndData;
        if (sponsor.length != 0) return sponsor.length >= 52 && bytes20(sponsor) != 0;
        uint256 price = uint128(uint256(op.gasFees));
        if (price == 0) return true;
        if (maxOpFeeWei == 0) return false;

        uint256 limits = uint256(op.accountGasLimits);
        // The two uint128 limbs sum to at most 2**129 - 2. Division bounds the budget to uint96,
        // and the first comparison guards the subtraction for any preVerificationGas value.
        uint256 gasUnits = (limits >> 128) + uint128(limits);
        uint256 budget = uint256(maxOpFeeWei) / price;
        if (gasUnits > budget || op.preVerificationGas > budget - gasUnits) return false;
        return true;
    }

    function _validateRotation(
        bytes32 ns,
        Config memory config,
        Rotation memory rotation,
        bytes calldata rotationSigs,
        bytes calldata userOpSigs,
        bytes32 opHash
    ) private view returns (bool) {
        bytes memory oldPolicy = _policy(rotation.oldRoster);
        bytes memory newPolicy = _policy(rotation.newRoster);
        bytes32 oldHash = keccak256(oldPolicy);
        if (!_isIncumbent(config, oldHash)) return false;
        bytes32 digest = _rotationDigest(ns, config, rotation, oldHash, keccak256(newPolicy));
        if (!_quorum(rotation.oldRoster, digest, rotationSigs)) return false;
        if (!_quorum(rotation.oldRoster, keccak256(abi.encode(USER_OP_DOMAIN, digest, opHash)), userOpSigs)) {
            return false;
        }
        (bool accepted,,) = _verdict(config, oldPolicy, newPolicy);
        return accepted;
    }

    function _isIncumbent(Config memory config, bytes32 oldHash) private pure returns (bool) {
        return oldHash == config.activePolicyHash;
    }

    function _pinnedAccount() private view returns (bool) {
        if (!GlauxState.admissible(ADAPTER, ADAPTER_HASH)) return false;
        (bool ok, bytes memory result) = msg.sender.staticcall(abi.encodeCall(IGlauxCoaAccount.state, ()));
        if (!ok || result.length != 32 || uint256(bytes32(result)) & G.UPGRADED != 0) return false;

        (ok, result) = msg.sender.staticcall(abi.encodeCall(IGlauxCoaAccount.module, ()));
        if (!ok || result.length != 96) return false;
        uint256 moduleAddress;
        uint256 moduleEpoch;
        bytes32 moduleHash;
        assembly ("memory-safe") {
            moduleAddress := mload(add(result, 32))
            moduleEpoch := mload(add(result, 64))
            moduleHash := mload(add(result, 96))
        }
        return moduleAddress == uint160(ADAPTER) && moduleEpoch <= type(uint32).max && moduleHash == ADAPTER_HASH;
    }

    function _liveNamespace() private view returns (bytes32 ns) {
        if (!_pinnedAccount()) return 0;
        (bool ok, bytes memory result) =
            msg.sender.staticcall(abi.encodeCall(IGlauxValidatorContext.validatorContext, (address(this))));
        if (!ok || result.length != 64) return 0;
        uint256 generation;
        assembly ("memory-safe") {
            ns := mload(add(result, 32))
            generation := mload(add(result, 64))
        }
        if (ns == 0 || generation == 0) return 0;
        if (generation != configs[ns][msg.sender].generation) return 0;
    }

    function _validRoster(Roster memory roster, uint8 domainCount) private pure returns (bool) {
        if (roster.threshold < 2 || roster.threshold > roster.count || roster.count > 4) return false;
        address previous;
        for (uint256 i; i < roster.count; ++i) {
            if (roster.keys[i] <= previous || roster.domains[i] >= domainCount) return false;
            previous = roster.keys[i];
        }
        for (uint256 i = roster.count; i < 4; ++i) {
            if (roster.keys[i] != address(0) || roster.domains[i] != 0) return false;
        }
        return true;
    }

    function _validTransition(Rotation memory rotation, uint8 domainCount) private pure returns (bool) {
        Roster memory incumbent = rotation.oldRoster;
        Roster memory proposal = rotation.newRoster;
        if (!_validRoster(incumbent, domainCount) || !_validRoster(proposal, domainCount)) return false;
        for (uint256 i; i < incumbent.count; ++i) {
            for (uint256 j; j < proposal.count; ++j) {
                if (incumbent.keys[i] == proposal.keys[j] && incumbent.domains[i] != proposal.domains[j]) return false;
            }
        }
        return true;
    }

    function _policy(Roster memory roster) private pure returns (bytes memory) {
        bytes32 rosterRoot = keccak256(abi.encode(roster.keys));
        bytes memory seats = new bytes(roster.count);
        for (uint256 i; i < seats.length; ++i) {
            seats[i] = bytes1(roster.domains[i]);
        }
        bytes memory program = abi.encodePacked(uint8(1), uint8(3), roster.threshold, roster.count);
        bytes32 policyRoot = keccak256(abi.encode(rosterRoot, uint256(roster.count), seats, program));
        return abi.encodePacked(policyRoot, keccak256(abi.encode(seats)), rosterRoot, roster.count, seats, program);
    }

    function _rotationDigest(
        bytes32 ns,
        Config memory config,
        Rotation memory rotation,
        bytes32 oldHash,
        bytes32 newHash
    ) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                ROTATE_DOMAIN,
                block.chainid,
                address(this),
                msg.sender,
                ns,
                config.generation,
                rotation.expectedEpoch,
                config.domainUniverseRoot,
                oldHash,
                newHash,
                rotation.validUntil
            )
        );
    }

    function _quorum(Roster memory incumbent, bytes32 digest, bytes calldata signatures) private pure returns (bool) {
        if (signatures.length != 65 * uint256(incumbent.threshold)) return false;
        uint256 cursor;
        for (uint256 at; at < signatures.length; at += 65) {
            bytes32 r = bytes32(signatures[at:at + 32]);
            bytes32 s = bytes32(signatures[at + 32:at + 64]);
            uint8 v = uint8(signatures[at + 64]);
            if (uint256(s) > HALF_ORDER || (v != 27 && v != 28)) return false;
            address signer = ecrecover(digest, v, r, s);
            while (cursor < incumbent.count && incumbent.keys[cursor] < signer) {
                ++cursor;
            }
            if (cursor == incumbent.count || incumbent.keys[cursor] != signer) return false;
            ++cursor;
        }
        return true;
    }

    function _requirePolicy(Config memory config, bytes memory oldPolicy, bytes memory newPolicy) private view {
        (bool accepted, uint8 reason, uint16 witness) = _verdict(config, oldPolicy, newPolicy);
        if (accepted) return;
        if (reason == 0) revert VerifierFault();
        revert AuthorityConcentrationDetected(reason, witness);
    }

    function _verdict(Config memory config, bytes memory oldPolicy, bytes memory newPolicy)
        private
        view
        returns (bool, uint8, uint16)
    {
        address verifier = VERIFIER;
        if (!GlauxState.admissible(verifier, VERIFIER_HASH)) return (false, 0, 0);
        bool exact = config.mode == EXACT;
        bytes4 selector = exact
            ? IGlauxCoaPolicyVerifier.checkSmallPolicyExact.selector
            : IGlauxCoaPolicyVerifier.checkSmallPolicy.selector;
        bytes memory input =
            abi.encodeWithSelector(selector, config.domainCount, oldPolicy, newPolicy, config.minBlocking);

        bool ok;
        uint256 accepted;
        uint256 reason;
        uint256 witness;
        // Bound the copied returndata and inspect raw words before narrowing them to ABI types.
        assembly ("memory-safe") {
            let result := mload(0x40)
            ok := staticcall(gas(), verifier, add(input, 32), mload(input), result, 96)
            ok := and(ok, eq(returndatasize(), 96))
            accepted := mload(result)
            reason := mload(add(result, 32))
            witness := mload(add(result, 64))
        }
        if (!ok) return (false, 0, 0);
        if (accepted == 1 && reason == 0 && witness == 0) return (true, 0, 0);
        if (
            accepted != 0 || reason == 0 || reason > (exact ? 3 : 2) || witness == 0
                || witness >= 1 << config.domainCount
        ) {
            return (false, 0, 0);
        }
        return (false, uint8(reason), uint16(witness));
    }

    /// @dev The executeUserOp selector precedes the native execute calldata. Both ABI layers must be canonical.
    function _decodeCall(bytes calldata payload)
        private
        view
        returns (bool, Rotation memory rotation, bytes calldata signatures)
    {
        signatures = payload[:0];
        if (
            payload.length < 104 || bytes4(payload) != IUserOpExecution.executeUserOp.selector
                || bytes4(payload[4:8]) != IERC7579Account.execute.selector || _word(payload, 8) != 0
        ) return (false, rotation, signatures);
        uint256 size = _word(payload, 72);
        if (size < 52 || size > payload.length - 104) return (false, rotation, signatures);
        bytes calldata execution = payload[104:104 + size];
        if (address(bytes20(execution)) != address(this) || _word(execution, 20) != 0) {
            return (false, rotation, signatures);
        }
        if (keccak256(payload[4:]) != keccak256(abi.encodeCall(IERC7579Account.execute, (bytes32(0), execution)))) {
            return (false, rotation, signatures);
        }
        return _decodeRotation(execution[52:]);
    }

    /// @dev Read bounded slices, then re-encode to reject dirty words, offsets, padding and trailing data.
    function _decodeRotation(bytes calldata data)
        private
        pure
        returns (bool canonical, Rotation memory rotation, bytes calldata signatures)
    {
        signatures = data[:0];
        if (data.length < 4 + ROTATE_HEAD + 32 || bytes4(data) != GlauxCoa7579Validator.rotate.selector) {
            return (false, rotation, signatures);
        }
        uint256 size = _word(data, 4 + ROTATE_HEAD);
        if (size > MAX_SIGNATURES || size > data.length - 4 - ROTATE_HEAD - 32) {
            return (false, rotation, signatures);
        }
        signatures = data[4 + ROTATE_HEAD + 32:4 + ROTATE_HEAD + 32 + size];
        rotation =
            Rotation(uint64(_word(data, 4)), uint48(_word(data, 36)), _readRoster(data, 68), _readRoster(data, 388));
        canonical = keccak256(data)
            == keccak256(
                abi.encodeCall(
                    GlauxCoa7579Validator.rotate,
                    (rotation.expectedEpoch, rotation.validUntil, rotation.oldRoster, rotation.newRoster, signatures)
                )
            );
    }

    function _readRoster(bytes calldata data, uint256 offset) private pure returns (Roster memory roster) {
        roster.threshold = uint8(_word(data, offset));
        roster.count = uint8(_word(data, offset + 32));
        for (uint256 i; i < 4; ++i) {
            roster.keys[i] = address(uint160(_word(data, offset + 64 + 32 * i)));
            roster.domains[i] = uint8(_word(data, offset + 192 + 32 * i));
        }
    }

    function _word(bytes calldata data, uint256 offset) private pure returns (uint256) {
        return uint256(bytes32(data[offset:offset + 32]));
    }
}
