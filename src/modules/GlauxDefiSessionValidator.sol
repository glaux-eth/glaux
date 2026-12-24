// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../lib/GlauxDigest.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxVerify} from "../lib/GlauxVerify.sol";
import {Execution, IERC7579Account, IHook, IValidator} from "../interfaces/IERC7579Account.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {
    IFalconSessionChargeable,
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext
} from "../interfaces/IGlauxNamespaceAware.sol";
import {GlauxExecution} from "./Glaux7579Adapter.sol";
import {IGlauxAccountState} from "./GlauxStarkDailyValidator.sol";

/// @notice Opt-in selector permissions for secp256k1 session keys on the Glaux ERC-7579 adapter.
/// @dev Install both module types in the same namespace. The hook gates adapter execution except under the core
/// root lock. Permissions authorize all arguments for a selector, including recipients, and trust the target's
/// behavior (including any proxy implementation). Only explicitly approved pure sponsors may act as paymasters.
contract GlauxDefiSessionValidator is IValidator, IHook, IGlauxNamespaceAware, IFalconSessionChargeable {
    uint8 private constant TAG_VALIDATOR = 0x01;
    uint8 private constant TAG_HOOK = 0x04;
    uint256 private constant MAX_BATCH = 8;
    uint256 private constant MAX_PERMISSIONS = 32;
    uint256 private constant SIG_VALIDATION_FAILED = 1;
    bytes32 private constant OP_TYPEHASH =
        keccak256("DefiSessionOp(address module,uint256 chainId,bytes32 sessionKey,bytes32 userOpHash)");

    struct Permission {
        address target;
        bytes4 selector;
    }

    struct SessionConfig {
        bytes32 id;
        address signer;
        uint48 validAfter;
        uint48 validUntil;
        uint128 maxCallValue;
        uint128 maxTotalWei; // Lifetime ETH sent plus maximum self-funded UserOp fees.
        uint32 maxCalls; // Lifetime number of calls, including zero-value calls.
        address sponsor; // Optional pure sponsor that never bills the account.
        Permission[] permissions;
    }

    struct Installation {
        uint64 validatorGeneration;
        uint64 hookGeneration;
        uint64 sessionRevision;
        bool frozen;
        address guardian;
        bytes32 validatorRoute;
        bytes32 hookRoute;
    }

    struct Session {
        address signer;
        uint48 validAfter;
        uint48 validUntil;
        uint128 maxCallValue;
        uint128 maxTotalWei;
        uint128 spentWei;
        uint32 maxCalls;
        uint32 callsUsed;
        address sponsor;
    }

    // Final mapping preimages begin with the account for ERC-7562 associated storage.
    mapping(bytes32 ns => mapping(address account => Installation)) private installations;
    mapping(bytes32 key => mapping(address account => Session)) private sessions;
    mapping(bytes32 permission => mapping(address account => bool)) private permissions;
    // Uninstall and root administration pointers. Validation resolves the live adapter namespace.
    mapping(address account => bytes32 ns) public installedValidatorNs;
    mapping(address account => bytes32 ns) public installedHookNs;

    error InvalidModuleTypeTag();
    error InvalidInstallation();
    error InvalidConfig();
    error Unauthorized();
    error InactiveSession();
    error Frozen();
    error UnsupportedCall();
    error ForbiddenTarget(address target);
    error PolicyViolation();
    error StateChanged();

    event SessionCreated(address indexed account, bytes32 indexed ns, bytes32 indexed id, address signer);
    event SessionRevoked(address indexed account, bytes32 indexed ns, bytes32 indexed id);
    event EmergencyFrozen(address indexed account, bytes32 indexed ns);

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 typeId) public pure returns (bool) {
        return typeId == TAG_VALIDATOR || typeId == TAG_HOOK;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IFalconSessionChargeable).interfaceId || id == 0x01ffc9a7;
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @param data Validator: 0x01. Hook: 0x04 followed by abi.encode(guardian).
    function onInstall(bytes calldata data) external payable {
        if (data.length == 0 || !isModuleType(uint8(data[0]))) revert InvalidModuleTypeTag();
        uint8 tag = uint8(data[0]);
        address account = msg.sender;
        uint256 st = _accountState(account);
        (address adapter, bytes32 route) = _pinnedRoute(account, st);
        // On migrated accounts this namespace incorporates the opening revealed by the adapter after MIGRA.
        (bytes32 ns, uint64 generation) = IGlauxInstallContext(adapter).installContext(account, address(this));
        // Under the root lock, the init data supplies the type for the adapter's untyped install context.
        if (generation == 0 || (st & G.LOCK == 0 && !_installed(account, tag))) revert InvalidInstallation();

        Installation storage install = installations[ns][account];
        if (tag == TAG_VALIDATOR) {
            if (data.length != 1) revert InvalidConfig();
            install.validatorGeneration = generation;
            install.validatorRoute = route;
            installedValidatorNs[account] = ns;
        } else {
            if (data.length != 33) revert InvalidConfig();
            address guardian = abi.decode(data[1:], (address));
            if (guardian == address(0) || guardian == account) revert InvalidConfig();
            install.guardian = guardian;
            install.hookGeneration = generation;
            install.hookRoute = route;
            install.frozen = false;
            installedHookNs[account] = ns;
        }
        ++install.sessionRevision;
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 1 || !isModuleType(uint8(data[0]))) revert InvalidModuleTypeTag();
        if (uint8(data[0]) == TAG_VALIDATOR) {
            installations[installedValidatorNs[msg.sender]][msg.sender].validatorGeneration = 0;
            delete installedValidatorNs[msg.sender];
        } else {
            installations[installedHookNs[msg.sender]][msg.sender].hookGeneration = 0;
            delete installedHookNs[msg.sender];
        }
    }

    /// @notice Create a session after both module types are installed. Use a fresh ID for each session.
    function createSession(SessionConfig calldata config) external {
        (bytes32 ns, Installation storage install) = _rootInstallation();
        if (install.frozen) revert Frozen();
        bytes32 key = _sessionKey(ns, install, config.id);
        Session storage s = sessions[key][msg.sender];
        if (
            s.validUntil != 0 || config.id == 0 || config.signer == address(0) || config.signer == install.guardian
                || config.validUntil <= block.timestamp || config.validAfter > config.validUntil
                || config.maxCallValue > config.maxTotalWei || config.maxCalls == 0 || config.permissions.length == 0
                || config.permissions.length > MAX_PERMISSIONS
        ) revert InvalidConfig();
        s.signer = config.signer;
        s.validAfter = config.validAfter;
        s.validUntil = config.validUntil;
        s.maxCallValue = config.maxCallValue;
        s.maxTotalWei = config.maxTotalWei;
        s.maxCalls = config.maxCalls;
        s.sponsor = config.sponsor;

        (address adapter,,) = IGlauxAccountState(msg.sender).module();
        for (uint256 i; i < config.permissions.length; ++i) {
            Permission calldata p = config.permissions[i];
            if (p.target == adapter || !_supportedTarget(p.target)) revert ForbiddenTarget(p.target);
            bytes32 permission = _permissionKey(key, p.target, p.selector);
            if (permissions[permission][msg.sender]) revert InvalidConfig();
            permissions[permission][msg.sender] = true;
        }
        emit SessionCreated(msg.sender, ns, config.id, s.signer);
    }

    function revokeSession(bytes32 id) external {
        (bytes32 ns, Installation storage install) = _rootInstallation();
        Session storage s = sessions[_sessionKey(ns, install, id)][msg.sender];
        if (s.signer == address(0)) revert InactiveSession();
        s.signer = address(0);
        emit SessionRevoked(msg.sender, ns, id);
    }

    /// @notice Freeze all sessions immediately from the configured guardian address, with a regular transaction.
    function emergencyFreeze(address account) external {
        (bytes32 ns, Installation storage install) = _liveInstallation(account);
        if (msg.sender != install.guardian) revert Unauthorized();
        if (install.frozen) revert Frozen();
        install.frozen = true;
        ++install.sessionRevision;
        emit EmergencyFrozen(account, ns);
    }

    /// @notice Reopen session creation after a freeze. Previously authorized sessions stay revoked.
    function unfreeze() external {
        (, Installation storage install) = _rootInstallation();
        install.frozen = false;
    }

    /// @notice Digest for the session signer. The adapter envelope precedes id || r || vs (ERC-2098).
    function userOpDigest(address account, bytes32 id, bytes32 userOpHash) external view returns (bytes32) {
        (bytes32 ns, Installation storage install) = _liveInstallation(account);
        return _digest(account, _sessionKey(ns, install, id), userOpHash);
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external returns (uint256) {
        address account = msg.sender;
        bytes calldata sig = op.signature;
        if (op.sender != account || op.nonce >> 64 != 0 || sig.length != 96) return SIG_VALIDATION_FAILED;
        (bytes32 ns, uint64 generation) = _liveContext(account);
        Installation storage install = installations[ns][account];
        if (
            generation == 0 || generation != install.validatorGeneration || install.hookGeneration == 0
                || install.frozen
        ) return SIG_VALIDATION_FAILED;
        return _validate(_sessionKey(ns, install, bytes32(sig[:32])), op, userOpHash);
    }

    function _validate(bytes32 key, PackedUserOperation calldata op, bytes32 userOpHash) private returns (uint256) {
        Session storage s = sessions[key][msg.sender];
        bytes calldata sig = op.signature;
        if (s.signer == address(0)) return SIG_VALIDATION_FAILED;

        (uint256 fee, bool allowed) = _fee(op, s.sponsor, s.maxTotalWei - s.spentWei);
        if (!allowed) return SIG_VALIDATION_FAILED;
        {
            (Execution[] memory calls, bool supported) = _decode(op.callData);
            if (!supported) return SIG_VALIDATION_FAILED;
            (bool admitted,) = _quoteCalls(key, s, calls, fee);
            if (!admitted) return SIG_VALIDATION_FAILED;
        }
        bytes32 digest = _digest(msg.sender, key, userOpHash);
        if (!GlauxVerify.secp256k1(digest, bytes32(sig[32:64]), bytes32(sig[64:]), s.signer)) {
            return SIG_VALIDATION_FAILED;
        }
        // EntryPoint validates the whole bundle first and can bill a reverted execution.
        if (fee != 0) s.spentWei += uint128(fee);
        return (uint256(s.validAfter) << 208) | (uint256(s.validUntil) << 160);
    }

    /// @dev The full maximum fee is charged during validation. The adapter carries the session key in the ticket's
    /// gas-cost field so execution can verify the exact installation and session revision that authorized the operation.
    function executionGasCost(bytes32 id, PackedUserOperation calldata) external view returns (uint256) {
        (bytes32 ns, Installation storage install) = _liveInstallation(msg.sender);
        return uint256(_sessionKey(ns, install, id));
    }

    /// @dev The adapter invokes this while consuming its ticket. The hook consumes the session context before calls.
    function chargeExecution(bytes32 id, uint256, uint256 validatedKey) external {
        (bytes32 ns, Installation storage install) = _liveInstallation(msg.sender);
        if (install.frozen) revert Frozen();
        bytes32 key = _sessionKey(ns, install, id);
        if (uint256(key) != validatedKey) revert StateChanged();
        _requireActive(sessions[key][msg.sender]);
        address account = msg.sender;
        assembly ("memory-safe") { tstore(account, key) }
    }

    function preCheck(address sender, uint256 value, bytes calldata data) external returns (bytes memory) {
        address account = msg.sender;
        if (sender == account) {
            _requireRootLock();
            return "";
        }
        if (sender != G.ENTRYPOINT || value != 0) revert Unauthorized();
        (bytes32 ns, Installation storage install) = _liveInstallation(account);
        if (install.frozen) revert Frozen();
        bytes32 key;
        assembly ("memory-safe") {
            key := tload(account)
            tstore(account, 0)
        }
        if (key == 0) revert InactiveSession();
        Session storage s = sessions[key][account];
        _requireActive(s);
        (Execution[] memory calls, bool supported) = _decode(data);
        if (!supported) revert UnsupportedCall();

        (address adapter,,) = IGlauxAccountState(account).module();
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            if (_systemTarget(account, adapter, item.target, bytes4(item.callData))) {
                revert ForbiddenTarget(item.target);
            }
        }
        (bool admitted, uint128 valueSpent) = _quoteCalls(key, s, calls, 0);
        if (!admitted) revert PolicyViolation();
        s.spentWei += valueSpent;
        s.callsUsed += uint32(calls.length);
        return abi.encode(ns, install.hookGeneration, install.sessionRevision);
    }

    function postCheck(bytes calldata hookData) external view {
        if (hookData.length == 0) {
            _requireRootLock();
            return;
        }
        (bytes32 ns, Installation storage install) = _liveInstallation(msg.sender);
        if (
            install.frozen
                || keccak256(hookData) != keccak256(abi.encode(ns, install.hookGeneration, install.sessionRevision))
        ) {
            revert StateChanged();
        }
    }

    function _quoteCalls(bytes32 key, Session storage s, Execution[] memory calls, uint256 fee)
        private
        view
        returns (bool, uint128)
    {
        if (calls.length > s.maxCalls - s.callsUsed) return (false, 0);
        uint256 available = s.maxTotalWei - s.spentWei - fee;
        uint256 remaining = available;
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            if (item.callData.length < 4 || item.value > s.maxCallValue || item.value > remaining) return (false, 0);
            if (!permissions[_permissionKey(key, item.target, bytes4(item.callData))][msg.sender]) return (false, 0);
            if (!_supportedTarget(item.target)) return (false, 0);
            remaining -= item.value;
        }
        return (true, uint128(available - remaining));
    }

    function _fee(PackedUserOperation calldata op, address sponsor, uint256 remaining)
        private
        pure
        returns (uint256, bool)
    {
        bytes calldata pmd = op.paymasterAndData;
        if (pmd.length != 0) return (0, pmd.length >= 52 && sponsor != address(0) && address(bytes20(pmd)) == sponsor);
        uint256 price = uint128(uint256(op.gasFees));
        if (price == 0) return (0, true);
        uint256 budget = remaining / price;
        uint256 limits = uint256(op.accountGasLimits);
        uint256 gasUnits = (limits >> 128) + uint128(limits);
        if (gasUnits > budget || op.preVerificationGas > budget - gasUnits) return (0, false);
        return ((gasUnits + op.preVerificationGas) * price, true);
    }

    function _decode(bytes calldata payload) private view returns (Execution[] memory calls, bool supported) {
        (bytes32 mode, bytes calldata data,) = GlauxExecution.unpack(payload);
        // Only atomic CALL modes. A failed batch rolls back its execution debits and all calls.
        if (mode != bytes32(0) && mode != bytes32(uint256(1) << 248)) return (calls, false);
        calls = GlauxExecution.decode(mode, data, msg.sender);
        return (calls, calls.length <= MAX_BATCH);
    }

    function _requireActive(Session storage s) private view {
        if (s.signer == address(0) || block.timestamp < s.validAfter || block.timestamp > s.validUntil) {
            revert InactiveSession();
        }
    }

    function _supportedTarget(address target) private view returns (bool) {
        if (target == msg.sender || target == address(this) || target == G.ENTRYPOINT || target.code.length == 0) {
            return false;
        }
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
        return prefix != 0xef0100;
    }

    function _systemTarget(address account, address adapter, address target, bytes4 selector)
        private
        view
        returns (bool)
    {
        IERC7579Account host = IERC7579Account(account);
        return target == adapter || host.isModuleInstalled(1, target, "") || host.isModuleInstalled(2, target, "")
            || host.isModuleInstalled(4, target, "") || host.isModuleInstalled(3, target, abi.encodePacked(selector));
    }

    function _permissionKey(bytes32 key, address target, bytes4 selector) private pure returns (bytes32) {
        return keccak256(abi.encode(key, target, selector));
    }

    function _sessionKey(bytes32 ns, Installation storage install, bytes32 id) private view returns (bytes32) {
        return
            keccak256(abi.encode(ns, install.validatorGeneration, install.hookGeneration, install.sessionRevision, id));
    }

    function _digest(address account, bytes32 key, bytes32 userOpHash) private view returns (bytes32) {
        return
            GlauxDigest.wrapFor(
                account, keccak256(abi.encode(OP_TYPEHASH, address(this), block.chainid, key, userOpHash))
            );
    }

    function _accountState(address account) private view returns (uint256 st) {
        st = IGlauxAccountState(account).state();
        if (st & (G.ANCHORED | G.UPGRADED) != G.ANCHORED) revert Unauthorized();
    }

    function _requireRootLock() private view returns (uint256 st) {
        st = _accountState(msg.sender);
        if (st & G.LOCK == 0) revert Unauthorized();
    }

    function _pinnedRoute(address account, uint256 st) private view returns (address adapter, bytes32 route) {
        uint32 epoch;
        bytes32 pin;
        (adapter, epoch, pin) = IGlauxAccountState(account).module();
        if (!GlauxState.admissible(adapter, pin)) revert InvalidInstallation();
        route = keccak256(abi.encode(adapter, epoch, pin, st & G.MODE_PQ));
    }

    /// @dev The root lock restricts access to the adapter's live namespace. Root administration checks the pinned
    /// route and uses the cached namespace. A forced uninstall in that route can leave records available for root
    /// administration. Live validation and execution require current adapter records.
    function _rootInstallation() private view returns (bytes32 ns, Installation storage install) {
        (, bytes32 route) = _pinnedRoute(msg.sender, _requireRootLock());
        ns = installedValidatorNs[msg.sender];
        install = installations[ns][msg.sender];
        if (
            install.validatorGeneration == 0 || install.hookGeneration == 0 || installedHookNs[msg.sender] != ns
                || install.validatorRoute != route || install.hookRoute != route
        ) revert InvalidInstallation();
    }

    function _installed(address account, uint256 tag) private view returns (bool) {
        (bool ok, bytes memory result) =
            account.staticcall(abi.encodeCall(IERC7579Account.isModuleInstalled, (tag, address(this), "")));
        return ok && result.length == 32 && uint256(bytes32(result)) == 1;
    }

    function _liveContext(address account) private view returns (bytes32 ns, uint64 generation) {
        (bool ok, bytes memory result) =
            account.staticcall(abi.encodeCall(IGlauxValidatorContext.validatorContext, (address(this))));
        if (!ok || result.length != 64 || !_installed(account, TAG_HOOK)) return (0, 0);
        return abi.decode(result, (bytes32, uint64));
    }

    function _liveInstallation(address account) private view returns (bytes32 ns, Installation storage install) {
        uint64 generation;
        (ns, generation) = _liveContext(account);
        install = installations[ns][account];
        if (generation == 0 || generation != install.validatorGeneration || install.hookGeneration == 0) {
            revert InvalidInstallation();
        }
    }
}
