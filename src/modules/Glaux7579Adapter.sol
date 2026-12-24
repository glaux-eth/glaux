// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxActivation} from "../lib/GlauxActivation.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {
    Execution,
    ModuleInit,
    IERC7579Account,
    IUserOpExecution,
    IModule,
    IValidator,
    IHook
} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext,
    IFalconSessionChargeable
} from "../interfaces/IGlauxNamespaceAware.sol";

interface IModuleRegistry {
    function check(address module, uint256 moduleType) external view;
}

/// @dev Used by both the account and validator so they authorize the same byte stream.
library GlauxExecution {
    error UnsupportedMode();
    error BadExecution();
    error SelfTarget();

    function supported(bytes32 mode) internal pure returns (bool) {
        return uint8(mode[0]) <= 1 && uint8(mode[1]) <= 1 && uint240(uint256(mode)) == 0;
    }

    /// @dev The v0.7 wrapper selector, when present, precedes the entire native execute call.
    function unpack(bytes calldata payload) internal pure returns (bytes32 mode, bytes calldata data, bool wrapped) {
        wrapped = bytes4(payload) == IUserOpExecution.executeUserOp.selector;
        if (wrapped) payload = payload[4:];
        if (payload.length < 100 || bytes4(payload) != IERC7579Account.execute.selector) revert BadExecution();
        mode = bytes32(payload[4:36]);
        uint256 length = uint256(bytes32(payload[68:100]));
        if (length > payload.length - 100) revert BadExecution();
        data = payload[100:100 + length];
        if (keccak256(payload) != keccak256(abi.encodeCall(IERC7579Account.execute, (mode, data)))) {
            revert BadExecution();
        }
    }

    function decode(bytes32 mode, bytes calldata data, address account)
        internal
        pure
        returns (Execution[] memory calls)
    {
        if (!supported(mode)) revert UnsupportedMode();
        if (mode[0] == 0) {
            if (data.length < 52) revert BadExecution();
            calls = new Execution[](1);
            calls[0] = Execution(address(bytes20(data[:20])), uint256(bytes32(data[20:52])), data[52:]);
        } else {
            calls = abi.decode(data, (Execution[]));
            if (calls.length == 0 || keccak256(data) != keccak256(abi.encode(calls))) revert BadExecution();
        }
        for (uint256 i; i < calls.length; ++i) {
            if (calls[i].target == account) revert SelfTarget();
            bytes memory callData = calls[i].callData;
            if (callData.length >= 4) {
                bytes4 sel;
                assembly ("memory-safe") { sel := mload(add(callData, 32)) }
                if (
                    sel == IModule.onInstall.selector || sel == IModule.onUninstall.selector
                        || sel == IGlauxInstallContext.setInstallContext.selector
                ) revert BadExecution();
            }
        }
    }
}

/// @notice Opt-in ERC-7579 account implementation reached by the core's pinned delegatecall.
contract Glaux7579Adapter is IERC7579Account, IUserOpExecution, IGlauxValidatorContext, IGlauxInstallContext {
    address private immutable SELF;
    address private immutable CHECKS;
    bytes32 private constant GUARD = keccak256("erc7579.glaux.guard.v1");
    bytes32 private constant HISTORY = keccak256("erc7579.glaux.module-history.v1");

    struct Record {
        bytes32 codeHash;
        uint64 generation;
        bool chargeable;
    }

    struct Handler {
        address module;
        bytes1 callType;
    }

    /// @dev New fields go last: the struct lives at the namespace slot and earlier offsets are fixed.
    struct Modules {
        mapping(uint256 typeId => mapping(address module => Record)) records;
        mapping(bytes4 selector => Handler) handlers;
        address hook;
        address registry;
        bool bootstrapped;
        mapping(address aggregator => bytes32 codeHash) aggregators;
    }

    /// @dev Memory only. Include both routing records, even the one inactive in the current mode.
    struct CoreFrame {
        uint256 state;
        uint256 module;
        bytes32 moduleHash;
        uint256 scheme;
        bytes32 schemeHash;
        bytes32 root;
        bytes32 published;
        bytes32 policy;
    }

    struct Frame {
        bytes32 ns;
        CoreFrame core;
    }

    struct Ticket {
        address validator;
        uint64 generation;
        bytes32 sessionId;
        uint256 gasCost;
        address aggregator;
    }

    event AggregatorSet(address indexed aggregator, bytes32 codeHash);

    error Unauthorized();
    error InvalidModule();
    error InvalidPolicy();
    error InvalidTicket();
    error Reentrant();
    error FrameChanged();

    constructor(address checks) {
        if (checks == address(0)) revert Unauthorized();
        SELF = address(this);
        CHECKS = checks;
    }

    modifier guarded() {
        if (_tload(GUARD) != 0) revert Reentrant();
        _tstore(GUARD, 1);
        _;
        _tstore(GUARD, 0);
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert Unauthorized();
        _;
    }

    function _snapshot() private view returns (CoreFrame memory c) {
        c.state = GlauxState.loadState();
        c.module = GlauxState.loadModuleWord();
        c.moduleHash = GlauxState.loadWord(G.MODULE_HASH_SLOT);
        c.scheme = uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT));
        c.schemeHash = GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT);
        c.root = GlauxState.loadPqRoot();
        c.published = GlauxState.loadWord(G.PUBLISHED_SLOT);
        c.policy = GlauxState.loadWord(G.INIT_POLICY_SLOT);
    }

    function _adapterHash(CoreFrame memory c) private pure returns (bytes32) {
        return c.state & G.UPGRADED != 0 ? c.schemeHash : c.moduleHash;
    }

    /// @dev A migrated account is inert until bootstrapModules reveals the opening of its policy. The namespace then
    /// depends on that opening, so records written before MIGRA cannot be in it. See GlauxActivation.
    function _frame() private view returns (Frame memory f) {
        CoreFrame memory c = _snapshot();
        GlauxState.requireAnchored(c.state);
        (address module, uint32 epoch) = GlauxState.unpackModule(c.state & G.UPGRADED != 0 ? c.scheme : c.module);
        bytes32 expected = _adapterHash(c);
        if (address(this) == SELF || module != SELF || !GlauxState.admissible(module, expected)) revert G.NoModule();
        if (c.policy == bytes32(0)) revert InvalidPolicy();
        f.core = c;
        if (GlauxActivation.migrated(c.state)) {
            (bool ok, bytes32 opening) = GlauxActivation.current(c.policy);
            if (!ok) revert InvalidPolicy();
            f.ns = keccak256(abi.encode("erc7579.glaux.v2", epoch, c.policy, opening));
        } else {
            f.ns = keccak256(abi.encode("erc7579.glaux.v1", c.state & G.MODE_PQ != 0, epoch, c.policy));
        }
    }

    function _intact(Frame memory f) private view {
        if (
            keccak256(abi.encode(_snapshot())) != keccak256(abi.encode(f.core))
                || !GlauxState.admissible(SELF, _adapterHash(f.core))
        ) revert FrameChanged();
    }

    function _modules(bytes32 ns) private pure returns (Modules storage m) {
        assembly ("memory-safe") { m.slot := ns }
    }

    function accountId() external pure returns (string memory) {
        return "glaux.Glaux7579Adapter.1.1.0";
    }

    function supportsModule(uint256 typeId) public pure returns (bool) {
        return typeId >= 1 && typeId <= 4;
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return GlauxExecution.supported(mode);
    }

    function validatorContext(address validator) public view returns (bytes32 ns, uint64 generation) {
        ns = _frame().ns;
        generation = _installed(ns, 1, validator).generation;
    }

    /// @dev The implementation holds the context while the account may be locked against callbacks.
    function setInstallContext(address module, bytes32 namespace, uint64 generation) external {
        if (address(this) != SELF) revert Unauthorized();
        bytes32 key = keccak256(abi.encode("erc7579.glaux.install-ctx.v1", msg.sender, module));
        _tstore(key, uint256(namespace));
        _tstore(bytes32(uint256(key) + 1), generation);
    }

    function installContext(address account, address module)
        external
        view
        returns (bytes32 namespace, uint64 generation)
    {
        if (address(this) != SELF) revert Unauthorized();
        bytes32 key = keccak256(abi.encode("erc7579.glaux.install-ctx.v1", account, module));
        namespace = bytes32(_tload(key));
        generation = uint64(_tload(bytes32(uint256(key) + 1)));
    }

    function _installed(bytes32 ns, uint256 typeId, address module) private view returns (Record storage r) {
        r = _modules(ns).records[typeId][module];
        if (!GlauxState.admissible(module, r.codeHash)) revert InvalidModule();
    }

    function isModuleInstalled(uint256 typeId, address module, bytes calldata context) external view returns (bool) {
        Modules storage m = _modules(_frame().ns);
        if (typeId == 3) {
            if (context.length != 4 || m.handlers[bytes4(context)].module != module) return false;
        } else if (context.length != 0 || !supportsModule(typeId)) {
            return false;
        }
        return GlauxState.admissible(module, m.records[typeId][module].codeHash);
    }

    /// @dev Check the preimage of the signed policy. On a migrated account the policy commits to the chain, the account
    /// and a secret opening, and this call is what reveals it.
    function _open(bytes32 salt, bytes32 initsHash) private returns (Frame memory) {
        bytes32 policy = GlauxState.loadWord(G.INIT_POLICY_SLOT);
        bool ok;
        if (GlauxActivation.migrated(GlauxState.loadState())) {
            ok = GlauxActivation.reveal(policy, keccak256(abi.encode("glaux.7579.bootstrap.v2", salt, initsHash)));
        } else {
            ok = policy == keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, initsHash));
        }
        if (!ok) revert InvalidPolicy();
        return _frame();
    }

    /// @dev Commit a fresh salted policy even when the initial module list is empty. After MIGRA, call this only once
    /// MIGRA is final on this chain: the salt must stay secret until then.
    function bootstrapModules(bytes32 salt, ModuleInit[] calldata inits) external guarded {
        Frame memory f = _open(salt, keccak256(abi.encode(inits)));
        Modules storage m = _modules(f.ns);
        if (f.core.state & G.UPGRADED != 0 || m.bootstrapped) revert InvalidPolicy();
        m.bootstrapped = true;
        for (uint256 i; i < inits.length; ++i) {
            ModuleInit calldata item = inits[i];
            _install(f, item.typeId, item.module, item.codeHash, item.initData);
        }
    }

    function installModule(uint256 typeId, address module, bytes calldata data) external payable onlySelf guarded {
        _install(_frame(), typeId, module, module.codehash, data);
    }

    function setRegistry(address registry) external onlySelf guarded {
        if (registry != address(0) && !GlauxState.admissible(registry, registry.codehash)) revert InvalidModule();
        _modules(_frame().ns).registry = registry;
    }

    /// @notice Authorize an ERC-4337 signature aggregator that installed validators may return, pinned to its runtime
    /// code hash. A zero hash revokes it.
    /// @dev The record lives in the live namespace, so a new epoch, policy or mode starts with no aggregator.
    function setAggregator(address aggregator, bytes32 codeHash) external onlySelf guarded {
        if (aggregator == address(this) || (codeHash != 0 && !GlauxState.admissible(aggregator, codeHash))) {
            revert InvalidModule();
        }
        _modules(_frame().ns).aggregators[aggregator] = codeHash;
        emit AggregatorSet(aggregator, codeHash);
    }

    function isAggregatorAuthorized(address aggregator) external view returns (bool) {
        return _aggregatorOk(_frame().ns, aggregator);
    }

    /// @dev False for the zero address, an unregistered address and code other than the registered hash.
    function _aggregatorOk(bytes32 ns, address aggregator) private view returns (bool) {
        bytes32 pin = _modules(ns).aggregators[aggregator];
        return pin != 0 && GlauxState.admissible(aggregator, pin);
    }

    function _probe(address module, bytes memory query) private view returns (bool) {
        (bool ok, bytes memory result) = module.staticcall(query);
        return ok && result.length == 32 && uint256(bytes32(result)) == 1;
    }

    function _install(Frame memory f, uint256 typeId, address module, bytes32 codeHash, bytes calldata data) private {
        Modules storage m = _modules(f.ns);
        Record storage r = m.records[typeId][module];
        if (
            !supportsModule(typeId) || module == address(this) || r.codeHash != 0
                || !GlauxState.admissible(module, codeHash) || !IModule(module).isModuleType(typeId)
        ) revert InvalidModule();
        if (m.registry != address(0)) IModuleRegistry(m.registry).check(module, typeId);
        // History outlives the namespace. Only an explicitly namespace-aware module can be reused.
        bool nsAware = _probe(module, abi.encodeCall(IGlauxNamespaceAware.supportsGlauxNamespace, ()));
        // Before MIGRA a classical module could write or clear HISTORY and initialize a generic module for this account.
        if (GlauxActivation.migrated(f.core.state) && !nsAware) revert InvalidModule();
        bytes32 history = keccak256(abi.encode(HISTORY, typeId, module));
        if (GlauxState.loadWord(uint256(history)) != 0 && !nsAware) revert InvalidModule();
        assembly ("memory-safe") { sstore(history, 1) }
        r.codeHash = codeHash;
        ++r.generation;
        if (typeId == 1) {
            r.chargeable =
                _probe(module, abi.encodeWithSelector(bytes4(0x01ffc9a7), type(IFalconSessionChargeable).interfaceId));
        }
        if (typeId == 3) {
            bytes4 sel = bytes4(data);
            if (
                data.length < 5 || _reserved(sel) || m.handlers[sel].module != address(0)
                    || (data[4] != 0 && data[4] != 0xfe)
            ) revert InvalidModule();
            m.handlers[sel] = Handler(module, data[4]);
            data = data[5:];
        } else if (typeId == 4) {
            if (m.hook != address(0)) revert InvalidModule();
            m.hook = module;
        }
        if (nsAware) IGlauxInstallContext(SELF).setInstallContext(module, f.ns, r.generation);
        IModule(module).onInstall(data);
        if (nsAware) IGlauxInstallContext(SELF).setInstallContext(module, bytes32(0), 0);
        _intact(f);
        emit ModuleInstalled(typeId, module);
    }

    function uninstallModule(uint256 typeId, address module, bytes calldata data) external payable onlySelf guarded {
        _uninstall(typeId, module, data, false);
    }

    /// @notice Remove a broken module even when its code or uninstall callback is unavailable.
    function forceUninstallModule(uint256 typeId, address module, bytes calldata data) external onlySelf guarded {
        _uninstall(typeId, module, data, true);
    }

    function _uninstall(uint256 typeId, address module, bytes calldata data, bool force) private {
        Frame memory f = _frame();
        Modules storage m = _modules(f.ns);
        Record storage r = m.records[typeId][module];
        if (r.codeHash == 0 || (!force && !GlauxState.admissible(module, r.codeHash))) revert InvalidModule();
        r.codeHash = 0;
        if (typeId == 3) {
            bytes4 sel = bytes4(data);
            if (data.length < 4 || m.handlers[sel].module != module) revert InvalidModule();
            delete m.handlers[sel];
            data = data[4:];
        } else if (typeId == 4) {
            delete m.hook;
        }
        if (!force) IModule(module).onUninstall(data);
        _intact(f);
        emit ModuleUninstalled(typeId, module);
    }

    function _reserved(bytes4 s) private pure returns (bool) {
        return s == 0 || G.isCompactSelector(s) || s == G.SEL_LAYOUT || s == G.SEL_DECODE_VALIDATION
            || s == this.accountId.selector || s == this.supportsModule.selector
            || s == this.supportsExecutionMode.selector || s == this.isModuleInstalled.selector
            || s == this.installModule.selector || s == this.uninstallModule.selector
            || s == this.forceUninstallModule.selector || s == this.bootstrapModules.selector
            || s == this.setRegistry.selector || s == this.setAggregator.selector
            || s == this.isAggregatorAuthorized.selector || s == this.validatorContext.selector
            || s == this.setInstallContext.selector || s == this.installContext.selector || s == this.execute.selector
            || s == this.executeFromExecutor.selector || s == this.validateUserOp.selector
            || s == this.executeUserOp.selector || s == this.isValidSignature.selector || s == 0x01ffc9a7
            || s == 0x150b7a02 || s == 0xf23a6e61 || s == 0xbc197c81 || s == 0x0023de29
            || s == bytes4(keccak256("state()")) || s == bytes4(keccak256("module()"))
            || s == bytes4(keccak256("initHash()")) || s == bytes4(keccak256("isPqMode()"))
            || s == bytes4(keccak256("pqRoot()"));
    }

    /// @dev The relay appends the authenticated caller after the ABI payload.
    /// The signature itself is validator[20] followed by that validator's signature.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (msg.sender != CHECKS || msg.data.length < 20) revert Unauthorized();
        // The signature may be unpadded, but must end before the authenticated sender suffix.
        if (signature.length < 20 || 36 + uint256(bytes32(msg.data[36:68])) + signature.length > msg.data.length - 20) {
            return 0xffffffff;
        }
        address validator = address(bytes20(signature[:20]));
        if (!GlauxState.admissible(validator, _modules(_frame().ns).records[1][validator].codeHash)) return 0xffffffff;
        address sender = address(bytes20(msg.data[msg.data.length - 20:]));
        try IValidator(validator).isValidSignatureWithSender(sender, hash, signature[20:]) returns (bytes4 result) {
            if (result == this.isValidSignature.selector) return result;
        } catch {}
        return 0xffffffff;
    }

    /// @dev Signature prefix: validator[20] || namespace[32] || generation[8].
    /// Generic validators occupy the high 160 nonce bits. Falcon uses the zero nonce key.
    /// A validator may return an aggregator registered through setAggregator; EntryPoint then accepts the
    /// operation only inside that aggregator's group of handleAggregatedOps.
    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash, uint256 missingAccountFunds)
        external
        guarded
        returns (uint256 validationData)
    {
        if (msg.sender != G.ENTRYPOINT || op.sender != address(this)) revert Unauthorized();
        Frame memory f = _frame();
        (bytes32 mode, bytes calldata data, bool wrapped) = GlauxExecution.unpack(op.callData);
        GlauxExecution.decode(mode, data, address(this));
        validationData = _validate(f, op, opHash, wrapped);
        if (missingAccountFunds != 0) {
            // EntryPoint checks the resulting deposit, including during gas estimation.
            (bool paid,) = payable(G.ENTRYPOINT).call{value: missingAccountFunds}("");
            (paid);
        }
        _intact(f);
    }

    function _validate(Frame memory f, PackedUserOperation calldata op, bytes32 opHash, bool wrapped)
        private
        returns (uint256 result)
    {
        bytes calldata sig = op.signature;
        if (sig.length < 60) return 1;
        Ticket memory t;
        t.validator = address(bytes20(sig[:20]));
        t.generation = uint64(bytes8(sig[52:60]));
        Record storage r = _modules(f.ns).records[1][t.validator];
        if (
            bytes32(sig[20:52]) != f.ns || t.generation != r.generation
                || !GlauxState.admissible(t.validator, r.codeHash)
        ) return 1;
        if (r.chargeable) {
            if (op.nonce >> 64 != 0 || sig.length < 92) return 1;
            t.sessionId = bytes32(sig[60:92]);
        } else if (address(uint160(op.nonce >> 96)) != t.validator) {
            return 1;
        }
        PackedUserOperation memory clean = op;
        clean.signature = sig[60:];
        result = IValidator(t.validator).validateUserOp(clean, opHash);
        _intact(f);
        // Low 160 bits: 0 authorizes, 1 rejects without a ticket, anything else names an aggregator. EntryPoint
        // executes an aggregated operation only after that aggregator validated its group, and only under it.
        t.aggregator = address(uint160(result));
        if (t.aggregator == address(1)) return result;
        if (t.aggregator != address(0) && !_aggregatorOk(f.ns, t.aggregator)) revert Unauthorized();
        if (r.chargeable) t.gasCost = IFalconSessionChargeable(t.validator).executionGasCost(t.sessionId, op);
        _issue(_ticketKey(f.ns, op, opHash, wrapped), t);
    }

    function _ticketKey(bytes32 ns, PackedUserOperation calldata op, bytes32 opHash, bool wrapped)
        private
        pure
        returns (bytes32)
    {
        if (!wrapped) return _nativeKey(ns, op.callData);
        return keccak256(
            abi.encode(
                "erc7579.glaux.wrapped-ticket.v1", ns, opHash, op.nonce, keccak256(op.signature), keccak256(op.callData)
            )
        );
    }

    function _nativeKey(bytes32 ns, bytes calldata callData) private pure returns (bytes32) {
        return keccak256(abi.encode("erc7579.glaux.native-ticket.v1", ns, keccak256(callData)));
    }

    function _tload(bytes32 slot) private view returns (uint256 value) {
        assembly ("memory-safe") { value := tload(slot) }
    }

    function _tstore(bytes32 slot, uint256 value) private {
        assembly ("memory-safe") { tstore(slot, value) }
    }

    function _issue(bytes32 key, Ticket memory t) private {
        uint256 count = _tload(key);
        uint256 identity = uint160(t.validator) | (uint256(t.generation) << 160);
        bytes32 slot = bytes32(uint256(key) + 1);
        bytes32 session = bytes32(uint256(key) + 2);
        bytes32 cost = bytes32(uint256(key) + 3);
        // Native execute does not carry an op hash. Identical pending calls may share
        // a counter only when their authority and execution debit are interchangeable.
        if (count == 0) {
            _tstore(slot, identity);
            _tstore(session, uint256(t.sessionId));
            _tstore(cost, t.gasCost);
            _tstore(bytes32(uint256(key) + 4), uint160(t.aggregator));
        } else if (
            _tload(slot) != identity || _tload(session) != uint256(t.sessionId) || _tload(cost) != t.gasCost
                || _tload(bytes32(uint256(key) + 4)) != uint160(t.aggregator)
        ) {
            revert InvalidTicket();
        }
        _tstore(key, count + 1);
    }

    /// @dev A ticket that names an aggregator stays valid only while that aggregator remains registered.
    function _ticketAggregatorOk(bytes32 ns, bytes32 key) private view returns (bool) {
        address aggregator = address(uint160(_tload(bytes32(uint256(key) + 4))));
        return aggregator == address(0) || _aggregatorOk(ns, aggregator);
    }

    function _consume(Frame memory f, bytes32 key, Execution[] memory calls) private {
        uint256 count = _tload(key);
        if (count == 0) revert InvalidTicket();
        _tstore(key, count - 1);
        uint256 identity = _tload(bytes32(uint256(key) + 1));
        address validator = address(uint160(identity));
        Record storage r = _installed(f.ns, 1, validator);
        if (r.generation != uint64(identity >> 160) || !_ticketAggregatorOk(f.ns, key)) revert InvalidTicket();
        if (r.chargeable) {
            uint256 value;
            for (uint256 i; i < calls.length; ++i) {
                value += calls[i].value;
            }
            bytes32 session = bytes32(_tload(bytes32(uint256(key) + 2)));
            IFalconSessionChargeable(validator).chargeExecution(session, value, _tload(bytes32(uint256(key) + 3)));
            _intact(f);
        }
    }

    function execute(bytes32 mode, bytes calldata data) external payable guarded {
        Frame memory f = _frame();
        Execution[] memory calls = GlauxExecution.decode(mode, data, address(this));
        if (msg.sender == G.ENTRYPOINT) _consume(f, _nativeKey(f.ns, msg.data), calls);
        else if (msg.sender != address(this)) revert Unauthorized();
        _run(f, IERC7579Account.execute.selector, mode, data, calls);
    }

    function executeUserOp(PackedUserOperation calldata op, bytes32 opHash) external guarded {
        if (msg.sender != G.ENTRYPOINT || op.sender != address(this)) revert Unauthorized();
        Frame memory f = _frame();
        (bytes32 mode, bytes calldata data, bool wrapped) = GlauxExecution.unpack(op.callData);
        if (!wrapped) revert InvalidTicket();
        Execution[] memory calls = GlauxExecution.decode(mode, data, address(this));
        _consume(f, _ticketKey(f.ns, op, opHash, true), calls);
        _run(f, IERC7579Account.execute.selector, mode, data, calls);
    }

    function executeFromExecutor(bytes32 mode, bytes calldata data) external payable guarded returns (bytes[] memory) {
        Frame memory f = _frame();
        _installed(f.ns, 2, msg.sender);
        return _run(
            f,
            IERC7579Account.executeFromExecutor.selector,
            mode,
            data,
            GlauxExecution.decode(mode, data, address(this))
        );
    }

    function _pre(Frame memory f, bytes memory payload) private returns (address hook, bytes memory context) {
        hook = _modules(f.ns).hook;
        if (hook != address(0)) {
            _installed(f.ns, 4, hook);
            context = IHook(hook).preCheck(msg.sender, msg.value, payload);
            _intact(f);
        }
    }

    function _post(Frame memory f, address hook, bytes memory context) private {
        if (hook != address(0)) {
            _installed(f.ns, 4, hook);
            IHook(hook).postCheck(context);
        }
        _intact(f);
    }

    function _run(Frame memory f, bytes4 entry, bytes32 mode, bytes calldata data, Execution[] memory calls)
        private
        returns (bytes[] memory results)
    {
        (address hook, bytes memory context) = _pre(f, abi.encodeWithSelector(entry, mode, data));
        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            (bool ok, bytes memory result) = item.target.call{value: item.value}(item.callData);
            if (!ok) {
                if (mode[1] == 0) _bubble(result);
                emit TryExecuteUnsuccessful(i, result);
            }
            _intact(f);
            results[i] = result;
        }
        _post(f, hook, context);
    }

    fallback(bytes calldata input) external payable returns (bytes memory result) {
        Frame memory f = _frame();
        Handler memory h = _modules(f.ns).handlers[msg.sig];
        _installed(f.ns, 3, h.module);
        bytes memory payload = abi.encodePacked(input, msg.sender);
        if (h.callType == 0xfe) {
            if (msg.value != 0) revert Unauthorized();
            (bool ok, bytes memory reply) = h.module.staticcall(payload);
            if (!ok) _bubble(reply);
            return reply;
        }
        return _callFallback(f, h.module, payload);
    }

    function _callFallback(Frame memory f, address handler, bytes memory payload)
        private
        guarded
        returns (bytes memory)
    {
        (address hook, bytes memory context) = _pre(f, msg.data);
        (bool ok, bytes memory result) = handler.call{value: msg.value}(payload);
        if (!ok) _bubble(result);
        _intact(f);
        _post(f, hook, context);
        return result;
    }

    function _bubble(bytes memory result) private pure {
        assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }
}
