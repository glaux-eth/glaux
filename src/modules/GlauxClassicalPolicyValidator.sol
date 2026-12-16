// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxDigest} from "../lib/GlauxDigest.sol";
import {GlauxVerify} from "../lib/GlauxVerify.sol";
import {GlauxExecution} from "./Glaux7579Adapter.sol";
import {IGlauxAccountState} from "./GlauxStarkDailyValidator.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {
    IHook,
    IValidator,
    IModule,
    IERC7579Account,
    IUserOpExecution,
    Execution
} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxNamespaceAware,
    IGlauxValidatorContext,
    IGlauxInstallContext
} from "../interfaces/IGlauxNamespaceAware.sol";

interface IPolicyAllowance {
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice 1-byte STOP contract used as a zero-state target for policy action UserOps.
contract ClassicalPolicySentinel {
    constructor() {
        bytes memory runtime = hex"00";
        assembly ("memory-safe") { return(add(runtime, 32), 1) }
    }
}

interface IClassicalPolicySentinel {
    function emergencyFreeze() external;
    function cancelLargeSpend(uint256 id) external;
    function proposeLargeSpend(uint256 id, bytes32 callsHash) external;
    function claimLargeSpend(uint256 id) external;
}

// Typed classical key (reuses GlauxConstants KIND_P256_RAW..KIND_SECP256K1_EIP712)
struct PolicyKey {
    uint8 kind; // 0 = unset (guardian only), 1..4 = Glaux classical key kind
    bytes material; // 64 B (P-256 x||y) or 20 B (secp256k1 address)
}

struct AssetRuleInput {
    address asset; // address(0) = native ETH
    address counterparty; // address(0) = aggregate row for asset
    uint192 dailyCap; // > 0
}

struct FeeWindow {
    uint48 windowStart; // validated via ERC-4337 validAfter (ZERO block.timestamp in validateUserOp)
    uint208 spentWei; // cumulative self-funded worst-case fee in active window
}

struct ValidatorInit {
    PolicyKey operatingKey; // required, kind in 1..4
    PolicyKey guardianKey; // optional (kind == 0) or distinct key material from operatingKey
    uint128 maxOpFeeWei; // > 0, per-op gas*maxFeePerGas ceiling
    uint208 opPeriodFeeCapWei; // >= maxOpFeeWei, 24h operating-key fee budget
    uint208 guardianPeriodFeeCapWei; // >= maxOpFeeWei, isolated 24h guardian fee budget
}

struct HookInit {
    uint48 delay; // [MIN_DELAY, MAX_DELAY]
    uint48 expiry; // [1, MAX_DELAY]
    AssetRuleInput[] rules; // 1..MAX_RULES, strictly sorted by (asset, counterparty), aggregate first
}

/// @notice Classical operating and emergency keys with an independently installed spending hook.
/// @dev Install both types in the same adapter namespace. The adapter strips its envelope before validation.
/// Raw keys sign the account's EIP-191 envelope, kind 4 uses the Glaux typed domain.
contract GlauxClassicalPolicyValidator is IValidator, IHook, IGlauxNamespaceAware {
    // Module type tags (mandatory 1-byte prefix in onInstall / onUninstall data)
    uint8 private constant TAG_VALIDATOR = 0x01;
    uint8 private constant TAG_HOOK = 0x04;

    // Signer roles in op.signature
    uint8 private constant ROLE_OPERATOR = 0x01;
    uint8 private constant ROLE_GUARDIAN = 0x02;

    // Limits & timings
    uint256 private constant SIG_VALIDATION_FAILED = 1;
    uint256 private constant WINDOW = 86_400; // 24h rolling window
    uint256 private constant MAX_WINDOW_SKEW = 3_600; // max validUntil - windowStart when rolling fee window
    uint256 private constant RING = 8; // rolling entries per asset/counterparty window
    uint256 private constant MAX_RULES = 32;
    uint256 private constant MAX_CALLS = 8;
    uint48 private constant MIN_DELAY = 1 hours;
    uint48 private constant MAX_DELAY = 30 days;
    uint64 private constant RESERVED_TIMESTAMP = type(uint64).max;

    // --- VALIDATOR STATE (typeId == 1 ONLY; never cleared by uninstall(0x04)) ---
    struct ValidatorState {
        bytes32 opKeyHash; // keccak256(opKind || opMaterial)
        bytes32 guardianKeyHash; // 0 if unset, else keccak256(gKind || gMaterial)
        uint64 generation; // monotonic across installs/reinstalls/rotations; survives uninstall
        uint8 opKind; // 1..4
        uint8 guardianKind; // 0 or 1..4
        bool installed;
        bool paused; // root-controlled pause
        uint128 maxOpFeeWei;
        uint208 opPeriodFeeCapWei;
        uint208 guardianPeriodFeeCapWei;
        FeeWindow opFee; // ISOLATED operating-key fee window (slot N)
        FeeWindow emergencyFee; // ISOLATED guardian fee window (slot N+1)
    }
    // ERC-7562 associated: final keccak preimage starts with `account`
    mapping(bytes32 ns => mapping(address account => ValidatorState)) private validatorStates;
    // Admin/uninstall pointer only — NEVER read in validateUserOp
    mapping(address account => bytes32 ns) public installedValidatorNs;

    // --- HOOK STATE (typeId == 4 ONLY; never cleared by uninstall(0x01)) ---
    struct HookState {
        uint64 hookGeneration; // monotonic; bumping invalidates all queued large spends
        uint48 delay;
        uint48 expiry;
        uint16 ruleCount;
        bool installed;
        bool frozen; // set by guardian/root emergencyFreeze; cleared ONLY by root unfreeze()
    }
    // ERC-7562 associated: final keccak preimage starts with `account`
    mapping(bytes32 ns => mapping(address account => HookState)) private hookStates;
    // Admin/uninstall pointer only — NEVER read in validateUserOp
    mapping(address account => bytes32 ns) public installedHookNs;

    // --- QUEUED LARGE SPENDS (read in validateUserOp for claimLargeSpend -> ERC-7562 associated!) ---
    struct QueuedSpend {
        bytes32 callsHash; // keccak256(abi.encode(calls[1:]))
        uint48 eta; // earliest execution timestamp
    }
    // queueKey = keccak256(abi.encode(ns, hookGeneration, id))
    mapping(bytes32 queueKey => mapping(address account => QueuedSpend)) private largeSpends;

    // --- ASSET RULES & ROLLING 24H WINDOWS (read/written ONLY in preCheck/admin, NEVER in validateUserOp) ---
    // ruleKey = keccak256(abi.encode(ns, hookGeneration, asset, counterparty))
    mapping(bytes32 ruleKey => mapping(address account => uint192 dailyCap)) private assetCaps;

    // windowKey = keccak256(abi.encode(ns, hookGeneration, asset, counterparty))
    // ring[0..7]: uint64(timestamp) << 192 | uint192(amount); reservation = 1 + aggIdx * RING + pairIdx (0 = none)
    struct WindowRing {
        uint256[8] entries;
        uint256 approvalReservation;
    }
    mapping(bytes32 windowKey => mapping(address account => WindowRing)) private windows;

    // Direct guardian calls only. A digest stays spent across unfreeze and spend ID reuse.
    mapping(bytes32 digest => bool used) private usedDefenses;

    address public immutable P256_SOFT;
    address public immutable SENTINEL;

    error InvalidModuleTypeTag();
    error Unauthorized();
    error InvalidInstallation();
    error InvalidConfig();
    error NotInstalled();
    error ForbiddenTarget(address target);
    error UnsupportedAction();
    error UnsupportedCall();
    error Frozen();
    error UnknownSpend();
    error NotExecutable();
    error NotAllowed();
    error ApprovalOutstanding();
    error WindowFull();
    error WindowCapExceeded();
    error StateChanged();

    event PolicyFrozen(address indexed account, bytes32 indexed ns);
    event LargeSpendProposed(
        address indexed account, bytes32 indexed ns, uint256 indexed id, bytes32 callsHash, uint48 eta
    );
    event LargeSpendCancelled(address indexed account, bytes32 indexed ns, uint256 indexed id);
    event LargeSpendExecuted(address indexed account, bytes32 indexed ns, uint256 indexed id);

    bytes4 private constant FREEZE = IClassicalPolicySentinel.emergencyFreeze.selector;
    bytes4 private constant CANCEL = IClassicalPolicySentinel.cancelLargeSpend.selector;
    bytes4 private constant PROPOSE = IClassicalPolicySentinel.proposeLargeSpend.selector;
    bytes4 private constant CLAIM = IClassicalPolicySentinel.claimLargeSpend.selector;
    bytes32 private constant OP_TYPEHASH = keccak256(
        "ClassicalPolicyOp(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,uint8 role,bytes32 userOpHash,uint48 validAfter,uint48 validUntil)"
    );
    bytes32 private constant DEFENSE_TYPEHASH = keccak256(
        "ClassicalPolicyDefense(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,bytes4 action,uint256 id,uint40 validUntil)"
    );

    constructor(address p256Soft) {
        if (p256Soft.codehash != G.P256_SOFT_HASH) _fail(uint32(InvalidConfig.selector));
        P256_SOFT = p256Soft;
        SENTINEL = address(new ClassicalPolicySentinel());
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 typeId) public pure returns (bool) {
        return typeId == TAG_VALIDATOR || typeId == TAG_HOOK;
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    function onInstall(bytes calldata data) external payable {
        if (data.length == 0 || !isModuleType(uint8(data[0]))) _fail(uint32(InvalidModuleTypeTag.selector));
        uint256 st = _accountState(msg.sender);
        (address adapter,, bytes32 pin) = IGlauxAccountState(msg.sender).module();
        if (!GlauxState.admissible(adapter, pin)) _fail(uint32(InvalidInstallation.selector));
        (bytes32 ns, uint64 gen) = IGlauxInstallContext(adapter).installContext(msg.sender, address(this));
        uint8 tag = uint8(data[0]);
        if (gen == 0 || (st & G.LOCK == 0 && !_installed(msg.sender, tag))) {
            _fail(uint32(InvalidInstallation.selector));
        }
        if (tag == TAG_VALIDATOR) {
            ValidatorInit memory init = abi.decode(data[1:], (ValidatorInit));
            ValidatorState storage vs = validatorStates[ns][msg.sender];
            ++vs.generation;
            vs.opKind = init.operatingKey.kind;
            vs.opKeyHash = _key(init.operatingKey, 0, 0, false);
            vs.guardianKind = init.guardianKey.kind;
            vs.guardianKeyHash = _key(init.guardianKey, vs.opKind, vs.opKeyHash, true);
            _caps(vs, init.maxOpFeeWei, init.opPeriodFeeCapWei, init.guardianPeriodFeeCapWei);
            vs.installed = true;
            vs.paused = false;
            vs.opFee = FeeWindow(uint48(block.timestamp), 0);
            vs.emergencyFee = FeeWindow(uint48(block.timestamp), 0);
            installedValidatorNs[msg.sender] = ns;
        } else {
            HookInit memory init = abi.decode(data[1:], (HookInit));
            HookState storage hs = hookStates[ns][msg.sender];
            ++hs.hookGeneration;
            _delay(hs, init.delay, init.expiry);
            hs.installed = true;
            hs.frozen = false;
            hs.ruleCount = 0;
            installedHookNs[msg.sender] = ns;
            if (init.rules.length == 0 || init.rules.length > MAX_RULES) _fail(uint32(InvalidConfig.selector));
            for (uint256 i; i < init.rules.length; ++i) {
                AssetRuleInput memory r = init.rules[i];
                if (i != 0) {
                    AssetRuleInput memory prev = init.rules[i - 1];
                    if (r.asset < prev.asset || (r.asset == prev.asset && r.counterparty <= prev.counterparty)) {
                        _fail(uint32(InvalidConfig.selector));
                    }
                }
                _setRule(ns, hs, r.asset, r.counterparty, r.dailyCap);
            }
        }
    }

    function onUninstall(bytes calldata data) external payable {
        if (data.length != 1 || !isModuleType(uint8(data[0]))) _fail(uint32(InvalidModuleTypeTag.selector));
        if (uint8(data[0]) == TAG_VALIDATOR) {
            bytes32 ns = installedValidatorNs[msg.sender];
            uint64 gen = validatorStates[ns][msg.sender].generation + 1;
            delete validatorStates[ns][msg.sender];
            validatorStates[ns][msg.sender].generation = gen;
            delete installedValidatorNs[msg.sender];
        } else {
            bytes32 ns = installedHookNs[msg.sender];
            uint64 gen = hookStates[ns][msg.sender].hookGeneration + 1;
            delete hookStates[ns][msg.sender];
            hookStates[ns][msg.sender].hookGeneration = gen;
            delete installedHookNs[msg.sender];
        }
    }

    function _accountState(address account) private view returns (uint256 st) {
        (bool ok, bytes memory result) = account.staticcall(abi.encodeCall(IGlauxAccountState.state, ()));
        if (!ok || result.length != 32) _fail(uint32(Unauthorized.selector));
        st = uint256(bytes32(result));
        if (st & (G.ANCHORED | G.UPGRADED) != G.ANCHORED) _fail(uint32(Unauthorized.selector));
    }

    function _requireRootLock() private view {
        if (_accountState(msg.sender) & G.LOCK == 0) _fail(uint32(Unauthorized.selector));
    }

    function _validator() private view returns (ValidatorState storage vs) {
        _requireRootLock();
        vs = validatorStates[installedValidatorNs[msg.sender]][msg.sender];
        if (!vs.installed) _fail(uint32(NotInstalled.selector));
    }

    function _hook() private view returns (bytes32 ns, HookState storage hs) {
        _requireRootLock();
        ns = installedHookNs[msg.sender];
        hs = hookStates[ns][msg.sender];
        if (!hs.installed) _fail(uint32(NotInstalled.selector));
    }

    // Re-hash with the other role's kind to catch identical material across signature schemes.
    function _key(PolicyKey memory k, uint8 otherKind, bytes32 otherHash, bool optional)
        private
        pure
        returns (bytes32)
    {
        if (optional && k.kind == 0 && k.material.length == 0) return 0;
        if (
            k.kind == 0 || k.kind > G.KIND_SECP256K1_EIP712
                || (k.kind <= G.KIND_P256_WEBAUTHN
                        ? k.material.length != 64
                        : k.material.length != 20 || bytes20(k.material) == 0)
                || keccak256(abi.encodePacked(otherKind, k.material)) == otherHash
        ) _fail(uint32(InvalidConfig.selector));
        return keccak256(abi.encodePacked(k.kind, k.material));
    }

    function setOperatingKey(PolicyKey calldata newKey) external {
        ValidatorState storage vs = _validator();
        vs.opKeyHash = _key(newKey, vs.guardianKind, vs.guardianKeyHash, false);
        vs.opKind = newKey.kind;
        ++vs.generation;
    }

    function setGuardianKey(PolicyKey calldata newKey) external {
        ValidatorState storage vs = _validator();
        vs.guardianKeyHash = _key(newKey, vs.opKind, vs.opKeyHash, true);
        vs.guardianKind = newKey.kind;
        ++vs.generation;
    }

    function _caps(ValidatorState storage vs, uint128 maximum, uint208 operating, uint208 emergency) private {
        if (maximum == 0 || operating < maximum || emergency < maximum) _fail(uint32(InvalidConfig.selector));
        vs.maxOpFeeWei = maximum;
        vs.opPeriodFeeCapWei = operating;
        vs.guardianPeriodFeeCapWei = emergency;
    }

    function setFeeCaps(uint128 maxOpFeeWei, uint208 opPeriodCap, uint208 guardianPeriodCap) external {
        _caps(_validator(), maxOpFeeWei, opPeriodCap, guardianPeriodCap);
    }

    function setPaused(bool paused) external {
        _validator().paused = paused;
    }

    function _rule(bytes32 ns, uint64 gen, address asset, address who) private pure returns (bytes32) {
        return keccak256(abi.encode(ns, gen, asset, who));
    }

    function _setRule(bytes32 ns, HookState storage hs, address asset, address who, uint192 cap) private {
        if (
            cap == 0 || (asset != address(0) && asset.code.length == 0)
                || (who != address(0) && assetCaps[_rule(ns, hs.hookGeneration, asset, address(0))][msg.sender] == 0)
        ) _fail(uint32(InvalidConfig.selector));
        bytes32 key = _rule(ns, hs.hookGeneration, asset, who);
        if (assetCaps[key][msg.sender] == 0 && ++hs.ruleCount > MAX_RULES) _fail(uint32(InvalidConfig.selector));
        assetCaps[key][msg.sender] = cap;
    }

    function setAssetRule(address asset, address counterparty, uint192 dailyCap) external {
        (bytes32 ns, HookState storage hs) = _hook();
        _setRule(ns, hs, asset, counterparty, dailyCap);
    }

    function removeAssetRule(address asset, address counterparty) external {
        (bytes32 ns, HookState storage hs) = _hook();
        bytes32 key = _rule(ns, hs.hookGeneration, asset, counterparty);
        if (assetCaps[key][msg.sender] == 0) _fail(uint32(NotAllowed.selector));
        delete assetCaps[key][msg.sender];
        --hs.ruleCount;
    }

    function _delay(HookState storage hs, uint48 delay, uint48 expiry) private {
        if (delay < MIN_DELAY || delay > MAX_DELAY || expiry == 0 || expiry > MAX_DELAY) {
            _fail(uint32(InvalidConfig.selector));
        }
        hs.delay = delay;
        hs.expiry = expiry;
    }

    function setDelayConfig(uint48 delay, uint48 expiry) external {
        (, HookState storage hs) = _hook();
        _delay(hs, delay, expiry);
    }

    function unfreeze() external {
        (, HookState storage hs) = _hook();
        hs.frozen = false;
    }

    function rootEmergencyFreeze() external {
        (bytes32 ns, HookState storage hs) = _hook();
        _freeze(msg.sender, ns, hs);
    }

    function rootCancelLargeSpend(uint256 id) external {
        (bytes32 ns, HookState storage hs) = _hook();
        _cancel(msg.sender, ns, hs, id);
    }

    function _queue(bytes32 ns, HookState storage hs, uint256 id) private view returns (bytes32) {
        return keccak256(abi.encode(ns, hs.hookGeneration, id));
    }

    function _freeze(address account, bytes32 ns, HookState storage hs) private {
        if (hs.frozen) _fail(uint32(Frozen.selector));
        hs.frozen = true;
        emit PolicyFrozen(account, ns);
    }

    function _cancel(address account, bytes32 ns, HookState storage hs, uint256 id) private {
        bytes32 key = _queue(ns, hs, id);
        if (largeSpends[key][account].callsHash == 0) _fail(uint32(UnknownSpend.selector));
        delete largeSpends[key][account];
        emit LargeSpendCancelled(account, ns, id);
    }

    function guardianEmergencyFreezeDirect(
        address account,
        bytes32 ns,
        uint40 validUntil,
        bytes calldata keyMaterial,
        bytes calldata sig
    ) external {
        _defend(account, ns, FREEZE, 0, validUntil, keyMaterial, sig);
    }

    function guardianCancelLargeSpendDirect(
        address account,
        bytes32 ns,
        uint256 id,
        uint40 validUntil,
        bytes calldata keyMaterial,
        bytes calldata sig
    ) external {
        _defend(account, ns, CANCEL, id, validUntil, keyMaterial, sig);
    }

    function _defend(
        address account,
        bytes32 ns,
        bytes4 action,
        uint256 id,
        uint40 validUntil,
        bytes calldata material,
        bytes calldata sig
    ) private {
        {
            _accountState(account);
            (bool live, bytes32 currentNs) = _liveContext(account);
            if (!live || currentNs != ns) _fail(uint32(Unauthorized.selector));
        }
        ValidatorState storage vs = validatorStates[ns][account];
        HookState storage hs = hookStates[ns][account];
        if (
            !vs.installed || !hs.installed || block.timestamp > validUntil || vs.guardianKeyHash == 0
                || keccak256(abi.encodePacked(vs.guardianKind, material)) != vs.guardianKeyHash
        ) _fail(uint32(Unauthorized.selector));
        bytes32 hash = keccak256(
            abi.encode(
                DEFENSE_TYPEHASH, address(this), block.chainid, account, ns, vs.generation, action, id, validUntil
            )
        );
        if (usedDefenses[hash] || !_verify(account, vs.guardianKind, material, sig, hash)) {
            _fail(uint32(Unauthorized.selector));
        }
        usedDefenses[hash] = true;
        if (action == FREEZE) _freeze(account, ns, hs);
        else _cancel(account, ns, hs, id);
    }

    /// @dev GlauxCodec.curveSig wire format. Bounds checks return false on truncated input.
    function _verify(address account, uint8 kind, bytes calldata material, bytes calldata sig, bytes32 hash)
        private
        view
        returns (bool)
    {
        // The split is at most 256 and the explicit length checks bound every slice.
        unchecked {
            if (sig.length < 64) return false;
            uint256 split;
            uint256 offset = sig.length - 64;
            if (kind == G.KIND_P256_WEBAUTHN) {
                split = 1 + uint256(uint8(sig[0]));
                if (split + 2 > offset || split + 2 + uint16(bytes2(sig[split:])) != offset) return false;
            } else if (offset != 0) {
                return false;
            }
            if (kind != G.KIND_SECP256K1_EIP712) hash = GlauxDigest.wrapFor(account, hash);
            Proof memory proof = Proof(account, kind, hash, bytes32(sig[offset:]), bytes32(sig[offset + 32:]));
            if (split == 0) return _verifyProof(material, sig[:0], sig[:0], proof);
            return _verifyProof(material, sig[1:split], sig[split + 2:offset], proof);
        }
    }

    struct Proof {
        address account;
        uint8 kind;
        bytes32 hash;
        bytes32 r;
        bytes32 s;
    }

    function _verifyProof(bytes calldata material, bytes calldata ad, bytes calldata fields, Proof memory p)
        private
        view
        returns (bool)
    {
        return GlauxVerify.verifyFor(p.account, p.kind, material, ad, fields, p.r, p.s, p.hash, P256_SOFT);
    }

    // Validation only accesses account-associated records. EntryPoint enforces the returned interval.
    struct Request {
        bytes32 ns;
        uint8 role;
        uint48 validAfter;
        uint48 validUntil;
        uint48 afterTime;
        uint48 untilTime;
        uint8 kind;
        uint256 keyEnd;
        uint256 feeWord;
    }

    function _installed(address account, uint256 tag) private view returns (bool) {
        (bool ok, bytes memory ret) =
            account.staticcall(abi.encodeCall(IERC7579Account.isModuleInstalled, (tag, address(this), "")));
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    function _liveContext(address account) private view returns (bool, bytes32) {
        (bool ok, bytes memory ret) =
            account.staticcall(abi.encodeCall(IGlauxValidatorContext.validatorContext, (address(this))));
        if (!ok || ret.length != 64) return (false, 0);
        uint256 generation;
        assembly ("memory-safe") { generation := mload(add(ret, 64)) }
        return (generation != 0 && generation <= type(uint64).max && _installed(account, TAG_HOOK), bytes32(ret));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash) external returns (uint256) {
        if (op.sender != msg.sender) return SIG_VALIDATION_FAILED;
        Request memory req;
        bool live;
        (live, req.ns) = _liveContext(msg.sender);
        if (!live) return SIG_VALIDATION_FAILED;
        ValidatorState storage vs = validatorStates[req.ns][msg.sender];
        HookState storage hs = hookStates[req.ns][msg.sender];
        bytes calldata sig = op.signature;
        if (!vs.installed || !hs.installed || vs.paused || sig.length < 13) return SIG_VALIDATION_FAILED;
        req.role = uint8(sig[0]);
        req.afterTime = req.validAfter = uint48(bytes6(sig[1:7]));
        req.untilTime = req.validUntil = uint48(bytes6(sig[7:13]));
        if (
            req.validUntil == 0 || req.validAfter > req.validUntil
                || (req.role != ROLE_OPERATOR && req.role != ROLE_GUARDIAN)
        ) return SIG_VALIDATION_FAILED;
        if (!_matchKey(req, vs, sig) || !_admit(req, hs, op.callData) || !_quoteFee(req, vs, op)) {
            return SIG_VALIDATION_FAILED;
        }
        bytes32 hash = _opHash(req, vs.generation, userOpHash);
        if (!_verify(msg.sender, req.kind, sig[13:req.keyEnd], sig[req.keyEnd:], hash)) return SIG_VALIDATION_FAILED;
        // Only a valid signature can commit the quoted debit, even for direct validation calls.
        uint256 word = req.feeWord;
        if (word != 0) {
            FeeWindow storage fw = req.role == ROLE_GUARDIAN ? vs.emergencyFee : vs.opFee;
            assembly ("memory-safe") { sstore(fw.slot, word) }
        }
        return uint256(req.afterTime) << 208 | uint256(req.untilTime) << 160;
    }

    function _matchKey(Request memory req, ValidatorState storage vs, bytes calldata sig) private view returns (bool) {
        bool emergency = req.role == ROLE_GUARDIAN;
        uint8 kind = emergency ? vs.guardianKind : vs.opKind;
        bytes32 expected = emergency ? vs.guardianKeyHash : vs.opKeyHash;
        uint256 end = kind <= G.KIND_P256_WEBAUTHN ? 77 : 33;
        if (expected == 0 || sig.length < end || keccak256(abi.encodePacked(kind, sig[13:end])) != expected) {
            return false;
        }
        req.kind = kind;
        req.keyEnd = end;
        return true;
    }

    function _opHash(Request memory req, uint64 generation, bytes32 userOpHash) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                OP_TYPEHASH,
                address(this),
                block.chainid,
                msg.sender,
                req.ns,
                generation,
                req.role,
                userOpHash,
                req.validAfter,
                req.validUntil
            )
        );
    }

    function _quoteFee(Request memory req, ValidatorState storage vs, PackedUserOperation calldata op)
        private
        view
        returns (bool)
    {
        // Each gas limb is 128 bits. The division bounds the product before multiplication.
        unchecked {
            uint256 cost;
            {
                uint256 price = uint128(uint256(op.gasFees));
                bytes calldata sponsor = op.paymasterAndData;
                if (sponsor.length != 0 && (sponsor.length < 52 || bytes20(sponsor) == 0)) return false;
                if (price == 0) return true;
                uint256 budget = vs.maxOpFeeWei / price;
                uint256 limits = uint256(op.accountGasLimits);
                uint256 gas = (limits >> 128) + uint128(limits);
                if (gas > budget || op.preVerificationGas > budget - gas) return false;
                cost = (gas + op.preVerificationGas) * price;
                if (sponsor.length != 0 || cost == 0) return true;
            }
            bool emergency = req.role == ROLE_GUARDIAN;
            FeeWindow storage fw = emergency ? vs.emergencyFee : vs.opFee;
            uint256 cap = emergency ? vs.guardianPeriodFeeCapWei : vs.opPeriodFeeCapWei;
            uint256 start = fw.windowStart;
            uint256 spent = fw.spentWei;
            if (req.validAfter >= start + WINDOW) {
                if (req.validUntil - req.validAfter > MAX_WINDOW_SKEW) return false;
                start = req.validAfter;
                spent = 0;
            }
            if (spent + cost > cap) return false;
            // FeeWindow is one slot, low 48 bits start, high 208 bits cumulative cost.
            req.feeWord = start | ((spent + cost) << 48);
            return true;
        }
    }

    // GlauxExecution reverts on malformed input. Check every dynamic offset, length, padding byte and
    // forbidden callback before invoking it, including when called directly outside the adapter.
    function _word(bytes calldata data, uint256 offset) private pure returns (uint256 value) {
        assembly ("memory-safe") { value := calldataload(add(data.offset, offset)) }
    }

    function _padded(bytes calldata data, uint256 n) private pure returns (bool) {
        return n <= data.length && data.length == ((n + 31) & ~uint256(31)) && bytes32(data[n:]) == 0;
    }

    function _legOk(address target, bytes calldata payload, bool hook) private view returns (bool) {
        if (target == msg.sender) {
            if (hook) revert ForbiddenTarget(target);
            return false;
        }
        bytes4 sel = bytes4(payload);
        return payload.length < 4
            || (sel != IModule.onInstall.selector
                && sel != IModule.onUninstall.selector
                && sel != IGlauxInstallContext.setInstallContext.selector);
    }

    function _canonical(bytes calldata payload, bool hook) private view returns (bool) {
        // At most eight heads, and each dynamic length is bounded by the remaining calldata.
        unchecked {
            if (bytes4(payload) == IUserOpExecution.executeUserOp.selector) payload = payload[4:];
            if (payload.length < 100 || bytes4(payload) != IERC7579Account.execute.selector || _word(payload, 36) != 64)
            {
                return false;
            }
            uint256 n = _word(payload, 68);
            if (!_padded(payload[100:], n)) return false;
            bytes calldata data = payload[100:100 + n];
            uint256 mode = _word(payload, 4);
            if (mode == 0) return n >= 52 && _legOk(address(bytes20(data)), data[52:], hook);
            if (mode != 1 << 248 || n < 64 || _word(data, 0) != 32) return false;
            uint256 count = _word(data, 32);
            if (count == 0 || count > MAX_CALLS) return false;
            uint256 at = 64 + count * 32;
            for (uint256 i; i < count; ++i) {
                if (at + 128 > n || _word(data, 64 + i * 32) != at - 64 || _word(data, at + 64) != 96) return false;
                uint256 target = _word(data, at);
                uint256 size = _word(data, at + 96);
                at += 128;
                if (target > type(uint160).max || size > n - at) return false;
                uint256 next = at + ((size + 31) & ~uint256(31));
                if (
                    next > n || !_padded(data[at:next], size)
                        || !_legOk(address(uint160(target)), data[at:at + size], hook)
                ) {
                    return false;
                }
                at = next;
            }
            return at == n;
        }
    }

    function _decode(bytes calldata payload) private view returns (Execution[] memory) {
        (bytes32 mode, bytes calldata data,) = GlauxExecution.unpack(payload);
        return GlauxExecution.decode(mode, data, msg.sender);
    }

    function _action(bytes memory data) private pure returns (bytes4 sel, uint256 id, bytes32 hash) {
        sel = bytes4(data);
        if (sel == FREEZE && data.length == 4) return (sel, 0, 0);
        if ((sel == CLAIM || sel == CANCEL) && data.length == 36) {
            assembly ("memory-safe") { id := mload(add(data, 36)) }
            return (sel, id, 0);
        }
        if (sel == PROPOSE && data.length == 68) {
            assembly ("memory-safe") {
                id := mload(add(data, 36))
                hash := mload(add(data, 68))
            }
            return (sel, id, hash);
        }
        return (0, 0, 0);
    }

    function _tailHash(Execution[] memory calls) private pure returns (bytes32) {
        // Only called for batches with at least two elements.
        unchecked {
            Execution[] memory legs = new Execution[](calls.length - 1);
            for (uint256 i = 1; i < calls.length; ++i) {
                legs[i - 1] = calls[i];
            }
            return keccak256(abi.encode(legs));
        }
    }

    function _admit(Request memory req, HookState storage hs, bytes calldata payload) private view returns (bool) {
        // Widen eta to uint256 before adding expiry.
        unchecked {
            if (!_canonical(payload, false)) return false;
            Execution[] memory calls = _decode(payload);
            Execution memory first = calls[0];
            (bytes4 sel, uint256 id,) = _action(first.callData);
            if (req.role == ROLE_GUARDIAN) {
                if (calls.length != 1 || first.target != SENTINEL || first.value != 0) return false;
                if (sel == FREEZE) return !hs.frozen;
                return sel == CANCEL && largeSpends[_queue(req.ns, hs, id)][msg.sender].callsHash != 0;
            }
            if (hs.frozen) return false;
            if (first.target == SENTINEL) {
                if (first.value != 0) return false;
                if (sel != CLAIM) return calls.length == 1 && sel != 0;
                QueuedSpend storage q = largeSpends[_queue(req.ns, hs, id)][msg.sender];
                if (calls.length < 2 || q.callsHash == 0 || q.callsHash != _tailHash(calls)) return false;
                if (q.eta > req.afterTime) req.afterTime = q.eta;
                uint256 expiry = uint256(q.eta) + hs.expiry;
                if (expiry < req.untilTime) req.untilTime = uint48(expiry);
                return req.afterTime <= req.untilTime;
            }
            for (uint256 i; i < calls.length; ++i) {
                if (calls[i].target == address(this) || calls[i].target == SENTINEL) return false;
            }
            return true;
        }
    }

    function preCheck(address sender, uint256 value, bytes calldata data) external returns (bytes memory) {
        bytes32 ns = installedHookNs[msg.sender];
        HookState storage hs = hookStates[ns][msg.sender];
        if (!hs.installed) _fail(uint32(NotInstalled.selector));
        if (sender == msg.sender) {
            _requireRootLock();
            return "";
        }
        if (sender != G.ENTRYPOINT || validatorStates[ns][msg.sender].paused || value != 0) {
            _fail(uint32(Unauthorized.selector));
        }
        if (!_canonical(data, true)) _fail(uint32(UnsupportedCall.selector));
        Execution[] memory calls = _decode(data);
        (address adapter,,) = IGlauxAccountState(msg.sender).module();
        for (uint256 i; i < calls.length; ++i) {
            _screen(calls[i], adapter);
        }
        if (calls[0].target == SENTINEL) {
            _dispatch(ns, hs, calls);
        } else {
            if (hs.frozen) _fail(uint32(Frozen.selector));
            for (uint256 i; i < calls.length; ++i) {
                _leg(ns, hs.hookGeneration, calls[i], false);
            }
        }
        return abi.encode(_snapshot(ns));
    }

    function _snapshot(bytes32 ns) private view returns (bytes32) {
        HookState storage hs = hookStates[ns][msg.sender];
        ValidatorState storage vs = validatorStates[ns][msg.sender];
        // The layout above packs HookState into one word and ValidatorState into seven.
        bytes32 snapshot;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, ns)
            mstore(add(ptr, 32), sload(hs.slot))
            for { let i := 0 } lt(i, 7) { i := add(i, 1) } {
                mstore(add(add(ptr, 64), mul(i, 32)), sload(add(vs.slot, i)))
            }
            snapshot := keccak256(ptr, 288)
        }
        return snapshot;
    }

    function postCheck(bytes calldata hookData) external view {
        bytes32 ns = installedHookNs[msg.sender];
        if (!hookStates[ns][msg.sender].installed) _fail(uint32(NotInstalled.selector));
        if (hookData.length == 0) _requireRootLock();
        else if (hookData.length != 32 || bytes32(hookData) != _snapshot(ns)) _fail(uint32(StateChanged.selector));
    }

    function _screen(Execution memory item, address adapter) private view {
        address target = item.target;
        if (
            target == address(this) || target == msg.sender || target == adapter || _module(1, target, "")
                || _module(2, target, "") || _module(4, target, "")
                || (item.callData.length >= 4 && _module(3, target, abi.encodePacked(bytes4(item.callData))))
        ) revert ForbiddenTarget(target);
    }

    function _module(uint256 tag, address target, bytes memory context) private view returns (bool) {
        return IERC7579Account(msg.sender).isModuleInstalled(tag, target, context);
    }

    function _dispatch(bytes32 ns, HookState storage hs, Execution[] memory calls) private {
        // The configured delay and expiry are each at most 30 days. Check the timestamp before adding.
        unchecked {
            (bytes4 sel, uint256 id, bytes32 hash) = _action(calls[0].callData);
            if (calls[0].value != 0 || sel == 0 || (sel == CLAIM ? calls.length < 2 : calls.length != 1)) {
                _fail(uint32(UnsupportedAction.selector));
            }
            if (sel == FREEZE) {
                _freeze(msg.sender, ns, hs);
            } else if (sel == CANCEL) {
                _cancel(msg.sender, ns, hs, id);
            } else {
                if (hs.frozen) _fail(uint32(Frozen.selector));
                bytes32 key = _queue(ns, hs, id);
                QueuedSpend storage q = largeSpends[key][msg.sender];
                if (sel == PROPOSE) {
                    if (hash == 0 || q.callsHash != 0) _fail(uint32(UnsupportedAction.selector));
                    if (block.timestamp > type(uint48).max - hs.delay - hs.expiry) _fail(uint32(G.Overflow.selector));
                    q.callsHash = hash;
                    q.eta = uint48(block.timestamp + hs.delay);
                    emit LargeSpendProposed(msg.sender, ns, id, hash, q.eta);
                } else {
                    if (q.callsHash != _tailHash(calls)) _fail(uint32(UnknownSpend.selector));
                    if (block.timestamp < q.eta || block.timestamp > uint256(q.eta) + hs.expiry) {
                        _fail(uint32(NotExecutable.selector));
                    }
                    delete largeSpends[key][msg.sender];
                    for (uint256 i = 1; i < calls.length; ++i) {
                        _leg(ns, hs.hookGeneration, calls[i], true);
                    }
                    emit LargeSpendExecuted(msg.sender, ns, id);
                }
            }
        }
    }

    struct Leg {
        address asset;
        address counterparty;
        uint256 amount;
        bool approval;
    }

    function _classify(Execution memory item) private view returns (Leg memory leg) {
        if (item.target == SENTINEL) _fail(uint32(UnsupportedCall.selector));
        bytes memory data = item.callData;
        if (data.length == 0) {
            leg.counterparty = item.target;
            leg.amount = item.value;
        } else {
            if (data.length != 68 || item.value != 0 || item.target.code.length == 0) {
                _fail(uint32(UnsupportedCall.selector));
            }
            uint256 who;
            uint256 amount;
            assembly ("memory-safe") {
                who := mload(add(data, 36))
                amount := mload(add(data, 68))
            }
            bytes4 sel = bytes4(data);
            if ((sel != 0xa9059cbb && sel != 0x095ea7b3) || who >> 160 != 0) _fail(uint32(UnsupportedCall.selector));
            leg = Leg(item.target, address(uint160(who)), amount, sel == 0x095ea7b3);
        }
        if (leg.counterparty == address(0)) _fail(uint32(UnsupportedCall.selector));
    }

    function _leg(bytes32 ns, uint64 gen, Execution memory item, bool large) private {
        // Reservation indices are in [0, 7] and the encoded location is in [1, 64].
        unchecked {
            Leg memory leg = _classify(item);
            bytes32 aggregate = _rule(ns, gen, leg.asset, address(0));
            bytes32 pair = _rule(ns, gen, leg.asset, leg.counterparty);
            if (assetCaps[aggregate][msg.sender] == 0 || assetCaps[pair][msg.sender] == 0) {
                _fail(uint32(NotAllowed.selector));
            }
            if (large) {
                if (leg.approval) _fail(uint32(UnsupportedCall.selector));
                return;
            }
            WindowRing storage local = windows[pair][msg.sender];
            if (leg.approval) {
                uint256 location = local.approvalReservation;
                if (leg.amount == 0) {
                    if (location != 0) {
                        // Start a full day's charge in both reserved slots at revocation, even in a full ring.
                        uint256 index = (location - 1) % RING;
                        uint256 entry = block.timestamp << 192 | uint192(local.entries[index]);
                        local.entries[index] = entry;
                        windows[aggregate][msg.sender].entries[(location - 1) / RING] = entry;
                        local.approvalReservation = 0;
                    }
                    return;
                }
                if (location != 0 || IPolicyAllowance(leg.asset).allowance(msg.sender, leg.counterparty) != 0) {
                    _fail(uint32(ApprovalOutstanding.selector));
                }
            }
            uint256 a = _debit(aggregate, leg);
            uint256 b = _debit(pair, leg);
            if (leg.approval) local.approvalReservation = 1 + a * RING + b;
        }
    }

    function _debit(bytes32 key, Leg memory leg) private returns (uint256 free) {
        // Eight uint192 charges fit in uint256. Check the cap before subtracting.
        unchecked {
            WindowRing storage ring = windows[key][msg.sender];
            free = RING;
            uint256 used;
            for (uint256 i; i < RING; ++i) {
                uint256 entry = ring.entries[i];
                uint256 stamp = entry >> 192;
                if (entry != 0 && (stamp == RESERVED_TIMESTAMP || stamp + WINDOW > block.timestamp)) {
                    used += uint192(entry);
                } else {
                    free = i;
                }
            }
            uint256 cap = assetCaps[key][msg.sender];
            if (used > cap || leg.amount > cap - used) _fail(uint32(WindowCapExceeded.selector));
            if (free == RING) _fail(uint32(WindowFull.selector));
            uint256 timestamp = leg.approval ? RESERVED_TIMESTAMP : block.timestamp;
            ring.entries[free] = timestamp << 192 | leg.amount;
        }
    }

    // Encode the four-byte revert once across all paths to keep the runtime below EIP-170.
    function _fail(uint32 selector) private pure {
        assembly ("memory-safe") {
            mstore(0, selector)
            revert(28, 4)
        }
    }
}
