// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxDigest} from "../lib/GlauxDigest.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxVerify} from "../lib/GlauxVerify.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";

/// @notice One call of a policy operation.
struct ClassicalCall {
    address target;
    uint256 value;
    bytes data;
}

/// @notice A policy key. `kind` follows the curve kinds of the core: 1 is a raw P-256 key (x, y), 2 is a WebAuthn
/// P-256 key (x, y), 3 is a secp256k1 address held in the low 160 bits of `x` with `y` zero. The all-zero key
/// means no key and is accepted for the guardian only.
struct ClassicalKey {
    uint8 kind;
    bytes32 x;
    bytes32 y;
}

/// @notice The deployment parameters of a policy module.
struct ClassicalPolicyConfig {
    address p256Verifier;
    uint256 maxFeeWei;
    uint256 maxPeriodFeeWei;
    uint256 delay;
    uint256 expiry;
}

/// @notice The signed struct of a policy operation.
struct ClassicalPolicyOperation {
    address account;
    uint256 chainId;
    address module;
    uint32 moduleEpoch;
    uint256 authorityGeneration;
    uint256 nonce;
    bytes32 callDataHash;
    bytes32 gasHash;
    uint48 validAfter;
    uint48 validUntil;
    bytes32 paymasterHash;
}

/// @notice The actions of a policy operation: the payload after the `executeUserOp` selector in the call data.
interface IGlauxClassicalPolicyActions {
    function spend(ClassicalCall[] calldata calls) external;
    function proposeLargeSpend(ClassicalCall[] calldata calls) external;
    function executeLargeSpend(uint256 id, ClassicalCall[] calldata calls) external;
    function cancelLargeSpend(uint256 id) external;
    function emergencyFreeze() external;
}

interface IClassicalPolicyToken {
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice Opt-in anti-theft policy for a personal self-custody account in classical mode, before MIGRA.
/// @dev Runs by DELEGATECALL from the frozen account's module route, installed by OP_SET_MODULE. The EntryPoint
/// v0.7 reaches it through `validateUserOp` and `executeUserOp`. The classical core, two of its three or four
/// keys, stays sovereign: a core spend that calls the account itself installs the keys, edits the rule table,
/// freezes, lifts a freeze and cancels, and the core's own spends never reach this module.
///
/// Keys. The operating key signs every action. The optional guardian key signs only `emergencyFreeze` and
/// `cancelLargeSpend`. A key is a secp256k1 address, a raw P-256 key or a WebAuthn P-256 key. Deployment selects
/// the P-256 precompile when available or the pinned software verifier. Each key signs the EIP-712 digest of
/// `ClassicalPolicyOperation`, which binds the chain, the account, this module, the module epoch, the authority
/// generation, the nonce, the call data, the gas fields, the validity interval and the paymaster data.
///
/// Rules. `setAssetRule` sets the rolling 24-hour cap of an asset (`address(0)` is native ether) and
/// `setRecipientAllowlist` the rolling 24-hour cap of one payee or spender of that asset. A cap of zero removes
/// the row. A capped spend needs both rows and debits both, over ring buffers of `RING` entries. An ERC-20
/// approval is zero-first, stays reserved until explicitly revoked and is charged for a full window from its
/// revocation. A spend above the caps, or to a payee outside the allowlist, goes through the delay queue: it is
/// executable between `eta` and `eta + EXPIRY`, transfers only, on assets that have a row.
///
/// Token calls accept an empty return and a 32-byte true, and nothing else. A target with call data must have
/// code; this is checked at execution, never at validation.
///
/// Freeze. `emergencyFreeze` blocks every spend, proposal and queued execution until the core lifts it. A frozen
/// account still accepts cancellations and `approve(spender, 0)` on an asset that has a row.
///
/// Fees. A self-funded operation is bounded by `MAX_FEE_WEI`. Regular operations and each role's cancellations
/// have separate rolling budgets of `MAX_PERIOD_FEE_WEI` over `RING` entries. Freeze bypasses all rings
/// and costs at most one `MAX_FEE_WEI` until the core lifts it. The EntryPoint charges sponsored operations to the paymaster's deposit. Sponsored and
/// zero-price operations use no fee ring. Defense operations take effect during validation. A repeated
/// freeze or cancellation of the same spend fails validation.
///
/// Module validation reads no timestamp and no code size, and touches only the storage of the account. The signed
/// interval stands in for the clock: the EntryPoint admits the operation only between `validAfter` and
/// `validUntil`, so a fee entry stamped before `validAfter - WINDOW` has expired, and the new entry is stamped
/// `validUntil`. The interval spans at most `WINDOW`. Validation leaves a one-use transient ticket over (account,
/// moduleEpoch, authorityGeneration, nonce, keccak256(callData)), which only the EntryPoint can consume.
///
/// Every persistent word lives under a `glaux.classicalPolicy.*` namespace keyed by the account and the module
/// epoch. A module epoch bump, by OP_SET_MODULE or by MIGRA, drops the keys, the rules, the queue, the windows
/// and the freeze. ERC-20 allowances remain on their token contracts. New keys advance the authority generation,
/// which drops the queue and every outstanding ticket.
/// After MIGRA or an upgrade, the policy routes on the account are closed.
contract GlauxClassicalPolicyModule {
    struct Leg {
        address asset;
        address counterparty;
        uint256 amount;
        bool approval;
    }

    uint256 public constant WINDOW = 86_400;
    uint256 public constant RING = 16;
    uint256 public constant MAX_CALLS = 8;
    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 30 days;
    uint256 public constant ROLE_OPERATING = 0;
    uint256 public constant ROLE_GUARDIAN = 1;
    bytes32 public constant CLASSICAL_POLICY_OP_TYPEHASH = keccak256(
        "ClassicalPolicyOperation(address account,uint256 chainId,address module,uint32 moduleEpoch,"
        "uint256 authorityGeneration,uint256 nonce,bytes32 callDataHash,bytes32 gasHash,uint48 validAfter,"
        "uint48 validUntil,bytes32 paymasterHash)"
    );

    uint256 private constant RESERVED_TIMESTAMP = type(uint64).max;
    uint256 private constant PAYMASTER_OFFSET = 52;
    uint256 private constant P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    bytes4 private constant TRANSFER = 0xa9059cbb;
    bytes4 private constant APPROVE = 0x095ea7b3;
    uint256 private constant FREEZE = 1;
    uint256 private constant CANCEL = 2;
    uint256 private constant SPEND = 3;
    uint256 private constant PROPOSE = 4;
    uint256 private constant EXECUTE = 5;
    uint256 private constant CAPPED = 0;
    uint256 private constant REVOKE_ONLY = 1;
    uint256 private constant UNCAPPED = 2;

    bytes32 private constant KEY_TAG = keccak256("glaux.classicalPolicy.key");
    bytes32 private constant GENERATION_TAG = keccak256("glaux.classicalPolicy.authorityGeneration");
    bytes32 private constant FROZEN_TAG = keccak256("glaux.classicalPolicy.frozen");
    bytes32 private constant FEE_RING_TAG = keccak256("glaux.classicalPolicy.feeRing");
    bytes32 private constant EMERGENCY_FEE_RING_TAG = keccak256("glaux.classicalPolicy.emergencyFeeRing");
    bytes32 private constant RULE_TAG = keccak256("glaux.classicalPolicy.rule");
    bytes32 private constant WINDOW_TAG = keccak256("glaux.classicalPolicy.window");
    bytes32 private constant QUEUE_TAG = keccak256("glaux.classicalPolicy.queue");
    bytes32 private constant TICKET_TAG = keccak256("glaux.classicalPolicy.ticket");

    bytes32 public immutable POLICY_DOMAIN_SEPARATOR;
    address public immutable P256_VERIFIER;
    address public immutable P256_BACKEND;
    uint256 public immutable MAX_FEE_WEI;
    uint256 public immutable MAX_PERIOD_FEE_WEI;
    uint256 public immutable DELAY;
    uint256 public immutable EXPIRY;
    address private immutable SELF;

    event PolicyKeySet(uint32 indexed moduleEpoch, uint256 authorityGeneration, uint256 role, ClassicalKey key);
    event RuleSet(uint32 indexed moduleEpoch, address indexed asset, address indexed counterparty, uint256 dailyCap);
    event FreezeSet(uint32 indexed moduleEpoch, bool frozen);
    event LargeSpendProposed(uint32 indexed moduleEpoch, uint256 indexed id, bytes32 callsHash, uint256 eta);
    event LargeSpendExecuted(uint32 indexed moduleEpoch, uint256 indexed id);
    event LargeSpendCancelled(uint32 indexed moduleEpoch, uint256 indexed id);

    error Unauthorized();
    error InvalidConfig();
    error InvalidKey();
    error InvalidOperation();
    error UnsupportedAction();
    error Frozen();
    error NotConfigured();
    error FeeCapExceeded();
    error InvalidTicket();
    error InvalidCalls();
    error UnsupportedCall();
    error NotAllowed();
    error ApprovalOutstanding();
    error WindowCapExceeded();
    error WindowFull();
    error UnknownSpend();
    error NotExecutable();
    error CallFailed(uint256 index);

    /// @param config The software P-256 verifier of the core (pinned by code hash), the per-operation and rolling
    /// fee caps (the rolling cap below 2^192), the queue delay and the execution window.
    constructor(ClassicalPolicyConfig memory config) {
        if (config.p256Verifier.codehash != G.P256_SOFT_HASH) revert InvalidConfig();
        if (config.maxFeeWei == 0 || config.maxPeriodFeeWei < config.maxFeeWei) revert InvalidConfig();
        if (config.maxPeriodFeeWei > type(uint192).max) revert InvalidConfig();
        if (config.delay < MIN_DELAY || config.delay > MAX_DELAY) revert InvalidConfig();
        if (config.expiry == 0 || config.expiry > MAX_DELAY) revert InvalidConfig();
        SELF = address(this);
        P256_VERIFIER = config.p256Verifier;
        P256_BACKEND = _p256Backend(config.p256Verifier);
        MAX_FEE_WEI = config.maxFeeWei;
        MAX_PERIOD_FEE_WEI = config.maxPeriodFeeWei;
        DELAY = config.delay;
        EXPIRY = config.expiry;
        bytes32 domainType = keccak256("EIP712Domain(string name,string version)");
        POLICY_DOMAIN_SEPARATOR = keccak256(abi.encode(domainType, keccak256("GlauxClassicalPolicy"), keccak256("1")));
    }

    // ------------------------------------------------------------------------------------------ ERC-4337

    /// @notice Validate a policy operation. A malformed operation reverts; a failed signature returns 1.
    /// @dev Signature: role (1 byte) || validAfter (6 bytes) || validUntil (6 bytes, nonzero) || proof. The proof
    /// is r || vs (secp256k1, EIP-2098), r || s (raw P-256) or r || s || authenticatorData length (1 byte) ||
    /// authenticatorData || client data fields (WebAuthn). For a queued execution the returned interval is the
    /// intersection of the signed one and the queue window. The prefund never exceeds the checked fee, and is
    /// zero under a paymaster.
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        uint256 maxOpFee;
        (validationData, maxOpFee) = _validate(op);
        if (validationData != 1 && missingAccountFunds != 0) {
            if (missingAccountFunds > maxOpFee) revert FeeCapExceeded();
            // The EntryPoint checks the resulting deposit.
            (bool paid,) = payable(G.ENTRYPOINT).call{value: missingAccountFunds}("");
            (paid);
        }
    }

    /// @notice Execute a validated operation: consume its ticket, then run its action. A freeze and a
    /// cancellation took effect during validation and only consume the ticket here.
    function executeUserOp(PackedUserOperation calldata op, bytes32) external {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        uint32 epoch = _epoch();
        bytes32 ticket = _ticket(epoch, op.nonce, keccak256(op.callData));
        if (_tload(ticket) != 1) revert InvalidTicket();
        _tstore(ticket, 0);
        bytes calldata inner = op.callData[4:];
        uint256 kind = _kind(inner);
        if (kind <= CANCEL) return;
        bool frozen = _frozen(epoch);
        if (kind == SPEND) {
            ClassicalCall[] memory calls = abi.decode(inner[4:], (ClassicalCall[]));
            _requireCount(calls);
            _run(epoch, calls, frozen ? REVOKE_ONLY : CAPPED);
            return;
        }
        if (frozen) revert Frozen();
        if (kind == PROPOSE) {
            _propose(epoch, op.nonce, abi.decode(inner[4:], (ClassicalCall[])));
        } else {
            (uint256 id, ClassicalCall[] memory calls) = abi.decode(inner[4:], (uint256, ClassicalCall[]));
            _executeLarge(epoch, id, calls);
        }
    }

    // ------------------------------------------------------------------------------------------ core

    /// @notice Install the operating key and the optional guardian key of the current epoch, and advance the
    /// authority generation, which drops the queue and every outstanding ticket. Only the account itself can call
    /// it: in classical mode, a spend of the core.
    function setPolicyKeys(ClassicalKey calldata operating, ClassicalKey calldata guardian) external {
        uint32 epoch = _core();
        bool noGuardian = guardian.kind == 0 && guardian.x == 0 && guardian.y == 0;
        if (!_keyOk(operating) || (!noGuardian && !_keyOk(guardian))) revert InvalidKey();
        bytes32 generationSlot = _slot(GENERATION_TAG, epoch, 0, 0);
        uint256 generation = uint256(_load(generationSlot)) + 1;
        _store(generationSlot, bytes32(generation));
        _storeKey(epoch, generation, ROLE_OPERATING, operating);
        _storeKey(epoch, generation, ROLE_GUARDIAN, guardian);
    }

    /// @notice Set the rolling 24-hour cap of `asset` across all counterparties. Zero removes the asset.
    function setAssetRule(address asset, uint256 cap) external {
        uint32 epoch = _core();
        if (cap != 0 && asset != address(0) && asset.code.length == 0) revert InvalidConfig();
        _setRule(epoch, asset, address(0), cap);
    }

    /// @notice Set the rolling 24-hour cap of `recipient`, a payee or a spender, for `asset`. Zero removes it.
    function setRecipientAllowlist(address asset, address recipient, uint256 cap) external {
        uint32 epoch = _core();
        if (recipient == address(0)) revert InvalidConfig();
        _setRule(epoch, asset, recipient, cap);
    }

    /// @notice Freeze from the core.
    function emergencyFreeze() external {
        _setFrozen(_core(), true);
    }

    /// @notice Lift a freeze. Only the core can lift it; a module epoch bump also drops it.
    function unfreeze() external {
        _setFrozen(_core(), false);
    }

    /// @notice Cancel a queued large spend from the core.
    function cancelLargeSpend(uint256 id) external {
        _cancel(_core(), id);
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice The policy keys never sign messages: a signature that the core itself refuses stays refused.
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    /// @notice The digest that a policy key signs for `op` over the interval, under the live epoch and
    /// generation. The signature of `op` is not read.
    function operationDigest(PackedUserOperation calldata op, uint48 validAfter, uint48 validUntil)
        external
        view
        returns (bytes32)
    {
        return _digest(_epoch(), op, validAfter, validUntil);
    }

    /// @notice The EIP-712 digest of a policy operation.
    function hashPolicyOperation(ClassicalPolicyOperation calldata o) external view returns (bytes32) {
        return _hash(o);
    }

    /// @notice The live epoch, generation and freeze flag.
    function policyState() external view returns (uint32 moduleEpoch, uint256 authorityGeneration, bool frozen) {
        moduleEpoch = _epoch();
        authorityGeneration = _generation(moduleEpoch);
        frozen = _frozen(moduleEpoch);
    }

    /// @notice The key of `role` under the live epoch.
    function policyKey(uint256 role) external view returns (ClassicalKey memory key) {
        bytes32 base = _slot(KEY_TAG, _epoch(), role, 0);
        key.kind = uint8(uint256(_load(base)));
        key.x = _load(_recordSlot(base, 1));
        key.y = _load(_recordSlot(base, 2));
    }

    /// @notice The rolling 24-hour cap of a row under the live epoch. `counterparty == address(0)` is the row of
    /// the asset. Zero means no row.
    function dailyCap(address asset, address counterparty) external view returns (uint256) {
        return _cap(_epoch(), asset, counterparty);
    }

    /// @notice A queued large spend under the live epoch and generation: its calls hash and earliest execution time.
    function largeSpend(uint256 id) external view returns (bytes32 callsHash, uint256 eta) {
        bytes32 base = _queue(_epoch(), id);
        return (_load(base), uint256(_load(_recordSlot(base, 1))));
    }

    // ------------------------------------------------------------------------------------------ validation

    function _validate(PackedUserOperation calldata op) private returns (uint256 validationData, uint256 maxOpFee) {
        uint32 epoch = _epoch();
        uint256 kind;
        (kind, maxOpFee) = _checkOperation(op, epoch);
        (bool ok, uint48 validAfter, uint48 validUntil) = _authenticate(op, epoch, kind);
        if (!ok) return (1, 0);
        if (kind == FREEZE) {
            _setFrozen(epoch, true);
        } else if (kind == CANCEL) {
            _cancel(epoch, abi.decode(op.callData[8:], (uint256)));
        } else if (kind == EXECUTE) {
            uint256 id = abi.decode(op.callData[8:], (uint256));
            (validAfter, validUntil) = _queueWindow(epoch, id, validAfter, validUntil);
        }
        if (kind != FREEZE && maxOpFee != 0) {
            bytes32 tag = kind <= CANCEL ? EMERGENCY_FEE_RING_TAG : FEE_RING_TAG;
            _debitRing(
                _slot(tag, epoch, uint8(op.signature[0]), 0), MAX_PERIOD_FEE_WEI, maxOpFee, validUntil, validAfter, true
            );
        }
        _tstore(_ticket(epoch, op.nonce, keccak256(op.callData)), 1);
        validationData = (uint256(validAfter) << 208) | (uint256(validUntil) << 160);
    }

    /// @dev While frozen only a cancellation and a spend pass. The spend then runs revocations only.
    function _checkOperation(PackedUserOperation calldata op, uint32 epoch)
        private
        view
        returns (uint256 kind, uint256 maxOpFee)
    {
        bytes4 entry = GlauxClassicalPolicyModule.executeUserOp.selector;
        if (op.sender != address(this) || op.initCode.length != 0 || bytes4(op.callData) != entry) {
            revert InvalidOperation();
        }
        kind = _kind(op.callData[4:]);
        if (_frozen(epoch) && kind != CANCEL && kind != SPEND) revert Frozen();
        maxOpFee = _maxOpFee(op);
    }

    function _kind(bytes calldata inner) private pure returns (uint256) {
        bytes4 sel = bytes4(inner);
        if (sel == IGlauxClassicalPolicyActions.emergencyFreeze.selector) {
            if (inner.length != 4) revert InvalidOperation();
            return FREEZE;
        }
        if (sel == IGlauxClassicalPolicyActions.cancelLargeSpend.selector) {
            if (inner.length != 36) revert InvalidOperation();
            return CANCEL;
        }
        if (sel == IGlauxClassicalPolicyActions.spend.selector) return SPEND;
        if (sel == IGlauxClassicalPolicyActions.proposeLargeSpend.selector) return PROPOSE;
        if (sel == IGlauxClassicalPolicyActions.executeLargeSpend.selector) return EXECUTE;
        revert UnsupportedAction();
    }

    /// @dev The worst-case fee that the account itself can pay. The EntryPoint charges the account whenever the
    /// paymaster address is zero, whatever the length of the field, so only a nonzero paymaster is a sponsor.
    function _maxOpFee(PackedUserOperation calldata op) private view returns (uint256 maxOpFee) {
        bytes calldata sponsor = op.paymasterAndData;
        if (sponsor.length != 0) {
            if (sponsor.length < PAYMASTER_OFFSET || bytes20(sponsor) == bytes20(0)) revert InvalidOperation();
            return 0;
        }
        uint256 price = uint128(uint256(op.gasFees));
        if (price != 0) {
            uint256 budget = MAX_FEE_WEI / price;
            uint256 limits = uint256(op.accountGasLimits);
            uint256 gas = (limits >> 128) + uint128(limits);
            if (gas > budget || op.preVerificationGas > budget - gas) revert FeeCapExceeded();
            maxOpFee = (gas + op.preVerificationGas) * price;
        }
    }

    /// @dev The guardian signs a freeze or a cancellation and nothing else.
    function _authenticate(PackedUserOperation calldata op, uint32 epoch, uint256 kind)
        private
        view
        returns (bool ok, uint48 validAfter, uint48 validUntil)
    {
        bytes calldata signature = op.signature;
        if (signature.length < 13 || uint8(signature[0]) > ROLE_GUARDIAN) return (false, 0, 0);
        uint256 role = uint8(signature[0]);
        if (role == ROLE_GUARDIAN && kind > CANCEL) revert Unauthorized();
        bytes32 keySlot = _slot(KEY_TAG, epoch, role, 0);
        if (_load(keySlot) == bytes32(0)) revert NotConfigured();
        validAfter = uint48(bytes6(signature[1:7]));
        validUntil = uint48(bytes6(signature[7:13]));
        if (validUntil == 0 || validUntil < validAfter || validUntil - validAfter > WINDOW) return (false, 0, 0);
        bytes32 digest = _digest(epoch, op, validAfter, validUntil);
        ok = _verify(keySlot, digest, signature[13:]);
    }

    function _verify(bytes32 keySlot, bytes32 digest, bytes calldata proof) private view returns (bool) {
        uint256 keyKind = uint256(_load(keySlot));
        if (proof.length < 64 || (keyKind != G.KIND_P256_WEBAUTHN && proof.length != 64)) return false;
        bytes32 r = bytes32(proof[:32]);
        bytes32 s = bytes32(proof[32:64]);
        bytes32 x = _load(_recordSlot(keySlot, 1));
        if (keyKind == G.KIND_SECP256K1_RAW) {
            return GlauxVerify.secp256k1(digest, r, s, address(uint160(uint256(x))));
        }
        bytes32 y = _load(_recordSlot(keySlot, 2));
        if (keyKind == G.KIND_P256_RAW) return _p256(P256_BACKEND, digest, r, s, x, y);
        return _webauthn(digest, proof[64:], r, s, x, y);
    }

    /// @dev `tail` is authenticatorData length (1 byte) || authenticatorData || client data fields.
    function _webauthn(bytes32 digest, bytes calldata tail, bytes32 r, bytes32 s, bytes32 x, bytes32 y)
        private
        view
        returns (bool)
    {
        if (tail.length == 0) return false;
        uint256 split = 1 + uint256(uint8(tail[0]));
        if (tail.length < split) return false;
        bytes calldata auth = tail[1:split];
        bytes calldata fields = tail[split:];
        if (auth.length < G.AD_LEN_MIN || fields.length > G.CF_LEN_MAX) return false;
        if (uint8(auth[32]) & 5 != 5) return false;
        return _p256(P256_BACKEND, GlauxDigest.webauthnMessage(digest, auth, fields), r, s, x, y);
    }

    /// @dev Probe the code-free precompile address at deployment, outside ERC-7562 validation.
    function _p256Backend(address software) private view returns (address) {
        address native = address(0x100);
        if (native.code.length != 0) return software;
        // The generator is the public key for scalar 1. With signing nonce 1 and digest 1, (r, s) is (x, x + 1).
        bytes32 x = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
        bytes32 y = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;
        bytes32 s = bytes32(uint256(x) + 1);
        if (_p256(native, bytes32(uint256(1)), x, s, x, y) && !_p256(native, bytes32(uint256(2)), x, s, x, y)) {
            return native;
        }
        return software;
    }

    function _p256(address backend, bytes32 digest, bytes32 r, bytes32 s, bytes32 x, bytes32 y)
        private
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, digest)
            mstore(add(p, 32), r)
            mstore(add(p, 64), s)
            mstore(add(p, 96), x)
            mstore(add(p, 128), y)
            let success := staticcall(gas(), backend, p, 160, 0, 32)
            let nonzeroDigest := and(iszero(iszero(digest)), iszero(eq(digest, P256_ORDER)))
            ok := and(nonzeroDigest, and(success, and(eq(returndatasize(), 32), eq(mload(0), 1))))
        }
    }

    /// @dev The EntryPoint admits the operation only inside the returned interval.
    function _queueWindow(uint32 epoch, uint256 id, uint48 validAfter, uint48 validUntil)
        private
        view
        returns (uint48, uint48)
    {
        uint256 eta = uint256(_load(_recordSlot(_queue(epoch, id), 1)));
        if (eta == 0) revert UnknownSpend();
        if (eta > validAfter) validAfter = uint48(eta);
        if (eta + EXPIRY < validUntil) validUntil = uint48(eta + EXPIRY);
        if (validAfter > validUntil) revert NotExecutable();
        return (validAfter, validUntil);
    }

    // ------------------------------------------------------------------------------------------ actions

    /// @dev Each call is checked just before it runs, so a revocation earlier in the batch can clear an allowance.
    function _run(uint32 epoch, ClassicalCall[] memory calls, uint256 mode) private {
        for (uint256 i; i < calls.length; ++i) {
            ClassicalCall memory item = calls[i];
            if (mode == UNCAPPED) {
                _largeLeg(epoch, item);
            } else {
                _fastLeg(epoch, item, mode == REVOKE_ONLY);
            }
            if (!_call(item)) revert CallFailed(i);
        }
    }

    /// @dev Token targets have been checked for code. Copy at most one word of return data.
    function _call(ClassicalCall memory item) private returns (bool ok) {
        address target = item.target;
        uint256 value = item.value;
        bytes memory data = item.data;
        assembly ("memory-safe") {
            let size := mload(data)
            ok := call(gas(), target, value, add(data, 32), size, 0, 32)
            if and(ok, iszero(iszero(size))) {
                let returned := returndatasize()
                ok := or(iszero(returned), and(eq(returned, 32), eq(mload(0), 1)))
            }
        }
    }

    /// @dev A revocation (`approve(spender, 0)`) is never capped and needs only the row of the asset. Any other
    /// leg debits the row of the asset and the row of the counterparty.
    function _fastLeg(uint32 epoch, ClassicalCall memory item, bool revokeOnly) private {
        (Leg memory leg, uint256 assetCap) = _leg(epoch, item);
        if (leg.approval && leg.amount == 0) {
            _revoke(epoch, leg);
            return;
        }
        if (revokeOnly) revert Frozen();
        uint256 pairCap = _cap(epoch, leg.asset, leg.counterparty);
        if (pairCap == 0) revert NotAllowed();
        if (leg.approval) {
            uint256 allowance = IClassicalPolicyToken(leg.asset).allowance(address(this), leg.counterparty);
            if (_reservation(epoch, leg) != 0 || allowance != 0) revert ApprovalOutstanding();
        }
        _charge(epoch, leg, assetCap, pairCap);
    }

    /// @dev A queued spend moves value by transfers only, to any payee, on an asset that has a row.
    function _largeLeg(uint32 epoch, ClassicalCall memory item) private view {
        (Leg memory leg,) = _leg(epoch, item);
        if (leg.approval) revert UnsupportedCall();
    }

    function _leg(uint32 epoch, ClassicalCall memory item) private view returns (Leg memory leg, uint256 assetCap) {
        leg = _classify(item);
        assetCap = _cap(epoch, leg.asset, address(0));
        if (assetCap == 0) revert NotAllowed();
    }

    /// @dev Queue a spend above the caps. The id is the nonce of the proposing operation, unique per account.
    function _propose(uint32 epoch, uint256 id, ClassicalCall[] memory calls) private {
        _requireCount(calls);
        for (uint256 i; i < calls.length; ++i) {
            _largeLeg(epoch, calls[i]);
        }
        bytes32 callsHash = keccak256(abi.encode(calls));
        if (block.timestamp > type(uint48).max - DELAY - EXPIRY) revert G.Overflow();
        uint256 eta = block.timestamp + DELAY;
        bytes32 base = _queue(epoch, id);
        _store(base, callsHash);
        _store(_recordSlot(base, 1), bytes32(eta));
        emit LargeSpendProposed(epoch, id, callsHash, eta);
    }

    function _executeLarge(uint32 epoch, uint256 id, ClassicalCall[] memory calls) private {
        bytes32 base = _queue(epoch, id);
        uint256 eta = uint256(_load(_recordSlot(base, 1)));
        if (_load(base) != keccak256(abi.encode(calls))) revert UnknownSpend();
        if (block.timestamp < eta || block.timestamp > eta + EXPIRY) revert NotExecutable();
        _store(base, bytes32(0));
        _store(_recordSlot(base, 1), bytes32(0));
        emit LargeSpendExecuted(epoch, id);
        _run(epoch, calls, UNCAPPED);
    }

    function _cancel(uint32 epoch, uint256 id) private {
        bytes32 base = _queue(epoch, id);
        if (_load(base) == bytes32(0)) revert UnknownSpend();
        _store(base, bytes32(0));
        _store(_recordSlot(base, 1), bytes32(0));
        emit LargeSpendCancelled(epoch, id);
    }

    function _setFrozen(uint32 epoch, bool frozen) private {
        _store(_slot(FROZEN_TAG, epoch, 0, 0), frozen ? bytes32(uint256(1)) : bytes32(0));
        emit FreezeSet(epoch, frozen);
    }

    function _requireCount(ClassicalCall[] memory calls) private pure {
        if (calls.length == 0 || calls.length > MAX_CALLS) revert InvalidCalls();
    }

    /// @dev Native ether is a call with empty data. A token call is exactly `transfer` or `approve` with clean
    /// arguments and no value, to a target with code. No call may target the account or a zero counterparty.
    function _classify(ClassicalCall memory item) private view returns (Leg memory leg) {
        bytes memory data = item.data;
        if (data.length == 0) {
            leg.counterparty = item.target;
            leg.amount = item.value;
        } else {
            bytes4 sel;
            uint256 who;
            uint256 amount;
            if (data.length != 68 || item.value != 0 || item.target.code.length == 0) revert UnsupportedCall();
            assembly ("memory-safe") {
                sel := and(mload(add(data, 32)), shl(224, 0xffffffff))
                who := mload(add(data, 36))
                amount := mload(add(data, 68))
            }
            if ((sel != TRANSFER && sel != APPROVE) || who >> 160 != 0) revert UnsupportedCall();
            leg = Leg(item.target, address(uint160(who)), amount, sel == APPROVE);
        }
        if (item.target == address(this) || leg.counterparty == address(0)) revert UnsupportedCall();
    }

    // ------------------------------------------------------------------------------------------ windows

    function _charge(uint32 epoch, Leg memory leg, uint256 assetCap, uint256 pairCap) private {
        bytes32 aggregate = _window(epoch, leg.asset, address(0));
        bytes32 pair = _window(epoch, leg.asset, leg.counterparty);
        uint256 stamp = leg.approval ? RESERVED_TIMESTAMP : block.timestamp;
        uint256 a = _debitRing(aggregate, assetCap, leg.amount, stamp, block.timestamp, false);
        uint256 b = _debitRing(pair, pairCap, leg.amount, stamp, block.timestamp, false);
        // The reservation record holds both indices. Zero denotes no reservation.
        if (leg.approval) _store(_recordSlot(pair, RING), bytes32(1 + a * RING + b));
    }

    function _reservation(uint32 epoch, Leg memory leg) private view returns (uint256) {
        return uint256(_load(_recordSlot(_window(epoch, leg.asset, leg.counterparty), RING)));
    }

    /// @dev Convert both reservations in place, even when both rings are full. The spender could have drawn
    /// the entire allowance just before revocation, so the charge starts now.
    function _revoke(uint32 epoch, Leg memory leg) private {
        uint256 location = _reservation(epoch, leg);
        if (location == 0) return;
        bytes32 pair = _window(epoch, leg.asset, leg.counterparty);
        bytes32 local = _recordSlot(pair, (location - 1) % RING);
        bytes32 aggregate = _recordSlot(_window(epoch, leg.asset, address(0)), (location - 1) / RING);
        bytes32 entry = bytes32((block.timestamp << 192) | uint192(uint256(_load(local))));
        _store(local, entry);
        _store(aggregate, entry);
        _store(_recordSlot(pair, RING), bytes32(0));
    }

    /// @dev A ring entry packs a 64-bit stamp and a 192-bit amount. An entry is live while it is reserved or
    /// `stamp + WINDOW > liveAt`. Asset rings pass the block time as both `stamp` and `liveAt`. The fee ring,
    /// debited during validation, passes `validUntil` and `validAfter` instead and never reads the clock. A cap
    /// lowered below the live total refuses every debit until entries expire.
    function _debitRing(bytes32 base, uint256 cap, uint256 amount, uint256 stamp, uint256 liveAt, bool fee)
        private
        returns (uint256 free)
    {
        free = RING;
        uint256 used;
        for (uint256 i; i < RING; ++i) {
            uint256 entry = uint256(_load(_recordSlot(base, i)));
            uint256 at = entry >> 192;
            if (entry != 0 && (at == RESERVED_TIMESTAMP || at + WINDOW > liveAt)) {
                used += uint192(entry);
            } else {
                free = i;
            }
        }
        if (used > cap || amount > cap - used) {
            if (fee) revert FeeCapExceeded();
            revert WindowCapExceeded();
        }
        if (free == RING) revert WindowFull();
        _store(_recordSlot(base, free), bytes32((stamp << 192) | amount));
    }

    // ------------------------------------------------------------------------------------------ rules and keys

    function _setRule(uint32 epoch, address asset, address counterparty, uint256 cap) private {
        if (cap > type(uint192).max) revert InvalidConfig();
        _store(_slot(RULE_TAG, epoch, uint160(asset), uint160(counterparty)), bytes32(cap));
        emit RuleSet(epoch, asset, counterparty, cap);
    }

    function _cap(uint32 epoch, address asset, address counterparty) private view returns (uint256) {
        return uint256(_load(_slot(RULE_TAG, epoch, uint160(asset), uint160(counterparty))));
    }

    function _keyOk(ClassicalKey calldata k) private pure returns (bool) {
        if (k.kind == G.KIND_SECP256K1_RAW) return k.x != 0 && uint256(k.x) >> 160 == 0 && k.y == 0;
        return (k.kind == G.KIND_P256_RAW || k.kind == G.KIND_P256_WEBAUTHN) && k.x != 0;
    }

    function _storeKey(uint32 epoch, uint256 generation, uint256 role, ClassicalKey calldata key) private {
        bytes32 base = _slot(KEY_TAG, epoch, role, 0);
        _store(base, bytes32(uint256(key.kind)));
        _store(_recordSlot(base, 1), key.x);
        _store(_recordSlot(base, 2), key.y);
        emit PolicyKeySet(epoch, generation, role, key);
    }

    // ------------------------------------------------------------------------------------------ commitments

    function _digest(uint32 epoch, PackedUserOperation calldata op, uint48 validAfter, uint48 validUntil)
        private
        view
        returns (bytes32)
    {
        ClassicalPolicyOperation memory o;
        o.account = address(this);
        o.chainId = block.chainid;
        o.module = SELF;
        o.moduleEpoch = epoch;
        o.authorityGeneration = _generation(epoch);
        o.nonce = op.nonce;
        o.callDataHash = keccak256(op.callData);
        o.gasHash = keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees));
        o.validAfter = validAfter;
        o.validUntil = validUntil;
        o.paymasterHash = keccak256(op.paymasterAndData);
        return _hash(o);
    }

    function _hash(ClassicalPolicyOperation memory o) private view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(CLASSICAL_POLICY_OP_TYPEHASH, o));
        return keccak256(abi.encodePacked("\x19\x01", POLICY_DOMAIN_SEPARATOR, structHash));
    }

    function _ticket(uint32 epoch, uint256 nonce, bytes32 callDataHash) private view returns (bytes32) {
        return _slot(TICKET_TAG, epoch, _generation(epoch), uint256(keccak256(abi.encode(nonce, callDataHash))));
    }

    function _queue(uint32 epoch, uint256 id) private view returns (bytes32) {
        return _slot(QUEUE_TAG, epoch, _generation(epoch), id);
    }

    function _window(uint32 epoch, address asset, address counterparty) private view returns (bytes32) {
        return _slot(WINDOW_TAG, epoch, uint160(asset), uint160(counterparty));
    }

    // ------------------------------------------------------------------------------------------ frame

    /// @dev The account must have a live classical configuration and a module record naming this code.
    function _epoch() private view returns (uint32 epoch) {
        address module;
        (module, epoch) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        uint256 required = G.ANCHORED | G.ROTATED;
        if (module != SELF || GlauxState.loadState() & (required | G.MODE_PQ | G.UPGRADED) != required) {
            revert G.NoModule();
        }
    }

    function _core() private view returns (uint32) {
        if (msg.sender != address(this)) revert Unauthorized();
        return _epoch();
    }

    // ------------------------------------------------------------------------------------------ helpers

    function _generation(uint32 epoch) private view returns (uint256) {
        return uint256(_load(_slot(GENERATION_TAG, epoch, 0, 0)));
    }

    function _frozen(uint32 epoch) private view returns (bool) {
        return _load(_slot(FROZEN_TAG, epoch, 0, 0)) != bytes32(0);
    }

    /// @dev Every slot commits to its namespace, the account and the module epoch.
    function _slot(bytes32 tag, uint32 epoch, uint256 a, uint256 b) private view returns (bytes32) {
        return keccak256(abi.encode(tag, address(this), epoch, a, b));
    }

    function _recordSlot(bytes32 base, uint256 index) private pure returns (bytes32 slot) {
        assembly ("memory-safe") {
            mstore(0, base)
            mstore(32, index)
            slot := keccak256(0, 64)
        }
    }

    function _load(bytes32 slot) private view returns (bytes32 value) {
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    function _store(bytes32 slot, bytes32 value) private {
        assembly ("memory-safe") {
            sstore(slot, value)
        }
    }

    function _tload(bytes32 slot) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := tload(slot)
        }
    }

    function _tstore(bytes32 slot, uint256 value) private {
        assembly ("memory-safe") {
            tstore(slot, value)
        }
    }
}
