// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxActivation} from "../lib/GlauxActivation.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";

/// @notice One call of a policy operation.
struct PolicyCall {
    address target;
    uint256 value;
    bytes data;
}

/// @notice One row of the rule table. `counterparty == address(0)` is the aggregate row of `asset`; any other
/// counterparty is an allowlisted payee or spender with its own cap. `asset == address(0)` is native ether. Every
/// cap is a rolling 24-hour cap.
struct PolicyRule {
    address asset;
    address counterparty;
    uint256 dailyCap;
}

/// @notice The deployment parameters of a policy module.
struct PolicyConfig {
    address verifier;
    uint256 maxFeeWei;
    uint256 maxPeriodFeeWei;
    uint256 delay;
    uint256 expiry;
}

/// @notice The signed struct of a policy operation.
struct PolicyOperation {
    address account;
    uint256 chainId;
    uint32 moduleEpoch;
    uint64 authorityGeneration;
    uint256 nonce;
    bytes32 callDataHash;
    bytes32 gasHash;
    bytes32 paymasterHash;
    uint48 validUntil;
}

/// @notice A verifier of the operating key. It returns its own selector when `proof` authenticates `digest` under
/// the key committed to by `authority`, and anything else otherwise. The module accepts exactly one 32-byte word.
interface IPqPolicyVerifier {
    function verifyPolicyOperation(bytes32 digest, bytes32 authority, bytes calldata proof)
        external
        view
        returns (bytes4);
}

/// @notice The actions of a policy operation: the payload after the `executeUserOp` selector in the call data.
interface IGlauxPqPolicyActions {
    function spend(PolicyCall[] calldata calls) external;
    function proposeLargeSpend(PolicyCall[] calldata calls) external;
    function executeLargeSpend(uint256 id, PolicyCall[] calldata calls) external;
    function cancelLargeSpend(uint256 id) external;
    function emergencyFreeze() external;
}

interface IERC20Allowance {
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice Inert rule table: its runtime code is `0x00 || abi.encode(PolicyRule[])`. The leading STOP makes any
/// call a no-op, and the table is read with EXTCODECOPY. The policy reads no external storage.
contract PolicyVaultRulesCode {
    constructor(PolicyRule[] memory rules) {
        bytes memory code = abi.encodePacked(hex"00", abi.encode(rules));
        assembly ("memory-safe") {
            return(add(code, 32), mload(code))
        }
    }
}

/// @notice Opt-in anti-theft policy for a personal self-custody account in PQ mode.
/// @dev Runs by DELEGATECALL from the frozen account's module route. The EntryPoint v0.7 reaches it through
/// `validateUserOp` and `executeUserOp`. An operating key, committed to by `authority`, signs each operation.
/// Validation charges the worst-case fee to a rolling 24-hour budget and leaves a one-use transient ticket over (account, moduleEpoch, authorityGeneration, nonce,
/// keccak256(callData)), which only the EntryPoint can consume. Cancellations have a separate
/// budget of the same size. Freeze takes effect at validation and costs at most MAX_FEE_WEI per unfreeze.
/// Execution then enforces:
/// - rolling 24-hour caps per asset and per allowlisted counterparty, over ring buffers of `RING` entries;
/// - zero-first ERC-20 approvals (`ApprovalOutstanding`), with capped approvals reserved until explicitly revoked
///   and charged for a full window from revocation;
/// - a delay queue for spends above the caps, executable between `eta` and `eta + EXPIRY`;
/// - `emergencyFreeze`, which blocks every spend until the reserve lifts it.
/// The reserve keeps its own routes: SEL_PQ_SPEND and SEL_PQ_MODULE are compact selectors that the core executes
/// without reaching this module, so a freeze never blocks them. A spend by the reserve that calls the account
/// itself reaches the reserve functions below. Every persistent word lives under a `glaux.pqPolicy.*` namespace
/// keyed by the module epoch. A module epoch bump drops the key, the queue, the windows and the freeze. A new key
/// advances the authority generation, which drops the queue and every outstanding ticket.
/// On an account that reached PQ mode through MIGRA the namespace also depends on the opening of `initPolicyHash`, and
/// the module is inert until `activate` reveals it. See GlauxActivation.
contract GlauxPqPolicyModule {
    struct Leg {
        address asset;
        address counterparty;
        uint256 amount;
        bool approval;
    }

    uint256 public constant WINDOW = 86_400;
    uint256 private constant RESERVED_TIMESTAMP = type(uint64).max;
    uint256 public constant RING = 8;
    uint256 public constant MAX_RULES = 32;
    uint256 public constant MAX_CALLS = 8;
    uint48 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 30 days;
    bytes32 public constant POLICY_OP_TYPEHASH = keccak256(
        "PolicyOperation(address account,uint256 chainId,uint32 moduleEpoch,uint64 authorityGeneration,"
        "uint256 nonce,bytes32 callDataHash,bytes32 gasHash,bytes32 paymasterHash,uint48 validUntil)"
    );

    bytes4 private constant TRANSFER = 0xa9059cbb;
    bytes4 private constant APPROVE = 0x095ea7b3;
    uint256 private constant FREEZE = 1;
    uint256 private constant CANCEL = 2;
    uint256 private constant SPEND = 3;
    uint256 private constant PROPOSE = 4;
    uint256 private constant EXECUTE = 5;

    bytes32 private constant AUTHORITY_TAG = keccak256("glaux.pqPolicy.authority");
    bytes32 private constant GENERATION_TAG = keccak256("glaux.pqPolicy.authorityGeneration");
    bytes32 private constant FROZEN_TAG = keccak256("glaux.pqPolicy.frozen");
    bytes32 private constant FEE_RING_TAG = keccak256("glaux.pqPolicy.feeRing");
    bytes32 private constant WINDOW_TAG = keccak256("glaux.pqPolicy.window");
    bytes32 private constant QUEUE_TAG = keccak256("glaux.pqPolicy.queue");
    bytes32 private constant TICKET_TAG = keccak256("glaux.pqPolicy.ticket");

    bytes32 public immutable POLICY_DOMAIN_SEPARATOR;
    address public immutable VERIFIER;
    uint256 public immutable MAX_FEE_WEI;
    uint256 public immutable MAX_PERIOD_FEE_WEI;
    uint256 public immutable DELAY;
    uint256 public immutable EXPIRY;
    address public immutable RULES;
    address private immutable SELF;
    bytes32 private immutable VERIFIER_HASH;

    event AuthoritySet(uint32 indexed moduleEpoch, uint256 authorityGeneration, bytes32 authority);
    event FreezeSet(uint32 indexed moduleEpoch, bool frozen);
    event LargeSpendProposed(uint32 indexed moduleEpoch, uint256 indexed id, bytes32 callsHash, uint256 eta);
    event LargeSpendExecuted(uint32 indexed moduleEpoch, uint256 indexed id);
    event LargeSpendCancelled(uint32 indexed moduleEpoch, uint256 indexed id);

    error Unauthorized();
    error InvalidConfig();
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
    error InvalidAuthority();

    /// @param config Verifier (pinned by code hash), per-operation and rolling fee caps, queue delay and execution window.
    /// @param rules At most `MAX_RULES` rows, strictly ascending by (asset, counterparty), each cap below 2^192.
    constructor(PolicyConfig memory config, PolicyRule[] memory rules) {
        address verifier = config.verifier;
        if (!GlauxState.admissible(verifier, verifier.codehash)) revert InvalidConfig();
        if (config.maxFeeWei == 0 || config.maxPeriodFeeWei < config.maxFeeWei) revert InvalidConfig();
        if (config.delay < MIN_DELAY || config.expiry == 0) revert InvalidConfig();
        if (config.delay > MAX_DELAY || config.expiry > MAX_DELAY) revert InvalidConfig();
        _checkRules(rules);
        SELF = address(this);
        VERIFIER = verifier;
        VERIFIER_HASH = verifier.codehash;
        MAX_FEE_WEI = config.maxFeeWei;
        MAX_PERIOD_FEE_WEI = config.maxPeriodFeeWei;
        DELAY = config.delay;
        EXPIRY = config.expiry;
        RULES = address(new PolicyVaultRulesCode(rules));
        POLICY_DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version)"), keccak256("GlauxPqPolicy"), keccak256("1")
            )
        );
    }

    // ------------------------------------------------------------------------------------------ ERC-4337

    /// @notice Validate a policy operation. Malformed or frozen operations revert; a failed signature returns 1.
    /// @dev Signature: validUntil (6 bytes, nonzero) || proof. The EntryPoint checks the signed expiry,
    /// intersected with the queue window for queued execution and any fee release time for self-funded ops.
    /// Validation never reads TIMESTAMP (ERC-7562 OP-011). Execution uses it for the queue and asset caps.
    /// @return validationData 1 on signature failure, otherwise inclusive validUntil in bits 160..207 and
    /// validAfter in 208..255. Sign short expiries to release rolling fee capacity promptly.
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        validationData = _validate(op);
        if (validationData != 1 && missingAccountFunds != 0) {
            // The EntryPoint checks the resulting deposit.
            (bool paid,) = payable(G.ENTRYPOINT).call{value: missingAccountFunds}("");
            (paid);
        }
    }

    /// @notice Execute a validated operation: consume its ticket, then run its action.
    function executeUserOp(PackedUserOperation calldata op, bytes32) external {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        uint32 epoch = _epoch();
        bytes32 ticket = _ticket(epoch, op.nonce, keccak256(op.callData));
        if (_tload(ticket) != 1) revert InvalidTicket();
        _tstore(ticket, 0);
        bytes calldata inner = op.callData[4:];
        // The authenticated freeze already took effect at validation.
        if (bytes4(inner) == IGlauxPqPolicyActions.emergencyFreeze.selector) return;
        uint256 kind = _admit(epoch, inner);
        if (kind == CANCEL) {
            _cancel(epoch, abi.decode(inner[4:], (uint256)));
        } else if (kind == SPEND) {
            PolicyCall[] memory calls = abi.decode(inner[4:], (PolicyCall[]));
            _requireCount(calls);
            _run(epoch, calls, true);
        } else if (kind == PROPOSE) {
            _propose(epoch, op.nonce, abi.decode(inner[4:], (PolicyCall[])));
        } else {
            (uint256 id, PolicyCall[] memory calls) = abi.decode(inner[4:], (uint256, PolicyCall[]));
            _executeLarge(epoch, id, calls);
        }
    }

    // ------------------------------------------------------------------------------------------ reserve

    /// @notice Reveal the opening of `initPolicyHash` on a migrated account, before the first `setAuthority`.
    /// @dev Permissionless: only the opening that the reserve committed to is accepted. Call it once MIGRA is final.
    function activate(bytes32 opening) external {
        _epoch();
        if (!GlauxActivation.reveal(GlauxState.loadWord(G.INIT_POLICY_SLOT), opening)) {
            revert GlauxActivation.NotActivated();
        }
    }

    /// @notice Install the operating key of the current epoch and advance the authority generation, which drops the
    /// queue and every outstanding ticket. Only the account itself can call it: in PQ mode, a reserve spend.
    function setAuthority(bytes32 authority) external {
        uint32 epoch = _reserve();
        if (authority == bytes32(0)) revert InvalidAuthority();
        bytes32 generationSlot = _slot(GENERATION_TAG, epoch);
        uint256 generation = uint256(_load(generationSlot));
        if (generation == type(uint64).max) revert G.Overflow();
        _store(generationSlot, bytes32(generation + 1));
        _store(_slot(AUTHORITY_TAG, epoch), authority);
        emit AuthoritySet(epoch, generation + 1, authority);
    }

    /// @notice Freeze every spend from the reserve.
    function emergencyFreeze() external {
        _setFrozen(_reserve(), true);
    }

    /// @notice Lift a freeze. Only the reserve can lift it; a module epoch bump also drops it.
    function unfreeze() external {
        _setFrozen(_reserve(), false);
    }

    /// @notice Cancel a queued large spend from the reserve.
    function cancelLargeSpend(uint256 id) external {
        _cancel(_reserve(), id);
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice The digest that the operating key signs for `callData` at `nonce`, under the live epoch and
    /// generation.
    function operationDigest(
        uint256 nonce,
        bytes calldata callData,
        bytes32 accountGasLimits,
        uint256 preVerificationGas,
        bytes32 gasFees,
        bytes calldata paymasterAndData,
        uint48 validUntil
    ) external view returns (bytes32) {
        bytes32 gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees));
        return _digest(_epoch(), nonce, keccak256(callData), gasHash, keccak256(paymasterAndData), validUntil);
    }

    /// @notice The EIP-712 digest of a policy operation.
    function hashPolicyOperation(PolicyOperation calldata o) external view returns (bytes32) {
        return _hash(o);
    }

    /// @notice The live epoch, generation, operating key and freeze flag.
    function policyState()
        external
        view
        returns (uint32 moduleEpoch, uint64 authorityGeneration, bytes32 authority, bool frozen)
    {
        moduleEpoch = _epoch();
        authorityGeneration = uint64(_generation(moduleEpoch));
        authority = _load(_slot(AUTHORITY_TAG, moduleEpoch));
        frozen = _frozen(moduleEpoch);
    }

    /// @notice A queued large spend under the live epoch and generation: its calls hash and earliest execution time.
    function largeSpend(uint256 id) external view returns (bytes32 callsHash, uint256 eta) {
        bytes32 base = _queue(_epoch(), id);
        return (_load(base), uint256(_load(_next(base))));
    }

    /// @notice The installed rule table.
    function installedRules() external view returns (PolicyRule[] memory) {
        return _rules();
    }

    // ------------------------------------------------------------------------------------------ validation

    function _validate(PackedUserOperation calldata op) private returns (uint256) {
        uint32 epoch = _epoch();
        (uint256 kind, uint256 maxOpFee) = _checkOperation(op, epoch);
        bytes32 authority = _load(_slot(AUTHORITY_TAG, epoch));
        if (authority == bytes32(0)) revert NotConfigured();
        if (op.signature.length < 6) return 1;
        uint48 validUntil = uint48(bytes6(op.signature[:6]));
        bytes32 callDataHash = keccak256(op.callData);
        bytes32 gasHash = keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees));
        bytes32 digest = _digest(epoch, op.nonce, callDataHash, gasHash, keccak256(op.paymasterAndData), validUntil);
        if (validUntil == 0 || !_verify(digest, authority, op.signature[6:])) return 1;
        uint256 validAfter;
        if (kind == EXECUTE) {
            uint256 id = abi.decode(op.callData[8:], (uint256));
            bytes32 base = _queue(epoch, id);
            validAfter = uint256(_load(_next(base)));
            if (validAfter == 0) revert UnknownSpend();
            uint256 end = validAfter + EXPIRY;
            if (end < validUntil) validUntil = uint48(end);
            if (validAfter > validUntil) revert NotExecutable();
        }
        if (kind == FREEZE) {
            _setFrozen(epoch, true);
        } else if (maxOpFee != 0) {
            uint256 release = _debitFee(_feeRing(epoch, kind), maxOpFee, validUntil);
            if (release > validAfter) validAfter = release;
        }
        _tstore(_ticket(epoch, op.nonce, callDataHash), 1);
        return (validAfter << 208) | (uint256(validUntil) << 160);
    }

    function _checkOperation(PackedUserOperation calldata op, uint32 epoch)
        private
        view
        returns (uint256 kind, uint256 maxOpFee)
    {
        if (
            op.sender != address(this) || op.initCode.length != 0
                || bytes4(op.callData) != GlauxPqPolicyModule.executeUserOp.selector
        ) revert InvalidOperation();
        bool sponsored = op.paymasterAndData.length != 0;
        // EntryPoint v0.7 reads a 52-byte header and treats address(0) as self-funded.
        if (sponsored && (op.paymasterAndData.length < 52 || bytes20(op.paymasterAndData[:20]) == bytes20(0))) {
            revert InvalidOperation();
        }
        kind = _admit(epoch, op.callData[4:]);
        uint256 price = uint128(uint256(op.gasFees));
        if (price != 0) {
            uint256 budget = MAX_FEE_WEI / price;
            uint256 limits = uint256(op.accountGasLimits);
            uint256 gas = (limits >> 128) + uint128(limits);
            if (gas > budget || op.preVerificationGas > budget - gas) revert FeeCapExceeded();
            // Apply the per-operation ceiling to the account gas fields in either funding mode.
            if (!sponsored) maxOpFee = (gas + op.preVerificationGas) * price;
        }
    }

    /// @dev The kind of the action. Only cancellations of existing proposals stay open while frozen.
    function _admit(uint32 epoch, bytes calldata inner) private view returns (uint256 kind) {
        bytes4 sel = bytes4(inner);
        if (sel == IGlauxPqPolicyActions.emergencyFreeze.selector) {
            if (_frozen(epoch)) revert Frozen();
            return FREEZE;
        }
        if (sel == IGlauxPqPolicyActions.cancelLargeSpend.selector) {
            if (inner.length != 36) revert InvalidOperation();
            uint256 id = abi.decode(inner[4:], (uint256));
            if (_load(_queue(epoch, id)) == bytes32(0)) revert UnknownSpend();
            return CANCEL;
        }
        if (sel == IGlauxPqPolicyActions.spend.selector) {
            kind = SPEND;
        } else if (sel == IGlauxPqPolicyActions.proposeLargeSpend.selector) {
            kind = PROPOSE;
        } else if (sel == IGlauxPqPolicyActions.executeLargeSpend.selector) {
            kind = EXECUTE;
        } else {
            revert UnsupportedAction();
        }
        if (_frozen(epoch)) revert Frozen();
    }

    function _verify(bytes32 digest, bytes32 authority, bytes calldata proof) private view returns (bool) {
        if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH)) return false;
        (bool ok, bytes memory ret) = VERIFIER.staticcall(
            abi.encodeWithSelector(IPqPolicyVerifier.verifyPolicyOperation.selector, digest, authority, proof)
        );
        return ok && ret.length == 32 && bytes32(ret) == bytes32(IPqPolicyVerifier.verifyPolicyOperation.selector);
    }

    // ------------------------------------------------------------------------------------------ actions

    /// @dev Each call is checked just before it runs, so a revocation earlier in the batch can clear an allowance.
    /// Capped runs debit the aggregate row of the asset and the row of the counterparty. A revocation
    /// (`approve(spender, 0)`) is never capped.
    function _run(uint32 epoch, PolicyCall[] memory calls, bool capped) private {
        PolicyRule[] memory table = _rules();
        for (uint256 i; i < calls.length; ++i) {
            PolicyCall memory item = calls[i];
            Leg memory leg = _classify(item);
            if (!capped) {
                _checkLargeLeg(table, leg);
            } else if (leg.approval && leg.amount == 0) {
                _checkAllowed(table, leg);
                _revoke(epoch, leg);
            } else {
                if (
                    leg.approval
                        && (_reservation(epoch, leg) != 0
                            || IERC20Allowance(leg.asset).allowance(address(this), leg.counterparty) != 0)
                ) revert ApprovalOutstanding();
                _charge(epoch, table, leg);
            }
            (bool ok, bytes memory ret) = item.target.call{value: item.value}(item.data);
            if (!ok || (item.data.length != 0 && ret.length != 0 && (ret.length != 32 || uint256(bytes32(ret)) != 1))) {
                revert CallFailed(i);
            }
        }
    }

    /// @dev Queue a spend above the caps. The id is the nonce of the proposing operation, unique per account.
    function _propose(uint32 epoch, uint256 id, PolicyCall[] memory calls) private {
        _requireCount(calls);
        PolicyRule[] memory table = _rules();
        for (uint256 i; i < calls.length; ++i) {
            _checkLargeLeg(table, _classify(calls[i]));
        }
        bytes32 callsHash = keccak256(abi.encode(calls));
        if (block.timestamp > type(uint48).max - DELAY - EXPIRY) revert G.Overflow();
        uint256 eta = block.timestamp + DELAY;
        bytes32 base = _queue(epoch, id);
        _store(base, callsHash);
        _store(_next(base), bytes32(eta));
        emit LargeSpendProposed(epoch, id, callsHash, eta);
    }

    function _checkLargeLeg(PolicyRule[] memory table, Leg memory leg) private pure {
        if (leg.approval) revert UnsupportedCall();
        _checkAllowed(table, leg);
    }

    function _checkAllowed(PolicyRule[] memory table, Leg memory leg) private pure {
        _find(table, leg.asset, address(0));
        _find(table, leg.asset, leg.counterparty);
    }

    function _executeLarge(uint32 epoch, uint256 id, PolicyCall[] memory calls) private {
        bytes32 base = _queue(epoch, id);
        uint256 eta = uint256(_load(_next(base)));
        if (_load(base) != keccak256(abi.encode(calls))) revert UnknownSpend();
        if (block.timestamp < eta || block.timestamp > eta + EXPIRY) revert NotExecutable();
        _store(base, bytes32(0));
        _store(_next(base), bytes32(0));
        emit LargeSpendExecuted(epoch, id);
        _run(epoch, calls, false);
    }

    function _cancel(uint32 epoch, uint256 id) private {
        bytes32 base = _queue(epoch, id);
        if (_load(base) == bytes32(0)) revert UnknownSpend();
        _store(base, bytes32(0));
        _store(_next(base), bytes32(0));
        emit LargeSpendCancelled(epoch, id);
    }

    function _setFrozen(uint32 epoch, bool frozen) private {
        _store(_slot(FROZEN_TAG, epoch), frozen ? bytes32(uint256(1)) : bytes32(0));
        emit FreezeSet(epoch, frozen);
    }

    function _requireCount(PolicyCall[] memory calls) private pure {
        if (calls.length == 0 || calls.length > MAX_CALLS) revert InvalidCalls();
    }

    /// @dev Native ether is a call with empty data. A token call is exactly `transfer` or `approve` with clean
    /// arguments and no value. No call may target the account or a zero counterparty.
    function _classify(PolicyCall memory item) private view returns (Leg memory leg) {
        bytes memory data = item.data;
        if (data.length == 0) {
            leg.counterparty = item.target;
            leg.amount = item.value;
        } else {
            bytes4 sel;
            uint256 who;
            uint256 amount;
            // Words past a short buffer are only read; the length check below rejects them.
            assembly {
                sel := and(mload(add(data, 32)), shl(224, 0xffffffff))
                who := mload(add(data, 36))
                amount := mload(add(data, 68))
            }
            if (
                item.target.code.length == 0 || item.value != 0 || data.length != 68
                    || (sel != TRANSFER && sel != APPROVE) || who >> 160 != 0
            ) revert UnsupportedCall();
            leg = Leg(item.target, address(uint160(who)), amount, sel == APPROVE);
        }
        if (item.target == address(this) || leg.counterparty == address(0)) revert UnsupportedCall();
    }

    // ------------------------------------------------------------------------------------------ windows

    function _charge(uint32 epoch, PolicyRule[] memory table, Leg memory leg) private {
        uint256 aggregate = _window(epoch, leg.asset, address(0));
        uint256 pair = _window(epoch, leg.asset, leg.counterparty);
        uint256 a = _debitRing(aggregate, table[_find(table, leg.asset, address(0))].dailyCap, leg.amount, leg.approval);
        uint256 b =
            _debitRing(pair, table[_find(table, leg.asset, leg.counterparty)].dailyCap, leg.amount, leg.approval);
        // The extra word after the pair ring holds both indices. Zero denotes no reservation.
        if (leg.approval) _store(bytes32(pair + RING), bytes32(1 + a * RING + b));
    }

    function _reservation(uint32 epoch, Leg memory leg) private view returns (uint256) {
        return uint256(_load(bytes32(_window(epoch, leg.asset, leg.counterparty) + RING)));
    }

    /// @dev Convert both reservations in place, even when both rings are full. The spender could have drawn
    /// the entire allowance just before revocation, so the charge starts now.
    function _revoke(uint32 epoch, Leg memory leg) private {
        uint256 location = _reservation(epoch, leg);
        if (location == 0) return;
        uint256 pair = _window(epoch, leg.asset, leg.counterparty);
        bytes32 local = bytes32(pair + (location - 1) % RING);
        bytes32 aggregate = bytes32(_window(epoch, leg.asset, address(0)) + (location - 1) / RING);
        bytes32 entry = bytes32((block.timestamp << 192) | uint192(uint256(_load(local))));
        _store(local, entry);
        _store(aggregate, entry);
        _store(bytes32(pair + RING), bytes32(0));
    }

    /// @dev Execution only. Asset rings pack a timestamp and a 192-bit amount.
    function _debitRing(uint256 base, uint256 remaining, uint256 amount, bool approval) private returns (uint256 free) {
        free = RING;
        for (uint256 i; i < RING; ++i) {
            uint256 entry = uint256(_load(bytes32(base + i)));
            uint256 timestamp = entry >> 192;
            if (entry != 0 && (timestamp == RESERVED_TIMESTAMP || timestamp + WINDOW > block.timestamp)) {
                remaining -= uint192(entry);
            } else {
                free = i;
            }
        }
        if (amount > remaining) revert WindowCapExceeded();
        if (free == RING) revert WindowFull();
        uint256 stamp = approval ? RESERVED_TIMESTAMP : block.timestamp;
        _store(bytes32(base + free), bytes32((stamp << 192) | amount));
    }

    /// @dev Reserve the full uint256 fee through WINDOW after the latest possible inclusion. Reuse an
    /// occupied slot only if necessary, earliest expiry first. The EntryPoint must enforce the last release
    /// as a lower bound, so no fee is forgotten early even if deadlines arrive out of order.
    function _debitFee(uint256 base, uint256 amount, uint256 validUntil) private returns (uint256 release) {
        uint256 remaining = MAX_PERIOD_FEE_WEI;
        uint256 free = RING;
        uint256[RING] memory expires;
        for (uint256 i; i < RING; ++i) {
            uint256 fee = uint256(_load(bytes32(base + i)));
            if (fee == 0) {
                free = i;
            } else {
                remaining -= fee;
                expires[i] = uint256(_load(bytes32(base + RING + i))) + WINDOW;
            }
        }
        while (free == RING || amount > remaining) {
            uint256 earliest = type(uint256).max;
            for (uint256 i; i < RING; ++i) {
                if (expires[i] != 0 && expires[i] < earliest) {
                    earliest = expires[i];
                    free = i;
                }
            }
            if (earliest > validUntil) {
                if (amount > remaining) revert FeeCapExceeded();
                revert WindowFull();
            }
            release = earliest;
            expires[free] = 0;
            remaining += uint256(_load(bytes32(base + free)));
            _store(bytes32(base + free), 0);
        }
        _store(bytes32(base + free), bytes32(amount));
        _store(bytes32(base + RING + free), bytes32(validUntil));
    }

    /// @dev The fee ring of an action kind. CANCEL sorts below SPEND and uses the emergency ring, which
    /// follows the 2 * RING words of the regular ring. Each ring is capped by MAX_PERIOD_FEE_WEI over RING entries.
    function _feeRing(uint32 epoch, uint256 kind) private view returns (uint256) {
        return uint256(_slot(FEE_RING_TAG, epoch)) + (1 - kind / SPEND) * 2 * RING;
    }

    function _find(PolicyRule[] memory table, address asset, address counterparty) private pure returns (uint256) {
        for (uint256 i; i < table.length; ++i) {
            if (table[i].asset == asset && table[i].counterparty == counterparty) return i;
        }
        revert NotAllowed();
    }

    // ------------------------------------------------------------------------------------------ commitments

    function _digest(
        uint32 epoch,
        uint256 nonce,
        bytes32 callDataHash,
        bytes32 gasHash,
        bytes32 paymasterHash,
        uint48 validUntil
    ) private view returns (bytes32) {
        PolicyOperation memory o;
        o.account = address(this);
        o.chainId = block.chainid;
        o.moduleEpoch = epoch;
        o.authorityGeneration = uint64(_generation(epoch));
        o.nonce = nonce;
        o.callDataHash = callDataHash;
        o.gasHash = gasHash;
        o.paymasterHash = paymasterHash;
        o.validUntil = validUntil;
        return _hash(o);
    }

    function _hash(PolicyOperation memory o) private view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked("\x19\x01", POLICY_DOMAIN_SEPARATOR, keccak256(abi.encode(POLICY_OP_TYPEHASH, o)))
            );
    }

    function _ticket(uint32 epoch, uint256 nonce, bytes32 callDataHash) private view returns (bytes32) {
        return keccak256(abi.encode(TICKET_TAG, address(this), epoch, _generation(epoch), nonce, callDataHash));
    }

    function _queue(uint32 epoch, uint256 id) private view returns (bytes32) {
        return keccak256(abi.encode(QUEUE_TAG, GlauxActivation.space(epoch), _generation(epoch), id));
    }

    function _window(uint32 epoch, address asset, address counterparty) private view returns (uint256) {
        return uint256(keccak256(abi.encode(WINDOW_TAG, GlauxActivation.space(epoch), asset, counterparty)));
    }

    // ------------------------------------------------------------------------------------------ frame

    /// @dev Only the account's admissible module route reaches the body: a PQ-mode, non-upgraded account whose
    /// module record names this code.
    function _epoch() private view returns (uint32 epoch) {
        address module;
        (module, epoch) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        if (
            address(this) == SELF || module != SELF
                || GlauxState.loadState() & (G.ANCHORED | G.MODE_PQ | G.UPGRADED) != (G.ANCHORED | G.MODE_PQ)
        ) revert G.NoModule();
    }

    function _reserve() private view returns (uint32) {
        if (msg.sender != address(this)) revert Unauthorized();
        return _epoch();
    }

    function _rules() private view returns (PolicyRule[] memory) {
        address table = RULES;
        bytes memory data;
        assembly ("memory-safe") {
            let size := sub(extcodesize(table), 1)
            data := mload(0x40)
            mstore(data, size)
            extcodecopy(table, add(data, 0x20), 1, size)
            mstore(0x40, add(add(data, 0x20), and(add(size, 0x1f), not(0x1f))))
        }
        return abi.decode(data, (PolicyRule[]));
    }

    // ------------------------------------------------------------------------------------------ helpers

    function _checkRules(PolicyRule[] memory rules) private view {
        if (rules.length == 0 || rules.length > MAX_RULES) revert InvalidConfig();
        for (uint256 i; i < rules.length; ++i) {
            if (!_ruleOk(rules[i]) || (i != 0 && !_ruleBefore(rules[i - 1], rules[i]))) revert InvalidConfig();
            // The aggregate must be the first row of each strictly sorted asset group.
            if ((i == 0 || rules[i - 1].asset != rules[i].asset) && rules[i].counterparty != address(0)) {
                revert InvalidConfig();
            }
        }
    }

    function _ruleOk(PolicyRule memory r) private view returns (bool) {
        return (r.asset == address(0) || r.asset.code.length != 0) && r.dailyCap != 0 && r.dailyCap <= type(uint192).max;
    }

    function _ruleBefore(PolicyRule memory a, PolicyRule memory b) private pure returns (bool) {
        return a.asset < b.asset || (a.asset == b.asset && a.counterparty < b.counterparty);
    }

    function _generation(uint32 epoch) private view returns (uint256) {
        return uint256(_load(_slot(GENERATION_TAG, epoch)));
    }

    function _frozen(uint32 epoch) private view returns (bool) {
        return _load(_slot(FROZEN_TAG, epoch)) != bytes32(0);
    }

    function _slot(bytes32 tag, uint32 epoch) private view returns (bytes32) {
        return keccak256(abi.encode(tag, GlauxActivation.space(epoch)));
    }

    function _next(bytes32 slot) private pure returns (bytes32) {
        return bytes32(uint256(slot) + 1);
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
