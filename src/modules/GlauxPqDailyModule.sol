// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxActivation} from "../lib/GlauxActivation.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";

/// @notice One call of a daily authorization, in execution order (`AuthorizedCall` of the wallet SDK).
struct DailyCall {
    address target;
    uint256 value;
    bytes data;
}

/// @notice One signed limit (`AssetLimit` of the wallet SDK). The zero token with the zero action is native ether.
struct DailyAssetLimit {
    address token;
    bytes4 action;
    address counterparty;
    uint256 maxAmount;
}

/// @notice One installed rule: the key of a signed limit, its per-operation ceiling and the period budget of the token.
struct DailyRule {
    address token;
    bytes4 action;
    address counterparty;
    uint256 maxAmount;
    uint256 periodCap;
}

/// @notice Execution payload. The digest also binds the operation's packed gas fields and paymaster data.
struct DailyPayload {
    uint64 nonce;
    uint40 validUntil;
    uint256 maxFeeWei;
    DailyCall[] calls;
    DailyAssetLimit[] limits;
}

/// @notice The EIP-712 statement for a daily authorization.
struct DailyAuthorization {
    address account;
    uint256 chainId;
    uint32 moduleEpoch;
    uint64 signerGeneration;
    uint256 nonce;
    bytes32 callsHash;
    bytes32 limitsHash;
    bytes32 policyHash;
    bytes32 gasHash;
    bytes32 paymasterHash;
    uint256 maxFeeWei;
    uint48 validUntil;
}

/// @notice The deployment parameters of a daily module.
struct DailyConfig {
    address verifier;
    address aggregator;
    uint32 schemeId;
    uint256 threshold;
    uint256 period;
    uint256 maxFeeWei;
    uint256 maxPeriodFeeWei;
}

/// @notice A direct verifier of a daily signature quorum.
/// @dev It returns its own selector when at least `threshold` distinct enrolled keys of `keyIds` signed `digest`
/// under the profile `schemeId`, and anything else otherwise. The module accepts exactly one 32-byte word.
interface IDailyPqVerifier {
    function verifyDailyAuthorization(
        uint32 schemeId,
        bytes32 digest,
        bytes32[] calldata keyIds,
        uint256 threshold,
        bytes calldata proof
    ) external view returns (bytes4);
}

interface IDailyAllowance {
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @notice Inert rule table: its runtime code is `0x00 || abi.encode(DailyRule[])`. The leading STOP makes any call
/// a no-op, and the table is read with EXTCODECOPY, not from storage.
contract PqDailyRulesCode {
    constructor(bytes memory table) {
        bytes memory code = abi.encodePacked(hex"00", table);
        assembly ("memory-safe") {
            return(add(code, 32), mload(code))
        }
    }
}

/// @notice Post-quantum daily authorization for a capped spending account in PQ mode.
/// @dev Runs by DELEGATECALL from the frozen account's module route. The account forwards `validateUserOp` from the
/// EntryPoint and every non-compact selector. The EIP-712 statement is verified directly by the pinned verifier or, in a batch, by the pinned aggregator. Successful
/// validation leaves a one-use transient ticket over (account, moduleEpoch, authorityGeneration, nonce, callsHash),
/// which only the EntryPoint can consume. Every persistent word lives under a `glaux.pqDaily.*` namespace keyed by
/// the module epoch. A module change by the reserve therefore drops the signer set, the generation and the budgets.
/// On an account that reached PQ mode through MIGRA the namespace also depends on the opening of `initPolicyHash`, and
/// the module is inert until `activate` reveals it. See GlauxActivation.
contract GlauxPqDailyModule {
    struct Leg {
        address token;
        bytes4 action;
        address counterparty;
        uint256 amount;
    }

    struct Check {
        uint32 epoch;
        uint64 nonce;
        uint40 validUntil;
        bytes32 callsHash;
        bytes32 gasHash;
        bytes32 paymasterHash;
        uint256 maxOpFee;
        bytes32 digest;
        bytes32 root;
    }

    bytes32 public constant DAILY_AUTH_TYPEHASH = keccak256(
        "DailyAuthorization(address account,uint256 chainId,uint32 moduleEpoch,uint64 signerGeneration,uint256 nonce,"
        "bytes32 callsHash,bytes32 limitsHash,bytes32 policyHash,bytes32 gasHash,bytes32 paymasterHash,"
        "uint256 maxFeeWei,uint48 validUntil)"
    );
    uint256 public constant MAX_SIGNERS = 4;
    uint256 public constant MAX_RULES = 16;
    uint256 public constant MAX_CALLS = 8;

    bytes1 private constant DIRECT = 0x00;
    bytes1 private constant AGGREGATED = 0x01;
    bytes4 private constant TRANSFER = 0xa9059cbb;
    bytes4 private constant APPROVE = 0x095ea7b3;

    bytes32 private constant ROOT_TAG = keccak256("glaux.pqDaily.signerSetRoot");
    bytes32 private constant GENERATION_TAG = keccak256("glaux.pqDaily.authorityGeneration");
    bytes32 private constant FEE_PERIOD_TAG = keccak256("glaux.pqDaily.feePeriod");
    bytes32 private constant FEE_SPENT_TAG = keccak256("glaux.pqDaily.feeSpent");
    bytes32 private constant SPENT_TAG = keccak256("glaux.pqDaily.spent");
    bytes32 private constant APPROVAL_TAG = keccak256("glaux.pqDaily.approval");
    bytes32 private constant TICKET_TAG = keccak256("glaux.pqDaily.ticket");
    bytes32 private constant POLICY_TAG = keccak256("glaux.pqDaily.policy.v1");

    bytes32 public immutable DAILY_DOMAIN_SEPARATOR;
    address public immutable VERIFIER;
    address public immutable AGGREGATOR;
    uint32 public immutable SCHEME_ID;
    uint256 public immutable THRESHOLD;
    uint256 public immutable PERIOD;
    uint256 public immutable MAX_FEE_WEI;
    uint256 public immutable MAX_PERIOD_FEE_WEI;
    address public immutable RULES;
    address private immutable SELF;
    bytes32 private immutable VERIFIER_HASH;
    bytes32 private immutable AGGREGATOR_HASH;
    bytes32 private immutable POLICY_BASE;

    event DailySignersSet(uint32 indexed moduleEpoch, uint256 authorityGeneration, bytes32 signerSetRoot);

    error Unauthorized();
    error InvalidConfig();
    error InvalidOperation();
    error NotConfigured();
    error FeeCapExceeded();
    error InvalidLimits();
    error UnsupportedCall();
    error NotAllowed();
    error LimitExceeded();
    error InvalidTicket();
    error PeriodLimitExceeded();
    error ApprovalOutstanding();
    error CallFailed(uint256 index);
    error InvalidSignerSet();

    /// @param config Verifier and optional aggregator (both pinned by code hash), scheme, quorum, period, fee caps.
    /// @param rules At most `MAX_RULES` rules, strictly ascending by (token, action, counterparty). All rows for
    /// the same token must specify the same period cap.
    constructor(DailyConfig memory config, DailyRule[] memory rules) {
        address verifier = config.verifier;
        address aggregator = config.aggregator;
        if (
            !GlauxState.admissible(verifier, verifier.codehash)
                || (aggregator != address(0) && !GlauxState.admissible(aggregator, aggregator.codehash))
                || config.threshold == 0 || config.threshold > MAX_SIGNERS || config.period == 0 || rules.length == 0
                || rules.length > MAX_RULES
        ) revert InvalidConfig();
        if (config.maxFeeWei == 0 || config.maxPeriodFeeWei < config.maxFeeWei) revert InvalidConfig();
        for (uint256 i; i < rules.length; ++i) {
            if (!_ruleOk(rules[i])) revert InvalidConfig();
            if (i != 0) {
                DailyRule memory prev = rules[i - 1];
                if (
                    !_ruleBefore(prev, rules[i])
                        || (prev.token == rules[i].token && prev.periodCap != rules[i].periodCap)
                ) {
                    revert InvalidConfig();
                }
            }
        }
        bytes memory table = abi.encode(rules);
        SELF = address(this);
        VERIFIER = verifier;
        VERIFIER_HASH = verifier.codehash;
        AGGREGATOR = aggregator;
        AGGREGATOR_HASH = aggregator.codehash;
        SCHEME_ID = config.schemeId;
        THRESHOLD = config.threshold;
        PERIOD = config.period;
        MAX_FEE_WEI = config.maxFeeWei;
        MAX_PERIOD_FEE_WEI = config.maxPeriodFeeWei;
        RULES = address(new PqDailyRulesCode(table));
        DAILY_DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version)"),
                keccak256("GlauxDailyAuthorization"),
                keccak256("1")
            )
        );
        POLICY_BASE = keccak256(
            abi.encode(POLICY_TAG, address(this), config, verifier.codehash, aggregator.codehash, keccak256(table))
        );
    }

    // ------------------------------------------------------------------------------------------ ERC-4337

    /// @notice Validate a daily operation. Policy violations revert; a failed signature or proof returns 1.
    /// @dev For a nonzero self-funded fee, sign an expiry in the intended budget period. The EntryPoint
    /// enforces that period's start through the signed expiry, inclusive. This binds the debit to the actual
    /// period without TIMESTAMP during validation (ERC-7562 OP-011). Only execution reads the time for asset caps.
    /// @return validationData Direct (0) or aggregator in bits 0..159, signed expiry in 160..207 and the
    /// fee period start in 208..255 (zero for sponsored or zero-price operations).
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        Check memory c = _check(op);
        validationData = _verdict(op.signature, c.digest, c.root);
        if (validationData == 1) return 1;
        if (c.maxOpFee != 0) {
            uint256 period = c.validUntil / PERIOD;
            _debitFee(c.epoch, c.maxOpFee, period);
            validationData |= (period * PERIOD) << 208;
        }
        if (missingAccountFunds != 0) {
            // The EntryPoint checks the resulting deposit.
            (bool paid,) = payable(G.ENTRYPOINT).call{value: missingAccountFunds}("");
            (paid);
        }
        _tstore(_ticket(c.epoch, c.nonce, c.callsHash), 1);
        validationData |= uint256(c.validUntil) << 160;
    }

    /// @notice Execute a validated daily operation. The ticket is recomputed from the live epoch and generation and
    /// consumed once. Every period budget is debited before the first call.
    function executeDaily(DailyPayload calldata) external {
        if (msg.sender != G.ENTRYPOINT) revert Unauthorized();
        uint32 epoch = _epoch();
        DailyPayload memory p = _payload(msg.data);
        bytes32 ticket = _ticket(epoch, p.nonce, keccak256(abi.encode(p.calls)));
        if (_tload(ticket) != 1) revert InvalidTicket();
        _tstore(ticket, 0);
        DailyRule[] memory table = _rules();
        uint256 n = p.calls.length;
        for (uint256 i; i < n; ++i) {
            Leg memory leg = _classify(p.calls[i]);
            _debit(epoch, leg, table[_findRule(table, leg)].periodCap);
        }
        for (uint256 i; i < n; ++i) {
            DailyCall memory item = p.calls[i];
            if (item.data.length != 0 && item.target.code.length == 0) revert UnsupportedCall();
            if (bytes4(item.data) == APPROVE) {
                Leg memory leg = _classify(item);
                if (leg.amount != 0 && IDailyAllowance(leg.token).allowance(address(this), leg.counterparty) != 0) {
                    revert ApprovalOutstanding();
                }
            }
            (bool ok, bytes memory ret) = item.target.call{value: item.value}(item.data);
            if (!ok || (item.data.length != 0 && ret.length != 0 && (ret.length != 32 || uint256(bytes32(ret)) != 1))) {
                revert CallFailed(i);
            }
        }
    }

    // ------------------------------------------------------------------------------------------ reserve

    /// @notice Reveal the opening of `initPolicyHash` on a migrated account, before the first `setDailySigners`.
    /// @dev Permissionless: only the opening that the reserve committed to is accepted. Call it once MIGRA is final.
    function activate(bytes32 opening) external {
        _epoch();
        if (!GlauxActivation.reveal(GlauxState.loadWord(G.INIT_POLICY_SLOT), opening)) {
            revert GlauxActivation.NotActivated();
        }
    }

    /// @notice Install the signer set of the current epoch and advance the authority generation, which invalidates
    /// every outstanding authorization and ticket. Only the account itself can call it, which in PQ mode means a
    /// call inside a reserve SLH-DSA spend.
    /// @param keyIds Between `THRESHOLD` and `MAX_SIGNERS` nonzero key ids, strictly ascending.
    function setDailySigners(bytes32[] calldata keyIds) external {
        if (msg.sender != address(this)) revert Unauthorized();
        uint32 epoch = _epoch();
        uint256 n = keyIds.length;
        if (n < THRESHOLD || n > MAX_SIGNERS || keyIds[0] == bytes32(0)) revert InvalidSignerSet();
        for (uint256 i = 1; i < n; ++i) {
            if (keyIds[i - 1] >= keyIds[i]) revert InvalidSignerSet();
        }
        bytes32 generationSlot = _slot(GENERATION_TAG, epoch);
        uint256 generation = uint256(_load(generationSlot));
        if (generation == type(uint64).max) revert G.Overflow();
        bytes32 root = keccak256(abi.encode(keyIds));
        _store(generationSlot, bytes32(generation + 1));
        _store(_slot(ROOT_TAG, epoch), root);
        emit DailySignersSet(epoch, generation + 1, root);
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice The digest that the signers approve for `callData`, and the signer-set root it binds. A prover
    /// derives the statement of an aggregate from it.
    function dailyAuthorization(
        bytes calldata callData,
        bytes32 accountGasLimits,
        uint256 preVerificationGas,
        bytes32 gasFees,
        bytes calldata paymasterAndData
    ) external view returns (bytes32 digest, bytes32 root) {
        Check memory c;
        c.epoch = _epoch();
        c.gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees));
        c.paymasterHash = keccak256(paymasterAndData);
        DailyPayload memory p = _payload(callData);
        c.root = _load(_slot(ROOT_TAG, c.epoch));
        _digestOf(c, p);
        return (c.digest, c.root);
    }

    /// @notice The active policy hash: the pinned identities and rules under the current authority generation.
    function policyHash() external view returns (bytes32) {
        return _policyHash(_epoch());
    }

    /// @notice The EIP-712 digest of an authorization, as `hashDailyAuthorization` of the wallet SDK computes it.
    function hashDailyAuthorization(DailyAuthorization calldata a) external view returns (bytes32) {
        return _hash(a);
    }

    /// @notice The installed rule table.
    function installedRules() external view returns (DailyRule[] memory) {
        return _rules();
    }

    // ------------------------------------------------------------------------------------------ validation

    function _check(PackedUserOperation calldata op) private view returns (Check memory c) {
        c.epoch = _epoch();
        if (op.sender != address(this) || op.initCode.length != 0) revert InvalidOperation();
        bool sponsored = op.paymasterAndData.length != 0;
        // EntryPoint v0.7 reads a 52-byte header and treats address(0) as self-funded.
        if (sponsored && (op.paymasterAndData.length < 52 || bytes20(op.paymasterAndData[:20]) == bytes20(0))) {
            revert InvalidOperation();
        }
        DailyPayload memory p = _payload(op.callData);
        if (
            p.nonce != op.nonce || p.validUntil == 0 || p.calls.length == 0 || p.calls.length > MAX_CALLS
                || keccak256(op.callData)
                    != keccak256(abi.encodeWithSelector(GlauxPqDailyModule.executeDaily.selector, p))
        ) revert InvalidOperation();
        c.root = _load(_slot(ROOT_TAG, c.epoch));
        if (c.root == bytes32(0)) revert NotConfigured();
        if (p.maxFeeWei > MAX_FEE_WEI) revert FeeCapExceeded();
        uint256 price = uint128(uint256(op.gasFees));
        if (price != 0) {
            // Compare in gas units so neither the sum nor the product can overflow.
            uint256 budget = p.maxFeeWei / price;
            uint256 limits = uint256(op.accountGasLimits);
            uint256 gas = (limits >> 128) + uint128(limits);
            if (gas > budget || op.preVerificationGas > budget - gas) revert FeeCapExceeded();
            // Apply the signed ceiling to the account gas fields in either funding mode.
            if (!sponsored) c.maxOpFee = (gas + op.preVerificationGas) * price;
        }
        c.gasHash = keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees));
        c.paymasterHash = keccak256(op.paymasterAndData);
        _checkLimits(p.calls, p.limits);
        _digestOf(c, p);
    }

    function _debitFee(uint32 epoch, uint256 amount, uint256 period) private {
        bytes32 periodSlot = _slot(FEE_PERIOD_TAG, epoch);
        bytes32 spentSlot = _slot(FEE_SPENT_TAG, epoch);
        uint256 spent = uint256(_load(periodSlot)) == period ? uint256(_load(spentSlot)) : 0;
        if (amount > MAX_PERIOD_FEE_WEI - spent) revert FeeCapExceeded();
        _store(periodSlot, bytes32(period));
        _store(spentSlot, bytes32(spent + amount));
    }

    /// @dev 1 for a failed signature or proof, 0 for a direct quorum, the pinned aggregator for an aggregate.
    function _verdict(bytes calldata sig, bytes32 digest, bytes32 root) private view returns (uint256) {
        if (sig.length == 1 && sig[0] == AGGREGATED) {
            // EntryPoint calls whatever code sits at the returned address: refuse a changed or delegated aggregator.
            if (!GlauxState.admissible(AGGREGATOR, AGGREGATOR_HASH)) return 1;
            return uint160(AGGREGATOR);
        }
        if (sig.length == 0 || sig[0] != DIRECT || !_direct(digest, root, sig[1:])) return 1;
        return 0;
    }

    /// @dev Witness: abi.encode(bytes32[] keyIds, bytes proof). The key ids must open the stored root.
    function _direct(bytes32 digest, bytes32 root, bytes calldata witness) private view returns (bool) {
        (bytes32[] memory keyIds, bytes memory proof) = abi.decode(witness, (bytes32[], bytes));
        if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH) || keccak256(abi.encode(keyIds)) != root) return false;
        (bool ok, bytes memory ret) = VERIFIER.staticcall(
            abi.encodeWithSelector(
                IDailyPqVerifier.verifyDailyAuthorization.selector, SCHEME_ID, digest, keyIds, THRESHOLD, proof
            )
        );
        return ok && ret.length == 32 && bytes32(ret) == bytes32(IDailyPqVerifier.verifyDailyAuthorization.selector);
    }

    /// @dev The signed limits are canonical, and the sum per key over the calls is within both the signed limit
    /// and the installed rule.
    function _checkLimits(DailyCall[] memory calls, DailyAssetLimit[] memory limits) private view {
        for (uint256 j = 1; j < limits.length; ++j) {
            if (!_limitBefore(limits[j - 1], limits[j])) revert InvalidLimits();
        }
        DailyRule[] memory table = _rules();
        uint256[] memory used = new uint256[](limits.length);
        for (uint256 i; i < calls.length; ++i) {
            Leg memory leg = _classify(calls[i]);
            uint256 s = _findLimit(limits, leg);
            if (
                leg.amount > limits[s].maxAmount - used[s]
                    || leg.amount > table[_findRule(table, leg)].maxAmount - used[s]
            ) {
                revert LimitExceeded();
            }
            used[s] += leg.amount;
        }
    }

    /// @dev Native ether is a call with empty data. A token call is exactly `transfer` or `approve` with clean
    /// arguments and no value. Execution checks token code before the call.
    function _classify(DailyCall memory item) private view returns (Leg memory leg) {
        bytes memory data = item.data;
        if (data.length == 0) {
            leg.counterparty = item.target;
            leg.amount = item.value;
            return leg;
        }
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
            item.target == address(this) || item.value != 0 || data.length != 68 || (sel != TRANSFER && sel != APPROVE)
                || who >> 160 != 0
        ) revert UnsupportedCall();
        leg = Leg(item.target, sel, address(uint160(who)), amount);
    }

    function _findLimit(DailyAssetLimit[] memory limits, Leg memory leg) private pure returns (uint256) {
        for (uint256 i; i < limits.length; ++i) {
            DailyAssetLimit memory l = limits[i];
            if (l.token == leg.token && l.action == leg.action && l.counterparty == leg.counterparty) return i;
        }
        revert NotAllowed();
    }

    function _findRule(DailyRule[] memory table, Leg memory leg) private pure returns (uint256) {
        for (uint256 i; i < table.length; ++i) {
            DailyRule memory r = table[i];
            if (r.token == leg.token && r.action == leg.action && r.counterparty == leg.counterparty) return i;
        }
        revert NotAllowed();
    }

    // ------------------------------------------------------------------------------------------ execution

    /// @dev A new period starts with the outstanding approvals already charged. Revoking removes the carry
    /// into future periods, but the full amount remains charged in the period of revocation.
    function _debit(uint32 epoch, Leg memory leg, uint256 cap) private {
        bytes32 base = keccak256(abi.encode(SPENT_TAG, GlauxActivation.space(epoch), leg.token));
        bytes32 next = bytes32(uint256(base) + 1);
        uint256 window = block.timestamp / PERIOD;
        bytes32 reservedSlot = bytes32(uint256(base) + 2);
        uint256 reserved = uint256(_load(reservedSlot));
        uint256 spent = uint256(_load(base)) == window ? uint256(_load(next)) : reserved;
        if (leg.amount > cap - spent) revert PeriodLimitExceeded();
        if (leg.action == APPROVE) {
            bytes32 pair =
                keccak256(abi.encode(APPROVAL_TAG, GlauxActivation.space(epoch), leg.token, leg.counterparty));
            uint256 previous = uint256(_load(pair));
            if (previous != 0 && leg.amount != 0) revert ApprovalOutstanding();
            _store(pair, bytes32(leg.amount));
            _store(reservedSlot, bytes32(reserved - previous + leg.amount));
        }
        _store(base, bytes32(window));
        _store(next, bytes32(spent + leg.amount));
    }

    // ------------------------------------------------------------------------------------------ commitments

    function _payload(bytes calldata data) private pure returns (DailyPayload memory) {
        if (bytes4(data) != GlauxPqDailyModule.executeDaily.selector) revert InvalidOperation();
        return abi.decode(data[4:], (DailyPayload));
    }

    function _digestOf(Check memory c, DailyPayload memory p) private view {
        c.nonce = p.nonce;
        c.validUntil = p.validUntil;
        c.callsHash = keccak256(abi.encode(p.calls));
        DailyAuthorization memory a;
        a.account = address(this);
        a.chainId = block.chainid;
        a.policyHash = _policyHash(c.epoch);
        a.moduleEpoch = c.epoch;
        a.signerGeneration = uint64(uint256(_load(_slot(GENERATION_TAG, c.epoch))));
        a.gasHash = c.gasHash;
        a.paymasterHash = c.paymasterHash;
        a.nonce = c.nonce;
        a.validUntil = c.validUntil;
        a.callsHash = c.callsHash;
        a.limitsHash = keccak256(abi.encode(p.limits));
        a.maxFeeWei = p.maxFeeWei;
        c.digest = _hash(a);
    }

    function _hash(DailyAuthorization memory a) private view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked("\x19\x01", DAILY_DOMAIN_SEPARATOR, keccak256(abi.encode(DAILY_AUTH_TYPEHASH, a)))
            );
    }

    function _policyHash(uint32 epoch) private view returns (bytes32) {
        return keccak256(abi.encode(POLICY_BASE, _load(_slot(GENERATION_TAG, epoch))));
    }

    function _ticket(uint32 epoch, uint64 nonce, bytes32 callsHash) private view returns (bytes32) {
        return
            keccak256(
                abi.encode(TICKET_TAG, address(this), epoch, _load(_slot(GENERATION_TAG, epoch)), nonce, callsHash)
            );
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

    function _rules() private view returns (DailyRule[] memory) {
        address table = RULES;
        bytes memory data;
        assembly ("memory-safe") {
            let size := sub(extcodesize(table), 1)
            data := mload(0x40)
            mstore(data, size)
            extcodecopy(table, add(data, 0x20), 1, size)
            mstore(0x40, add(add(data, 0x20), and(add(size, 0x1f), not(0x1f))))
        }
        return abi.decode(data, (DailyRule[]));
    }

    // ------------------------------------------------------------------------------------------ helpers

    function _ruleOk(DailyRule memory r) private view returns (bool) {
        bool native = r.token == address(0) && r.action == bytes4(0);
        bool token = r.token.code.length != 0 && (r.action == TRANSFER || r.action == APPROVE);
        return (native || token) && r.counterparty != address(0) && r.maxAmount != 0 && r.maxAmount <= r.periodCap;
    }

    function _ruleBefore(DailyRule memory a, DailyRule memory b) private pure returns (bool) {
        return _before(_head(a.token, a.action), a.counterparty, _head(b.token, b.action), b.counterparty);
    }

    function _limitBefore(DailyAssetLimit memory a, DailyAssetLimit memory b) private pure returns (bool) {
        return _before(_head(a.token, a.action), a.counterparty, _head(b.token, b.action), b.counterparty);
    }

    function _head(address token, bytes4 action) private pure returns (uint256) {
        return (uint256(uint160(token)) << 32) | uint32(action);
    }

    function _before(uint256 headA, address counterpartyA, uint256 headB, address counterpartyB)
        private
        pure
        returns (bool)
    {
        return headA < headB || (headA == headB && counterpartyA < counterpartyB);
    }

    function _slot(bytes32 tag, uint32 epoch) private view returns (bytes32) {
        return keccak256(abi.encode(tag, GlauxActivation.space(epoch)));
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
