// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef, Rng} from "../lib/GlauxEncoder.sol";

// Opt-in personal self-custody anti-theft policy vault on real frozen v0.6.0 GlauxAccount clones in MODE_PQ and
// EntryPoint v0.7. A daily hot key spends inside per-asset and per-counterparty rolling 24h caps, queues larger
// spends behind a delay, and can freeze the vault. The PQ reserve of the account keeps every override: it cancels,
// freezes and re-keys through SEL_PQ_SPEND self-calls, bumps or clears the module through SEL_PQ_MODULE, and spends
// directly through SEL_PQ_SPEND whatever the module, its freeze or its absence.

uint256 constant EIP170_LIMIT = 24_576;
address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
// Test contracts deploy the module from its artifact, so none embeds its creation code.
string constant POLICY_ARTIFACT = "GlauxPqPolicyVault.t.sol:GlauxPqPolicyModule";

uint256 constant DAILY_VERIFICATION_GAS = 500_000;
uint256 constant DAILY_CALL_GAS = 500_000;
uint256 constant DAILY_PRE_VERIFICATION_GAS = 60_000;
uint128 constant DAILY_GAS_PRICE = 1 gwei;
uint256 constant DAILY_GAS_BUDGET = DAILY_VERIFICATION_GAS + DAILY_CALL_GAS + DAILY_PRE_VERIFICATION_GAS;
uint256 constant MAX_FEE_WEI = DAILY_GAS_BUDGET * DAILY_GAS_PRICE;

uint256 constant ETH_ASSET_CAP = 1 ether;
uint256 constant ETH_PAYEE_CAP = 0.75 ether;
uint256 constant TOKEN_ASSET_CAP = 1_500;
uint256 constant TOKEN_TRANSFER_CAP = 1_000;
uint256 constant TOKEN_APPROVE_CAP = 500;

address constant PAYEE = address(0x9A7EE1);
address constant PAYEE_TWO = address(0x9A7EE2);
address constant SPENDER_CP = address(0x5BE7D);
address constant ATTACKER = address(0xA77AC4);
address constant COLD_STORAGE = address(0xC01D5);

// Action tag of a native transfer. ERC-20 actions are the `transfer` and `approve` selectors.
bytes4 constant NATIVE_ACTION = bytes4(0);
bytes4 constant TRANSFER_SEL = bytes4(keccak256("transfer(address,uint256)"));
bytes4 constant APPROVE_SEL = bytes4(keccak256("approve(address,uint256)"));

/// @dev Rolling 24h cap of one asset (`address(0)` for native ETH).
struct AssetCap {
    address asset;
    uint256 cap;
}

/// @dev Allowlist entry: one (asset, action, counterparty) with its own rolling 24h cap.
struct PolicyRule {
    address asset;
    bytes4 action;
    address counterparty;
    uint256 cap;
}

/// @dev What the daily hot key signs for one UserOperation.
struct PolicyAuthorization {
    address account;
    uint256 chainId;
    bytes32 policyHash;
    uint32 moduleEpoch;
    uint256 authorityGeneration;
    bytes32 signerRoot;
    bytes32 userOpHash;
    uint256 maxFeeWei;
}

event DailySpent(address indexed asset, bytes4 indexed action, address indexed counterparty, uint256 amount);
event LargeSpendQueued(bytes32 indexed id, address indexed asset, address recipient, uint256 amount, uint256 readyAt);
event LargeSpendExecuted(bytes32 indexed id);
event LargeSpendCancelled(bytes32 indexed id);
event PolicyFrozen(uint256 authorityGeneration);
event DailyAuthorityReset(uint32 moduleEpoch, uint256 authorityGeneration, bytes32 signerRoot);

/// @dev Storage layout and fixture formulas shared by the module and the tests. Every account slot is keccak-derived
/// from a "glaux.pqPolicyVault.*" tag, so none coincides with a core slot of the account.
library PolicyVaultLayout {
    uint256 internal constant WINDOW_SECONDS = 86_400;
    uint256 internal constant DELAY_SECONDS = 2 days;
    uint256 internal constant WINDOW_ENTRIES = 8;
    uint8 internal constant PENDING = 1;
    uint8 internal constant EXECUTED = 2;
    uint8 internal constant CANCELLED = 3;
    uint256 internal constant GENERATION_SLOT = uint256(keccak256("glaux.pqPolicyVault.authorityGeneration")) - 1;
    uint256 internal constant FROZEN_SLOT = uint256(keccak256("glaux.pqPolicyVault.frozen")) - 1;
    uint256 internal constant COUNT_SLOT = uint256(keccak256("glaux.pqPolicyVault.proposalCount")) - 1;
    bytes32 internal constant SIGNER_DOMAIN = keccak256("glaux.pqPolicyVault.signerRoot");
    bytes32 internal constant WINDOW_DOMAIN = keccak256("glaux.pqPolicyVault.window");
    bytes32 internal constant APPROVAL_DOMAIN = keccak256("glaux.pqPolicyVault.approval");
    bytes32 internal constant PROPOSAL_DOMAIN = keccak256("glaux.pqPolicyVault.proposal");
    bytes32 internal constant TICKET_DOMAIN = keccak256("glaux.pqPolicyVault.ticket");
    bytes32 internal constant AUTHORIZATION_DOMAIN = keccak256("glaux.pqPolicyVault.authorization.v1");
    bytes32 internal constant SIGNATURE_DOMAIN = keccak256("glaux.pqPolicyVault.mockSignature");
    bytes32 internal constant POLICY_DOMAIN = keccak256("glaux.pqPolicyVault.policy");

    /// @dev Daily signer commitment of one module epoch. A reserve module change leaves the new epoch unenrolled.
    function signerSlot(uint32 moduleEpoch) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(SIGNER_DOMAIN, moduleEpoch)));
    }

    /// @dev First of the WINDOW_ENTRIES slots of one rolling window. Entry: timestamp << 192 | amount.
    function windowSlot(bytes32 key) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(WINDOW_DOMAIN, key)));
    }

    function approvalSlot(bytes32 rule) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(APPROVAL_DOMAIN, rule)));
    }

    /// @dev First of the four slots of one proposal: asset | readyAt << 160 | status << 200, then
    /// recipient | moduleEpoch << 160, then amount, then authorityGeneration.
    function proposalSlot(bytes32 id) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(PROPOSAL_DOMAIN, id)));
    }

    function proposalId(address account, uint256 index) internal pure returns (bytes32) {
        return keccak256(abi.encode(PROPOSAL_DOMAIN, account, index));
    }

    function assetWindow(address asset) internal pure returns (bytes32) {
        return keccak256(abi.encode(asset));
    }

    function ruleKey(address asset, bytes4 action, address counterparty) internal pure returns (bytes32) {
        return keccak256(abi.encode(asset, action, counterparty));
    }

    /// @dev Publicly computable stand-in for a PQ signature of the daily hot key.
    function mockSignature(bytes32 digest, bytes32 root) internal pure returns (bytes32) {
        return keccak256(abi.encode(SIGNATURE_DOMAIN, digest, root));
    }
}

/// @dev The daily actions. EntryPoint reaches them only as the payload of `executeUserOp`.
interface IGlauxPqPolicyActions {
    function dailySpend(address asset, bytes4 action, address counterparty, uint256 amount) external;
    function proposeLargeSpend(address asset, address recipient, uint256 amount) external;
    function executeLargeSpend(bytes32 proposalId) external;
    function cancelLargeSpend(bytes32 proposalId) external;
    function emergencyFreeze() external;
}

/// @dev Immutable policy tables. A leading STOP makes the deployed code inert when called.
contract PolicyVaultRulesCode {
    constructor(AssetCap[] memory caps, PolicyRule[] memory rules) {
        bytes memory data = abi.encodePacked(hex"00", abi.encode(caps, rules));
        assembly ("memory-safe") {
            return(add(data, 0x20), mload(data))
        }
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Opt-in anti-theft daily module of a frozen v0.6.0 GlauxAccount in MODE_PQ, run by DELEGATECALL from the
/// account. The daily hot key is checked with a publicly computable fixture hash, so anyone who reads the signer
/// commitment can authorize any operation inside the policy. The PQ reserve on the account stays the only real
/// authority.
///
/// The constructor fixes the policy in bytecode so validation reads no external storage. A delegated frame reads
/// the core's module epoch and writes only the "glaux.pqPolicyVault.*" slots of the account.
///
/// Daily operations go through EntryPoint v0.7 as `executeUserOp` wrapping one action. Validation checks the fee
/// ceiling, the policy and the signature, then stores a transient ticket over (account, moduleEpoch,
/// authorityGeneration, nonce, callData hash). Execution recomputes the ticket from live state and consumes it.
contract GlauxPqPolicyModule {
    address private constant ENTRY_POINT = ENTRY_POINT_V07;
    bytes32 private constant TICKET_DOMAIN = PolicyVaultLayout.TICKET_DOMAIN;
    uint256 private constant AMOUNT_LIMIT = 2 ** 192;
    uint256 private constant RESERVED_TIMESTAMP = type(uint64).max;
    uint256 private constant STATUS_MASK = uint256(0xff) << 200;
    bytes4 private constant DAILY_SPEND = IGlauxPqPolicyActions.dailySpend.selector;
    bytes4 private constant PROPOSE = IGlauxPqPolicyActions.proposeLargeSpend.selector;
    bytes4 private constant EXECUTE_LARGE = IGlauxPqPolicyActions.executeLargeSpend.selector;
    bytes4 private constant CANCEL_LARGE = IGlauxPqPolicyActions.cancelLargeSpend.selector;
    bytes4 private constant FREEZE = IGlauxPqPolicyActions.emergencyFreeze.selector;

    uint256 private immutable _maxFeeWei;
    bytes32 private immutable _policyHash;
    address private immutable _rulesCode;

    error InvalidPolicy();
    error Unauthorized();
    error NoTicket();
    error Frozen();
    error Malformed();
    error NotAllowlisted();
    error CapExceeded();
    error WindowFull();
    error InvalidProposal();
    error StaleProposal();
    error NotReady();
    error TransferFailed();
    error ApprovalOutstanding();
    error TimestampOutOfRange();

    constructor(uint256 maxFeeWei, AssetCap[] memory caps, PolicyRule[] memory rules) {
        if (maxFeeWei == 0) revert InvalidPolicy();
        for (uint256 i; i < caps.length; ++i) {
            AssetCap memory c = caps[i];
            if (c.cap == 0 || c.cap >= AMOUNT_LIMIT) revert InvalidPolicy();
            if (c.asset != address(0) && c.asset.code.length == 0) revert InvalidPolicy();
            for (uint256 j; j < i; ++j) {
                if (caps[j].asset == c.asset) revert InvalidPolicy();
            }
        }
        for (uint256 i; i < rules.length; ++i) {
            PolicyRule memory r = rules[i];
            bool shape = r.asset == address(0) ? r.action == NATIVE_ACTION : _isTokenAction(r.action);
            if (!shape || _assetCap(caps, r.asset) == 0 || r.counterparty == address(0)) revert InvalidPolicy();
            if (r.cap == 0 || r.cap >= AMOUNT_LIMIT) revert InvalidPolicy();
            for (uint256 j; j < i; ++j) {
                if (_matches(rules[j], r.asset, r.action, r.counterparty)) revert InvalidPolicy();
            }
        }
        _maxFeeWei = maxFeeWei;
        _policyHash = keccak256(abi.encode(PolicyVaultLayout.POLICY_DOMAIN, ENTRY_POINT, maxFeeWei, caps, rules));
        _rulesCode = address(new PolicyVaultRulesCode(caps, rules));
    }

    // ------------------------------------------------------------------------------------------- policy views

    /// @notice The fee ceiling and the policy hash of this deployment.
    function policy() external view returns (uint256 maxFeeWei, bytes32 policyHash) {
        return (_maxFeeWei, _policyHash);
    }

    function assetCap(address asset) public view returns (uint256) {
        (AssetCap[] memory caps,) = _tables();
        return _assetCap(caps, asset);
    }

    function ruleCap(address asset, bytes4 action, address counterparty) external view returns (uint256) {
        (, uint256 cap) = _dailyCaps(asset, action, counterparty);
        return cap;
    }

    function _dailyCaps(address asset, bytes4 action, address counterparty)
        private
        view
        returns (uint256 cap, uint256 counterpartyCap)
    {
        (AssetCap[] memory caps, PolicyRule[] memory rules) = _tables();
        cap = _assetCap(caps, asset);
        for (uint256 i; i < rules.length; ++i) {
            if (_matches(rules[i], asset, action, counterparty)) return (cap, rules[i].cap);
        }
    }

    function _tables() private view returns (AssetCap[] memory caps, PolicyRule[] memory rules) {
        address code = _rulesCode;
        bytes memory data = new bytes(code.code.length - 1);
        assembly ("memory-safe") {
            extcodecopy(code, add(data, 0x20), 1, mload(data))
        }
        return abi.decode(data, (AssetCap[], PolicyRule[]));
    }

    function _assetCap(AssetCap[] memory caps, address asset) private pure returns (uint256) {
        for (uint256 i; i < caps.length; ++i) {
            if (caps[i].asset == asset) return caps[i].cap;
        }
        return 0;
    }

    function _matches(PolicyRule memory r, address asset, bytes4 action, address counterparty)
        private
        pure
        returns (bool)
    {
        return r.asset == asset && r.action == action && r.counterparty == counterparty;
    }

    function _isTokenAction(bytes4 action) private pure returns (bool) {
        return action == TRANSFER_SEL || action == APPROVE_SEL;
    }

    // --------------------------------------------------------------------------------------- EntryPoint ports

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256)
    {
        if (msg.sender != ENTRY_POINT || op.sender != address(this) || _frozen()) return 1;
        if (op.initCode.length != 0 || op.paymasterAndData.length != 0) return 1;
        if (!_withinFeeCap(op, _maxFeeWei) || missingAccountFunds > _maxFeeWei) return 1;
        uint256 validationData = _actionValidation(op.callData);
        if (validationData == 1 || !_authorized(userOpHash, op.signature)) return 1;
        if (missingAccountFunds != 0) {
            (bool paid,) = payable(ENTRY_POINT).call{value: missingAccountFunds}("");
            if (!paid) return 1;
        }
        bytes32 ticket = _ticket(op.nonce, op.callData);
        assembly ("memory-safe") {
            tstore(ticket, 1)
        }
        return validationData;
    }

    /// @notice ERC-4337 execution of one validated daily action. EntryPoint v0.7 calls it for callData that starts
    /// with this selector and passes the whole operation, so the ticket is recomputed from the operation itself.
    function executeUserOp(PackedUserOperation calldata op, bytes32) external {
        if (msg.sender != ENTRY_POINT || op.sender != address(this)) revert Unauthorized();
        if (_frozen()) revert Frozen();
        bytes32 ticket = _ticket(op.nonce, op.callData);
        uint256 issued;
        assembly ("memory-safe") {
            issued := tload(ticket)
            tstore(ticket, 0)
        }
        if (issued != 1) revert NoTicket();
        _dispatch(op.callData[4:]);
    }

    // ------------------------------------------------------------------------------------- reserve self-calls

    /// @notice Reserve override: the account calls itself from a SEL_PQ_SPEND signed by its PQ reserve.
    function cancelLargeSpend(bytes32 id) external {
        _onlyReserve();
        _cancelLargeSpend(id);
    }

    function emergencyFreeze() external {
        _onlyReserve();
        _freeze();
    }

    /// @notice Revoke a daily allowance even when its spender is no longer allowlisted or the policy is frozen.
    function revokeDailyAllowance(address asset, address spender) external {
        _onlyReserve();
        _revokeAllowance(asset, spender);
    }

    /// @notice Enrolls `signerRoot` as the daily key of the current module epoch, advances the authority generation
    /// (every outstanding ticket and proposal goes stale) and lifts a freeze. A zero root disables the daily path.
    function resetDailyAuthority(bytes32 signerRoot) external {
        _onlyReserve();
        uint32 epoch = _moduleEpoch();
        _store(PolicyVaultLayout.signerSlot(epoch), uint256(signerRoot));
        uint256 generation = _advanceGeneration();
        _store(PolicyVaultLayout.FROZEN_SLOT, 0);
        emit DailyAuthorityReset(epoch, generation, signerRoot);
    }

    // ---------------------------------------------------------------------------------------------- validation

    /// @dev (verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas <= maxFeeWei, overflow-free.
    function _withinFeeCap(PackedUserOperation calldata op, uint256 maxFeeWei) private pure returns (bool) {
        uint256 limits = uint256(op.accountGasLimits);
        uint256 gasLimit = (limits >> 128) + uint128(limits);
        uint256 price = uint128(uint256(op.gasFees));
        if (price == 0) return true;
        uint256 budget = maxFeeWei / price;
        return op.preVerificationGas <= budget && gasLimit <= budget - op.preVerificationGas;
    }

    function _authorized(bytes32 userOpHash, bytes calldata signature) private view returns (bool) {
        uint32 epoch = _moduleEpoch();
        bytes32 root = bytes32(_load(PolicyVaultLayout.signerSlot(epoch)));
        if (root == 0 || signature.length != 64 || keccak256(signature[:32]) != root) return false;
        PolicyAuthorization memory auth;
        auth.account = address(this);
        auth.chainId = block.chainid;
        auth.policyHash = _policyHash;
        auth.moduleEpoch = epoch;
        auth.authorityGeneration = _load(PolicyVaultLayout.GENERATION_SLOT);
        auth.signerRoot = root;
        auth.userOpHash = userOpHash;
        auth.maxFeeWei = _maxFeeWei;
        bytes32 digest = keccak256(abi.encode(PolicyVaultLayout.AUTHORIZATION_DOMAIN, auth));
        return bytes32(signature[32:]) == PolicyVaultLayout.mockSignature(digest, root);
    }

    /// @dev Only well-formed, permitted actions. EntryPoint checks validAfter, and execution checks rolling balances.
    function _actionValidation(bytes calldata callData) private view returns (uint256) {
        if (callData.length < 8 || bytes4(callData) != GlauxPqPolicyModule.executeUserOp.selector) return 1;
        bytes calldata inner = callData[4:];
        bytes4 sel = bytes4(inner);
        if (sel == DAILY_SPEND) return _dailyAdmissible(inner) ? 0 : 1;
        if (sel == PROPOSE) return _proposalAdmissible(inner) ? 0 : 1;
        if (sel == FREEZE) return inner.length == 4 ? 0 : 1;
        if (sel != EXECUTE_LARGE && sel != CANCEL_LARGE) return 1;
        (bool ok, bytes32 id) = _idArg(inner);
        if (!ok) return 1;
        uint256 base = PolicyVaultLayout.proposalSlot(id);
        uint256 head = _load(base);
        if (uint8(head >> 200) != PolicyVaultLayout.PENDING) return 1;
        if (sel == CANCEL_LARGE) return 0;
        if (!_currentProposal(base)) return 1;
        return uint256(uint40(head >> 160)) << 208;
    }

    function _dailyAdmissible(bytes calldata inner) private view returns (bool) {
        (bool ok, address asset, bytes4 action, address counterparty, uint256 amount) = _dailyArgs(inner);
        if (!ok) return false;
        (uint256 cap, uint256 counterpartyCap) = _dailyCaps(asset, action, counterparty);
        return cap != 0 && counterpartyCap != 0 && amount <= cap && amount <= counterpartyCap;
    }

    function _proposalAdmissible(bytes calldata inner) private view returns (bool) {
        (bool ok, address asset, address recipient, uint256 amount) = _proposalArgs(inner);
        if (!ok || recipient == address(0)) return false;
        uint256 cap = assetCap(asset);
        return cap != 0 && amount > cap;
    }

    // ------------------------------------------------------------------------------------------------ decoding

    function _dailyArgs(bytes calldata inner)
        private
        pure
        returns (bool ok, address asset, bytes4 action, address counterparty, uint256 amount)
    {
        if (inner.length != 132) return (false, address(0), bytes4(0), address(0), 0);
        (uint256 a, uint256 b, uint256 c, uint256 d) = abi.decode(inner[4:], (uint256, uint256, uint256, uint256));
        ok = a >> 160 == 0 && b << 32 == 0 && c >> 160 == 0;
        asset = address(uint160(a));
        action = bytes4(bytes32(b));
        counterparty = address(uint160(c));
        amount = d;
    }

    function _proposalArgs(bytes calldata inner)
        private
        pure
        returns (bool ok, address asset, address recipient, uint256 amount)
    {
        if (inner.length != 100) return (false, address(0), address(0), 0);
        (uint256 a, uint256 b, uint256 c) = abi.decode(inner[4:], (uint256, uint256, uint256));
        ok = a >> 160 == 0 && b >> 160 == 0;
        asset = address(uint160(a));
        recipient = address(uint160(b));
        amount = c;
    }

    function _idArg(bytes calldata inner) private pure returns (bool, bytes32) {
        if (inner.length != 36) return (false, bytes32(0));
        return (true, bytes32(inner[4:]));
    }

    // --------------------------------------------------------------------------------------------- execution

    function _dispatch(bytes calldata inner) private {
        bytes4 sel = bytes4(inner);
        if (sel == DAILY_SPEND) {
            (bool ok, address asset, bytes4 action, address counterparty, uint256 amount) = _dailyArgs(inner);
            if (!ok) revert Malformed();
            _dailySpend(asset, action, counterparty, amount);
        } else if (sel == PROPOSE) {
            (bool ok, address asset, address recipient, uint256 amount) = _proposalArgs(inner);
            if (!ok) revert Malformed();
            _proposeLargeSpend(asset, recipient, amount);
        } else if (sel == EXECUTE_LARGE || sel == CANCEL_LARGE) {
            (bool ok, bytes32 id) = _idArg(inner);
            if (!ok) revert Malformed();
            if (sel == EXECUTE_LARGE) {
                _executeLargeSpend(id);
            } else {
                _cancelLargeSpend(id);
            }
        } else if (sel == FREEZE && inner.length == 4) {
            _freeze();
        } else {
            revert Malformed();
        }
    }

    function _dailySpend(address asset, bytes4 action, address counterparty, uint256 amount) private {
        (uint256 cap, uint256 counterpartyCap) = _dailyCaps(asset, action, counterparty);
        if (cap == 0 || counterpartyCap == 0) revert NotAllowlisted();
        if (action == APPROVE_SEL && amount == 0) {
            _revokeAllowance(asset, counterparty);
        } else {
            _recordSpend(asset, action, counterparty, amount, cap, counterpartyCap);
            _transfer(asset, action, counterparty, amount);
        }
        emit DailySpent(asset, action, counterparty, amount);
    }

    function _recordSpend(
        address asset,
        bytes4 action,
        address counterparty,
        uint256 amount,
        uint256 cap,
        uint256 ruleCap_
    ) private {
        bytes32 assetKey = PolicyVaultLayout.assetWindow(asset);
        bytes32 ruleKey = PolicyVaultLayout.ruleKey(asset, action, counterparty);
        if (action != APPROVE_SEL) {
            uint256 timestamp = _windowTimestamp();
            _consume(assetKey, amount, cap, timestamp);
            _consume(ruleKey, amount, ruleCap_, timestamp);
            return;
        }

        uint256 slot = PolicyVaultLayout.approvalSlot(ruleKey);
        if (_load(slot) != 0) revert ApprovalOutstanding();
        uint256 assetIndex = _consume(assetKey, amount, cap, RESERVED_TIMESTAMP);
        uint256 ruleIndex = _consume(ruleKey, amount, ruleCap_, RESERVED_TIMESTAMP);
        _store(slot, 1 + assetIndex * PolicyVaultLayout.WINDOW_ENTRIES + ruleIndex);
    }

    /// @dev A spender can pull funds at any time before revocation. Keep the whole grant reserved until then,
    /// and charge it for one full window from revocation to cover any recent pulls.
    function _revokeAllowance(address asset, address spender) private {
        bytes32 ruleKey = PolicyVaultLayout.ruleKey(asset, APPROVE_SEL, spender);
        uint256 slot = PolicyVaultLayout.approvalSlot(ruleKey);
        uint256 index = _load(slot);
        if (index == 0) return;
        --index;
        uint256 assetBase = PolicyVaultLayout.windowSlot(PolicyVaultLayout.assetWindow(asset));
        uint256 assetEntry = assetBase + index / PolicyVaultLayout.WINDOW_ENTRIES;
        uint256 ruleEntry = PolicyVaultLayout.windowSlot(ruleKey) + index % PolicyVaultLayout.WINDOW_ENTRIES;
        uint256 timestamp = _windowTimestamp() << 192;
        _store(assetEntry, timestamp | uint192(_load(assetEntry)));
        _store(ruleEntry, timestamp | uint192(_load(ruleEntry)));
        _store(slot, 0);
        _transfer(asset, APPROVE_SEL, spender, 0);
    }

    function _proposeLargeSpend(address asset, address recipient, uint256 amount) private {
        uint256 cap = assetCap(asset);
        if (cap == 0 || recipient == address(0) || amount <= cap) revert InvalidProposal();
        if (block.timestamp > type(uint40).max - PolicyVaultLayout.DELAY_SECONDS) revert TimestampOutOfRange();
        uint256 index = _load(PolicyVaultLayout.COUNT_SLOT);
        _store(PolicyVaultLayout.COUNT_SLOT, index + 1);
        bytes32 id = PolicyVaultLayout.proposalId(address(this), index);
        uint256 base = PolicyVaultLayout.proposalSlot(id);
        uint256 readyAt = block.timestamp + PolicyVaultLayout.DELAY_SECONDS;
        _store(base, uint256(uint160(asset)) | (readyAt << 160) | (uint256(PolicyVaultLayout.PENDING) << 200));
        _store(base + 1, uint256(uint160(recipient)) | (uint256(_moduleEpoch()) << 160));
        _store(base + 2, amount);
        _store(base + 3, _load(PolicyVaultLayout.GENERATION_SLOT));
        emit LargeSpendQueued(id, asset, recipient, amount, readyAt);
    }

    function _executeLargeSpend(bytes32 id) private {
        bytes4 fault = _largeSpendFault(id);
        if (fault != bytes4(0)) {
            assembly ("memory-safe") {
                mstore(0, fault)
                revert(0, 4)
            }
        }
        uint256 base = PolicyVaultLayout.proposalSlot(id);
        uint256 head = _load(base);
        _store(base, (head & ~STATUS_MASK) | (uint256(PolicyVaultLayout.EXECUTED) << 200));
        address recipient = address(uint160(_load(base + 1)));
        _transfer(address(uint160(head)), TRANSFER_SEL, recipient, _load(base + 2));
        emit LargeSpendExecuted(id);
    }

    function _cancelLargeSpend(bytes32 id) private {
        uint256 base = PolicyVaultLayout.proposalSlot(id);
        uint256 head = _load(base);
        if (uint8(head >> 200) != PolicyVaultLayout.PENDING) revert InvalidProposal();
        _store(base, (head & ~STATUS_MASK) | (uint256(PolicyVaultLayout.CANCELLED) << 200));
        emit LargeSpendCancelled(id);
    }

    /// @dev Freezing also advances the authority generation: every queued proposal and in-flight ticket goes stale.
    function _freeze() private {
        _store(PolicyVaultLayout.FROZEN_SLOT, 1);
        emit PolicyFrozen(_advanceGeneration());
    }

    /// @dev The reason a proposal cannot run now, or zero.
    function _largeSpendFault(bytes32 id) private view returns (bytes4) {
        uint256 base = PolicyVaultLayout.proposalSlot(id);
        uint256 head = _load(base);
        if (uint8(head >> 200) != PolicyVaultLayout.PENDING) return InvalidProposal.selector;
        if (!_currentProposal(base)) return StaleProposal.selector;
        if (block.timestamp < uint40(head >> 160)) return NotReady.selector;
        return bytes4(0);
    }

    function _currentProposal(uint256 base) private view returns (bool) {
        return
            uint32(_load(base + 1) >> 160) == _moduleEpoch()
                && _load(base + 3) == _load(PolicyVaultLayout.GENERATION_SLOT);
    }

    function _transfer(address asset, bytes4 action, address to, uint256 amount) private {
        if (asset == address(0)) {
            (bool sent,) = payable(to).call{value: amount}("");
            if (!sent) revert TransferFailed();
            return;
        }
        if (asset.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = asset.call(abi.encodeWithSelector(action, to, amount));
        bool accepted = ret.length == 0 || (ret.length == 32 && abi.decode(ret, (uint256)) == 1);
        if (!ok || !accepted) revert TransferFailed();
    }

    // ------------------------------------------------------------------------------------------ rolling windows

    function _live(uint256 entry) private view returns (bool) {
        uint256 timestamp = entry >> 192;
        return timestamp == RESERVED_TIMESTAMP
            || (entry != 0 && timestamp + PolicyVaultLayout.WINDOW_SECONDS > block.timestamp);
    }

    function _windowTimestamp() private view returns (uint256) {
        if (block.timestamp >= RESERVED_TIMESTAMP) revert TimestampOutOfRange();
        return block.timestamp;
    }

    /// @dev Prunes expired entries, enforces the cap and records the amount in the first free entry.
    function _consume(bytes32 key, uint256 amount, uint256 cap, uint256 timestamp) private returns (uint256 free) {
        uint256 base = PolicyVaultLayout.windowSlot(key);
        uint256 spent;
        free = type(uint256).max;
        for (uint256 i; i < PolicyVaultLayout.WINDOW_ENTRIES; ++i) {
            uint256 entry = _load(base + i);
            if (_live(entry)) {
                spent += uint192(entry);
            } else {
                if (entry != 0) _store(base + i, 0);
                if (free == type(uint256).max) free = i;
            }
        }
        if (amount > cap || spent > cap - amount) revert CapExceeded();
        if (free == type(uint256).max) revert WindowFull();
        _store(base + free, (timestamp << 192) | amount);
    }

    // ------------------------------------------------------------------------------------------------- storage

    function _ticket(uint256 nonce, bytes calldata callData) private view returns (bytes32) {
        uint256 generation = _load(PolicyVaultLayout.GENERATION_SLOT);
        bytes32 dataHash = keccak256(callData);
        return keccak256(abi.encode(TICKET_DOMAIN, address(this), _moduleEpoch(), generation, nonce, dataHash));
    }

    function _onlyReserve() private view {
        if (msg.sender != address(this)) revert Unauthorized();
    }

    function _moduleEpoch() private view returns (uint32) {
        return uint32(_load(G.MODULE_SLOT) >> 160);
    }

    function _frozen() private view returns (bool) {
        return _load(PolicyVaultLayout.FROZEN_SLOT) != 0;
    }

    function _advanceGeneration() private returns (uint256 generation) {
        generation = _load(PolicyVaultLayout.GENERATION_SLOT) + 1;
        _store(PolicyVaultLayout.GENERATION_SLOT, generation);
    }

    function _load(uint256 slot) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    function _store(uint256 slot, uint256 value) private {
        assembly ("memory-safe") {
            sstore(slot, value)
        }
    }
}

/// @dev Minimal ERC-20 with checked balances and allowances.
contract PolicyVaultToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address owner, uint256 amount) external {
        balanceOf[owner] += amount;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address owner, address recipient, uint256 amount) external returns (bool) {
        allowance[owner][msg.sender] -= amount;
        balanceOf[owner] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }
}

/// @dev Native cap 1 ether (0.75 per payee); token cap 1,500 (1,000 per payee transfer, 500 approval to the spender).
function policyAssetCaps(address token) pure returns (AssetCap[] memory caps) {
    caps = new AssetCap[](2);
    caps[0] = AssetCap(address(0), ETH_ASSET_CAP);
    caps[1] = AssetCap(token, TOKEN_ASSET_CAP);
}

function policyRules(address token) pure returns (PolicyRule[] memory rules) {
    rules = new PolicyRule[](5);
    rules[0] = PolicyRule(address(0), NATIVE_ACTION, PAYEE, ETH_PAYEE_CAP);
    rules[1] = PolicyRule(address(0), NATIVE_ACTION, PAYEE_TWO, ETH_PAYEE_CAP);
    rules[2] = PolicyRule(token, TRANSFER_SEL, PAYEE, TOKEN_TRANSFER_CAP);
    rules[3] = PolicyRule(token, TRANSFER_SEL, PAYEE_TWO, TOKEN_TRANSFER_CAP);
    rules[4] = PolicyRule(token, APPROVE_SEL, SPENDER_CP, TOKEN_APPROVE_CAP);
}

/// @dev Keeps the pinned EntryPoint runtime out of the test contracts' own bytecode.
contract PolicyVaultEntryPointCode {
    constructor() {
        bytes memory code = ChainCode.ENTRYPOINT_V07_RUNTIME;
        assembly ("memory-safe") {
            return(add(code, 0x20), mload(code))
        }
    }
}

/// @dev Shares the frozen chain setup and clone construction without embedding either in every suite.
contract PolicyVaultCoreFixture is UpgradedKit {
    uint32 internal constant RESERVE_EPOCH = 1;

    bytes4 internal constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));

    function setUp() public override {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        address source = deployCode("GlauxPqPolicyVault.t.sol:PolicyVaultEntryPointCode");
        vm.setNonce(ENTRYPOINT, 1);
        vm.etch(ENTRYPOINT, source.code);
        vm.etch(SENDER_CREATOR, ChainCode.SENDER_CREATOR_V07_RUNTIME);
        assertEq(ENTRYPOINT.codehash, ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK, "EntryPoint runtime");
        assertEq(SENDER_CREATOR.codehash, ChainCode.SENDER_CREATOR_V07_RUNTIME_KECCAK, "SenderCreator runtime");
        vm.deal(ENTRYPOINT, 100 ether);
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        _installP256Soft();
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        deployCodeTo("GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR), IMPL_ADDR);
        rng = Rng(keccak256("glaux.g.test"));
    }

    function newMigratedAccount() external returns (address) {
        return migratedAccount();
    }

    function _reserveKey(uint8 index) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.pqPolicyVault.reserve", index));
    }

    function _reserveOpening() internal pure returns (EPqOpening memory reserve) {
        reserve.pqEpoch = RESERVE_EPOCH;
        for (uint8 i; i < 3; ++i) {
            reserve.keyIds[i] = keccak256(abi.encodePacked(_reserveKey(i)));
        }
    }

    function reserveRoot() public pure returns (bytes32) {
        EPqOpening memory reserve = _reserveOpening();
        return GlauxRef.pqRoot(reserve.pqEpoch, reserve.keyIds);
    }

    /// @dev Declared test double for one SLH-DSA verdict: the pinned verifier accepts exactly this key over exactly
    /// this digest, and the test expects that verification once.
    function _reserveSig(uint8 index, bytes32 digest) internal returns (EPqSig memory sig) {
        sig = EPqSig(index, _reserveKey(index), new bytes(GlauxEncoder.SLH_SIG_BYTES));
        bytes memory input =
            abi.encodeWithSelector(VERIFY_PURE, abi.encodePacked(sig.pk), bytes(""), abi.encodePacked(digest), sig.sig);
        vm.mockCall(SLH_VERIFIER_ADDR, input, abi.encode(uint256(1)));
        vm.expectCall(SLH_VERIFIER_ADDR, input, 1);
    }

    /// @dev SEL_PQ_SPEND signed by reserve keys 0 and 1.
    function reserveSpend(address vault, ECall[] memory cs) external {
        uint64 nonce = uint64(stateOf(vault) & NONCE_FIELD);
        uint40 validUntil = uint40(block.timestamp + 1 days);
        bytes32 digest = _pqSpendDigest(vault, nonce, validUntil, GlauxRef.callsHash(cs));
        bytes memory wire = _pqSpendWire(validUntil, digest, cs);
        callOkValue(vault, 0, wire);
        assertEq(stateOf(vault) & NONCE_FIELD, uint256(nonce) + 1, "reserve spend nonce");
    }

    /// @dev The digest that the checks contract authenticates for SEL_PQ_SPEND.
    function _pqSpendDigest(address vault, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        view
        returns (bytes32)
    {
        bytes32 root = reserveRoot();
        bytes memory structData = abi.encode(G.PQSPEND_TYPEHASH, root, block.chainid, nonce, validUntil, callsHash);
        return wrapFor(vault, keccak256(structData));
    }

    function _pqSpendWire(uint40 validUntil, bytes32 digest, ECall[] memory cs) internal returns (bytes memory) {
        EPqSig memory first = _reserveSig(0, digest);
        EPqSig memory second = _reserveSig(1, digest);
        return GlauxEncoder.opPqSpend(validUntil, _reserveOpening(), first, second, cs);
    }

    /// @dev SEL_PQ_MODULE signed by reserve keys 0 and 2: installs `module` (or none) at the next module epoch.
    function reserveSetModule(address vault, address module, bytes32 codeHash) external {
        uint32 next = moduleEpochOf(vault) + 1;
        bytes memory structData = abi.encode(G.PQMODULE_TYPEHASH, reserveRoot(), next, module, codeHash, bytes32(0));
        bytes32 digest = wrapFor(vault, keccak256(structData));
        EPqSig memory first = _reserveSig(0, digest);
        EPqSig memory third = _reserveSig(2, digest);
        callOkValue(vault, 0, GlauxEncoder.opPqModule(_reserveOpening(), module, codeHash, first, third));
        assertEq(moduleEpochOf(vault), next, "module epoch");
        assertEq(address(uint160(moduleWordOf(vault))), module, "module address");
    }
}

/// @notice Shared fixture: frozen v0.6.0 clones in MODE_PQ with a 2-of-3 SLH-DSA reserve and the policy module
/// installed at module epoch 1, driven through the real EntryPoint v0.7.
/// @dev Each reserve verdict of the pinned SLH-DSA verifier is a declared test double for one exact (key, digest)
/// input that the test expects exactly once, as in GlauxPqSubAccount.t.sol.
abstract contract PolicyVaultTestBase is UpgradedKit {
    uint256 internal constant WINDOW = PolicyVaultLayout.WINDOW_SECONDS;
    uint256 internal constant DELAY = PolicyVaultLayout.DELAY_SECONDS;
    uint256 internal constant VAULT_ETHER = 100 ether;
    uint256 internal constant VAULT_TOKENS = 100_000;
    uint256 internal constant DEPOSIT = 0.05 ether;
    uint32 internal constant SELF_CALL_GAS = 300_000;
    uint32 internal constant NATIVE_CALL_GAS = 50_000;
    uint32 internal constant TOKEN_CALL_GAS = 100_000;
    bytes4 internal constant EXECUTE_USER_OP = GlauxPqPolicyModule.executeUserOp.selector;

    PolicyVaultToken internal token;
    GlauxPqPolicyModule internal policy;
    PolicyVaultCoreFixture private coreFixture;

    function setUp() public virtual override {
        coreFixture = PolicyVaultCoreFixture(deployCode("GlauxPqPolicyVault.t.sol:PolicyVaultCoreFixture"));
        coreFixture.setUp();
        vm.deal(address(this), 1_000 ether);
        token = new PolicyVaultToken();
        policy = _deployPolicy(policyAssetCaps(address(token)), policyRules(address(token)));
    }

    function _deployPolicy(AssetCap[] memory caps, PolicyRule[] memory rules) internal returns (GlauxPqPolicyModule) {
        return GlauxPqPolicyModule(deployCode(POLICY_ARTIFACT, abi.encode(MAX_FEE_WEI, caps, rules)));
    }

    // ------------------------------------------------------------------------------------------------ accounts

    /// @dev A frozen clone in MODE_PQ holding 100 ether and 100,000 tokens, with the reserve root written, the module
    /// installed at epoch 1, daily key 0 enrolled for that epoch and an EntryPoint deposit for the fees.
    function _newVault() internal returns (address vault) {
        vault = coreFixture.newMigratedAccount();
        vm.store(vault, bytes32(PQ_ROOT_SLOT), _reserveRoot());
        installModule(vault, address(policy), 1);
        vm.store(vault, bytes32(PolicyVaultLayout.signerSlot(1)), _dailyRoot(0));
        vm.deal(vault, VAULT_ETHER);
        token.mint(vault, VAULT_TOKENS);
        IEntryPoint(ENTRYPOINT).depositTo{value: DEPOSIT}(vault);
    }

    // ------------------------------------------------------------------------------------------------- actions

    function _daily(address asset, bytes4 action, address counterparty, uint256 amount)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(IGlauxPqPolicyActions.dailySpend, (asset, action, counterparty, amount));
    }

    function _eth(address to, uint256 amount) internal pure returns (bytes memory) {
        return _daily(address(0), NATIVE_ACTION, to, amount);
    }

    function _pay(address to, uint256 amount) internal view returns (bytes memory) {
        return _daily(address(token), TRANSFER_SEL, to, amount);
    }

    function _allow(address spender, uint256 amount) internal view returns (bytes memory) {
        return _daily(address(token), APPROVE_SEL, spender, amount);
    }

    function _propose(address asset, address recipient, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.proposeLargeSpend, (asset, recipient, amount));
    }

    function _executeLarge(bytes32 id) internal pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.executeLargeSpend, (id));
    }

    function _cancel(bytes32 id) internal pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.cancelLargeSpend, (id));
    }

    function _freeze() internal pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.emergencyFreeze, ());
    }

    function _ethCall(address to, uint256 amount) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(to, amount, NATIVE_CALL_GAS, "");
    }

    // ----------------------------------------------------------------------------------------- user operations

    function _rawOp(address vault, bytes memory callData, uint256 nonceOffset)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = vault;
        op.nonce = IEntryPoint(ENTRYPOINT).getNonce(vault, 0) + nonceOffset;
        op.callData = callData;
        op.accountGasLimits = bytes32((DAILY_VERIFICATION_GAS << 128) | DAILY_CALL_GAS);
        op.preVerificationGas = DAILY_PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(DAILY_GAS_PRICE) << 128) | DAILY_GAS_PRICE);
    }

    function _unsignedOp(address vault, bytes memory action, uint256 nonceOffset)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _rawOp(vault, abi.encodePacked(EXECUTE_USER_OP, action), nonceOffset);
    }

    /// @dev An operation signed by daily key 0, the key that the attacker holds in the compromise scenarios.
    function _signedOp(address vault, bytes memory action, uint256 nonceOffset)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _unsignedOp(vault, action, nonceOffset);
        op.signature = _sign(op, 0);
    }

    /// @dev Fixture signature of daily key `keyIndex` over the authorization of `op` at the live epoch and generation.
    function _sign(PackedUserOperation memory op, uint8 keyIndex) internal view returns (bytes memory) {
        bytes32 key = _dailyKey(keyIndex);
        bytes32 root = keccak256(abi.encodePacked(key));
        PolicyAuthorization memory auth;
        auth.account = op.sender;
        auth.chainId = block.chainid;
        auth.policyHash = _policyHashOf(op.sender);
        auth.moduleEpoch = moduleEpochOf(op.sender);
        auth.authorityGeneration = _generationOf(op.sender);
        auth.signerRoot = root;
        auth.userOpHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        auth.maxFeeWei = MAX_FEE_WEI;
        bytes32 digest = keccak256(abi.encode(PolicyVaultLayout.AUTHORIZATION_DOMAIN, auth));
        return abi.encodePacked(key, PolicyVaultLayout.mockSignature(digest, root));
    }

    function _policyHashOf(address vault) internal view returns (bytes32 policyHash) {
        address installed = address(uint160(moduleWordOf(vault)));
        (, policyHash) = GlauxPqPolicyModule(installed == address(0) ? address(policy) : installed).policy();
    }

    function _dailyKey(uint8 index) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.pqPolicyVault.daily", index));
    }

    function _dailyRoot(uint8 index) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(_dailyKey(index)));
    }

    function _clone(PackedUserOperation memory op) internal pure returns (PackedUserOperation memory c) {
        c.sender = op.sender;
        c.nonce = op.nonce;
        c.initCode = op.initCode;
        c.callData = op.callData;
        c.accountGasLimits = op.accountGasLimits;
        c.preVerificationGas = op.preVerificationGas;
        c.gasFees = op.gasFees;
        c.paymasterAndData = op.paymasterAndData;
        c.signature = op.signature;
    }

    function _execCall(PackedUserOperation memory op) internal pure returns (bytes memory) {
        return abi.encodeCall(GlauxPqPolicyModule.executeUserOp, (op, bytes32(0)));
    }

    // ---------------------------------------------------------------------------------------------- EntryPoint

    function _handleAll(PackedUserOperation[] memory ops) internal {
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleOps(ops, payable(COINBASE));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        _handleAll(ops);
    }

    /// @dev Submits `op` and requires its execution to succeed.
    function _submit(PackedUserOperation memory op) internal {
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        vm.recordLogs();
        _handle(op);
        assertEq(executionSuccesses(vm.getRecordedLogs(), opHash, op.sender), 1, "execution failed");
    }

    /// @dev Validation refuses `op`: EntryPoint reverts the whole bundle and nothing moves.
    function _expectRejected(PackedUserOperation memory op) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    function _expectEarly(address vault, bytes32 id) internal {
        PackedUserOperation memory op = _signedOp(vault, _executeLarge(id), 0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _handle(op);
    }

    function _expectExecutionReverted(address vault, bytes memory action, bytes4 fault) internal {
        PackedUserOperation memory op = _signedOp(vault, action, 0);
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        vm.recordLogs();
        _handle(op);
        assertEq(
            revertReasons(vm.getRecordedLogs(), opHash, vault, abi.encodeWithSelector(fault)), 1, "execution fault"
        );
    }

    function _run(address vault, bytes memory action) internal {
        _submit(_signedOp(vault, action, 0));
    }

    function _blocked(address vault, bytes memory action) internal {
        _expectRejected(_signedOp(vault, action, 0));
    }

    function _runFor(address vault, bytes memory action, uint8 keyIndex) internal {
        PackedUserOperation memory op = _unsignedOp(vault, action, 0);
        op.signature = _sign(op, keyIndex);
        _submit(op);
    }

    function _blockedFor(address vault, bytes memory action, uint8 keyIndex) internal {
        PackedUserOperation memory op = _unsignedOp(vault, action, 0);
        op.signature = _sign(op, keyIndex);
        _expectRejected(op);
    }

    function _expectCallRevert(address vault, address caller, bytes memory data, bytes memory expected) internal {
        vm.prank(caller);
        (bool ok, bytes memory ret) = vault.call(data);
        assertFalse(ok, "call succeeded");
        assertEq(ret, expected, "revert data");
    }

    // ------------------------------------------------------------------------------------------------- reserve

    function _reserveRoot() internal view returns (bytes32) {
        return coreFixture.reserveRoot();
    }

    function _reserveSpend(address vault, ECall[] memory cs) internal {
        coreFixture.reserveSpend(vault, cs);
    }

    function _reserveSetModule(address vault, address module, bytes32 codeHash) internal {
        coreFixture.reserveSetModule(vault, module, codeHash);
    }

    /// @dev The reserve override path: a SEL_PQ_SPEND whose one call targets the account itself. The core forwards
    /// that call to the module under LOCK because the sender is the account.
    function _reserveSelfCall(address vault, bytes memory data) internal {
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(vault, 0, SELF_CALL_GAS, data);
        _reserveSpend(vault, cs);
    }

    function _reset(address vault, uint8 keyIndex) internal {
        _reserveSelfCall(vault, abi.encodeCall(GlauxPqPolicyModule.resetDailyAuthority, (_dailyRoot(keyIndex))));
    }

    // --------------------------------------------------------------------------------------------------- reads

    function _frozenOf(address vault) internal view returns (uint256) {
        return uint256(vm.load(vault, bytes32(PolicyVaultLayout.FROZEN_SLOT)));
    }

    function _generationOf(address vault) internal view returns (uint256) {
        return uint256(vm.load(vault, bytes32(PolicyVaultLayout.GENERATION_SLOT)));
    }

    function _signerOf(address vault, uint32 epoch) internal view returns (bytes32) {
        return vm.load(vault, bytes32(PolicyVaultLayout.signerSlot(epoch)));
    }

    function _proposalWord(address vault, bytes32 id, uint256 offset) internal view returns (uint256) {
        return uint256(vm.load(vault, bytes32(PolicyVaultLayout.proposalSlot(id) + offset)));
    }

    function _statusOf(address vault, bytes32 id) internal view returns (uint256) {
        return _proposalWord(vault, id, 0) >> 200;
    }

    /// @dev Live sum of one rolling window, read from the account's storage.
    function _spent(address vault, bytes32 key) internal view returns (uint256 sum) {
        uint256 base = PolicyVaultLayout.windowSlot(key);
        for (uint256 i; i < PolicyVaultLayout.WINDOW_ENTRIES; ++i) {
            uint256 entry = uint256(vm.load(vault, bytes32(base + i)));
            if (entry != 0 && (entry >> 192) + WINDOW > block.timestamp) sum += uint192(entry);
        }
    }

    function _coreFrame(address vault) internal view returns (bytes32) {
        Photo memory p = photo(vault);
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }

    /// @dev The core frame without the state word, which a reserve spend advances.
    function _configFrame(address vault) internal view returns (bytes32) {
        Photo memory p = photo(vault);
        p.slots[0] = 0;
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }

    function _isCoreSlot(bytes32 slot) internal pure returns (bool) {
        uint256 s = uint256(slot);
        return s == STATE_SLOT || s == PQ_ROOT_SLOT || s == MODULE_SLOT || s == MODULE_HASH_SLOT || s == PQ_SCHEME_SLOT
            || s == PQ_SCHEME_HASH_SLOT || s == PUBLISHED_SLOT || s == UPG_INIT_POLICY_SLOT;
    }
}

/// @notice Module artifact, constructor rules and slot isolation, without the account kit.
contract GlauxPqPolicyVaultPolicyTest is Test {
    PolicyVaultToken private token;

    function setUp() public {
        token = new PolicyVaultToken();
    }

    function test_RuntimeFitsOsaka() public {
        (address deployed,) = _tryDeploy(MAX_FEE_WEI, policyAssetCaps(address(token)), policyRules(address(token)));
        uint256 size = deployed.code.length;
        assertGt(size, 0, "policy module deployed");
        assertLe(size, EIP170_LIMIT, "policy module runtime");
        assertEq(size, vm.getDeployedCode(POLICY_ARTIFACT).length, "artifact runtime length");
        assertLe(type(PolicyVaultToken).runtimeCode.length, EIP170_LIMIT, "test token runtime");
    }

    function test_constructorRejectsInconsistentPolicy() public {
        AssetCap[] memory caps = policyAssetCaps(address(token));
        PolicyRule[] memory rules = policyRules(address(token));
        _expectInvalid(0, caps, rules);

        // Asset caps: duplicate asset, token without code, zero cap, cap beyond the window entry field.
        caps[1].asset = address(0);
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        caps[1].asset = address(0xDEAD);
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        caps[1].asset = address(token);
        caps[1].cap = 0;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        caps[1].cap = 2 ** 192;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        caps[1].cap = TOKEN_ASSET_CAP;

        // Rules: action shape per asset kind, selector outside transfer and approve, asset without a cap.
        rules[0].action = TRANSFER_SEL;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[0].action = NATIVE_ACTION;
        rules[2].action = NATIVE_ACTION;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[2].action = bytes4(keccak256("transferFrom(address,address,uint256)"));
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[2].action = TRANSFER_SEL;
        rules[2].asset = address(0xBAD);
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[2].asset = address(token);

        // Rules: zero counterparty, zero or oversized cap, duplicate entry.
        rules[4].counterparty = address(0);
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[4].counterparty = SPENDER_CP;
        rules[4].cap = 0;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[4].cap = 2 ** 192;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[4].cap = TOKEN_APPROVE_CAP;
        rules[3].counterparty = PAYEE;
        _expectInvalid(MAX_FEE_WEI, caps, rules);
        rules[3].counterparty = PAYEE_TWO;

        (address deployed, bytes memory ret) = _tryDeploy(MAX_FEE_WEI, caps, rules);
        assertTrue(deployed != address(0), "valid policy refused");
        assertEq(ret.length, 0, "creation returndata");
        GlauxPqPolicyModule accepted = GlauxPqPolicyModule(deployed);
        (uint256 maxFeeWei, bytes32 policyHash) = accepted.policy();
        bytes memory committed = abi.encode(PolicyVaultLayout.POLICY_DOMAIN, ENTRY_POINT_V07, maxFeeWei, caps, rules);
        assertEq(maxFeeWei, MAX_FEE_WEI, "fee ceiling");
        assertEq(policyHash, keccak256(committed), "policy hash");
        assertEq(accepted.assetCap(address(token)), TOKEN_ASSET_CAP, "asset cap");
        assertEq(accepted.ruleCap(address(token), APPROVE_SEL, SPENDER_CP), TOKEN_APPROVE_CAP, "approval cap");
        assertEq(accepted.ruleCap(address(token), APPROVE_SEL, PAYEE), 0, "unlisted approval");
    }

    function test_policySlotsAreDisjointFromCoreSlots() public pure {
        uint256[] memory core = new uint256[](8);
        core[0] = G.STATE_SLOT;
        core[1] = G.PQ_ROOT_SLOT;
        core[2] = G.MODULE_SLOT;
        core[3] = G.MODULE_HASH_SLOT;
        core[4] = G.PQ_SCHEME_SLOT;
        core[5] = G.PQ_SCHEME_HASH_SLOT;
        core[6] = G.PUBLISHED_SLOT;
        core[7] = G.INIT_POLICY_SLOT;
        uint256[] memory owned = new uint256[](7);
        owned[0] = PolicyVaultLayout.GENERATION_SLOT;
        owned[1] = PolicyVaultLayout.FROZEN_SLOT;
        owned[2] = PolicyVaultLayout.COUNT_SLOT;
        owned[3] = PolicyVaultLayout.signerSlot(1);
        owned[4] = PolicyVaultLayout.windowSlot(PolicyVaultLayout.assetWindow(address(0)));
        owned[5] = PolicyVaultLayout.proposalSlot(PolicyVaultLayout.proposalId(address(0xA11CE), 0));
        owned[6] = PolicyVaultLayout.approvalSlot(PolicyVaultLayout.ruleKey(address(0xA551), APPROVE_SEL, SPENDER_CP));
        for (uint256 i; i < owned.length; ++i) {
            for (uint256 j; j < core.length; ++j) {
                // Windows span WINDOW_ENTRIES slots and proposals four: no core slot lies in either range.
                assertFalse(core[j] >= owned[i] && core[j] < owned[i] + PolicyVaultLayout.WINDOW_ENTRIES, "overlap");
            }
        }
    }

    function _expectInvalid(uint256 maxFeeWei, AssetCap[] memory caps, PolicyRule[] memory rules) private {
        (address deployed, bytes memory ret) = _tryDeploy(maxFeeWei, caps, rules);
        assertEq(deployed, address(0), "inconsistent policy deployed");
        assertEq(ret, abi.encodeWithSelector(GlauxPqPolicyModule.InvalidPolicy.selector), "constructor revert");
    }

    /// @dev CREATE of the module artifact. A failed CREATE leaves the constructor's revert data as returndata.
    function _tryDeploy(uint256 maxFeeWei, AssetCap[] memory caps, PolicyRule[] memory rules)
        private
        returns (address deployed, bytes memory ret)
    {
        bytes memory init = bytes.concat(vm.getCode(POLICY_ARTIFACT), abi.encode(maxFeeWei, caps, rules));
        assembly ("memory-safe") {
            deployed := create(0, add(init, 0x20), mload(init))
            ret := mload(0x40)
            mstore(ret, returndatasize())
            returndatacopy(add(ret, 0x20), 0, returndatasize())
            mstore(0x40, add(add(ret, 0x20), and(add(returndatasize(), 0x1f), not(0x1f))))
        }
    }
}

/// @notice Instant daily spends: per-asset and per-counterparty rolling 24h caps for native ETH and one ERC-20.
contract GlauxPqPolicyVaultInstantTest is PolicyVaultTestBase {
    bytes4 private constant CAP_EXCEEDED = bytes4(keccak256("CapExceeded()"));

    function test_instantEthSpendsFollowRollingWindow() public {
        address vault = _newVault();
        uint256 t0 = block.timestamp;
        _run(vault, _eth(PAYEE, 0.5 ether));
        _run(vault, _eth(PAYEE, 0.25 ether));
        // PAYEE's counterparty cap is full while the asset cap still has headroom.
        _expectExecutionReverted(vault, _eth(PAYEE, 1), CAP_EXCEEDED);
        _run(vault, _eth(PAYEE_TWO, 0.25 ether));
        // The asset cap is full while PAYEE_TWO's counterparty cap still has headroom.
        _expectExecutionReverted(vault, _eth(PAYEE_TWO, 1), CAP_EXCEEDED);
        assertEq(_spent(vault, PolicyVaultLayout.assetWindow(address(0))), ETH_ASSET_CAP, "asset window");

        vm.warp(t0 + WINDOW - 1);
        _expectExecutionReverted(vault, _eth(PAYEE_TWO, 1), CAP_EXCEEDED);
        vm.warp(t0 + WINDOW);
        assertEq(_spent(vault, PolicyVaultLayout.assetWindow(address(0))), 0, "rolled window");
        _run(vault, _eth(PAYEE, ETH_PAYEE_CAP));
        _run(vault, _eth(PAYEE_TWO, ETH_ASSET_CAP - ETH_PAYEE_CAP));
        _expectExecutionReverted(vault, _eth(PAYEE_TWO, 1), CAP_EXCEEDED);

        assertEq(PAYEE.balance, 1.5 ether, "payee");
        assertEq(PAYEE_TWO.balance, 0.5 ether, "second payee");
        assertEq(vault.balance, VAULT_ETHER - 2 ether, "vault");
    }

    function test_instantTokenTransfersAndApprovalsFollowRollingWindow() public {
        address vault = _newVault();
        uint256 t0 = block.timestamp;
        _run(vault, _pay(PAYEE, 400));
        _run(vault, _pay(PAYEE, 600));
        _expectExecutionReverted(vault, _pay(PAYEE, 1), CAP_EXCEEDED);
        _run(vault, _allow(SPENDER_CP, TOKEN_APPROVE_CAP));
        assertEq(token.allowance(vault, SPENDER_CP), TOKEN_APPROVE_CAP, "allowance");
        _expectExecutionReverted(vault, _allow(SPENDER_CP, 1), GlauxPqPolicyModule.ApprovalOutstanding.selector);
        // Transfers and approvals share the token's asset window: 1,000 + 500 fills it.
        _expectExecutionReverted(vault, _pay(PAYEE_TWO, 1), CAP_EXCEEDED);

        vm.warp(t0 + WINDOW - 1);
        _expectExecutionReverted(vault, _pay(PAYEE_TWO, 1), CAP_EXCEEDED);
        vm.warp(t0 + WINDOW);
        _run(vault, _pay(PAYEE_TWO, TOKEN_TRANSFER_CAP));
        _expectExecutionReverted(vault, _pay(PAYEE, 1), CAP_EXCEEDED);

        // Revocation closes the ongoing allowance exposure and starts its final accounting window.
        _run(vault, _allow(SPENDER_CP, 0));
        assertEq(token.allowance(vault, SPENDER_CP), 0, "allowance revoked");
        vm.warp(t0 + 2 * WINDOW - 1);
        _expectExecutionReverted(vault, _pay(PAYEE, 1), CAP_EXCEEDED);
        vm.warp(t0 + 2 * WINDOW);
        _run(vault, _pay(PAYEE, TOKEN_ASSET_CAP - TOKEN_TRANSFER_CAP));

        assertEq(token.balanceOf(PAYEE), 1_500, "payee");
        assertEq(token.balanceOf(PAYEE_TWO), 1_000, "second payee");
        assertEq(token.balanceOf(vault), VAULT_TOKENS - 2_500, "vault");
    }

    /// @dev Two operations that each pass validation alone exceed the counterparty cap together: the window is
    /// enforced again at execution, so the second one reverts and the bundle keeps the first.
    function test_bundledSpendsAreCappedAtExecution() public {
        address vault = _newVault();
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _signedOp(vault, _eth(PAYEE, 0.5 ether), 0);
        ops[1] = _signedOp(vault, _eth(PAYEE, 0.5 ether), 1);
        bytes32 firstHash = IEntryPoint(ENTRYPOINT).getUserOpHash(ops[0]);
        bytes32 secondHash = IEntryPoint(ENTRYPOINT).getUserOpHash(ops[1]);
        vm.recordLogs();
        _handleAll(ops);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes memory capExceeded = abi.encodeWithSelector(GlauxPqPolicyModule.CapExceeded.selector);
        assertEq(executionSuccesses(logs, firstHash, vault), 1, "first execution");
        assertEq(revertReasons(logs, secondHash, vault, capExceeded), 1, "second execution");
        assertEq(PAYEE.balance, 0.5 ether, "payee");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(vault, 0), 2, "EntryPoint nonce");
    }

    function test_rollingWindowExpiresEachEntryIndividually() public {
        address vault = _newVault();
        uint256 t0 = block.timestamp;
        bytes32 payeeWindow = PolicyVaultLayout.ruleKey(address(0), NATIVE_ACTION, PAYEE);
        _run(vault, _eth(PAYEE, 0.5 ether));
        vm.warp(t0 + WINDOW / 2);
        _run(vault, _eth(PAYEE, 0.25 ether));
        _expectExecutionReverted(vault, _eth(PAYEE, 1), CAP_EXCEEDED);

        // The first entry expires on its own: a rolling window, not a calendar-day bucket.
        vm.warp(t0 + WINDOW);
        assertEq(_spent(vault, payeeWindow), 0.25 ether, "one live entry");
        _expectExecutionReverted(vault, _eth(PAYEE, 0.5 ether + 1), CAP_EXCEEDED);
        _run(vault, _eth(PAYEE, 0.5 ether));

        vm.warp(t0 + WINDOW + WINDOW / 2);
        assertEq(_spent(vault, payeeWindow), 0.5 ether, "second entry expired");
        _run(vault, _eth(PAYEE, 0.25 ether));
        assertEq(PAYEE.balance, 1.5 ether, "payee");
    }

    function test_windowEntryCapacityIsBounded() public {
        address vault = _newVault();
        for (uint256 i; i < PolicyVaultLayout.WINDOW_ENTRIES; ++i) {
            _run(vault, _eth(PAYEE, 1));
        }
        _expectExecutionReverted(vault, _eth(PAYEE, 1), GlauxPqPolicyModule.WindowFull.selector);
        _expectExecutionReverted(vault, _eth(PAYEE_TWO, 1), GlauxPqPolicyModule.WindowFull.selector);
        vm.warp(block.timestamp + WINDOW);
        _run(vault, _eth(PAYEE_TWO, 1));
        assertEq(PAYEE.balance + PAYEE_TWO.balance, PolicyVaultLayout.WINDOW_ENTRIES + 1, "payees");
    }
}

/// @notice A compromised daily hot key: bounded outflow, allowlist and fee ceiling.
contract GlauxPqPolicyVaultCompromiseTest is PolicyVaultTestBase {
    function test_compromisedKeyOutflowIsBoundedByRollingCaps() public {
        address vault = _newVault();
        uint256 t0 = block.timestamp;
        // The attacker holding the daily key spends every allowlisted headroom...
        _run(vault, _eth(PAYEE, ETH_PAYEE_CAP));
        _run(vault, _eth(PAYEE_TWO, ETH_ASSET_CAP - ETH_PAYEE_CAP));
        _run(vault, _pay(PAYEE, TOKEN_TRANSFER_CAP));
        _run(vault, _allow(SPENDER_CP, TOKEN_APPROVE_CAP));
        // ...and nothing more leaves inside the rolling window, whatever the counterparty or the size.
        vm.warp(t0 + WINDOW - 1);
        _expectExecutionReverted(vault, _eth(PAYEE_TWO, 1), GlauxPqPolicyModule.CapExceeded.selector);
        _blocked(vault, _eth(PAYEE, ETH_PAYEE_CAP + 1));
        _expectExecutionReverted(vault, _pay(PAYEE_TWO, 1), GlauxPqPolicyModule.CapExceeded.selector);
        _blocked(vault, _pay(PAYEE, TOKEN_TRANSFER_CAP + 1));
        _expectExecutionReverted(vault, _allow(SPENDER_CP, 1), GlauxPqPolicyModule.ApprovalOutstanding.selector);
        assertEq(vault.balance, VAULT_ETHER - ETH_ASSET_CAP, "vault ether");
        assertEq(token.balanceOf(vault), VAULT_TOKENS - TOKEN_TRANSFER_CAP, "vault tokens");
        assertEq(token.allowance(vault, SPENDER_CP), TOKEN_APPROVE_CAP, "allowance");
        assertEq(ATTACKER.balance + token.balanceOf(ATTACKER), 0, "attacker");
    }

    function test_compromisedKeyBlockedOutsideAllowlist() public {
        address vault = _newVault();
        PolicyVaultToken rogue = new PolicyVaultToken();
        rogue.mint(vault, 1_000);
        bytes4 transferFrom = bytes4(keccak256("transferFrom(address,address,uint256)"));
        bytes4 increaseAllowance = bytes4(keccak256("increaseAllowance(address,uint256)"));
        // Counterparties outside the allowlist, including a listed payee on an unlisted action.
        _blocked(vault, _eth(ATTACKER, 1));
        _blocked(vault, _pay(ATTACKER, 1));
        _blocked(vault, _allow(ATTACKER, 1));
        _blocked(vault, _allow(PAYEE, 1));
        // Tokens and selectors outside the allowlist.
        _blocked(vault, _daily(address(rogue), TRANSFER_SEL, PAYEE, 1));
        _blocked(vault, _daily(address(token), transferFrom, PAYEE, 1));
        _blocked(vault, _daily(address(token), increaseAllowance, SPENDER_CP, 1));
        _blocked(vault, _daily(address(0), TRANSFER_SEL, PAYEE, 1));
        // Reserve-only module functions and unknown payloads.
        _blocked(vault, abi.encodeCall(GlauxPqPolicyModule.resetDailyAuthority, (_dailyRoot(0))));
        _blocked(vault, hex"deadbeef");
        // An action that EntryPoint would call directly instead of through executeUserOp.
        PackedUserOperation memory op = _rawOp(vault, _eth(PAYEE, 1), 0);
        op.signature = _sign(op, 0);
        _expectRejected(op);
        // A key other than the enrolled one.
        _blockedFor(vault, _eth(PAYEE, 1), 7);

        assertEq(ATTACKER.balance + PAYEE.balance, 0, "ether outflow");
        assertEq(token.balanceOf(ATTACKER) + token.allowance(vault, ATTACKER), 0, "attacker tokens");
        assertEq(rogue.balanceOf(vault), 1_000, "unlisted token");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(vault, 0), 0, "EntryPoint nonce");
    }

    /// @dev The ceiling is (verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas.
    function test_compromisedKeyBlockedByFeeCeiling() public {
        address vault = _newVault();
        bytes memory action = _eth(PAYEE, 0.1 ether);
        PackedUserOperation memory op = _unsignedOp(vault, action, 0);
        op.accountGasLimits = bytes32(((DAILY_VERIFICATION_GAS + 1) << 128) | DAILY_CALL_GAS);
        op.signature = _sign(op, 0);
        _expectRejected(op);

        op = _unsignedOp(vault, action, 0);
        op.accountGasLimits = bytes32((DAILY_VERIFICATION_GAS << 128) | (DAILY_CALL_GAS + 1));
        op.signature = _sign(op, 0);
        _expectRejected(op);

        op = _unsignedOp(vault, action, 0);
        op.preVerificationGas = DAILY_PRE_VERIFICATION_GAS + 1;
        op.signature = _sign(op, 0);
        _expectRejected(op);

        op = _unsignedOp(vault, action, 0);
        op.gasFees = bytes32((uint256(DAILY_GAS_PRICE) << 128) | (DAILY_GAS_PRICE + 1));
        op.signature = _sign(op, 0);
        _expectRejected(op);

        // Shifting gas between fields at the same total stays within the ceiling.
        op = _unsignedOp(vault, action, 0);
        op.accountGasLimits = bytes32(((DAILY_VERIFICATION_GAS + 1) << 128) | DAILY_CALL_GAS);
        op.preVerificationGas = DAILY_PRE_VERIFICATION_GAS - 1;
        op.signature = _sign(op, 0);
        _submit(op);
        assertEq(PAYEE.balance, 0.1 ether, "payee");
    }
}

/// @notice EntryPoint caller checks and one-time execution ticket binding.
contract GlauxPqPolicyVaultTicketTest is PolicyVaultTestBase {
    function test_directCallsBypassingEntryPointAreRefused() public {
        address vault = _newVault();
        _run(vault, _propose(address(0), ATTACKER, 50 ether));
        bytes32 id = PolicyVaultLayout.proposalId(vault, 0);
        bytes memory unauthorized = abi.encodeWithSelector(GlauxPqPolicyModule.Unauthorized.selector);
        PackedUserOperation memory op = _signedOp(vault, _eth(PAYEE, 0.1 ether), 0);
        _expectCallRevert(vault, ATTACKER, _execCall(op), unauthorized);
        vm.prank(ATTACKER);
        assertEq(IGlauxAccount(vault).validateUserOp(op, bytes32(0), 0), 1, "validation by another caller");

        bytes[] memory reserveOnly = new bytes[](3);
        reserveOnly[0] = abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (id));
        reserveOnly[1] = abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ());
        reserveOnly[2] = abi.encodeCall(GlauxPqPolicyModule.resetDailyAuthority, (_dailyRoot(0)));
        for (uint256 i; i < reserveOnly.length; ++i) {
            _expectCallRevert(vault, ATTACKER, reserveOnly[i], unauthorized);
            _expectCallRevert(vault, ENTRYPOINT, reserveOnly[i], unauthorized);
        }
        // Daily actions exist only inside executeUserOp.
        vm.prank(ENTRYPOINT);
        (bool ok,) = vault.call(_eth(ATTACKER, 1 ether));
        assertFalse(ok, "daily action called directly");

        assertEq(_statusOf(vault, id), PolicyVaultLayout.PENDING, "proposal");
        assertEq(_frozenOf(vault), 0, "frozen");
        assertEq(_signerOf(vault, 1), _dailyRoot(0), "signer");
        assertEq(ATTACKER.balance + PAYEE.balance, 0, "outflow");
    }

    function test_executionTicketBindsAccountEpochGenerationNonceAndCallData() public {
        address vault = _newVault();
        address peer = _newVault();
        PackedUserOperation memory op = _signedOp(vault, _eth(PAYEE, 0.1 ether), 0);
        // Validation, negative probes and consumption share one external call: under `isolate = true` each top-level
        // call is its own transaction, and transient tickets do not survive between them.
        this.runTicketBindingChecks(vault, peer, op);
        assertEq(PAYEE.balance, 0.1 ether, "exact ticket executed once");
    }

    function runTicketBindingChecks(address vault, address peer, PackedUserOperation memory op) external {
        require(msg.sender == address(this), "self only");
        bytes memory noTicket = abi.encodeWithSelector(GlauxPqPolicyModule.NoTicket.selector);
        _expectCallRevert(vault, ENTRYPOINT, _execCall(op), noTicket);
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(vault).validateUserOp(op, opHash, 0), 0, "validation issues the ticket");

        PackedUserOperation memory other = _clone(op);
        other.callData = abi.encodePacked(EXECUTE_USER_OP, _eth(PAYEE, 0.2 ether));
        _expectCallRevert(vault, ENTRYPOINT, _execCall(other), noTicket);
        other = _clone(op);
        other.nonce = op.nonce + 1;
        _expectCallRevert(vault, ENTRYPOINT, _execCall(other), noTicket);
        other = _clone(op);
        other.sender = peer;
        _expectCallRevert(peer, ENTRYPOINT, _execCall(other), noTicket);

        vm.store(vault, bytes32(PolicyVaultLayout.GENERATION_SLOT), bytes32(uint256(1)));
        _expectCallRevert(vault, ENTRYPOINT, _execCall(op), noTicket);
        vm.store(vault, bytes32(PolicyVaultLayout.GENERATION_SLOT), bytes32(0));

        installModule(vault, address(policy), 2);
        _expectCallRevert(vault, ENTRYPOINT, _execCall(op), noTicket);
        installModule(vault, address(policy), 1);

        bytes memory unauthorized = abi.encodeWithSelector(GlauxPqPolicyModule.Unauthorized.selector);
        _expectCallRevert(vault, ATTACKER, _execCall(op), unauthorized);

        vm.prank(ENTRYPOINT);
        (bool ok,) = vault.call(_execCall(op));
        assertTrue(ok, "exact ticket");
        _expectCallRevert(vault, ENTRYPOINT, _execCall(op), noTicket);
    }
}

/// @notice Large-spend delay queue: propose, wait, execute; early execution; cancellation; freeze.
contract GlauxPqPolicyVaultQueueTest is PolicyVaultTestBase {
    function test_largeEthSpendRunsOnlyAfterDelay() public {
        address vault = _newVault();
        bytes32 id = PolicyVaultLayout.proposalId(vault, 0);
        uint256 readyAt = block.timestamp + DELAY;
        PackedUserOperation memory op = _signedOp(vault, _propose(address(0), COLD_STORAGE, 10 ether), 0);
        vm.expectEmit(true, true, false, true, vault);
        emit LargeSpendQueued(id, address(0), COLD_STORAGE, 10 ether, readyAt);
        _handle(op);
        assertEq(_statusOf(vault, id), PolicyVaultLayout.PENDING, "pending");
        assertEq(uint256(uint40(_proposalWord(vault, id, 0) >> 160)), readyAt, "readyAt");
        uint256 target = uint256(uint160(COLD_STORAGE)) | (uint256(1) << 160);
        assertEq(_proposalWord(vault, id, 1), target, "recipient and module epoch");
        assertEq(_proposalWord(vault, id, 2), 10 ether, "amount");

        _expectEarly(vault, id);
        vm.warp(readyAt - 1);
        _expectEarly(vault, id);
        vm.warp(readyAt);
        op = _signedOp(vault, _executeLarge(id), 0);
        vm.expectEmit(true, false, false, true, vault);
        emit LargeSpendExecuted(id);
        _handle(op);
        assertEq(COLD_STORAGE.balance, 10 ether, "recipient");
        assertEq(vault.balance, VAULT_ETHER - 10 ether, "vault");
        assertEq(_statusOf(vault, id), PolicyVaultLayout.EXECUTED, "executed");
        _blocked(vault, _executeLarge(id));

        // A delayed spend leaves the instant window untouched.
        assertEq(_spent(vault, PolicyVaultLayout.assetWindow(address(0))), 0, "instant window");
        _run(vault, _eth(PAYEE, ETH_PAYEE_CAP));
    }

    function test_proposalMustExceedInstantThreshold() public {
        address vault = _newVault();
        PolicyVaultToken rogue = new PolicyVaultToken();
        _blocked(vault, _propose(address(0), COLD_STORAGE, ETH_ASSET_CAP));
        _blocked(vault, _propose(address(token), COLD_STORAGE, TOKEN_ASSET_CAP));
        _blocked(vault, _propose(address(rogue), COLD_STORAGE, 1 ether));
        _blocked(vault, _propose(address(0), address(0), 10 ether));
        _run(vault, _propose(address(0), COLD_STORAGE, ETH_ASSET_CAP + 1));
        _run(vault, _propose(address(token), COLD_STORAGE, TOKEN_ASSET_CAP + 1));
        assertEq(_statusOf(vault, PolicyVaultLayout.proposalId(vault, 0)), PolicyVaultLayout.PENDING, "first");
        assertEq(_statusOf(vault, PolicyVaultLayout.proposalId(vault, 1)), PolicyVaultLayout.PENDING, "second");
        assertEq(uint256(vm.load(vault, bytes32(PolicyVaultLayout.COUNT_SLOT))), 2, "count");
    }

    function test_dailyKeyCancelsOneProposalAndRunsAnother() public {
        address vault = _newVault();
        _run(vault, _propose(address(0), COLD_STORAGE, 5 ether));
        _run(vault, _propose(address(token), COLD_STORAGE, 5_000));
        bytes32 first = PolicyVaultLayout.proposalId(vault, 0);
        bytes32 second = PolicyVaultLayout.proposalId(vault, 1);
        PackedUserOperation memory op = _signedOp(vault, _cancel(first), 0);
        vm.expectEmit(true, false, false, true, vault);
        emit LargeSpendCancelled(first);
        _handle(op);
        assertEq(_statusOf(vault, first), PolicyVaultLayout.CANCELLED, "cancelled");
        _blocked(vault, _cancel(first));

        vm.warp(block.timestamp + DELAY);
        _blocked(vault, _executeLarge(first));
        _run(vault, _executeLarge(second));
        assertEq(COLD_STORAGE.balance, 0, "cancelled ether");
        assertEq(token.balanceOf(COLD_STORAGE), 5_000, "token large spend");
        assertEq(token.balanceOf(vault), VAULT_TOKENS - 5_000, "vault tokens");
    }

    function test_compromisedLargeSpendWaitsAndReserveCancels() public {
        address vault = _newVault();
        uint256 readyAt = block.timestamp + DELAY;
        _run(vault, _propose(address(0), ATTACKER, 99 ether));
        bytes32 theft = PolicyVaultLayout.proposalId(vault, 0);
        _expectEarly(vault, theft);
        vm.warp(readyAt - 1);
        _expectEarly(vault, theft);

        // Inside the delay the reserve cancels it through a SEL_PQ_SPEND self-call.
        vm.expectEmit(true, false, false, true, vault);
        emit LargeSpendCancelled(theft);
        _reserveSelfCall(vault, abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (theft)));
        vm.warp(readyAt);
        _blocked(vault, _executeLarge(theft));
        _blocked(vault, _cancel(theft));
        assertEq(_statusOf(vault, theft), PolicyVaultLayout.CANCELLED, "cancelled");
        assertEq(ATTACKER.balance, 0, "attacker");
        assertEq(vault.balance, VAULT_ETHER, "vault");
    }

    function test_freezeBlocksDailySpendsAndQueuedExecution() public {
        address vault = _newVault();
        _run(vault, _propose(address(0), ATTACKER, 99 ether));
        bytes32 theft = PolicyVaultLayout.proposalId(vault, 0);
        PackedUserOperation memory op = _signedOp(vault, _freeze(), 0);
        vm.expectEmit(false, false, false, true, vault);
        emit PolicyFrozen(1);
        _handle(op);
        assertEq(_frozenOf(vault), 1, "frozen");

        vm.warp(block.timestamp + DELAY);
        _blocked(vault, _executeLarge(theft));
        _blocked(vault, _eth(PAYEE, 0.1 ether));
        _blocked(vault, _propose(address(0), ATTACKER, 2 ether));
        _blocked(vault, _cancel(theft));
        _blocked(vault, _freeze());

        // Only the reserve lifts the freeze, and it re-keys the daily authority while doing so.
        bytes memory unfreeze = abi.encodeCall(GlauxPqPolicyModule.resetDailyAuthority, (_dailyRoot(0)));
        bytes memory unauthorized = abi.encodeWithSelector(GlauxPqPolicyModule.Unauthorized.selector);
        _expectCallRevert(vault, ATTACKER, unfreeze, unauthorized);
        _reset(vault, 1);
        assertEq(_frozenOf(vault), 0, "unfrozen");
        assertEq(_generationOf(vault), 2, "generation");
        assertEq(_signerOf(vault, 1), _dailyRoot(1), "new signer");

        // The stale theft stays dead for every key, and the old key is revoked.
        _blockedFor(vault, _executeLarge(theft), 1);
        _blocked(vault, _eth(PAYEE, 0.1 ether));
        _runFor(vault, _eth(PAYEE, 0.1 ether), 1);
        assertEq(ATTACKER.balance, 0, "attacker");
        assertEq(PAYEE.balance, 0.1 ether, "payee");
    }

    /// @dev Both operations pass validation before either executes. The freeze runs first, so the queued execution
    /// meets the freeze at execution time.
    function test_freezeInBundleStopsQueuedExecution() public {
        address vault = _newVault();
        _run(vault, _propose(address(0), COLD_STORAGE, 10 ether));
        bytes32 id = PolicyVaultLayout.proposalId(vault, 0);
        vm.warp(block.timestamp + DELAY);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _signedOp(vault, _freeze(), 0);
        ops[1] = _signedOp(vault, _executeLarge(id), 1);
        bytes32 executeHash = IEntryPoint(ENTRYPOINT).getUserOpHash(ops[1]);
        vm.recordLogs();
        _handleAll(ops);
        bytes memory frozen = abi.encodeWithSelector(GlauxPqPolicyModule.Frozen.selector);
        assertEq(revertReasons(vm.getRecordedLogs(), executeHash, vault, frozen), 1, "execution meets the freeze");
        assertEq(COLD_STORAGE.balance, 0, "recipient");
        assertEq(_frozenOf(vault), 1, "frozen");
        assertEq(_statusOf(vault, id), PolicyVaultLayout.PENDING, "never executed");
    }
}

/// @notice PQ reserve kill-switch and fallback on the real core paths, and core frame integrity.
contract GlauxPqPolicyVaultReserveTest is PolicyVaultTestBase {
    function test_reserveModuleEpochBumpRevokesDailyKeyAndQueue() public {
        address vault = _newVault();
        // The compromised daily key queues a theft and pre-signs one more instant spend.
        _run(vault, _propose(address(0), ATTACKER, 99 ether));
        bytes32 theft = PolicyVaultLayout.proposalId(vault, 0);
        PackedUserOperation memory presigned = _signedOp(vault, _eth(PAYEE, 0.5 ether), 0);

        // Real SEL_PQ_MODULE from the reserve: the same module at the next epoch.
        _reserveSetModule(vault, address(policy), address(policy).codehash);
        assertEq(_signerOf(vault, 2), bytes32(0), "epoch 2 has no daily signer");
        _expectRejected(presigned);
        _blocked(vault, _eth(PAYEE, 0.5 ether));
        vm.warp(block.timestamp + DELAY);
        _blocked(vault, _executeLarge(theft));

        // The reserve enrolls a fresh daily key. The stale theft stays dead and the old key stays revoked.
        _reset(vault, 1);
        _blockedFor(vault, _executeLarge(theft), 1);
        _blocked(vault, _eth(PAYEE, 0.5 ether));
        _runFor(vault, _eth(PAYEE, 0.5 ether), 1);

        assertEq(ATTACKER.balance, 0, "attacker");
        assertEq(PAYEE.balance, 0.5 ether, "payee");
        assertEq(vault.balance, VAULT_ETHER - 0.5 ether, "vault");
        assertEq(_statusOf(vault, theft), PolicyVaultLayout.PENDING, "theft never ran");
    }

    function test_reserveRemovesModuleAndKeepsDirectSpend() public {
        address vault = _newVault();
        _run(vault, _propose(address(0), ATTACKER, 99 ether));
        bytes32 theft = PolicyVaultLayout.proposalId(vault, 0);

        _reserveSetModule(vault, address(0), bytes32(0));
        assertEq(moduleWordOf(vault), uint256(2) << 160, "module word");
        assertEq(moduleHashOf(vault), bytes32(0), "module hash");
        _blocked(vault, _eth(PAYEE, 0.1 ether));
        vm.warp(block.timestamp + DELAY);
        _blocked(vault, _executeLarge(theft));
        (bool ok, bytes memory ret) = vault.call(abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (theft)));
        assertFalse(ok, "module call without a module");
        assertEq(ret, errNoModule(), "revert");

        // Direct SEL_PQ_SPEND keeps full control without any module.
        ECall[] memory cs = new ECall[](2);
        bytes memory sweep = abi.encodeCall(PolicyVaultToken.transfer, (COLD_STORAGE, 50_000));
        cs[0] = ECall(COLD_STORAGE, 40 ether, NATIVE_CALL_GAS, "");
        cs[1] = ECall(address(token), 0, TOKEN_CALL_GAS, sweep);
        _reserveSpend(vault, cs);
        assertEq(COLD_STORAGE.balance, 40 ether, "cold ether");
        assertEq(token.balanceOf(COLD_STORAGE), 50_000, "cold tokens");
        assertEq(ATTACKER.balance, 0, "attacker");
        assertEq(pqRootOf(vault), _reserveRoot(), "reserve root");
        assertTrue(IGlauxAccount(vault).isPqMode(), "PQ mode");
    }

    function test_reserveSpendsWhileFrozenAndAfterModuleSwap() public {
        address vault = _newVault();
        _run(vault, _freeze());
        _blocked(vault, _eth(PAYEE, 0.1 ether));
        _reserveSpend(vault, _ethCall(COLD_STORAGE, 5 ether));
        assertEq(COLD_STORAGE.balance, 5 ether, "spend while frozen");

        // The reserve swaps in a stricter policy without native daily spends.
        AssetCap[] memory caps = new AssetCap[](1);
        caps[0] = AssetCap(address(token), TOKEN_ASSET_CAP);
        PolicyRule[] memory rules = new PolicyRule[](1);
        rules[0] = PolicyRule(address(token), TRANSFER_SEL, PAYEE, TOKEN_TRANSFER_CAP);
        GlauxPqPolicyModule stricter = _deployPolicy(caps, rules);
        _reserveSetModule(vault, address(stricter), address(stricter).codehash);
        _blocked(vault, _pay(PAYEE, 1));
        _reserveSpend(vault, _ethCall(COLD_STORAGE, 5 ether));
        assertEq(COLD_STORAGE.balance, 10 ether, "spend after swap");

        // The reserve re-keys the daily path on the new module, which enforces its own policy.
        _reset(vault, 1);
        _runFor(vault, _pay(PAYEE, 100), 1);
        _blockedFor(vault, _eth(PAYEE, 1), 1);
        assertEq(token.balanceOf(PAYEE), 100, "payee tokens");
        assertEq(PAYEE.balance, 0, "payee ether");
        assertEq(_frozenOf(vault), 0, "frozen");
    }

    function test_policyWritesOnlyIsolatedSlots() public {
        address vault = _newVault();
        bytes32 frame = _coreFrame(vault);
        _recordedRun(vault, _eth(PAYEE, 0.5 ether));
        _recordedRun(vault, _pay(PAYEE, 400));
        _recordedRun(vault, _allow(SPENDER_CP, 100));
        _recordedRun(vault, _propose(address(0), COLD_STORAGE, 5 ether));
        _recordedRun(vault, _cancel(PolicyVaultLayout.proposalId(vault, 0)));
        _recordedRun(vault, _freeze());
        assertEq(_coreFrame(vault), frame, "core frame");

        // A reserve self-call runs the module under LOCK: the only core write is the core's own state word.
        bytes32 configuration = _configFrame(vault);
        vm.record();
        _reset(vault, 1);
        (, bytes32[] memory writes) = vm.accesses(vault);
        for (uint256 i; i < writes.length; ++i) {
            if (_isCoreSlot(writes[i])) assertEq(uint256(writes[i]), STATE_SLOT, "core write");
        }
        assertEq(_configFrame(vault), configuration, "core configuration");
        assertEq(_signerOf(vault, 1), _dailyRoot(1), "signer");
    }

    function test_validationRefusesForeignOperationShapes() public {
        address vault = _newVault();
        address peer = _newVault();
        PackedUserOperation memory op = _signedOp(vault, _eth(PAYEE, 0.1 ether), 0);
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        assertEq(_validate(vault, op, opHash), 0, "exact operation");
        assertEq(_validate(peer, op, opHash), 1, "foreign sender");
        assertEq(_validate(vault, op, bytes32(uint256(opHash) ^ 1)), 1, "other userOpHash");
        PackedUserOperation memory other = _clone(op);
        other.initCode = hex"01";
        assertEq(_validate(vault, other, opHash), 1, "initCode");
        other = _clone(op);
        other.paymasterAndData = hex"01";
        assertEq(_validate(vault, other, opHash), 1, "paymaster");
        other = _clone(op);
        other.signature = bytes.concat(op.signature, hex"00");
        assertEq(_validate(vault, other, opHash), 1, "signature length");
        vm.store(vault, bytes32(PolicyVaultLayout.signerSlot(1)), bytes32(0));
        assertEq(_validate(vault, op, opHash), 1, "no enrolled signer");
    }

    function _recordedRun(address vault, bytes memory action) private {
        PackedUserOperation memory op = _signedOp(vault, action, 0);
        vm.record();
        _submit(op);
        (, bytes32[] memory writes) = vm.accesses(vault);
        assertGt(writes.length, 0, "no policy write");
        for (uint256 i; i < writes.length; ++i) {
            assertFalse(_isCoreSlot(writes[i]), "core slot written");
        }
        (, bytes32[] memory moduleWrites) = vm.accesses(address(policy));
        assertEq(moduleWrites.length, 0, "module storage written");
    }

    function _validate(address vault, PackedUserOperation memory op, bytes32 opHash) private returns (uint256) {
        vm.prank(ENTRYPOINT);
        return IGlauxAccount(vault).validateUserOp(op, opHash, 0);
    }
}
