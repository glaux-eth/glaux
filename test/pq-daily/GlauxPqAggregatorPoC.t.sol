// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC20} from "forge-std/interfaces/IERC20.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";

struct DailyCall {
    uint256 nonce;
    uint48 validUntil;
    bytes4 action;
    address counterparty;
    uint256 amount;
}

struct DailyAuthorization {
    address account;
    uint256 chainId;
    bytes32 policyHash;
    uint32 moduleEpoch;
    bytes32 schemeId;
    bytes32 signerSetRoot;
    uint256 nonce;
    uint48 validUntil;
    bytes32 callsHash;
    bytes32 assetLimits;
    uint256 maxFeeWei;
}

struct AssetLimit {
    address token;
    bytes4 action;
    address counterparty;
    uint256 maxAmount;
}

struct AuthorizedCall {
    address target;
    uint256 value;
    bytes data;
}

/// @dev Publicly computable fixture values. They have no signature or proof security.
library PqDailyFixtures {
    bytes32 internal constant SIGNER_SLOT = bytes32(uint256(keccak256("glaux.pqDaily.poc.signerSetRoot")) - 1);
    /// @dev Authority generation of the daily policy. Advancing it invalidates outstanding authorizations and tickets.
    bytes32 internal constant GENERATION_SLOT =
        bytes32(uint256(keccak256("glaux.pqDaily.poc.authorityGeneration")) - 1);
    uint256 internal constant KEY_LENGTH = 1024;
    uint256 internal constant WITNESS_LENGTH = KEY_LENGTH + 32;
    bytes1 internal constant DIRECT = 0x00;
    bytes1 internal constant AGGREGATED = 0x01;

    function mockSignature(bytes32 digest, bytes32 root) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.pqDaily.poc.signature", digest, root));
    }

    function verify(bytes32 digest, bytes32 root, bytes calldata witness) internal pure returns (bool) {
        return witness.length == WITNESS_LENGTH && keccak256(witness[:KEY_LENGTH]) == root
            && bytes32(witness[KEY_LENGTH:]) == mockSignature(digest, root);
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Delegated single-call profile for one known ERC-20. The direct path accepts publicly computable fixture
/// signatures, so anyone can authorize any call inside the policy. The fixture installs the signer commitment and
/// the authority generation directly.
contract GlauxPqDailyModulePoC {
    bytes32 private constant AUTHORIZATION_DOMAIN = keccak256("glaux.pqDaily.authorization.v1");
    bytes32 private constant TICKET_DOMAIN = keccak256("glaux.pqDaily.poc.ticket");
    bytes32 private constant MOCK_SCHEME = keccak256("glaux.pqDaily.poc.mockSignature");
    bytes4 private constant TRANSFER = IERC20.transfer.selector;
    bytes4 private constant APPROVE = IERC20.approve.selector;

    address private immutable ENTRY_POINT;
    address private immutable AGGREGATOR;
    bytes32 private immutable AGGREGATOR_HASH;
    address private immutable TOKEN;
    address private immutable RECIPIENT;
    address private immutable SPENDER;
    uint256 private immutable TRANSFER_CAP;
    uint256 private immutable APPROVAL_CAP;
    uint256 private immutable MAX_FEE_WEI;
    bytes32 private immutable ASSET_LIMITS;
    bytes32 private immutable POLICY_HASH;

    error InvalidPolicy();
    error InvalidDailyOperation();
    error TokenCallFailed();

    constructor(
        address entryPoint,
        address aggregator,
        AssetLimit memory transferLimit,
        AssetLimit memory approvalLimit,
        uint256 maxFeeWei
    ) {
        if (
            entryPoint == address(0) || aggregator.code.length == 0 || transferLimit.token.code.length == 0
                || approvalLimit.token != transferLimit.token || transferLimit.action != IERC20.transfer.selector
                || approvalLimit.action != IERC20.approve.selector || transferLimit.counterparty == address(0)
                || approvalLimit.counterparty == address(0)
        ) revert InvalidPolicy();
        ENTRY_POINT = entryPoint;
        AGGREGATOR = aggregator;
        AGGREGATOR_HASH = aggregator.codehash;
        TOKEN = transferLimit.token;
        RECIPIENT = transferLimit.counterparty;
        SPENDER = approvalLimit.counterparty;
        TRANSFER_CAP = transferLimit.maxAmount;
        APPROVAL_CAP = approvalLimit.maxAmount;
        MAX_FEE_WEI = maxFeeWei;
        // One token, so the canonical order is by action: approve (0x095ea7b3) before transfer (0xa9059cbb).
        AssetLimit[] memory limits = new AssetLimit[](2);
        limits[0] = approvalLimit;
        limits[1] = transferLimit;
        bytes32 limitsHash = keccak256(abi.encode(limits));
        ASSET_LIMITS = limitsHash;
        POLICY_HASH = keccak256(
            abi.encode("glaux.pqDaily.poc.policy", entryPoint, aggregator, aggregator.codehash, limitsHash, maxFeeWei)
        );
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256 missingAccountFunds)
        external
        payable
        returns (uint256)
    {
        if (
            msg.sender != ENTRY_POINT || op.sender != address(this) || op.initCode.length != 0
                || op.paymasterAndData.length != 0 || op.signature.length == 0 || !_withinFeeCap(op)
        ) return 1;

        DailyCall memory item = _decode(op.callData);
        if (item.nonce != op.nonce || !_withinPolicy(item)) return 1;
        bytes32 root = GlauxState.loadWord(uint256(PqDailyFixtures.SIGNER_SLOT));
        if (root == bytes32(0)) return 1;

        bytes1 mode = op.signature[0];
        if (mode == PqDailyFixtures.DIRECT) {
            if (!PqDailyFixtures.verify(_digest(item, root), root, op.signature[1:])) return 1;
        } else if (
            mode != PqDailyFixtures.AGGREGATED
                || (op.signature.length != 1 && op.signature.length != 1 + PqDailyFixtures.WITNESS_LENGTH)
        ) {
            return 1;
        } else if (!GlauxState.admissible(AGGREGATOR, AGGREGATOR_HASH)) {
            // The pinned aggregator lost its code, changed code or became a delegation: fail closed.
            return 1;
        }

        if (missingAccountFunds != 0) {
            (bool paid,) = payable(ENTRY_POINT).call{value: missingAccountFunds}("");
            if (!paid) return 1;
        }
        bytes32 ticket = _ticket(item);
        assembly ("memory-safe") {
            tstore(ticket, 1)
        }
        return mode == PqDailyFixtures.DIRECT ? 0 : uint256(uint160(AGGREGATOR));
    }

    function dailyAuthorization(bytes calldata callData) external view returns (bytes32 digest, bytes32 root) {
        root = GlauxState.loadWord(uint256(PqDailyFixtures.SIGNER_SLOT));
        digest = _digest(_decode(callData), root);
    }

    function executeDaily(DailyCall calldata item) external {
        if (msg.sender != ENTRY_POINT || !_withinPolicy(item)) revert InvalidDailyOperation();
        // Recomputed from the live epoch and generation: a change since validation finds no ticket.
        bytes32 ticket = _ticket(item);
        uint256 authorized;
        assembly ("memory-safe") {
            authorized := tload(ticket)
            tstore(ticket, 0)
        }
        if (authorized != 1) revert InvalidDailyOperation();

        (bool ok, bytes memory result) = TOKEN.call(abi.encodeWithSelector(item.action, item.counterparty, item.amount));
        if (!ok || result.length != 32 || !abi.decode(result, (bool))) revert TokenCallFailed();
    }

    function _decode(bytes calldata data) private pure returns (DailyCall memory) {
        if (data.length != 4 + 5 * 32 || bytes4(data[:4]) != GlauxPqDailyModulePoC.executeDaily.selector) {
            revert InvalidDailyOperation();
        }
        return abi.decode(data[4:], (DailyCall));
    }

    function _withinPolicy(DailyCall memory item) private view returns (bool) {
        if (item.validUntil == 0 || block.timestamp > item.validUntil) return false;
        if (item.action == TRANSFER) return item.counterparty == RECIPIENT && item.amount <= TRANSFER_CAP;
        return item.action == APPROVE && item.counterparty == SPENDER && item.amount <= APPROVAL_CAP;
    }

    function _withinFeeCap(PackedUserOperation calldata op) private view returns (bool) {
        uint256 gasLimits = uint256(op.accountGasLimits);
        uint256 executionAndValidationGas = (gasLimits >> 128) + uint128(gasLimits);
        uint256 price = uint128(uint256(op.gasFees));
        if (price == 0) return true;
        uint256 gasBudget = MAX_FEE_WEI / price;
        return executionAndValidationGas <= gasBudget && op.preVerificationGas <= gasBudget - executionAndValidationGas;
    }

    function _digest(DailyCall memory item, bytes32 root) private view returns (bytes32) {
        DailyAuthorization memory auth = DailyAuthorization({
            account: address(this),
            chainId: block.chainid,
            policyHash: keccak256(abi.encode(POLICY_HASH, _authorityGeneration())),
            moduleEpoch: _moduleEpoch(),
            schemeId: MOCK_SCHEME,
            signerSetRoot: root,
            nonce: item.nonce,
            validUntil: item.validUntil,
            callsHash: _callsHash(item),
            assetLimits: ASSET_LIMITS,
            maxFeeWei: MAX_FEE_WEI
        });
        return keccak256(abi.encode(AUTHORIZATION_DOMAIN, auth));
    }

    /// @dev Ticket key over (account, moduleEpoch, authorityGeneration, nonce, callsHash).
    function _ticket(DailyCall memory item) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                TICKET_DOMAIN, address(this), _moduleEpoch(), _authorityGeneration(), item.nonce, _callsHash(item)
            )
        );
    }

    function _callsHash(DailyCall memory item) private view returns (bytes32) {
        AuthorizedCall[] memory calls = new AuthorizedCall[](1);
        calls[0] = AuthorizedCall(TOKEN, 0, abi.encodeWithSelector(item.action, item.counterparty, item.amount));
        return keccak256(abi.encode(calls));
    }

    function _moduleEpoch() private view returns (uint32) {
        return uint32(GlauxState.loadModuleWord() >> 160);
    }

    function _authorityGeneration() private view returns (uint256) {
        return uint256(GlauxState.loadWord(uint256(PqDailyFixtures.GENERATION_SLOT)));
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Replaces a verified batch proof with an ordered transcript hash that anyone can compute. It stands in for an
/// on-chain hash-based STARK verifier and provides none of its soundness. Aggregation checks the original witnesses.
contract MockPqStarkAggregator is IAggregator {
    IEntryPoint private immutable ENTRY_POINT;

    error InvalidMockProof();

    constructor(IEntryPoint entryPoint) {
        ENTRY_POINT = entryPoint;
    }

    function validateUserOpSignature(PackedUserOperation calldata op) external view returns (bytes memory) {
        _statement(op, true);
        return hex"01";
    }

    function aggregateSignatures(PackedUserOperation[] calldata ops) external view returns (bytes memory) {
        return abi.encode(_batchHash(ops, true));
    }

    function validateSignatures(PackedUserOperation[] calldata ops, bytes calldata signature) external view {
        if (signature.length != 32 || bytes32(signature) != _batchHash(ops, false)) revert InvalidMockProof();
    }

    function _batchHash(PackedUserOperation[] calldata ops, bool withWitness) private view returns (bytes32) {
        bytes32[] memory statements = new bytes32[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            statements[i] = _statement(ops[i], withWitness);
        }
        return keccak256(abi.encode("glaux.pqDaily.poc.batch", block.chainid, address(this), statements));
    }

    function _statement(PackedUserOperation calldata op, bool withWitness) private view returns (bytes32) {
        (bytes32 digest, bytes32 root) = GlauxPqDailyModulePoC(op.sender).dailyAuthorization(op.callData);
        if (op.signature.length == 0 || op.signature[0] != PqDailyFixtures.AGGREGATED) revert InvalidMockProof();
        if (withWitness) {
            if (!PqDailyFixtures.verify(digest, root, op.signature[1:])) revert InvalidMockProof();
        } else if (op.signature.length != 1) {
            revert InvalidMockProof();
        }
        return keccak256(abi.encode(ENTRY_POINT.getUserOpHash(op), digest));
    }
}

contract PqDailyTestToken {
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
}

/// @dev Returns a valid aggregator word after corrupting an immutable core frame slot.
contract PqDailyFrameFaultProbe {
    uint256 private constant INIT_POLICY_SLOT = uint256(keccak256("glaux.account.initPolicy")) - 1;
    address private immutable AGGREGATOR;

    constructor(address aggregator) {
        AGGREGATOR = aggregator;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        uint256 slot = INIT_POLICY_SLOT;
        assembly ("memory-safe") {
            sstore(slot, xor(sload(slot), 1))
        }
        return abi.encode(uint256(uint160(AGGREGATOR)));
    }
}

contract GlauxPqAggregatorPoCTest is UpgradedKit {
    uint256 private constant BATCH_SIZE = 5;
    uint256 private constant VERIFICATION_GAS = 400_000;
    uint256 private constant CALL_GAS = 150_000;
    uint256 private constant PRE_VERIFICATION_GAS = 60_000;
    uint256 private constant MAX_FEE_WEI = (VERIFICATION_GAS + CALL_GAS + PRE_VERIFICATION_GAS) * 1 gwei;
    uint256 private constant TRANSFER_CAP = 10;
    uint256 private constant APPROVAL_CAP = 3;
    address private constant SPENDER = address(0xBEEF);

    PqDailyTestToken private token;
    GlauxPqDailyModulePoC private module;
    MockPqStarkAggregator private aggregator;

    function setUp() public override {
        super.setUp();
        token = new PqDailyTestToken();
        aggregator = new MockPqStarkAggregator(IEntryPoint(ENTRYPOINT));
        AssetLimit memory transferLimit = AssetLimit(address(token), token.transfer.selector, RECIPIENT, TRANSFER_CAP);
        AssetLimit memory approvalLimit = AssetLimit(address(token), token.approve.selector, SPENDER, APPROVAL_CAP);
        module = new GlauxPqDailyModulePoC(ENTRYPOINT, address(aggregator), transferLimit, approvalLimit, MAX_FEE_WEI);
    }

    function test_frozenAccountReturnsAggregatorVerbatim() public {
        address account = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.signature = hex"01";
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory result) = account.call(abi.encodeCall(IGlauxAccount.validateUserOp, (op, opHash, 0)));
        assertTrue(ok);
        assertEq(result, abi.encode(uint256(uint160(address(aggregator)))));
    }

    function test_coreFrameGuardRejectsDirtyAggregatorReturn() public {
        address account = _newDailyAccount();
        PqDailyFrameFaultProbe probe = new PqDailyFrameFaultProbe(address(aggregator));
        installModule(account, address(probe), 2);
        bytes32 frame = _coreFrame(account);
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.signature = hex"01";
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);

        vm.expectRevert(errBadState());
        vm.prank(ENTRYPOINT);
        IGlauxAccount(account).validateUserOp(op, opHash, 0);
        assertEq(_coreFrame(account), frame);
    }

    function test_entryPointExecutesFiveAccountsWithIntactCoreFrames() public {
        PackedUserOperation[] memory ops = new PackedUserOperation[](BATCH_SIZE);
        bytes32[BATCH_SIZE] memory frames;
        for (uint256 i; i < BATCH_SIZE; ++i) {
            address account = _newDailyAccount();
            frames[i] = _coreFrame(account);
            ops[i] = _op(account, token.transfer.selector, RECIPIENT, i + 1, 1 gwei);
            ops[i].signature = _witness(ops[i], PqDailyFixtures.AGGREGATED);
        }
        bytes memory proof = aggregator.aggregateSignatures(ops);
        for (uint256 i; i < BATCH_SIZE; ++i) {
            ops[i].signature = aggregator.validateUserOpSignature(ops[i]);
        }
        IEntryPoint.UserOpsPerAggregator[] memory groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0] = IEntryPoint.UserOpsPerAggregator(ops, aggregator, abi.encode(uint256(bytes32(proof)) ^ 1));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(aggregator)));
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleAggregatedOps(groups, payable(COINBASE));

        groups[0].signature = proof;
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleAggregatedOps(groups, payable(COINBASE));
        for (uint256 i; i < BATCH_SIZE; ++i) {
            assertEq(token.balanceOf(ops[i].sender), 100 - (i + 1));
            assertEq(IEntryPoint(ENTRYPOINT).getNonce(ops[i].sender, 0), 1);
            assertEq(_coreFrame(ops[i].sender), frames[i]);
        }
        assertEq(token.balanceOf(RECIPIENT), 15);
    }

    function test_directFallbackWorksWithAggregatorUnavailable() public {
        address account = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, TRANSFER_CAP, 1 gwei);
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        bytes32 frame = _coreFrame(account);
        vm.etch(address(aggregator), hex"");
        _handleDirect(op);
        assertEq(token.balanceOf(RECIPIENT), TRANSFER_CAP);
        assertEq(_coreFrame(account), frame);
    }

    function test_assetSpenderAndFeeCaps() public {
        address account = _newDailyAccount();
        _assertRejected(_op(account, token.transfer.selector, RECIPIENT, TRANSFER_CAP + 1, 1 gwei));
        _assertRejected(_op(account, token.approve.selector, SPENDER, APPROVAL_CAP + 1, 1 gwei));
        _assertRejected(_op(account, token.approve.selector, RECIPIENT, 1, 1 gwei));
        _assertRejected(_op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei + 1));

        PackedUserOperation memory op = _op(account, token.approve.selector, SPENDER, APPROVAL_CAP, 1 gwei);
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        _handleDirect(op);
        assertEq(token.allowance(account, SPENDER), APPROVAL_CAP);
        assertEq(token.allowance(account, RECIPIENT), 0);
    }

    function test_wrongRecipientAndUnsupportedSelectorRejected() public {
        address account = _newDailyAccount();
        // A transfer within the cap to anyone other than the pinned recipient, including the pinned spender.
        _assertRejected(_op(account, token.transfer.selector, SPENDER, 1, 1 gwei));
        _assertRejected(_op(account, token.transfer.selector, address(0xDEAD), 1, 1 gwei));
        _assertRejected(_op(account, token.transfer.selector, address(0), 1, 1 gwei));
        // Selectors outside the pinned transfer and approve actions, aimed at either pinned counterparty.
        _assertRejected(_op(account, IERC20.transferFrom.selector, RECIPIENT, 1, 1 gwei));
        _assertRejected(_op(account, IERC20.transferFrom.selector, SPENDER, 1, 1 gwei));
        _assertRejected(_op(account, bytes4(keccak256("increaseAllowance(address,uint256)")), SPENDER, 1, 1 gwei));
        _assertRejected(_op(account, bytes4(0), RECIPIENT, 1, 1 gwei));
        assertEq(token.balanceOf(account), 100);
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(account, 0), 0);
    }

    /// @dev The ceiling is (verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas. Each gas field
    /// alone can breach it at the exact ceiling price.
    function test_feeCapCoversEveryGasField() public {
        address account = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        _assertRejected(op);

        op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | (CALL_GAS + 1));
        _assertRejected(op);

        op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.preVerificationGas = PRE_VERIFICATION_GAS + 1;
        _assertRejected(op);

        // Shifting gas between fields at the same total stays within the ceiling.
        op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS - 1;
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        _handleDirect(op);
        assertEq(token.balanceOf(RECIPIENT), 1);
    }

    /// @dev EntryPoint calls the group's aggregator before account validation, so the account must refuse an
    /// aggregator address whose code no longer matches the policy. A refusal pays no prefund and issues no ticket.
    function test_aggregatedValidationFailsClosedWhenAggregatorLosesAdmissibility() public {
        address account = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.signature = hex"01";
        bytes32 opHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        bytes memory aggregatorCode = address(aggregator).code;
        uint256 balance = account.balance;

        // Run refused validation and execution probe in one external call so transient tickets survive `isolate = true`.
        this.runRefusedAggregatorNoTicketCheck(account, op, opHash, balance);

        // The direct path does not depend on the aggregator.
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(account).validateUserOp(op, opHash, 0), 0, "direct path");

        vm.etch(address(aggregator), aggregatorCode);
        op.signature = hex"01";
        vm.prank(ENTRYPOINT);
        assertEq(
            IGlauxAccount(account).validateUserOp(op, opHash, 0), uint256(uint160(address(aggregator))), "restored"
        );
    }

    function runRefusedAggregatorNoTicketCheck(
        address account,
        PackedUserOperation memory op,
        bytes32 opHash,
        uint256 balance
    ) external {
        require(msg.sender == address(this), "self only");
        vm.etch(address(aggregator), hex"00");
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(account).validateUserOp(op, opHash, 1 wei), 1, "changed aggregator code");

        vm.etch(address(aggregator), hex"");
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(account).validateUserOp(op, opHash, 1 wei), 1, "removed aggregator code");
        assertEq(account.balance, balance, "prefund paid on refusal");

        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = account.call(op.callData);
        assertFalse(ok, "a refused validation issued a ticket");
        assertEq(ret, abi.encodeWithSelector(GlauxPqDailyModulePoC.InvalidDailyOperation.selector));
    }

    function test_executionTicketBindsAccountEpochGenerationNonceAndCalls() public {
        address account = _newDailyAccount();
        address peer = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 2, 1 gwei);
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        DailyCall memory item =
            DailyCall(op.nonce, uint48(block.timestamp + 1 days), token.transfer.selector, RECIPIENT, 2);
        assertEq(op.callData, abi.encodeCall(GlauxPqDailyModulePoC.executeDaily, (item)));

        // Run validate + negative probes + consume in one external call so transient tickets survive `isolate = true`.
        this.runTicketBindingChecks(account, peer, op, item);
        assertEq(token.balanceOf(RECIPIENT), 2);
    }

    function runTicketBindingChecks(address account, address peer, PackedUserOperation memory op, DailyCall memory item)
        external
    {
        require(msg.sender == address(this), "self only");
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(account).validateUserOp(op, bytes32(0), 0), 0);

        DailyCall memory other = DailyCall(item.nonce, item.validUntil, item.action, item.counterparty, 1);
        _expectNoTicket(account, abi.encodeCall(GlauxPqDailyModulePoC.executeDaily, (other)), "other calls");
        other = DailyCall(item.nonce + 1, item.validUntil, item.action, item.counterparty, item.amount);
        _expectNoTicket(account, abi.encodeCall(GlauxPqDailyModulePoC.executeDaily, (other)), "other nonce");
        _expectNoTicket(peer, op.callData, "other account");

        vm.store(account, PqDailyFixtures.GENERATION_SLOT, bytes32(uint256(1)));
        _expectNoTicket(account, op.callData, "advanced generation");
        vm.store(account, PqDailyFixtures.GENERATION_SLOT, bytes32(0));

        installModule(account, address(module), 2);
        _expectNoTicket(account, op.callData, "advanced module epoch");
        installModule(account, address(module), 1);

        (bool ok, bytes memory ret) = account.call(op.callData);
        assertFalse(ok, "consumed by a caller other than EntryPoint");
        assertEq(ret, abi.encodeWithSelector(GlauxPqDailyModulePoC.InvalidDailyOperation.selector));

        vm.prank(ENTRYPOINT);
        (ok,) = account.call(op.callData);
        assertTrue(ok, "exact ticket");
        _expectNoTicket(account, op.callData, "consumed ticket");
    }

    function test_constructorRejectsInconsistentPolicy() public {
        PqDailyTestToken other = new PqDailyTestToken();
        AssetLimit memory transferLimit = AssetLimit(address(token), IERC20.transfer.selector, RECIPIENT, TRANSFER_CAP);
        AssetLimit memory approvalLimit = AssetLimit(address(token), IERC20.approve.selector, SPENDER, APPROVAL_CAP);

        approvalLimit.token = address(other);
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        approvalLimit.token = address(token);

        transferLimit.action = IERC20.transferFrom.selector;
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        transferLimit.action = IERC20.approve.selector;
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        transferLimit.action = IERC20.transfer.selector;

        approvalLimit.action = IERC20.transfer.selector;
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        approvalLimit.action = bytes4(keccak256("increaseAllowance(address,uint256)"));
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        approvalLimit.action = IERC20.approve.selector;

        transferLimit.counterparty = address(0);
        _expectInvalidPolicy(address(aggregator), transferLimit, approvalLimit);
        transferLimit.counterparty = RECIPIENT;

        _expectInvalidPolicy(address(0xA66), transferLimit, approvalLimit);

        GlauxPqDailyModulePoC accepted =
            new GlauxPqDailyModulePoC(ENTRYPOINT, address(aggregator), transferLimit, approvalLimit, MAX_FEE_WEI);
        assertEq(address(accepted).codehash, address(module).codehash);
    }

    function test_directVerificationReadsOneSignerCommitmentWord() public {
        address account = _newDailyAccount();
        PackedUserOperation memory op = _op(account, token.transfer.selector, RECIPIENT, 1, 1 gwei);
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        bytes32 root = keccak256(_publicKey(account));
        assertEq(vm.load(account, PqDailyFixtures.SIGNER_SLOT), root);

        vm.record();
        vm.prank(ENTRYPOINT);
        uint256 result = IGlauxAccount(account).validateUserOp(op, bytes32(0), 0);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(account);
        assertEq(result, 0);
        assertEq(writes.length, 0);
        bool readRoot;
        for (uint256 i; i < reads.length; ++i) {
            if (reads[i] == PqDailyFixtures.SIGNER_SLOT) {
                readRoot = true;
            } else if (reads[i] != PqDailyFixtures.GENERATION_SLOT) {
                assertTrue(_isCoreSlot(reads[i]), "unexpected persistent signer storage");
            }
        }
        assertTrue(readRoot);

        vm.store(account, PqDailyFixtures.SIGNER_SLOT, bytes32(uint256(root) ^ 1));
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(account).validateUserOp(op, bytes32(0), 0), 1);
    }

    function _newDailyAccount() private returns (address account) {
        account = migratedAccount();
        installModule(account, address(module), 1);
        vm.store(account, PqDailyFixtures.SIGNER_SLOT, keccak256(_publicKey(account)));
        token.mint(account, 100);
        IEntryPoint(ENTRYPOINT).depositTo{value: 0.01 ether}(account);
    }

    function _op(address account, bytes4 action, address counterparty, uint256 amount, uint128 price)
        private
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = account;
        op.nonce = IEntryPoint(ENTRYPOINT).getNonce(account, 0);
        DailyCall memory item = DailyCall(op.nonce, uint48(block.timestamp + 1 days), action, counterparty, amount);
        op.callData = abi.encodeCall(GlauxPqDailyModulePoC.executeDaily, (item));
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(price) << 128) | price);
    }

    function _publicKey(address account) private pure returns (bytes memory) {
        return bytes.concat(abi.encode(account), new bytes(PqDailyFixtures.KEY_LENGTH - 32));
    }

    function _witness(PackedUserOperation memory op, bytes1 mode) private view returns (bytes memory) {
        (bytes32 digest, bytes32 root) = GlauxPqDailyModulePoC(op.sender).dailyAuthorization(op.callData);
        return abi.encodePacked(mode, _publicKey(op.sender), PqDailyFixtures.mockSignature(digest, root));
    }

    function _handleDirect(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleOps(ops, payable(COINBASE));
    }

    function _assertRejected(PackedUserOperation memory op) private {
        op.signature = _witness(op, PqDailyFixtures.DIRECT);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handleDirect(op);
    }

    function _expectNoTicket(address account, bytes memory callData, string memory tag) private {
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = account.call(callData);
        assertFalse(ok, tag);
        assertEq(ret, abi.encodeWithSelector(GlauxPqDailyModulePoC.InvalidDailyOperation.selector), tag);
    }

    function _expectInvalidPolicy(
        address aggregatorAddress,
        AssetLimit memory transferLimit,
        AssetLimit memory approvalLimit
    ) private {
        vm.expectRevert(GlauxPqDailyModulePoC.InvalidPolicy.selector);
        new GlauxPqDailyModulePoC(ENTRYPOINT, aggregatorAddress, transferLimit, approvalLimit, MAX_FEE_WEI);
    }

    function _coreFrame(address account) private view returns (bytes32) {
        Photo memory p = photo(account);
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }

    function _isCoreSlot(bytes32 slot) private pure returns (bool) {
        uint256 s = uint256(slot);
        return s == STATE_SLOT || s == PQ_ROOT_SLOT || s == MODULE_SLOT || s == MODULE_HASH_SLOT || s == PQ_SCHEME_SLOT
            || s == PQ_SCHEME_HASH_SLOT || s == PUBLISHED_SLOT || s == UPG_INIT_POLICY_SLOT;
    }
}
