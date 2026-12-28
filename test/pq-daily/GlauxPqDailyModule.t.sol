// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ChainCode} from "../base/ChainCode.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Test} from "forge-std/Test.sol";
import {IERC20} from "forge-std/interfaces/IERC20.sol";

/*//////////////////////////////////////////////////////////////
                    EIP-712 DAILY AUTHORIZATION
//////////////////////////////////////////////////////////////*/

string constant DAILY_AUTHORIZATION_DOMAIN_NAME = "GlauxDailyAuthorization";
string constant DAILY_AUTHORIZATION_VERSION = "1";
bytes32 constant DAILY_AUTHORIZATION_DOMAIN_SEPARATOR =
    0x785d50a4a4dc46ff68446ab3c742f0a9b4009bfe66f4bfb2f5b20bb5546227ca;
string constant DAILY_AUTHORIZATION_TYPE =
    "DailyAuthorization(address account,uint256 chainId,bytes32 policyHash,uint32 moduleEpoch,uint32 schemeId,bytes32 signerSetRoot,uint64 nonce,uint40 validUntil,bytes32 callsHash,bytes32 assetLimitsHash,uint256 maxFeeWei)";
bytes32 constant DAILY_AUTHORIZATION_TYPEHASH = 0x781748e0c92aa4514c11ce981e485281db3a322d495f5dd98734013bd98d05ab;

/// @dev Field order mirrors DAILY_AUTHORIZATION_TYPE. Every member is a static
///      type, so `abi.encode(TYPEHASH, auth)` equals the flat EIP-712 encoding.
struct DailyAuthorization {
    address account;
    uint256 chainId;
    bytes32 policyHash;
    uint32 moduleEpoch;
    uint32 schemeId;
    bytes32 signerSetRoot;
    uint64 nonce;
    uint40 validUntil;
    bytes32 callsHash;
    bytes32 assetLimitsHash;
    uint256 maxFeeWei;
}

function dailyAuthorizationDigest(DailyAuthorization memory auth) pure returns (bytes32) {
    return keccak256(
        abi.encodePacked(
            bytes2(0x1901),
            DAILY_AUTHORIZATION_DOMAIN_SEPARATOR,
            keccak256(abi.encode(DAILY_AUTHORIZATION_TYPEHASH, auth))
        )
    );
}

/*//////////////////////////////////////////////////////////////
                         SHARED TYPES
//////////////////////////////////////////////////////////////*/

struct AuthorizedCall {
    address target;
    uint256 value;
    bytes data;
}

/// @dev Native ETH: token == address(0) && action == bytes4(0), counterparty is the
///      call target. ERC-20: action is `transfer` (counterparty = recipient) or
///      `approve` (counterparty = spender). Sorted strictly by (token, action, counterparty).
struct AssetLimit {
    address token;
    bytes4 action;
    address counterparty;
    uint256 cap;
}

struct DailyModuleConfig {
    address entryPoint;
    address aggregator;
    address directVerifier;
    uint8 threshold;
    uint256 maxFeeWei;
    uint32 allowedSchemeId;
}

/// @dev Direct-path proof, carried as `0x00 || abi.encode(DirectProof)`.
struct DirectProof {
    uint256 maxFeeWei;
    bytes32[] signerSet;
    bytes32[] keyIds;
    bytes[] signatures;
}

interface IPqDirectVerifier {
    function verify(bytes32 keyId, bytes32 digest, bytes calldata signature) external view returns (bool);
}

/*//////////////////////////////////////////////////////////////
                             MOCKS
//////////////////////////////////////////////////////////////*/

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
contract MockPqDirectVerifier is IPqDirectVerifier {
    bytes32 public constant MOCK_TAG = keccak256("glaux.mock.pq-direct-verifier");

    function verify(bytes32 keyId, bytes32 digest, bytes calldata signature) external pure returns (bool) {
        return keccak256(signature) == keccak256(abi.encode(MOCK_TAG, keyId, digest));
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts every proof. Etched over the pinned verifier to prove fail-closed codehash pinning.
contract PermissivePqVerifier is IPqDirectVerifier {
    function verify(bytes32, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
contract MockDailyAggregator is IAggregator {
    bytes32 public constant MOCK_TAG = keccak256("glaux.mock.daily-aggregator");

    error MockAggregateMismatch();

    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature) external pure {
        if (keccak256(signature) != keccak256(_aggregate(userOps))) revert MockAggregateMismatch();
    }

    function validateUserOpSignature(PackedUserOperation calldata userOp) external pure returns (bytes memory) {
        return userOp.signature;
    }

    function aggregateSignatures(PackedUserOperation[] calldata userOps) external pure returns (bytes memory) {
        return _aggregate(userOps);
    }

    function _aggregate(PackedUserOperation[] calldata userOps) internal pure returns (bytes memory) {
        bytes32 acc = MOCK_TAG;
        for (uint256 i; i < userOps.length; ++i) {
            acc = keccak256(
                abi.encode(
                    acc,
                    userOps[i].sender,
                    userOps[i].nonce,
                    keccak256(userOps[i].callData),
                    keccak256(userOps[i].signature)
                )
            );
        }
        return abi.encode(acc);
    }
}

/// @notice MOCK ONLY — NO CRYPTOGRAPHIC SECURITY — DO NOT DEPLOY.
/// @dev Accepts every aggregate. Etched over the pinned aggregator to prove fail-closed pinning.
contract PermissiveDailyAggregator is IAggregator {
    function validateSignatures(PackedUserOperation[] calldata, bytes calldata) external pure {}

    function validateUserOpSignature(PackedUserOperation calldata) external pure returns (bytes memory) {
        return "";
    }

    function aggregateSignatures(PackedUserOperation[] calldata) external pure returns (bytes memory) {
        return "";
    }
}

contract MockDailyToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/*//////////////////////////////////////////////////////////////
                         DAILY MODULE
//////////////////////////////////////////////////////////////*/

/// @title GlauxPqDailyModule
/// @notice Daily-spend module executed by delegatecall from a frozen GlauxAccount in MODE_PQ.
/// @dev All storage reads/writes land in the account. Policy lives in immutables and in a
///      code-only data contract (asset limits), never in module storage.
///      `validateUserOp` performs zero `block.timestamp` reads; expiry is delegated to the
///      EntryPoint through `validUntil` in the validation data and re-checked in `executeDaily`.
contract GlauxPqDailyModule {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes1 internal constant MODE_DIRECT = 0x00;
    bytes1 internal constant MODE_AGGREGATED = 0x01;
    uint256 public constant MAX_SIGNERS = 4;

    bytes32 public constant SIGNER_SLOT = bytes32(uint256(keccak256("glaux.pq-daily.signer-set-root")) - 1);
    bytes32 public constant GENERATION_SLOT = bytes32(uint256(keccak256("glaux.pq-daily.authority-generation")) - 1);
    bytes32 public constant TICKET_TAG = keccak256("glaux.pq-daily.ticket.v1");
    bytes32 public constant POLICY_TAG = keccak256("glaux.pq-daily.policy.v1");

    address public immutable ENTRY_POINT;
    address public immutable AGGREGATOR;
    bytes32 public immutable AGGREGATOR_CODEHASH;
    address public immutable DIRECT_VERIFIER;
    bytes32 public immutable DIRECT_VERIFIER_CODEHASH;
    address public immutable ASSET_LIMITS_POINTER;
    bytes32 public immutable ASSET_LIMITS_HASH;
    uint8 public immutable THRESHOLD;
    uint256 public immutable MAX_FEE_WEI;
    uint32 public immutable ALLOWED_SCHEME_ID;
    bytes32 public immutable POLICY_HASH;

    error InvalidPolicy();
    error NotEntryPoint();
    error InvalidCallData();
    error InvalidValidUntil();
    error NonceMismatch();
    error SignerSetNotConfigured();
    error PaymasterNotAllowed();
    error FeeCapExceeded();
    error Expired();
    error TicketMissing();
    error AssetLimitsCorrupted();
    error CallNotAllowed(uint256 index);
    error CapExceeded(uint256 index);
    error CallFailed(uint256 index, bytes reason);

    constructor(DailyModuleConfig memory cfg, AssetLimit[] memory limits) {
        if (cfg.entryPoint.code.length == 0 || cfg.aggregator.code.length == 0 || cfg.directVerifier.code.length == 0) {
            revert InvalidPolicy();
        }
        if (cfg.threshold != 1 && cfg.threshold != 2) revert InvalidPolicy();
        if (cfg.maxFeeWei == 0 || cfg.allowedSchemeId == 0) revert InvalidPolicy();
        _checkLimits(limits);

        bytes memory encodedLimits = abi.encode(limits);
        bytes32 limitsHash = keccak256(encodedLimits);
        bytes32 aggregatorHash = cfg.aggregator.codehash;
        bytes32 verifierHash = cfg.directVerifier.codehash;

        ENTRY_POINT = cfg.entryPoint;
        AGGREGATOR = cfg.aggregator;
        AGGREGATOR_CODEHASH = aggregatorHash;
        DIRECT_VERIFIER = cfg.directVerifier;
        DIRECT_VERIFIER_CODEHASH = verifierHash;
        THRESHOLD = cfg.threshold;
        MAX_FEE_WEI = cfg.maxFeeWei;
        ALLOWED_SCHEME_ID = cfg.allowedSchemeId;
        ASSET_LIMITS_HASH = limitsHash;
        ASSET_LIMITS_POINTER = _persist(encodedLimits);
        POLICY_HASH = keccak256(abi.encode(POLICY_TAG, cfg, aggregatorHash, verifierHash, limitsHash));
    }

    /*////////////////////////////////////////////////////////////
                            VALIDATION
    ////////////////////////////////////////////////////////////*/

    function validateUserOp(PackedUserOperation calldata userOp, bytes32, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        DailyAuthorization memory auth = _authorizationFor(userOp);
        uint256 requiredFee = _requiredFee(userOp);
        validationData = _validateSignature(userOp.signature, requiredFee, auth);
        if (validationData != SIG_VALIDATION_FAILED) _issueTicket(auth.nonce, auth.callsHash);
        _payPrefund(missingAccountFunds);
    }

    function _authorizationFor(PackedUserOperation calldata userOp) internal returns (DailyAuthorization memory auth) {
        (bytes32 callsHash, uint64 nonce, uint40 validUntil) = _decodeExecuteDaily(userOp.callData);
        if (validUntil == 0) revert InvalidValidUntil();
        if (userOp.nonce != nonce) revert NonceMismatch();
        bytes32 root = _signerSetRoot();
        if (root == bytes32(0)) revert SignerSetNotConfigured();

        auth.account = address(this);
        auth.chainId = block.chainid;
        auth.policyHash = POLICY_HASH;
        auth.moduleEpoch = _moduleEpoch();
        auth.schemeId = ALLOWED_SCHEME_ID;
        auth.signerSetRoot = root;
        auth.nonce = nonce;
        auth.validUntil = validUntil;
        auth.callsHash = callsHash;
        auth.assetLimitsHash = ASSET_LIMITS_HASH;
    }

    function _decodeExecuteDaily(bytes calldata data)
        internal
        pure
        returns (bytes32 callsHash, uint64 nonce, uint40 validUntil)
    {
        if (data.length < 4 || bytes4(data[:4]) != GlauxPqDailyModule.executeDaily.selector) {
            revert InvalidCallData();
        }
        AuthorizedCall[] memory calls;
        (calls, nonce, validUntil) = abi.decode(data[4:], (AuthorizedCall[], uint64, uint40));
        callsHash = keccak256(abi.encode(calls));
    }

    /// @dev Overflow-safe: never multiplies before proving the product fits under MAX_FEE_WEI.
    function _requiredFee(PackedUserOperation calldata userOp) internal view returns (uint256) {
        if (userOp.paymasterAndData.length != 0) revert PaymasterNotAllowed();
        uint256 limits = uint256(userOp.accountGasLimits);
        uint256 verificationGas = limits >> 128;
        uint256 callGas = uint128(limits);
        uint256 preVerificationGas = userOp.preVerificationGas;
        uint256 maxFeePerGas = uint128(uint256(userOp.gasFees));

        // verificationGas + callGas <= 2^129, so the subtraction cannot underflow.
        if (preVerificationGas > type(uint256).max - verificationGas - callGas) revert FeeCapExceeded();
        uint256 gasSum = verificationGas + callGas + preVerificationGas;
        if (maxFeePerGas != 0 && gasSum > MAX_FEE_WEI / maxFeePerGas) revert FeeCapExceeded();
        return gasSum * maxFeePerGas;
    }

    function _checkSignedFee(uint256 requiredFee, uint256 signedMaxFee) internal view {
        if (signedMaxFee > MAX_FEE_WEI || requiredFee > signedMaxFee) revert FeeCapExceeded();
    }

    function _validateSignature(bytes calldata sig, uint256 requiredFee, DailyAuthorization memory auth)
        internal
        returns (uint256)
    {
        if (sig.length == 0) return SIG_VALIDATION_FAILED;
        bytes1 mode = sig[0];

        if (mode == MODE_DIRECT) {
            DirectProof memory proof = abi.decode(sig[1:], (DirectProof));
            _checkSignedFee(requiredFee, proof.maxFeeWei);
            auth.maxFeeWei = proof.maxFeeWei;
            if (!GlauxState.admissible(DIRECT_VERIFIER, DIRECT_VERIFIER_CODEHASH)) return SIG_VALIDATION_FAILED;
            if (!_verifyDirect(proof, auth.signerSetRoot, dailyAuthorizationDigest(auth))) {
                return SIG_VALIDATION_FAILED;
            }
            return uint256(auth.validUntil) << 160;
        }

        if (mode == MODE_AGGREGATED) {
            if (sig.length != 33) return SIG_VALIDATION_FAILED;
            _checkSignedFee(requiredFee, abi.decode(sig[1:], (uint256)));
            if (!GlauxState.admissible(AGGREGATOR, AGGREGATOR_CODEHASH)) return SIG_VALIDATION_FAILED;
            return (uint256(auth.validUntil) << 160) | uint256(uint160(AGGREGATOR));
        }

        return SIG_VALIDATION_FAILED;
    }

    function _verifyDirect(DirectProof memory proof, bytes32 root, bytes32 digest) internal view returns (bool) {
        uint256 n = proof.signerSet.length;
        if (n == 0 || n > MAX_SIGNERS || proof.signerSet[0] == bytes32(0)) return false;
        for (uint256 i = 1; i < n; ++i) {
            if (proof.signerSet[i] <= proof.signerSet[i - 1]) return false;
        }
        if (keccak256(abi.encode(proof.signerSet)) != root) return false;

        uint256 t = THRESHOLD;
        if (t > n || proof.keyIds.length != t || proof.signatures.length != t) return false;
        for (uint256 i; i < t; ++i) {
            bytes32 keyId = proof.keyIds[i];
            if (i != 0 && keyId <= proof.keyIds[i - 1]) return false;
            if (!_contains(proof.signerSet, keyId)) return false;
            if (!_staticVerify(keyId, digest, proof.signatures[i])) return false;
        }
        return true;
    }

    function _contains(bytes32[] memory set, bytes32 keyId) internal pure returns (bool) {
        for (uint256 i; i < set.length; ++i) {
            if (set[i] == keyId) return true;
        }
        return false;
    }

    function _staticVerify(bytes32 keyId, bytes32 digest, bytes memory signature) internal view returns (bool) {
        (bool ok, bytes memory ret) = DIRECT_VERIFIER.staticcall(
            abi.encodeWithSelector(IPqDirectVerifier.verify.selector, keyId, digest, signature)
        );
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds != 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    /*////////////////////////////////////////////////////////////
                             EXECUTION
    ////////////////////////////////////////////////////////////*/

    function executeDaily(AuthorizedCall[] calldata calls, uint64 nonce, uint40 validUntil) external {
        if (msg.sender != ENTRY_POINT) revert NotEntryPoint();
        if (validUntil == 0 || block.timestamp > validUntil) revert Expired();
        _consumeTicket(nonce, keccak256(abi.encode(calls)));

        AssetLimit[] memory limits = _loadLimits();
        uint256[] memory used = new uint256[](limits.length);
        for (uint256 i; i < calls.length; ++i) {
            _charge(limits, used, calls[i], i);
            _perform(calls[i], i);
        }
    }

    function _classify(AuthorizedCall calldata c, uint256 i)
        internal
        pure
        returns (address token, bytes4 action, address counterparty, uint256 amount)
    {
        if (c.data.length == 0) {
            if (c.value == 0) revert CallNotAllowed(i);
            return (address(0), bytes4(0), c.target, c.value);
        }
        if (c.value != 0 || c.data.length != 68) revert CallNotAllowed(i);
        action = bytes4(c.data[:4]);
        if (action != IERC20.transfer.selector && action != IERC20.approve.selector) revert CallNotAllowed(i);
        (counterparty, amount) = abi.decode(c.data[4:], (address, uint256));
        token = c.target;
    }

    function _charge(AssetLimit[] memory limits, uint256[] memory used, AuthorizedCall calldata c, uint256 i)
        internal
        pure
    {
        (address token, bytes4 action, address counterparty, uint256 amount) = _classify(c, i);
        for (uint256 j; j < limits.length; ++j) {
            if (limits[j].token == token && limits[j].action == action && limits[j].counterparty == counterparty) {
                uint256 total = used[j] + amount;
                if (total > limits[j].cap) revert CapExceeded(i);
                used[j] = total;
                return;
            }
        }
        revert CallNotAllowed(i);
    }

    function _perform(AuthorizedCall calldata c, uint256 i) internal {
        (bool ok, bytes memory ret) = c.target.call{value: c.value}(c.data);
        if (!ok) revert CallFailed(i, ret);
        if (c.data.length != 0) {
            bool good =
                ret.length == 0 ? c.target.code.length != 0 : (ret.length == 32 && abi.decode(ret, (uint256)) == 1);
            if (!good) revert CallFailed(i, ret);
        }
    }

    /*////////////////////////////////////////////////////////////
                         TRANSIENT TICKETS
    ////////////////////////////////////////////////////////////*/

    function _ticketKey(uint64 nonce, bytes32 callsHash) internal returns (bytes32) {
        return
            keccak256(abi.encode(TICKET_TAG, address(this), _moduleEpoch(), _authorityGeneration(), nonce, callsHash));
    }

    function _issueTicket(uint64 nonce, bytes32 callsHash) internal {
        bytes32 key = _ticketKey(nonce, callsHash);
        assembly {
            tstore(key, 1)
        }
    }

    function _consumeTicket(uint64 nonce, bytes32 callsHash) internal {
        bytes32 key = _ticketKey(nonce, callsHash);
        uint256 live;
        assembly {
            live := tload(key)
        }
        if (live != 1) revert TicketMissing();
        assembly {
            tstore(key, 0)
        }
    }

    /*////////////////////////////////////////////////////////////
                         STATE + POLICY HELPERS
    ////////////////////////////////////////////////////////////*/

    function computeSignerSetRoot(bytes32[] memory keyIds) external pure returns (bytes32) {
        return keccak256(abi.encode(keyIds));
    }

    function authorizationDigest(DailyAuthorization memory auth) external pure returns (bytes32) {
        return dailyAuthorizationDigest(auth);
    }

    function _moduleEpoch() internal returns (uint32) {
        return uint32(uint256(GlauxState.loadModuleWord()) >> 160);
    }

    function _signerSetRoot() internal view returns (bytes32 root) {
        bytes32 slot = SIGNER_SLOT;
        assembly {
            root := sload(slot)
        }
    }

    function _authorityGeneration() internal view returns (uint256 generation) {
        bytes32 slot = GENERATION_SLOT;
        assembly {
            generation := sload(slot)
        }
    }

    function _checkLimits(AssetLimit[] memory limits) internal pure {
        uint256 n = limits.length;
        if (n == 0) revert InvalidPolicy();
        for (uint256 i; i < n; ++i) {
            AssetLimit memory l = limits[i];
            if (l.counterparty == address(0) || l.cap == 0) revert InvalidPolicy();
            bool native = l.token == address(0) && l.action == bytes4(0);
            bool erc20 =
                l.token != address(0) && (l.action == IERC20.transfer.selector || l.action == IERC20.approve.selector);
            if (!native && !erc20) revert InvalidPolicy();
            if (i != 0 && !_strictlyAscending(limits[i - 1], l)) revert InvalidPolicy();
        }
    }

    function _strictlyAscending(AssetLimit memory a, AssetLimit memory b) internal pure returns (bool) {
        if (a.token != b.token) return a.token < b.token;
        if (a.action != b.action) return a.action < b.action;
        return a.counterparty < b.counterparty;
    }

    /// @dev Stores `data` as the runtime code of a fresh contract prefixed with STOP (0x00).
    function _persist(bytes memory data) internal returns (address pointer) {
        bytes memory runtime = abi.encodePacked(hex"00", data);
        if (runtime.length > 0x6000) revert InvalidPolicy();
        bytes memory init = abi.encodePacked(hex"61", uint16(runtime.length), hex"80600c6000396000f3", runtime);
        assembly {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        if (pointer == address(0)) revert InvalidPolicy();
    }

    function _loadLimits() internal view returns (AssetLimit[] memory) {
        address pointer = ASSET_LIMITS_POINTER;
        uint256 size = pointer.code.length;
        if (size < 2) revert AssetLimitsCorrupted();
        bytes memory data = new bytes(size - 1);
        assembly {
            extcodecopy(pointer, add(data, 0x20), 1, sub(size, 1))
        }
        if (keccak256(data) != ASSET_LIMITS_HASH) revert AssetLimitsCorrupted();
        return abi.decode(data, (AssetLimit[]));
    }
}

/// @dev Typed view of the account's module-routed entry points.
interface IDailyAccount {
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256);

    function executeDaily(AuthorizedCall[] calldata calls, uint64 nonce, uint40 validUntil) external;
}

/*//////////////////////////////////////////////////////////////
                              TESTS
//////////////////////////////////////////////////////////////*/

/// @dev Loads the canonical EntryPoint code without embedding it in each test contract.
contract DailyEntryPointCode {
    function runtime() external pure returns (bytes memory) {
        return ChainCode.ENTRYPOINT_V07_RUNTIME;
    }
}

/// @dev Keeps module creation code in a deployable fixture and preserves constructor reverts.
contract DailyModuleDeployer {
    function deploy(DailyModuleConfig memory cfg, AssetLimit[] memory limits) external returns (GlauxPqDailyModule) {
        return new GlauxPqDailyModule(cfg, limits);
    }
}

abstract contract DailyModuleTestBase is Test {
    address internal constant ENTRYPOINT = G.ENTRYPOINT;
    address internal constant IMPL_ADDR = address(0xA001);
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
    address internal constant ORIGIN = address(0xB001);
    address internal constant COINBASE = address(0xB002);
    address internal constant RECIPIENT = address(0xB003);
    bytes32 internal constant KEY_A = bytes32(uint256(0xA1));
    bytes32 internal constant KEY_B = bytes32(uint256(0xB2));
    bytes32 internal constant KEY_C = bytes32(uint256(0xC3));
    bytes32 internal constant KEY_X = bytes32(uint256(0xEE));

    uint32 internal constant EPOCH = 1;
    uint32 internal constant SCHEME_ID = 1;
    uint256 internal constant MAX_FEE = 0.01 ether;

    uint256 internal constant VERIFICATION_GAS = 1_000_000;
    uint256 internal constant CALL_GAS = 1_000_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 100_000;

    uint256 internal constant NATIVE_AMOUNT = 0.1 ether;
    uint256 internal constant TRANSFER_AMOUNT = 10e18;
    uint256 internal constant APPROVE_AMOUNT = 5e18;

    uint256 internal constant NATIVE_CAP = 1 ether;
    uint256 internal constant APPROVE_CAP = 50e18;
    uint256 internal constant TRANSFER_CAP = 100e18;

    address internal constant PAYEE = address(uint160(uint256(keccak256("glaux.test.pq-daily.payee"))));
    address internal constant SPENDER = address(uint160(uint256(keccak256("glaux.test.pq-daily.spender"))));

    IEntryPoint internal ep4337;
    address internal dAccount;
    MockDailyToken internal dToken;
    MockPqDirectVerifier internal dVerifier;
    MockDailyAggregator internal dAggregator;
    GlauxPqDailyModule internal dModule;

    bytes32[] internal dSignerSet;
    bytes32 internal signerSlot;
    bytes32 internal generationSlot;
    bytes32 internal verifierTag;
    bytes32 internal policyHash;
    bytes32 internal limitsHash;

    /*////////////////////////////////////////////////////////////
                              FIXTURE
    ////////////////////////////////////////////////////////////*/

    function setUp() public {
        vm.etch(G.NICK, ChainCode.NICK_RUNTIME);
        vm.setNonce(ENTRYPOINT, 1);
        DailyEntryPointCode entryPointCode =
            DailyEntryPointCode(vm.deployCode("GlauxPqDailyModule.t.sol:DailyEntryPointCode"));
        vm.etch(ENTRYPOINT, entryPointCode.runtime());
        assertEq(ENTRYPOINT.codehash, ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK);

        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        deployCodeTo("GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR), IMPL_ADDR);
    }

    function test_RuntimeFitsOsaka() public view {
        assertLe(vm.getDeployedCode("GlauxPqDailyModule.t.sol:GlauxPqDailyModule").length, 24_576);
        assertLe(vm.getDeployedCode("GlauxPqDailyModule.t.sol:MockDailyAggregator").length, 24_576);
        assertLe(vm.getDeployedCode("GlauxPqDailyModule.t.sol:MockPqDirectVerifier").length, 24_576);
    }

    function _dailyBoot(uint8 threshold, bytes32[] memory keys) internal {
        ep4337 = IEntryPoint(ENTRYPOINT);
        dToken = MockDailyToken(vm.deployCode("GlauxPqDailyModule.t.sol:MockDailyToken"));
        dVerifier = MockPqDirectVerifier(vm.deployCode("GlauxPqDailyModule.t.sol:MockPqDirectVerifier"));
        dAggregator = MockDailyAggregator(vm.deployCode("GlauxPqDailyModule.t.sol:MockDailyAggregator"));
        bytes memory moduleArgs = abi.encode(_dailyConfig(threshold), _dailyLimits());
        dModule = GlauxPqDailyModule(vm.deployCode("GlauxPqDailyModule.t.sol:GlauxPqDailyModule", moduleArgs));

        // Start from an anchored PQ clone with the module installed.
        bytes32 commitment = keccak256("glaux.test.pq-daily.account");
        bytes memory cloneInit = GlauxCommit.cloneInitCode(IMPL_ADDR);
        (bool ok, bytes memory result) = G.NICK.call(abi.encodePacked(commitment, cloneInit));
        assertTrue(ok);
        assertEq(result.length, 20);
        dAccount = address(bytes20(result));
        bytes32 state = bytes32(GlauxCommit.withCommitment(G.ANCHORED | G.MODE_PQ, commitment));
        vm.store(dAccount, bytes32(G.STATE_SLOT), state);
        vm.store(dAccount, bytes32(G.PQ_ROOT_SLOT), keccak256("glaux.test.pq-daily.reserve"));
        bytes32 moduleWord = bytes32(uint256(uint160(address(dModule))) | (uint256(EPOCH) << 160));
        vm.store(dAccount, bytes32(G.MODULE_SLOT), moduleWord);
        vm.store(dAccount, bytes32(G.MODULE_HASH_SLOT), address(dModule).codehash);

        signerSlot = dModule.SIGNER_SLOT();
        generationSlot = dModule.GENERATION_SLOT();
        verifierTag = dVerifier.MOCK_TAG();
        policyHash = dModule.POLICY_HASH();
        limitsHash = dModule.ASSET_LIMITS_HASH();

        for (uint256 i; i < keys.length; ++i) {
            dSignerSet.push(keys[i]);
        }
        vm.store(dAccount, signerSlot, keccak256(abi.encode(keys)));
        vm.deal(dAccount, 10 ether);
        dToken.mint(dAccount, 1_000e18);
    }

    function _dailyConfig(uint8 threshold) internal view returns (DailyModuleConfig memory) {
        return DailyModuleConfig({
            entryPoint: address(ENTRYPOINT),
            aggregator: address(dAggregator),
            directVerifier: address(dVerifier),
            threshold: threshold,
            maxFeeWei: MAX_FEE,
            allowedSchemeId: SCHEME_ID
        });
    }

    /// @dev Sorted: native (token 0) < token/approve (0x095ea7b3) < token/transfer (0xa9059cbb).
    function _dailyLimits() internal view returns (AssetLimit[] memory limits) {
        limits = new AssetLimit[](3);
        limits[0] = AssetLimit(address(0), bytes4(0), PAYEE, NATIVE_CAP);
        limits[1] = AssetLimit(address(dToken), IERC20.approve.selector, SPENDER, APPROVE_CAP);
        limits[2] = AssetLimit(address(dToken), IERC20.transfer.selector, address(RECIPIENT), TRANSFER_CAP);
    }

    function _standardCalls() internal view returns (AuthorizedCall[] memory calls) {
        calls = new AuthorizedCall[](3);
        calls[0] = AuthorizedCall(PAYEE, NATIVE_AMOUNT, "");
        calls[1] =
            AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.transfer, (address(RECIPIENT), TRANSFER_AMOUNT)));
        calls[2] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.approve, (SPENDER, APPROVE_AMOUNT)));
    }

    function _keys(bytes32 a) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](1);
        k[0] = a;
    }

    function _keys(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](2);
        k[0] = a;
        k[1] = b;
    }

    function _keys(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32[] memory k) {
        k = new bytes32[](3);
        k[0] = a;
        k[1] = b;
        k[2] = c;
    }

    function _pack(uint256 hi, uint256 lo) internal pure returns (bytes32) {
        return bytes32((hi << 128) | lo);
    }

    function _dailyOp(AuthorizedCall[] memory calls, uint40 validUntil)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        uint256 n = ep4337.getNonce(dAccount, 0);
        op.sender = dAccount;
        op.nonce = n;
        op.callData = abi.encodeWithSelector(GlauxPqDailyModule.executeDaily.selector, calls, uint64(n), validUntil);
        op.accountGasLimits = _pack(VERIFICATION_GAS, CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = _pack(1 gwei, 1 gwei);
    }

    function _dailyAuth(
        PackedUserOperation memory op,
        AuthorizedCall[] memory calls,
        uint40 validUntil,
        uint256 maxFeeWei
    ) internal view returns (DailyAuthorization memory a) {
        a.account = dAccount;
        a.chainId = block.chainid;
        a.policyHash = policyHash;
        a.moduleEpoch = EPOCH;
        a.schemeId = SCHEME_ID;
        a.signerSetRoot = vm.load(dAccount, signerSlot);
        a.nonce = uint64(op.nonce);
        a.validUntil = validUntil;
        a.callsHash = keccak256(abi.encode(calls));
        a.assetLimitsHash = limitsHash;
        a.maxFeeWei = maxFeeWei;
    }

    function _directSignatureWith(DailyAuthorization memory a, bytes32[] memory set, bytes32[] memory signing)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = dailyAuthorizationDigest(a);
        bytes[] memory sigs = new bytes[](signing.length);
        for (uint256 i; i < signing.length; ++i) {
            sigs[i] = abi.encode(verifierTag, signing[i], digest);
        }
        return abi.encodePacked(
            bytes1(0x00),
            abi.encode(DirectProof({maxFeeWei: a.maxFeeWei, signerSet: set, keyIds: signing, signatures: sigs}))
        );
    }

    function _directSignature(DailyAuthorization memory a, bytes32[] memory signing)
        internal
        view
        returns (bytes memory)
    {
        return _directSignatureWith(a, dSignerSet, signing);
    }

    function _signedDirectOp(AuthorizedCall[] memory calls, uint40 validUntil, bytes32[] memory signing)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _dailyOp(calls, validUntil);
        op.signature = _directSignature(_dailyAuth(op, calls, validUntil, MAX_FEE), signing);
    }

    function _aggregatedOp(AuthorizedCall[] memory calls, uint40 validUntil)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _dailyOp(calls, validUntil);
        op.signature = abi.encodePacked(bytes1(0x01), abi.encode(MAX_FEE));
    }

    function _one(PackedUserOperation memory op) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    function _handle(PackedUserOperation[] memory ops) internal {
        vm.prank(address(ORIGIN), address(ORIGIN));
        ep4337.handleOps(ops, payable(address(COINBASE)));
    }

    function _handleAggregated(PackedUserOperation[] memory ops, address aggregator, bytes memory aggSig) internal {
        IEntryPoint.UserOpsPerAggregator[] memory opas = new IEntryPoint.UserOpsPerAggregator[](1);
        opas[0] =
            IEntryPoint.UserOpsPerAggregator({userOps: ops, aggregator: IAggregator(aggregator), signature: aggSig});
        vm.prank(address(ORIGIN), address(ORIGIN));
        ep4337.handleAggregatedOps(opas, payable(address(COINBASE)));
    }

    function _expectFailedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, uint256(0), reason));
    }

    function _validateAsEntryPoint(PackedUserOperation memory op) internal returns (uint256) {
        vm.prank(ENTRYPOINT);
        return IDailyAccount(dAccount).validateUserOp(op, bytes32(0), 0);
    }

    function _executeAsEntryPoint(AuthorizedCall[] memory calls, uint64 nonce, uint40 validUntil) internal {
        vm.prank(ENTRYPOINT);
        IDailyAccount(dAccount).executeDaily(calls, nonce, validUntil);
    }

    function _coreStorageHash() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                vm.load(dAccount, bytes32(G.STATE_SLOT)),
                vm.load(dAccount, bytes32(G.PQ_ROOT_SLOT)),
                vm.load(dAccount, bytes32(G.MODULE_SLOT)),
                vm.load(dAccount, bytes32(G.MODULE_HASH_SLOT)),
                vm.load(dAccount, bytes32(G.PQ_SCHEME_SLOT)),
                vm.load(dAccount, bytes32(G.PQ_SCHEME_HASH_SLOT)),
                vm.load(dAccount, bytes32(G.PUBLISHED_SLOT)),
                vm.load(dAccount, bytes32(G.INIT_POLICY_SLOT))
            )
        );
    }

    function _accountPhotoHash() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                _coreStorageHash(),
                dAccount.balance,
                ENTRYPOINT.balance,
                ep4337.balanceOf(dAccount),
                ep4337.getNonce(dAccount, 0)
            )
        );
    }

    function _assertStandardEffects(uint256 payeeBefore, uint256 recipientTokenBefore) internal view {
        assertEq(PAYEE.balance, payeeBefore + NATIVE_AMOUNT, "native ETH");
        assertEq(dToken.balanceOf(address(RECIPIENT)), recipientTokenBefore + TRANSFER_AMOUNT, "transfer");
        assertEq(dToken.allowance(dAccount, SPENDER), APPROVE_AMOUNT, "approve");
    }
}

contract GlauxPqDailyModuleTest is Test {
    /*////////////////////////////////////////////////////////////
                             EIP-712
    ////////////////////////////////////////////////////////////*/

    function _rep(uint8 b) private pure returns (bytes32) {
        return bytes32(uint256(b) * (type(uint256).max / 255));
    }

    function test_Eip712GoldenVector() public pure {
        DailyAuthorization memory a = DailyAuthorization({
            account: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed,
            chainId: 8453,
            policyHash: _rep(0x11),
            moduleEpoch: 3,
            schemeId: 1,
            signerSetRoot: _rep(0x22),
            nonce: 7,
            validUntil: 1800000000,
            callsHash: _rep(0x33),
            assetLimitsHash: _rep(0x44),
            maxFeeWei: 1500000000000000
        });

        assertEq(keccak256(bytes(DAILY_AUTHORIZATION_TYPE)), DAILY_AUTHORIZATION_TYPEHASH, "typehash");
        assertEq(
            dailyAuthorizationDigest(a), 0x8eb6d9fd2f06e408b2f9e8701d668647145ed347be7767442272ac998eae5052, "digest"
        );

        // Field-by-field encoding matches the struct encoding used by the module.
        bytes memory flat = abi.encodePacked(
            abi.encode(DAILY_AUTHORIZATION_TYPEHASH, a.account, a.chainId, a.policyHash, a.moduleEpoch, a.schemeId),
            abi.encode(a.signerSetRoot, a.nonce, a.validUntil, a.callsHash, a.assetLimitsHash, a.maxFeeWei)
        );
        assertEq(keccak256(flat), keccak256(abi.encode(DAILY_AUTHORIZATION_TYPEHASH, a)), "struct encoding");
        assertEq(
            keccak256(abi.encodePacked(bytes2(0x1901), DAILY_AUTHORIZATION_DOMAIN_SEPARATOR, keccak256(flat))),
            dailyAuthorizationDigest(a),
            "flat digest"
        );
        assertEq(
            keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version)"),
                    keccak256(bytes(DAILY_AUTHORIZATION_DOMAIN_NAME)),
                    keccak256(bytes(DAILY_AUTHORIZATION_VERSION))
                )
            ),
            DAILY_AUTHORIZATION_DOMAIN_SEPARATOR,
            "domain separator"
        );
    }
}

contract GlauxPqDailyPolicyTest is DailyModuleTestBase {
    function test_ModuleDigestAndSignerRootHelpersMatch() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        PackedUserOperation memory op = _dailyOp(_standardCalls(), 1_800_000_000);
        DailyAuthorization memory a = _dailyAuth(op, _standardCalls(), 1_800_000_000, MAX_FEE);
        assertEq(dModule.authorizationDigest(a), dailyAuthorizationDigest(a));
        assertEq(
            dModule.computeSignerSetRoot(_keys(KEY_A, KEY_B, KEY_C)), keccak256(abi.encode(_keys(KEY_A, KEY_B, KEY_C)))
        );
        assertEq(vm.load(dAccount, signerSlot), keccak256(abi.encode(_keys(KEY_A, KEY_B, KEY_C))));
    }

    /*////////////////////////////////////////////////////////////
                          CONSTRUCTOR POLICY
    ////////////////////////////////////////////////////////////*/

    function test_ConstructorRejectsMalformedPolicy() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        address deployerAddress = vm.deployCode("GlauxPqDailyModule.t.sol:DailyModuleDeployer");
        DailyModuleDeployer deployer = DailyModuleDeployer(deployerAddress);
        DailyModuleConfig memory cfg = _dailyConfig(1);
        AssetLimit[] memory limits;

        // Unsorted.
        limits = _dailyLimits();
        (limits[1], limits[2]) = (limits[2], limits[1]);
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);

        // Duplicate key.
        limits = _dailyLimits();
        limits[2] = AssetLimit(limits[1].token, limits[1].action, limits[1].counterparty, 1);
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);

        // Unsupported ERC-20 selector.
        limits = _dailyLimits();
        limits[2].action = IERC20.transferFrom.selector;
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);

        // Native limit with a non-zero action.
        limits = _dailyLimits();
        limits[0].action = IERC20.transfer.selector;
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);

        // Empty limits.
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, new AssetLimit[](0));

        // Threshold outside {1, 2}.
        limits = _dailyLimits();
        cfg.threshold = 0;
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);
        cfg.threshold = 3;
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);

        // Codeless verifier.
        cfg = _dailyConfig(1);
        cfg.directVerifier = address(0xdead);
        vm.expectRevert(GlauxPqDailyModule.InvalidPolicy.selector);
        deployer.deploy(cfg, limits);
    }

    function test_PolicyPinsAssetLimitsAndVerifierIdentities() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        DailyModuleConfig memory cfg = _dailyConfig(1);
        bytes memory encodedLimits = abi.encode(_dailyLimits());
        bytes memory pointerCode = dModule.ASSET_LIMITS_POINTER().code;
        bytes32 expectedLimitsHash = keccak256(encodedLimits);

        assertEq(pointerCode, abi.encodePacked(hex"00", encodedLimits));
        assertEq(limitsHash, expectedLimitsHash);
        bytes32 aggregatorHash = cfg.aggregator.codehash;
        bytes32 verifierHash = cfg.directVerifier.codehash;
        bytes32 expectedPolicyHash =
            keccak256(abi.encode(dModule.POLICY_TAG(), cfg, aggregatorHash, verifierHash, expectedLimitsHash));
        assertEq(policyHash, expectedPolicyHash);
    }
}

contract GlauxPqDailyValidationTest is DailyModuleTestBase {
    /*////////////////////////////////////////////////////////////
                       DIRECT PATH (handleOps)
    ////////////////////////////////////////////////////////////*/

    function test_OneOfTwo_DirectHandleOps_WithAggregatorEtchedEmpty() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        vm.etch(address(dAggregator), "");

        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation[] memory ops = _one(_signedDirectOp(calls, validUntil, _keys(KEY_B)));

        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        bytes32 coreBefore = _coreStorageHash();
        _handle(ops);
        _assertStandardEffects(payeeBefore, tokenBefore);
        assertEq(_coreStorageHash(), coreBefore, "core storage");
        assertEq(ep4337.getNonce(dAccount, 0), 1);

        // Replay is rejected by the EntryPoint nonce.
        _expectFailedOp("AA25 invalid account nonce");
        _handle(ops);
    }

    function test_TwoOfThree_DirectHandleOps() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation[] memory ops = _one(_signedDirectOp(calls, validUntil, _keys(KEY_A, KEY_C)));

        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        _handle(ops);
        _assertStandardEffects(payeeBefore, tokenBefore);
    }

    function test_OneOfTwo_RejectsWrongOrExtraKeys() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _dailyOp(calls, validUntil);
        DailyAuthorization memory a = _dailyAuth(op, calls, validUntil, MAX_FEE);

        op.signature = _directSignature(a, _keys(KEY_X));
        assertEq(_validateAsEntryPoint(op), 1, "outsider");

        op.signature = _directSignature(a, _keys(KEY_A, KEY_B));
        assertEq(_validateAsEntryPoint(op), 1, "more than threshold");

        op.signature = _directSignatureWith(a, _keys(KEY_A, KEY_X), _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "wrong signer set");

        op.signature = _directSignature(a, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160, "valid");
    }

    function test_RejectsCommittedUnsortedAndDuplicateSignerSets() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _dailyOp(calls, validUntil);

        bytes32[] memory set = _keys(KEY_B, KEY_A);
        vm.store(dAccount, signerSlot, keccak256(abi.encode(set)));
        op.signature = _directSignatureWith(_dailyAuth(op, calls, validUntil, MAX_FEE), set, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "unsorted signer set");

        set = _keys(KEY_A, KEY_A);
        vm.store(dAccount, signerSlot, keccak256(abi.encode(set)));
        op.signature = _directSignatureWith(_dailyAuth(op, calls, validUntil, MAX_FEE), set, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "duplicate signer set");
    }

    function test_TwoOfThree_RejectsUnsortedDuplicateAndWrongKeys() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _dailyOp(calls, validUntil);
        DailyAuthorization memory a = _dailyAuth(op, calls, validUntil, MAX_FEE);

        op.signature = _directSignature(a, _keys(KEY_C, KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "unsorted");

        op.signature = _directSignature(a, _keys(KEY_A, KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "duplicate");

        op.signature = _directSignature(a, _keys(KEY_A, KEY_X));
        assertEq(_validateAsEntryPoint(op), 1, "outsider");

        op.signature = _directSignature(a, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "below threshold");

        // Signature over a different callsHash.
        DailyAuthorization memory other = _dailyAuth(op, calls, validUntil, MAX_FEE);
        other.callsHash = bytes32(uint256(1));
        op.signature = _directSignature(other, _keys(KEY_A, KEY_B));
        assertEq(_validateAsEntryPoint(op), 1, "wrong digest");

        // Same rejection surfaces as AA24 through the EntryPoint.
        PackedUserOperation memory bad = _dailyOp(calls, validUntil);
        bad.signature = _directSignature(a, _keys(KEY_A, KEY_X));
        _expectFailedOp("AA24 signature error");
        _handle(_one(bad));
    }

    function test_ValidUntilZeroRevertsInValidation() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        PackedUserOperation memory op = _signedDirectOp(_standardCalls(), 0, _keys(KEY_A));
        vm.expectRevert(GlauxPqDailyModule.InvalidValidUntil.selector);
        _validateAsEntryPoint(op);
    }

    function test_ValidateRejectsNonEntryPoint() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        PackedUserOperation memory op =
            _signedDirectOp(_standardCalls(), uint40(block.timestamp + 1 days), _keys(KEY_A));
        assertEq(IDailyAccount(dAccount).validateUserOp(op, bytes32(0), 0), 1, "account rejects non-EntryPoint");
        vm.expectRevert(GlauxPqDailyModule.NotEntryPoint.selector);
        dModule.validateUserOp(op, bytes32(0), 0);
    }
}

contract GlauxPqDailyAggregationTest is DailyModuleTestBase {
    /*////////////////////////////////////////////////////////////
                   AGGREGATED PATH (handleAggregatedOps)
    ////////////////////////////////////////////////////////////*/

    function test_AggregatedValidationPacksAuthorizerAndExpiry() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _aggregatedOp(_standardCalls(), validUntil);
        assertEq(_validateAsEntryPoint(op), (uint256(validUntil) << 160) | uint160(address(dAggregator)));
    }

    function test_AggregatedHandleOps() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        AuthorizedCall[] memory calls = _standardCalls();
        PackedUserOperation[] memory ops = _one(_aggregatedOp(calls, uint40(block.timestamp + 1 days)));
        bytes memory aggSig = dAggregator.aggregateSignatures(ops);

        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        _handleAggregated(ops, address(dAggregator), aggSig);
        _assertStandardEffects(payeeBefore, tokenBefore);
    }

    function test_AggregatedRejectsBadAggregateAndPlainHandleOps() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        PackedUserOperation[] memory ops = _one(_aggregatedOp(_standardCalls(), uint40(block.timestamp + 1 days)));

        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.SignatureValidationFailed.selector, address(dAggregator)));
        _handleAggregated(ops, address(dAggregator), abi.encode(bytes32(0)));

        // An aggregated op submitted without its aggregator fails the aggregator match.
        _expectFailedOp("AA24 signature error");
        _handle(ops);
    }

    function test_TamperedAggregatorFailsClosed() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        PackedUserOperation[] memory ops = _one(_aggregatedOp(_standardCalls(), uint40(block.timestamp + 1 days)));

        vm.etch(address(dAggregator), vm.getDeployedCode("GlauxPqDailyModule.t.sol:PermissiveDailyAggregator"));
        assertEq(_validateAsEntryPoint(ops[0]), 1, "tampered aggregator");
        _expectFailedOp("AA24 signature error");
        _handleAggregated(ops, address(dAggregator), "");

        vm.etch(address(dAggregator), "");
        assertEq(_validateAsEntryPoint(ops[0]), 1, "empty aggregator");
        // The EntryPoint's code-size check before `try aggregator.validateSignatures` reverts with no data, outside the
        // catch clause that would give SignatureValidationFailed.
        vm.expectRevert(bytes(""));
        _handleAggregated(ops, address(dAggregator), "");
    }
}

contract GlauxPqDailyInvalidationTest is DailyModuleTestBase {
    /*////////////////////////////////////////////////////////////
                         EXPIRY + INVALIDATION
    ////////////////////////////////////////////////////////////*/

    function test_EntryPointExpiryAA22() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        uint40 validUntil = uint40(block.timestamp + 1 hours);
        PackedUserOperation[] memory ops = _one(_signedDirectOp(_standardCalls(), validUntil, _keys(KEY_A)));

        vm.warp(uint256(validUntil) + 1);
        _expectFailedOp("AA22 expired or not due");
        _handle(ops);

        // Inclusive boundary.
        vm.warp(validUntil);
        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        _handle(ops);
        _assertStandardEffects(payeeBefore, tokenBefore);
    }

    function test_StaleModuleEpochSignatureRejected() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _dailyOp(calls, validUntil);
        DailyAuthorization memory a = _dailyAuth(op, calls, validUntil, MAX_FEE);

        a.moduleEpoch = EPOCH + 1;
        op.signature = _directSignature(a, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "future epoch");

        a.moduleEpoch = EPOCH - 1;
        op.signature = _directSignature(a, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), 1, "stale epoch");

        bytes32 before = _accountPhotoHash();
        _expectFailedOp("AA24 signature error");
        _handle(_one(op));
        assertEq(_accountPhotoHash(), before, "photo unchanged");

        a.moduleEpoch = EPOCH;
        op.signature = _directSignature(a, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160, "current epoch");
    }

    function test_RotatedSignerRootRejectsOldSignature() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        PackedUserOperation memory op =
            _signedDirectOp(_standardCalls(), uint40(block.timestamp + 1 days), _keys(KEY_A));
        vm.store(dAccount, signerSlot, keccak256(abi.encode(_keys(KEY_B, KEY_C))));
        assertEq(_validateAsEntryPoint(op), 1);
    }

    function test_AuthorityGenerationBumpInvalidatesTicket() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        this.runAuthorityGenerationBump();
    }

    function runAuthorityGenerationBump() external {
        require(msg.sender == address(this));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _signedDirectOp(calls, validUntil, _keys(KEY_A));

        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160);
        vm.store(dAccount, generationSlot, bytes32(uint256(1)));
        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);

        // Restoring the generation re-exposes the original, still unconsumed ticket.
        vm.store(dAccount, generationSlot, bytes32(0));
        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);
        _assertStandardEffects(payeeBefore, tokenBefore);
    }
}

contract GlauxPqDailyFeeTest is DailyModuleTestBase {
    /*////////////////////////////////////////////////////////////
                              FEE CAP
    ////////////////////////////////////////////////////////////*/

    function test_FeeCapBoundary() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _dailyOp(calls, validUntil);
        // (4e6 + 4e6 + 2e6) * 1 gwei == 1e16 == MAX_FEE.
        op.accountGasLimits = _pack(4_000_000, 4_000_000);
        op.preVerificationGas = 2_000_000;
        op.gasFees = _pack(1 gwei, 1 gwei);
        DailyAuthorization memory a = _dailyAuth(op, calls, validUntil, MAX_FEE);
        op.signature = _directSignature(a, _keys(KEY_A));

        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160, "exact cap");

        op.preVerificationGas = 2_000_001;
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);

        // Signed maxFeeWei below the required prefund.
        op.preVerificationGas = 2_000_000;
        a.maxFeeWei = MAX_FEE - 1;
        op.signature = _directSignature(a, _keys(KEY_A));
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);

        // Signed maxFeeWei above the module cap.
        a.maxFeeWei = MAX_FEE + 1;
        op.signature = _directSignature(a, _keys(KEY_A));
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);

        // Paymasters are out of scope for daily spend.
        a.maxFeeWei = MAX_FEE;
        op.signature = _directSignature(a, _keys(KEY_A));
        op.paymasterAndData = hex"01";
        vm.expectRevert(GlauxPqDailyModule.PaymasterNotAllowed.selector);
        _validateAsEntryPoint(op);
    }

    function test_FeeCapOverflowRevertsCleanly() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        PackedUserOperation memory op =
            _signedDirectOp(_standardCalls(), uint40(block.timestamp + 1 days), _keys(KEY_A));

        op.accountGasLimits = bytes32(type(uint256).max);
        op.preVerificationGas = type(uint256).max;
        op.gasFees = bytes32(uint256(type(uint128).max));
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);

        op.preVerificationGas = 0;
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);

        op.accountGasLimits = _pack(1, 1);
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        _validateAsEntryPoint(op);
    }

    function test_TamperedVerifierFailsClosed() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        PackedUserOperation memory op =
            _signedDirectOp(_standardCalls(), uint40(block.timestamp + 1 days), _keys(KEY_A));

        vm.etch(address(dVerifier), vm.getDeployedCode("GlauxPqDailyModule.t.sol:PermissivePqVerifier"));
        assertEq(_validateAsEntryPoint(op), 1, "tampered verifier");

        _expectFailedOp("AA24 signature error");
        _handle(_one(op));

        vm.etch(address(dVerifier), "");
        assertEq(_validateAsEntryPoint(op), 1, "empty verifier");
    }
}

contract GlauxPqDailyExecutionTest is DailyModuleTestBase {
    /*////////////////////////////////////////////////////////////
                 TRANSIENT TICKETS (isolate = true)
    ////////////////////////////////////////////////////////////*/

    function test_TicketConsumedExactlyOnce() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        this.runTicketConsumedExactlyOnce();
    }

    function runTicketConsumedExactlyOnce() external {
        require(msg.sender == address(this));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _signedDirectOp(calls, validUntil, _keys(KEY_A));

        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160);
        uint256 payeeBefore = PAYEE.balance;
        uint256 tokenBefore = dToken.balanceOf(address(RECIPIENT));
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);
        _assertStandardEffects(payeeBefore, tokenBefore);

        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);
    }

    function test_TicketRequiredAndBoundToCallsAndNonce() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        this.runTicketBinding();
    }

    function runTicketBinding() external {
        require(msg.sender == address(this));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _signedDirectOp(calls, validUntil, _keys(KEY_A));
        uint64 nonce = uint64(op.nonce);

        // No validation, no ticket.
        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(calls, nonce, validUntil);

        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160);

        AuthorizedCall[] memory swapped = _standardCalls();
        swapped[1].data = abi.encodeCall(IERC20.transfer, (address(RECIPIENT), TRANSFER_AMOUNT + 1));
        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(swapped, nonce, validUntil);

        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(calls, nonce + 1, validUntil);

        // Only the EntryPoint may redeem.
        vm.expectRevert(GlauxPqDailyModule.NotEntryPoint.selector);
        IDailyAccount(dAccount).executeDaily(calls, nonce, validUntil);

        // Expiry is re-checked at execution time.
        vm.warp(uint256(validUntil) + 1);
        vm.expectRevert(GlauxPqDailyModule.Expired.selector);
        _executeAsEntryPoint(calls, nonce, validUntil);

        vm.warp(validUntil);
        _executeAsEntryPoint(calls, nonce, validUntil);
    }

    function test_FailedSignatureIssuesNoTicket() public {
        _dailyBoot(2, _keys(KEY_A, KEY_B, KEY_C));
        this.runFailedSignatureIssuesNoTicket();
    }

    function runFailedSignatureIssuesNoTicket() external {
        require(msg.sender == address(this));
        AuthorizedCall[] memory calls = _standardCalls();
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _signedDirectOp(calls, validUntil, _keys(KEY_A, KEY_X));

        assertEq(_validateAsEntryPoint(op), 1);
        vm.expectRevert(GlauxPqDailyModule.TicketMissing.selector);
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);
    }

    /*////////////////////////////////////////////////////////////
                       CUMULATIVE ASSET CAPS
    ////////////////////////////////////////////////////////////*/

    function test_CumulativeTransferCap() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = new AuthorizedCall[](2);
        calls[0] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.transfer, (address(RECIPIENT), 60e18)));
        calls[1] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.transfer, (address(RECIPIENT), 50e18)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CapExceeded.selector, 1));
    }

    function test_CumulativeNativeCap() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = new AuthorizedCall[](2);
        calls[0] = AuthorizedCall(PAYEE, 0.6 ether, "");
        calls[1] = AuthorizedCall(PAYEE, 0.6 ether, "");
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CapExceeded.selector, 1));
    }

    function test_CumulativeApproveCap() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = new AuthorizedCall[](2);
        calls[0] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.approve, (SPENDER, 30e18)));
        calls[1] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.approve, (SPENDER, 30e18)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CapExceeded.selector, 1));
    }

    function test_UnlistedSpenderRecipientOrShapeRejected() public {
        _dailyBoot(1, _keys(KEY_A, KEY_B));
        AuthorizedCall[] memory calls = new AuthorizedCall[](1);

        calls[0] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.approve, (address(0xBAD), 1)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CallNotAllowed.selector, 0));

        calls[0] = AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.transfer, (address(0xBAD), 1)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CallNotAllowed.selector, 0));

        calls[0] = AuthorizedCall(address(0xBAD), 1 wei, "");
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CallNotAllowed.selector, 0));

        calls[0] = AuthorizedCall(address(dToken), 1 wei, abi.encodeCall(IERC20.transfer, (address(RECIPIENT), 1)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CallNotAllowed.selector, 0));

        calls[0] =
            AuthorizedCall(address(dToken), 0, abi.encodeCall(IERC20.transferFrom, (dAccount, address(RECIPIENT), 1)));
        this.runExpectExecuteRevert(calls, abi.encodeWithSelector(GlauxPqDailyModule.CallNotAllowed.selector, 0));
    }

    function runExpectExecuteRevert(AuthorizedCall[] memory calls, bytes memory reason) external {
        require(msg.sender == address(this));
        uint40 validUntil = uint40(block.timestamp + 1 days);
        PackedUserOperation memory op = _signedDirectOp(calls, validUntil, _keys(KEY_A));
        assertEq(_validateAsEntryPoint(op), uint256(validUntil) << 160);
        vm.expectRevert(reason);
        _executeAsEntryPoint(calls, uint64(op.nonce), validUntil);
    }
}
