// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {stopAtTimestamp} from "./ValidationOpcodes.sol";
import {Test} from "forge-std/Test.sol";
import {IAggregator} from "account-abstraction/interfaces/IAggregator.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as AAUserOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {
    GlauxPqDailyModule,
    DailyAssetLimit,
    DailyAuthorization,
    DailyCall,
    DailyConfig,
    DailyPayload,
    DailyRule,
    IDailyPqVerifier
} from "../../src/modules/GlauxPqDailyModule.sol";
import {
    GlauxPqPolicyModule,
    IGlauxPqPolicyActions,
    IPqPolicyVerifier,
    PolicyCall,
    PolicyConfig,
    PolicyOperation,
    PolicyRule
} from "../../src/modules/GlauxPqPolicyModule.sol";
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoidReturnToken, TestPqPaymaster} from "./PqModuleMocks.sol";

// ================================================================================================== doubles

/// @dev Minimal ERC-20 with controllable failure and malformed return data.
contract DailyProdToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public mode;

    function setMode(uint256 value) external {
        mode = value;
    }

    function mint(address owner, uint256 amount) external {
        balanceOf[owner] += amount;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        if (mode == 1) return false;
        if (mode == 2) revert("token down");
        if (mode == 3) {
            assembly {
                mstore(0, 1)
                return(31, 1)
            }
        }
        if (mode == 4) {
            assembly {
                mstore(0, 2)
                return(0, 32)
            }
        }
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/// @notice MOCK ONLY: NO CRYPTOGRAPHIC SECURITY.
/// @dev Accepts the publicly computable proof `proofFor(...)`. `mode` injects malformed answers: 1 reverts, 2
/// returns 64 bytes, 3 returns a foreign word. Storage does not change the pinned code hash.
contract DailyProdVerifier is IDailyPqVerifier {
    bytes32 internal constant TAG = keccak256("glaux.test.pqDaily.proof");
    uint256 public mode;

    function setMode(uint256 value) external {
        mode = value;
    }

    function proofFor(uint32 schemeId, bytes32 digest, bytes32[] memory keyIds, uint256 threshold)
        public
        pure
        returns (bytes memory)
    {
        return abi.encode(TAG, schemeId, digest, keyIds, threshold);
    }

    function verifyDailyAuthorization(
        uint32 schemeId,
        bytes32 digest,
        bytes32[] calldata keyIds,
        uint256 threshold,
        bytes calldata proof
    ) external view returns (bytes4) {
        uint256 m = mode;
        if (m == 1) revert("verifier down");
        if (m == 2) {
            bytes4 word = IDailyPqVerifier.verifyDailyAuthorization.selector;
            assembly {
                mstore(0, word)
                mstore(32, 0)
                return(0, 64)
            }
        }
        if (m == 3) return bytes4(0xdeadbeef);
        if (keccak256(proof) != keccak256(proofFor(schemeId, digest, keyIds, threshold))) return bytes4(0);
        return IDailyPqVerifier.verifyDailyAuthorization.selector;
    }
}

/// @notice MOCK ONLY: NO CRYPTOGRAPHIC SECURITY.
/// @dev Replaces the batch STARK by an ordered transcript hash anyone can compute. It derives each statement from
/// the account's own `dailyAuthorization`, as a prover would.
contract DailyProdAggregator is IAggregator {
    error InvalidBatchProof();

    function validateUserOpSignature(AAUserOp calldata) external pure returns (bytes memory) {
        return hex"01";
    }

    function aggregateSignatures(AAUserOp[] calldata ops) external view returns (bytes memory) {
        return abi.encode(_batch(ops));
    }

    function validateSignatures(AAUserOp[] calldata ops, bytes calldata signature) external view {
        if (keccak256(signature) != keccak256(abi.encode(_batch(ops)))) revert InvalidBatchProof();
    }

    function _batch(AAUserOp[] calldata ops) private view returns (bytes32) {
        bytes32[] memory statements = new bytes32[](ops.length);
        for (uint256 i; i < ops.length; ++i) {
            (bytes32 digest, bytes32 root) = GlauxPqDailyModule(ops[i].sender)
                .dailyAuthorization(
                    ops[i].callData,
                    ops[i].accountGasLimits,
                    ops[i].preVerificationGas,
                    ops[i].gasFees,
                    ops[i].paymasterAndData
                );
            statements[i] = keccak256(abi.encode(ops[i].sender, digest, root));
        }
        return keccak256(abi.encode("glaux.test.pqDaily.batch", block.chainid, address(this), statements));
    }
}

/// @notice Model of the frozen account's module route: forward by DELEGATECALL to the admissible module of an
/// anchored, unlocked account (or on a self-call), then refuse the frame if any of the eight core words changed.
/// `reserveCall` models a reserve spend: LOCK is held while the call runs, and the call may target the account.
contract DailyProdCore {
    address private immutable OWNER;

    constructor() {
        OWNER = msg.sender;
    }

    receive() external payable {}

    function seed() external {
        require(msg.sender == OWNER, "owner");
        GlauxState.storePqRoot(keccak256("glaux.test.core.root"));
        _put(G.PQ_SCHEME_SLOT, keccak256("glaux.test.core.scheme"));
        _put(G.PQ_SCHEME_HASH_SLOT, keccak256("glaux.test.core.schemeHash"));
        _put(G.PUBLISHED_SLOT, keccak256("glaux.test.core.published"));
        _put(G.INIT_POLICY_SLOT, keccak256("glaux.test.core.initPolicy"));
    }

    function configure(address module, uint32 epoch, uint256 state) external {
        require(msg.sender == OWNER, "owner");
        GlauxState.storeState(state);
        GlauxState.storeModule(module, epoch, module.codehash);
    }

    function reserveCall(address target, uint256 value, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == OWNER, "owner");
        uint256 st = GlauxState.loadState();
        GlauxState.storeState(st | G.LOCK);
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        GlauxState.storeState(st);
        if (!ok) _bubble(ret);
        return ret;
    }

    function frame() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                GlauxState.loadState(),
                GlauxState.loadPqRoot(),
                GlauxState.loadModuleWord(),
                GlauxState.loadWord(G.MODULE_HASH_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT),
                GlauxState.loadWord(G.PUBLISHED_SLOT),
                GlauxState.loadWord(G.INIT_POLICY_SLOT)
            )
        );
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        uint256 st = GlauxState.loadState();
        if (st & G.ANCHORED == 0 || (st & G.LOCK != 0 && msg.sender != address(this))) revert G.NoModule();
        (address module,) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        if (!GlauxState.admissible(module, GlauxState.loadWord(G.MODULE_HASH_SLOT))) revert G.NoModule();
        bytes32 before = frame();
        (bool ok, bytes memory ret) = module.delegatecall(data);
        if (frame() != before) revert G.BadState();
        if (!ok) _bubble(ret);
        return ret;
    }

    function _put(uint256 slot, bytes32 value) private {
        assembly {
            sstore(slot, value)
        }
    }

    function _bubble(bytes memory ret) private pure {
        assembly {
            revert(add(ret, 32), mload(ret))
        }
    }
}

/// @dev Etched at the EntryPoint address. Each entry runs validation and execution in one transaction, so the
/// transient ticket survives `isolate = true`.
contract DailyProdEntryPoint {
    receive() external payable {}

    function validate(PackedUserOperation calldata op, uint256 missing) public returns (uint256) {
        return GlauxPqDailyModule(op.sender).validateUserOp(op, bytes32(0), missing);
    }

    function validateAt(address account, PackedUserOperation calldata op) external returns (uint256) {
        return GlauxPqDailyModule(account).validateUserOp(op, bytes32(0), 0);
    }

    function run(PackedUserOperation calldata op, uint256 missing) external returns (uint256 validation) {
        validation = validate(op, missing);
        if (validation != 1) forward(op.sender, op.callData);
    }

    function runPolicy(PackedUserOperation calldata op) external returns (uint256 validation) {
        validation = validate(op, 0);
        if (validation != 1) GlauxPqPolicyModule(op.sender).executeUserOp(op, bytes32(0));
    }

    function validateThenForward(PackedUserOperation calldata op, uint256 missing, address target, bytes calldata data)
        external
        returns (uint256 validation, bool ok, bytes memory ret)
    {
        validation = validate(op, missing);
        (ok, ret) = target.call(data);
    }

    function forward(address target, bytes calldata data) public {
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

// ================================================================================================== fixture

abstract contract DailyProdFixture is Test {
    address internal constant PAYEE = address(0x1001);
    address internal constant SPENDER = address(0x2002);
    address internal constant STRANGER = address(0x3003);
    uint32 internal constant SCHEME = 1;
    uint256 internal constant QUORUM = 2;
    uint256 internal constant PERIOD = 1 days;
    uint256 internal constant MAX_FEE = 0.01 ether;
    uint32 internal constant EPOCH = 1;
    uint256 internal constant VERIFICATION_GAS = 300_000;
    uint256 internal constant CALL_GAS = 200_000;
    uint256 internal constant PRE_VERIFICATION_GAS = 50_000;
    uint128 internal constant PRICE = 1 gwei;
    uint256 internal constant START = 1_700_000_000;
    bytes4 internal constant TRANSFER = 0xa9059cbb;
    bytes4 internal constant APPROVE = 0x095ea7b3;
    bytes32 internal constant KEY_A = bytes32(uint256(0xA1));
    bytes32 internal constant KEY_B = bytes32(uint256(0xB2));
    bytes32 internal constant KEY_C = bytes32(uint256(0xC3));
    string internal constant FILE = "GlauxPqDailyModule.t.sol:";

    DailyProdToken internal token;
    DailyProdVerifier internal verifier;
    address internal aggregator;
    GlauxPqDailyModule internal module;
    DailyProdCore internal core;
    DailyProdEntryPoint internal ep;

    function setUp() public virtual {
        vm.warp(START);
        token = DailyProdToken(vm.deployCode(string.concat(FILE, "DailyProdToken")));
        verifier = DailyProdVerifier(vm.deployCode(string.concat(FILE, "DailyProdVerifier")));
        aggregator = vm.deployCode(string.concat(FILE, "DailyProdAggregator"));
        module = GlauxPqDailyModule(_deployModule(_config(), _rules()));
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode(string.concat(FILE, "DailyProdEntryPoint")));
        ep = DailyProdEntryPoint(payable(G.ENTRYPOINT));
        core = _newCore();
        vm.deal(address(core), 10 ether);
        token.mint(address(core), 1_000);
        _install(_keys2());
    }

    // ------------------------------------------------------------------------------------------ deployment

    function _newCore() internal returns (DailyProdCore c) {
        c = DailyProdCore(payable(vm.deployCode(string.concat(FILE, "DailyProdCore"))));
        c.seed();
        c.configure(address(module), EPOCH, G.ANCHORED | G.MODE_PQ);
    }

    function _config() internal view returns (DailyConfig memory) {
        return DailyConfig(address(verifier), aggregator, SCHEME, QUORUM, PERIOD, MAX_FEE, 2 * MAX_FEE);
    }

    /// @dev Strictly ascending by (token, action, counterparty): native first, then approve before transfer.
    function _rules() internal view returns (DailyRule[] memory r) {
        r = new DailyRule[](3);
        r[0] = DailyRule(address(0), bytes4(0), PAYEE, 1 ether, 2 ether);
        r[1] = DailyRule(address(token), APPROVE, SPENDER, 50, 300);
        r[2] = DailyRule(address(token), TRANSFER, PAYEE, 100, 300);
    }

    function _init(DailyConfig memory c, DailyRule[] memory r) internal view returns (bytes memory) {
        return abi.encodePacked(vm.getCode("GlauxPqDailyModule.sol:GlauxPqDailyModule"), abi.encode(c, r));
    }

    function _deployModule(DailyConfig memory c, DailyRule[] memory r) internal returns (address deployed) {
        bytes memory err;
        (deployed, err) = _create(_init(c, r));
        assertEq(err.length, 0, "module deployment reverted");
    }

    /// @dev CREATE that keeps the constructor's revert data.
    function _create(bytes memory init) internal returns (address deployed, bytes memory err) {
        assembly {
            deployed := create(0, add(init, 32), mload(init))
            if iszero(deployed) {
                err := mload(0x40)
                mstore(err, returndatasize())
                returndatacopy(add(err, 32), 0, returndatasize())
                mstore(0x40, and(add(add(err, 63), returndatasize()), not(31)))
            }
        }
    }

    // ------------------------------------------------------------------------------------------ signers

    function _keys2() internal pure returns (bytes32[] memory k) {
        k = new bytes32[](2);
        k[0] = KEY_A;
        k[1] = KEY_B;
    }

    function _keys3() internal pure returns (bytes32[] memory k) {
        k = new bytes32[](3);
        k[0] = KEY_A;
        k[1] = KEY_B;
        k[2] = KEY_C;
    }

    function _install(bytes32[] memory keys) internal {
        core.reserveCall(address(core), 0, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (keys)));
    }

    function _rootSlot(uint32 epoch) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), epoch));
    }

    function _generationSlot(uint32 epoch) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("glaux.pqDaily.authorityGeneration"), epoch));
    }

    // ------------------------------------------------------------------------------------------ operations

    function _transfer(address to, uint256 amount) internal view returns (DailyCall memory) {
        return DailyCall(address(token), 0, abi.encodeCall(DailyProdToken.transfer, (to, amount)));
    }

    function _approve(address spender, uint256 amount) internal view returns (DailyCall memory) {
        return DailyCall(address(token), 0, abi.encodeCall(DailyProdToken.approve, (spender, amount)));
    }

    function _native(address to, uint256 amount) internal pure returns (DailyCall memory) {
        return DailyCall(to, amount, "");
    }

    function _one(DailyCall memory c) internal pure returns (DailyCall[] memory calls) {
        calls = new DailyCall[](1);
        calls[0] = c;
    }

    function _two(DailyCall memory a, DailyCall memory b) internal pure returns (DailyCall[] memory calls) {
        calls = new DailyCall[](2);
        calls[0] = a;
        calls[1] = b;
    }

    function _limits() internal view returns (DailyAssetLimit[] memory l) {
        l = new DailyAssetLimit[](3);
        l[0] = DailyAssetLimit(address(0), bytes4(0), PAYEE, 1 ether);
        l[1] = DailyAssetLimit(address(token), APPROVE, SPENDER, 50);
        l[2] = DailyAssetLimit(address(token), TRANSFER, PAYEE, 100);
    }

    function _validUntil() internal view returns (uint40) {
        return uint40((block.timestamp / PERIOD + 1) * PERIOD - 1);
    }

    function _paidValidationData() internal view returns (uint256) {
        return ((block.timestamp / PERIOD * PERIOD) << 208) | (uint256(_validUntil()) << 160);
    }

    function _payload(uint64 nonce, DailyCall[] memory calls, DailyAssetLimit[] memory limits)
        internal
        view
        returns (DailyPayload memory p)
    {
        p.nonce = nonce;
        p.validUntil = _validUntil();
        p.maxFeeWei = MAX_FEE;
        p.calls = calls;
        p.limits = limits;
    }

    function _op(DailyPayload memory p) internal view returns (PackedUserOperation memory op) {
        op.sender = address(core);
        op.nonce = p.nonce;
        op.callData = abi.encodeCall(GlauxPqDailyModule.executeDaily, (p));
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(PRICE) << 128) | PRICE);
    }

    function _sign(PackedUserOperation memory op, bytes32[] memory keys) internal view {
        (bytes32 digest,) = GlauxPqDailyModule(address(core))
            .dailyAuthorization(
                op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData
            );
        op.signature = abi.encodePacked(bytes1(0x00), abi.encode(keys, verifier.proofFor(SCHEME, digest, keys, QUORUM)));
    }

    function _signedOp(DailyPayload memory p) internal view returns (PackedUserOperation memory op) {
        op = _op(p);
        _sign(op, _keys2());
    }

    function _transferOp(uint64 nonce, uint256 amount) internal view returns (PackedUserOperation memory) {
        return _signedOp(_payload(nonce, _one(_transfer(PAYEE, amount)), _limits()));
    }

    function _expectValidateRevert(PackedUserOperation memory op, bytes memory reason) internal {
        vm.expectRevert(reason);
        ep.validate(op, 0);
    }

    function _err(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(selector);
    }
}

// ================================================================================================== flows

contract GlauxPqDailyModuleProdTest is DailyProdFixture {
    /// @dev Fixed EIP-712 vector computed independently with ABI encoding and Keccak-256.
    function test_dailyAuthorizationVector() public {
        assertEq(
            module.DAILY_DOMAIN_SEPARATOR(), bytes32(0x785d50a4a4dc46ff68446ab3c742f0a9b4009bfe66f4bfb2f5b20bb5546227ca)
        );
        assertEq(
            module.DAILY_AUTH_TYPEHASH(), bytes32(0x262b393fb4c21279eaac1fd87f3e0fe5b16cf47eb8c864a01b7ec7f12f17df67)
        );
        // 0x11...11: every byte 0x11, and its multiples 0x22...22, 0x33...33, 0x44...44.
        uint256 ones = type(uint256).max / 15;
        DailyAuthorization memory a;
        a.account = 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed;
        a.chainId = 8453;
        a.policyHash = bytes32(ones);
        a.moduleEpoch = 3;
        a.signerGeneration = 1;
        a.gasHash = bytes32(ones * 2);
        a.paymasterHash = keccak256(hex"");
        a.nonce = 7;
        a.validUntil = 1_800_000_000;
        a.callsHash = bytes32(ones * 3);
        a.limitsHash = bytes32(ones * 4);
        a.maxFeeWei = 1_500_000_000_000_000;
        assertEq(
            module.hashDailyAuthorization(a),
            bytes32(0x95b6155b1e121f56978a06091397c6012712a9bbec70f28ef72c57db671b0de8)
        );

        // hashDailySignerSet([SIGNER_A, SIGNER_B]) of the wallet SDK.
        bytes32[] memory keys = new bytes32[](2);
        keys[0] = bytes32(0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816);
        keys[1] = bytes32(0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59);
        _install(keys);
        assertEq(
            vm.load(address(core), _rootSlot(EPOCH)),
            bytes32(0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5)
        );
    }

    function test_calldataMatchesWalletEncoding() public view {
        address asset = 0x0101010101010101010101010101010101010101;
        DailyCall memory payment = DailyCall(asset, 0, abi.encodeCall(DailyProdToken.transfer, (PAYEE, 100)));
        DailyAssetLimit[] memory limits = new DailyAssetLimit[](2);
        limits[0] = DailyAssetLimit(address(0), bytes4(0), PAYEE, 9);
        limits[1] = DailyAssetLimit(asset, TRANSFER, PAYEE, 100);
        DailyPayload memory p = _payload(7, _two(_native(PAYEE, 9), payment), limits);
        GlauxPqDailyModule account = GlauxPqDailyModule(address(core));
        PackedUserOperation memory op = _op(p);
        (bytes32 digest, bytes32 root) = account.dailyAuthorization(
            op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData
        );
        DailyAuthorization memory a;
        a.account = address(core);
        a.chainId = block.chainid;
        a.policyHash = account.policyHash();
        a.moduleEpoch = EPOCH;
        a.signerGeneration = 1;
        a.gasHash = keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees));
        a.paymasterHash = keccak256(op.paymasterAndData);
        a.nonce = 7;
        a.validUntil = _validUntil();
        // Independent ABI vectors for the two dynamic calls and the two static limits.
        a.callsHash = 0xbf143604e4fd123d6404310e3183e128880d01ecd7516d63b3871e0cec01d435;
        a.limitsHash = 0x76199db60ea8a877a487617c303d805ad0e9300ca38cd8667aba53d7684bfb55;
        a.maxFeeWei = MAX_FEE;
        assertEq(root, keccak256(abi.encode(_keys2())));
        assertEq(digest, module.hashDailyAuthorization(a));
    }

    function test_directPathExecutesWithinPolicy() public {
        DailyCall[] memory calls = new DailyCall[](3);
        calls[0] = _native(PAYEE, 1 ether);
        calls[1] = _approve(SPENDER, 50);
        calls[2] = _transfer(PAYEE, 100);
        PackedUserOperation memory op = _signedOp(_payload(1, calls, _limits()));
        bytes32 frame = core.frame();

        assertEq(ep.run(op, 0), _paidValidationData(), "direct verdict with the signed expiry");
        assertEq(PAYEE.balance, 1 ether);
        assertEq(token.balanceOf(PAYEE), 100);
        assertEq(token.allowance(address(core), SPENDER), 50);
        assertEq(core.frame(), frame, "core frame");
    }

    function test_aggregatedPathReturnsPinnedAggregator() public {
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 5)), _limits()));
        op.signature = hex"01";
        assertEq(ep.run(op, 0), uint256(uint160(aggregator)) | _paidValidationData());
        assertEq(token.balanceOf(PAYEE), 5);
    }

    /// @dev A changed or removed aggregator returns 1 with no prefund and no ticket. The direct path stays open.
    function test_aggregatorLosingAdmissibilityFailsClosed() public {
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 5)), _limits()));
        op.signature = hex"01";
        uint256 balance = address(core).balance;
        bytes memory code = aggregator.code;
        bytes memory noTicket = _err(GlauxPqDailyModule.InvalidTicket.selector);

        vm.etch(aggregator, hex"00");
        (uint256 validation, bool ok, bytes memory ret) = ep.validateThenForward(op, 1 wei, address(core), op.callData);
        assertEq(validation, 1, "changed aggregator");
        assertFalse(ok, "changed aggregator issued a ticket");
        assertEq(ret, noTicket);

        vm.etch(aggregator, hex"");
        (validation, ok, ret) = ep.validateThenForward(op, 1 wei, address(core), op.callData);
        assertEq(validation, 1, "removed aggregator");
        assertFalse(ok, "removed aggregator issued a ticket");
        assertEq(address(core).balance, balance, "prefund paid on refusal");

        _sign(op, _keys2());
        assertEq(ep.run(op, 0), _paidValidationData(), "direct path without aggregator");
        vm.etch(aggregator, code);
    }

    function test_directSignatureFailuresReturnOne() public {
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 5)), _limits()));
        bytes32[] memory keys = _keys2();
        (bytes32 digest,) = GlauxPqDailyModule(address(core))
            .dailyAuthorization(
                op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData
            );
        bytes memory proof = verifier.proofFor(SCHEME, digest, keys, QUORUM);
        uint256 accepted = _paidValidationData();

        op.signature = "";
        assertEq(ep.validate(op, 0), 1, "empty signature");
        op.signature = hex"02";
        assertEq(ep.validate(op, 0), 1, "unknown envelope");
        op.signature = abi.encodePacked(hex"01", abi.encode(keys, proof));
        assertEq(ep.validate(op, 0), 1, "aggregate envelope with a witness");
        op.signature = abi.encodePacked(hex"00", abi.encode(keys, bytes("forged")));
        assertEq(ep.validate(op, 0), 1, "forged proof");
        bytes32[] memory others = _keys3();
        op.signature = abi.encodePacked(hex"00", abi.encode(others, verifier.proofFor(SCHEME, digest, others, QUORUM)));
        assertEq(ep.validate(op, 0), 1, "keys outside the signer-set root");

        op.signature = abi.encodePacked(hex"00", abi.encode(keys, proof));
        assertEq(ep.validate(op, 0), accepted, "valid quorum");
        for (uint256 m = 1; m <= 3; ++m) {
            verifier.setMode(m);
            assertEq(ep.validate(op, 0), 1, "malformed verifier answer");
        }
        verifier.setMode(0);

        bytes memory code = address(verifier).code;
        vm.etch(address(verifier), abi.encodePacked(code, hex"00"));
        assertEq(ep.validate(op, 0), 1, "verifier code changed");
        vm.etch(address(verifier), code);
        assertEq(ep.validate(op, 0), accepted, "verifier restored");
    }

    function test_prefundPaidOnSuccess() public {
        uint256 before = G.ENTRYPOINT.balance;
        ep.run(_transferOp(1, 5), 1 gwei);
        assertEq(G.ENTRYPOINT.balance, before + 1 gwei);
    }
}

contract GlauxPqDailyModuleFrameTest is DailyProdFixture {
    function test_entryPointAndRouteGuards() public {
        DailyPayload memory p = _payload(1, _one(_transfer(PAYEE, 5)), _limits());
        PackedUserOperation memory op = _signedOp(p);

        vm.expectRevert(GlauxPqDailyModule.Unauthorized.selector);
        GlauxPqDailyModule(address(core)).validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(GlauxPqDailyModule.Unauthorized.selector);
        GlauxPqDailyModule(address(core)).executeDaily(p);

        // The implementation itself, outside any account.
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(G.NoModule.selector);
        module.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(G.NoModule.selector);
        module.policyHash();

        core.configure(address(module), EPOCH, G.ANCHORED | G.MODE_PQ | G.UPGRADED);
        _expectValidateRevert(op, _err(G.NoModule.selector));
        core.configure(address(module), EPOCH, G.ANCHORED);
        _expectValidateRevert(op, _err(G.NoModule.selector));
    }

    function test_ticketBindsAccountEpochGenerationNonceAndCalls() public {
        PackedUserOperation memory op = _transferOp(1, 7);
        this.ticketProbe(op);
        assertEq(token.balanceOf(PAYEE), 7);
    }

    /// @dev One external call, so the ticket survives `isolate = true`.
    function ticketProbe(PackedUserOperation memory op) external {
        require(msg.sender == address(this), "self only");
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxPqDailyModule(address(core)).validateUserOp(op, bytes32(0), 0), _paidValidationData());

        _expectNoTicket(
            address(core),
            abi.encodeCall(GlauxPqDailyModule.executeDaily, (_payload(1, _one(_transfer(PAYEE, 6)), _limits()))),
            "other calls"
        );
        _expectNoTicket(
            address(core),
            abi.encodeCall(GlauxPqDailyModule.executeDaily, (_payload(2, _one(_transfer(PAYEE, 7)), _limits()))),
            "other nonce"
        );
        _expectNoTicket(address(_newCore()), op.callData, "other account");

        _install(_keys2());
        _expectNoTicket(address(core), op.callData, "advanced generation");
        vm.store(address(core), _generationSlot(EPOCH), bytes32(uint256(1)));

        core.configure(address(module), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _expectNoTicket(address(core), op.callData, "advanced module epoch");
        core.configure(address(module), EPOCH, G.ANCHORED | G.MODE_PQ);

        (bool ok, bytes memory ret) = address(core).call(op.callData);
        assertFalse(ok, "consumed by a caller other than the EntryPoint");
        assertEq(ret, _err(GlauxPqDailyModule.Unauthorized.selector));

        vm.prank(G.ENTRYPOINT);
        (ok,) = address(core).call(op.callData);
        assertTrue(ok, "exact ticket");
        _expectNoTicket(address(core), op.callData, "consumed ticket");
    }

    function test_moduleEpochBumpInvalidatesSignersAndAuthorizations() public {
        PackedUserOperation memory op = _transferOp(1, 5);
        core.configure(address(module), EPOCH + 1, G.ANCHORED | G.MODE_PQ);
        _expectValidateRevert(op, _err(GlauxPqDailyModule.NotConfigured.selector));

        _install(_keys2());
        assertEq(ep.validate(op, 0), 1, "an authorization of the old epoch");
        _sign(op, _keys2());
        assertEq(ep.validate(op, 0), _paidValidationData(), "re-signed under the new epoch");
    }

    function test_generationBumpInvalidatesAuthorizations() public {
        PackedUserOperation memory op = _transferOp(1, 5);
        bytes32 policy = GlauxPqDailyModule(address(core)).policyHash();
        _install(_keys2());
        assertEq(uint256(vm.load(address(core), _generationSlot(EPOCH))), 2);
        assertTrue(GlauxPqDailyModule(address(core)).policyHash() != policy, "policy hash binds the generation");
        assertEq(ep.validate(op, 0), 1, "an authorization of the old generation");
    }

    /// @dev No namespace slot is a core slot, and a full operation writes no core slot.
    function test_namespaceNeverTouchesCoreSlots() public {
        uint256[8] memory coreSlots = [
            G.STATE_SLOT,
            G.PQ_ROOT_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PUBLISHED_SLOT,
            G.INIT_POLICY_SLOT
        ];
        bytes32 spentTag = keccak256("glaux.pqDaily.spent");
        for (uint32 e; e < 4; ++e) {
            bytes32 spent = keccak256(abi.encode(spentTag, e, address(token)));
            bytes32 native = keccak256(abi.encode(spentTag, e, address(0)));
            for (uint256 i; i < 8; ++i) {
                assertTrue(uint256(_rootSlot(e)) != coreSlots[i]);
                assertTrue(uint256(_generationSlot(e)) != coreSlots[i]);
                for (uint256 j; j < 3; ++j) {
                    assertTrue(uint256(spent) + j != coreSlots[i]);
                    assertTrue(uint256(native) + j != coreSlots[i]);
                }
            }
        }

        PackedUserOperation memory op = _signedOp(_payload(1, _two(_native(PAYEE, 1), _approve(SPENDER, 1)), _limits()));
        vm.record();
        ep.run(op, 0);
        (, bytes32[] memory writes) = vm.accesses(address(core));
        assertGt(writes.length, 0);
        for (uint256 w; w < writes.length; ++w) {
            for (uint256 i; i < 8; ++i) {
                assertTrue(uint256(writes[w]) != coreSlots[i], "wrote a core slot");
            }
        }
    }

    function test_runtimeSizeAndInertRuleTable() public {
        assertLe(address(module).code.length, 24_576, "EIP-170");
        address table = module.RULES();
        assertEq(uint8(table.code[0]), 0, "leading STOP");
        (bool ok, bytes memory ret) = table.call(abi.encodeCall(GlauxPqDailyModule.installedRules, ()));
        assertTrue(ok);
        assertEq(ret.length, 0, "the table is inert");
        DailyRule[] memory installed = module.installedRules();
        assertEq(installed.length, 3);
        assertEq(installed[2].counterparty, PAYEE);
        assertEq(installed[2].periodCap, 300);
    }

    function _expectNoTicket(address account, bytes memory callData, string memory tag) internal {
        vm.prank(G.ENTRYPOINT);
        (bool ok, bytes memory ret) = account.call(callData);
        assertFalse(ok, tag);
        assertEq(ret, _err(GlauxPqDailyModule.InvalidTicket.selector), tag);
    }
}

// ================================================================================================== policy

contract DailyValidationWindowTest is DailyProdFixture {
    function test_op011PaidValidationWithoutTimestamp() public {
        vm.etch(address(module), stopAtTimestamp(address(module)));
        core.configure(address(module), EPOCH, G.ANCHORED | G.MODE_PQ);
        PackedUserOperation memory op = _transferOp(1, 1);
        assertEq(ep.validate(op, 1), _paidValidationData());
        op = _transferOp(2, 1);
        op.signature = hex"01";
        assertEq(ep.validate(op, 1), _paidValidationData() | uint160(aggregator));
    }
}

contract DailyFeeAndTargetTest is DailyProdFixture {
    function test_sponsorshipBindsPaymasterAndSkipsExhaustedFeeBudget() public {
        for (uint64 i = 1; i <= 2; ++i) {
            PackedUserOperation memory funded = _transferOp(i, 1);
            funded.preVerificationGas = MAX_FEE / PRICE - VERIFICATION_GAS - CALL_GAS;
            _sign(funded, _keys2());
            ep.run(funded, 0);
        }
        PackedUserOperation memory op = _transferOp(3, 5);
        _expectValidateRevert(op, _err(GlauxPqDailyModule.FeeCapExceeded.selector));

        bytes memory sponsor = abi.encodePacked(STRANGER, uint128(50_000), uint128(0), hex"01");
        op.paymasterAndData = sponsor;
        assertEq(ep.validate(op, 0), 1, "cannot add sponsorship to a self-funded signature");
        _sign(op, _keys2());
        op.paymasterAndData = bytes.concat(sponsor, hex"02");
        assertEq(ep.validate(op, 0), 1, "cannot change the signed paymaster data");
        op.paymasterAndData = "";
        assertEq(ep.validate(op, 0), 1, "cannot remove sponsorship");
        op.paymasterAndData = sponsor;
        op.preVerificationGas = MAX_FEE / PRICE;
        _expectValidateRevert(op, _err(GlauxPqDailyModule.FeeCapExceeded.selector));
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        assertEq(ep.run(op, 0), uint256(_validUntil()) << 160);
        assertEq(token.balanceOf(PAYEE), 7);
        _expectValidateRevert(_transferOp(4, 1), _err(GlauxPqDailyModule.FeeCapExceeded.selector));
    }

    function test_voidTransferAndApproval() public {
        // Keep the installed token address and its balance/allowance storage.
        vm.etch(address(token), vm.getDeployedCode("PqModuleMocks.sol:VoidReturnToken"));
        DailyCall[] memory calls = _two(_transfer(PAYEE, 5), _approve(SPENDER, 10));
        ep.run(_signedOp(_payload(1, calls, _limits())), 0);
        assertEq(VoidReturnToken(address(token)).balanceOf(PAYEE), 5);
        assertEq(VoidReturnToken(address(token)).allowance(address(core), SPENDER), 10);
    }

    function test_gasTamperingInvalidatesDailySignature() public {
        PackedUserOperation memory op = _transferOp(1, 1);
        op.accountGasLimits ^= bytes32(uint256(1));
        assertEq(ep.validate(op, 0), 1);
        op.accountGasLimits ^= bytes32(uint256(1));
        ++op.preVerificationGas;
        assertEq(ep.validate(op, 0), 1);
        --op.preVerificationGas;
        op.gasFees ^= bytes32(uint256(1) << 128);
        assertEq(ep.validate(op, 0), 1);
    }

    function test_feeBudgetResetsAtNextPeriod() public {
        assertEq(module.MAX_PERIOD_FEE_WEI(), 2 * MAX_FEE);
        PackedUserOperation memory op;
        for (uint64 i = 1; i <= 2; ++i) {
            op = _transferOp(i, 1);
            op.preVerificationGas = MAX_FEE / PRICE - VERIFICATION_GAS - CALL_GAS;
            _sign(op, _keys2());
            assertEq(ep.validate(op, 0), _paidValidationData());
        }
        op = _transferOp(3, 1);
        uint256 before = G.ENTRYPOINT.balance;
        vm.expectRevert(GlauxPqDailyModule.FeeCapExceeded.selector);
        ep.validate(op, 1);
        assertEq(G.ENTRYPOINT.balance, before);
        vm.warp((START / PERIOD + 1) * PERIOD);
        assertNotEq(ep.validate(_transferOp(3, 1), 0), 1);
    }

    function test_tokenCodeCheckedOnlyAtExecution() public {
        PackedUserOperation memory op = _transferOp(1, 5);
        vm.etch(address(token), "");
        vm.startStateDiffRecording();
        uint256 result = ep.validate(op, 0);
        VmSafe.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        assertEq(result, _paidValidationData());
        for (uint256 i; i < accesses.length; ++i) {
            assertFalse(
                accesses[i].kind == VmSafe.AccountAccessKind.Extcodesize && accesses[i].account == address(token)
            );
        }
        vm.expectRevert(GlauxPqDailyModule.UnsupportedCall.selector);
        ep.run(op, 0);
    }
}

contract GlauxPqDailyModuleProdPolicyTest is DailyProdFixture {
    function test_operationShapeRejected() public {
        bytes memory invalid = _err(GlauxPqDailyModule.InvalidOperation.selector);
        DailyPayload memory p = _payload(1, _one(_transfer(PAYEE, 5)), _limits());

        PackedUserOperation memory op = _op(p);
        op.sender = STRANGER;
        vm.expectRevert(invalid);
        ep.validateAt(address(core), op);

        op = _op(p);
        op.initCode = hex"01";
        _expectValidateRevert(op, invalid);
        op = _op(p);
        op.paymasterAndData = hex"01";
        _expectValidateRevert(op, invalid);
        op.paymasterAndData = new bytes(52);
        _expectValidateRevert(op, invalid);
        op = _op(p);
        op.callData = abi.encodeWithSelector(bytes4(0xdeadbeef));
        _expectValidateRevert(op, invalid);
        op = _op(p);
        op.nonce = 2;
        _expectValidateRevert(op, invalid);
        op = _op(p);
        op.nonce = (uint256(1) << 64) | 1;
        _expectValidateRevert(op, invalid);
        op = _op(p);
        op.callData = abi.encodePacked(op.callData, hex"00");
        _expectValidateRevert(op, invalid);

        p.validUntil = 0;
        _expectValidateRevert(_op(p), invalid);
        p.validUntil = _validUntil();
        p.calls = new DailyCall[](0);
        _expectValidateRevert(_op(p), invalid);
        p.calls = new DailyCall[](9);
        for (uint256 i; i < 9; ++i) {
            p.calls[i] = _transfer(PAYEE, 1);
        }
        _expectValidateRevert(_op(p), invalid);
    }

    function test_feeCeilingCoversEveryGasField() public {
        bytes memory capped = _err(GlauxPqDailyModule.FeeCapExceeded.selector);
        DailyPayload memory p = _payload(1, _one(_transfer(PAYEE, 1)), _limits());
        p.maxFeeWei = (VERIFICATION_GAS + CALL_GAS + PRE_VERIFICATION_GAS) * PRICE;
        PackedUserOperation memory op = _signedOp(p);
        uint256 accepted = _paidValidationData();
        assertEq(ep.validate(op, 0), accepted, "exactly at the ceiling");

        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        _expectValidateRevert(op, capped);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | (CALL_GAS + 1));
        _expectValidateRevert(op, capped);
        op.accountGasLimits = bytes32((VERIFICATION_GAS << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS + 1;
        _expectValidateRevert(op, capped);
        op.preVerificationGas = PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((uint256(PRICE) << 128) | (PRICE + 1));
        _expectValidateRevert(op, capped);

        // Moving gas between fields at the same total stays within the ceiling.
        op.gasFees = bytes32((uint256(PRICE) << 128) | PRICE);
        op.accountGasLimits = bytes32(((VERIFICATION_GAS + 1) << 128) | CALL_GAS);
        op.preVerificationGas = PRE_VERIFICATION_GAS - 1;
        _sign(op, _keys2());
        assertEq(ep.validate(op, 0), accepted, "same total");
        op.preVerificationGas = type(uint256).max;
        _expectValidateRevert(op, capped);
        op.preVerificationGas = 0;
        op.accountGasLimits = bytes32(type(uint256).max);
        _expectValidateRevert(op, capped);
        op.gasFees = bytes32(0);
        _sign(op, _keys2());
        assertEq(ep.validate(op, 0), uint256(_validUntil()) << 160, "zero price");

        p.maxFeeWei = MAX_FEE + 1;
        _expectValidateRevert(_op(p), capped);
    }

    function test_signedLimitsIntersectInstalledRules() public {
        bytes memory exceeded = _err(GlauxPqDailyModule.LimitExceeded.selector);
        bytes memory notAllowed = _err(GlauxPqDailyModule.NotAllowed.selector);
        DailyAssetLimit[] memory limits = _limits();

        _expectValidateRevert(_op(_payload(1, _one(_transfer(PAYEE, 101)), limits)), exceeded);
        _expectValidateRevert(_op(_payload(1, _two(_transfer(PAYEE, 60), _transfer(PAYEE, 60)), limits)), exceeded);
        _expectValidateRevert(_op(_payload(1, _one(_approve(SPENDER, 51)), limits)), exceeded);
        _expectValidateRevert(_op(_payload(1, _one(_native(PAYEE, 1 ether + 1)), limits)), exceeded);

        // A signed limit below the rule binds; a signed limit above it does not widen the rule.
        limits[2].maxAmount = 10;
        _expectValidateRevert(_op(_payload(1, _one(_transfer(PAYEE, 11)), limits)), exceeded);
        limits[2].maxAmount = 200;
        _expectValidateRevert(_op(_payload(1, _one(_transfer(PAYEE, 150)), limits)), exceeded);

        // Outside the signed limits, then signed but not installed.
        _expectValidateRevert(_op(_payload(1, _one(_transfer(STRANGER, 1)), _limits())), notAllowed);
        DailyAssetLimit[] memory wider = new DailyAssetLimit[](4);
        for (uint256 i; i < 3; ++i) {
            wider[i] = _limits()[i];
        }
        wider[3] = DailyAssetLimit(address(token), TRANSFER, STRANGER, 5);
        _expectValidateRevert(_op(_payload(1, _one(_transfer(STRANGER, 1)), wider)), notAllowed);
    }

    function test_signedLimitsMustBeCanonical() public {
        bytes memory invalid = _err(GlauxPqDailyModule.InvalidLimits.selector);
        DailyAssetLimit[] memory limits = _limits();
        (limits[1], limits[2]) = (limits[2], limits[1]);
        _expectValidateRevert(_op(_payload(1, _one(_transfer(PAYEE, 1)), limits)), invalid);
        limits = _limits();
        limits[1] = limits[2];
        _expectValidateRevert(_op(_payload(1, _one(_transfer(PAYEE, 1)), limits)), invalid);
    }

    function test_unsupportedCallsRejected() public {
        bytes memory unsupported = _err(GlauxPqDailyModule.UnsupportedCall.selector);
        DailyAssetLimit[] memory limits = _limits();
        DailyCall memory c =
            DailyCall(address(token), 0, abi.encodeWithSelector(bytes4(0x23b872dd), address(core), PAYEE, uint256(1)));
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
        c = _transfer(PAYEE, 1);
        c.value = 1;
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
        c = DailyCall(address(token), 0, abi.encodeWithSelector(TRANSFER, PAYEE));
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
        c = DailyCall(address(token), 0, abi.encodePacked(TRANSFER, uint256(uint160(PAYEE)) | (1 << 200), uint256(1)));
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
        c = _transfer(PAYEE, 1);
        c.target = address(core);
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
        c.target = STRANGER;
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), _err(GlauxPqDailyModule.NotAllowed.selector));
    }

    function test_periodBudgetsAreSharedPerTokenAndReset() public {
        bytes memory overBudget = _err(GlauxPqDailyModule.PeriodLimitExceeded.selector);
        ep.run(_transferOp(1, 100), 0);
        ep.run(_transferOp(2, 100), 0);
        ep.run(_signedOp(_payload(3, _one(_approve(SPENDER, 50)), _limits())), 0);
        PackedUserOperation memory op = _transferOp(4, 51);
        vm.expectRevert(overBudget);
        ep.run(op, 0);
        ep.run(_transferOp(4, 50), 0);
        assertEq(token.balanceOf(PAYEE), 250);

        vm.warp(block.timestamp + PERIOD);
        ep.run(_transferOp(5, 100), 0);
        assertEq(token.balanceOf(PAYEE), 350);

        ep.run(_signedOp(_payload(6, _one(_native(PAYEE, 1 ether)), _limits())), 0);
        ep.run(_signedOp(_payload(7, _one(_native(PAYEE, 1 ether)), _limits())), 0);
        op = _signedOp(_payload(8, _one(_native(PAYEE, 1)), _limits()));
        vm.expectRevert(overBudget);
        ep.run(op, 0);
        assertEq(PAYEE.balance, 2 ether);
    }

    function test_failedCallRevertsExecution() public {
        PackedUserOperation memory op = _transferOp(1, 5);
        for (uint256 mode = 1; mode <= 4; ++mode) {
            token.setMode(mode);
            vm.expectRevert(abi.encodeWithSelector(GlauxPqDailyModule.CallFailed.selector, 0));
            ep.run(op, 0);
        }
        assertEq(token.balanceOf(PAYEE), 0);
    }

    function test_approvalCountsAcrossPeriodUntilRevoked() public {
        ep.run(_signedOp(_payload(1, _one(_approve(SPENDER, 50)), _limits())), 0);
        vm.warp(START + PERIOD);
        PackedUserOperation memory duplicate = _signedOp(_payload(2, _one(_approve(SPENDER, 1)), _limits()));
        vm.expectRevert(GlauxPqDailyModule.ApprovalOutstanding.selector);
        ep.run(duplicate, 0);
        ep.run(_transferOp(2, 100), 0);
        ep.run(_transferOp(3, 100), 0);
        ep.run(_signedOp(_payload(4, _one(_approve(SPENDER, 0)), _limits())), 0);
        PackedUserOperation memory over = _transferOp(5, 51);
        vm.expectRevert(GlauxPqDailyModule.PeriodLimitExceeded.selector);
        ep.run(over, 0);
        ep.run(_transferOp(5, 50), 0);
        vm.warp(START + PERIOD * 2);
        for (uint64 n = 6; n <= 8; ++n) {
            ep.run(_transferOp(n, 100), 0);
        }
        assertEq(token.balanceOf(PAYEE), 550);
    }

    function test_approvalReplacesExistingAllowanceOnlyAfterZero() public {
        core.reserveCall(address(token), 0, abi.encodeCall(DailyProdToken.approve, (SPENDER, 10)));
        PackedUserOperation memory op = _signedOp(_payload(1, _one(_approve(SPENDER, 2)), _limits()));
        vm.expectRevert(GlauxPqDailyModule.ApprovalOutstanding.selector);
        ep.run(op, 0);
        ep.run(_signedOp(_payload(1, _two(_approve(SPENDER, 0), _approve(SPENDER, 2)), _limits())), 0);
        assertEq(token.allowance(address(core), SPENDER), 2);
    }
}

contract GlauxPqDailyModuleConfigTest is DailyProdFixture {
    function test_signerSetRules() public {
        bytes memory invalid = _err(GlauxPqDailyModule.InvalidSignerSet.selector);
        bytes32[] memory keys = new bytes32[](1);
        keys[0] = KEY_A;
        _expectInstallRevert(keys, invalid);
        keys = new bytes32[](5);
        for (uint256 i; i < 5; ++i) {
            keys[i] = bytes32(i + 1);
        }
        _expectInstallRevert(keys, invalid);
        keys = _keys2();
        keys[0] = bytes32(0);
        _expectInstallRevert(keys, invalid);
        keys = _keys2();
        (keys[0], keys[1]) = (keys[1], keys[0]);
        _expectInstallRevert(keys, invalid);
        keys[0] = KEY_B;
        _expectInstallRevert(keys, invalid);

        vm.expectRevert(GlauxPqDailyModule.Unauthorized.selector);
        GlauxPqDailyModule(address(core)).setDailySigners(_keys2());

        vm.store(address(core), _generationSlot(EPOCH), bytes32(uint256(type(uint64).max)));
        _expectInstallRevert(_keys2(), _err(G.Overflow.selector));
    }

    function test_constructorRejectsInvalidPolicy() public {
        DailyConfig memory c = _config();
        c.verifier = STRANGER;
        _expectInvalid(c, _rules(), "verifier without code");
        c = _config();
        c.aggregator = STRANGER;
        _expectInvalid(c, _rules(), "aggregator without code");
        c = _config();
        c.threshold = 0;
        _expectInvalid(c, _rules(), "zero threshold");
        c.threshold = 5;
        _expectInvalid(c, _rules(), "threshold above the signer bound");
        c = _config();
        c.period = 0;
        _expectInvalid(c, _rules(), "zero period");
        c = _config();
        c.maxFeeWei = 0;
        _expectInvalid(c, _rules(), "zero fee cap");
        c = _config();
        c.maxPeriodFeeWei = MAX_FEE - 1;
        _expectInvalid(c, _rules(), "period fee cap below operation cap");
        _expectInvalid(_config(), new DailyRule[](0), "no rules");
        DailyRule[] memory many = new DailyRule[](17);
        for (uint256 i; i < 17; ++i) {
            many[i] = DailyRule(address(0), bytes4(0), address(uint160(0x1000 + i)), 1, 1);
        }
        _expectInvalid(_config(), many, "too many rules");

        DailyRule[] memory r = _rules();
        r[0].action = TRANSFER;
        _expectInvalid(_config(), r, "native rule with an action");
        r = _rules();
        r[1].action = bytes4(0x23b872dd);
        _expectInvalid(_config(), r, "unsupported token action");
        r = _rules();
        r[1].token = STRANGER;
        _expectInvalid(_config(), r, "token without code");
        r = _rules();
        r[2].counterparty = address(0);
        _expectInvalid(_config(), r, "zero counterparty");
        r = _rules();
        r[2].maxAmount = 0;
        _expectInvalid(_config(), r, "zero per-operation cap");
        r = _rules();
        r[2].maxAmount = 301;
        _expectInvalid(_config(), r, "per-operation cap above the period cap");
        r = _rules();
        r[2].periodCap = 301;
        _expectInvalid(_config(), r, "conflicting period caps for one token");
        r = _rules();
        (r[1], r[2]) = (r[2], r[1]);
        _expectInvalid(_config(), r, "unsorted");
        r = _rules();
        r[2] = r[1];
        _expectInvalid(_config(), r, "duplicate");
    }

    /// @dev Without an aggregator the module is direct-only: an aggregate envelope returns 1.
    function test_directOnlyModuleRefusesAggregateEnvelope() public {
        DailyConfig memory c = _config();
        c.aggregator = address(0);
        address bare = _deployModule(c, _rules());
        core.configure(bare, EPOCH, G.ANCHORED | G.MODE_PQ);
        _install(_keys2());
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 1)), _limits()));
        op.signature = hex"01";
        assertEq(ep.validate(op, 0), 1);
        assertEq(GlauxPqDailyModule(bare).AGGREGATOR(), address(0));
    }

    function _expectInstallRevert(bytes32[] memory keys, bytes memory reason) internal {
        vm.expectRevert(reason);
        core.reserveCall(address(core), 0, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (keys)));
    }

    function _expectInvalid(DailyConfig memory c, DailyRule[] memory r, string memory tag) internal {
        (address deployed, bytes memory err) = _create(_init(c, r));
        assertEq(deployed, address(0), tag);
        assertEq(err, _err(GlauxPqDailyModule.InvalidConfig.selector), tag);
    }
}

// ================================================================================================== policy vault

/// @dev Test double with a deterministic proof and no storage reads.
contract PolicyProdVerifier is IPqPolicyVerifier {
    function verifyPolicyOperation(bytes32 digest, bytes32 authority, bytes calldata proof)
        external
        pure
        returns (bytes4)
    {
        if (keccak256(proof) != keccak256(abi.encode(digest, authority))) return bytes4(0);
        return IPqPolicyVerifier.verifyPolicyOperation.selector;
    }
}

abstract contract PolicyProdFixture is Test {
    string internal constant FILE = "GlauxPqDailyModule.t.sol:";
    string internal constant MODULE = "GlauxPqPolicyModule.sol:GlauxPqPolicyModule";
    uint256 internal constant START = 1_700_000_000;
    uint256 internal constant DELAY = 2 days;
    uint256 internal constant EXPIRY = 1 days;
    uint48 internal constant UNTIL = uint48(START + 10 days);
    address internal constant PAYEE = address(0x1001);
    address internal constant SPENDER = address(0x2002);
    bytes32 internal constant AUTHORITY = keccak256("test authority");

    DailyProdCore internal core;
    DailyProdEntryPoint internal ep;
    DailyProdToken internal token;
    address internal verifier;
    GlauxPqPolicyModule internal implementation;
    GlauxPqPolicyModule internal policy;

    function setUp() public {
        vm.warp(START);
        core = DailyProdCore(payable(vm.deployCode(string.concat(FILE, "DailyProdCore"))));
        core.seed();
        token = DailyProdToken(vm.deployCode(string.concat(FILE, "DailyProdToken")));
        token.mint(address(core), 1_000);
        vm.deal(address(core), 10 ether);
        verifier = vm.deployCode(string.concat(FILE, "PolicyProdVerifier"));
        implementation = GlauxPqPolicyModule(vm.deployCode(MODULE, abi.encode(_config(), _rules())));
        core.configure(address(implementation), 1, G.ANCHORED | G.MODE_PQ);
        policy = GlauxPqPolicyModule(address(core));
        _reserve(abi.encodeCall(GlauxPqPolicyModule.setAuthority, (AUTHORITY)));
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode(string.concat(FILE, "DailyProdEntryPoint")));
        ep = DailyProdEntryPoint(payable(G.ENTRYPOINT));
    }

    function _config() internal view returns (PolicyConfig memory) {
        return PolicyConfig(verifier, 1 ether, 2 ether, DELAY, EXPIRY);
    }

    function _rules() internal view returns (PolicyRule[] memory r) {
        r = new PolicyRule[](6);
        r[0] = PolicyRule(address(0), address(0), 3 ether);
        r[1] = PolicyRule(address(0), PAYEE, 2 ether);
        r[2] = PolicyRule(address(0), SPENDER, 2 ether);
        r[3] = PolicyRule(address(token), address(0), 100);
        r[4] = PolicyRule(address(token), PAYEE, 80);
        r[5] = PolicyRule(address(token), SPENDER, 70);
    }

    function _reserve(bytes memory data) internal {
        core.reserveCall(address(core), 0, data);
    }

    function _op(uint256 nonce, bytes memory action) internal view returns (PackedUserOperation memory op) {
        op.sender = address(core);
        op.nonce = nonce;
        op.callData = abi.encodePacked(GlauxPqPolicyModule.executeUserOp.selector, action);
        bytes32 digest = policy.operationDigest(
            nonce, op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData, UNTIL
        );
        op.signature = abi.encodePacked(UNTIL, abi.encode(digest, AUTHORITY));
    }

    function _run(uint256 nonce, bytes memory action) internal {
        PackedUserOperation memory op = _op(nonce, action);
        assertNotEq(ep.runPolicy(op), 1);
    }

    function _expectFailure(uint256 nonce, bytes memory action, bytes4 reason) internal {
        PackedUserOperation memory op = _op(nonce, action);
        vm.expectRevert(reason);
        ep.runPolicy(op);
    }

    function _one(PolicyCall memory item) internal pure returns (PolicyCall[] memory calls) {
        calls = new PolicyCall[](1);
        calls[0] = item;
    }

    function _spend(PolicyCall memory item) internal pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.spend, (_one(item)));
    }

    function _pay(address to, uint256 amount) internal view returns (bytes memory) {
        return _spend(PolicyCall(address(token), 0, abi.encodeCall(DailyProdToken.transfer, (to, amount))));
    }

    function _approve(uint256 amount) internal view returns (bytes memory) {
        return _spend(PolicyCall(address(token), 0, abi.encodeCall(DailyProdToken.approve, (SPENDER, amount))));
    }
}

contract GlauxPqPolicyWindowsTest is PolicyProdFixture {
    function test_rollingWindowsExpireEachDebitSeparately() public {
        bytes4 cap = GlauxPqPolicyModule.WindowCapExceeded.selector;
        _run(1, _pay(PAYEE, 60));
        _run(2, _spend(PolicyCall(PAYEE, 2 ether, "")));
        vm.warp(START + 1 hours);
        _run(3, _pay(SPENDER, 40));
        _run(4, _spend(PolicyCall(SPENDER, 1 ether, "")));
        vm.warp(START + 86_399);
        _expectFailure(5, _pay(PAYEE, 1), cap);
        _expectFailure(5, _spend(PolicyCall(SPENDER, 1, "")), cap);
        vm.warp(START + 86_400);
        _expectFailure(5, _pay(PAYEE, 61), cap);
        _expectFailure(5, _spend(PolicyCall(SPENDER, 1 ether + 1, "")), cap);
        _run(5, _pay(PAYEE, 60));
        _run(6, _spend(PolicyCall(PAYEE, 2 ether, "")));
        vm.warp(START + 25 hours);
        _expectFailure(7, _pay(PAYEE, 21), cap);
        _run(7, _pay(PAYEE, 20));
        _expectFailure(8, _pay(SPENDER, type(uint256).max), cap);
        assertEq(token.balanceOf(PAYEE), 140);
        assertEq(PAYEE.balance, 4 ether);
    }

    function test_reservationAndRevocationChargeBothRings() public {
        bytes4 cap = GlauxPqPolicyModule.WindowCapExceeded.selector;
        _run(1, _pay(PAYEE, 10));
        _run(2, _approve(60));
        _expectFailure(3, _approve(1), GlauxPqPolicyModule.ApprovalOutstanding.selector);
        vm.warp(START + 2 days);
        _expectFailure(3, _pay(PAYEE, 41), cap);
        _expectFailure(3, _pay(SPENDER, 11), cap);
        _run(3, _approve(0));
        assertEq(token.allowance(address(core), SPENDER), 0);
        vm.warp(START + 3 days - 1);
        _expectFailure(4, _pay(PAYEE, 41), cap);
        _expectFailure(4, _approve(11), cap);
        vm.warp(START + 3 days);
        _run(4, _approve(70));
        _run(5, _pay(PAYEE, 30));
        assertEq(token.allowance(address(core), SPENDER), 70);
    }

    function test_revokeWhenRingIsFull() public {
        _run(1, _approve(1));
        for (uint256 i = 2; i <= 8; ++i) {
            _run(i, _pay(PAYEE, 1));
        }
        _expectFailure(9, _pay(PAYEE, 1), GlauxPqPolicyModule.WindowFull.selector);
        _run(9, _approve(0));
        _run(10, _approve(0));
        vm.warp(START + 1 days);
        _run(11, _pay(PAYEE, 80));
        assertEq(token.balanceOf(PAYEE), 87);
    }

    function test_policyTableAndAccountFrame() public {
        assertLe(address(implementation).code.length, 24_576);
        address table = policy.RULES();
        assertEq(table.code, abi.encodePacked(hex"00", abi.encode(_rules())));
        assertEq(abi.encode(policy.installedRules()), abi.encode(_rules()));
        bytes32 before = core.frame();
        uint256[8] memory slots = [
            G.STATE_SLOT,
            G.PQ_ROOT_SLOT,
            G.MODULE_SLOT,
            G.MODULE_HASH_SLOT,
            G.PQ_SCHEME_SLOT,
            G.PQ_SCHEME_HASH_SLOT,
            G.PUBLISHED_SLOT,
            G.INIT_POLICY_SLOT
        ];
        vm.record();
        _run(1, _approve(50));
        _run(2, _approve(0));
        _run(3, _spend(PolicyCall(PAYEE, 1, "")));
        (, bytes32[] memory writes) = vm.accesses(address(core));
        assertGt(writes.length, 0);
        for (uint256 w; w < writes.length; ++w) {
            for (uint256 i; i < slots.length; ++i) {
                assertNotEq(uint256(writes[w]), slots[i]);
            }
        }
        assertEq(core.frame(), before);
    }

    function test_invalidCallsAndRollback() public {
        _expectFailure(
            1,
            abi.encodeCall(IGlauxPqPolicyActions.spend, (new PolicyCall[](0))),
            GlauxPqPolicyModule.InvalidCalls.selector
        );
        _expectFailure(1, _pay(address(0x3003), 1), GlauxPqPolicyModule.NotAllowed.selector);
        _expectFailure(1, _pay(address(0), 1), GlauxPqPolicyModule.UnsupportedCall.selector);
        _expectFailure(1, _spend(PolicyCall(address(token), 1, hex"12")), GlauxPqPolicyModule.UnsupportedCall.selector);
        token.setMode(1);
        PackedUserOperation memory op = _op(1, _pay(PAYEE, 80));
        vm.expectRevert(abi.encodeWithSelector(GlauxPqPolicyModule.CallFailed.selector, 0));
        ep.runPolicy(op);
        token.setMode(0);
        _run(1, _pay(PAYEE, 80));
        assertEq(token.balanceOf(PAYEE), 80);
    }
}

contract GlauxPqPolicyQueueTest is PolicyProdFixture {
    function _propose(uint256 id) private {
        PolicyCall[] memory calls = _one(PolicyCall(PAYEE, 4 ether, ""));
        _run(id, abi.encodeCall(IGlauxPqPolicyActions.proposeLargeSpend, (calls)));
        (bytes32 commitment, uint256 eta) = policy.largeSpend(id);
        assertEq(commitment, keccak256(abi.encode(calls)));
        assertEq(eta, START + DELAY);
    }

    function _execute(uint256 id, uint256 amount) private pure returns (bytes memory) {
        return abi.encodeCall(IGlauxPqPolicyActions.executeLargeSpend, (id, _one(PolicyCall(PAYEE, amount, ""))));
    }

    function test_queueWindowAndExecution() public {
        _propose(1);
        uint256 eta = START + DELAY;
        bytes memory action = _execute(1, 4 ether);
        PackedUserOperation memory op = _op(2, action);
        uint256 expected = (eta << 208) | ((eta + EXPIRY) << 160);
        vm.record();
        assertEq(ep.validate(op, 0), expected);
        _noReads(address(token));
        _noReads(verifier);
        _noReads(implementation.RULES());
        uint48 until = uint48(eta + 1);
        bytes32 digest = policy.operationDigest(
            2, op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData, until
        );
        op.signature = abi.encodePacked(until, abi.encode(digest, AUTHORITY));
        assertEq(ep.validate(op, 0), (eta << 208) | (uint256(until) << 160));
        _expectFailure(2, action, GlauxPqPolicyModule.NotExecutable.selector);
        vm.warp(eta);
        _expectFailure(2, _execute(1, 3 ether), GlauxPqPolicyModule.UnknownSpend.selector);
        _run(2, action);
        assertEq(PAYEE.balance, 4 ether);
        _expectFailure(3, action, GlauxPqPolicyModule.UnknownSpend.selector);
    }

    function _noReads(address target) private view {
        (bytes32[] memory reads,) = vm.accesses(target);
        assertEq(reads.length, 0);
    }

    function test_queueExpiryAndCancellation() public {
        _propose(1);
        _propose(2);
        vm.warp(START + DELAY + EXPIRY);
        _run(3, _execute(1, 4 ether));
        vm.warp(START + DELAY + EXPIRY + 1);
        _expectFailure(4, _execute(2, 4 ether), GlauxPqPolicyModule.NotExecutable.selector);
        bytes memory cancel = abi.encodeCall(IGlauxPqPolicyActions.cancelLargeSpend, (2));
        _run(4, cancel);
        _expectFailure(5, cancel, GlauxPqPolicyModule.UnknownSpend.selector);
        vm.warp(type(uint48).max);
        bytes memory proposal =
            abi.encodeCall(IGlauxPqPolicyActions.proposeLargeSpend, (_one(PolicyCall(PAYEE, 1, ""))));
        _expectFailure(5, proposal, G.Overflow.selector);
    }

    function test_freezeAndReserveActions() public {
        _propose(1);
        _run(2, abi.encodeCall(IGlauxPqPolicyActions.emergencyFreeze, ()));
        _expectFailure(3, _pay(PAYEE, 1), GlauxPqPolicyModule.Frozen.selector);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.cancelLargeSpend, (1)));
        _reserve(abi.encodeCall(GlauxPqPolicyModule.unfreeze, ()));
        _run(3, _pay(PAYEE, 1));
        _reserve(abi.encodeCall(GlauxPqPolicyModule.emergencyFreeze, ()));
        (,,, bool frozen) = policy.policyState();
        assertTrue(frozen);
        core.reserveCall(PAYEE, 1, "");
        assertEq(PAYEE.balance, 1);
    }

    function test_queueAndAuthorityLifetimes() public {
        _propose(1);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.setAuthority, (AUTHORITY)));
        _expectFailure(2, _execute(1, 4 ether), GlauxPqPolicyModule.UnknownSpend.selector);
        _propose(2);
        core.configure(address(implementation), 2, G.ANCHORED | G.MODE_PQ);
        (uint32 epoch, uint64 generation, bytes32 authority,) = policy.policyState();
        assertEq(epoch, 2);
        assertEq(generation, 0);
        assertEq(authority, bytes32(0));
        (bytes32 commitment, uint256 eta) = policy.largeSpend(2);
        assertEq(commitment, bytes32(0));
        assertEq(eta, 0);
        _expectFailure(3, _pay(PAYEE, 1), GlauxPqPolicyModule.NotConfigured.selector);
    }
}

contract GlauxPqPolicyValidationTest is PolicyProdFixture {
    function test_policyDigestFeeAndPrefund() public {
        PackedUserOperation memory op = _op(7, _pay(PAYEE, 10));
        PolicyOperation memory o = PolicyOperation(
            address(core),
            block.chainid,
            1,
            1,
            7,
            keccak256(op.callData),
            keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees)),
            keccak256(op.paymasterAndData),
            UNTIL
        );
        assertEq(
            policy.hashPolicyOperation(o),
            policy.operationDigest(
                7, op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData, UNTIL
            )
        );
        op.accountGasLimits = bytes32((uint256(300_000) << 128) | 200_000);
        op.preVerificationGas = 500_000;
        op.gasFees = bytes32(uint256(1 ether / 1_000_000));
        bytes32 digest = policy.operationDigest(
            7, op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData, UNTIL
        );
        op.signature = abi.encodePacked(UNTIL, abi.encode(digest, AUTHORITY));
        uint256 before = G.ENTRYPOINT.balance;
        assertEq(ep.validate(op, 1), uint256(UNTIL) << 160);
        assertEq(G.ENTRYPOINT.balance, before + 1);
        op.preVerificationGas = type(uint256).max;
        vm.expectRevert(GlauxPqPolicyModule.FeeCapExceeded.selector);
        ep.validate(op, 0);
        op.accountGasLimits = bytes32(type(uint256).max);
        op.preVerificationGas = 0;
        vm.expectRevert(GlauxPqPolicyModule.FeeCapExceeded.selector);
        ep.validate(op, 0);
    }

    function test_validationResults() public {
        PackedUserOperation memory op = _op(1, _pay(PAYEE, 1));
        bytes memory valid = op.signature;
        op.signature = "";
        assertEq(ep.validate(op, 0), 1);
        op.signature = abi.encodePacked(uint48(0));
        assertEq(ep.validate(op, 0), 1);
        op.signature = abi.encodePacked(UNTIL);
        assertEq(ep.validate(op, 0), 1);
        op.signature = valid;
        op.paymasterAndData = hex"01";
        vm.expectRevert(GlauxPqPolicyModule.InvalidOperation.selector);
        ep.validate(op, 0);
        op.paymasterAndData = "";
        _expectFailure(1, hex"ffffffff", GlauxPqPolicyModule.UnsupportedAction.selector);
        vm.etch(verifier, hex"00");
        assertEq(ep.validate(op, 0), 1);
    }

    function test_policyRouteAndGenerationBounds() public {
        PackedUserOperation memory op = _op(1, _pay(PAYEE, 1));
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        policy.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        policy.executeUserOp(op, bytes32(0));
        vm.expectRevert(GlauxPqPolicyModule.Unauthorized.selector);
        policy.unfreeze();
        vm.expectRevert(G.NoModule.selector);
        implementation.policyState();
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(GlauxPqPolicyModule.InvalidTicket.selector);
        policy.executeUserOp(op, bytes32(0));
        vm.expectRevert(GlauxPqPolicyModule.InvalidAuthority.selector);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.setAuthority, (bytes32(0))));
        bytes32 slot = keccak256(abi.encode(keccak256("glaux.pqPolicy.authorityGeneration"), uint32(1)));
        vm.store(address(core), slot, bytes32(uint256(type(uint64).max)));
        vm.expectRevert(G.Overflow.selector);
        _reserve(abi.encodeCall(GlauxPqPolicyModule.setAuthority, (AUTHORITY)));
    }

    function test_policyConstructorBounds() public {
        PolicyConfig memory config = _config();
        config.expiry = 31 days;
        _invalid(config, _rules());
        PolicyRule[] memory rules = _rules();
        rules[5].dailyCap = uint256(1) << 192;
        _invalid(_config(), rules);
        rules = _rules();
        rules[5] = rules[4];
        _invalid(_config(), rules);
        _invalid(_config(), new PolicyRule[](0));
    }

    function _invalid(PolicyConfig memory config, PolicyRule[] memory rules) private {
        bytes memory init = bytes.concat(vm.getCode(MODULE), abi.encode(config, rules));
        address deployed;
        bytes4 reason;
        assembly ("memory-safe") {
            deployed := create(0, add(init, 32), mload(init))
            if eq(returndatasize(), 4) {
                returndatacopy(0, 0, 4)
                reason := mload(0)
            }
        }
        assertEq(deployed, address(0));
        assertEq(reason, GlauxPqPolicyModule.InvalidConfig.selector);
    }
}

// ================================================================================================== account

/// @notice The daily module behind a real frozen clone in PQ mode and the real EntryPoint v0.7 runtime. The reserve
/// installs the signer set through a real SEL_PQ_SPEND that calls the account itself. Each SLH-DSA verdict of the
/// reserve is a declared test double for one exact (key, digest) input.
contract GlauxPqDailyModuleAccountTest is UpgradedKit {
    bytes4 private constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
    bytes32 private constant PQ_SPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    uint32 private constant RESERVE_EPOCH = 1;
    address private constant DAILY_PAYEE = address(0x1001);
    uint32 private constant DAILY_SCHEME = 1;
    uint256 private constant DAILY_QUORUM = 2;
    bytes32 private constant DAILY_OPENING = keccak256("glaux.test.pqDaily.opening");
    string private constant DAILY_FILE = "GlauxPqDailyModule.t.sol:";

    DailyProdToken private dailyToken;
    DailyProdVerifier private dailyVerifier;
    DailyProdAggregator private dailyAggregator;
    GlauxPqDailyModule private dailyModule;

    function setUp() public override {
        super.setUp();
        dailyToken = DailyProdToken(vm.deployCode(string.concat(DAILY_FILE, "DailyProdToken")));
        dailyVerifier = DailyProdVerifier(vm.deployCode(string.concat(DAILY_FILE, "DailyProdVerifier")));
        dailyAggregator = DailyProdAggregator(vm.deployCode(string.concat(DAILY_FILE, "DailyProdAggregator")));
        DailyRule[] memory rules = new DailyRule[](1);
        rules[0] = DailyRule(address(dailyToken), bytes4(0xa9059cbb), DAILY_PAYEE, 100, 1_000);
        DailyConfig memory config = DailyConfig(
            address(dailyVerifier), address(dailyAggregator), DAILY_SCHEME, DAILY_QUORUM, 1 days, 1 ether, 2 ether
        );
        dailyModule =
            GlauxPqDailyModule(vm.deployCode("GlauxPqDailyModule.sol:GlauxPqDailyModule", abi.encode(config, rules)));
    }

    function test_reserveInstallsSignersAndDirectPathRunsThroughFrozenAccount() public {
        (address account, EPqOpening memory reserve) = _freshDailyAccount();
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(account, 0, 300_000, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (_dailyKeys())));
        _reserveSpend(account, reserve, 0, 2, cs);
        bytes32 space = keccak256(abi.encode(keccak256("glaux.module.activation.space.v1"), uint32(1), DAILY_OPENING));
        bytes32 rootSlot = keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), space));
        assertEq(vm.load(account, rootSlot), keccak256(abi.encode(_dailyKeys())), "reserve-installed root");

        bytes32 frame = _coreFrame(account);
        AAUserOp memory op = _dailyOperation(account, 10);
        op.signature = _directWitness(op);
        _handle(op);
        assertEq(dailyToken.balanceOf(DAILY_PAYEE), 10);
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(account, 0), 1);
        assertEq(_coreFrame(account), frame, "core frame after a daily operation");
    }

    function test_aggregatedBatchAcrossTwoAccountsAndFailClosed() public {
        AAUserOp[] memory ops = new AAUserOp[](2);
        for (uint256 i; i < 2; ++i) {
            (address account,) = _freshDailyAccount();
            _fixtureSigners(account);
            ops[i] = _dailyOperation(account, i + 1);
            ops[i].signature = hex"01";
        }
        bytes memory proof = dailyAggregator.aggregateSignatures(ops);
        IEntryPoint.UserOpsPerAggregator[] memory groups = new IEntryPoint.UserOpsPerAggregator[](1);
        groups[0] = IEntryPoint.UserOpsPerAggregator(ops, dailyAggregator, proof);
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleAggregatedOps(groups, payable(COINBASE));
        assertEq(dailyToken.balanceOf(DAILY_PAYEE), 3);

        (address fresh,) = _freshDailyAccount();
        _fixtureSigners(fresh);
        AAUserOp memory op = _dailyOperation(fresh, 1);
        op.signature = hex"01";
        vm.etch(address(dailyAggregator), hex"");
        vm.prank(ENTRYPOINT);
        assertEq(IGlauxAccount(fresh).validateUserOp(op, bytes32(0), 0), 1, "removed aggregator");
    }

    function test_entryPointEnforcesPaidDailyPeriod() public {
        (address account,) = _freshDailyAccount();
        _fixtureSigners(account);
        vm.deal(account, 1 ether);
        uint256 until = block.timestamp + 1 days;
        uint256 start = until / 1 days * 1 days;
        AAUserOp memory op = _dailyOperation(account, 5);
        op.gasFees = bytes32(uint256(1 gwei));
        op.signature = _directWitness(op);
        bytes memory timeError = abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due");

        vm.warp(start - 1);
        (bool ok, bytes memory reason) = flowHandleOps(op);
        assertFalse(ok);
        assertEq(reason, timeError);
        vm.warp(start);
        _handle(op);
        assertEq(dailyToken.balanceOf(DAILY_PAYEE), 5);

        op.nonce = 1;
        op.callData = _dailyOperation(account, 5).callData;
        op.signature = _directWitness(op);
        vm.warp(start + 1 days + 1);
        (ok, reason) = flowHandleOps(op);
        assertFalse(ok);
        assertEq(reason, timeError);
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(account, 0), 1);
    }

    function test_sponsoredSpendThroughEntryPoint() public {
        (address account,) = _freshDailyAccount();
        _fixtureSigners(account);
        IEntryPoint entry = IEntryPoint(ENTRYPOINT);
        TestPqPaymaster sponsor = new TestPqPaymaster();
        entry.depositTo{value: 1 ether}(address(sponsor));
        uint256 accountBalance = account.balance;
        uint256 accountDeposit = entry.balanceOf(account);
        AAUserOp memory op = _dailyOperation(account, 5);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(50_000), uint128(0), hex"01");
        op.signature = _directWitness(op);
        _handle(op);
        assertEq(dailyToken.balanceOf(DAILY_PAYEE), 5);
        assertEq(account.balance, accountBalance);
        assertEq(entry.balanceOf(account), accountDeposit);
        assertLt(entry.balanceOf(address(sponsor)), 1 ether);
    }

    // ------------------------------------------------------------------------------------------ accounts

    function _freshDailyAccount() private returns (address account, EPqOpening memory reserve) {
        account = migratedAccount();
        reserve.pqEpoch = RESERVE_EPOCH;
        for (uint8 i; i < 3; ++i) {
            reserve.keyIds[i] = keccak256(abi.encodePacked(_reserveKey(i)));
        }
        vm.store(account, bytes32(PQ_ROOT_SLOT), _root(reserve));
        installModule(account, address(dailyModule), 1);
        vm.store(
            account,
            bytes32(G.INIT_POLICY_SLOT),
            keccak256(abi.encode("glaux.module.activation.v1", block.chainid, account, DAILY_OPENING))
        );
        GlauxPqDailyModule(account).activate(DAILY_OPENING);
        dailyToken.mint(account, 1_000);
    }

    function _dailyKeys() private pure returns (bytes32[] memory keys) {
        keys = new bytes32[](2);
        keys[0] = bytes32(uint256(0xA1));
        keys[1] = bytes32(uint256(0xB2));
    }

    /// @dev Fixture shortcut for the batch case: the signer root and generation one, written directly.
    function _fixtureSigners(address account) private {
        bytes32 space = keccak256(abi.encode(keccak256("glaux.module.activation.space.v1"), uint32(1), DAILY_OPENING));
        vm.store(
            account,
            keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), space)),
            keccak256(abi.encode(_dailyKeys()))
        );
        vm.store(
            account, keccak256(abi.encode(keccak256("glaux.pqDaily.authorityGeneration"), space)), bytes32(uint256(1))
        );
    }

    function _dailyOperation(address account, uint256 amount) private view returns (AAUserOp memory op) {
        DailyPayload memory p;
        p.nonce = uint64(IEntryPoint(ENTRYPOINT).getNonce(account, 0));
        p.validUntil = uint40(block.timestamp + 1 days);
        p.maxFeeWei = 1 ether;
        p.calls = new DailyCall[](1);
        p.calls[0] = DailyCall(address(dailyToken), 0, abi.encodeCall(DailyProdToken.transfer, (DAILY_PAYEE, amount)));
        p.limits = new DailyAssetLimit[](1);
        p.limits[0] = DailyAssetLimit(address(dailyToken), bytes4(0xa9059cbb), DAILY_PAYEE, 100);
        op.sender = account;
        op.nonce = p.nonce;
        op.callData = abi.encodeCall(GlauxPqDailyModule.executeDaily, (p));
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 1_000_000);
    }

    function _directWitness(AAUserOp memory op) private view returns (bytes memory) {
        (bytes32 digest,) = GlauxPqDailyModule(op.sender)
            .dailyAuthorization(
                op.callData, op.accountGasLimits, op.preVerificationGas, op.gasFees, op.paymasterAndData
            );
        bytes32[] memory keys = _dailyKeys();
        return abi.encodePacked(
            bytes1(0x00), abi.encode(keys, dailyVerifier.proofFor(DAILY_SCHEME, digest, keys, DAILY_QUORUM))
        );
    }

    function _handle(AAUserOp memory op) private {
        AAUserOp[] memory ops = new AAUserOp[](1);
        ops[0] = op;
        vm.prank(ORIGIN, ORIGIN);
        IEntryPoint(ENTRYPOINT).handleOps(ops, payable(COINBASE));
    }

    function _coreFrame(address account) private view returns (bytes32) {
        Photo memory p = photo(account);
        return keccak256(abi.encode(p.slots, p.pqScheme, p.pqSchemeHash, p.published, p.initPolicy));
    }

    // ------------------------------------------------------------------------------------------ reserve

    function _reserveSpend(address account, EPqOpening memory reserve, uint8 i0, uint8 i1, ECall[] memory cs) private {
        uint64 nonce = _nativeNonce(account);
        uint40 validUntil = uint40(block.timestamp + 1 days);
        bytes32 digest = _pqSpendDigest(account, _root(reserve), nonce, validUntil, GlauxRef.callsHash(cs));
        bytes memory wire =
            GlauxEncoder.opPqSpend(validUntil, reserve, _reserveSig(i0, digest), _reserveSig(i1, digest), cs);
        callOkValue(account, 0, wire);
        assertEq(_nativeNonce(account), nonce + 1, "reserve spend nonce");
    }

    function _pqSpendDigest(address account, bytes32 root, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        private
        view
        returns (bytes32)
    {
        return wrapFor(
            account, keccak256(abi.encode(PQ_SPEND_TYPEHASH, root, block.chainid, nonce, validUntil, callsHash))
        );
    }

    function _reserveSig(uint8 index, bytes32 digest) private returns (EPqSig memory sig) {
        sig = EPqSig(index, _reserveKey(index), new bytes(GlauxEncoder.SLH_SIG_BYTES));
        bytes memory input =
            abi.encodeWithSelector(VERIFY_PURE, abi.encodePacked(sig.pk), bytes(""), abi.encodePacked(digest), sig.sig);
        vm.mockCall(SLH_VERIFIER_ADDR, input, abi.encode(uint256(1)));
        vm.expectCall(SLH_VERIFIER_ADDR, input, 1);
    }

    function _reserveKey(uint8 index) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.pqDaily.reserve", index));
    }

    function _root(EPqOpening memory reserve) private pure returns (bytes32) {
        return GlauxRef.pqRoot(reserve.pqEpoch, reserve.keyIds);
    }

    function _nativeNonce(address account) private view returns (uint64) {
        return uint64(stateOf(account) & (2 ** 40 - 1));
    }
}
