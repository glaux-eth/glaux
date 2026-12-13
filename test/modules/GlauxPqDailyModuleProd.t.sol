// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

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
import {Photo, UpgradedKit} from "../account/UpgradedKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";

// ================================================================================================== doubles

/// @dev Minimal ERC-20. `fail` makes `transfer` return false.
contract DailyProdToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    bool public fail;

    function setFail(bool value) external {
        fail = value;
    }

    function mint(address owner, uint256 amount) external {
        balanceOf[owner] += amount;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        if (fail) return false;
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
            (bytes32 digest, bytes32 root) = GlauxPqDailyModule(ops[i].sender).dailyAuthorization(ops[i].callData);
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
    string internal constant FILE = "GlauxPqDailyModuleProd.t.sol:";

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
        return DailyConfig(address(verifier), aggregator, SCHEME, QUORUM, PERIOD, MAX_FEE);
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
        return uint40(block.timestamp + 1 days);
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
        (bytes32 digest,) = GlauxPqDailyModule(address(core)).dailyAuthorization(op.callData);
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
    /// @dev The domain, the type hash and a fixed digest equal the golden values of the wallet SDK.
    function test_walletSdkParity() public {
        assertEq(
            module.DAILY_DOMAIN_SEPARATOR(), bytes32(0x785d50a4a4dc46ff68446ab3c742f0a9b4009bfe66f4bfb2f5b20bb5546227ca)
        );
        assertEq(
            module.DAILY_AUTHORIZATION_TYPEHASH(),
            bytes32(0x781748e0c92aa4514c11ce981e485281db3a322d495f5dd98734013bd98d05ab)
        );
        // 0x11...11: every byte 0x11, and its multiples 0x22...22, 0x33...33, 0x44...44.
        uint256 ones = type(uint256).max / 15;
        DailyAuthorization memory a;
        a.account = 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed;
        a.chainId = 8453;
        a.policyHash = bytes32(ones);
        a.moduleEpoch = 3;
        a.schemeId = 1;
        a.signerSetRoot = bytes32(ones * 2);
        a.nonce = 7;
        a.validUntil = 1_800_000_000;
        a.callsHash = bytes32(ones * 3);
        a.assetLimitsHash = bytes32(ones * 4);
        a.maxFeeWei = 1_500_000_000_000_000;
        assertEq(
            module.hashDailyAuthorization(a),
            bytes32(0x8eb6d9fd2f06e408b2f9e8701d668647145ed347be7767442272ac998eae5052)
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

    function test_directPathExecutesWithinPolicy() public {
        DailyCall[] memory calls = new DailyCall[](3);
        calls[0] = _native(PAYEE, 1 ether);
        calls[1] = _approve(SPENDER, 50);
        calls[2] = _transfer(PAYEE, 100);
        PackedUserOperation memory op = _signedOp(_payload(1, calls, _limits()));
        bytes32 frame = core.frame();

        assertEq(ep.run(op, 0), uint256(_validUntil()) << 160, "direct verdict with the signed expiry");
        assertEq(PAYEE.balance, 1 ether);
        assertEq(token.balanceOf(PAYEE), 100);
        assertEq(token.allowance(address(core), SPENDER), 50);
        assertEq(core.frame(), frame, "core frame");
    }

    function test_aggregatedPathReturnsPinnedAggregator() public {
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 5)), _limits()));
        op.signature = hex"01";
        assertEq(ep.run(op, 0), uint256(uint160(aggregator)) | (uint256(_validUntil()) << 160));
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
        assertEq(ep.run(op, 0), uint256(_validUntil()) << 160, "direct path without aggregator");
        vm.etch(aggregator, code);
    }

    function test_directSignatureFailuresReturnOne() public {
        PackedUserOperation memory op = _op(_payload(1, _one(_transfer(PAYEE, 5)), _limits()));
        bytes32[] memory keys = _keys2();
        (bytes32 digest,) = GlauxPqDailyModule(address(core)).dailyAuthorization(op.callData);
        bytes memory proof = verifier.proofFor(SCHEME, digest, keys, QUORUM);
        uint256 accepted = uint256(_validUntil()) << 160;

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
        assertEq(GlauxPqDailyModule(address(core)).validateUserOp(op, bytes32(0), 0), uint256(_validUntil()) << 160);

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
        assertEq(ep.validate(op, 0), uint256(_validUntil()) << 160, "re-signed under the new epoch");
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
                assertTrue(uint256(spent) != coreSlots[i] && uint256(spent) + 1 != coreSlots[i]);
                assertTrue(uint256(native) != coreSlots[i] && uint256(native) + 1 != coreSlots[i]);
            }
        }

        PackedUserOperation memory op = _signedOp(_payload(1, _two(_native(PAYEE, 1), _transfer(PAYEE, 1)), _limits()));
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
        uint256 accepted = uint256(_validUntil()) << 160;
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
        assertEq(ep.validate(op, 0), accepted, "same total");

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
        _expectValidateRevert(_op(_payload(1, _one(c), limits)), unsupported);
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
        token.setFail(true);
        PackedUserOperation memory op = _transferOp(1, 5);
        vm.expectRevert(abi.encodeWithSelector(GlauxPqDailyModule.CallFailed.selector, 0));
        ep.run(op, 0);
    }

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
        assertEq(err, _err(GlauxPqDailyModule.InvalidPolicy.selector), tag);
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
    string private constant DAILY_FILE = "GlauxPqDailyModuleProd.t.sol:";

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
        DailyConfig memory config =
            DailyConfig(address(dailyVerifier), address(dailyAggregator), DAILY_SCHEME, DAILY_QUORUM, 1 days, 1 ether);
        dailyModule =
            GlauxPqDailyModule(vm.deployCode("GlauxPqDailyModule.sol:GlauxPqDailyModule", abi.encode(config, rules)));
    }

    function test_reserveInstallsSignersAndDirectPathRunsThroughFrozenAccount() public {
        (address account, EPqOpening memory reserve) = _freshDailyAccount();
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(account, 0, 300_000, abi.encodeCall(GlauxPqDailyModule.setDailySigners, (_dailyKeys())));
        _reserveSpend(account, reserve, 0, 2, cs);
        bytes32 rootSlot = keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), uint32(1)));
        assertEq(vm.load(account, rootSlot), keccak256(abi.encode(_dailyKeys())), "reserve-installed root");

        bytes32 frame = _coreFrame(account);
        AAUserOp memory op = _dailyOperation(account, 10);
        op.signature = _directWitness(account, op.callData);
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

    // ------------------------------------------------------------------------------------------ accounts

    function _freshDailyAccount() private returns (address account, EPqOpening memory reserve) {
        account = migratedAccount();
        reserve.pqEpoch = RESERVE_EPOCH;
        for (uint8 i; i < 3; ++i) {
            reserve.keyIds[i] = keccak256(abi.encodePacked(_reserveKey(i)));
        }
        vm.store(account, bytes32(PQ_ROOT_SLOT), _root(reserve));
        installModule(account, address(dailyModule), 1);
        dailyToken.mint(account, 1_000);
    }

    function _dailyKeys() private pure returns (bytes32[] memory keys) {
        keys = new bytes32[](2);
        keys[0] = bytes32(uint256(0xA1));
        keys[1] = bytes32(uint256(0xB2));
    }

    /// @dev Fixture shortcut for the batch case: the signer root and generation one, written directly.
    function _fixtureSigners(address account) private {
        vm.store(
            account,
            keccak256(abi.encode(keccak256("glaux.pqDaily.signerSetRoot"), uint32(1))),
            keccak256(abi.encode(_dailyKeys()))
        );
        vm.store(
            account,
            keccak256(abi.encode(keccak256("glaux.pqDaily.authorityGeneration"), uint32(1))),
            bytes32(uint256(1))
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

    function _directWitness(address account, bytes memory callData) private view returns (bytes memory) {
        (bytes32 digest,) = GlauxPqDailyModule(account).dailyAuthorization(callData);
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
