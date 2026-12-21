// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation as EntryOp} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Test} from "forge-std/Test.sol";
import {GlauxAccount} from "../../src/GlauxAccount.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {
    ClassicalCall,
    ClassicalKey,
    ClassicalPolicyConfig,
    ClassicalPolicyOperation,
    GlauxClassicalPolicyModule as Policy,
    IGlauxClassicalPolicyActions as Actions
} from "../../src/modules/GlauxClassicalPolicyModule.sol";
import {BBirth, BirthKit} from "../base/BirthKit.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {MigraKit, MigraWorld} from "../migra/MigraKit.sol";

contract ClassicalPolicyToken {
    enum Reply {
        True,
        Empty,
        False,
        Short,
        Revert,
        NonBoolean,
        Oversized
    }

    Reply private reply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function setReply(Reply next) external {
        reply = next;
    }

    function mint(address account, uint256 amount) external {
        balanceOf[account] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return _answer();
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return _answer();
    }

    function transferFrom(address from, address to, uint256 amount) external {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }

    function _answer() private view returns (bool) {
        Reply mode = reply;
        if (mode == Reply.Revert) revert();
        if (mode == Reply.True) return true;
        if (mode == Reply.False) return false;
        assembly ("memory-safe") {
            switch mode
            case 1 { return(0, 0) }
            case 3 {
                mstore8(0, 1)
                return(0, 1)
            }
            case 5 {
                mstore(0, 2)
                return(0, 32)
            }
            default {
                mstore(0, 1)
                mstore(32, 0)
                return(0, 64)
            }
        }
    }
}

contract ClassicalPolicyPaymaster {
    function validatePaymasterUserOp(EntryOp calldata, bytes32, uint256) external pure returns (bytes memory, uint256) {
        return ("", 0);
    }
}

/// @dev Keeps validation and execution in one transaction on both Foundry profiles.
contract ClassicalPolicyEntryProbe {
    function run(
        address account,
        PackedUserOperation calldata op,
        PackedUserOperation calldata firstTry,
        PackedUserOperation calldata secondTry
    ) external returns (uint256 result, bool first, bytes memory firstData, bool second, bytes memory secondData) {
        result = Policy(account).validateUserOp(op, bytes32(0), 0);
        (first, firstData) = _execute(account, firstTry);
        (second, secondData) = _execute(account, secondTry);
    }

    function executeAfter(address account, PackedUserOperation calldata op, bytes calldata interlude)
        external
        returns (bool, bytes memory)
    {
        require(Policy(account).validateUserOp(op, bytes32(0), 0) != 1, "validation failed");
        (bool applied,) = account.call(interlude);
        require(applied, "intervening call failed");
        return _execute(account, op);
    }

    function _execute(address account, PackedUserOperation calldata op) private returns (bool, bytes memory) {
        return account.call(abi.encodeCall(Policy.executeUserOp, (op, bytes32(0))));
    }

    receive() external payable {}
}

abstract contract ClassicalPolicyParameters is Test {
    uint256 internal constant START = 1_700_000_000;
    uint256 internal constant DAY = 1 days;
    uint256 internal constant DELAY = 2 hours;
    uint256 internal constant EXPIRY = 3 hours;
    uint256 internal constant PRICE = 1 gwei;
    uint256 internal constant GAS_VALIDATE = 800_000;
    uint256 internal constant GAS_EXECUTE = 500_000;
    uint256 internal constant GAS_PRE = 50_000;
    uint256 internal constant FEE = (GAS_VALIDATE + GAS_EXECUTE + GAS_PRE) * PRICE;
    uint256 internal constant OPERATING = 101;
    uint256 internal constant GUARDIAN = 102;
    address internal constant PAYEE = address(0x1101);
    address internal constant SPENDER = address(0x1102);
    bytes4 internal constant TRANSFER = ClassicalPolicyToken.transfer.selector;
    bytes4 internal constant APPROVE = ClassicalPolicyToken.approve.selector;
    string internal constant POLICY_ARTIFACT = "GlauxClassicalPolicyModule.sol:GlauxClassicalPolicyModule";

    function _secpKey(uint256 secret) internal pure returns (ClassicalKey memory) {
        return ClassicalKey(G.KIND_SECP256K1_RAW, bytes32(uint256(uint160(vm.addr(secret)))), bytes32(0));
    }
}

abstract contract ClassicalPolicyCore is ClassicalPolicyParameters, BirthKit {
    function setUp() public virtual override {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRYPOINT);
        deployCodeTo(P256_SOFT_ARTIFACT, P256_SOFT_ADDR);
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        // Coverage compiles the module without optimization. Load the frozen core from the preceding profile
        // build in that case, since its constructors pin optimized runtime hashes.
        bool pinnedArtifacts = SLH_VERIFIER_ADDR.codehash != G.SLH_VERIFIER_HASH;
        if (pinnedArtifacts) {
            deployCodeTo(_coreArtifact("GlauxSlhVerifier", true), SLH_VERIFIER_ADDR);
        }
        deployCodeTo(
            _coreArtifact("GlauxChecks", pinnedArtifacts), abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR
        );
        deployCodeTo(_coreArtifact("GlauxCold", pinnedArtifacts), abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        deployCodeTo(
            _coreArtifact("GlauxAccount", pinnedArtifacts),
            abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR),
            IMPL_ADDR
        );
        impl = IGlauxAccount(IMPL_ADDR);
        vm.deal(address(this), 10 ether);
    }

    function _coreArtifact(string memory name, bool pinnedArtifact) private pure returns (string memory) {
        if (pinnedArtifact) return string.concat("out/", name, ".sol/", name, ".json");
        return string.concat(name, ".sol:", name);
    }

    function _deployPolicy(uint256 periodFee) internal returns (Policy) {
        return Policy(deployCode(POLICY_ARTIFACT, abi.encode(_config(periodFee))));
    }

    function _config(uint256 periodFee) internal pure returns (ClassicalPolicyConfig memory) {
        return ClassicalPolicyConfig(P256_SOFT_ADDR, FEE, periodFee, DELAY, EXPIRY);
    }

    function _setModule(BBirth memory root, address module) internal returns (bytes32 nextSalt) {
        bytes memory data;
        (data, nextSalt) = _moduleChange(root, module);
        callOkValue(root.acct, 0, data);
    }

    function _moduleChange(BBirth memory root, address module)
        internal
        view
        returns (bytes memory data, bytes32 nextSalt)
    {
        uint16 next = uint16(GlauxState.updateNonceOf(stateOf(root.acct))) + 1;
        nextSalt = keccak256(abi.encode("policy salt", next));
        bytes memory triple = abi.encodePacked(module, module.codehash, bytes32(0));
        bytes memory votes = _moduleVotes(root, module, next, nextSalt, keccak256(triple));
        bytes memory fields = abi.encodePacked(G.OP_SET_MODULE, uint8(0), rootOf(root.h), root.h.salt, nextSalt);
        data = bytes.concat(G.SEL_CONFIG, curveOpeningOf(root, 0, 1), votes, fields, triple);
    }

    function _moduleVotes(BBirth memory root, address module, uint16 next, bytes32 salt, bytes32 subject)
        private
        view
        returns (bytes memory votes)
    {
        for (uint8 i; i < 2; ++i) {
            bytes32 message = keyVote(root, i, configVote(root.acct, next, G.OP_SET_MODULE, 0, subject, salt));
            if (root.keys[i].kind == G.KIND_SECP256K1_EIP712) {
                message = keccak256(
                    abi.encode(
                        G.MODULE_CONFIG_VOTE_TYPEHASH,
                        next,
                        module,
                        module.codehash,
                        bytes32(0),
                        salt,
                        i,
                        root.h.slotHashes[i]
                    )
                );
            }
            votes = bytes.concat(votes, signCurve(root.keys[i], root.acct, message));
        }
    }

    function _coreSpend(BBirth memory root, bytes memory action) internal {
        callOkValue(root.acct, 0, _coreSpendData(root, action));
    }

    function _coreSpendData(BBirth memory root, bytes memory action) internal view returns (bytes memory) {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(root.acct, 0, 1_000_000, action);
        uint64 nonce = uint64(GlauxState.nonceOf(stateOf(root.acct)));
        uint40 deadline = type(uint40).max;
        bytes memory signatures = sigPrefix(
            root, 0, 1, deadline, spendVote(root.acct, block.chainid, nonce, deadline, GlauxRef.callsHash(calls))
        );
        return bytes.concat(G.SEL_SPEND, signatures, GlauxEncoder.calls(calls));
    }
}

/// @dev The birth kit lives in a test-only helper so it is shared by the test contracts under the Osaka size limits.
contract ClassicalPolicyWorld is ClassicalPolicyCore {
    bytes private birth;

    function start() external returns (Policy policy, Policy module) {
        setUp();
        BBirth memory born = makeBirth(3, [uint8(3), 3, 3, 0], 801);
        policy = Policy(bornAccount(born));
        module = _deployPolicy(16 * FEE);
        born.h.salt = _setModule(born, address(module));
        birth = abi.encode(born);
    }

    function coreSpend(bytes calldata action) external {
        _coreSpend(abi.decode(birth, (BBirth)), action);
    }

    function coreSpendData(bytes calldata action) external view returns (bytes memory) {
        return _coreSpendData(abi.decode(birth, (BBirth)), action);
    }

    function moduleChangeData(address module) external view returns (bytes memory data) {
        (data,) = _moduleChange(abi.decode(birth, (BBirth)), module);
    }

    function reinstall(address module) external {
        BBirth memory root = abi.decode(birth, (BBirth));
        root.h.salt = _setModule(root, module);
        birth = abi.encode(root);
    }
}

abstract contract ClassicalPolicyFixture is ClassicalPolicyParameters {
    event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes reason);

    IEntryPoint internal constant EP = IEntryPoint(G.ENTRYPOINT);
    address internal constant COINBASE = address(0xB002);
    ClassicalPolicyWorld internal world;
    Policy internal policy;
    Policy internal module;
    ClassicalPolicyToken internal token;

    function setUp() public virtual {
        vm.warp(START);
        world = ClassicalPolicyWorld(makeAddr("classical policy world"));
        vm.etch(address(world), vm.getDeployedCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyWorld"));
        (policy, module) = world.start();
        vm.deal(address(this), 10 ether);
        vm.deal(address(policy), 100 ether);
        _setKeys(_secpKey(OPERATING), _secpKey(GUARDIAN));
        token = ClassicalPolicyToken(deployCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyToken"));
        token.mint(address(policy), 1_000);
        _caps(address(0), PAYEE, 10 ether, 5 ether);
        _caps(address(token), PAYEE, 100, 100);
        world.coreSpend(abi.encodeCall(Policy.setRecipientAllowlist, (address(token), SPENDER, 100)));
    }

    function _setKeys(ClassicalKey memory operating, ClassicalKey memory guardian) internal {
        world.coreSpend(abi.encodeCall(Policy.setPolicyKeys, (operating, guardian)));
    }

    function _caps(address asset, address recipient, uint256 aggregate, uint256 pair) internal {
        world.coreSpend(abi.encodeCall(Policy.setAssetRule, (asset, aggregate)));
        world.coreSpend(abi.encodeCall(Policy.setRecipientAllowlist, (asset, recipient, pair)));
    }

    function _calls(address target, uint256 value, bytes memory data) internal pure returns (ClassicalCall[] memory) {
        ClassicalCall[] memory calls = new ClassicalCall[](1);
        calls[0] = ClassicalCall(target, value, data);
        return calls;
    }

    function _native(uint256 amount) internal pure returns (ClassicalCall[] memory) {
        return _calls(PAYEE, amount, "");
    }

    function _tokenCalls(bytes4 selector, address recipient, uint256 amount)
        internal
        view
        returns (ClassicalCall[] memory)
    {
        return _calls(address(token), 0, abi.encodeWithSelector(selector, recipient, amount));
    }

    function _op(bytes memory action) internal view returns (PackedUserOperation memory op) {
        op.sender = address(policy);
        op.nonce = EP.getNonce(address(policy), 0);
        op.callData = bytes.concat(Policy.executeUserOp.selector, action);
        op.accountGasLimits = bytes32((GAS_VALIDATE << 128) | GAS_EXECUTE);
        op.preVerificationGas = GAS_PRE;
        op.gasFees = bytes32((PRICE << 128) | PRICE);
    }

    function _sign(PackedUserOperation memory op, uint8 role, uint256 secret) internal view {
        uint48 now_ = uint48(block.timestamp);
        _signAt(op, role, secret, now_, now_);
    }

    function _signAt(PackedUserOperation memory op, uint8 role, uint256 secret, uint48 after_, uint48 until_)
        internal
        view
    {
        bytes32 digest = policy.operationDigest(op, after_, until_);
        (bytes32 r, bytes32 vs) = vm.signCompact(secret, digest);
        op.signature = abi.encodePacked(role, after_, until_, r, vs);
    }

    function _entryOp(PackedUserOperation memory op) internal pure returns (EntryOp memory) {
        return abi.decode(abi.encode(op), (EntryOp));
    }

    function _handle(PackedUserOperation memory op) internal {
        EntryOp[] memory ops = new EntryOp[](1);
        ops[0] = _entryOp(op);
        EP.handleOps(ops, payable(COINBASE));
    }

    function _validationError(PackedUserOperation memory op, bytes4 reason) internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodePacked(reason)
            )
        );
        _handle(op);
    }

    function _executionError(PackedUserOperation memory op, bytes memory reason) internal {
        bytes32 hash = EP.getUserOpHash(_entryOp(op));
        vm.expectEmit(true, true, false, true, G.ENTRYPOINT);
        emit UserOperationRevertReason(hash, address(policy), op.nonce, reason);
        _handle(op);
    }

    function _spend(ClassicalCall[] memory calls) internal view returns (PackedUserOperation memory op) {
        op = _op(abi.encodeCall(Actions.spend, (calls)));
        _sign(op, 0, OPERATING);
    }

    function _spendFails(ClassicalCall[] memory calls, bytes4 reason) internal {
        _executionError(_spend(calls), abi.encodeWithSelector(reason));
    }

    function _propose(ClassicalCall[] memory calls) internal returns (uint256 id) {
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.proposeLargeSpend, (calls)));
        _sign(op, 0, OPERATING);
        _handle(op);
        return op.nonce;
    }

    function _cancel(uint256 id) internal view returns (PackedUserOperation memory op) {
        op = _op(abi.encodeCall(Actions.cancelLargeSpend, (id)));
        _sign(op, 1, GUARDIAN);
    }

    function _freeze() internal view returns (PackedUserOperation memory op) {
        op = _op(abi.encodeCall(Actions.emergencyFreeze, ()));
        _sign(op, 1, GUARDIAN);
    }

    function _assertFrozen(bool expected) internal view {
        (,, bool frozen) = policy.policyState();
        assertEq(frozen, expected);
    }

    function _validateAsEntryPoint(PackedUserOperation memory op, uint256 missing) internal returns (uint256) {
        vm.prank(G.ENTRYPOINT);
        return policy.validateUserOp(op, bytes32(0), missing);
    }

    function _installProbe() internal returns (ClassicalPolicyEntryProbe) {
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyEntryProbe"));
        return ClassicalPolicyEntryProbe(payable(G.ENTRYPOINT));
    }
}

contract ClassicalPolicyEntryPointTest is ClassicalPolicyFixture {
    function test_selfFundedUserOpPrefundsAndExecutes() public {
        uint256 beforeBalance = address(policy).balance;
        _handle(_spend(_native(1 ether)));
        assertEq(PAYEE.balance, 1 ether);
        assertLt(address(policy).balance, beforeBalance - 1 ether);
        assertGt(EP.balanceOf(address(policy)), 0);
        assertEq(EP.getNonce(address(policy), 0), 1);
    }

    function test_paymasterPaysWhileFeeCapIsSaturated() public {
        uint256 id = _saturateFeeRing(PRICE);
        _validationError(_spend(_native(1)), Policy.FeeCapExceeded.selector);
        _handle(_freeze());
        _handle(_cancel(id));
        _assertFrozen(true);
        (bytes32 callsHash,) = policy.largeSpend(id);
        assertEq(callsHash, bytes32(0));
        world.coreSpend(abi.encodeCall(Policy.unfreeze, ()));

        address sponsor = deployCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyPaymaster");
        EP.depositTo{value: 1 ether}(sponsor);
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.spend, (_native(1 ether))));
        op.paymasterAndData = abi.encodePacked(sponsor, uint128(150_000), uint128(0), hex"12");
        _sign(op, 0, OPERATING);
        uint256 balance = address(policy).balance;
        uint256 deposit = EP.balanceOf(address(policy));
        op.paymasterAndData[52] = 0xff;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        op.paymasterAndData[52] = 0x12;
        _handle(op);
        assertEq(address(policy).balance, balance - 1 ether);
        assertEq(EP.balanceOf(address(policy)), deposit);
        assertLt(EP.balanceOf(sponsor), 1 ether);
    }

    function test_guardianActionsBypassFullRingEvenBelowFeeCap() public {
        uint256 id = _saturateFeeRing(PRICE / 2);
        _validationError(_spend(_native(1)), Policy.WindowFull.selector);

        PackedUserOperation memory freeze = _freeze();
        freeze.preVerificationGas += 1;
        _sign(freeze, 1, GUARDIAN);
        _validationError(freeze, Policy.FeeCapExceeded.selector);
        PackedUserOperation memory cancel = _cancel(id);
        cancel.accountGasLimits = bytes32((uint256(type(uint120).max) << 128) | GAS_EXECUTE);
        _sign(cancel, 1, GUARDIAN);
        _validationError(cancel, Policy.FeeCapExceeded.selector);

        _handle(_freeze());
        _handle(_cancel(id));
        _validationError(_freeze(), Policy.Frozen.selector);
        _validationError(_cancel(id), Policy.UnknownSpend.selector);
        world.coreSpend(abi.encodeCall(Policy.unfreeze, ()));
        vm.warp(START + DAY);
        _handle(_spend(_native(1 ether)));
        assertEq(PAYEE.balance, 1 ether);
    }

    function _saturateFeeRing(uint256 price) private returns (uint256) {
        ClassicalCall[] memory calls = _native(11 ether);
        for (uint256 i; i < 16; ++i) {
            PackedUserOperation memory op = _op(abi.encodeCall(Actions.proposeLargeSpend, (calls)));
            op.gasFees = bytes32((price << 128) | price);
            _sign(op, 0, OPERATING);
            _handle(op);
            (bytes32 hash,) = policy.largeSpend(op.nonce);
            assertEq(hash, keccak256(abi.encode(calls)));
        }
        return 0;
    }

    function test_shortAndZeroAddressPaymastersAreRejected() public {
        PackedUserOperation memory op = _spend(_native(1));
        for (uint256 length = 1; length < 52; ++length) {
            op.paymasterAndData = new bytes(length);
            vm.expectRevert(Policy.InvalidOperation.selector);
            _validateAsEntryPoint(op, 0);
        }
        op.paymasterAndData = abi.encodePacked(address(0), uint128(1), uint128(1));
        vm.expectRevert(Policy.InvalidOperation.selector);
        _validateAsEntryPoint(op, 0);
    }

    function test_zeroFeeAndPrefundBoundary() public {
        PackedUserOperation memory op = _spend(_native(1));
        vm.expectRevert(Policy.FeeCapExceeded.selector);
        _validateAsEntryPoint(op, FEE + 1);

        op.gasFees = 0;
        _sign(op, 0, OPERATING);
        _handle(op);
        assertEq(PAYEE.balance, 1);

        op = _spend(_native(1));
        op.paymasterAndData = abi.encodePacked(address(0x1234), uint128(1), uint128(1));
        _sign(op, 0, OPERATING);
        vm.expectRevert(Policy.FeeCapExceeded.selector);
        _validateAsEntryPoint(op, 1);

        _sign(op, 0, GUARDIAN);
        assertEq(_validateAsEntryPoint(op, 1), 1);
    }
}

contract ClassicalPolicyEmergencyFeesTest is ClassicalPolicyFixture {
    function test_operatorCannotBlockGuardianCancellationOrFreeze() public {
        bytes memory sponsor = _paymasterData();
        for (uint256 i; i < policy.RING(); ++i) {
            PackedUserOperation memory cancel = _cancel(_sponsoredProposal(sponsor));
            _sign(cancel, 0, OPERATING);
            _handle(cancel);
        }
        uint256 id = _sponsoredProposal(sponsor);
        PackedUserOperation memory capped = _cancel(id);
        _sign(capped, 0, OPERATING);
        _validationError(capped, Policy.FeeCapExceeded.selector);
        _handle(_cancel(id));
        _assertCancelled(id);
        _handle(_freeze());
        _assertFrozen(true);
        _validationError(_freeze(), Policy.Frozen.selector);
    }

    function test_cancelHitsEmergencyFeeCap() public {
        bytes memory sponsor = _paymasterData();
        _saturateEmergencyFeeRing(sponsor, PRICE);
        uint256 id = _sponsoredProposal(sponsor);
        _validationError(_cancel(id), Policy.FeeCapExceeded.selector);
        _assertFrozen(false);
        _handle(_freeze());
        _assertFrozen(true);

        PackedUserOperation memory cancel = _cancel(id);
        cancel.gasFees = 0;
        _sign(cancel, 1, GUARDIAN);
        _handle(cancel);
        _assertCancelled(id);
    }

    function test_cancelHitsEmergencyRingCapacityUntilWindowExpires() public {
        bytes memory sponsor = _paymasterData();
        _saturateEmergencyFeeRing(sponsor, PRICE / 2);
        uint256 id = _sponsoredProposal(sponsor);
        _validationError(_cancel(id), Policy.WindowFull.selector);

        _handle(_spend(_native(1 ether)));
        assertEq(PAYEE.balance, 1 ether);

        vm.warp(START + DAY - 1);
        _validationError(_cancel(id), Policy.WindowFull.selector);
        vm.warp(START + DAY);
        _handle(_cancel(id));
        _assertCancelled(id);
    }

    function _paymasterData() private returns (bytes memory) {
        address sponsor = deployCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyPaymaster");
        EP.depositTo{value: 1 ether}(sponsor);
        return abi.encodePacked(sponsor, uint128(150_000), uint128(0));
    }

    function _saturateEmergencyFeeRing(bytes memory sponsor, uint256 price) private {
        uint256 capacity = policy.RING();
        for (uint256 i; i < capacity; ++i) {
            uint256 id = _sponsoredProposal(sponsor);
            PackedUserOperation memory cancel = _cancel(id);
            cancel.gasFees = bytes32((price << 128) | price);
            _sign(cancel, 1, GUARDIAN);
            _handle(cancel);
            _assertCancelled(id);
        }
    }

    function _sponsoredProposal(bytes memory sponsor) private returns (uint256) {
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.proposeLargeSpend, (_native(11 ether))));
        op.paymasterAndData = sponsor;
        _sign(op, 0, OPERATING);
        _handle(op);
        return op.nonce;
    }

    function _assertCancelled(uint256 id) private view {
        (bytes32 hash, uint256 eta) = policy.largeSpend(id);
        assertEq(hash, bytes32(0));
        assertEq(eta, 0);
    }
}

contract ClassicalPolicySpendsTest is ClassicalPolicyFixture {
    function test_tokenReturnVariantsAndAtomicBatch() public {
        _handle(_spend(_tokenCalls(TRANSFER, PAYEE, 10)));
        token.setReply(ClassicalPolicyToken.Reply.Empty);
        _handle(_spend(_tokenCalls(TRANSFER, PAYEE, 15)));
        assertEq(token.balanceOf(PAYEE), 25);

        ClassicalCall[] memory calls = new ClassicalCall[](2);
        calls[0] = _native(1 ether)[0];
        calls[1] = _tokenCalls(TRANSFER, PAYEE, 75)[0];
        for (uint8 mode = 2; mode <= uint8(ClassicalPolicyToken.Reply.Oversized); ++mode) {
            token.setReply(ClassicalPolicyToken.Reply(mode));
            _executionError(_spend(calls), abi.encodeWithSelector(Policy.CallFailed.selector, 1));
            assertEq(token.balanceOf(PAYEE), 25);
            assertEq(PAYEE.balance, 0);
        }
        token.setReply(ClassicalPolicyToken.Reply.True);
        _handle(_spend(calls));
        assertEq(token.balanceOf(PAYEE), 100);
        assertEq(PAYEE.balance, 1 ether);
    }

    function test_callGrammarAndTokenCodeCheck() public {
        ClassicalCall[] memory calls = _tokenCalls(TRANSFER, PAYEE, 1);
        vm.etch(address(token), "");
        _spendFails(calls, Policy.UnsupportedCall.selector);
        _spendFails(_calls(PAYEE, 0, abi.encodeWithSelector(TRANSFER, SPENDER, 1)), Policy.UnsupportedCall.selector);

        calls = _calls(address(policy), 0, "");
        _spendFails(calls, Policy.UnsupportedCall.selector);
        calls[0].target = address(0);
        _spendFails(calls, Policy.UnsupportedCall.selector);
        _spendFails(_calls(PAYEE, 0, hex"01"), Policy.UnsupportedCall.selector);
    }

    function test_callGrammarRejectsDirtyArgumentsAndValue() public {
        ClassicalCall[] memory calls = _tokenCalls(TRANSFER, PAYEE, 1);
        calls[0].value = 1;
        _spendFails(calls, Policy.UnsupportedCall.selector);
        calls[0].value = 0;
        calls[0].data = abi.encodePacked(TRANSFER, uint256(type(uint160).max) + 1, uint256(1));
        _spendFails(calls, Policy.UnsupportedCall.selector);
        calls[0].data = abi.encodeWithSelector(bytes4(0xdeadbeef), PAYEE, 1);
        _spendFails(calls, Policy.UnsupportedCall.selector);
        calls[0].data = abi.encodeWithSelector(TRANSFER, address(0), 1);
        _spendFails(calls, Policy.UnsupportedCall.selector);
        _spendFails(new ClassicalCall[](0), Policy.InvalidCalls.selector);
        _spendFails(new ClassicalCall[](9), Policy.InvalidCalls.selector);
    }

    function test_rollingCapsRulesAndBoundary() public {
        _handle(_spend(_native(5 ether)));
        _spendFails(_native(1), Policy.WindowCapExceeded.selector);
        world.coreSpend(abi.encodeCall(Policy.setRecipientAllowlist, (address(0), SPENDER, 10 ether)));
        _handle(_spend(_calls(SPENDER, 5 ether, "")));
        _spendFails(_calls(SPENDER, 1, ""), Policy.WindowCapExceeded.selector);

        world.coreSpend(abi.encodeCall(Policy.setAssetRule, (address(0), 9 ether)));
        _spendFails(_native(0), Policy.WindowCapExceeded.selector);
        world.coreSpend(abi.encodeCall(Policy.setAssetRule, (address(0), 0)));
        _spendFails(_native(1), Policy.NotAllowed.selector);
        _caps(address(0), PAYEE, 10 ether, 0);
        _spendFails(_native(1), Policy.NotAllowed.selector);
        _caps(address(0), PAYEE, 10 ether, 5 ether);

        vm.warp(START + DAY - 1);
        _spendFails(_native(1), Policy.WindowCapExceeded.selector);
        vm.warp(START + DAY);
        _handle(_spend(_native(5 ether)));
        assertEq(PAYEE.balance, 10 ether);
    }

    function test_approvalReservationPersistsAfterAllowanceIsDrawn() public {
        _handle(_spend(_tokenCalls(APPROVE, SPENDER, 100)));
        assertEq(token.allowance(address(policy), SPENDER), 100);
        vm.prank(SPENDER);
        token.transferFrom(address(policy), SPENDER, 100);
        vm.warp(START + 3 * DAY);
        _spendFails(_tokenCalls(TRANSFER, PAYEE, 1), Policy.WindowCapExceeded.selector);
        _spendFails(_tokenCalls(APPROVE, SPENDER, 1), Policy.ApprovalOutstanding.selector);

        _handle(_freeze());
        _spendFails(_tokenCalls(TRANSFER, PAYEE, 1), Policy.Frozen.selector);
        _spendFails(_tokenCalls(APPROVE, SPENDER, 1), Policy.Frozen.selector);
        world.coreSpend(abi.encodeCall(Policy.setRecipientAllowlist, (address(token), SPENDER, 0)));
        token.setReply(ClassicalPolicyToken.Reply.Empty);
        _handle(_spend(_tokenCalls(APPROVE, SPENDER, 0)));
        _handle(_spend(_tokenCalls(APPROVE, SPENDER, 0)));
        assertEq(token.allowance(address(policy), SPENDER), 0);
        world.coreSpend(abi.encodeCall(Policy.unfreeze, ()));
        vm.warp(START + 4 * DAY - 1);
        _spendFails(_tokenCalls(TRANSFER, PAYEE, 1), Policy.WindowCapExceeded.selector);
        vm.warp(START + 4 * DAY);
        _handle(_spend(_tokenCalls(TRANSFER, PAYEE, 100)));
        assertEq(token.balanceOf(PAYEE), 100);
    }
}

contract ClassicalPolicyQueueTest is ClassicalPolicyFixture {
    function test_timelockIntersectsSignedWindowAndChecksCallsHash() public {
        ClassicalCall[] memory calls = _calls(SPENDER, 11 ether, "");
        uint256 id = _propose(calls);
        (bytes32 hash, uint256 eta) = policy.largeSpend(id);
        assertEq(hash, keccak256(abi.encode(calls)));
        assertEq(eta, START + DELAY);

        bytes memory action = abi.encodeCall(Actions.executeLargeSpend, (id, calls));
        PackedUserOperation memory op = _op(action);
        _signAt(op, 0, OPERATING, uint48(START), uint48(eta - 1));
        _validationError(op, Policy.NotExecutable.selector);
        _signAt(op, 0, OPERATING, uint48(START), uint48(eta + EXPIRY + 1));
        uint256 window = _validateAsEntryPoint(op, 0);
        assertEq(uint48(window >> 208), eta);
        assertEq(uint48(window >> 160), eta + EXPIRY);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _handle(op);

        vm.warp(eta);
        calls[0].value -= 1;
        op = _op(abi.encodeCall(Actions.executeLargeSpend, (id, calls)));
        _sign(op, 0, OPERATING);
        _executionError(op, abi.encodeWithSelector(Policy.UnknownSpend.selector));

        op = _op(action);
        _sign(op, 0, OPERATING);
        _handle(op);
        assertEq(SPENDER.balance, 11 ether);
        (hash, eta) = policy.largeSpend(id);
        assertEq(hash, bytes32(0));
        assertEq(eta, 0);
        _validationError(_cancel(id), Policy.UnknownSpend.selector);
    }

    function test_queueExpiryAndCancellationWhileFrozen() public {
        ClassicalCall[] memory calls = _native(11 ether);
        uint256 expired = _propose(calls);
        uint256 cancelled = _propose(calls);
        vm.warp(START + DELAY + EXPIRY + 1);
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.executeLargeSpend, (expired, calls)));
        _sign(op, 0, OPERATING);
        _validationError(op, Policy.NotExecutable.selector);
        _signAt(op, 0, OPERATING, uint48(START + DELAY), uint48(block.timestamp));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        _handle(op);

        _handle(_freeze());
        _validationError(op, Policy.Frozen.selector);
        _handle(_cancel(cancelled));
        world.coreSpend(abi.encodeCall(Policy.cancelLargeSpend, (expired)));
        world.coreSpend(abi.encodeCall(Policy.unfreeze, ()));
        op = _op(abi.encodeCall(Actions.executeLargeSpend, (cancelled, calls)));
        _sign(op, 0, OPERATING);
        _validationError(op, Policy.UnknownSpend.selector);
    }

    function test_queueRefusesApprovalsAndMissingAssetRules() public {
        PackedUserOperation memory op =
            _op(abi.encodeCall(Actions.proposeLargeSpend, (_tokenCalls(APPROVE, SPENDER, 1))));
        _sign(op, 0, OPERATING);
        _executionError(op, abi.encodeWithSelector(Policy.UnsupportedCall.selector));

        uint256 id = _propose(_tokenCalls(TRANSFER, SPENDER, 200));
        vm.warp(START + DELAY);
        world.coreSpend(abi.encodeCall(Policy.setAssetRule, (address(token), 0)));
        op = _op(abi.encodeCall(Actions.executeLargeSpend, (id, _tokenCalls(TRANSFER, SPENDER, 200))));
        _sign(op, 0, OPERATING);
        _executionError(op, abi.encodeWithSelector(Policy.NotAllowed.selector));
        (bytes32 hash,) = policy.largeSpend(id);
        assertTrue(hash != 0);
    }

    function test_executionIndependentlyChecksTheQueueClock() public {
        ClassicalCall[] memory calls = _native(11 ether);
        uint256 id = _propose(calls);
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.executeLargeSpend, (id, calls)));
        _signAt(op, 0, OPERATING, uint48(START), uint48(START + DELAY + EXPIRY));
        ClassicalPolicyEntryProbe probe = _installProbe();
        _expectProbeFailure(probe, op, Policy.NotExecutable.selector);
        vm.warp(START + DELAY + EXPIRY + 1);
        _expectProbeFailure(probe, op, Policy.NotExecutable.selector);
    }

    function test_queueRefusesTimestampOverflow() public {
        vm.warp(type(uint48).max - DELAY - EXPIRY + 1);
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.proposeLargeSpend, (_native(11 ether))));
        _sign(op, 0, OPERATING);
        _executionError(op, abi.encodeWithSelector(G.Overflow.selector));
    }

    function test_freezeAfterValidationBlocksProposalExecution() public {
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.proposeLargeSpend, (_native(11 ether))));
        _sign(op, 0, OPERATING);
        bytes memory freeze = world.coreSpendData(abi.encodeCall(Policy.emergencyFreeze, ()));
        (bool ok, bytes memory reason) = _installProbe().executeAfter(address(policy), op, freeze);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(Policy.Frozen.selector));
        _assertFrozen(true);
        (bytes32 hash,) = policy.largeSpend(op.nonce);
        assertEq(hash, bytes32(0));
    }

    function _expectProbeFailure(ClassicalPolicyEntryProbe probe, PackedUserOperation memory op, bytes4 error_)
        private
    {
        (, bool ok, bytes memory reason,,) = probe.run(address(policy), op, op, op);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(error_));
    }
}

contract ClassicalPolicyAuthorityTest is ClassicalPolicyFixture {
    function test_coreOnlyPolicyAdministration() public {
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.setPolicyKeys(_secpKey(OPERATING), _secpKey(GUARDIAN));
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.setAssetRule(address(0), 0);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.setRecipientAllowlist(address(0), PAYEE, 0);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.unfreeze();
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.emergencyFreeze();
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.cancelLargeSpend(0);

        world.coreSpend(abi.encodeCall(Policy.emergencyFreeze, ()));
        _assertFrozen(true);
        world.coreSpend(abi.encodeCall(Policy.unfreeze, ()));
        _assertFrozen(false);
    }

    function test_clearAssetRuleAfterTokenCodeDisappears() public {
        address asset = address(token);
        assertEq(policy.dailyCap(asset, address(0)), 100);
        vm.etch(asset, "");
        world.coreSpend(abi.encodeCall(Policy.setAssetRule, (asset, 0)));
        assertEq(policy.dailyCap(asset, address(0)), 0);

        vm.prank(address(policy));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setAssetRule(PAYEE, 1);
    }

    function test_rejectsInvalidKeyAndRuleConfigurations() public {
        ClassicalKey memory operating = _secpKey(OPERATING);
        ClassicalKey memory guardian;
        _rejectKeys(guardian, guardian);
        _rejectKeys(operating, ClassicalKey(0, bytes32(uint256(1)), 0));
        _rejectKeys(operating, ClassicalKey(0, 0, bytes32(uint256(1))));
        _rejectKeys(ClassicalKey(3, 0, 0), guardian);
        _rejectKeys(ClassicalKey(3, bytes32(uint256(1) << 160), 0), guardian);
        _rejectKeys(ClassicalKey(3, operating.x, bytes32(uint256(1))), guardian);
        _rejectKeys(ClassicalKey(1, 0, 0), guardian);

        vm.prank(address(policy));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setRecipientAllowlist(address(0), address(0), 1);
        vm.prank(address(policy));
        vm.expectRevert(Policy.InvalidConfig.selector);
        policy.setAssetRule(address(0), uint256(type(uint192).max) + 1);
    }

    function _rejectKeys(ClassicalKey memory operating, ClassicalKey memory guardian) private {
        vm.prank(address(policy));
        vm.expectRevert(Policy.InvalidKey.selector);
        policy.setPolicyKeys(operating, guardian);
    }

    function test_rotationDropsQueueAndSignaturesWithTheSameKey() public {
        uint256 id = _propose(_native(11 ether));
        PackedUserOperation memory beforeRotation = _spend(_native(1));
        ClassicalKey memory noGuardian;
        _setKeys(_secpKey(OPERATING), noGuardian);
        (, uint256 generation,) = policy.policyState();
        assertEq(generation, 2);
        assertEq(policy.policyKey(0).x, _secpKey(OPERATING).x);
        assertEq(policy.policyKey(1).kind, 0);
        (bytes32 hash,) = policy.largeSpend(id);
        assertEq(hash, bytes32(0));
        assertEq(_validateAsEntryPoint(beforeRotation, 0), 1);
        _validationError(_freeze(), Policy.NotConfigured.selector);
    }

    function test_epochBumpDropsKeysQueueFeeAssetWindowsAndFreeze() public {
        uint256 id = _propose(_native(11 ether));
        _handle(_spend(_native(5 ether)));
        for (uint256 i = 2; i < 16; ++i) {
            _propose(_native(11 ether));
        }
        PackedUserOperation memory stale = _spend(_native(1));
        _validationError(stale, Policy.FeeCapExceeded.selector);
        _handle(_freeze());
        world.reinstall(address(module));

        (address live, uint32 epoch,) = GlauxAccount(payable(address(policy))).module();
        assertEq(live, address(module));
        assertEq(epoch, 2);
        (uint32 policyEpoch, uint256 generation, bool frozen) = policy.policyState();
        assertEq(policyEpoch, epoch);
        assertEq(generation, 0);
        assertFalse(frozen);
        assertEq(policy.policyKey(0).kind, 0);
        assertEq(policy.dailyCap(address(0), address(0)), 0);
        (bytes32 hash, uint256 eta) = policy.largeSpend(id);
        assertEq(hash, bytes32(0));
        assertEq(eta, 0);
        vm.expectRevert(Policy.NotConfigured.selector);
        _validateAsEntryPoint(stale, 0);

        _setKeys(_secpKey(OPERATING), _secpKey(GUARDIAN));
        _caps(address(0), PAYEE, 5 ether, 5 ether);
        assertEq(_validateAsEntryPoint(stale, 0), 1);
        _handle(_spend(_native(5 ether)));
        assertEq(PAYEE.balance, 10 ether);
    }

    function test_inFlightTicketsAreInvalidatedByAuthorityAndEpochChanges() public {
        PackedUserOperation memory op = _spend(_native(1));
        bytes memory rotate =
            world.coreSpendData(abi.encodeCall(Policy.setPolicyKeys, (_secpKey(OPERATING), _secpKey(GUARDIAN))));
        ClassicalPolicyEntryProbe probe = _installProbe();
        (bool ok, bytes memory reason) = probe.executeAfter(address(policy), op, rotate);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(Policy.InvalidTicket.selector));
        _sign(op, 0, OPERATING);
        (ok, reason) = probe.executeAfter(address(policy), op, world.moduleChangeData(address(module)));
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(Policy.InvalidTicket.selector));
        assertEq(PAYEE.balance, 0);
    }

    function test_modeAndModuleGuards() public {
        uint256 st = GlauxAccount(payable(address(policy))).state();
        vm.store(address(policy), bytes32(G.STATE_SLOT), bytes32(st & ~G.ROTATED));
        vm.expectRevert(G.NoModule.selector);
        policy.policyState();
        vm.store(address(policy), bytes32(G.STATE_SLOT), bytes32(st | G.MODE_PQ));
        vm.expectRevert(G.NoModule.selector);
        policy.policyState();
        vm.store(address(policy), bytes32(G.STATE_SLOT), bytes32(st | G.UPGRADED));
        vm.expectRevert(G.BadState.selector);
        policy.policyState();
        vm.store(address(policy), bytes32(G.STATE_SLOT), bytes32(st & ~G.ANCHORED));
        vm.expectRevert(G.NoModule.selector);
        policy.policyState();
        vm.expectRevert(G.NoModule.selector);
        module.policyState();
        assertEq(module.isValidSignature(bytes32(0), ""), bytes4(0xffffffff));
    }
}

contract ClassicalPolicySignaturesTest is ClassicalPolicyFixture {
    bytes private constant DEFAULT_AUTH_DATA =
        hex"8872b5cff791ffcfa3007b2a8b34cdb808608c338001c1808c696e8f304fbc820500000000";
    bytes private constant DEFAULT_CLIENT_FIELDS = '"origin":"https://glaux.test","crossOrigin":false';

    function test_authenticationAndCanonicalOperationShape() public {
        PackedUserOperation memory op = _spend(_native(1));
        vm.expectRevert(Policy.Unauthorized.selector);
        module.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(Policy.Unauthorized.selector);
        policy.executeUserOp(op, bytes32(0));

        op.sender = PAYEE;
        _rejectOperation(op, Policy.InvalidOperation.selector);
        op.sender = address(policy);
        op.initCode = hex"01";
        _rejectOperation(op, Policy.InvalidOperation.selector);
        op.initCode = "";
        op.callData = hex"1234";
        _rejectOperation(op, Policy.InvalidOperation.selector);
        op.callData = bytes.concat(Policy.executeUserOp.selector, hex"12345678");
        _rejectOperation(op, Policy.UnsupportedAction.selector);
        op.callData = bytes.concat(Policy.executeUserOp.selector, Actions.cancelLargeSpend.selector);
        _rejectOperation(op, Policy.InvalidOperation.selector);
        op.callData = bytes.concat(Policy.executeUserOp.selector, Actions.emergencyFreeze.selector, hex"01");
        _rejectOperation(op, Policy.InvalidOperation.selector);

        op = _spend(_native(1));
        _sign(op, 1, GUARDIAN);
        _rejectOperation(op, Policy.Unauthorized.selector);
        op.signature[0] = 0xff;
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature = hex"00";
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature = abi.encodePacked(uint8(0), uint48(START), uint48(START), new bytes(63));
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature = bytes.concat(op.signature, hex"0000");
        assertEq(_validateAsEntryPoint(op, 0), 1);

        _signAt(op, 0, OPERATING, 0, 0);
        assertEq(_validateAsEntryPoint(op, 0), 1);
        _signAt(op, 0, OPERATING, uint48(START), uint48(START - 1));
        assertEq(_validateAsEntryPoint(op, 0), 1);
        _signAt(op, 0, OPERATING, uint48(START), uint48(START + DAY + 1));
        assertEq(_validateAsEntryPoint(op, 0), 1);
    }

    function test_rawP256AndWebAuthnOperatingKeys() public {
        uint256 secret = 301;
        (uint256 x, uint256 y) = vm.publicKeyP256(secret);
        ClassicalKey memory guardian;
        _setKeys(ClassicalKey(1, bytes32(x), bytes32(y)), guardian);
        PackedUserOperation memory op = _op(abi.encodeCall(Actions.spend, (_native(1))));
        bytes32 digest = policy.operationDigest(op, uint48(START), uint48(START));
        (bytes32 r, bytes32 s) = vm.signP256(secret, digest);
        bytes memory prefix = abi.encodePacked(uint8(0), uint48(START), uint48(START));
        op.signature = abi.encodePacked(prefix, r, s);
        _expectP256(abi.encode(digest, r, s, x, y));
        _handle(op);

        _setKeys(ClassicalKey(2, bytes32(x), bytes32(y)), guardian);
        op = _op(abi.encodeCall(Actions.spend, (_native(2))));
        digest = policy.operationDigest(op, uint48(START), uint48(START));
        digest = GlauxRef.webauthnMessage(digest, DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS);
        (r, s) = vm.signP256(secret, digest);
        op.signature = abi.encodePacked(prefix, r, s);
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature = abi.encodePacked(prefix, r, s, uint8(1));
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature = abi.encodePacked(prefix, r, s, uint8(0));
        assertEq(_validateAsEntryPoint(op, 0), 1);
        bytes memory authWithoutVerification = DEFAULT_AUTH_DATA;
        authWithoutVerification[32] = 0x01;
        op.signature = abi.encodePacked(
            prefix, r, s, uint8(authWithoutVerification.length), authWithoutVerification, DEFAULT_CLIENT_FIELDS
        );
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.signature =
            abi.encodePacked(prefix, r, s, uint8(DEFAULT_AUTH_DATA.length), DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS);
        _expectP256(abi.encode(digest, r, s, x, y));
        _handle(op);
        assertEq(PAYEE.balance, 3);
    }

    function _expectP256(bytes memory input) private {
        (bool success, bytes memory result) = address(0x100).staticcall(input);
        assertTrue(success);
        assertTrue(result.length == 0 || keccak256(result) == keccak256(abi.encode(uint256(1))));
        vm.expectCall(address(0x100), input, 1);
        vm.expectCall(module.P256_VERIFIER(), input, result.length == 0 ? 1 : 0);
    }

    function test_digestBindsEveryEnvelopeField() public {
        PackedUserOperation memory op = _spend(_native(1));
        ClassicalPolicyOperation memory fields = ClassicalPolicyOperation({
            account: address(policy),
            chainId: block.chainid,
            module: address(module),
            moduleEpoch: 1,
            authorityGeneration: 1,
            nonce: op.nonce,
            callDataHash: keccak256(op.callData),
            gasHash: keccak256(abi.encode(op.accountGasLimits, op.preVerificationGas, op.gasFees)),
            validAfter: uint48(START),
            validUntil: uint48(START),
            paymasterHash: keccak256("")
        });
        bytes32 digest = policy.operationDigest(op, uint48(START), uint48(START));
        assertEq(digest, module.hashPolicyOperation(fields));
        op.nonce += 1;
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.nonce -= 1;
        op.preVerificationGas -= 1;
        assertEq(_validateAsEntryPoint(op, 0), 1);
        op.preVerificationGas += 1;
        op.callData = bytes.concat(Policy.executeUserOp.selector, abi.encodeCall(Actions.spend, (_native(2))));
        assertEq(_validateAsEntryPoint(op, 0), 1);
        vm.chainId(block.chainid + 1);
        assertTrue(digest != policy.operationDigest(_spend(_native(1)), uint48(START), uint48(START)));
    }

    function test_transientTicketIsOneUseAndBindsCallData() public {
        PackedUserOperation memory op = _spend(_native(1));
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(Policy.InvalidTicket.selector);
        policy.executeUserOp(op, bytes32(0));
        PackedUserOperation memory changed = _spend(_native(2));
        ClassicalPolicyEntryProbe probe = _installProbe();
        (, bool executed,, bool replay, bytes memory reason) = probe.run(address(policy), op, op, op);
        assertTrue(executed);
        assertFalse(replay);
        assertEq(reason, abi.encodeWithSelector(Policy.InvalidTicket.selector));
        op.nonce += 1;
        changed.nonce = op.nonce;
        _sign(op, 0, OPERATING);
        (, replay, reason, executed,) = probe.run(address(policy), op, changed, op);
        assertFalse(replay);
        assertTrue(executed);
        assertEq(reason, abi.encodeWithSelector(Policy.InvalidTicket.selector));
        assertEq(PAYEE.balance, 2);
    }

    function _rejectOperation(PackedUserOperation memory op, bytes4 error_) private {
        vm.expectRevert(error_);
        _validateAsEntryPoint(op, 0);
    }
}

contract ClassicalPolicyMigrationWorld is ClassicalPolicyCore, MigraKit {
    function setUp() public override(ClassicalPolicyCore, GlauxTestBase) {
        ClassicalPolicyCore.setUp();
    }

    function migrate() external {
        setUp();
        MigraWorld memory world = loadWorld();
        born(world);
        Policy module = _deployPolicy(16 * FEE);
        BBirth memory configured = world.b;
        configured.h.salt = _setModule(configured, address(module));
        Policy account = Policy(world.b.acct);
        ClassicalKey memory guardian;
        _coreSpend(configured, abi.encodeCall(Policy.setPolicyKeys, (_secpKey(OPERATING), guardian)));
        assertEq(account.policyKey(0).kind, 3);

        PackedUserOperation memory op;
        op.sender = world.b.acct;
        op.callData = bytes.concat(Policy.executeUserOp.selector, Actions.emergencyFreeze.selector);
        uint48 now_ = uint48(block.timestamp);
        (bytes32 r, bytes32 vs) = vm.signCompact(OPERATING, account.operationDigest(op, now_, now_));
        op.signature = abi.encodePacked(uint8(0), now_, now_, r, vs);

        callOkValue(world.b.acct, 0, signedPlainNone(world));
        assertTrue(stateOf(world.b.acct) & G.MODE_PQ != 0);
        (address live, uint32 epoch,) = GlauxAccount(payable(world.b.acct)).module();
        assertEq(live, address(0));
        assertEq(epoch, 2);
        vm.expectRevert(G.NoModule.selector);
        account.policyState();
        vm.prank(ENTRYPOINT);
        assertEq(account.validateUserOp(op, bytes32(0), 0), 1);
        vm.prank(ENTRYPOINT);
        vm.expectRevert(G.NoModule.selector);
        account.executeUserOp(op, bytes32(0));
    }
}

contract ClassicalPolicyMigrationTest is Test {
    function test_realMigraClosesClassicalPolicy() public {
        address world = makeAddr("classical migration world");
        vm.etch(world, vm.getDeployedCode("GlauxClassicalPolicyModule.t.sol:ClassicalPolicyMigrationWorld"));
        ClassicalPolicyMigrationWorld(world).migrate();
    }
}

contract ClassicalPolicyDeploymentTest is Test {
    ClassicalPolicyConfig private config;

    function setUp() public {
        address verifier = deployCode("P256Verifier.sol:P256Verifier");
        config = ClassicalPolicyConfig(verifier, 1, 16, 1 hours, 1 days);
    }

    function test_contractSizes() public {
        Policy module = _deploy(config);
        uint256 runtime = address(module).code.length;
        uint256 initcode = _initcode(config).length;
        emit log_named_uint("Runtime bytes", runtime);
        emit log_named_uint("Initcode bytes", initcode);
        assertLe(runtime, 24_576);
        assertLe(initcode, 49_152);
    }

    function test_create2CodehashIndependentOfP256Precompile() public {
        bytes memory init = _initcode(config);
        uint256 snapshot = vm.snapshotState();
        vm.expectCall(address(0x100), "", 0);
        address first = _deployDeterministic(init);
        bytes32 runtimeHash = first.codehash;
        emit log_named_bytes32("CREATE2 runtime hash", runtimeHash);

        assertTrue(vm.revertToStateAndDelete(snapshot));
        vm.chainId(block.chainid + 1);
        // Toggle the answer at the native address without changing the verifier, deployer or salt.
        vm.mockCall(address(0x100), bytes(""), abi.encode(uint256(1)));
        address second = _deployDeterministic(init);
        assertEq(second, first);
        assertEq(second.codehash, runtimeHash);
        assertEq(Policy(second).P256_VERIFIER(), config.p256Verifier);
    }

    function _deployDeterministic(bytes memory init) private returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create2(0, add(init, 32), mload(init), 0)
        }
        assertGt(deployed.code.length, 0);
    }

    function test_constructorRejectsInvalidConfiguration() public {
        ClassicalPolicyConfig memory invalid = config;
        invalid.p256Verifier = address(0);
        _rejectConfig(invalid);
        invalid = config;
        invalid.maxFeeWei = 0;
        _rejectConfig(invalid);
        invalid = config;
        invalid.maxFeeWei = invalid.maxPeriodFeeWei + 1;
        _rejectConfig(invalid);
        invalid = config;
        invalid.maxPeriodFeeWei = uint256(type(uint192).max) + 1;
        _rejectConfig(invalid);
        invalid = config;
        invalid.delay = 1 hours - 1;
        _rejectConfig(invalid);
        invalid.delay = 30 days + 1;
        _rejectConfig(invalid);
        invalid = config;
        invalid.expiry = 0;
        _rejectConfig(invalid);
        invalid.expiry = 30 days + 1;
        _rejectConfig(invalid);
    }

    function _rejectConfig(ClassicalPolicyConfig memory invalid) private {
        bytes memory creation = _initcode(invalid);
        (address deployed, bytes32 error_) = _create(creation);
        assertEq(deployed, address(0));
        assertEq(bytes4(error_), Policy.InvalidConfig.selector);
    }

    function _deploy(ClassicalPolicyConfig memory valid) private returns (Policy) {
        (address deployed,) = _create(_initcode(valid));
        assertTrue(deployed != address(0));
        return Policy(deployed);
    }

    function _initcode(ClassicalPolicyConfig memory config_) private view returns (bytes memory) {
        return
            abi.encodePacked(
                vm.getCode("GlauxClassicalPolicyModule.sol:GlauxClassicalPolicyModule"), abi.encode(config_)
            );
    }

    function _create(bytes memory creation) private returns (address deployed, bytes32 error_) {
        assembly ("memory-safe") {
            deployed := create(0, add(creation, 32), mload(creation))
            if eq(returndatasize(), 4) {
                returndatacopy(0, 0, 4)
                error_ := mload(0)
            }
        }
    }
}
