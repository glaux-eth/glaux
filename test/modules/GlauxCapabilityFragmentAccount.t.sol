// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PackedUserOperation as LocalOp} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxCapabilityFragmentAccount as FragmentAccount} from "../../src/modules/GlauxCapabilityFragmentAccount.sol";
import {GlauxLeanSphincs160Verifier} from "../../src/modules/GlauxLeanSphincs160Verifier.sol";
import {GlauxCalendarShrincsVerifier as Calendar} from "../../src/modules/GlauxCalendarShrincsVerifier.sol";
import {LeanSphincs160Signer as Signer} from "./LeanSphincs160Signer.sol";

function checkTransferRuntime(bytes memory code) pure {
    // Skip the solc CBOR trailer and PUSH immediates, which are data.
    uint256 end = code.length - 2;
    end -= (uint256(uint8(code[end])) << 8) | uint8(code[end + 1]);
    require(end > 0 && code[end - 1] == 0xfe, "invalid trailer");
    for (uint256 i; i < end; ++i) {
        uint8 op = uint8(code[i]);
        require(op != 0xf4 && op != 0xf2 && op != 0xff && op != 0x5c && op != 0x5d, "forbidden runtime opcode");
        if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
    }
}

contract FragmentAsset {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    bool public fail;
    uint256 public extraDebit;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setBehavior(bool fail_, uint256 extra) external {
        fail = fail_;
        extraDebit = extra;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount + extraDebit;
        balanceOf[to] += amount;
        return !fail;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

/// Reports success and credits the recipient without lowering the sender's balance.
contract FragmentRebateAsset {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[to] += amount;
        return true;
    }
}

/// Holds ETH owed to an account. Anyone may push it there.
contract PushPayout {
    function release(address to) external {
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}

contract RefundReceiver {
    PushPayout private payout;

    function setPayout(PushPayout payout_) external {
        payout = payout_;
    }

    receive() external payable {
        if (address(payout) != address(0)) {
            // Keep the payment and mask it with ETH the payer was already owed.
            payout.release(msg.sender);
            return;
        }
        (bool ok,) = msg.sender.call{value: msg.value / 2}("");
        require(ok);
    }
}

contract FragmentPayoutAsset {
    mapping(address => uint256) public balanceOf;

    function transfer(address, uint256) external returns (bool) {
        Vm(address(uint160(uint256(keccak256("hevm cheat code"))))).deal(msg.sender, msg.sender.balance - 1);
        return true;
    }
}

contract UnderpayingAccount {
    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external pure returns (uint256) {
        return 0;
    }
}

contract GlauxCapabilityFragmentAccountTest is Test {
    EntryPoint internal constant ep = EntryPoint(payable(address(0xe4337)));
    address payable internal constant beneficiary = payable(address(0xb17));
    uint48 internal constant DAY = 20_000 days;
    uint48 internal constant START = DAY + 1 hours;
    uint128 internal constant FEE = 600_000 gwei;
    address internal constant RECIPIENT = address(0xa11ce);
    FragmentAsset internal constant token = FragmentAsset(address(0x70ce0));
    RefundReceiver internal constant receiver = RefundReceiver(payable(address(0xbeef)));
    FragmentAccount internal account;
    Signer.Key[3] internal guardians;

    function fixtures() internal view returns (string memory) {
        return vm.readFile("test/vectors/capability-fragments/calendar.json");
    }

    function fragment(string memory name) internal view returns (FragmentAccount.FragmentKey memory k) {
        bytes memory raw = vm.parseJsonBytes(fixtures(), string.concat(".", name, "Pub"));
        require(raw.length == 80);
        bytes20 p;
        bytes20 root;
        bytes20 fp;
        bytes20 fr;
        assembly ("memory-safe") {
            p := mload(add(raw, 32))
            root := mload(add(raw, 52))
            fp := mload(add(raw, 72))
            fr := mload(add(raw, 92))
        }
        k = FragmentAccount.FragmentKey(p, START - 6 hours, root, FragmentAccount.Key(fp, fr));
    }

    function setUp() public {
        vm.chainId(31337);
        vm.warp(START);
        // Run the official v0.7.0 constructor at the address bound into the signed vectors.
        deployCodeTo("EntryPoint.sol:EntryPoint", address(ep));
        vm.etch(address(token), type(FragmentAsset).runtimeCode);
        vm.etch(address(receiver), type(RefundReceiver).runtimeCode);
        FragmentAccount.Key[3] memory keys;
        for (uint256 i; i < 3; ++i) {
            Signer.generate(guardians[i], keccak256(abi.encode("Calendar test guardian", i)), false);
            keys[i] = FragmentAccount.Key(guardians[i].p, guardians[i].root);
        }
        FragmentAccount.FragmentKey[] memory roots = new FragmentAccount.FragmentKey[](2);
        roots[0] = fragment("asset");
        roots[1] = fragment("native");
        FragmentAccount.Policy[] memory policies = new FragmentAccount.Policy[](2);
        FragmentAccount.Limits memory gasLimits = FragmentAccount.Limits(FEE, 3 * FEE);
        policies[0] = FragmentAccount.Policy(
            address(token),
            1 days,
            keccak256(abi.encodePacked(address(token), RECIPIENT)),
            FragmentAccount.Limits(60, 100),
            gasLimits
        );
        policies[1] = FragmentAccount.Policy(
            address(0),
            1 days,
            keccak256(abi.encodePacked(address(0), address(receiver))),
            FragmentAccount.Limits(1 ether, 1.5 ether),
            gasLimits
        );
        // CREATE with a fixed deployer/nonce makes the signed sender independent of test ordering.
        vm.setNonce(address(0xcafe01), 1);
        vm.prank(address(0xcafe01));
        account = new FragmentAccount(address(ep), keys, roots, policies);
        vm.deal(address(account), 10 ether);
        token.mint(address(account), 1000);
    }

    function payment(uint72 lane, uint256 amount) internal pure returns (FragmentAccount.Transfer memory t) {
        t.lane = lane;
        t.windowStart = DAY;
        t.maxFee = FEE;
        if (uint8(lane) == 0) {
            t.target = address(token);
            t.data = abi.encodeCall(FragmentAsset.transfer, (RECIPIENT, amount));
        } else {
            t.target = address(receiver);
            t.value = amount;
        }
    }

    function unsignedOp(FragmentAccount.Transfer memory t, uint64 seq)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.nonce = (uint256(t.lane) << 64) | seq;
        op.callData = abi.encodeCall(FragmentAccount.execute, (t));
        op.accountGasLimits = bytes32((uint256(300_000) << 128) | 200_000);
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 1 gwei);
    }

    function signedOp(string memory name, FragmentAccount.Transfer memory t, uint64 seq)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = unsignedOp(t, seq);
        string memory json = fixtures();
        require(
            ep.getUserOpHash(op) == vm.parseJsonBytes32(json, string.concat(".", name, ".hash")), "Rust hash mismatch"
        );
        bytes memory sig = vm.parseJsonBytes(json, string.concat(".", name, ".sig"));
        require(sig.length == 2260 || sig.length == 6833);
        op.signature = bytes.concat(sig.length == 2260 ? bytes1(0x01) : bytes1(0x02), sig);
    }

    function first() internal view returns (PackedUserOperation memory) {
        return signedOp("asset0", payment(0, 40), 0);
    }

    function second() internal view returns (PackedUserOperation memory) {
        return signedOp("asset1", payment(0, 60), 1);
    }

    function backup() internal view returns (PackedUserOperation memory) {
        return signedOp("fallback0", payment(0, 40), 0);
    }

    function single(PackedUserOperation memory op) private pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    // Decode the official operation into the local type for direct validation tests.
    function local(PackedUserOperation memory op) private pure returns (LocalOp memory) {
        return abi.decode(abi.encode(op), (LocalOp));
    }

    function send(PackedUserOperation memory op) private {
        vm.expectEmit(true, true, true, false, address(account));
        emit FragmentAccount.Transferred(
            uint8(op.nonce >> 64), uint8(op.nonce >> 64) == 0 ? RECIPIENT : address(receiver), 0
        );
        ep.handleOps(single(op), beneficiary);
    }

    function executionReverts(PackedUserOperation memory op, bytes4 errorCode) private {
        bytes32 digest = ep.getUserOpHash(op);
        vm.expectEmit(address(ep));
        emit IEntryPoint.UserOperationRevertReason(digest, op.sender, op.nonce, abi.encodeWithSelector(errorCode));
        ep.handleOps(single(op), beneficiary);
    }

    function validationReverts(PackedUserOperation memory op, bytes4 errorCode) private {
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", abi.encodeWithSelector(errorCode)
            )
        );
        ep.handleOps(single(op), beneficiary);
    }

    function expired(PackedUserOperation memory op) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
        ep.handleOps(single(op), beneficiary);
    }

    function testFastAndPartialPrefund() public {
        ep.depositTo{value: FEE / 4}(address(account));
        send(first());
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.spent == 40 && c.fees == FEE && token.balanceOf(RECIPIENT) == 40);
        require(
            address(account).balance == 10 ether - 3 * FEE / 4
                && ep.balanceOf(address(account)) + beneficiary.balance == FEE
        );
        require(account.isLeafUsed(0, 1, 3, 0) && !account.isLeafUsed(1, 1, 3, 0));
    }

    function testFallbackAndSharedLimits() public {
        send(backup());
        require(!account.isLeafUsed(0, 1, 3, 0));
        send(second());
        executionReverts(signedOp("asset2", payment(0, 1), 2), FragmentAccount.OverEpochCap.selector);
        require(account.getClass(0).spent == 100 && account.getClass(0).fees == 3 * FEE);
        require(token.balanceOf(RECIPIENT) == 100 && account.isLeafUsed(0, 1, 3, 2));
    }

    function testRuntimeCalendar() public view {
        bytes memory code = address(account).code;
        require(code.length > 0);
        checkTransferRuntime(code);
        checkTransferRuntime(vm.getDeployedCode("GlauxLeanSphincs160Verifier.sol:GlauxLeanSphincs160Verifier"));
    }

    function testLeafReuseAndInvalidSignaturePrecedence() public {
        PackedUserOperation memory op = first();
        send(op);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(FragmentAccount.LeafAlreadyUsed.selector, uint16(1), uint8(3), uint16(0))
            )
        );
        ep.handleOps(single(op), beneficiary);
        op.signature[100] ^= 0x01;
        bytes32 digest = ep.getUserOpHash(op);
        vm.prank(address(ep));
        uint256 result = account.validateUserOp(local(op), digest, 0);
        require(result == 1 && account.getClass(0).fees == FEE);
    }

    function testPrefundFailureAndNonceRollback() public {
        vm.deal(address(account), FEE - 1);
        validationReverts(first(), FragmentAccount.BadFee.selector);
        require(!account.isLeafUsed(0, 1, 3, 0) && account.getClass(0).fees == 0);
        vm.deal(address(account), 10 ether);
        PackedUserOperation memory op = second();
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        ep.handleOps(single(op), beneficiary);
        require(!account.isLeafUsed(0, 1, 3, 1) && address(account).balance == 10 ether);
        send(first());
        send(op);
    }

    function testTokenRebateCannotHideSpend() public {
        vm.etch(address(token), type(FragmentRebateAsset).runtimeCode);
        executionReverts(signedOp("asset4", payment(0, 61), 0), FragmentAccount.OverTxCap.selector);
        send(second());
        require(token.balanceOf(address(account)) == 1000 && account.getClass(0).spent == 60);
        require(account.getClass(0).fees == 2 * FEE && token.balanceOf(RECIPIENT) == 60);
        require(account.isLeafUsed(0, 1, 3, 4));
    }

    function testTokenExtraDebit() public {
        token.setBehavior(false, 1);
        send(first());
        require(account.getClass(0).spent == 41);
        executionReverts(second(), FragmentAccount.OverTxCap.selector);
        require(token.balanceOf(RECIPIENT) == 40);
    }

    function testNativeInflowCannotMaskSpendOrFees() public {
        PushPayout payout = new PushPayout();
        vm.deal(address(payout), 2 ether);
        receiver.setPayout(payout);
        executionReverts(signedOp("native0", payment(1, 1 ether), 0), FragmentAccount.OverTxCap.selector);
        require(address(payout).balance == 2 ether && address(receiver).balance == 0);
        uint256 refund = ep.balanceOf(address(account));
        send(signedOp("native1", payment(1, 0.9 ether), 1));
        require(
            address(account).balance == 11.1 ether - 2 * FEE + refund
                && account.getClass(1).spent == 0.9 ether + 2 * FEE
        );
        executionReverts(signedOp("native2", payment(1, 0.9 ether), 2), FragmentAccount.OverEpochCap.selector);
        require(address(receiver).balance == 0.9 ether && account.getClass(1).fees == 3 * FEE);
        require(account.isLeafUsed(1, 1, 3, 0) && !account.isLeafUsed(0, 1, 3, 0));
    }

    function testDepositGasCapAndFeeBinding() public {
        PackedUserOperation memory op = first();
        op.preVerificationGas++;
        validationReverts(op, FragmentAccount.BadFee.selector);
        ep.depositTo{value: 4 * FEE}(address(account));
        send(first());
        send(second());
        executionReverts(signedOp("asset2", payment(0, 1), 2), FragmentAccount.OverEpochCap.selector);
        validationReverts(signedOp("asset3", payment(0, 1), 3), FragmentAccount.OverEpochCap.selector);
        require(!account.isLeafUsed(0, 1, 3, 3) && account.getClass(0).fees == 3 * FEE);
        require(ep.balanceOf(address(account)) + beneficiary.balance == 4 * FEE && address(account).balance == 10 ether);
    }

    function testOnlyEntryPointAndCanonicalOperation() public {
        PackedUserOperation memory op = first();
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.OnlyEntryPoint.selector));
        account.validateUserOp(local(op), 0, 0);
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.OnlyEntryPoint.selector));
        account.execute(payment(0, 40));
        op.nonce = 1 << 64;
        validationReverts(op, FragmentAccount.BadOperation.selector);
        op.nonce = 0;
        // The official EntryPoint rejects a malformed paymaster before calling the account.
        op.paymasterAndData = hex"12";
        vm.prank(address(ep));
        vm.expectRevert(FragmentAccount.BadOperation.selector);
        account.validateUserOp(local(op), 0, 0);
        op.paymasterAndData = "";
        op.callData = bytes.concat(op.callData, hex"00");
        validationReverts(op, FragmentAccount.BadOperation.selector);
        FragmentAccount.Transfer memory t = payment(0, 40);
        t.data = abi.encodeCall(FragmentAsset.approve, (RECIPIENT, 40));
        validationReverts(unsignedOp(t, 0), FragmentAccount.BadOperation.selector);
        t.data = abi.encodeCall(FragmentAsset.transfer, (address(0xbad), 40));
        validationReverts(unsignedOp(t, 0), FragmentAccount.BadTarget.selector);
    }

    function invalid(PackedUserOperation memory op) private {
        bytes32 digest = ep.getUserOpHash(op);
        vm.prank(address(ep));
        require(account.validateUserOp(local(op), digest, FEE) == 1, "signature failure");
        require(!account.isLeafUsed(0, 1, 3, 0) && account.getClass(0).fees == 0);
        require(address(account).balance == 10 ether && ep.balanceOf(address(account)) == 0);
    }

    function flip(PackedUserOperation memory op, uint256 at) private {
        op.signature[at] ^= 0x01;
        invalid(op);
        op.signature[at] ^= 0x01;
    }

    function testInvalidCalendarCoordinatesAndPadding() public {
        PackedUserOperation memory op = first();
        op.signature[2] = 0x20;
        op.signature[3] = 0; // epoch 8192
        invalid(op);
        op = first();
        op.signature[4] = 0x08;
        invalid(op);
        op.signature[4] = 0x03;
        op.signature[5] = 0x80; // leaf 32768
        invalid(op);
        flip(first(), 7);
    }

    function testInvalidModesAndLengths() public {
        PackedUserOperation memory op = first();
        op.signature[0] = 0x02;
        invalid(op);
        op.signature = "";
        invalid(op);
        op = backup();
        op.signature = bytes.concat(op.signature, hex"00");
        invalid(op);
        flip(first(), 1);
        flip(backup(), 1);
        flip(backup(), 0);
    }

    function testTamperedProofsAndCommitments() public {
        PackedUserOperation memory op = first();
        flip(op, 100);
        flip(op, 1050);
        flip(op, 2000);
        flip(op, 2260);
        op = backup();
        flip(op, 2);
        flip(op, 42);
        flip(op, 200);
        flip(op, 6833);
    }

    function testCrossChainAndNonceReplay() public {
        PackedUserOperation memory fast = first();
        PackedUserOperation memory slow = backup();
        vm.chainId(1);
        invalid(fast);
        invalid(slow);
        vm.chainId(31337);
        fast.nonce++;
        invalid(fast);
        slow.nonce++;
        invalid(slow);
    }

    function testCalendarWindowAndRollback() public {
        vm.warp(START - 1);
        expired(first());
        vm.warp(START + 6 hours + 10 minutes + 1);
        expired(first());
        require(!account.isLeafUsed(0, 1, 3, 0) && account.getClass(0).fees == 0);
        vm.warp(START + 6 hours + 10 minutes);
        send(first());
    }

    function testFallbackWindowRollover() public {
        send(first());
        FragmentAccount.Transfer memory t = payment(0, 60);
        t.windowStart += 1 days;
        PackedUserOperation memory next = signedOp("fallback2", t, 1);
        vm.warp(DAY + 1 days - 1);
        expired(next);
        vm.warp(DAY + 1 days);
        expired(signedOp("fallback1", payment(0, 60), 1));
        send(next);
        require(account.getClass(0).spent == 60 && account.getClass(0).fees == FEE);
        require(account.isLeafUsed(0, 1, 3, 0));
    }

    function atWindow(string memory name, uint256 amount, uint48 offset, uint64 seq)
        private
        view
        returns (PackedUserOperation memory)
    {
        FragmentAccount.Transfer memory t = payment(0, amount);
        t.windowStart += offset;
        return signedOp(name, t, seq);
    }

    function testRollingBoundaryRejectsBurstAndCarriesFees() public {
        vm.warp(DAY + 1 days - 1);
        send(atWindow("fallback3", 60, 0, 0));
        vm.warp(DAY + 1 days + 1);
        executionReverts(atWindow("fallback4", 50, 1 days, 1), FragmentAccount.OverEpochCap.selector);
        require(token.balanceOf(RECIPIENT) == 60);
        send(atWindow("fallback8", 1, 1 days, 2));
        validationReverts(atWindow("fallback9", 1, 1 days, 3), FragmentAccount.OverEpochCap.selector);
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.prevFees == FEE && c.fees == 2 * FEE && c.prevSpent == 60 && c.spent == 1);
    }

    function testRollingReleasesOnlyOldestWindow() public {
        vm.warp(DAY + 1 days - 1);
        send(atWindow("fallback3", 60, 0, 0));
        vm.warp(DAY + 1 days);
        send(atWindow("fallback5", 40, 1 days, 1));
        vm.warp(DAY + 2 days);
        send(atWindow("fallback6", 60, 2 days, 2));
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.prevSpent == 40 && c.spent == 60 && c.prevFees == FEE && c.fees == FEE);
        require(token.balanceOf(RECIPIENT) == 160);
    }

    function testRollingSkipsIdleWindow() public {
        send(atWindow("fallback3", 60, 0, 0));
        vm.warp(DAY + 2 days);
        send(atWindow("fallback7", 60, 2 days, 1));
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.prevSpent == 0 && c.prevFees == 0 && c.spent == 60 && c.fees == FEE);
    }

    function endorse(uint8 i, FragmentAccount.FragmentKey memory key)
        private
        view
        returns (FragmentAccount.Endorsement memory)
    {
        bytes32 digest = account.rotationDigest(0, key);
        return FragmentAccount.Endorsement(i, Signer.sign(guardians[i], 0, digest, account.ROTATE_TAG()));
    }

    function testRotatePreservesBudgetAndSeparatesLanes() public {
        send(first());
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        bytes32 sibling = keccak256(abi.encode(account.getClass(1)));
        account.rotateClassRoot(0, next, endorse(0, next), endorse(2, next));
        require(keccak256(abi.encode(account.getClass(1))) == sibling);
        validationReverts(second(), FragmentAccount.StaleEpoch.selector);
        validationReverts(signedOp("fallback1", payment(0, 60), 1), FragmentAccount.StaleEpoch.selector);
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.StaleEpoch.selector));
        account.execute(payment(0, 60));
        require(account.isLeafUsed(0, 1, 3, 0) && !account.isLeafUsed(256, 1, 3, 0));
        send(signedOp("fresh0", payment(256, 60), 0));
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.classEpoch == 1 && c.spent == 100 && c.fees == 2 * FEE);
        require(account.isLeafUsed(256, 1, 3, 0));
    }

    function testSpendingWindowClipsCalendarGrace() public {
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        next.calendarStart = DAY + 12 hours; // epoch 1 starts at 18:00
        account.rotateClassRoot(0, next, endorse(0, next), endorse(1, next));
        PackedUserOperation memory op = signedOp("fresh0", payment(256, 60), 0);
        vm.warp(DAY + 1 days);
        expired(op);
        vm.warp(DAY + 1 days - 1);
        send(op);
    }

    function testDisjointWindowsRevertWithoutBurningLeaf() public {
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        next.calendarStart = DAY + 1 days;
        account.rotateClassRoot(0, next, endorse(0, next), endorse(1, next));
        validationReverts(signedOp("fresh0", payment(256, 60), 0), FragmentAccount.BadWindow.selector);
        require(!account.isLeafUsed(256, 1, 3, 0));
    }

    function testQuorumBindsBothKeysAndEpoch() public {
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        FragmentAccount.Endorsement memory a = endorse(1, next);
        FragmentAccount.Endorsement memory b = endorse(2, next);
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.InvalidQuorum.selector));
        account.rotateClassRoot(0, next, a, a);
        next.leanSphincsPk.root ^= bytes20(bytes1(0x01));
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.InvalidQuorum.selector));
        account.rotateClassRoot(0, next, a, b);
        next = fragment("fresh");
        account.rotateClassRoot(0, next, a, b);
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.InvalidQuorum.selector));
        account.rotateClassRoot(0, next, a, b);
    }

    function testRevokeAndRejectRetiredRoots() public {
        FragmentAccount.FragmentKey memory zero;
        account.rotateClassRoot(0, zero, endorse(0, zero), endorse(1, zero));
        validationReverts(first(), FragmentAccount.ClassDisabled.selector);
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        next.calendarRoot = fragment("asset").calendarRoot;
        rejectKey(next);
        next = fragment("fresh");
        next.leanSphincsPk = fragment("asset").leanSphincsPk;
        rejectKey(next);
    }

    function rejectKey(FragmentAccount.FragmentKey memory next) private {
        FragmentAccount.Endorsement memory a = endorse(0, next);
        FragmentAccount.Endorsement memory b = endorse(1, next);
        vm.expectRevert(abi.encodeWithSelector(FragmentAccount.InvalidConfig.selector));
        account.rotateClassRoot(0, next, a, b);
    }

    function settled(address sender, uint256 count) private {
        require(ep.getNonce(sender, 0) == count);
        uint256 paid = beneficiary.balance;
        require(paid % 1 gwei == 0);
        emit log_named_uint("bundle billed gas", paid / 1 gwei);
        require(paid > count * 100_000 gwei && paid < count * FEE);
        require(ep.balanceOf(sender) + paid == count * FEE);
        require(address(ep).balance == ep.balanceOf(sender));
    }

    function testHandleOpsFastFullPrefund() public {
        PackedUserOperation[] memory ops = single(first());
        assertEq(ops[0].signature.length, 2261);
        assertEq(abi.encodeCall(IEntryPoint.handleOps, (ops, beneficiary)).length, 3268);
        ep.handleOps(ops, beneficiary);
        settled(address(account), 1);
        require(token.balanceOf(RECIPIENT) == 40 && address(account).balance == 10 ether - FEE);
    }

    function testHandleOpsBundlePartialDeposit() public {
        ep.depositTo{value: FEE / 4}(address(account));
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = first();
        ops[1] = second(); // generated after restarting the persistent signer
        require(abi.encodeCall(IEntryPoint.handleOps, (single(ops[1]), beneficiary)).length == 3268);
        ep.handleOps(ops, beneficiary);
        settled(address(account), 2);
        require(address(account).balance == 10 ether - 2 * FEE + FEE / 4);
        require(token.balanceOf(RECIPIENT) == 100 && account.getClass(0).fees == 2 * FEE);
        require(account.isLeafUsed(0, 1, 3, 0) && account.isLeafUsed(0, 1, 3, 1));
    }

    function testHandleOpsFallbackFundedAndReplay() public {
        ep.depositTo{value: FEE}(address(account));
        PackedUserOperation[] memory ops = single(backup());
        assertEq(ops[0].signature.length, 6834);
        assertEq(abi.encodeCall(IEntryPoint.handleOps, (ops, beneficiary)).length, 7844);
        ep.handleOps(ops, beneficiary);
        settled(address(account), 1);
        require(token.balanceOf(RECIPIENT) == 40 && address(account).balance == 10 ether);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        ep.handleOps(ops, beneficiary);
        settled(address(account), 1);
    }

    function testHandleOpsExecutionRevertPaysAndConsumesNonce() public {
        ep.handleOps(single(signedOp("asset4", payment(0, 61), 0)), beneficiary);
        settled(address(account), 1);
        FragmentAccount.Class memory c = account.getClass(0);
        require(c.spent == 0 && c.fees == FEE && token.balanceOf(RECIPIENT) == 0 && account.isLeafUsed(0, 1, 3, 4));
    }

    function testHandleOpsInvalidSecondRollsBackBundle() public {
        ep.depositTo{value: 2 * FEE}(address(account));
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = first();
        ops[1] = second();
        ops[1].signature[100] ^= 0x01;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        ep.handleOps(ops, beneficiary);
        require(!account.isLeafUsed(0, 1, 3, 0) && account.getClass(0).fees == 0);
        require(ep.balanceOf(address(account)) == 2 * FEE && ep.getNonce(address(account), 0) == 0);
        require(token.balanceOf(RECIPIENT) == 0 && beneficiary.balance == 0);
    }

    function testHandleOpsValidityBounds() public {
        PackedUserOperation[] memory ops = single(first());
        for (uint256 i; i < 2; ++i) {
            vm.warp(i == 0 ? START - 1 : START + 6 hours + 10 minutes + 1);
            vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA22 expired or not due"));
            ep.handleOps(ops, beneficiary);
            require(!account.isLeafUsed(0, 1, 3, 0) && address(account).balance == 10 ether);
        }
        vm.warp(START + 6 hours + 10 minutes);
        ep.handleOps(ops, beneficiary);
        settled(address(account), 1);
    }

    function testHandleOpsRejectsMissingPrefund() public {
        PackedUserOperation[] memory ops = single(first());
        ops[0].sender = address(new UnderpayingAccount());
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA21 didn't pay prefund"));
        ep.handleOps(ops, beneficiary);
    }

    // Class zero starts at keccak256(abi.encode(uint256(0), uint256(6))).
    // For the first fast fixture, epoch 1, replica 3, leaf 0 uses bitmap word 11 << 7.
    function checkSlots(address sender, bool fast) private view {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(sender);
        uint256 base = uint256(keccak256(abi.encode(uint256(0), uint256(6))));
        bytes32 bitmap = keccak256(abi.encode(uint256(11 << 7), uint256(8)));
        bool burned;
        require(reads.length != 0 && writes.length != 0, "missing validation storage");
        for (uint256 i; i < reads.length; ++i) {
            uint256 slot = uint256(reads[i]);
            require((fast && reads[i] == bitmap) || (slot >= base && slot < base + 12), "unexpected read");
        }
        for (uint256 i; i < writes.length; ++i) {
            if (fast && writes[i] == bitmap) {
                burned = true;
                continue;
            }
            uint256 offset = uint256(writes[i]) - base;
            require(offset == 5 || offset == 10 || offset == 11, "unexpected write");
        }
        require(burned == fast, "bitmap access");
    }

    function checkValidation(PackedUserOperation memory op, bool fast, uint256 missing) private {
        if (missing == 0) ep.depositTo{value: FEE}(op.sender);
        bytes32 digest = ep.getUserOpHash(op);
        LocalOp memory request = local(op);
        bool tracing;
        // Forge 1.7.1 only initializes its step tracer at -vvv. In ordinary runs
        // trap forbidden opcodes in place, preserving PUSH data and jump offsets.
        try vm.startDebugTraceRecording() {
            tracing = true;
        } catch {
            bytes memory code = op.sender.code;
            for (uint256 pc; pc < code.length; ++pc) {
                uint8 opcode = uint8(code[pc]);
                if (opcode >= 0x60 && opcode <= 0x7f) pc += opcode - 0x5f;
                else if (forbidden(opcode) || (opcode == 0x5a && code[pc + 1] != 0xf1)) code[pc] = 0xfe;
            }
            vm.etch(op.sender, code);
        }
        vm.record();
        vm.prank(address(ep));
        uint256 data = account.validateUserOp(request, digest, missing);
        if (tracing) checkSteps(vm.stopAndReturnDebugTraceRecording(), op.sender, missing);
        assertEq(data >> 208, fast ? START : DAY);
        assertEq(uint48(data >> 160), fast ? START + 6 hours + 10 minutes : DAY + 1 days - 1);
        require(uint160(data) == 0 && ep.balanceOf(op.sender) == FEE);
        checkSlots(op.sender, fast);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(token));
        require(reads.length + writes.length == 0, "asset storage in validation");
    }

    function forbidden(uint8 code) private pure returns (bool) {
        // BALANCE, SELFBALANCE, transaction/block context, external code,
        // transient storage, creation and calls other than the prefund CALL.
        return code == 0x31 || code == 0x32 || (code >= 0x3a && code <= 0x3c) || (code >= 0x3f && code <= 0x4b)
            || code == 0x5c || code == 0x5d || (code >= 0xf0 && code != 0xf1 && code != 0xf3);
    }

    function checkSteps(Vm.DebugStep[] memory steps, address sender, uint256 missing) private {
        uint256 calls;
        uint256 stores;
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory step = steps[i];
            if (step.contractAddr != sender) continue;
            uint8 code = step.opcode;
            require(!step.isOutOfGas && !forbidden(code), "forbidden opcode or OOG");
            if (code == 0x55) ++stores;
            if (code == 0x5a) require(steps[i + 1].opcode == 0xf1, "GAS outside CALL");
            if (code == 0xf1) {
                ++calls;
                require(
                    address(uint160(step.stack[1])) == address(ep) && step.stack[2] == missing && step.stack[4] == 0,
                    "unexpected call"
                );
            }
        }
        require(calls == (missing == 0 ? 0 : 1) && stores > 0, "missing account trace");
        emit log_named_uint("validation trace steps", steps.length);
    }

    function testERC7562FastValidation() public {
        checkValidation(first(), true, FEE);
    }

    function testERC7562FastFundedValidation() public {
        checkValidation(first(), true, 0);
    }

    function testERC7562FallbackValidation() public {
        checkValidation(backup(), false, FEE);
    }

    function testERC7562FallbackFundedValidation() public {
        checkValidation(backup(), false, 0);
    }

    function testFastNextBitmapWord() public {
        send(first());
        send(signedOp("asset5", payment(0, 40), 1));
        assertTrue(account.isLeafUsed(0, 1, 3, 0));
        assertTrue(account.isLeafUsed(0, 1, 3, 256));
    }

    function testStandaloneVerifierFallback() public {
        GlauxLeanSphincs160Verifier verifier = new GlauxLeanSphincs160Verifier();
        PackedUserOperation memory op = backup();
        bytes memory raw = vm.parseJsonBytes(fixtures(), ".fallback0.sig");
        bytes memory pk = vm.parseJsonBytes(fixtures(), ".assetPub");
        bytes memory msg40 = abi.encodePacked("CALSHR01", ep.getUserOpHash(op));
        this.checkStandalone(verifier, pk, msg40, raw);
    }

    function checkStandalone(
        GlauxLeanSphincs160Verifier verifier,
        bytes calldata pk,
        bytes calldata msg40,
        bytes calldata raw
    ) external pure {
        require(verifier.verify(pk[40:], msg40, raw[61:]));
        (bool valid, uint256 cls) = verifier.verifyFragment(pk[40:], msg40, raw[61:], 10, 0);
        require(valid && cls == 0);
        require(!verifier.verify(pk[40:], msg40, raw[62:]));
    }

    // Shared with the SDK to pin the ABI independently of its encoder.
    function testSdkParity() public view {
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        assertEq(account.rotationDigest(0, next), 0x5a311e629eb629d9a2a90244904c70796e68a78a42583f1a376d65c625f96c0a);
        FragmentAccount.Endorsement memory a = FragmentAccount.Endorsement(0, new bytes(6772));
        FragmentAccount.Endorsement memory b = FragmentAccount.Endorsement(2, new bytes(6772));
        for (uint256 i; i < 6772; ++i) {
            a.signature[i] = 0x11;
            b.signature[i] = 0x22;
        }
        assertEq(
            keccak256(abi.encodeCall(FragmentAccount.rotateClassRoot, (0, next, a, b))),
            0x6c71207923a8900d3341e2af8c189f4e155cbe7fc2781e34c2a644bb6687470d
        );
        FragmentAccount.Transfer memory t = payment(0, 40);
        t.proof = new bytes32[](2);
        t.proof[0] = keccak256(abi.encodePacked(address(token), address(0xbeef)));
        t.proof[1] = keccak256(abi.encodePacked(address(token), address(0x1234)));
        bytes32 leaf = keccak256(abi.encodePacked(address(token), RECIPIENT));
        bytes32 parent = keccak256(abi.encode(t.proof[0], leaf));
        assertEq(
            keccak256(abi.encode(parent, t.proof[1])),
            0x6dad05ebcb9251ec24acdb47ae4c9cbb08cc3f89802bdce44a7c131cea26e91c
        );
        assertEq(
            keccak256(abi.encodeCall(FragmentAccount.execute, (t))),
            0x63d1311496825e633458e341bbd6774790111b299013dfc08590cc4b69b52254
        );
    }

    function constructorInputs()
        private
        view
        returns (
            FragmentAccount.Key[3] memory keys,
            FragmentAccount.FragmentKey[] memory roots,
            FragmentAccount.Policy[] memory policies
        )
    {
        for (uint256 i; i < 3; ++i) {
            keys[i] = FragmentAccount.Key(guardians[i].p, guardians[i].root);
        }
        roots = new FragmentAccount.FragmentKey[](1);
        roots[0] = fragment("asset");
        policies = new FragmentAccount.Policy[](1);
        policies[0] = account.getClass(0).policy;
    }

    function withPolicy(bytes32 root, uint128 maxPerTx, uint128 epochCap) private returns (FragmentAccount other) {
        (
            FragmentAccount.Key[3] memory keys,
            FragmentAccount.FragmentKey[] memory roots,
            FragmentAccount.Policy[] memory policies
        ) = constructorInputs();
        policies[0].allowedTargetsRoot = root;
        policies[0].spend = FragmentAccount.Limits(maxPerTx, epochCap);
        other = new FragmentAccount(address(ep), keys, roots, policies);
        token.mint(address(other), 1 << 129);
    }

    // Window zero is the initial state, so execution can be checked without a signature for this sender.
    function executeAs(
        FragmentAccount other,
        address recipient,
        uint256 amount,
        bytes32[] memory proof,
        bytes4 errorCode
    ) private {
        FragmentAccount.Transfer memory t = payment(0, amount);
        t.windowStart = 0;
        t.data = abi.encodeCall(FragmentAsset.transfer, (recipient, amount));
        t.proof = proof;
        uint256 beforeBalance = token.balanceOf(recipient);
        vm.prank(address(ep));
        if (errorCode != bytes4(0)) vm.expectRevert(errorCode);
        other.execute(t);
        assertEq(token.balanceOf(recipient) - beforeBalance, errorCode == bytes4(0) ? amount : 0);
    }

    /// The root and proofs are those of the SDK for RECIPIENT, 0xbeef and 0x1234.
    function testMerkleAllowlistAcceptsSdkProofs() public {
        bytes32 root = 0x6dad05ebcb9251ec24acdb47ae4c9cbb08cc3f89802bdce44a7c131cea26e91c;
        FragmentAccount other = withPolicy(root, 60, 100);
        bytes32 leaf = keccak256(abi.encodePacked(address(token), RECIPIENT));
        bytes32[] memory proof = new bytes32[](2);
        proof[0] = keccak256(abi.encodePacked(address(token), address(0xbeef)));
        proof[1] = keccak256(abi.encodePacked(address(token), address(0x1234)));
        bytes32[] memory promoted = new bytes32[](1);
        promoted[0] = keccak256(abi.encode(proof[0], leaf));

        executeAs(other, RECIPIENT, 20, proof, bytes4(0));
        executeAs(other, address(0x1234), 20, promoted, bytes4(0));
        require(other.getClass(0).spent == 40);

        executeAs(other, address(0xbad), 20, proof, FragmentAccount.BadTarget.selector);
        executeAs(other, RECIPIENT, 20, promoted, FragmentAccount.BadTarget.selector);
        executeAs(other, RECIPIENT, 20, new bytes32[](0), FragmentAccount.BadTarget.selector);
        proof[1] ^= bytes32(uint256(1));
        executeAs(other, RECIPIENT, 20, proof, FragmentAccount.BadTarget.selector);
        require(other.getClass(0).spent == 40);
    }

    function testZeroAndMaximumSpendingLimits() public {
        bytes32 root = keccak256(abi.encodePacked(address(token), RECIPIENT));
        bytes32[] memory proof = new bytes32[](0);
        executeAs(withPolicy(root, 0, 100), RECIPIENT, 1, proof, FragmentAccount.OverTxCap.selector);
        executeAs(withPolicy(root, 60, 0), RECIPIENT, 1, proof, FragmentAccount.OverEpochCap.selector);
        uint128 max = type(uint128).max;
        FragmentAccount other = withPolicy(root, max, max);
        // No configurable limit admits an amount above uint128, which the SDK refuses to encode.
        executeAs(other, RECIPIENT, uint256(max) + 1, proof, FragmentAccount.OverTxCap.selector);
        executeAs(other, RECIPIENT, max, proof, bytes4(0));
        executeAs(other, RECIPIENT, 1, proof, FragmentAccount.OverEpochCap.selector);
    }

    function testQuorumRejectsUnknownSignerAndCrossDomainReplay() public {
        FragmentAccount.FragmentKey memory next = fragment("fresh");
        FragmentAccount.Endorsement memory a = endorse(0, next);
        FragmentAccount.Endorsement memory b = endorse(1, next);
        b.signer = 3;
        vm.expectRevert(FragmentAccount.InvalidQuorum.selector);
        account.rotateClassRoot(0, next, a, b);
        b.signer = 2; // a valid signature from another guardian
        vm.expectRevert(FragmentAccount.InvalidQuorum.selector);
        account.rotateClassRoot(0, next, a, b);
        b.signer = 1;
        vm.expectRevert(FragmentAccount.InvalidQuorum.selector);
        account.rotateClassRoot(1, next, a, b);
        vm.chainId(1);
        vm.expectRevert(FragmentAccount.InvalidQuorum.selector);
        account.rotateClassRoot(0, next, a, b);
        vm.chainId(31337);
        account.rotateClassRoot(0, next, a, b);
        require(account.getClass(0).classEpoch == 1 && account.getClass(1).classEpoch == 0);
    }

    function testInvalidConstructorArguments() public {
        (
            FragmentAccount.Key[3] memory keys,
            FragmentAccount.FragmentKey[] memory roots,
            FragmentAccount.Policy[] memory policies
        ) = constructorInputs();
        vm.expectRevert(FragmentAccount.InvalidConfig.selector);
        new FragmentAccount(address(0), keys, roots, policies);
        policies[0].epochDuration = 0;
        vm.expectRevert(FragmentAccount.InvalidConfig.selector);
        new FragmentAccount(address(ep), keys, roots, policies);
        policies[0] = account.getClass(0).policy;
        roots[0].calendarRoot = Calendar.DISABLED_CALENDAR_ROOT;
        vm.expectRevert(FragmentAccount.InvalidConfig.selector);
        new FragmentAccount(address(ep), keys, roots, policies);
        roots[0] = fragment("asset");
        keys[0].root = 0;
        vm.expectRevert(FragmentAccount.InvalidConfig.selector);
        new FragmentAccount(address(ep), keys, roots, policies);
    }

    function testInvalidRotationAndBitmapCoordinates() public {
        FragmentAccount.FragmentKey memory next;
        FragmentAccount.Endorsement memory empty;
        vm.expectRevert(FragmentAccount.InvalidConfig.selector);
        account.rotateClassRoot(2, next, empty, empty);
        next.calendarStart = 1;
        rejectKey(next);
        assertFalse(account.isLeafUsed(0, 8192, 0, 0));
        assertFalse(account.isLeafUsed(0, 0, 8, 0));
        assertFalse(account.isLeafUsed(0, 0, 0, 32768));
    }

    function testRejectMalformedRecipientsAndWindow() public {
        FragmentAccount.Transfer memory t = payment(1, 0);
        t.data = hex"01";
        validationReverts(unsignedOp(t, 0), FragmentAccount.BadOperation.selector);
        t = payment(0, 40);
        t.data[4] = 0x01;
        validationReverts(unsignedOp(t, 0), FragmentAccount.BadOperation.selector);
        t = payment(0, 40);
        t.proof = new bytes32[](9);
        validationReverts(unsignedOp(t, 0), FragmentAccount.BadTarget.selector);
        t = payment(0, 40);
        vm.prank(address(ep));
        vm.expectRevert(FragmentAccount.BadWindow.selector);
        account.execute(t);
    }

    function testValidationRejectsUnalignedAndUnboundedWindows() public {
        PackedUserOperation memory op = backup();
        bytes32 digest = ep.getUserOpHash(op);
        // Supply the fixture digest directly to isolate window checks from EntryPoint hashing.
        FragmentAccount.Transfer memory t = payment(0, 40);
        ++t.windowStart;
        op.callData = abi.encodeCall(FragmentAccount.execute, (t));
        vm.prank(address(ep));
        vm.expectRevert(FragmentAccount.BadWindow.selector);
        account.validateUserOp(local(op), digest, 0);
        (
            FragmentAccount.Key[3] memory keys,
            FragmentAccount.FragmentKey[] memory roots,
            FragmentAccount.Policy[] memory policies
        ) = constructorInputs();
        policies[0].epochDuration = 1;
        FragmentAccount shortWindow = new FragmentAccount(address(ep), keys, roots, policies);
        t.windowStart = 0;
        op.sender = address(shortWindow);
        op.callData = abi.encodeCall(FragmentAccount.execute, (t));
        vm.prank(address(ep));
        vm.expectRevert(FragmentAccount.BadWindow.selector);
        shortWindow.validateUserOp(local(op), digest, 0);
    }

    function testFalseReturnAndUnexpectedNativeDebit() public {
        token.setBehavior(true, 0);
        executionReverts(first(), FragmentAccount.TransferFailed.selector);
        assertEq(token.balanceOf(RECIPIENT), 0);
        vm.etch(address(token), type(FragmentPayoutAsset).runtimeCode);
        // A token cannot spend the account's ETH via this call. Model the
        // unexpected balance change at the transfer boundary with a test double.
        executionReverts(second(), FragmentAccount.TransferFailed.selector);
    }

    function testCalendarRejectsReservedRootsAndZeroParameters() public view {
        assertFalse(Calendar.enabled(0));
        assertFalse(Calendar.enabled(Calendar.DISABLED_CALENDAR_ROOT));
        this.zeroParameters(first().signature);
    }

    function zeroParameters(bytes calldata sig) external pure {
        (bool valid,,,) = Calendar.verify(0, bytes20("commitment"), 0, sig[1:]);
        require(!valid);
    }

    function testStandaloneVerifierInvalidProfilesAndPaths() public {
        GlauxLeanSphincs160Verifier verifier = new GlauxLeanSphincs160Verifier();
        PackedUserOperation memory op = backup();
        bytes memory raw = vm.parseJsonBytes(fixtures(), ".fallback0.sig");
        bytes memory pk = vm.parseJsonBytes(fixtures(), ".assetPub");
        bytes memory msg40 = abi.encodePacked("CALSHR01", ep.getUserOpHash(op));
        this.invalidStandalone(verifier, pk, msg40, raw);
        flip(op, 62 + 4664);
        flip(op, 62 + 5568);
    }

    function invalidStandalone(
        GlauxLeanSphincs160Verifier verifier,
        bytes calldata pk,
        bytes calldata msg40,
        bytes calldata raw
    ) external pure {
        require(!verifier.verify(pk, msg40, raw[61:]));
        (bool valid,) = verifier.fragmentClass(pk[40:], msg40, raw[61:], 10, 11);
        require(!valid);
        (valid,) = verifier.fragmentClass(pk[40:], msg40, raw[62:], 10, 0);
        require(!valid);
        (valid,) = verifier.verifyFragment(pk[40:], msg40, raw[61:], 0, 0);
        require(!valid);
        (valid,) = verifier.verifyFragment(pk[40:], msg40, raw[62:], 10, 0);
        require(!valid);
    }

    function testAutomatedSignatureOutsideStandardProfile() public {
        GlauxLeanSphincs160Verifier verifier = new GlauxLeanSphincs160Verifier();
        Signer.generate(guardians[0], keccak256("automated profile test"), true);
        bytes memory pk = abi.encodePacked(guardians[0].p, guardians[0].root);
        bytes32 digest = keccak256("profile");
        bytes8 tag = bytes8("CFRG4KEY");
        bytes memory sig = Signer.sign(guardians[0], 4, digest, tag);
        bytes memory msg40 = abi.encodePacked(digest, tag);
        (bool valid,) = verifier.verifyFragment(pk, msg40, sig, 20, 0);
        assertTrue(valid);
        (valid,) = verifier.verifyFragment(pk, msg40, sig, 10, 0);
        assertFalse(valid);
    }
}
