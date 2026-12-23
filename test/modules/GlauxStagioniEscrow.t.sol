// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {GlauxStagioniEscrow} from "../../src/modules/GlauxStagioniEscrow.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {BBirth, BirthKit} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";

contract StagioniToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        allowance[from][msg.sender] -= value;
        return _transfer(from, to, value);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        return _transfer(msg.sender, to, value);
    }

    function _transfer(address from, address to, uint256 value) private returns (bool) {
        balanceOf[from] -= value;
        balanceOf[to] += value;
        return true;
    }
}

abstract contract StagioniFixture is Test {
    uint64 internal constant START = 1_800_000_000;
    uint64 internal constant W = 30 days;
    uint64 internal constant FIRST = 540 days;
    bytes32 internal constant SALT = keccak256("test only");
    address internal constant HEIR = address(0xBEEF);
    address internal constant ETH = address(0);
    GlauxStagioniEscrow internal escrow;
    StagioniToken internal token;

    // Expected fork for the opcode probe. The Foundry profile selects the actual EVM.
    function forkName() internal view returns (string memory) {
        string memory path = vm.envOr("FOUNDRY_CONFIG", string("foundry.toml"));
        return keccak256(bytes(path)) == keccak256("foundry.osaka.toml") ? "osaka" : "prague";
    }

    function setUp() public {
        vm.warp(START);
        escrow = new GlauxStagioniEscrow(W);
        token = new StagioniToken();
        token.mint(address(this), 100 ether);
        token.approve(address(escrow), 100 ether);
        vm.deal(address(this), 100 ether);
    }

    receive() external payable {}

    function config(uint256 id, address asset, uint256 amount, uint64 duration, address heir)
        internal
        view
        returns (GlauxStagioniEscrow.Config memory)
    {
        bytes32 hash = escrow.commitmentOf(address(this), id, asset, amount, duration, heir, SALT);
        return GlauxStagioniEscrow.Config(id, hash);
    }

    function setupOne(uint256 id, address asset, uint256 amount, uint64 duration, address heir) internal {
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = config(id, asset, amount, duration, heir);
        escrow.configureTranches(configs);
        escrow.fundTranche{value: asset == ETH ? amount : 0}(id, asset, amount);
    }

    function open(uint256 id) internal {
        escrow.openClaim(address(this), id, 1 ether, FIRST, HEIR, SALT);
    }

    function finalize(uint256 id) internal {
        escrow.finalizeClaim(address(this), id);
    }
}

// Both routes stand in for decisions already authenticated by the account.
contract Holder {
    address public immutable key;
    address public immutable quorum;

    constructor(address key_, address quorum_) {
        key = key_;
        quorum = quorum_;
    }

    function veto(GlauxStagioniEscrow escrow, uint256 id) external {
        require(msg.sender == key || msg.sender == quorum);
        escrow.vetoClaim(id);
    }
}

contract StagioniAccountTest is StagioniFixture {
    function testAccountVetoFromEitherRouteAndTimeoutPreservesControl() public {
        address key = address(0x1111);
        address quorum = address(0x2222);
        Holder holder = new Holder(key, quorum);
        address account = address(holder);
        vm.deal(account, 10 ether);
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](3);
        for (uint256 i; i < 3; ++i) {
            bytes32 hash = escrow.commitmentOf(account, i, ETH, 1 ether, FIRST, HEIR, SALT);
            configs[i] = GlauxStagioniEscrow.Config(i, hash);
        }
        vm.prank(account);
        escrow.configureTranches(configs);
        for (uint256 i; i < 3; ++i) {
            vm.prank(account);
            escrow.fundTranche{value: 1 ether}(i, ETH, 1 ether);
        }
        vm.warp(START + FIRST);
        for (uint256 i; i < 3; ++i) {
            escrow.openClaim(account, i, 1 ether, FIRST, HEIR, SALT);
        }
        vm.prank(key);
        holder.veto(escrow, 0);
        vm.prank(quorum);
        holder.veto(escrow, 1);
        vm.warp(START + FIRST + W);
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
            escrow.finalizeClaim(account, i);
        }
        escrow.finalizeClaim(account, 2);
        require(account.balance == 7 ether && HEIR.balance == 1 ether && address(escrow).balance == 2 ether);
        require(holder.key() == key && holder.quorum() == quorum);
    }
}

contract StagioniClaimsTest is StagioniFixture {
    /// @dev The SDK tests use this same commitment vector.
    function testSdkCommitmentVector() public {
        vm.chainId(8453);
        address destination = 0x1111111111111111111111111111111111111111;
        deployCodeTo("GlauxStagioniEscrow.sol:GlauxStagioniEscrow", abi.encode(W), destination);
        bytes32 commitment = GlauxStagioniEscrow(destination)
            .commitmentOf(
                0x2222222222222222222222222222222222222222,
                (uint256(1) << 128) + 9,
                0x3333333333333333333333333333333333333333,
                100 ether + 45,
                type(uint64).max,
                0x4444444444444444444444444444444444444444,
                0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
            );
        assertEq(commitment, 0x155229110ed9158639cf99157aa9a001015e19e28595a4af2b6a17b3d72bdd03);
    }

    function testCommitmentRejectsDifferentChain() public {
        vm.chainId(1);
        require(
            escrow.commitmentOf(address(this), 1, ETH, 1 ether, FIRST, HEIR, SALT)
                == keccak256(
                    abi.encode(
                        "STAGIONI",
                        uint256(1),
                        address(escrow),
                        address(this),
                        uint256(1),
                        ETH,
                        1 ether,
                        FIRST,
                        HEIR,
                        SALT
                    )
                )
        );
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);

        vm.chainId(2);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        open(1);

        vm.chainId(1);
        open(1);
    }

    function testCommitmentRejectsDifferentEscrow() public {
        GlauxStagioniEscrow otherEscrow = new GlauxStagioniEscrow(W);
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = config(1, ETH, 1 ether, FIRST, HEIR);
        escrow.configureTranches(configs);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
        otherEscrow.configureTranches(configs);
        otherEscrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
        vm.warp(START + FIRST);

        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        otherEscrow.openClaim(address(this), 1, 1 ether, FIRST, HEIR, SALT);
        open(1);
    }

    function testFuzzInvalidOpening(bytes32 wrongSalt, address wrongHeir, uint64 duration, uint96 amount) public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 1, 1 ether, FIRST, HEIR, wrongSalt == SALT ? bytes32(0) : wrongSalt);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 1, 1 ether, FIRST, wrongHeir == HEIR ? address(1) : wrongHeir, SALT);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 1, 1 ether, duration == FIRST ? 1 : duration, HEIR, SALT);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 1, amount == 1 ether ? 1 : amount, FIRST, HEIR, SALT);
        open(1);
    }

    // Every commitment matches its opening, so only the explicit bounds can reject it.
    function testMatchingCommitmentCannotBypassOpeningBounds() public {
        address self = address(escrow);
        setupOne(1, ETH, 1 ether, FIRST, address(0));
        setupOne(2, ETH, 1 ether, FIRST, self);
        setupOne(3, ETH, 1 ether, 0, HEIR);
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = config(4, ETH, 0, FIRST, HEIR);
        escrow.configureTranches(configs);
        escrow.fundTranche{value: 1 ether}(4, ETH, 1 ether);
        vm.warp(START + FIRST);

        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 1, 1 ether, FIRST, address(0), SALT);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 2, 1 ether, FIRST, self, SALT);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 3, 1 ether, 0, HEIR, SALT);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        escrow.openClaim(address(this), 4, 0, FIRST, HEIR, SALT);

        for (uint256 i = 1; i < 5; ++i) {
            escrow.revokeOrReclaimTranche(i);
        }
        require(address(escrow).balance == 0 && address(this).balance == 100 ether);
    }

    function testFuzzPremature(uint64 elapsed) public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + elapsed % FIRST);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        open(1);
    }

    function testNoDoubleClaimOrReplay() public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        vm.expectRevert(GlauxStagioniEscrow.Pending.selector);
        open(1);
        vm.warp(START + FIRST + W);
        finalize(1);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        open(1);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        escrow.revokeOrReclaimTranche(1);
        require(HEIR.balance == 1 ether);
    }

    function testReplacementRetiresIdAndOldOpening() public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        escrow.revokeOrReclaimTranche(1);
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = config(1, ETH, 1 ether, FIRST, HEIR);
        vm.expectRevert(GlauxStagioniEscrow.InvalidConfig.selector);
        escrow.configureTranches(configs);
        address next = address(0xF00D);
        setupOne(2, ETH, 1 ether, FIRST, next);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        escrow.openClaim(address(this), 2, 1 ether, FIRST, next, SALT);
        vm.warp(START + FIRST * 2);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        open(1);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        open(2);
        escrow.openClaim(address(this), 2, 1 ether, FIRST, next, SALT);
        vm.warp(START + FIRST * 2 + W);
        finalize(2);
        require(HEIR.balance == 0 && next.balance == 1 ether);
    }

    function testVetoLocalOnlyAndCannotImmediatelyReopen() public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        setupOne(2, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        open(2);
        escrow.vetoClaim(1);
        vm.warp(START + FIRST + W);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        open(1);
        finalize(2);
        vm.warp(START + FIRST * 2);
        open(1);
    }

    function testFuzzHeartbeatInvalidatesPendingEvenAfterWindow(uint32 elapsed) public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        uint256 nowAt = uint256(START) + FIRST + elapsed;
        vm.warp(nowAt);
        escrow.heartbeatRenewAll();
        require(escrow.pendingClaim(address(this), 1).amount == 0);
        vm.warp(nowAt + FIRST);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
        open(1);
        vm.expectRevert(GlauxStagioniEscrow.ContestedPeriod.selector);
        finalize(1);
    }

    function testSameBlockRenewalCancels() public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        escrow.heartbeatRenewAll();
        vm.warp(START + FIRST + W);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
    }

    function testStrangerCannotActForHolder() public {
        setupOne(1, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        vm.prank(HEIR);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        escrow.vetoClaim(1);
        vm.prank(HEIR);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        escrow.revokeOrReclaimTranche(1);
        vm.prank(HEIR);
        escrow.heartbeatRenewAll();
        vm.warp(START + FIRST + W);
        finalize(1);
        require(HEIR.balance == 1 ether && escrow.lastHeartbeatAt(address(this)) == START);
    }
}

// Minimal CREATE2 fixture. The controller is bound into the init code hash.
contract Recipient {
    address public immutable controller;

    constructor(address key) {
        controller = key;
    }

    function withdraw() external {
        require(msg.sender == controller);
        (bool ok,) = payable(controller).call{value: address(this).balance}("");
        require(ok);
    }
}

contract StagioniCurveTest is StagioniFixture {
    uint64[5] private durations = [uint64(540 days), 720 days, 1080 days, 1440 days, 1800 days];
    uint256[5] private shares = [uint256(5), 10, 20, 25, 40];

    function curve() private {
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](5);
        for (uint256 i; i < 5; ++i) {
            configs[i] = config(i, i % 2 == 0 ? ETH : address(token), shares[i], durations[i], HEIR);
        }
        escrow.configureTranches(configs);
        // Equal public ceilings hide the allocation inside each reserve.
        for (uint256 i; i < 5; ++i) {
            if (i % 2 == 0) escrow.fundTranche{value: 40}(i, ETH, 40);
            else escrow.fundTranche(i, address(token), 40);
        }
    }

    function reveal(uint256 i) private {
        escrow.openClaim(address(this), i, shares[i], durations[i], HEIR, SALT);
    }

    function testFiveTranchesRenewAndSettle() public {
        curve();
        vm.warp(START + 180 days);
        escrow.heartbeatRenewAll();
        uint256[5] memory cumulative = [uint256(5), 15, 35, 60, 100];
        for (uint256 i; i < 5; ++i) {
            uint256 due = START + 180 days + durations[i];
            vm.warp(due - 1);
            vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
            reveal(i);
            vm.warp(due);
            reveal(i);
            vm.warp(due + W - 1);
            vm.expectRevert(GlauxStagioniEscrow.ContestedPeriod.selector);
            finalize(i);
            vm.warp(due + W);
            vm.prank(address(0xCA11));
            finalize(i);
            require(HEIR.balance + token.balanceOf(HEIR) == cumulative[i]);
        }
        require(HEIR.balance == 65 && token.balanceOf(HEIR) == 35);
        for (uint256 i; i < 4; ++i) {
            escrow.revokeOrReclaimTranche(i);
        }
        require(address(escrow).balance == 0 && token.balanceOf(address(escrow)) == 0);
        require(address(this).balance == 100 ether - 65 && token.balanceOf(address(this)) == 100 ether - 35);
    }

    function testFuzzMissedRenewalOnlyFirstFivePercent(uint64 delay) public {
        curve();
        uint256 gap = FIRST + W + (delay % (durations[1] - FIRST - W));
        vm.warp(START + FIRST);
        reveal(0);
        vm.warp(START + gap);
        finalize(0);
        for (uint256 i = 1; i < 5; ++i) {
            vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
            reveal(i);
        }
        escrow.heartbeatRenewAll();
        vm.warp(START + durations[1]);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        reveal(1);
        require(HEIR.balance == 5 && token.balanceOf(HEIR) == 0);
        require(address(escrow).balance == 115 && token.balanceOf(address(escrow)) == 80);
    }

    function testRevokeSubsetThenAllWhilePending() public {
        curve();
        vm.warp(START + durations[4]);
        for (uint256 i; i < 5; ++i) {
            reveal(i);
        }
        vm.warp(START + durations[4] + 1 days);
        escrow.revokeOrReclaimTranche(1);
        require(token.balanceOf(address(escrow)) == 40 && address(escrow).balance == 120);
        vm.warp(START + durations[4] + W);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        finalize(1);
        for (uint256 i; i < 5; ++i) {
            if (i != 1) escrow.revokeOrReclaimTranche(i);
            vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
            finalize(i);
        }
        require(address(this).balance == 100 ether && token.balanceOf(address(this)) == 100 ether);
    }

    function testCounterfactualCanReceiveThenDeployAndSpend() public {
        bytes32 initHash = keccak256(abi.encodePacked(type(Recipient).creationCode, abi.encode(HEIR)));
        address predicted =
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), SALT, initHash)))));
        setupOne(1, ETH, 1 ether, FIRST, predicted);
        vm.warp(START + FIRST);
        vm.prank(address(0xCA11));
        escrow.openClaim(address(this), 1, 1 ether, FIRST, predicted, SALT);
        vm.warp(START + FIRST + W);
        finalize(1);
        require(predicted.code.length == 0 && predicted.balance == 1 ether);
        Recipient deployed = new Recipient{salt: SALT}(HEIR);
        require(address(deployed) == predicted);
        vm.prank(HEIR);
        deployed.withdraw();
        require(HEIR.balance == 1 ether);
    }
}

contract RejectEther {
    receive() external payable {
        revert();
    }
}

contract ShortDeposit {
    uint256 private deposited;

    function transferFrom(address, address, uint256 amount) external returns (bool) {
        deposited += amount - 1;
        return true;
    }

    function balanceOf(address) external view returns (uint256) {
        return deposited;
    }
}

// USDT-style transfers with no return data.
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor() {
        balanceOf[msg.sender] = 2 ether;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

contract FalseTransferFrom {
    mapping(address => uint256) public balanceOf;

    function transferFrom(address, address to, uint256 amount) external returns (bool) {
        balanceOf[to] += amount;
        return false;
    }
}

// Credits the full deposit, then returns the configured bytes without ABI encoding.
contract RawReturnToken {
    mapping(address => uint256) public balanceOf;
    bytes private data;

    constructor(bytes memory data_) {
        data = data_;
    }

    function transferFrom(address, address to, uint256 amount) external {
        balanceOf[to] += amount;
        bytes memory result = data;
        assembly {
            return(add(result, 32), mload(result))
        }
    }
}

contract FalseTransfer {
    uint256 private deposited;

    function transferFrom(address, address, uint256 amount) external returns (bool) {
        deposited += amount;
        return true;
    }

    function balanceOf(address) external view returns (uint256) {
        return deposited;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

// Tries to collect tranche 2 from inside any ETH payout.
contract ReentrantHeir {
    address private immutable account;
    bool public attempted;
    bool public reentered;

    constructor(address account_) {
        account = account_;
    }

    receive() external payable {
        attempted = true;
        (bool ok,) = msg.sender.call(abi.encodeCall(GlauxStagioniEscrow.finalizeClaim, (account, 2)));
        if (ok) reentered = true;
        (bool funded, bytes memory reason) =
            msg.sender.call(abi.encodeCall(GlauxStagioniEscrow.fundTranche, (2, address(0), 0)));
        require(
            !funded && keccak256(reason) == keccak256(abi.encodeWithSelector(GlauxStagioniEscrow.Reentrant.selector))
        );
    }
}

contract StagioniReservesTest is StagioniFixture {
    function configureOne(address asset, uint256 amount) private {
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = config(1, asset, amount, FIRST, HEIR);
        escrow.configureTranches(configs);
    }

    function testInvalidTrancheConfiguration() public {
        vm.expectRevert(GlauxStagioniEscrow.InvalidConfig.selector);
        new GlauxStagioniEscrow(0);

        GlauxStagioniEscrow.Config[] memory empty = new GlauxStagioniEscrow.Config[](0);
        vm.expectRevert(GlauxStagioniEscrow.InvalidConfig.selector);
        escrow.configureTranches(empty);

        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = GlauxStagioniEscrow.Config(1, bytes32(0));
        vm.expectRevert(GlauxStagioniEscrow.InvalidConfig.selector);
        escrow.configureTranches(configs);
        configureOne(ETH, 1 ether);
    }

    function testUnfundedRevocationAndNoLateFunding() public {
        configureOne(ETH, 1 ether);
        vm.warp(START + FIRST);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        open(1);
        escrow.revokeOrReclaimTranche(1);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
    }

    function testFundingIsOneShotAndExact() public {
        configureOne(ETH, 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche{value: 1}(1, ETH, 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche{value: 1}(1, address(token), 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, address(token), 0);
        ShortDeposit short = new ShortDeposit();
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, address(short), 1 ether);
        token.approve(address(escrow), 0);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, address(token), 1 ether);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidState.selector);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
    }

    function testDifferentAssetDoesNotOpen() public {
        configureOne(address(token), 1 ether);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
        vm.warp(START + FIRST);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        open(1);
        escrow.revokeOrReclaimTranche(1);
        require(address(this).balance == 100 ether);
    }

    function testFuzzReserveBoundAndOwnerIsolation(uint96 shortfall) public {
        uint256 reserve = 1 + shortfall % (1 ether - 1);
        configureOne(ETH, 1 ether);
        escrow.fundTranche{value: reserve}(1, ETH, reserve);
        address other = address(0xCA11);
        vm.deal(other, 2 ether);
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](1);
        configs[0] = GlauxStagioniEscrow.Config(1, escrow.commitmentOf(other, 1, ETH, 1 ether, FIRST, HEIR, SALT));
        vm.prank(other);
        escrow.configureTranches(configs);
        vm.prank(other);
        escrow.fundTranche{value: 1 ether}(1, ETH, 1 ether);
        vm.warp(START + FIRST);
        vm.expectRevert(GlauxStagioniEscrow.InvalidOpening.selector);
        open(1);
        escrow.openClaim(other, 1, 1 ether, FIRST, HEIR, SALT);
        escrow.heartbeatRenewAll();
        vm.warp(START + FIRST + W);
        escrow.finalizeClaim(other, 1);
        require(address(escrow).balance == reserve && HEIR.balance == 1 ether && other.balance == 1 ether);
        escrow.revokeOrReclaimTranche(1);
        require(address(this).balance == 100 ether);
    }

    function testNoReturnTokenFundsPaysAndReclaims() public {
        NoReturnToken silent = new NoReturnToken();
        configureOne(address(silent), 1 ether);
        silent.approve(address(escrow), 2 ether);
        escrow.fundTranche(1, address(silent), 2 ether);
        require(silent.balanceOf(address(escrow)) == 2 ether);
        vm.warp(START + FIRST);
        open(1);
        vm.warp(START + FIRST + W);
        finalize(1);
        require(silent.balanceOf(HEIR) == 1 ether && silent.balanceOf(address(escrow)) == 1 ether);
        escrow.revokeOrReclaimTranche(1);
        require(silent.balanceOf(address(this)) == 1 ether && silent.balanceOf(address(escrow)) == 0);
    }

    function testFalseTransferFromRevertsFunding() public {
        FalseTransferFrom bad = new FalseTransferFrom();
        configureOne(address(bad), 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, address(bad), 1 ether);
        require(bad.balanceOf(address(escrow)) == 0);
    }

    function rejectReturn(bytes memory data) private {
        RawReturnToken bad = new RawReturnToken(data);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, address(bad), 1 ether);
        require(bad.balanceOf(address(escrow)) == 0);
    }

    function testMalformedTransferFromReturnRevertsFunding() public {
        configureOne(ETH, 1 ether);
        rejectReturn(hex"01");
        rejectReturn(abi.encodePacked(uint248(1)));
        rejectReturn(abi.encodePacked(uint256(1), bytes1(0)));
        rejectReturn(abi.encode(true, true));
        rejectReturn(abi.encode(uint256(2)));
        // The same token is accepted when it returns exactly `true`.
        RawReturnToken good = new RawReturnToken(abi.encode(true));
        escrow.fundTranche(1, address(good), 1 ether);
        require(good.balanceOf(address(escrow)) == 1 ether);
    }

    function testEOAAssetRevertsFunding() public {
        address eoa = address(0xCA11);
        vm.deal(eoa, 1 ether);
        configureOne(eoa, 1 ether);
        vm.expectRevert(GlauxStagioniEscrow.InvalidFunding.selector);
        escrow.fundTranche(1, eoa, 1 ether);
    }

    function testTokenPayoutFailureKeepsClaim() public {
        FalseTransfer bad = new FalseTransfer();
        setupOne(1, address(bad), 1 ether, FIRST, HEIR);
        vm.warp(START + FIRST);
        open(1);
        vm.warp(START + FIRST + W);
        vm.expectRevert(GlauxStagioniEscrow.PaymentFailed.selector);
        finalize(1);
        // A token without code must not count as paid.
        vm.etch(address(bad), "");
        vm.expectRevert(GlauxStagioniEscrow.PaymentFailed.selector);
        finalize(1);
        require(escrow.pendingClaim(address(this), 1).amount == 1 ether);
    }

    function testReentrantPayoutCannotReachOtherTranche() public {
        ReentrantHeir heir = new ReentrantHeir(address(this));
        setupOne(1, ETH, 1 ether, FIRST, address(heir));
        setupOne(2, ETH, 1 ether, FIRST, address(heir));
        vm.warp(START + FIRST);
        escrow.openClaim(address(this), 1, 1 ether, FIRST, address(heir), SALT);
        escrow.openClaim(address(this), 2, 1 ether, FIRST, address(heir), SALT);
        vm.warp(START + FIRST + W);
        finalize(1);
        require(heir.attempted() && !heir.reentered());
        require(address(heir).balance == 1 ether && address(escrow).balance == 1 ether);
        finalize(2);
        require(!heir.reentered() && address(heir).balance == 2 ether && address(escrow).balance == 0);
    }

    function testRejectedPayoutRemainsReclaimable() public {
        address reject = address(new RejectEther());
        setupOne(1, ETH, 1 ether, FIRST, reject);
        vm.warp(START + FIRST);
        escrow.openClaim(address(this), 1, 1 ether, FIRST, reject, SALT);
        vm.warp(START + FIRST + W);
        vm.expectRevert(GlauxStagioniEscrow.PaymentFailed.selector);
        finalize(1);
        require(escrow.pendingClaim(address(this), 1).amount == 1 ether);
        escrow.revokeOrReclaimTranche(1);
        require(address(this).balance == 100 ether);
    }
}

contract StagioniGasTest is StagioniFixture {
    function testExecutionForkAndSize() public {
        emit log_string(vm.getEvmVersion());
        require(keccak256(bytes(vm.getEvmVersion())) == keccak256(bytes(forkName())));
        // CLZ(1) returns 255 only on Osaka. Prague must reject opcode 0x1e.
        address probe = address(0xC12);
        vm.etch(probe, hex"60011e5f5260205ff3");
        (bool ok, bytes memory result) = probe.staticcall{gas: 50000}("");
        require(ok == (keccak256(bytes(forkName())) == keccak256("osaka")));
        if (ok) require(abi.decode(result, (uint256)) == 255);
        require(address(escrow).code.length <= 24576);
    }

    function meter(string memory name) private returns (uint256 used) {
        Vm.Gas memory g = vm.lastCallGas();
        used = g.gasTotalUsed;
        emit log_named_uint(name, used);
    }

    function testGasOperations() public {
        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](5);
        for (uint256 i; i < 5; ++i) {
            configs[i] = config(i, i % 2 == 0 ? ETH : address(token), 1 ether, FIRST, HEIR);
        }
        escrow.configureTranches(configs);
        meter("configure x5");
        escrow.fundTranche{value: 1 ether}(0, ETH, 1 ether);
        meter("fund ETH");
        escrow.fundTranche(1, address(token), 1 ether);
        meter("fund ERC20");
        vm.warp(START + FIRST);
        open(0);
        meter("open");
        open(1);
        vm.warp(START + FIRST + W);
        finalize(0);
        meter("finalize ETH");
        finalize(1);
        meter("finalize ERC20");
        escrow.fundTranche{value: 1 ether}(2, ETH, 1 ether);
        escrow.fundTranche(3, address(token), 1 ether);
        vm.warp(START + FIRST * 2 + W);
        open(2);
        open(3);
        escrow.vetoClaim(2);
        meter("veto");
        openAfterVeto();
        escrow.revokeOrReclaimTranche(2);
        meter("revoke ETH pending");
        escrow.revokeOrReclaimTranche(3);
        meter("revoke ERC20 pending");
    }

    function openAfterVeto() private {
        vm.warp(START + FIRST * 3 + W);
        open(2);
    }

    function testGasHeartbeat() public {
        setupOne(0, ETH, 1 ether, FIRST, HEIR);
        vm.warp(START + 90 days);
        escrow.heartbeatRenewAll();
        uint256 one = meter("heartbeat x1");
        for (uint256 i = 1; i < 10; ++i) {
            setupOne(i, ETH, 1 ether, FIRST, HEIR);
        }
        vm.warp(START + 180 days);
        escrow.heartbeatRenewAll();
        require(one == meter("heartbeat x10"));
    }
}

contract GlauxStagioniEscrowIntegrationTest is BirthKit {
    uint64 private constant START = 1_800_000_000;
    uint64 private constant MATURITY = 540 days;
    uint64 private constant WINDOW = 30 days;
    uint256 private constant ETH_ID = 1;
    uint256 private constant TOKEN_ID = 2;
    uint256 private constant ETH_AMOUNT = 2 ether;
    uint256 private constant TOKEN_AMOUNT = 300;
    bytes32 private constant ETH_SALT = keccak256("inherit ETH");
    bytes32 private constant TOKEN_SALT = keccak256("inherit tokens");

    GlauxStagioniEscrow private escrow;
    StagioniToken private token;
    address private ownerAccount;
    address private beneficiaryAccount;
    bytes private ownerBirth;
    bytes private beneficiaryBirth;

    function setUp() public override {
        super.setUp();
        vm.warp(START);
        escrow = new GlauxStagioniEscrow(WINDOW);
        token = new StagioniToken();
        BBirth memory owner = makeBirth(3, [uint8(3), 3, 3, 0], 801);
        BBirth memory beneficiary = makeBirth(3, [uint8(3), 3, 3, 0], 802);
        ownerBirth = abi.encode(owner);
        beneficiaryBirth = abi.encode(beneficiary);
        ownerAccount = bornAccount(owner);
        beneficiaryAccount = beneficiary.acct;
        (bool funded,) = ownerAccount.call{value: ETH_AMOUNT}("");
        assertTrue(funded);
        token.mint(ownerAccount, TOKEN_AMOUNT);

        GlauxStagioniEscrow.Config[] memory configs = new GlauxStagioniEscrow.Config[](2);
        configs[0] = _config(ETH_ID, address(0), ETH_AMOUNT, ETH_SALT);
        configs[1] = _config(TOKEN_ID, address(token), TOKEN_AMOUNT, TOKEN_SALT);
        ECall[] memory calls = new ECall[](4);
        calls[0] = ECall(address(escrow), 0, 250_000, abi.encodeCall(escrow.configureTranches, (configs)));
        calls[1] = ECall(
            address(escrow), ETH_AMOUNT, 150_000, abi.encodeCall(escrow.fundTranche, (ETH_ID, address(0), ETH_AMOUNT))
        );
        calls[2] = ECall(address(token), 0, 100_000, abi.encodeCall(token.approve, (address(escrow), TOKEN_AMOUNT)));
        calls[3] = ECall(
            address(escrow), 0, 200_000, abi.encodeCall(escrow.fundTranche, (TOKEN_ID, address(token), TOKEN_AMOUNT))
        );
        _spend(owner, calls, 0, 1);
        assertEq(address(escrow).balance, ETH_AMOUNT);
        assertEq(token.balanceOf(address(escrow)), TOKEN_AMOUNT);
    }

    function testGlauxAccountRenewsAllPendingClaims() public {
        vm.warp(START + MATURITY);
        _openClaims();
        uint64 renewedAt = START + MATURITY + WINDOW;
        vm.warp(renewedAt);
        _ownerAction(abi.encodeCall(escrow.heartbeatRenewAll, ()), 0, 2);
        assertEq(escrow.lastHeartbeatAt(ownerAccount), renewedAt);
        _expectNoClaim(ETH_ID);
        _expectNoClaim(TOKEN_ID);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        escrow.openClaim(ownerAccount, ETH_ID, ETH_AMOUNT, MATURITY, beneficiaryAccount, ETH_SALT);

        vm.warp(renewedAt + MATURITY);
        _openClaims();
        assertEq(escrow.pendingClaim(ownerAccount, ETH_ID).openedAt, renewedAt + MATURITY);
        assertEq(escrow.pendingClaim(ownerAccount, TOKEN_ID).openedAt, renewedAt + MATURITY);
    }

    function testGlauxAccountVetoAndCounterfactualInheritance() public {
        vm.warp(START + MATURITY);
        _openClaims();
        uint64 vetoedAt = START + MATURITY + 1 days;
        vm.warp(vetoedAt);
        _ownerAction(abi.encodeCall(escrow.vetoClaim, (TOKEN_ID)), 1, 2);
        _expectNoClaim(TOKEN_ID);
        assertEq(escrow.pendingClaim(ownerAccount, ETH_ID).beneficiary, beneficiaryAccount);

        address heir = beneficiaryAccount;
        assertEq(heir.code.length, 0);
        vm.warp(START + MATURITY + WINDOW);
        escrow.finalizeClaim(ownerAccount, ETH_ID);
        vm.expectRevert(GlauxStagioniEscrow.NotMature.selector);
        escrow.openClaim(ownerAccount, TOKEN_ID, TOKEN_AMOUNT, MATURITY, heir, TOKEN_SALT);

        vm.warp(vetoedAt + MATURITY);
        escrow.openClaim(ownerAccount, TOKEN_ID, TOKEN_AMOUNT, MATURITY, heir, TOKEN_SALT);
        vm.warp(vetoedAt + MATURITY + WINDOW);
        escrow.finalizeClaim(ownerAccount, TOKEN_ID);
        assertEq(heir.code.length, 0);
        assertEq(heir.balance, ETH_AMOUNT);
        assertEq(token.balanceOf(heir), TOKEN_AMOUNT);

        BBirth memory beneficiary = abi.decode(beneficiaryBirth, (BBirth));
        assertEq(bornAccount(beneficiary), heir);
        address recipient = makeAddr("inheritance recipient");
        ECall[] memory calls = new ECall[](2);
        calls[0] = ECall(recipient, ETH_AMOUNT, 100_000, "");
        calls[1] = ECall(address(token), 0, 100_000, abi.encodeCall(token.transfer, (recipient, TOKEN_AMOUNT)));
        _spend(beneficiary, calls, 0, 1);
        assertEq(recipient.balance, ETH_AMOUNT);
        assertEq(token.balanceOf(recipient), TOKEN_AMOUNT);
        assertEq(heir.balance, 0);
        assertEq(token.balanceOf(heir), 0);
    }

    function _config(uint256 id, address asset, uint256 amount, bytes32 salt)
        private
        view
        returns (GlauxStagioniEscrow.Config memory)
    {
        return GlauxStagioniEscrow.Config(
            id, escrow.commitmentOf(ownerAccount, id, asset, amount, MATURITY, beneficiaryAccount, salt)
        );
    }

    function _openClaims() private {
        escrow.openClaim(ownerAccount, ETH_ID, ETH_AMOUNT, MATURITY, beneficiaryAccount, ETH_SALT);
        escrow.openClaim(ownerAccount, TOKEN_ID, TOKEN_AMOUNT, MATURITY, beneficiaryAccount, TOKEN_SALT);
    }

    function _expectNoClaim(uint256 id) private {
        assertEq(escrow.pendingClaim(ownerAccount, id).openedAt, 0);
        vm.expectRevert(GlauxStagioniEscrow.NoClaim.selector);
        escrow.finalizeClaim(ownerAccount, id);
    }

    function _ownerAction(bytes memory action, uint8 first, uint8 second) private {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(address(escrow), 0, 100_000, action);
        _spend(abi.decode(ownerBirth, (BBirth)), calls, first, second);
    }

    function _spend(BBirth memory root, ECall[] memory calls, uint8 first, uint8 second) private {
        uint64 nonce = uint64(GlauxState.nonceOf(stateOf(root.acct)));
        uint40 deadline = type(uint40).max;
        VoteOp memory vote = spendVote(root.acct, block.chainid, nonce, deadline, GlauxRef.callsHash(calls));
        bytes memory signatures = sigPrefix(root, first, second, deadline, vote);
        bytes memory data = bytes.concat(SEL_SPEND, signatures, GlauxEncoder.calls(calls));
        callOkValue(ENTRY_ADDR, 0, entryCalldata(root.c, "", data));
    }
}
