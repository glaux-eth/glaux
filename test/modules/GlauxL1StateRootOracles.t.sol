// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxKeystoreAnchor} from "../../src/modules/GlauxKeystoreAnchor.sol";
import {GlauxL1Header} from "../../src/modules/GlauxL1Header.sol";
import {GlauxOpStackL1StateRootOracle, IL1Block} from "../../src/modules/GlauxOpStackL1StateRootOracle.sol";
import {
    GlauxArbitrumL1StateRootOracle,
    GlauxArbitrumL1BlockHashPusher,
    IArbitrumInbox,
    IL1BlockHashReceiver
} from "../../src/modules/GlauxArbitrumL1StateRootOracle.sol";
import {
    CheckpointOpening,
    GlauxL2KeystoreAdapter,
    IL1StateRootOracle
} from "../../src/modules/GlauxL2KeystoreAdapter.sol";
import {KeystoreRlp, KeystoreProofFixture, KeystoreOracleDouble, KeystoreSlhDouble} from "./GlauxKeystoreL1L2.t.sol";

library ExecutionHeaderFixture {
    function fields(uint256 count, bytes32 root, uint64 number, uint64 timestamp)
        internal
        pure
        returns (bytes[] memory f)
    {
        f = new bytes[](count);
        for (uint256 i; i < count; ++i) {
            f[i] = hex"80";
        }
        f[3] = KeystoreRlp.word(root);
        f[6] = KeystoreRlp.str(new bytes(256));
        f[8] = KeystoreRlp.integer(number);
        f[11] = KeystoreRlp.integer(timestamp);
    }

    function header(bytes[] memory f) internal pure returns (bytes memory) {
        bytes memory payload;
        for (uint256 i; i < f.length; ++i) {
            payload = bytes.concat(payload, f[i]);
        }
        return KeystoreRlp.list(payload);
    }

    function header(bytes32 root, uint64 number, uint64 timestamp) internal pure returns (bytes memory) {
        return header(fields(21, root, number, timestamp));
    }
}

abstract contract L1OracleFixture is Test {
    address internal constant OP_PREDEPLOY = 0x4200000000000000000000000000000000000015;
    address internal constant ARB_SYS = address(0x64);
    address internal constant L1_PUSHER = address(0xB0B);
    uint160 internal constant ALIAS_OFFSET = uint160(0x1111000000000000000000000000000000001111);
    uint64 internal constant NUMBER = 21_000_000;
    uint64 internal constant TIME = 1_731_000_000;
    bytes32 internal constant ROOT = keccak256("state root");

    function _opOrigin(bytes memory header, uint256 number, uint256 timestamp) internal {
        vm.mockCall(OP_PREDEPLOY, abi.encodeCall(IL1Block.hash, ()), abi.encode(keccak256(header)));
        vm.mockCall(OP_PREDEPLOY, abi.encodeCall(IL1Block.number, ()), abi.encode(number));
        vm.mockCall(OP_PREDEPLOY, abi.encodeCall(IL1Block.timestamp, ()), abi.encode(timestamp));
    }

    function _etchArbSys() internal {
        vm.etch(ARB_SYS, hex"4660005260206000f3");
    }
}

contract GlauxOpStackOracleTest is L1OracleFixture {
    event L1StateRootCached(
        uint64 indexed l1BlockNumber, bytes32 indexed l1BlockHash, bytes32 stateRoot, uint64 l1Timestamp
    );

    function test_constructorRejectsMissingBrokenAndZeroPredeploy() public {
        vm.expectRevert(GlauxOpStackL1StateRootOracle.L1BlockFailed.selector);
        new GlauxOpStackL1StateRootOracle();
        vm.etch(OP_PREDEPLOY, hex"60006000fd");
        vm.expectRevert(GlauxOpStackL1StateRootOracle.L1BlockFailed.selector);
        new GlauxOpStackL1StateRootOracle();
        vm.etch(OP_PREDEPLOY, hex"60406000f3");
        vm.expectRevert(GlauxOpStackL1StateRootOracle.L1BlockFailed.selector);
        new GlauxOpStackL1StateRootOracle();
        vm.etch(OP_PREDEPLOY, hex"60016000f3");
        vm.expectRevert(GlauxOpStackL1StateRootOracle.L1BlockFailed.selector);
        new GlauxOpStackL1StateRootOracle();
        vm.etch(OP_PREDEPLOY, hex"60206000f3");
        vm.expectRevert(GlauxOpStackL1StateRootOracle.L1BlockFailed.selector);
        new GlauxOpStackL1StateRootOracle();
    }

    function test_currentOriginCachesOnceAndRejectsConflicts() public {
        bytes memory header = ExecutionHeaderFixture.header(ROOT, NUMBER, TIME);
        _opOrigin(header, NUMBER, TIME);
        GlauxOpStackL1StateRootOracle oracle = new GlauxOpStackL1StateRootOracle();
        assertEq(oracle.l1StateRoot(NUMBER), bytes32(0));
        assertEq(oracle.l1StateRoot(uint256(type(uint64).max) + 1), bytes32(0));
        vm.expectEmit(true, true, false, true, address(oracle));
        emit L1StateRootCached(NUMBER, keccak256(header), ROOT, TIME);
        (uint64 number, bytes32 root) = oracle.cacheL1Origin(header);
        assertEq(number, NUMBER);
        assertEq(root, ROOT);
        assertEq(oracle.l1StateRoot(NUMBER), ROOT);
        vm.recordLogs();
        oracle.cacheL1Origin(header);
        assertEq(vm.getRecordedLogs().length, 0);

        bytes memory conflict = ExecutionHeaderFixture.header(keccak256("other root"), NUMBER, TIME);
        _opOrigin(conflict, NUMBER, TIME);
        vm.expectRevert(GlauxOpStackL1StateRootOracle.RootConflict.selector);
        oracle.cacheL1Origin(conflict);
        assertEq(oracle.l1StateRoot(NUMBER), ROOT);
    }

    function test_originAuthenticatesHashNumberAndTimestamp() public {
        bytes memory header = ExecutionHeaderFixture.header(ROOT, NUMBER, TIME);
        _opOrigin(header, NUMBER, TIME);
        GlauxOpStackL1StateRootOracle oracle = new GlauxOpStackL1StateRootOracle();
        vm.expectRevert(GlauxOpStackL1StateRootOracle.HeaderHashMismatch.selector);
        oracle.cacheL1Origin(hex"01");
        _opOrigin(header, NUMBER + 1, TIME);
        vm.expectRevert(GlauxOpStackL1StateRootOracle.HeaderMismatch.selector);
        oracle.cacheL1Origin(header);
        _opOrigin(header, NUMBER, TIME + 1);
        vm.expectRevert(GlauxOpStackL1StateRootOracle.HeaderMismatch.selector);
        oracle.cacheL1Origin(header);
        assertEq(oracle.l1StateRoot(NUMBER), bytes32(0));
    }

    function test_originRejectsWellFormedHeaderWithForgedStateRoot() public {
        bytes memory header = ExecutionHeaderFixture.header(ROOT, NUMBER, TIME);
        bytes32 forgedRoot = keccak256("different state root");
        bytes memory forged = ExecutionHeaderFixture.header(forgedRoot, NUMBER, TIME);
        (bytes32 root, uint64 number, uint64 timestamp) = this.readHeader(forged);
        assertEq(root, forgedRoot);
        assertEq(number, NUMBER);
        assertEq(timestamp, TIME);
        assertNotEq(keccak256(forged), keccak256(header));

        _opOrigin(header, NUMBER, TIME);
        GlauxOpStackL1StateRootOracle oracle = new GlauxOpStackL1StateRootOracle();
        vm.expectRevert(GlauxOpStackL1StateRootOracle.HeaderHashMismatch.selector);
        oracle.cacheL1Origin(forged);
        assertEq(oracle.l1StateRoot(NUMBER), bytes32(0));
        oracle.cacheL1Origin(header);
        assertEq(oracle.l1StateRoot(NUMBER), ROOT);
    }

    function readHeader(bytes calldata header) external pure returns (bytes32, uint64, uint64) {
        return GlauxL1Header.read(header);
    }
}

contract GlauxL1HeaderTest is L1OracleFixture {
    GlauxOpStackL1StateRootOracle private oracle;

    function setUp() public {
        _opOrigin(hex"01", NUMBER, TIME);
        oracle = new GlauxOpStackL1StateRootOracle();
    }

    function test_canonicalHeadersAndIntegerBoundaries() public {
        uint256[5] memory counts = [uint256(15), 16, 17, 20, 21];
        uint64[5] memory numbers = [uint64(0), 1, 128, NUMBER, type(uint64).max];
        for (uint256 i; i < counts.length; ++i) {
            _accept(
                ExecutionHeaderFixture.header(ExecutionHeaderFixture.fields(counts[i], ROOT, numbers[i], numbers[i])),
                numbers[i],
                numbers[i],
                ROOT
            );
        }
        bytes[] memory f = ExecutionHeaderFixture.fields(15, ROOT, 2, TIME);
        f[0] = KeystoreRlp.str(new bytes(56));
        _accept(ExecutionHeaderFixture.header(f), 2, TIME, ROOT);
    }

    function test_recordedEthereumHeaders() public {
        _checkVector("mainnet-cancun");
        _checkVector("mainnet-osaka");
        _checkVector("sepolia");
    }

    function _checkVector(string memory name) private {
        string memory vector = vm.readFile(string.concat("test/vectors/l1-headers/", name, ".json"));
        bytes memory header = vm.parseJsonBytes(vector, ".rlp");
        assertEq(keccak256(header), vm.parseJsonBytes32(vector, ".hash"));
        uint64 number = uint64(vm.parseJsonUint(vector, ".number"));
        bytes32 root = vm.parseJsonBytes32(vector, ".stateRoot");
        _accept(header, number, uint64(vm.parseJsonUint(vector, ".timestamp")), root);
        assertEq(oracle.l1StateRoot(number), root);
    }

    function test_outerBoundsAndCanonicalList() public {
        _reject(new bytes(1025));
        _reject(new bytes(258));
        bytes memory header = ExecutionHeaderFixture.header(ROOT, NUMBER, TIME);
        header[0] = 0xf8;
        _reject(header);
        header[0] = 0xf9;
        header[2] = bytes1(uint8(header[2]) ^ 1);
        _reject(header);
    }

    function test_missingFieldsAndInvalidRoots() public {
        _reject(ExecutionHeaderFixture.header(ExecutionHeaderFixture.fields(14, ROOT, NUMBER, TIME)));
        _reject(ExecutionHeaderFixture.header(bytes32(0), NUMBER, TIME));
        bytes[] memory f = ExecutionHeaderFixture.fields(15, ROOT, NUMBER, TIME);
        f[3] = KeystoreRlp.str(new bytes(31));
        _reject(ExecutionHeaderFixture.header(f));
    }

    function test_invalidStrings() public {
        bytes[] memory f = ExecutionHeaderFixture.fields(15, ROOT, NUMBER, TIME);
        bytes[8] memory bad =
            [bytes(hex"c0"), hex"ba", hex"b9", hex"b90038", hex"b838", hex"b80100", hex"83ff", hex"8105"];
        for (uint256 i; i < bad.length; ++i) {
            f[14] = bad[i];
            _reject(ExecutionHeaderFixture.header(f));
        }
    }

    function test_invalidIntegers() public {
        bytes[] memory f = ExecutionHeaderFixture.fields(15, ROOT, NUMBER, TIME);
        f[8] = KeystoreRlp.integer(uint256(type(uint64).max) + 1);
        _reject(ExecutionHeaderFixture.header(f));
        f[8] = KeystoreRlp.integer(NUMBER);
        f[11] = hex"820080";
        _reject(ExecutionHeaderFixture.header(f));
        f[11] = hex"00";
        _reject(ExecutionHeaderFixture.header(f));
    }

    function _accept(bytes memory header, uint64 number, uint64 timestamp, bytes32 root) private {
        _opOrigin(header, number, timestamp);
        (uint64 actualNumber, bytes32 actualRoot) = oracle.cacheL1Origin(header);
        assertEq(actualNumber, number);
        assertEq(actualRoot, root);
    }

    function _reject(bytes memory header) private {
        _opOrigin(header, NUMBER, TIME);
        vm.expectRevert(GlauxL1Header.InvalidHeader.selector);
        oracle.cacheL1Origin(header);
    }
}

contract GlauxArbitrumOracleTest is L1OracleFixture {
    event L1BlockHashReceived(uint256 indexed l1BlockNumber, bytes32 indexed l1BlockHash);
    event L1StateRootCached(
        uint64 indexed l1BlockNumber, bytes32 indexed l1BlockHash, bytes32 stateRoot, uint64 l1Timestamp
    );

    function test_constructorRejectsInvalidConfig() public {
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.InvalidConfig.selector);
        new GlauxArbitrumL1StateRootOracle(address(0));
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.NotArbitrum.selector);
        new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
        vm.etch(ARB_SYS, hex"60016000f3");
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.NotArbitrum.selector);
        new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
        vm.etch(ARB_SYS, hex"600060005260206000f3");
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.NotArbitrum.selector);
        new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
    }

    function testFuzz_constructorAliasWraps(uint32 distance) public {
        _etchArbSys();
        address pusher = address(type(uint160).max - uint160(distance));
        GlauxArbitrumL1StateRootOracle oracle = new GlauxArbitrumL1StateRootOracle(pusher);
        assertEq(oracle.L1_BLOCK_HASH_PUSHER(), pusher);
        assertEq(oracle.L1_PUSHER_ALIAS(), address(ALIAS_OFFSET - 1 - uint160(distance)));
    }

    function test_receiveRejectsNonAliasInvalidAndConflictingHashes() public {
        _etchArbSys();
        GlauxArbitrumL1StateRootOracle oracle = new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
        address aliasAddress = oracle.L1_PUSHER_ALIAS();
        vm.prank(L1_PUSHER);
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.UnauthorizedSender.selector);
        oracle.receiveL1BlockHash(NUMBER, ROOT);
        vm.startPrank(aliasAddress);
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.InvalidBlockHash.selector);
        oracle.receiveL1BlockHash(NUMBER, bytes32(0));
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.InvalidBlockHash.selector);
        oracle.receiveL1BlockHash(uint256(type(uint64).max) + 1, ROOT);
        vm.expectEmit(true, true, false, true, address(oracle));
        emit L1BlockHashReceived(NUMBER, ROOT);
        oracle.receiveL1BlockHash(NUMBER, ROOT);
        vm.recordLogs();
        oracle.receiveL1BlockHash(NUMBER, ROOT);
        assertEq(vm.getRecordedLogs().length, 0);
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.HashConflict.selector);
        oracle.receiveL1BlockHash(NUMBER, keccak256("other hash"));
        vm.stopPrank();
        assertEq(oracle.l1BlockHashes(NUMBER), ROOT);
        assertEq(oracle.l1StateRoot(NUMBER), bytes32(0));
    }

    function test_cacheRequiresExactPushedHashAndIsIdempotent() public {
        _etchArbSys();
        GlauxArbitrumL1StateRootOracle oracle = new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
        bytes memory header = ExecutionHeaderFixture.header(ROOT, NUMBER, TIME);
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.UnknownL1BlockHash.selector);
        oracle.cacheL1Header(header);
        bytes32 hash = keccak256(header);
        vm.prank(oracle.L1_PUSHER_ALIAS());
        oracle.receiveL1BlockHash(NUMBER, hash);
        vm.expectRevert(GlauxArbitrumL1StateRootOracle.HeaderHashMismatch.selector);
        oracle.cacheL1Header(ExecutionHeaderFixture.header(ROOT, NUMBER, TIME + 1));
        vm.expectEmit(true, true, false, true, address(oracle));
        emit L1StateRootCached(NUMBER, hash, ROOT, TIME);
        (uint64 number, bytes32 root) = oracle.cacheL1Header(header);
        assertEq(number, NUMBER);
        assertEq(root, ROOT);
        assertEq(oracle.l1StateRoot(NUMBER), ROOT);
        vm.recordLogs();
        oracle.cacheL1Header(header);
        assertEq(vm.getRecordedLogs().length, 0);
    }
}

contract GlauxArbitrumPusherTest is L1OracleFixture {
    event L1BlockHashPushed(
        address indexed l2Oracle, uint256 indexed l1BlockNumber, bytes32 l1BlockHash, uint256 ticketId
    );

    function test_pusherRejectsNoCodeAndUnavailableBlockHash() public {
        vm.expectRevert(GlauxArbitrumL1BlockHashPusher.InvalidConfig.selector);
        new GlauxArbitrumL1BlockHashPusher(IArbitrumInbox(address(0)));
        GlauxArbitrumL1BlockHashPusher pusher = new GlauxArbitrumL1BlockHashPusher(IArbitrumInbox(address(this)));
        vm.roll(1_000);
        vm.expectRevert(GlauxArbitrumL1BlockHashPusher.UnavailableBlockHash.selector);
        pusher.pushL1BlockHash(address(1), address(2), 1_000, 1, 1, 1);
        vm.expectRevert(GlauxArbitrumL1BlockHashPusher.UnavailableBlockHash.selector);
        pusher.pushL1BlockHash(address(1), address(2), 743, 1, 1, 1);
    }

    function test_pusherRejectsZeroDestinationOrRefundAddress() public {
        GlauxArbitrumL1BlockHashPusher pusher = new GlauxArbitrumL1BlockHashPusher(IArbitrumInbox(address(this)));
        vm.roll(1_000);
        vm.setBlockhash(999, keccak256("recent block"));
        vm.expectRevert(GlauxArbitrumL1BlockHashPusher.InvalidConfig.selector);
        pusher.pushL1BlockHash(address(0), address(2), 999, 1, 1, 1);
        vm.expectRevert(GlauxArbitrumL1BlockHashPusher.InvalidConfig.selector);
        pusher.pushL1BlockHash(address(1), address(0), 999, 1, 1, 1);
    }

    function test_pusherComputesPayloadAndForwardsValueAndRefunds() public {
        IArbitrumInbox inbox = IArbitrumInbox(address(this));
        GlauxArbitrumL1BlockHashPusher pusher = new GlauxArbitrumL1BlockHashPusher(inbox);
        address l2Oracle = address(0x222);
        address sender = address(0x333);
        address refundTo = address(0x444);
        bytes32 hash = keccak256("recent block");
        vm.roll(1_000);
        vm.setBlockhash(999, hash);
        vm.deal(sender, 1 ether);
        bytes memory call = abi.encodeCall(
            IArbitrumInbox.createRetryableTicket,
            (
                l2Oracle,
                0,
                7,
                refundTo,
                refundTo,
                8,
                9,
                abi.encodeCall(IL1BlockHashReceiver.receiveL1BlockHash, (999, hash))
            )
        );
        vm.expectCall(address(inbox), 1 ether, call, 1);
        vm.mockCall(address(inbox), 1 ether, call, abi.encode(uint256(77)));
        vm.expectEmit(true, true, false, true, address(pusher));
        emit L1BlockHashPushed(l2Oracle, 999, hash, 77);
        vm.prank(sender);
        assertEq(pusher.pushL1BlockHash{value: 1 ether}(l2Oracle, refundTo, 999, 7, 8, 9), 77);
    }
}

contract GlauxKeystoreRealOracleFlowTest is KeystoreProofFixture, L1OracleFixture {
    function setUp() public override {
        vm.warp(START);
        l1ChainId = block.chainid;
        initHash = GlauxCommit.initHash(IMPLEMENTATION);
        verifier = new KeystoreSlhDouble();
        anchor = GlauxKeystoreAnchor(
            vm.deployCode(
                "GlauxKeystoreAnchor.sol:GlauxKeystoreAnchor",
                abi.encode(verifier, address(verifier).codehash, IMPLEMENTATION, PROFILE_HASH)
            )
        );
        oracle = new KeystoreOracleDouble();
    }

    function test_opOriginHeaderAuthenticatesMirrorProof() public {
        (CheckpointOpening memory opening, Proofs memory proof, bytes memory header) = _world();
        _opOrigin(header, NUMBER, TIME);
        GlauxOpStackL1StateRootOracle realOracle = new GlauxOpStackL1StateRootOracle();
        _useOracle(realOracle);
        _expectApply(GlauxL2KeystoreAdapter.UnknownL1StateRoot.selector, GHOST, NUMBER, opening, proof);
        realOracle.cacheL1Origin(header);
        _importAndCheck(opening, proof);
    }

    function test_arbitrumRetryableHeaderAuthenticatesMirrorProof() public {
        (CheckpointOpening memory opening, Proofs memory proof, bytes memory header) = _world();
        _etchArbSys();
        GlauxArbitrumL1StateRootOracle realOracle = new GlauxArbitrumL1StateRootOracle(L1_PUSHER);
        _useOracle(realOracle);
        vm.prank(realOracle.L1_PUSHER_ALIAS());
        realOracle.receiveL1BlockHash(NUMBER, keccak256(header));
        _expectApply(GlauxL2KeystoreAdapter.UnknownL1StateRoot.selector, GHOST, NUMBER, opening, proof);
        realOracle.cacheL1Header(header);
        _importAndCheck(opening, proof);
    }

    function _world() private returns (CheckpointOpening memory opening, Proofs memory proof, bytes memory header) {
        opening = _syntheticOpening(3, true);
        proof = _syntheticProofs(GHOST, _headValue(GHOST, opening), true, D_NONE, NUMBER);
        header = ExecutionHeaderFixture.header(oracle.l1StateRoot(NUMBER), NUMBER, TIME);
    }

    function _useOracle(IL1StateRootOracle realOracle) private {
        adapter = GlauxL2KeystoreAdapter(
            vm.deployCode(
                "GlauxL2KeystoreAdapter.sol:GlauxL2KeystoreAdapter",
                abi.encode(realOracle, l1ChainId, address(anchor), address(anchor).codehash, PROFILE_HASH, initHash)
            )
        );
    }

    function _importAndCheck(CheckpointOpening memory opening, Proofs memory proof) private {
        adapter.applyL1CheckpointProof(GHOST, NUMBER, opening, proof.account, proof.slot);
        (bytes32 root, uint64 epoch, bool modePq,,, uint64 provenAt) = adapter.effectiveStateWithBlock(GHOST);
        assertEq(root, opening.pqRoot);
        assertEq(epoch, opening.revocationEpoch);
        assertTrue(modePq);
        assertEq(provenAt, NUMBER);
        _expectApply(GlauxL2KeystoreAdapter.StaleCheckpoint.selector, GHOST, NUMBER, opening, proof);
        ++opening.revocationEpoch;
        _expectApply(GlauxL2KeystoreAdapter.StaleL1Block.selector, GHOST, NUMBER, opening, proof);
    }
}
