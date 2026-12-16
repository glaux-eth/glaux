// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxStarkDailyValidator} from "../../src/modules/GlauxStarkDailyValidator.sol";
// Include the artifact even when the runner selects only this integration suite.
import {TransparentFriBatchVerifier} from "../../src/modules/TransparentFriBatchVerifier.sol";
import {Poseidon2DeepFriBatchVerifier} from "../../src/modules/Poseidon2DeepFriBatchVerifier.sol";
import {IStarkBatchVerifier, StarkBatchAggregator} from "../../src/modules/StarkBatchAggregator.sol";
import {Test} from "forge-std/Test.sol";
import {StarkDailyFixture, StarkDailyTarget} from "./GlauxStarkDailyValidator.t.sol";

/// @dev Test-only bridge. The experimental proof does not authorize an operation.
contract DeepFriVerifierMock is IStarkBatchVerifier {
    Poseidon2DeepFriBatchVerifier private immutable experiment;

    constructor(Poseidon2DeepFriBatchVerifier verifier) {
        experiment = verifier;
    }

    function verifyProof(bytes32 inputs, bytes calldata proof) external view returns (bool) {
        return experiment.verifyExperimentalPreimageProof(inputs, proof);
    }
}

/// @dev Exercise the real ERC-7766 path on the local test bench. The public preimage
/// witness offers no authorization. This test only demonstrates protocol integration.
contract Poseidon2DeepFriIntegrationTest is StarkDailyFixture {
    DeepFriBatchFixture private fixture;

    function setUp() public override {
        vm.chainId(31337);
        super.setUp();
        vm.etch(address(0xcafe), address(target).code);
        target = StarkDailyTarget(address(0xcafe));
        fixture = DeepFriBatchFixture(vm.deployCode("Poseidon2DeepFriIntegration.t.sol:DeepFriBatchFixture"));
    }

    function _run(uint8 queries, uint8 bits, string memory path) private {
        (agg, daily) = fixture.configure(address(EP), queries, bits);
        bytes32[] memory keys = _keys(2);
        _enroll(keys, 2);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        bytes32[] memory leaves = new bytes32[](2);
        for (uint32 i; i < 2; ++i) {
            ops[i] = _op(address(daily), i, _payload(i + 1), i == 1);
            leaves[i] = _leafNode(ops[i], keys);
        }
        (bytes32 root, bytes32[][] memory paths) = _tree(leaves);
        StarkBatchAggregator.BatchHeader memory header = _nextHeader(2, root);
        header.programId = agg.PROGRAM_ID();
        // Separate calls under --isolate keep the successful submission cold.
        bytes memory proof = fixture.checkRejection(header, path);
        bytes32 h = fixture.submit(header, proof);
        for (uint32 i; i < 2; ++i) {
            ops[i].signature = bytes.concat(_envelope(ops[i]), abi.encode(h, i, uint8(1), VALID_UNTIL, keys, paths[i]));
        }
        bytes memory aggregated = agg.aggregateSignatures(ops);
        assertEq(aggregated, abi.encode(h));
        _handleAggregated(ops, aggregated);
        assertEq(target.calls(), 2);
        assertEq(EP.getNonce(address(account), uint192(uint160(address(daily))) << 32) & type(uint64).max, 2);
    }

    function test_experimentalVerifiersCannotRegisterBatches() public {
        assertEq(IStarkBatchVerifier.verifyProof.selector, bytes4(0x48203b07));
        address proximity =
            vm.deployCode("TransparentFriBatchVerifier.sol:TransparentFriBatchVerifier", abi.encode(16, 0));
        address preimage = vm.deployCode(
            "Poseidon2DeepFriBatchVerifier.sol:Poseidon2DeepFriBatchVerifier", abi.encode(bytes32(uint256(1)), 16, 0)
        );
        _rejectExperiment(proximity);
        _rejectExperiment(preimage);
    }

    function _rejectExperiment(address experiment) private {
        (bool ok,) = experiment.staticcall(abi.encodeCall(IStarkBatchVerifier.verifyProof, (bytes32(0), "")));
        assertFalse(ok);
        agg = StarkBatchAggregator(
            vm.deployCode(
                "StarkBatchAggregator.sol:StarkBatchAggregator",
                abi.encode(address(EP), experiment, experiment.codehash, PROGRAM_ID, uint256(60), uint8(1))
            )
        );
        StarkBatchAggregator.BatchHeader memory header = _nextHeader(1, bytes32(uint256(1)));
        vm.expectRevert(StarkBatchAggregator.InvalidBatchProof.selector);
        agg.submitBatch(header, "");
    }

    function test_submitBatch16() public {
        _run(16, 0, ".proof16Grind0");
    }

    function test_submitBatch16Grind8() public {
        _run(16, 8, ".proof16Grind8");
    }

    function test_submitBatch32Grind4() public {
        _run(32, 4, ".proof32Grind4");
    }
}

/// @dev Keep deployment and batch registration separate to respect Osaka's runtime limit.
contract DeepFriBatchFixture is Test {
    StarkBatchAggregator private agg;
    bytes32 private constant TARGET = 0xfc0dc7fd0cb830eb2205260035a7d631c2c8fa46aa80659f699e019999bc8998;

    // Replace the fixture's test pair before enrollment. Fixed addresses keep headers
    // reproducible even in the CI workspace with unoptimized code and different hashes.
    function configure(address entryPoint, uint8 queries, uint8 bits)
        external
        returns (StarkBatchAggregator, GlauxStarkDailyValidator daily)
    {
        address verifier = address(0xf112);
        deployCodeTo(
            "Poseidon2DeepFriBatchVerifier.sol:Poseidon2DeepFriBatchVerifier",
            abi.encode(TARGET, queries, bits),
            verifier
        );
        bytes32 program = Poseidon2DeepFriBatchVerifier(verifier).PROGRAM_ID();
        verifier = address(new DeepFriVerifierMock(Poseidon2DeepFriBatchVerifier(verifier)));
        deployCodeTo(
            "StarkBatchAggregator.sol:StarkBatchAggregator",
            abi.encode(entryPoint, verifier, verifier.codehash, program, uint256(60), uint8(1)),
            address(0xa667)
        );
        agg = StarkBatchAggregator(address(0xa667));
        deployCodeTo(
            "GlauxStarkDailyValidator.sol:GlauxStarkDailyValidator",
            abi.encode(address(agg), address(agg).codehash),
            address(0xda17)
        );
        daily = GlauxStarkDailyValidator(address(0xda17));
        assertEq(agg.VERIFIER_HASH(), verifier.codehash);
        assertEq(agg.SIG_PREFIX_LENGTH(), 60);
        return (agg, daily);
    }

    function checkRejection(StarkBatchAggregator.BatchHeader memory header, string memory path)
        external
        returns (bytes memory proof)
    {
        bytes32 h = agg.hashHeader(header);
        string memory data = vm.readFile("test/vectors/stark/stark-deep-fri-integration.json");
        assertEq(agg.publicInputsHash(header), vm.parseJsonBytes32(data, ".publicInputsHash"));
        proof = vm.parseJsonBytes(data, path);
        proof[584] ^= 0x01;
        vm.expectRevert(StarkBatchAggregator.InvalidBatchProof.selector);
        agg.submitBatch(header, proof);
        (bytes32 root, uint32 count, uint48 expiry) = agg.batches(h);
        assertEq(root, bytes32(0));
        assertEq(count, 0);
        assertEq(expiry, 0);

        proof[584] ^= 0x01;
    }

    function submit(StarkBatchAggregator.BatchHeader memory header, bytes calldata proof) external returns (bytes32 h) {
        h = agg.submitBatch(header, proof);
        emit log_named_uint("submitBatch", vm.lastCallGas().gasTotalUsed);
        assertEq(h, agg.hashHeader(header));
        (bytes32 root, uint32 count, uint48 expiry) = agg.batches(h);
        assertEq(root, header.merkleBatchRoot);
        assertEq(count, header.opCount);
        assertEq(expiry, header.validUntil);
    }
}
