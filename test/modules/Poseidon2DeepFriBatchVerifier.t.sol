// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Poseidon2DeepFriBatchVerifier as Verifier} from "../../src/modules/Poseidon2DeepFriBatchVerifier.sol";

contract Poseidon2DeepFriConstructorTest is Test {
    function test_invalidParameters() public {
        for (uint256 i; i < 4; ++i) {
            bytes32 target = bytes32(uint256(0xffffffff00000001) << (64 * i));
            vm.expectRevert(Verifier.InvalidTargetCommitment.selector);
            new Verifier(target, 16, 0);
        }
        vm.expectRevert(Verifier.InvalidQueryCount.selector);
        new Verifier(0, 7, 0);
        vm.expectRevert(Verifier.InvalidQueryCount.selector);
        new Verifier(0, 129, 0);
        vm.expectRevert(Verifier.InvalidGrindingBits.selector);
        new Verifier(0, 16, 25);
    }

    function test_parameterBoundaries() public {
        assertEq(new Verifier(0, 8, 0).NUM_QUERIES(), 8);
        Verifier v = new Verifier(0, 128, 24);
        assertEq(v.NUM_QUERIES(), 128);
        assertEq(v.GRINDING_BITS(), 24);
    }
}

contract Poseidon2DeepFriBatchVerifierTest is Test {
    Verifier private constant FRI = Verifier(address(0xf112));
    string private constant ARTIFACT = "Poseidon2DeepFriBatchVerifier.sol:Poseidon2DeepFriBatchVerifier";
    bytes32 private constant TARGET = 0xfc0dc7fd0cb830eb2205260035a7d631c2c8fa46aa80659f699e019999bc8998;
    bytes32 private constant INPUTS = 0x36e9a9bb950ff9dee5ce07bfb77f70bf05c7cd98ab916ec0edf28b1b3c2d125d;

    function setUp() public {
        _deploy(16, 0);
    }

    function _deploy(uint8 queries, uint8 bits) private {
        deployCodeTo(ARTIFACT, abi.encode(TARGET, queries, bits), address(FRI));
    }

    function _vectors() private view returns (string memory) {
        return vm.readFile("test/vectors/stark/stark-deep-fri.json");
    }

    function _proof() private view returns (bytes memory) {
        return vm.parseJsonBytes(_vectors(), ".valid[0].proof");
    }

    function _valid(string memory path) private {
        string memory data = _vectors();
        bytes32 inputs = vm.parseJsonBytes32(data, string.concat(path, ".publicInputsHash"));
        bytes memory proof = vm.parseJsonBytes(data, string.concat(path, ".proof"));
        bool accepted = FRI.verifyExperimentalPreimageProof(inputs, proof);
        emit log_named_uint("verifyExperimentalPreimageProof", vm.lastCallGas().gasTotalUsed);
        assertTrue(accepted);
    }

    function test_verifyExperimentalPreimageProofGas16AndSecondHeader() public {
        assertEq(FRI.CONSTANTS_DIGEST(), vm.parseJsonBytes32(_vectors(), ".constantsDigest"));
        assertEq(FRI.PROGRAM_ID(), vm.parseJsonBytes32(_vectors(), ".programId"));
        assertEq(FRI.TARGET_COMMITMENT(), TARGET);
        _valid(".valid[0]");
        _valid(".valid[3]");
    }

    function test_verifyExperimentalPreimageProofGas16Grind8() public {
        _deploy(16, 8);
        _valid(".valid[1]");
    }

    function test_verifyExperimentalPreimageProofGas32Grind4() public {
        _deploy(32, 4);
        _valid(".valid[2]");
    }

    function test_statementBinding() public {
        bytes memory proof = _proof();
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS ^ bytes32(uint256(1)), proof));
        Verifier other = Verifier(deployCode(ARTIFACT, abi.encode(TARGET, 16, 0)));
        assertFalse(other.verifyExperimentalPreimageProof(INPUTS, proof));
        deployCodeTo(ARTIFACT, abi.encode(TARGET ^ bytes32(uint256(1)), 16, 0), address(FRI));
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
    }

    function test_authenticatedNegatives() public view {
        string memory data = _vectors();
        uint256 n = abi.decode(vm.parseJson(data, ".authenticatedNegative[*].name"), (string[])).length;
        assertEq(n, 6);
        for (uint256 i; i < n; ++i) {
            string memory path = string.concat(".authenticatedNegative[", vm.toString(i), "].proof");
            assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, vm.parseJsonBytes(data, path)), path);
        }
    }

    function test_compactNegatives() public {
        string memory data = _vectors();
        uint256 n = abi.decode(vm.parseJson(data, ".negative[*].name"), (string[])).length;
        assertEq(n, 7);
        for (uint256 i; i < n; ++i) {
            string memory path = string.concat(".negative[", vm.toString(i), "].");
            uint256 base = vm.parseJsonUint(data, string.concat(path, "base"));
            _deploy(16, base == 1 ? 8 : 0);
            bytes memory proof = vm.parseJsonBytes(data, string.concat(".valid[", vm.toString(base), "].proof"));
            uint256 at = vm.parseJsonUint(data, string.concat(path, "offset"));
            uint256 remove = vm.parseJsonUint(data, string.concat(path, "remove"));
            bytes memory insert = vm.parseJsonBytes(data, string.concat(path, "insert"));
            bytes memory changed = new bytes(proof.length - remove + insert.length);
            assembly ("memory-safe") {
                let src := add(proof, 32)
                let dst := add(changed, 32)
                mcopy(dst, src, at)
                mcopy(add(dst, at), add(insert, 32), mload(insert))
                mcopy(add(add(dst, at), mload(insert)), add(add(src, at), remove), sub(sub(mload(proof), at), remove))
            }
            assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, changed), path);
        }
    }

    function test_independentRejections() public {
        string memory data = vm.readFile("test/vectors/stark/stark-deep-fri-integration.json");
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, vm.parseJsonBytes(data, ".badOod")));
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, vm.parseJsonBytes(data, ".badDeep")));
        bytes memory proof = _proof();
        proof[584 + 16 * 128] ^= 0x01;
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
        _deploy(16, 8);
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, vm.parseJsonBytes(data, ".badWork")));
    }

    function test_noncanonicalLimbs() public view {
        // First real/imaginary pair in OOD, final, trace, quotient and all four FRI layers of vector zero.
        uint256[8] memory starts = [uint256(64), 560, 584, 3848, 8648, 9896, 10760, 11240];
        bytes memory proof = _proof();
        for (uint256 i; i < starts.length; ++i) {
            for (uint256 j; j < 16; j += 8) {
                uint256 at = starts[i] + j;
                uint256 saved;
                assembly ("memory-safe") {
                    let p := add(add(proof, 32), at)
                    saved := mload(p)
                    mstore(p, or(shl(192, 0xffffffff00000001), shr(64, shl(64, saved))))
                }
                assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
                assembly ("memory-safe") {
                    let p := add(add(proof, 32), at)
                    mstore(p, saved)
                }
            }
        }
    }

    function test_truncatedSections() public view {
        bytes memory proof = _proof();
        uint256[14] memory ends = [uint256(32), 64, 192, 320, 432, 560, 576, 584, 3848, 8648, 9896, 10760, 11240, 11496];
        for (uint256 i; i < ends.length; ++i) {
            uint256 len = ends[i] - 1;
            assembly ("memory-safe") {
                mstore(proof, len)
            }
            assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
        }
    }

    function test_corruptRootsAndSwappedLeaves() public view {
        bytes memory proof = _proof();
        uint256[6] memory roots = [uint256(0), 32, 432, 464, 496, 528];
        for (uint256 i; i < roots.length; ++i) {
            proof[roots[i]] ^= 0x01;
            assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
            proof[roots[i]] ^= 0x01;
        }
        for (uint256 i = 584; i < 584 + 128; ++i) {
            (proof[i], proof[i + 128]) = (proof[i + 128], proof[i]);
        }
        assertFalse(FRI.verifyExperimentalPreimageProof(INPUTS, proof));
    }
}
