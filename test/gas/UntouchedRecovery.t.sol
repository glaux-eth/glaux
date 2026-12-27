// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {GlauxEncoder, GlauxRef, ECall} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";

/// @notice Chain B leg of scripts/e8/adapters/glaux.py. Run with --isolate for transaction gas.
contract UntouchedRecoveryTest is BirthKit {
    address private constant IMPLEMENTATION = 0x515cb09D86E877D03A4eFd7cABA6de408d3b5C62;
    address private constant ENTRY = 0x4F0608B99569C1691E25a3837E2e8acC91fd3230;
    /// @dev The implementation of scripts/e8/manifest.json. The recorded calldata hashes sign for its clones.
    address private constant V060_IMPLEMENTATION = 0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06;
    address private constant PAYEE = address(uint160(type(uint160).max / 255 * 0xb0));
    uint40 private constant EXPIRY = 1_700_003_607;

    function setUp() public override {
        vm.chainId(31338);
        vm.warp(EXPIRY - 1 hours);
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        _nick("F", P256_SOFT_ARTIFACT, "", P256_SOFT_ADDR);
        _nick("V", "GlauxSlhVerifier.sol:GlauxSlhVerifier", "", SLH_VERIFIER_ADDR);
        _nick("C", "GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        _nick("R", "GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        _nick("I", "GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR), IMPLEMENTATION);
        _nick("E", "GlauxEntry.sol:GlauxEntry", abi.encode(IMPLEMENTATION), ENTRY);
        vm.label(ENTRY, "GlauxEntry");
    }

    function _nick(string memory role, string memory artifact, bytes memory args, address expected) private {
        bytes32 salt = keccak256(abi.encodePacked("glaux/deploy/v1/", role));
        bytes memory result = callOkValue(NICK, 0, abi.encodePacked(salt, vm.getCode(artifact), args));
        assertEq(result, abi.encodePacked(expected), artifact);
    }

    // Public test vectors A through F from scripts/e8/anvil_world.py.
    function _secp(uint8 index) private pure returns (BKey memory) {
        uint256 scalar = type(uint256).max / 15 * (index + 1);
        return BKey(3, scalar, abi.encodePacked(vm.addr(scalar)));
    }

    function _birth(uint8 n, address implementation) private pure returns (BBirth memory b) {
        b.n = n;
        for (uint8 i; i < n; ++i) {
            b.keys[i] = _secp(i);
        }
        b.h = birthOpening(n, b.keys);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddressOf(implementation, b.c);
        for (uint8 i; i < n; ++i) {
            bytes32 message = birthStructHash(b.c, i, b.h.slotHashes[i]);
            b.proofs[i] = curveProof(b.keys[i], signStruct(b.keys[i], b.acct, message));
        }
        b.segment = rebuildSegment(b);
    }

    function _replace(BBirth memory b, uint8 index, uint8 left, uint8 right, uint8 saltByte)
        private
        pure
        returns (bytes memory encoded)
    {
        BKey memory incoming = _secp(b.n + index);
        bytes32 salt = bytes32(type(uint256).max / 255 * saltByte);
        VoteOp memory op = configVote(b.acct, index + 1, GlauxEncoder.REPLACE, index, slotHashOf(incoming), salt);
        bytes memory votes =
            abi.encodePacked(curveOpeningOf(b, left, right), signVote(b, left, op), signVote(b, right, op));
        bytes memory proof = curveProof(incoming, signCurve(incoming, b.acct, op.digest));
        encoded = abi.encodePacked(votes, GlauxEncoder.REPLACE, index, bytes32(0), b.h.salt, salt, proof);
        b.keys[index] = incoming;
        b.h.slotHashes[index] = slotHashOf(incoming);
        b.h.salt = salt;
    }

    function _spend(BBirth memory b, uint64 nonce) private view returns (bytes memory) {
        ECall[] memory calls = new ECall[](1);
        calls[0] = ECall(PAYEE, 0.5 ether, 30_000, "");
        VoteOp memory op = spendVote(b.acct, block.chainid, nonce, EXPIRY, GlauxRef.callsHash(calls));
        return abi.encodePacked(sigPrefix(b, 0, 1, EXPIRY, op), GlauxEncoder.calls(calls));
    }

    /// @return b The account with the keys and salt it has after both replacements.
    /// @return stale A spend signed with the birth keys.
    /// @return data The GlauxEntry calldata of the recovery.
    function _recovery(uint8 n, address implementation)
        private
        view
        returns (BBirth memory b, bytes memory stale, bytes memory data)
    {
        b = _birth(n, implementation);
        stale = abi.encodePacked(SEL_SPEND, _spend(b, 1));
        // B+C then D+C replace A and B in the three-key case. C+D sign both in the four-key case.
        bytes memory first = _replace(b, 0, n - 2, n - 1, 0xa1);
        bytes memory second = _replace(b, 1, n == 3 ? 0 : 2, n - 1, 0xb2);
        bytes memory tail = abi.encodePacked(SEL_UPDATE_SPEND, uint8(2), first, second, _spend(b, 0));
        data = entryCalldata(b.c, b.segment, tail);
    }

    function _recover(uint8 n, bytes32 expectedHash) private {
        (,, bytes memory recorded) = _recovery(n, V060_IMPLEMENTATION);
        assertEq(keccak256(recorded), expectedHash, "Python recovery codec parity");
        (BBirth memory b, bytes memory stale, bytes memory data) = _recovery(n, IMPLEMENTATION);
        assertEq(data.length, recorded.length, "calldata length differs from the recorded recovery");
        assertEq(b.acct.code.length, 0);
        assertEq(PAYEE.balance, 0);
        // A plain deposit costs 21,000 gas only when Forge meters complete transactions.
        callOkValue(b.acct, 2 ether, "");
        bool isolated = vm.lastCallGas().gasTotalUsed == 21_000;

        callOkValue(ENTRY, 0, data);
        uint256 used = vm.lastCallGas().gasTotalUsed;
        if (isolated) emit log_named_uint("GlauxEntry transaction gas", used);
        emit log_named_uint("Calldata bytes", data.length);
        assertEq(b.acct.code, cloneRuntime(IMPLEMENTATION));
        assertEq(stateOf(b.acct), birthWord(commitmentOf(b.h)) | (2 << 40) | 1, "two updates and one spend");
        assertEq(b.acct.balance, 1.5 ether);
        assertEq(PAYEE.balance, 0.5 ether);
        expectRevertExactKeepsBalances(b.acct, 0, stale, errBadConfig());
    }

    function test_threeKeySequentialRetirement() public {
        _recover(3, 0x564b3161cc2b6655f2d130f355de24a18d3a228b0df77b945038a6d72bb2488c);
    }

    function test_fourKeySimultaneousLoss() public {
        _recover(4, 0x633714a1584e4c596d475f2a8bd390b4be9bdb7ef493c1335f94e436aead6b22);
    }
}
