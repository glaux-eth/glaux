// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CurveFixture} from "./GlauxCoreReplacementV2.t.sol";
import {GlauxAccount} from "../src/GlauxAccount.sol";
import {GlauxChecks} from "../src/GlauxChecks.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {GlauxCommit} from "../src/lib/GlauxCommit.sol";
import {GlauxDigest as D} from "../src/lib/GlauxDigest.sol";
import "../src/lib/GlauxConstants.sol" as G;
import "../src/upgrades/GlauxCoreReplacementV2.sol" as U;

contract GlauxCoreReplacementV2CustodyTest is CurveFixture {
    // A copy of the deployed code exposes the inner checks normally preceded by GlauxAccount's own guards.
    function testInnerGuards() public {
        address frame = address(0xaabb);
        vm.etch(frame, core.code);
        failed(frame, bytes.concat(G.SEL_SPEND), G.BadState.selector);
        PackedUserOperation memory op;
        vm.prank(G.ENTRYPOINT);
        assertEq(U.GlauxCoreReplacementV2(payable(frame)).validateUserOp(op, HASH, 0), 1);
        setWord(frame, G.STATE_SLOT, state());
        failed(frame, bytes.concat(G.SEL_EXEC4337), G.BadState.selector);
        failed(frame, bytes.concat(G.SEL_CONFIG), G.BadState.selector);
        bytes memory input = abi.encodeCall(GlauxAccount.isValidSignature, (HASH, hex"1234"));
        failed(frame, input, G.BadState.selector);
        assembly ("memory-safe") { mstore(input, 102) }
        vm.prank(C);
        assertEq(invoke(frame, input), abi.encode(bytes4(0xffffffff)));
    }

    function testValueAndCallGas() public {
        vm.deal(a, 2);
        address target = address(0xaaaa);
        guarded(execution(abi.encodePacked(hex"01", target, hex"0101", uint32(20000), uint24(0))));
        assertEq(target.balance, 1);
        bytes memory wire = execution(abi.encodePacked(hex"01", target, hex"0101", uint32(1000000), uint24(0)));
        vm.prank(G.ENTRYPOINT);
        (bool ok, bytes memory err) = a.call{gas: 400000}(wire);
        assertFalse(ok);
        assertEq(err, abi.encodePacked(G.BadState.selector));
    }

    function testChangeReplyCannotSupplyAnUnsignedUpdate() public {
        vm.mockCall(C, GlauxChecks.checkChange.selector, new bytes(224));
        bytes memory head = bytes.concat(G.SEL_CONFIG, curve(HASH, 3, 0));
        failed(a, bytes.concat(head, hex"0103", new bytes(96)), G.BadState.selector);
        head = bytes.concat(head, hex"0102", new bytes(96));
        failed(a, head, G.BadEncoding.selector);
        head = bytes.concat(head, key(5));
        failed(a, head, G.BadEncoding.selector);
        failed(a, bytes.concat(head, new bytes(64)), G.BadState.selector);
    }

    function testCertificateReplyFaults() public {
        vm.mockCall(C, GlauxChecks.checkCertificates.selector, new bytes(800));
        failed(a, bytes.concat(G.SEL_PQ_CERT, hex"05"), G.BadState.selector);
        vm.mockCall(C, GlauxChecks.checkMigra.selector, new bytes(832));
        failed(a, migration(address(0)), G.BadState.selector);
        failed(a, bytes.concat(G.SEL_MIGRA, hex"00"), G.BadState.selector);
        setWord(a, G.STATE_SLOT, state() | G.MODE_PQ);
        failed(a, bytes.concat(G.SEL_PQ_CERT, hex"01"), G.BadState.selector);
        vm.mockCall(C, GlauxChecks.checkPqModule.selector, new bytes(128));
        bytes memory h = abi.encodePacked(G.SEL_PQ_MODULE, pq(), address(0), bytes32(0));
        failed(a, bytes.concat(h, HASH, new bytes(G.PQ_PAIR_LEN)), G.BadState.selector);
        failed(a, bytes.concat(h, bytes32(0), new bytes(G.PQ_PAIR_LEN)), G.BadState.selector);
        vm.mockCall(C, GlauxChecks.checkPqSpend.selector, abi.encode(HASH));
        failed(a, abi.encodePacked(G.SEL_PQ_SPEND, UNTIL, pq(), new bytes(G.PQ_PAIR_LEN), hex"00"), G.BadState.selector);
    }
}

contract GlauxCoreReplacementV2TypedTest is CurveFixture {
    function configure(bytes memory first, bytes memory secondKey) private returns (bytes memory) {
        slots[0] = keccak256(first);
        slots[1] = keccak256(secondKey);
        bytes32 x = GlauxCommit.commitX(root, 0);
        config = GlauxCommit.commitC(3, slots, x);
        setWord(a, G.STATE_SLOT, GlauxCommit.withCommitment(state(), config));
        return abi.encodePacked(UNTIL, hex"04", first, secondKey, slots[2], x);
    }

    function typed(bytes32 structHash) private view returns (bytes memory) {
        return sign(11, D.eip712TypedDigestFor(a, structHash));
    }

    function testTypedVotes() public {
        bytes memory prefix = configure(abi.encodePacked(hex"04", vm.addr(11)), key(1));
        bytes32 d = wrap(keccak256(abi.encode(G.MESSAGE_TYPEHASH, block.chainid, HASH, UNTIL)));
        bytes memory s = typed(D.messageVoteStructHash(block.chainid, HASH, UNTIL, 0, slots[0]));
        relay(bytes.concat(prefix, s, vote(d, 1)), 0x1626ba7e);
        d = wrap(keccak256(abi.encode(G.USEROP_TYPEHASH, HASH, UNTIL)));
        s = typed(D.userOpVoteStructHash(HASH, UNTIL, 0, slots[0]));
        PackedUserOperation memory op;
        op.callData = execution(hex"00");
        op.signature = bytes.concat(prefix, s, vote(d, 1));
        vm.prank(G.ENTRYPOINT);
        assertEq(GlauxAccount(payable(a)).validateUserOp(op, HASH, 0), uint256(UNTIL) << 160);
        d = wrap(keccak256(abi.encode(G.SPEND_TYPEHASH, block.chainid, uint64(7), UNTIL, keccak256(""))));
        s = typed(D.spendVoteStructHash(block.chainid, 7, UNTIL, keccak256(""), 0, slots[0]));
        guarded(bytes.concat(G.SEL_SPEND, prefix, s, vote(d, 1), hex"00"));
    }

    function testSameMaterial() public {
        bytes memory prefix = configure(key(0), abi.encodePacked(hex"04", vm.addr(11)));
        assertEq(
            GlauxAccount(payable(a)).isValidSignature(HASH, bytes.concat(prefix, new bytes(128))), bytes4(0xffffffff)
        );
    }

    function p256Key(uint256 secret, uint8 kind) private pure returns (bytes memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(secret);
        return abi.encodePacked(kind, x, y);
    }

    function p256Sign(uint256 secret, bytes32 d) private pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(secret, d);
        return abi.encodePacked(r, s);
    }

    function testWebAuthnAndRawP256() public {
        bytes memory prefix = configure(p256Key(13, 2), p256Key(14, 1));
        bytes32 d = wrap(keccak256(abi.encode(G.MESSAGE_TYPEHASH, block.chainid, HASH, UNTIL)));
        bytes32 challenge = wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, d, 0, slots[0])));
        bytes32 raw = wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, d, 1, slots[1])));
        bytes memory ad = new bytes(37);
        ad[32] = 0x05;
        bytes memory fields = bytes('"origin":"https://example.org"');
        bytes32 clientHash =
            sha256(abi.encodePacked('{"type":"webauthn.get","challenge":"', D.base64url(challenge), '",', fields, "}"));
        bytes memory web = abi.encodePacked(
            uint8(37), ad, uint16(fields.length), fields, p256Sign(13, sha256(bytes.concat(ad, clientHash)))
        );
        relay(bytes.concat(prefix, web, p256Sign(14, raw)), 0x1626ba7e);
        web[0] = 0;
        assertEq(GlauxAccount(payable(a)).isValidSignature(HASH, bytes.concat(prefix, web)), bytes4(0xffffffff));
    }
}
