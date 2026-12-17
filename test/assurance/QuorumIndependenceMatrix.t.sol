// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxSlhVerifier} from "../../src/GlauxSlhVerifier.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {BirthKit, BBirth, BKey} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp, moduleVoteOp, voteFor, voteStructHash} from "../lib/Vote.sol";

/// @notice Shared helpers for the 10-pair, WebAuthn/P-256, rogue-key, and honest-oracle invariant assurance suites.
abstract contract QuorumAssuranceKit is BirthKit {
    uint256 internal constant Q_FUNDS = 10 ether;
    uint256 internal constant Q_SENT = 1000;
    uint256 internal constant Q_WINDOW = 1 hours;
    uint256 internal constant Q_NONCE_MASK = (uint256(1) << 40) - 1;
    uint256 internal constant Q_ONE_UPDATE = uint256(1) << 40;
    uint256 internal constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    bytes4 internal constant Q_MAGIC_OK = 0x1626ba7e;
    bytes4 internal constant Q_MAGIC_NO = 0xffffffff;
    address internal constant Q_P256_PRECOMPILE = address(0x100);
    address internal constant Q_SHA256_PRECOMPILE = address(0x02);
    address internal constant Q_MODULE = address(uint160(0xBEEF01));

    struct Sig {
        bytes sig;
        bytes32 m;
        uint256 r;
        uint256 s;
    }

    function _anchorN(BKey[4] memory keys, uint8 n) internal returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h.n = n;
        for (uint256 j = 0; j < n; j++) {
            b.h.slotHashes[j] = slotHashOf(keys[j]);
        }
        (b.acct, b.c) = anchoredClone(b.h, 0);
        vm.deal(b.acct, Q_FUNDS);
    }

    function _calls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, Q_SENT, 100_000, "");
    }

    function _vu() internal view returns (uint40) {
        return uint40(block.timestamp + Q_WINDOW);
    }

    function _spendWith(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(SEL_SPEND, vu, curveOpeningOf(b, i0, i1), s0, s1, GlauxEncoder.calls(_calls()));
    }

    struct ReplaceCall {
        uint8 i0;
        uint8 i1;
        uint8 idx;
        BKey nk;
        bytes32 newSalt;
        bytes s0;
        bytes s1;
        bytes candSig;
    }

    struct ModuleCall {
        uint8 i0;
        uint8 i1;
        address modAddr;
        bytes32 modHash;
        bytes32 initPolicy;
        bytes32 newSalt;
        bytes s0;
        bytes s1;
    }

    function _replaceCalldata(BBirth memory b, ReplaceCall memory c) internal pure returns (bytes memory) {
        bytes memory head = abi.encodePacked(SEL_CONFIG, curveOpeningOf(b, c.i0, c.i1), c.s0, c.s1);
        return bytes.concat(
            head,
            abi.encodePacked(
                GlauxEncoder.REPLACE, c.idx, rootOf(b.h), b.h.salt, c.newSalt, c.nk.kind, c.nk.key, c.candSig
            )
        );
    }

    function _candReplaceSig(BBirth memory b, uint8 idx, BKey memory nk, bytes32 newSalt, uint16 un)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 sh = keccak256(abi.encode(CONFIG_TYPEHASH, un, GlauxEncoder.REPLACE, idx, slotHashOf(nk), newSalt));
        return signStruct(nk, b.acct, sh);
    }

    function _setModuleCalldata(BBirth memory b, ModuleCall memory c) internal pure returns (bytes memory) {
        bytes memory head = abi.encodePacked(SEL_CONFIG, curveOpeningOf(b, c.i0, c.i1), c.s0, c.s1);
        return bytes.concat(
            head,
            abi.encodePacked(uint8(5), uint8(0), rootOf(b.h), b.h.salt, c.newSalt, c.modAddr, c.modHash, c.initPolicy)
        );
    }

    function _rejected(address acct, bytes memory cd) internal returns (bytes memory ret, Vm.AccountAccess[] memory d) {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 held = acct.balance;
        uint256 paid = RECIPIENT.balance;
        bool ok;
        startDiff();
        (ok, ret) = acct.call(cd);
        d = stopDiff();
        assertFalse(ok, "rejected: call succeeded");
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, held, "rejected: account balance");
        assertEq(RECIPIENT.balance, paid, "rejected: recipient balance");
        assertEq(countWrites(d, acct, false), 0, "rejected: surviving storage write");
    }

    function _reject(address acct, bytes memory cd, bytes memory err) internal returns (Vm.AccountAccess[] memory d) {
        bytes memory ret;
        (ret, d) = _rejected(acct, cd);
        assertEq(ret, err, "rejected: revert data");
    }

    function _callValidateUserOp(BBirth memory b, bytes32 userOpHash, bytes memory sig)
        internal
        returns (uint256 validationData, Vm.AccountAccess[] memory d)
    {
        uint16 un = uint16((stateOf(b.acct) >> 40) & 0xffff);
        PackedUserOperation memory op;
        op.sender = b.acct;
        op.callData = abi.encodePacked(SEL_EXEC4337, b.c, un, GlauxEncoder.calls(_calls()));
        op.signature = sig;
        bytes memory payload = abi.encodeWithSelector(SEL_VALIDATE_USEROP, op, userOpHash, uint256(0));
        vm.prank(ENTRYPOINT);
        startDiff();
        (bool ok, bytes memory ret) = b.acct.call(payload);
        d = stopDiff();
        assertTrue(ok, "validateUserOp reverted");
        validationData = abi.decode(ret, (uint256));
    }

    function _call1271(address acct, bytes32 hash, bytes memory sig)
        internal
        returns (bytes4 magic, Vm.AccountAccess[] memory d)
    {
        startDiff();
        (bool ok, bytes memory ret) = acct.staticcall(abi.encodeWithSelector(SEL_IS_VALID_SIGNATURE, hash, sig));
        d = stopDiff();
        assertTrue(ok, "isValidSignature reverted");
        magic = abi.decode(ret, (bytes4));
    }

    function _modInv(uint256 a, uint256 modulus) internal view returns (uint256) {
        bytes memory input = abi.encode(uint256(32), uint256(32), uint256(32), a % modulus, modulus - 2, modulus);
        (bool ok, bytes memory ret) = address(5).staticcall(input);
        assertTrue(ok && ret.length == 32, "modexp inverse");
        return abi.decode(ret, (uint256));
    }

    function _signSecpWithNonce(uint256 sk, uint256 k, bytes32 m) internal returns (Sig memory out) {
        Vm.Wallet memory w = vm.createWallet(k);
        uint256 n = SECP256K1_N;
        assertLt(w.publicKeyX, n, "k1 R.x < n");
        out.m = m;
        out.r = w.publicKeyX;
        out.s = mulmod(_modInv(k, n), addmod(uint256(m), mulmod(out.r, sk, n), n), n);
        assertGt(out.s, 0, "k1 nonzero s");
        uint256 parity = w.publicKeyY & 1;
        if (out.s > SECP256K1_HALF_N) {
            out.s = n - out.s;
            parity ^= 1;
        }
        assertEq(ecrecover(m, uint8(27 + parity), bytes32(out.r), bytes32(out.s)), vm.addr(sk), "k1 sign check");
        out.sig = abi.encodePacked(bytes32(out.r), bytes32(out.s | (parity << 255)));
    }

    function _signP256WithNonce(uint256 sk, uint256 k, bytes32 m, bool webauthn)
        internal
        view
        returns (Sig memory out)
    {
        (uint256 rx,) = vm.publicKeyP256(k);
        uint256 n = P256_N;
        assertLt(rx, n, "p256 R.x < n");
        bytes32 backendMsg = webauthn ? webauthnHash(m, DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS) : m;
        out.m = backendMsg;
        out.r = rx;
        out.s = mulmod(_modInv(k, n), addmod(uint256(backendMsg), mulmod(out.r, sk, n), n), n);
        assertGt(out.s, 0, "p256 nonzero s");
        if (out.s > P256_HALF_N) out.s = n - out.s;
        if (webauthn) {
            out.sig = abi.encodePacked(
                uint8(DEFAULT_AUTH_DATA.length),
                DEFAULT_AUTH_DATA,
                uint16(DEFAULT_CLIENT_FIELDS.length),
                DEFAULT_CLIENT_FIELDS,
                bytes32(out.r),
                bytes32(out.s)
            );
        } else {
            out.sig = abi.encodePacked(bytes32(out.r), bytes32(out.s));
        }
    }

    function _recoverCoSeatOnOrder(Sig memory mine, uint256 knownSk, Sig memory other, uint256 n, uint256 expectedSk)
        internal
        view
        returns (uint256)
    {
        uint256 k = mulmod(addmod(uint256(mine.m) % n, mulmod(mine.r, knownSk, n), n), _modInv(mine.s, n), n);
        uint256 z = uint256(other.m) % n;
        uint256 rInv = _modInv(other.r, n);
        for (uint256 flip = 0; flip < 2; flip++) {
            uint256 kk = flip == 0 ? k : n - k;
            uint256 d = mulmod(addmod(mulmod(other.s, kk, n), n - z, n), rInv, n);
            if (d == expectedSk) return d;
        }
        revert("co-seat recovery failed");
    }
}

/// @notice Exhaustive 10-pair classical quorum matrix across spend, config (REPLACE + OP_SET_MODULE), ERC-4337,
/// ERC-1271, cross-surface vote transplants, self-replacement PoP separation, and birth/config/vote separation.
contract TenPairQuorumMatrixTest is QuorumAssuranceKit {
    function test_allTenPairs_allFourSurfaces_seatBindingAndSwaps() public {
        vm.etch(Q_MODULE, hex"600080fd");
        bytes32 modHash = Q_MODULE.codehash;
        uint256 pairIdx;
        for (uint8 k0 = 1; k0 <= 4; k0++) {
            for (uint8 k1 = k0; k1 <= 4; k1++) {
                pairIdx++;
                _exercisePair(k0, k1, 0x10000 + pairIdx * 16, modHash);
            }
        }
        assertEq(pairIdx, 10, "all 10 unordered pairs exercised");
    }

    function _exercisePair(uint8 k0, uint8 k1, uint256 seed, bytes32 modHash) internal {
        BKey[4] memory keys;
        keys[0] = makeKey(k0, seed + 1);
        keys[1] = makeKey(k1, seed + 2);
        keys[2] = makeKey(3, seed + 3);
        BBirth memory b = _anchorN(keys, 3);
        uint40 vu = _vu();

        bool sameSigShape = (k0 == k1) || (k0 != 2 && k1 != 2);
        bytes memory swapErr = sameSigShape ? errBadAuth() : errBadEncoding();

        // 1. SEL_SPEND: swapped votes & wrong voterIndex/voterSlotHash rejected; honest pair accepted.
        {
            VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));
            bytes memory s0 = signVote(b, 0, t);
            bytes memory s1 = signVote(b, 1, t);
            // Swapped signatures (BadAuth when wire shapes match, BadEncoding when kind 2 swaps with a 64B kind).
            _reject(b.acct, _spendWith(b, 0, 1, vu, s1, s0), swapErr);
            // Seat 0 signs seat 1's (voterIndex, voterSlotHash): always valid wire shape -> BadAuth on all 10 pairs.
            bytes memory wrongSlot0 = signCurve(
                b.keys[0],
                b.acct,
                b.keys[0].kind == 4
                    ? voteStructHash(t, 1, slotHashOf(b.keys[1]))
                    : voteFor(b.acct, t.digest, 1, slotHashOf(b.keys[1]))
            );
            _reject(b.acct, _spendWith(b, 0, 1, vu, wrongSlot0, s1), errBadAuth());
            uint256 st0 = stateOf(b.acct);
            callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, s0, s1));
            assertEq(stateOf(b.acct), st0 + 1, "pair spend accepted");
        }

        // 2. ERC-4337 validateUserOp: swapped rejected (validationData == 1), honest accepted (sigFailed == 0).
        {
            bytes32 uoHash = keccak256(abi.encode("pair.userop", seed));
            VoteOp memory t = userOpVote(b.acct, uoHash, vu);
            bytes memory s0 = signVote(b, 0, t);
            bytes memory s1 = signVote(b, 1, t);
            (uint256 badVal,) = _callValidateUserOp(b, uoHash, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), s1, s0));
            assertEq(badVal, 1, "pair userOp swapped rejected");
            (uint256 okVal,) = _callValidateUserOp(b, uoHash, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), s0, s1));
            assertEq(okVal & 1, 0, "pair userOp honest accepted");
        }

        // 3. ERC-1271 isValidSignature: swapped rejected (0xffffffff), honest accepted (0x1626ba7e).
        {
            bytes32 msgHash = keccak256(abi.encode("pair.1271", seed));
            VoteOp memory t = messageVote(b.acct, block.chainid, msgHash, vu);
            bytes memory s0 = signVote(b, 0, t);
            bytes memory s1 = signVote(b, 1, t);
            (bytes4 badMagic,) = _call1271(b.acct, msgHash, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), s1, s0));
            assertEq(badMagic, Q_MAGIC_NO, "pair 1271 swapped rejected");
            (bytes4 okMagic,) = _call1271(b.acct, msgHash, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), s0, s1));
            assertEq(okMagic, Q_MAGIC_OK, "pair 1271 honest accepted");
        }

        // 4. SEL_CONFIG OP_SET_MODULE = 5 & 5. SEL_CONFIG REPLACE
        _exercisePairConfig(b, seed, modHash, swapErr);
    }

    function _exercisePairConfig(BBirth memory b, uint256 seed, bytes32 modHash, bytes memory swapErr) internal {
        // 4. SEL_CONFIG OP_SET_MODULE = 5: covers MODULE_CONFIG_VOTE_TYPEHASH across all 10 pairs.
        {
            bytes32 newSalt = keccak256(abi.encode("pair.mod.salt", seed));
            bytes32 policy = keccak256(abi.encode("pair.mod.policy", seed));
            VoteOp memory t = moduleVoteOp(b.acct, 1, Q_MODULE, modHash, policy, newSalt);
            bytes memory s0 = signVote(b, 0, t);
            bytes memory s1 = signVote(b, 1, t);
            _reject(
                b.acct, _setModuleCalldata(b, ModuleCall(0, 1, Q_MODULE, modHash, policy, newSalt, s1, s0)), swapErr
            );
            callOkValue(b.acct, 0, _setModuleCalldata(b, ModuleCall(0, 1, Q_MODULE, modHash, policy, newSalt, s0, s1)));
            assertEq((stateOf(b.acct) >> 40) & 0xffff, 1, "pair OP_SET_MODULE accepted");
            b.h.salt = newSalt;
            b.c = commitmentOf(b.h);
        }

        // 5. SEL_CONFIG REPLACE: swapped votes rejected, honest accepted.
        {
            BKey memory nk = makeKey(3, seed + 9);
            bytes32 newSalt = keccak256(abi.encode("pair.rep.salt", seed));
            VoteOp memory t = configVote(b.acct, 2, GlauxEncoder.REPLACE, 2, slotHashOf(nk), newSalt);
            bytes memory s0 = signVote(b, 0, t);
            bytes memory s1 = signVote(b, 1, t);
            bytes memory candSig = _candReplaceSig(b, 2, nk, newSalt, 2);
            _reject(b.acct, _replaceCalldata(b, ReplaceCall(0, 1, 2, nk, newSalt, s1, s0, candSig)), swapErr);
            callOkValue(b.acct, 0, _replaceCalldata(b, ReplaceCall(0, 1, 2, nk, newSalt, s0, s1, candSig)));
            assertEq((stateOf(b.acct) >> 40) & 0xffff, 2, "pair REPLACE accepted");
        }
    }

    struct CrossCtx {
        BBirth b;
        uint40 vu;
        bytes32 sharedHash;
        VoteOp spOp;
        VoteOp uoOp;
        VoteOp msgOp;
    }

    function test_crossSurfaceAndPopNonTransferability_allFourKinds() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0x201);
        keys[1] = makeKey(2, 0x202);
        keys[2] = makeKey(3, 0x203);
        keys[3] = makeKey(4, 0x204);
        BBirth memory b = _anchorN(keys, 4);

        // Align numeric fields across surfaces so only domain/typehash separation prevents collisions.
        uint40 vu = uint40(block.timestamp + 1);
        bytes32 sharedHash = GlauxRef.callsHash(_calls());
        CrossCtx memory ctx = CrossCtx({
            b: b,
            vu: vu,
            sharedHash: sharedHash,
            spOp: spendVote(b.acct, block.chainid, 0, vu, sharedHash),
            uoOp: userOpVote(b.acct, sharedHash, vu),
            msgOp: messageVote(b.acct, block.chainid, sharedHash, vu)
        });

        for (uint8 i = 0; i < 4; i++) {
            _checkCrossSurfaceSeat(ctx, i);
            _checkSelfReplacePopSeat(b, i);
        }

        // Control: valid spend succeeds.
        callOkValue(b.acct, 0, _spendWith(b, 0, 3, vu, signVote(b, 0, ctx.spOp), signVote(b, 3, ctx.spOp)));
        assertEq(stateOf(b.acct) & Q_NONCE_MASK, 1, "control spend succeeded");
    }

    function _orderedPair(uint8 i) internal pure returns (uint8 other, uint8 i0, uint8 i1) {
        other = i == 0 ? 1 : 0;
        i0 = i < other ? i : other;
        i1 = i < other ? other : i;
    }

    function _checkCrossSurfaceSeat(CrossCtx memory ctx, uint8 i) internal {
        (uint8 other, uint8 i0, uint8 i1) = _orderedPair(i);
        bytes memory uoSigI = signVote(ctx.b, i, ctx.uoOp);
        {
            bytes memory spOther = signVote(ctx.b, other, ctx.spOp);
            bytes memory s0 = i == i0 ? uoSigI : spOther;
            bytes memory s1 = i == i0 ? spOther : uoSigI;
            _reject(ctx.b.acct, _spendWith(ctx.b, i0, i1, ctx.vu, s0, s1), errBadAuth());
        }
        {
            bytes memory msgOther = signVote(ctx.b, other, ctx.msgOp);
            bytes memory sig = abi.encodePacked(
                ctx.vu, curveOpeningOf(ctx.b, i0, i1), i == i0 ? uoSigI : msgOther, i == i0 ? msgOther : uoSigI
            );
            (bytes4 mBad,) = _call1271(ctx.b.acct, ctx.sharedHash, sig);
            assertEq(mBad, Q_MAGIC_NO, "userOp vote rejected on 1271");
        }
        {
            bytes memory msgSigI = signVote(ctx.b, i, ctx.msgOp);
            bytes memory uoOther = signVote(ctx.b, other, ctx.uoOp);
            bytes memory sig = abi.encodePacked(
                ctx.vu, curveOpeningOf(ctx.b, i0, i1), i == i0 ? msgSigI : uoOther, i == i0 ? uoOther : msgSigI
            );
            (uint256 uBad,) = _callValidateUserOp(ctx.b, ctx.sharedHash, sig);
            assertEq(uBad, 1, "1271 vote rejected on userOp");
        }
    }

    struct SelfRep {
        BBirth b;
        uint8 i;
        BKey twin;
        bytes32 salt;
        bytes cfgVoteI;
        bytes cfgVoteOther;
        bytes candPop;
    }

    function _rejectSelfReplace(SelfRep memory r, bytes memory sigI, bytes memory candSig) internal {
        (, uint8 i0, uint8 i1) = _orderedPair(r.i);
        bytes memory s0 = r.i == i0 ? sigI : r.cfgVoteOther;
        bytes memory s1 = r.i == i0 ? r.cfgVoteOther : sigI;
        _reject(
            r.b.acct, _replaceCalldata(r.b, ReplaceCall(i0, i1, r.i, r.twin, r.salt, s0, s1, candSig)), errBadAuth()
        );
    }

    function _checkSelfReplacePopSeat(BBirth memory b, uint8 i) internal {
        (uint8 other,,) = _orderedPair(i);
        // Same key kind as seat i so voter and candidate signatures share wire framing, isolating pure domain separation.
        BKey memory fresh = makeKey(b.keys[i].kind, 0x250 + i);
        bytes32 salt = keccak256(abi.encode("self.replace.salt", i));
        VoteOp memory cfgOp = configVote(b.acct, 1, GlauxEncoder.REPLACE, i, slotHashOf(fresh), salt);
        SelfRep memory r = SelfRep({
            b: b,
            i: i,
            twin: fresh,
            salt: salt,
            cfgVoteI: signVote(b, i, cfgOp),
            cfgVoteOther: signVote(b, other, cfgOp),
            candPop: _candReplaceSig(b, i, fresh, salt, 1)
        });

        // 1. Candidate PoP cannot stand in for voter i's config vote.
        _rejectSelfReplace(r, r.candPop, r.candPop);
        // 2. Vote bound to POST-state slotHash(fresh) instead of PRE-state slotHash(b.keys[i]) reverts BadAuth.
        bytes memory postSlotVote = signCurve(
            b.keys[i],
            b.acct,
            b.keys[i].kind == 4
                ? voteStructHash(cfgOp, i, slotHashOf(fresh))
                : voteFor(b.acct, cfgOp.digest, i, slotHashOf(fresh))
        );
        _rejectSelfReplace(r, postSlotVote, r.candPop);
        // 3. Voter i's config vote or birth PoP cannot stand in for candidate PoP (even when same key replaces itself).
        _checkSameKeySelfReplace(b, i, other, salt);
    }

    function _checkSameKeySelfReplace(BBirth memory b, uint8 i, uint8 other, bytes32 salt) internal {
        VoteOp memory selfOp = configVote(b.acct, 1, GlauxEncoder.REPLACE, i, slotHashOf(b.keys[i]), salt);
        SelfRep memory selfR = SelfRep({
            b: b,
            i: i,
            twin: b.keys[i],
            salt: salt,
            cfgVoteI: signVote(b, i, selfOp),
            cfgVoteOther: signVote(b, other, selfOp),
            candPop: _candReplaceSig(b, i, b.keys[i], salt, 1)
        });
        _rejectSelfReplace(selfR, selfR.cfgVoteI, selfR.cfgVoteI);
        _rejectSelfReplace(selfR, selfR.cfgVoteI, signBirth(b.keys[i], b.c, i, slotHashOf(b.keys[i])));
        _rejectSelfReplace(selfR, selfR.candPop, selfR.candPop);
    }
}

/// @notice Kind 1 vs Kind 2 exact domain separation, forgedZeroDigest(2, 4), non-canonical P-256 coordinate aliases,
/// and pairwise distinctness of all 21 operational typehashes.
contract WebAuthnP256DomainSeparationTest is QuorumAssuranceKit {
    // Valid P-256 vectors under on-curve keys with x = 0 and y = 1 (pinned in test/verify/GlauxVerifyP256.t.sol),
    // so x + p and y + p are genuine non-reduced aliases of verifying keys rather than off-curve points.
    bytes32 internal constant XZ_H = 0x9f13fd6608a56f5c727a20bc6481e0f304380a00273c491c3e250d5d11207c61;
    bytes32 internal constant XZ_R = 0x64a5f19735c301860a39aa6e55f81ecd732372bf57e6486b955c1a8b947cb204;
    bytes32 internal constant XZ_S = 0x52f145a676f837b806bf6d728d9c972af5568f358bdf896eb006e79cb9fc1e9c;
    bytes32 internal constant XZ_Y = 0x66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4;
    bytes32 internal constant Y1_H = 0xac72a73e5902c431698dd63c80869de28713ffe2f6f95ad5a53b88e2aa04eb76;
    bytes32 internal constant Y1_R = 0x39b2d44f6aafd9dcf034c1284b198bbac5b01ae68e13408ef36694b5c57b5f91;
    bytes32 internal constant Y1_S = 0x8cc67d730502385ce74376b30c00d9d47c0f2b2e55bcd4eddafba5e79d664a78;
    bytes32 internal constant Y1_X = 0x09e78d4ef60d05f750f6636209092bc43cbdd6b47e11a9de20a9feb2a50bb96c;

    function test_twinP256_rejectedAcrossAllSurfaces_zeroBackendAndSha256Calls() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0x301);
        keys[1] = BKey({kind: 2, sk: keys[0].sk, key: keys[0].key});
        keys[2] = makeKey(3, 0x302);
        BBirth memory b = _anchorN(keys, 3);
        uint40 vu = _vu();

        // ERC-4337 validateUserOp with twin P-256 seats (0, 1): returns 1 with zero P-256/SHA-256 calls.
        bytes32 uoHash = keccak256("twin.userop");
        VoteOp memory uoOp = userOpVote(b.acct, uoHash, vu);
        {
            (uint256 val, Vm.AccountAccess[] memory dUo) = _callValidateUserOp(b, uoHash, sigPrefix(b, 0, 1, vu, uoOp));
            assertEq(val, 1, "twin p256 validateUserOp rejected");
            assertNoAccess(dUo, Q_P256_PRECOMPILE);
            assertNoAccess(dUo, P256_SOFT_ADDR);
            assertNoAccess(dUo, Q_SHA256_PRECOMPILE);
        }

        // ERC-1271 isValidSignature with twin P-256 seats (0, 1): returns 0xffffffff with zero P-256/SHA-256 calls.
        bytes32 msgHash = keccak256("twin.1271");
        VoteOp memory msgOp = messageVote(b.acct, block.chainid, msgHash, vu);
        {
            (bytes4 magic, Vm.AccountAccess[] memory d1271) = _call1271(b.acct, msgHash, sigPrefix(b, 0, 1, vu, msgOp));
            assertEq(magic, Q_MAGIC_NO, "twin p256 1271 rejected");
            assertNoAccess(d1271, Q_P256_PRECOMPILE);
            assertNoAccess(d1271, P256_SOFT_ADDR);
            assertNoAccess(d1271, Q_SHA256_PRECOMPILE);
        }

        // Birth with twin P-256 seats (1, 2) reverts Duplicate().
        {
            installEntry();
            BBirth memory dupBirth = makeBirth(3, [uint8(1), 2, 3, 0], 0x303);
            dupBirth.keys[1] = BKey({kind: 2, sk: dupBirth.keys[0].sk, key: dupBirth.keys[0].key});
            dupBirth.h = birthOpening(3, dupBirth.keys);
            dupBirth.c = commitmentOf(dupBirth.h);
            dupBirth.acct = cloneAddress(dupBirth.c);
            for (uint8 j = 0; j < 3; j++) {
                dupBirth.proofs[j] = abi.encodePacked(
                    dupBirth.keys[j].kind,
                    dupBirth.keys[j].key,
                    signBirth(dupBirth.keys[j], dupBirth.c, j, dupBirth.h.slotHashes[j])
                );
            }
            bytes memory seg = rebuildSegment(dupBirth);
            address acct = createClone(dupBirth.c);
            _reject(acct, initCalldata(seg), errDuplicate());
        }

        // Control: independent pair (0, 2) succeeds on 4337 and 1271.
        {
            (uint256 okVal,) = _callValidateUserOp(b, uoHash, sigPrefix(b, 0, 2, vu, uoOp));
            assertEq(okVal & 1, 0, "control 4337");
        }
        {
            (bytes4 okMagic,) = _call1271(b.acct, msgHash, sigPrefix(b, 0, 2, vu, msgOp));
            assertEq(okMagic, Q_MAGIC_OK, "control 1271");
        }
    }

    function test_rawP256AndWebAuthnSignaturesNotInterchangeable_andForeignLeadingChallengeRejected() public {
        BKey memory kRaw = makeKey(1, 0x311);
        BKey memory kWeb = BKey({kind: 2, sk: kRaw.sk, key: kRaw.key});
        BKey memory kOther = makeKey(3, 0x312);
        BKey memory kSpare = makeKey(3, 0x313);

        BKey[4] memory keysWeb;
        keysWeb[0] = kWeb;
        keysWeb[1] = kOther;
        keysWeb[2] = kSpare;
        BBirth memory bWeb = _anchorN(keysWeb, 3);

        uint40 vu = _vu();
        VoteOp memory tWeb = spendVote(bWeb.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));
        // Raw P-256 signature over vote_A wrapped in a WebAuthn envelope -> BadAuth.
        {
            (bytes32 rr, bytes32 rs) = vm.signP256(kRaw.sk, keyVote(bWeb, 0, tWeb));
            bytes memory wrappedRaw = abi.encodePacked(
                uint8(DEFAULT_AUTH_DATA.length),
                DEFAULT_AUTH_DATA,
                uint16(DEFAULT_CLIENT_FIELDS.length),
                DEFAULT_CLIENT_FIELDS,
                rr,
                rs
            );
            _reject(bWeb.acct, _spendWith(bWeb, 0, 1, vu, wrappedRaw, signVote(bWeb, 1, tWeb)), errBadAuth());
        }

        // Authenticator signed a foreign leading challenge while `fields` carries the genuine vote challenge as a
        // duplicate key -> BadAuth: the verifier fixes the leading challenge to the vote and never parses `fields`
        // (Spec §11.2), so a duplicate "challenge" key cannot redirect the signed challenge.
        {
            bytes memory injectedFields = abi.encodePacked(
                '"origin":"https://example.test","challenge":"',
                GlauxRef.base64url(abi.encodePacked(keyVote(bWeb, 0, tWeb))),
                '"'
            );
            (bytes32 ir, bytes32 is_) =
                vm.signP256(kWeb.sk, webauthnHash(keccak256("injected.challenge"), DEFAULT_AUTH_DATA, injectedFields));
            bytes memory injectedSig = abi.encodePacked(
                uint8(DEFAULT_AUTH_DATA.length),
                DEFAULT_AUTH_DATA,
                uint16(injectedFields.length),
                injectedFields,
                ir,
                is_
            );
            _reject(bWeb.acct, _spendWith(bWeb, 0, 1, vu, injectedSig, signVote(bWeb, 1, tWeb)), errBadAuth());
        }

        // Stripped WebAuthn (r, s) submitted to a kind-1 seat on the same key -> BadAuth.
        {
            BKey[4] memory keysRaw;
            keysRaw[0] = kRaw;
            keysRaw[1] = kOther;
            keysRaw[2] = kSpare;
            BBirth memory bRaw = _anchorN(keysRaw, 3);
            VoteOp memory tRaw = spendVote(bRaw.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));
            (bytes32 wr, bytes32 ws) =
                vm.signP256(kRaw.sk, webauthnHash(keyVote(bRaw, 0, tRaw), DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS));
            _reject(
                bRaw.acct, _spendWith(bRaw, 0, 1, vu, abi.encodePacked(wr, ws), signVote(bRaw, 1, tRaw)), errBadAuth()
            );
            callOkValue(bRaw.acct, 0, _spendWith(bRaw, 0, 1, vu, signVote(bRaw, 0, tRaw), signVote(bRaw, 1, tRaw)));
        }

        // Control: genuine spend succeeds on WebAuthn account.
        callOkValue(bWeb.acct, 0, _spendWith(bWeb, 0, 1, vu, signVote(bWeb, 0, tWeb), signVote(bWeb, 1, tWeb)));
    }

    function test_forgedZeroDigest_kinds2And4_rejectedAcrossAllSurfaces() public {
        for (uint8 kind = 2; kind <= 4; kind += 2) {
            (BKey memory zk, bytes memory forged) = forgedZeroDigest(kind);
            BKey[4] memory keys;
            keys[0] = zk;
            keys[1] = makeKey(3, uint256(0x320) + kind);
            keys[2] = makeKey(1, uint256(0x330) + kind);
            BBirth memory b = _anchorN(keys, 3);
            uint40 vu = _vu();

            // Spend
            VoteOp memory sp = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));
            _reject(b.acct, _spendWith(b, 0, 1, vu, forged, signVote(b, 1, sp)), errBadAuth());

            // Config REPLACE
            {
                BKey memory nk = makeKey(3, uint256(0x340) + kind);
                bytes32 salt = keccak256(abi.encode("zero.salt", kind));
                VoteOp memory cfg = configVote(b.acct, 1, GlauxEncoder.REPLACE, 2, slotHashOf(nk), salt);
                _reject(
                    b.acct,
                    _replaceCalldata(
                        b,
                        ReplaceCall(0, 1, 2, nk, salt, forged, signVote(b, 1, cfg), _candReplaceSig(b, 2, nk, salt, 1))
                    ),
                    errBadAuth()
                );
            }

            // ERC-4337 validateUserOp
            {
                bytes32 uoHash = keccak256(abi.encode("zero.uo", kind));
                VoteOp memory uo = userOpVote(b.acct, uoHash, vu);
                (uint256 val,) = _callValidateUserOp(
                    b, uoHash, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), forged, signVote(b, 1, uo))
                );
                assertEq(val, 1, "forged zero digest rejected on 4337");
            }

            // ERC-1271 isValidSignature
            {
                bytes32 mh = keccak256(abi.encode("zero.1271", kind));
                VoteOp memory mv = messageVote(b.acct, block.chainid, mh, vu);
                (bytes4 magic,) =
                    _call1271(b.acct, mh, abi.encodePacked(vu, curveOpeningOf(b, 0, 1), forged, signVote(b, 1, mv)));
                assertEq(magic, Q_MAGIC_NO, "forged zero digest rejected on 1271");
            }

            // Control: honest seats (1, 2) succeed.
            callOkValue(b.acct, 0, _spendWith(b, 1, 2, vu, signVote(b, 1, sp), signVote(b, 2, sp)));
        }
    }

    function test_p256OutOfRangeCoordinate_rejectedAtVerifyAndConfig() public {
        BKey memory k = makeKey(1, 0x351);
        (bytes32 kx, bytes32 ky) = abi.decode(k.key, (bytes32, bytes32));
        bytes32 outOfRangeX = bytes32(P256_P);
        bytes32 outOfRangeY = bytes32(P256_P);
        {
            bytes32 d = keccak256("noncanonical.coord");
            (bytes32 r, bytes32 s) = vm.signP256(k.sk, d);
            assertTrue(GlauxVerify.p256(d, r, s, kx, ky, P256_SOFT_ADDR), "control: canonical point verifies");
            assertFalse(GlauxVerify.p256(d, r, s, outOfRangeX, ky, P256_SOFT_ADDR), "x == p rejected");
            assertFalse(GlauxVerify.p256(d, r, s, kx, outOfRangeY, P256_SOFT_ADDR), "y == p rejected");
            assertFalse(GlauxVerify.p256(d, r, s, bytes32(type(uint256).max), ky, P256_SOFT_ADDR), "x > p rejected");
            assertFalse(GlauxVerify.p256(d, r, s, kx, bytes32(type(uint256).max), P256_SOFT_ADDR), "y > p rejected");
        }

        // Genuine aliases: (0 + p, y0) and (x1, 1 + p) satisfy the curve equation mod p, so only the x < p and
        // y < p range checks of the backends refuse the otherwise valid signatures.
        assertTrue(GlauxVerify.p256(XZ_H, XZ_R, XZ_S, bytes32(0), XZ_Y, P256_SOFT_ADDR), "control: (0, y0) verifies");
        assertFalse(
            GlauxVerify.p256(XZ_H, XZ_R, XZ_S, bytes32(P256_P), XZ_Y, P256_SOFT_ADDR), "x = 0 + p alias rejected"
        );
        assertTrue(
            GlauxVerify.p256(Y1_H, Y1_R, Y1_S, Y1_X, bytes32(uint256(1)), P256_SOFT_ADDR), "control: (x1, 1) verifies"
        );
        assertFalse(
            GlauxVerify.p256(Y1_H, Y1_R, Y1_S, Y1_X, bytes32(P256_P + 1), P256_SOFT_ADDR), "y = 1 + p alias rejected"
        );

        // Attempting to enroll a non-canonical x >= p key via REPLACE must fail BadAuth on candidate PoP.
        {
            BKey[4] memory keys;
            keys[0] = k;
            keys[1] = makeKey(3, 0x352);
            keys[2] = makeKey(3, 0x353);
            BBirth memory b = _anchorN(keys, 3);
            BKey memory badCoord = BKey({kind: 1, sk: k.sk, key: abi.encodePacked(outOfRangeX, ky)});
            bytes32 salt = keccak256("alias.salt");
            VoteOp memory cfg = configVote(b.acct, 1, GlauxEncoder.REPLACE, 2, slotHashOf(badCoord), salt);
            bytes32 candDigest = wrapFor(
                b.acct,
                keccak256(
                    abi.encode(CONFIG_TYPEHASH, uint16(1), GlauxEncoder.REPLACE, uint8(2), slotHashOf(badCoord), salt)
                )
            );
            (bytes32 cr, bytes32 cs) = vm.signP256(k.sk, candDigest);
            _reject(
                b.acct,
                _replaceCalldata(
                    b,
                    ReplaceCall(
                        0, 1, 2, badCoord, salt, signVote(b, 0, cfg), signVote(b, 1, cfg), abi.encodePacked(cr, cs)
                    )
                ),
                errBadAuth()
            );
        }
    }

    /// @dev The 21 operational typehashes of Spec §5.7 (including PQRESERVEKEY and UPGRADE) plus DOMAIN_TYPEHASH.
    function test_all21OperationalTypehashesAndDomain_pairwiseDistinct() public pure {
        bytes32[22] memory hashes = [
            G.VOTE_TYPEHASH,
            G.SPEND_TYPEHASH,
            G.CALL_TYPEHASH,
            G.USEROP_TYPEHASH,
            G.MESSAGE_TYPEHASH,
            G.CONFIG_TYPEHASH,
            G.PQCERT_TYPEHASH,
            G.PQCERTKEY_TYPEHASH,
            G.MIGRA_TYPEHASH,
            G.PQSPEND_TYPEHASH,
            G.PQMODULE_TYPEHASH,
            G.CONFIG_VOTE_TYPEHASH,
            G.MODULE_CONFIG_VOTE_TYPEHASH,
            G.RESERVE_CONFIG_VOTE_TYPEHASH,
            G.SPEND_VOTE_TYPEHASH,
            G.USEROP_VOTE_TYPEHASH,
            G.MESSAGE_VOTE_TYPEHASH,
            G.BIRTH_TYPEHASH,
            G.BIRTHPQ_TYPEHASH,
            G.PQRESERVEKEY_TYPEHASH,
            G.UPGRADE_TYPEHASH,
            G.DOMAIN_TYPEHASH
        ];
        for (uint256 i = 0; i < hashes.length; i++) {
            assertTrue(hashes[i] != bytes32(0), "nonzero typehash");
            for (uint256 j = i + 1; j < hashes.length; j++) {
                assertTrue(hashes[i] != hashes[j], "duplicate typehash");
            }
        }
    }
}

/// @notice P-256 shared-nonce recovery, cross-curve & affine-nonce r1 != r2 counterexamples, algebraic rogue-key
/// transplant rejection (Spec §11.2), and correlated-key impossibility boundary pin.
contract P256SharedNonceAndRogueKeyTest is QuorumAssuranceKit {
    uint256 internal constant SHARED_K = uint256(keccak256("assurance.shared.k")) % (P256_N - 1) + 1;

    function test_p256SharedAndNegatedNonce_acceptedAndLeaksToCoSeat() public {
        for (uint8 kind = 1; kind <= 2; kind++) {
            BKey[4] memory keys;
            keys[0] = makeKey(kind, uint256(0x400) + kind);
            keys[1] = makeKey(kind, uint256(0x410) + kind);
            keys[2] = makeKey(3, uint256(0x420) + kind);
            BBirth memory b = _anchorN(keys, 3);
            uint40 vu = _vu();
            VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));

            // Seat 0 uses k, Seat 1 uses N_P256 - k: identical r coordinate, accepted on chain.
            Sig memory a = _signP256WithNonce(keys[0].sk, SHARED_K, keyVote(b, 0, t), kind == 2);
            Sig memory c = _signP256WithNonce(keys[1].sk, P256_N - SHARED_K, keyVote(b, 1, t), kind == 2);
            assertEq(a.r, c.r, "negated P-256 nonces share r");
            callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, a.sig, c.sig));

            uint256 recovered = _recoverCoSeatOnOrder(c, keys[1].sk, a, P256_N, keys[0].sk);
            assertEq(recovered, keys[0].sk, "P-256 co-seat private key recovered");
        }
    }

    function test_crossCurveSharedIntegerNonce_distinctR_stillLeaksCoSeat() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0x431); // P-256
        keys[1] = makeKey(3, 0x432); // secp256k1
        keys[2] = makeKey(3, 0x433);
        BBirth memory b = _anchorN(keys, 3);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));

        // Same integer k < min(P256_N, SECP256K1_N) used on both curves: r values differ completely!
        uint256 k = uint256(keccak256("cross.curve.k")) % (P256_N - 1) + 1;
        Sig memory p256Sig = _signP256WithNonce(keys[0].sk, k, keyVote(b, 0, t), false);
        Sig memory k1Sig = _signSecpWithNonce(keys[1].sk, k, keyVoteMessage(b, 1, t));
        assertTrue(p256Sig.r != k1Sig.r, "cross-curve shared k produces distinct r values");

        callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, p256Sig.sig, k1Sig.sig));
        assertEq(
            _recoverCrossCurveCoSeat(k1Sig, keys[1].sk, p256Sig, keys[0].sk),
            keys[0].sk,
            "cross-curve co-seat key recovered despite r_P256 != r_k1"
        );
    }

    function _recoverCrossCurveCoSeat(Sig memory k1Sig, uint256 sk1, Sig memory p256Sig, uint256 expectedSk0)
        internal
        view
        returns (uint256)
    {
        uint256 kCand = _recoverNonce(k1Sig, sk1, SECP256K1_N);
        uint256 rInv = _modInv(p256Sig.r, P256_N);
        for (uint256 f1 = 0; f1 < 2; f1++) {
            uint256 kk = f1 == 0 ? kCand : SECP256K1_N - kCand;
            if (kk >= P256_N) continue;
            uint256 d = _tryRecoverD(p256Sig, kk, rInv, P256_N, expectedSk0);
            if (d != 0) return d;
        }
        return 0;
    }

    function test_affineRelatedNonces_distinctR_stillLeaksCoSeat() public {
        BBirth memory b = _anchorThreeSecp(0x441, 0x442, 0x443);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));

        uint256 k0 = uint256(keccak256("affine.k0")) % (SECP256K1_N - 1) + 1;
        uint256 k1 = addmod(mulmod(2, k0, SECP256K1_N), 7, SECP256K1_N); // k1 = 2*k0 + 7 mod n
        Sig memory s0 = _signSecpWithNonce(b.keys[0].sk, k0, keyVoteMessage(b, 0, t));
        Sig memory s1 = _signSecpWithNonce(b.keys[1].sk, k1, keyVoteMessage(b, 1, t));
        assertTrue(s0.r != s1.r, "affine nonces produce distinct r values");

        callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, s0.sig, s1.sig));
        assertEq(
            _recoverAffineCoSeat(s1, b.keys[1].sk, s0, b.keys[0].sk),
            b.keys[0].sk,
            "affine-nonce co-seat key recovered despite r0 != r1"
        );
    }

    function _recoverAffineCoSeat(Sig memory s1, uint256 sk1, Sig memory s0, uint256 expectedSk0)
        internal
        view
        returns (uint256)
    {
        uint256 k1Rec = _recoverNonce(s1, sk1, SECP256K1_N);
        uint256 inv2 = _modInv(2, SECP256K1_N);
        uint256 rInv = _modInv(s0.r, SECP256K1_N);
        for (uint256 f1 = 0; f1 < 2; f1++) {
            uint256 kk1 = f1 == 0 ? k1Rec : SECP256K1_N - k1Rec;
            uint256 kk0 = mulmod(addmod(kk1, SECP256K1_N - 7, SECP256K1_N), inv2, SECP256K1_N);
            uint256 d = _tryRecoverD(s0, kk0, rInv, SECP256K1_N, expectedSk0);
            if (d != 0) return d;
        }
        return 0;
    }

    function _recoverNonce(Sig memory sig, uint256 sk, uint256 n) internal view returns (uint256) {
        return mulmod(addmod(uint256(sig.m) % n, mulmod(sig.r, sk, n), n), _modInv(sig.s, n), n);
    }

    function _tryRecoverD(Sig memory sig, uint256 kCand, uint256 rInv, uint256 n, uint256 expected)
        internal
        pure
        returns (uint256)
    {
        uint256 z = uint256(sig.m) % n;
        for (uint256 f = 0; f < 2; f++) {
            uint256 k = f == 0 ? kCand : n - kCand;
            uint256 d = mulmod(addmod(mulmod(sig.s, k, n), n - z, n), rInv, n);
            if (d == expected) return d;
        }
        return 0;
    }

    function test_algebraicRogueKeyTransplant_rejectedByPerSeatFraming() public {
        // Spec §11.2 rogue-key transplant: given genuine (r, s) on e0 under Q0 = d0*G, set a = 3,
        // b = e0 * (a - 1) * r^-1 mod n, d_Y = (a * d0 + b) mod n -> Y = a*Q0 + b*G.
        // Then (r, a*s mod n) is a valid signature under Y on the exact same message e0,
        // yet fails BadAuth() when Y is installed at seat 1 because seat 1 requires e1 != e0.
        BBirth memory b = _anchorThreeSecp(0x451, 0x453, 0x452);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));

        (BKey memory yKey, bytes memory sig0Bytes, bytes memory transplantedSig1) =
            _buildRogueTransplant(b.keys[0].sk, keyVoteMessage(b, 0, t));

        // Install Y into seat 1 on the SAME account address (so e0 for seat 0 is unchanged!).
        _installSeat1(b, yKey, keccak256("rogue.install.salt"));

        // Transplanting (r, a*s) from seat 0's vote onto seat 1 (Y) reverts BadAuth because e1 != e0!
        _reject(b.acct, _spendWith(b, 0, 1, vu, sig0Bytes, transplantedSig1), errBadAuth());

        // Control: genuine seat-1 vote by Y on e1 succeeds (also pinning the correlated-key boundary).
        bytes memory genuineSig1 = signVote(b, 1, t);
        callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, sig0Bytes, genuineSig1));
        assertEq(stateOf(b.acct) & Q_NONCE_MASK, 1, "genuine correlated-key spend accepted");
    }

    function _anchorThreeSecp(uint256 s0, uint256 s1, uint256 s2) internal returns (BBirth memory) {
        BKey[4] memory keys;
        keys[0] = makeKey(3, s0);
        keys[1] = makeKey(3, s1);
        keys[2] = makeKey(3, s2);
        return _anchorN(keys, 3);
    }

    function _installSeat1(BBirth memory b, BKey memory yKey, bytes32 salt) internal {
        VoteOp memory rep = configVote(b.acct, 1, GlauxEncoder.REPLACE, 1, slotHashOf(yKey), salt);
        bytes memory s0 = signVote(b, 0, rep);
        bytes memory s2 = signVote(b, 2, rep);
        bytes memory cSig = _candReplaceSig(b, 1, yKey, salt, 1);
        callOkValue(b.acct, 0, _replaceCalldata(b, ReplaceCall(0, 2, 1, yKey, salt, s0, s2, cSig)));
        b.keys[1] = yKey;
        b.h.slotHashes[1] = slotHashOf(yKey);
        b.h.salt = salt;
        b.c = commitmentOf(b.h);
    }

    function _buildRogueTransplant(uint256 d0, bytes32 e0)
        internal
        returns (BKey memory yKey, bytes memory sig0Bytes, bytes memory transplantedSig1)
    {
        uint256 kNonce = uint256(keccak256("rogue.transplant.k")) % (SECP256K1_N - 1) + 1;
        uint256 r0;
        {
            Sig memory sig0 = _signSecpWithNonce(d0, kNonce, e0);
            sig0Bytes = sig0.sig;
            r0 = sig0.r;
        }
        address yAddr;
        {
            uint256 bOff =
                mulmod(mulmod(uint256(e0) % SECP256K1_N, 2, SECP256K1_N), _modInv(r0, SECP256K1_N), SECP256K1_N);
            uint256 dY = addmod(mulmod(3, d0, SECP256K1_N), bOff, SECP256K1_N);
            yAddr = vm.addr(dY);
            yKey = BKey({kind: 3, sk: dY, key: abi.encodePacked(yAddr)});
        }
        uint256 sY = mulmod(
            3,
            mulmod(
                _modInv(kNonce, SECP256K1_N), addmod(uint256(e0), mulmod(r0, d0, SECP256K1_N), SECP256K1_N), SECP256K1_N
            ),
            SECP256K1_N
        );
        uint256 parityY = vm.createWallet(kNonce).publicKeyY & 1;
        if (sY > SECP256K1_HALF_N) {
            sY = SECP256K1_N - sY;
            parityY ^= 1;
        }
        assertEq(
            ecrecover(e0, uint8(27 + parityY), bytes32(r0), bytes32(sY)),
            yAddr,
            "precondition: rogue signature (r, a*s) verifies standalone on (Y, e0)"
        );
        transplantedSig1 = abi.encodePacked(bytes32(r0), bytes32(sY | (parityY << 255)));
    }

    function test_correlatedKeysAndNegatedP256Point_acceptedByDesignBoundary() public {
        // Negated P-256 key: Q_neg = (x, p - y) has secret n - sk. Distinct 64-byte key material -> accepted by design.
        BKey memory k0 = makeKey(1, 0x461);
        (bytes32 x0, bytes32 y0) = abi.decode(k0.key, (bytes32, bytes32));
        BKey memory kNeg = BKey({kind: 1, sk: P256_N - k0.sk, key: abi.encodePacked(x0, bytes32(P256_P - uint256(y0)))});
        assertFalse(sameMaterial(k0, kNeg), "negated point is distinct raw material");

        BKey[4] memory keys;
        keys[0] = k0;
        keys[1] = kNeg;
        keys[2] = makeKey(3, 0x462);
        BBirth memory b = _anchorN(keys, 3);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(b.acct, block.chainid, 0, vu, GlauxRef.callsHash(_calls()));
        callOkValue(b.acct, 0, _spendWith(b, 0, 1, vu, signVote(b, 0, t), signVote(b, 1, t)));
        assertEq(stateOf(b.acct) & Q_NONCE_MASK, 1, "negated P-256 pair accepted when both secrets held");
    }

    struct PqCtx {
        address acct;
        bytes32 pk0;
        bytes32 pk1;
        bytes sig0;
        bytes sig1;
        bytes head;
        bytes calls;
    }

    function test_pqPair_rejectsEqualOrReversedIndex_mismatchedKeyId_andSwappedSig() public {
        PqCtx memory p = _setupPqCtx();

        // 1. Equal index (0, 0) rejected BadAuth with zero SLH verifier calls.
        _rejectPqNoSlh(
            p.acct, abi.encodePacked(p.head, uint8(0), p.pk0, p.sig0, uint8(0), p.pk0, p.sig0, p.calls), "equal index"
        );

        // 2. Reversed index (1, 0) rejected BadAuth with zero SLH verifier calls.
        _rejectPqNoSlh(
            p.acct,
            abi.encodePacked(p.head, uint8(1), p.pk1, p.sig1, uint8(0), p.pk0, p.sig0, p.calls),
            "reversed index"
        );

        // 3. Mismatched keyId (pk0 submitted under slot 1) rejected BadAuth with zero SLH verifier calls.
        _rejectPqNoSlh(
            p.acct,
            abi.encodePacked(p.head, uint8(0), p.pk0, p.sig0, uint8(1), p.pk0, p.sig0, p.calls),
            "mismatched keyId"
        );

        // 4. Transplanted sig0 submitted under slot 1 with pk1 rejected BadAuth by SLH verifier.
        _reject(
            p.acct, abi.encodePacked(p.head, uint8(0), p.pk0, p.sig0, uint8(1), p.pk1, p.sig0, p.calls), errBadAuth()
        );

        // 5. Control: valid ordered pair (0, pk0, sig0) and (1, pk1, sig1) executes SEL_PQ_SPEND.
        callOkValue(p.acct, 0, abi.encodePacked(p.head, uint8(0), p.pk0, p.sig0, uint8(1), p.pk1, p.sig1, p.calls));
        assertEq(stateOf(p.acct) & Q_NONCE_MASK, 1, "control pqSpend succeeded");
    }

    function _setupPqCtx() internal returns (PqCtx memory p) {
        BBirth memory b = _anchorThreeSecp(0x471, 0x472, 0x473);
        p.acct = b.acct;
        p.pk0 = keccak256("pq.pk.0");
        p.pk1 = keccak256("pq.pk.1");
        bytes32[4] memory ids = [GlauxCommit.keyId(p.pk0), GlauxCommit.keyId(p.pk1), bytes32(0), bytes32(0)];
        bytes32 root = GlauxCommit.pqRoot(1, ids);
        vm.store(p.acct, bytes32(PQ_ROOT_SLOT), root);
        vm.store(p.acct, bytes32(STATE_SLOT), bytes32(stateOf(p.acct) | G.MODE_PQ));

        uint40 vu = _vu();
        p.calls = GlauxEncoder.calls(_calls());
        p.head = abi.encodePacked(G.SEL_PQ_SPEND, vu, uint32(1), ids);
        p.sig0 = _pqDummySig(0x11);
        p.sig1 = _pqDummySig(0x22);

        bytes32 pqDigest = wrapFor(
            p.acct,
            keccak256(abi.encode(G.PQSPEND_TYPEHASH, root, block.chainid, uint64(0), vu, GlauxRef.callsHash(_calls())))
        );
        vm.mockCall(
            SLH_VERIFIER_ADDR,
            abi.encodeCall(
                GlauxSlhVerifier.verifyPure, (abi.encodePacked(p.pk0), "", abi.encodePacked(pqDigest), p.sig0)
            ),
            abi.encode(true)
        );
        vm.mockCall(
            SLH_VERIFIER_ADDR,
            abi.encodeCall(
                GlauxSlhVerifier.verifyPure, (abi.encodePacked(p.pk1), "", abi.encodePacked(pqDigest), p.sig1)
            ),
            abi.encode(true)
        );
        vm.mockCall(
            SLH_VERIFIER_ADDR,
            abi.encodeCall(
                GlauxSlhVerifier.verifyPure, (abi.encodePacked(p.pk1), "", abi.encodePacked(pqDigest), p.sig0)
            ),
            abi.encode(false)
        );
    }

    function _rejectPqNoSlh(address acct, bytes memory cd, string memory label) internal {
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = acct.call(cd);
        Vm.AccountAccess[] memory accs = vm.stopAndReturnStateDiff();
        assertFalse(ok, label);
        assertEq(ret, errBadAuth(), label);
        assertNoAccess(accs, SLH_VERIFIER_ADDR);
    }

    function _pqDummySig(bytes1 tag) internal pure returns (bytes memory sig) {
        sig = new bytes(7856);
        sig[0] = tag;
    }
}

/// @notice Handler where seat 0 is adversarial and honest seats 1 & 2 sign only through a tracked oracle.
contract HonestOracleQuorumHandler is QuorumAssuranceKit {
    BBirth public acc;
    uint256 public honestSpendsApproved;
    uint256 public honestConfigsApproved;
    uint256 public totalApprovedOutflow;
    address public modTarget;
    bytes32 public modCodeHash;

    constructor() {
        setUp();
        modTarget = address(uint160(0xCAFE01));
        vm.etch(modTarget, hex"600080fd");
        modCodeHash = modTarget.codehash;

        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x9001); // adversarial seat 0
        keys[1] = makeKey(1, 0x9002); // honest seat 1 (P-256 raw)
        keys[2] = makeKey(4, 0x9003); // honest seat 2 (secp256k1 EIP-712)
        BBirth memory b = _anchorN(keys, 3);
        acc.n = b.n;
        acc.acct = b.acct;
        acc.c = b.c;
        acc.h.n = b.h.n;
        acc.h.salt = b.h.salt;
        acc.h.pqEpoch = b.h.pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            acc.keys[j].kind = b.keys[j].kind;
            acc.keys[j].sk = b.keys[j].sk;
            acc.keys[j].key = b.keys[j].key;
            acc.h.slotHashes[j] = b.h.slotHashes[j];
            acc.h.keyIds[j] = b.h.keyIds[j];
        }
    }

    function honestSpend(uint8 pairChoice) external {
        uint8 i0 = (pairChoice % 2 == 0) ? 0 : 1;
        uint8 i1 = (pairChoice % 2 == 0) ? 1 : 2;
        uint64 nonce = uint64(stateOf(acc.acct) & Q_NONCE_MASK);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(acc.acct, block.chainid, nonce, vu, GlauxRef.callsHash(_calls()));
        honestSpendsApproved++;
        totalApprovedOutflow += Q_SENT;
        callOkValue(acc.acct, 0, _spendWith(acc, i0, i1, vu, signVote(acc, i0, t), signVote(acc, i1, t)));
    }

    function honestReplaceSeat0(uint256 seed) external {
        uint16 nextUn = uint16(((stateOf(acc.acct) >> 40) & 0xffff) + 1);
        BKey memory nk = makeKey(3, uint256(keccak256(abi.encode("inv.rep", seed, nextUn))));
        bytes32 salt = keccak256(abi.encode("inv.salt", seed, nextUn));
        VoteOp memory t = configVote(acc.acct, nextUn, GlauxEncoder.REPLACE, 0, slotHashOf(nk), salt);
        bytes memory candSig = _candReplaceSig(acc, 0, nk, salt, nextUn);
        honestConfigsApproved++;
        callOkValue(
            acc.acct,
            0,
            _replaceCalldata(acc, ReplaceCall(1, 2, 0, nk, salt, signVote(acc, 1, t), signVote(acc, 2, t), candSig))
        );
        acc.keys[0] = nk;
        acc.h.slotHashes[0] = slotHashOf(nk);
        acc.h.salt = salt;
        acc.c = commitmentOf(acc.h);
    }

    function honestSetModule(bytes32 policySeed) external {
        uint16 nextUn = uint16(((stateOf(acc.acct) >> 40) & 0xffff) + 1);
        bytes32 salt = keccak256(abi.encode("inv.mod.salt", policySeed, nextUn));
        VoteOp memory t = moduleVoteOp(acc.acct, nextUn, modTarget, modCodeHash, policySeed, salt);
        honestConfigsApproved++;
        callOkValue(
            acc.acct,
            0,
            _setModuleCalldata(
                acc,
                ModuleCall(1, 2, modTarget, modCodeHash, policySeed, salt, signVote(acc, 1, t), signVote(acc, 2, t))
            )
        );
        acc.h.salt = salt;
        acc.c = commitmentOf(acc.h);
    }

    function adversarialAttemptUnapprovedSpend(uint8 fakeSeat1Kind, bytes32 salt) external {
        // Adversary holds only seat 0 and tries to forge seat 1's vote using seat 0's key or random bytes.
        uint64 nonce = uint64(stateOf(acc.acct) & Q_NONCE_MASK);
        uint40 vu = _vu();
        VoteOp memory t = spendVote(acc.acct, block.chainid, nonce, vu, GlauxRef.callsHash(_calls()));
        bytes memory s0 = signVote(acc, 0, t);
        bytes memory fakeS1 = fakeSeat1Kind % 2 == 0 ? s0 : abi.encodePacked(salt, keccak256(abi.encode(salt)));
        (bool ok,) = acc.acct.call(_spendWith(acc, 0, 1, vu, s0, fakeS1));
        assertFalse(ok, "adversary must never succeed without honest oracle vote");
    }

    function adversarialAttemptSwappedConfig(uint256 seed) external {
        uint16 nextUn = uint16(((stateOf(acc.acct) >> 40) & 0xffff) + 1);
        BKey memory nk = makeKey(3, uint256(keccak256(abi.encode("adv.rep", seed, nextUn))));
        bytes32 salt = keccak256(abi.encode("adv.salt", seed, nextUn));
        VoteOp memory t = configVote(acc.acct, nextUn, GlauxEncoder.REPLACE, 1, slotHashOf(nk), salt);
        bytes memory s0 = signVote(acc, 0, t);
        bytes memory candSig = _candReplaceSig(acc, 1, nk, salt, nextUn);
        (bool ok,) = acc.acct.call(_replaceCalldata(acc, ReplaceCall(0, 2, 1, nk, salt, s0, s0, candSig)));
        assertFalse(ok, "adversary must never rotate honest seat without honest oracle vote");
    }

    function accountAddress() external view returns (address) {
        return acc.acct;
    }

    function currentState() external view returns (uint256) {
        return stateOf(acc.acct);
    }
}

/// @notice Stateful invariant campaign: every executed spend, updateNonce step, and ETH outflow requires an honest
/// oracle approval; ANCHORED never clears and MODE_PQ never activates without PQ quorum.
contract QuorumHonestOracleInvariantTest is StdInvariant, QuorumAssuranceKit {
    HonestOracleQuorumHandler internal handler;

    function setUp() public override {
        handler = new HonestOracleQuorumHandler();
        bytes4[] memory sels = new bytes4[](5);
        sels[0] = handler.honestSpend.selector;
        sels[1] = handler.honestReplaceSeat0.selector;
        sels[2] = handler.honestSetModule.selector;
        sels[3] = handler.adversarialAttemptUnapprovedSpend.selector;
        sels[4] = handler.adversarialAttemptSwappedConfig.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sels}));
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 32
    /// forge-config: default.invariant.depth = 32
    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_everyExecutedOpHasAnHonestOracleVote() public view {
        uint256 st = handler.currentState();
        address acct = handler.accountAddress();
        assertTrue(st & G.ANCHORED != 0, "ANCHORED must never clear");
        assertEq(st & G.MODE_PQ, 0, "MODE_PQ must never flip without PQ quorum");
        assertEq(st & Q_NONCE_MASK, handler.honestSpendsApproved(), "every spend requires honest oracle approval");
        assertEq((st >> 40) & 0xffff, handler.honestConfigsApproved(), "every config requires honest oracle approval");
        assertEq(acct.balance, Q_FUNDS - handler.totalApprovedOutflow(), "balance outflow equals approved spends");
    }
}
