// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BirthKit, BBirth, BKey} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";

// Adversarial pre-audit assurance of GlauxAccount v0.6.0 for four threat families: correlated or third-party-supplied
// keys at the quorum boundary, ECDSA signatures that share an r value, delayed delivery of presigned operations to a
// lagging network, and pruned-history replay delivered out of order. Every expected revert asserts the exact revert
// data, unchanged slots and balances and no surviving storage write to the account. Each test includes an accepted
// control. The four test contracts include a shared fixture and need a raised code size limit under the Osaka profile.

/// @notice Shared fixtures: forged anchored clones of three or four curve slots, spends for an explicit chain, nonce
/// and expiry, REPLACE blocks for an explicit update nonce, and rejections with exact revert data.
/// @dev Accounts are forged anchored clones (updateNonce 0, nonce 0, salt 0, no PQ reserve) funded with K_FUNDS.
abstract contract CorrelatedDeliveryKit is BirthKit {
    uint256 internal constant K_FUNDS = 1 ether;
    uint256 internal constant K_SENT = 1000;
    uint256 internal constant K_WINDOW = 1 hours;
    uint256 internal constant K_NONCE_MASK = (uint256(1) << 40) - 1;
    uint256 internal constant K_ONE_UPDATE = uint256(1) << 40;

    /// @dev A SEL_SPEND by seats i0 < i1 for `chainId`, `nonce` and `validUntil` that pays K_SENT to RECIPIENT.
    struct Spend {
        uint8 i0;
        uint8 i1;
        uint256 chainId;
        uint64 nonce;
        uint40 validUntil;
    }

    /// @dev A REPLACE of slot `index` by `nk`, voted by seats i0 < i1 for the signed update nonce `un` (the on-chain
    /// updateNonce + 1 when valid).
    struct Replace {
        uint8 i0;
        uint8 i1;
        uint8 index;
        BKey nk;
        bytes32 newSalt;
        uint16 un;
    }

    // ================================================================================================= accounts

    /// @dev Four kind-3 keys of distinct material derived from `seed`; a 3-slot account uses the first three.
    function _secpKeys(uint256 seed) internal pure returns (BKey[4] memory keys) {
        for (uint256 j = 0; j < 4; j++) {
            keys[j] = makeKey(3, uint256(keccak256(abi.encode(seed, j))));
        }
    }

    /// @dev The same secp256k1 address under the other secp256k1 kind (3 <-> 4): same material, distinct slot hash.
    function _twin(BKey memory k) internal pure returns (BKey memory t) {
        require(k.kind == 3 || k.kind == 4, "_twin: secp256k1 key required");
        t = BKey({kind: k.kind == 3 ? uint8(4) : uint8(3), sk: k.sk, key: k.key});
        assertTrue(sameMaterial(k, t), "setup: same material");
        assertTrue(slotHashOf(k) != slotHashOf(t), "setup: distinct slot hashes");
    }

    /// @dev A funded forged anchored clone of `n` slots holding the first `n` keys.
    function _anchor(BKey[4] memory keys, uint8 n) internal returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h.n = n;
        for (uint256 j = 0; j < n; j++) {
            b.h.slotHashes[j] = slotHashOf(keys[j]);
        }
        (b.acct, b.c) = anchoredClone(b.h, 0);
        vm.deal(b.acct, K_FUNDS);
    }

    /// @dev A copy of `b` that reveals `k` for seat `j` while the committed opening stays the one of `b`.
    function _withSeat(BBirth memory b, uint8 j, BKey memory k) internal pure returns (BBirth memory nb) {
        nb.n = b.n;
        nb.acct = b.acct;
        nb.h = b.h;
        nb.c = b.c;
        for (uint256 q = 0; q < 4; q++) {
            nb.keys[q] = b.keys[q];
        }
        nb.keys[j] = k;
    }

    /// @dev The configuration after `r` applies on `b`: same account, slot r.index holds r.nk, salt r.newSalt.
    function _afterReplace(BBirth memory b, Replace memory r) internal pure returns (BBirth memory nb) {
        nb.n = b.n;
        nb.acct = b.acct;
        nb.h.n = b.h.n;
        nb.h.pqEpoch = b.h.pqEpoch;
        nb.h.salt = r.newSalt;
        for (uint256 j = 0; j < 4; j++) {
            nb.keys[j] = b.keys[j];
            nb.h.slotHashes[j] = b.h.slotHashes[j];
            nb.h.keyIds[j] = b.h.keyIds[j];
        }
        nb.keys[r.index] = r.nk;
        nb.h.slotHashes[r.index] = slotHashOf(r.nk);
        nb.c = commitmentOf(nb.h);
    }

    function _nonceOf(address acct) internal view returns (uint256) {
        return stateOf(acct) & K_NONCE_MASK;
    }

    function _updateNonceOf(address acct) internal view returns (uint256) {
        return (stateOf(acct) >> 40) & 0xffff;
    }

    // =================================================================================================== spends

    function _calls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, K_SENT, 100_000, "");
    }

    /// @dev A spend on the current chain that expires K_WINDOW from now.
    function _sp(uint8 i0, uint8 i1, uint64 nonce) internal view returns (Spend memory) {
        return Spend(i0, i1, block.chainid, nonce, uint40(block.timestamp + K_WINDOW));
    }

    function _vote(BBirth memory b, Spend memory s) internal pure returns (VoteOp memory) {
        return spendVote(b.acct, s.chainId, s.nonce, s.validUntil, GlauxRef.callsHash(_calls()));
    }

    function _spend(BBirth memory b, Spend memory s) internal pure returns (bytes memory) {
        VoteOp memory t = _vote(b, s);
        return _spendWith(b, s, signVote(b, s.i0, t), signVote(b, s.i1, t));
    }

    /// @dev SEL_SPEND || validUntil || CurveOpening || sig0 || sig1 || Calls.
    function _spendWith(BBirth memory b, Spend memory s, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory opening = curveOpeningOf(b, s.i0, s.i1);
        return abi.encodePacked(SEL_SPEND, s.validUntil, opening, s0, s1, GlauxEncoder.calls(_calls()));
    }

    // =================================================================================================== blocks

    /// @dev SEL_CONFIG || CurveOpening || sig0 || sig1 || op || index || pqRoot || oldSalt || newSalt || tail.
    function _replace(BBirth memory b, Replace memory r) internal pure returns (bytes memory) {
        VoteOp memory t = configVote(b.acct, r.un, GlauxEncoder.REPLACE, r.index, slotHashOf(r.nk), r.newSalt);
        bytes memory head =
            abi.encodePacked(SEL_CONFIG, curveOpeningOf(b, r.i0, r.i1), signVote(b, r.i0, t), signVote(b, r.i1, t));
        return bytes.concat(head, _replaceTail(b, r));
    }

    function _replaceTail(BBirth memory b, Replace memory r) internal pure returns (bytes memory) {
        bytes32 sh =
            keccak256(abi.encode(CONFIG_TYPEHASH, r.un, GlauxEncoder.REPLACE, r.index, slotHashOf(r.nk), r.newSalt));
        return abi.encodePacked(
            GlauxEncoder.REPLACE,
            r.index,
            rootOf(b.h),
            b.h.salt,
            r.newSalt,
            r.nk.kind,
            r.nk.key,
            signStruct(r.nk, b.acct, sh)
        );
    }

    // =============================================================================================== assertions

    /// @dev The call reverts and leaves slots, balances and storage untouched.
    function _rejected(address acct, bytes memory cd) internal returns (bytes memory ret, Vm.AccountAccess[] memory d) {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 held = acct.balance;
        uint256 paid = RECIPIENT.balance;
        bool ok;
        startDiff();
        (ok, ret) = acct.call(cd);
        d = stopDiff();
        assertFalse(ok, "rejected: the call succeeded");
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, held, "rejected: account balance");
        assertEq(RECIPIENT.balance, paid, "rejected: recipient paid");
        assertEq(countWrites(d, acct, false), 0, "rejected: surviving storage write");
    }

    function _reject(address acct, bytes memory cd, bytes memory err) internal returns (Vm.AccountAccess[] memory d) {
        bytes memory ret;
        (ret, d) = _rejected(acct, cd);
        assertEq(ret, err, "rejected: revert data");
    }

    function _spendOk(address acct, bytes memory cd) internal {
        uint256 st = stateOf(acct);
        uint256 paid = RECIPIENT.balance;
        callOkValue(acct, 0, cd);
        assertEq(stateOf(acct), st + 1, "spend: state word");
        assertEq(RECIPIENT.balance, paid + K_SENT, "spend: recipient");
    }

    function _applyOk(address acct, bytes memory cd, bytes32 cNext) internal {
        uint256 st = stateOf(acct);
        callOkValue(acct, 0, cd);
        assertEq(stateOf(acct), withCommitment(st + K_ONE_UPDATE, cNext), "config: state word");
    }

    function _configOk(BBirth memory b, Replace memory r) internal returns (BBirth memory nb) {
        nb = _afterReplace(b, r);
        _applyOk(b.acct, _replace(b, r), nb.c);
    }
}

/// @notice Correlated and third-party-supplied keys at the quorum boundary. One secp256k1 address committed under
/// kinds 3 and 4 in two slots never forms a quorum, in a 2-of-3 and in a 2-of-4 configuration; a key outside the
/// configuration cannot stand in for a committed seat; and a REPLACE cannot plant committed material, under its own
/// kind or its twin kind, in a second slot, while the same material may change kind inside its own slot.
contract CorrelatedKeyQuorumTest is CorrelatedDeliveryKit {
    function test_secpTwinSeatsAcrossKinds_neverFormQuorum_n3() public {
        BKey[4] memory keys = _secpKeys(0x5101);
        keys[1] = _twin(keys[0]);
        BBirth memory b = _anchor(keys, 3);

        // The twin pair stops at the distinct-material rule, before any signature recovery.
        Vm.AccountAccess[] memory diff = _reject(b.acct, _spend(b, _sp(0, 1, 0)), errBadAuth());
        assertNoAccess(diff, address(1));

        // Controls: each twin with the independent seat reaches the quorum, the pair still does not.
        _spendOk(b.acct, _spend(b, _sp(0, 2, 0)));
        _spendOk(b.acct, _spend(b, _sp(1, 2, 1)));
        _reject(b.acct, _spend(b, _sp(0, 1, 2)), errBadAuth());
        assertEq(_nonceOf(b.acct), 2, "two spends");
    }

    function test_twoOfFourWithCorrelatedPair_boundary() public {
        BKey[4] memory keys = _secpKeys(0x5201);
        keys[1] = _twin(keys[0]);
        keys[3] = makeKey(1, 0x5202);
        BBirth memory b = _anchor(keys, 4);

        // Four slots hold three distinct materials: the correlated pair alone is still below the quorum, and the
        // rejection comes before any signature recovery.
        Vm.AccountAccess[] memory diff = _reject(b.acct, _spend(b, _sp(0, 1, 0)), errBadAuth());
        assertNoAccess(diff, address(1));

        // Controls: every pair of distinct materials, across kinds 1, 3 and 4, reaches the quorum.
        _spendOk(b.acct, _spend(b, _sp(0, 3, 0)));
        _spendOk(b.acct, _spend(b, _sp(1, 2, 1)));
        _spendOk(b.acct, _spend(b, _sp(2, 3, 2)));
        assertEq(_nonceOf(b.acct), 3, "three spends");
    }

    function test_thirdPartySuppliedKeys_cannotStandInOrBeCommittedTwice() public {
        BBirth memory b = _anchor(_secpKeys(0x5301), 3);
        BKey memory outsider = makeKey(3, 0x5302);

        // An outsider vote for a committed seat: the opening matches the commitment, the vote does not.
        Spend memory s = _sp(0, 1, 0);
        VoteOp memory t = _vote(b, s);
        bytes memory forged = signCurve(outsider, b.acct, keyVote(b, 1, t));
        _reject(b.acct, _spendWith(b, s, signVote(b, 0, t), forged), errBadAuth());
        // The outsider revealed in place of seat 1: the opening no longer matches the commitment.
        _reject(b.acct, _spend(_withSeat(b, 1, outsider), s), errBadConfig());

        // A REPLACE may not plant a committed address in a second slot, under its own kind or its twin kind.
        bytes32 salt = keccak256("assurance.thirdParty.salt");
        _reject(b.acct, _replace(b, Replace(0, 1, 2, b.keys[0], salt, 1)), errDuplicate());
        _reject(b.acct, _replace(b, Replace(0, 1, 2, _twin(b.keys[1]), salt, 1)), errDuplicate());
        assertEq(_updateNonceOf(b.acct), 0, "no update applied");

        // Control: the same material may change kind inside its own slot, and then votes under the new kind.
        BBirth memory b1 = _configOk(b, Replace(1, 2, 0, _twin(b.keys[0]), salt, 1));
        assertEq(b1.keys[0].kind, 4, "seat 0 now kind 4");
        _reject(b.acct, _spend(b, _sp(0, 1, 0)), errBadConfig());
        _spendOk(b.acct, _spend(b1, _sp(0, 1, 0)));
    }
}

/// @notice ECDSA signatures that share an r value. The account keeps no history of signatures, so a shared nonce is
/// not itself a rejection cause; the tests pin what follows from it. Two seats that sign with one nonce are accepted,
/// and the holder of one of those seat keys recovers the other: the quorum assumes independent nonce sources. One seat
/// that signs two operations with one nonce leaks its key, yet that key alone stays below the quorum and a rotation by
/// the honest seats retires it. The parity twin of a valid signature (same r and s, other recovery bit) is another
/// signer and is rejected, and so are votes swapped between seats.
contract RValueCollisionTest is CorrelatedDeliveryKit {
    /// @dev The reused ECDSA nonce, a valid secp256k1 scalar.
    uint256 internal constant R_NONCE = uint256(keccak256("assurance.r.nonce")) % (SECP256K1_N - 1) + 1;

    /// @dev A low-s secp256k1 signature `sig` = r || vs on the message `m`, with its r and s.
    struct Sig {
        bytes sig;
        bytes32 m;
        uint256 r;
        uint256 s;
    }

    function test_sharedNonceAcrossSeats_acceptedAndLeaksToACoSeatHolder() public {
        BBirth memory b = _anchor(_secpKeys(0x6101), 3);
        uint256 stolen;
        {
            Spend memory s = _sp(0, 1, 0);
            VoteOp memory t = _vote(b, s);
            Sig memory a = _signWithNonce(b.keys[0].sk, R_NONCE, keyVoteMessage(b, 0, t));
            Sig memory c = _signWithNonce(b.keys[1].sk, R_NONCE, keyVoteMessage(b, 1, t));
            assertEq(a.r, c.r, "precondition: both seats share r");

            // Accepted: a shared r is valid ECDSA for two distinct keys.
            _spendOk(b.acct, _spendWith(b, s, a.sig, c.sig));

            // The holder of seat 1 recovers seat 0 from the two public votes and then forms a quorum alone.
            stolen = _recoverCoSeat(c, b.keys[1].sk, a, vm.addr(b.keys[0].sk));
            assertEq(stolen, b.keys[0].sk, "seat 0 key recovered from the shared nonce");
        }
        BKey memory thief = BKey({kind: 3, sk: stolen, key: abi.encodePacked(vm.addr(stolen))});
        Spend memory next = _sp(0, 1, 1);
        VoteOp memory u = _vote(b, next);
        bytes memory v0 = signCurve(thief, b.acct, keyVote(b, 0, u));
        _spendOk(b.acct, _spendWith(b, next, v0, signVote(b, 1, u)));
    }

    function test_sharedNonceAcrossOperations_leaksTheKeyButNotTheQuorum() public {
        BBirth memory b = _anchor(_secpKeys(0x6201), 3);
        Spend memory s1 = _sp(0, 1, 1);
        VoteOp memory t1 = _vote(b, s1);
        Sig memory second;
        {
            Spend memory s0 = _sp(0, 1, 0);
            VoteOp memory t0 = _vote(b, s0);
            Sig memory first = _signWithNonce(b.keys[0].sk, R_NONCE, keyVoteMessage(b, 0, t0));
            second = _signWithNonce(b.keys[0].sk, R_NONCE, keyVoteMessage(b, 0, t1));
            assertEq(first.r, second.r, "precondition: one seat reused its nonce");
            _spendOk(b.acct, _spendWith(b, s0, first.sig, signVote(b, 1, t0)));

            uint256 stolen = _recoverSameSeat(first, second, vm.addr(b.keys[0].sk));
            assertEq(stolen, b.keys[0].sk, "seat 0 key recovered from two votes");
            BKey memory thief = BKey({kind: 3, sk: stolen, key: abi.encodePacked(vm.addr(stolen))});

            // Alone the leaked key holds one seat: signing the other seat's vote as well is BadAuth.
            bytes memory forged = signCurve(thief, b.acct, keyVote(b, 1, t1));
            _reject(b.acct, _spendWith(b, s1, second.sig, forged), errBadAuth());
        }

        // The honest seats rotate the leaked key out: its opening is then stale and the new key spends.
        Replace memory rotate = Replace(1, 2, 0, makeKey(3, 0x6202), keccak256("assurance.r.rotate"), 1);
        BBirth memory b1 = _configOk(b, rotate);
        _reject(b.acct, _spendWith(b, s1, second.sig, signVote(b, 1, t1)), errBadConfig());
        _spendOk(b.acct, _spend(b1, _sp(0, 1, 1)));
    }

    function test_parityTwinAndSwappedVotes_rejected() public {
        BBirth memory b = _anchor(_secpKeys(0x6301), 3);
        Spend memory s = _sp(0, 1, 0);
        VoteOp memory t = _vote(b, s);
        bytes memory v0 = signVote(b, 0, t);
        bytes memory v1 = signVote(b, 1, t);

        // Same r and s with the other recovery bit: a valid point, another signer.
        (bytes32 r, bytes32 vs) = abi.decode(v1, (bytes32, bytes32));
        bytes32 flipped = vs ^ bytes32(uint256(1) << 255);
        uint8 v = uint8(27 + (uint256(flipped) >> 255));
        bytes32 low = flipped & bytes32(type(uint256).max >> 1);
        address twin = ecrecover(keyVoteMessage(b, 1, t), v, r, low);
        assertTrue(twin != vm.addr(b.keys[1].sk), "precondition: the parity twin is another signer");
        _reject(b.acct, _spendWith(b, s, v0, abi.encodePacked(r, flipped)), errBadAuth());

        // Each vote binds its seat index and slot hash: swapped votes are BadAuth.
        _reject(b.acct, _spendWith(b, s, v1, v0), errBadAuth());

        _spendOk(b.acct, _spendWith(b, s, v0, v1));
    }

    // ================================================================================================= helpers

    /// @dev secp256k1 ECDSA of `m` under `sk` with the chosen nonce `k`, moved to low-s and encoded r || vs. The point
    /// R = k * G comes from the wallet cheatcode; the result is checked with ecrecover.
    function _signWithNonce(uint256 sk, uint256 k, bytes32 m) internal returns (Sig memory out) {
        Vm.Wallet memory w = vm.createWallet(k);
        uint256 n = SECP256K1_N;
        assertLt(w.publicKeyX, n, "precondition: R.x below the group order");
        out.m = m;
        out.r = w.publicKeyX;
        out.s = mulmod(_inverse(k), addmod(uint256(m), mulmod(out.r, sk, n), n), n);
        assertGt(out.s, 0, "precondition: nonzero s");
        uint256 parity = w.publicKeyY & 1;
        if (out.s > SECP256K1_HALF_N) {
            out.s = n - out.s;
            parity ^= 1;
        }
        address q = ecrecover(m, uint8(27 + parity), bytes32(out.r), bytes32(out.s));
        assertEq(q, vm.addr(sk), "precondition: the chosen-nonce signature recovers its signer");
        out.sig = abi.encodePacked(bytes32(out.r), bytes32(out.s | (parity << 255)));
    }

    /// @dev The key of `signer` from `other`, given the key `known` that signed `mine` with the same nonce. Low-s
    /// normalization hides the sign of the nonce, so both signs are tried and the one that derives `signer` is kept.
    function _recoverCoSeat(Sig memory mine, uint256 known, Sig memory other, address signer)
        internal
        view
        returns (uint256)
    {
        uint256 n = SECP256K1_N;
        uint256 k = mulmod(addmod(uint256(mine.m) % n, mulmod(mine.r, known, n), n), _inverse(mine.s), n);
        uint256 z = uint256(other.m) % n;
        uint256 rInv = _inverse(other.r);
        for (uint256 flip = 0; flip < 2; flip++) {
            uint256 kk = flip == 0 ? k : n - k;
            uint256 d = mulmod(addmod(mulmod(other.s, kk, n), n - z, n), rInv, n);
            if (d != 0 && vm.addr(d) == signer) return d;
        }
        revert("co-seat recovery failed");
    }

    /// @dev The key of `signer` from two of its signatures on distinct messages with the same nonce:
    /// k = (z1 - z2) / (s1 - s2) and d = (s1 * k - z1) / r, over both relative signs of the low-s values.
    function _recoverSameSeat(Sig memory a, Sig memory c, address signer) internal view returns (uint256) {
        uint256 n = SECP256K1_N;
        uint256 dz = addmod(uint256(a.m) % n, n - uint256(c.m) % n, n);
        uint256 rInv = _inverse(a.r);
        for (uint256 flip = 0; flip < 2; flip++) {
            uint256 ds = addmod(a.s, flip == 0 ? n - c.s : c.s, n);
            if (ds == 0) continue;
            uint256 k = mulmod(dz, _inverse(ds), n);
            uint256 numerator = addmod(mulmod(a.s, k, n), n - uint256(a.m) % n, n);
            uint256 d = mulmod(numerator, rInv, n);
            if (d != 0 && vm.addr(d) == signer) return d;
        }
        revert("same-seat recovery failed");
    }

    /// @dev a^(n - 2) mod n through the modexp precompile: the inverse modulo the secp256k1 group order.
    function _inverse(uint256 a) internal view returns (uint256) {
        bytes memory input = abi.encode(uint256(32), uint256(32), uint256(32), a, SECP256K1_N - 2, SECP256K1_N);
        (bool ok, bytes memory ret) = address(5).staticcall(input);
        assertTrue(ok && ret.length == 32, "modexp precompile");
        return abi.decode(ret, (uint256));
    }
}

/// @notice Delayed delivery to a lagging network. Configuration blocks carry no chain id, so a network that lags
/// receives them late, refuses them out of order, and converges to the same commitment and update nonce; spends and
/// ERC-1271 votes carry the chain id and never cross networks. A spend presigned on a lagging configuration is stale
/// once the configuration catches up, validUntil is inclusive, and expiry is checked before the opening.
/// @dev The two networks are one account address at two moments of the same EVM: a state snapshot taken before the
/// first delivery is the lagging network, re-entered with another chain id.
contract DelayedCrossNetworkDeliveryTest is CorrelatedDeliveryKit {
    uint256 internal constant CHAIN_A = 1;
    uint256 internal constant CHAIN_B = 8453;
    bytes4 internal constant MAGIC_OK = 0x1626ba7e;
    bytes4 internal constant MAGIC_NO = 0xffffffff;
    bytes32 internal constant MSG_HASH = keccak256("assurance.crossNetwork.message");

    function test_laggingNetwork_configConvergesWhileSpendsStayChainBound() public {
        vm.chainId(CHAIN_A);
        BBirth memory b0 = _anchor(_secpKeys(0x7101), 3);
        Replace memory ra = Replace(0, 1, 2, makeKey(3, 0x7102), keccak256("assurance.cross.salt.a"), 1);
        BBirth memory b1 = _afterReplace(b0, ra);
        Replace memory rb = Replace(0, 2, 1, makeKey(3, 0x7103), keccak256("assurance.cross.salt.b"), 2);
        BBirth memory b2 = _afterReplace(b1, rb);
        bytes memory blockA = _replace(b0, ra);
        bytes memory blockB = _replace(b1, rb);
        uint40 vu = uint40(block.timestamp + 1 days);
        bytes memory spendOnA = _spend(b2, Spend(0, 1, CHAIN_A, 0, vu));
        bytes memory spendOnB = _spend(b2, Spend(0, 1, CHAIN_B, 0, vu));

        uint256 snap = vm.snapshotState();
        // Network A receives both blocks in order, then its own spend; the spend for network B is refused there.
        _applyOk(b0.acct, blockA, b1.c);
        _applyOk(b0.acct, blockB, b2.c);
        _reject(b0.acct, spendOnB, errBadAuth());
        _spendOk(b0.acct, spendOnA);
        uint256 headA = stateOf(b0.acct);

        // Network B lags at the first configuration and receives everything late and out of order.
        assertTrue(vm.revertToState(snap), "rewind to the lagging network");
        vm.chainId(CHAIN_B);
        assertEq(_updateNonceOf(b0.acct), 0, "lagging network: no update applied");
        _reject(b0.acct, spendOnB, errBadConfig());
        _reject(b0.acct, blockB, errBadConfig());
        _applyOk(b0.acct, blockA, b1.c);
        _applyOk(b0.acct, blockB, b2.c);
        assertEq(stateOf(b0.acct), headA - 1, "same commitment and update nonce, spend nonce not shared");
        _reject(b0.acct, spendOnA, errBadAuth());
        _spendOk(b0.acct, spendOnB);
        assertEq(stateOf(b0.acct), headA, "both networks at the same head");

        // ERC-1271 votes are chain-bound as well.
        uint40 mu = uint40(block.timestamp + 1 hours);
        _expect1271(b2, CHAIN_A, mu, MAGIC_NO);
        _expect1271(b2, CHAIN_B, mu, MAGIC_OK);
    }

    function test_laggingNetwork_staleAndExpiredDeliveryRejected() public {
        BBirth memory b0 = _anchor(_secpKeys(0x7201), 3);
        uint40 vu = uint40(block.timestamp + K_WINDOW);
        bytes memory parked = _spend(b0, Spend(0, 1, block.chainid, 0, vu));

        // The configuration catches up first: the parked spend reveals a retired opening.
        Replace memory ra = Replace(0, 1, 2, makeKey(3, 0x7202), keccak256("assurance.lag.salt"), 1);
        BBirth memory b1 = _configOk(b0, ra);
        _reject(b0.acct, parked, errBadConfig());

        bytes memory first = _spend(b1, Spend(0, 1, block.chainid, 0, vu));
        bytes memory second = _spend(b1, Spend(1, 2, block.chainid, 1, vu));
        // Delivered on the last valid second: validUntil is inclusive.
        vm.warp(vu);
        _spendOk(b0.acct, first);
        // One second later: Expired. Expiry is checked before the opening, so the stale spend reports it too.
        vm.warp(uint256(vu) + 1);
        _reject(b0.acct, second, errExpired());
        _reject(b0.acct, parked, errExpired());
        // Re-signed for a fresh window, the same operation executes.
        _spendOk(b0.acct, _spend(b1, _sp(1, 2, 1)));
        assertEq(_nonceOf(b0.acct), 2, "two spends");
    }

    function _expect1271(BBirth memory b, uint256 chainId, uint40 vu, bytes4 magic) internal view {
        VoteOp memory t = messageVote(b.acct, chainId, MSG_HASH, vu);
        bytes memory sig = sigPrefix(b, 0, 1, vu, t);
        (bool ok, bytes memory ret) = b.acct.staticcall(abi.encodeWithSelector(SEL_IS_VALID_SIGNATURE, MSG_HASH, sig));
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret, abi.encode(magic), "isValidSignature result");
    }
}

/// @notice Pruned-history and out-of-order replay. Presigned spends execute only in nonce order and each exactly once.
/// When a configuration returns to an earlier commitment (A, then B, then A again), a replayed block of that earlier
/// configuration opens correctly but is refused by its consumed update nonce; blocks presigned on an intermediate
/// model are stale; and a never-delivered spend authorization of the restored configuration executes once: only its
/// nonce or its expiry retires it, not a configuration change that was later undone.
contract PrunedHistoryReplayTest is CorrelatedDeliveryKit {
    function test_outOfOrderSpendDelivery_onlyTheNextNonceExecutes() public {
        BBirth memory b = _anchor(_secpKeys(0x8101), 3);
        bytes[4] memory s;
        for (uint256 i = 0; i < 4; i++) {
            s[i] = _spend(b, _sp(uint8(i % 2), 2, uint64(i)));
        }
        _reject(b.acct, s[1], errBadAuth());
        _reject(b.acct, s[3], errBadAuth());
        _spendOk(b.acct, s[0]);
        _reject(b.acct, s[0], errBadAuth());
        _reject(b.acct, s[2], errBadAuth());
        _spendOk(b.acct, s[1]);
        _spendOk(b.acct, s[2]);
        _spendOk(b.acct, s[3]);
        for (uint256 i = 0; i < 4; i++) {
            _reject(b.acct, s[i], errBadAuth());
        }
        assertEq(_nonceOf(b.acct), 4, "four spends in nonce order");
    }

    function test_prunedHistory_abaConfigurationReplay() public {
        BBirth memory b0 = _anchor(_secpKeys(0x8201), 3);
        uint256 st0 = stateOf(b0.acct);
        bytes memory parked = _spend(b0, Spend(0, 1, block.chainid, 0, uint40(block.timestamp + 1 days)));

        Replace memory away = Replace(0, 1, 2, makeKey(3, 0x8202), keccak256("assurance.aba.salt"), 1);
        BBirth memory b1 = _afterReplace(b0, away);
        Replace memory back = Replace(0, 1, 2, b0.keys[2], bytes32(0), 2);
        BBirth memory b2 = _afterReplace(b1, back);
        assertEq(b2.c, b0.c, "precondition: the second block restores the first commitment");
        bytes memory blockAway = _replace(b0, away);
        bytes memory blockBack = _replace(b1, back);

        _applyOk(b0.acct, blockAway, b1.c);
        _reject(b0.acct, parked, errBadConfig());
        _applyOk(b0.acct, blockBack, b2.c);
        assertEq(stateOf(b0.acct), st0 + 2 * K_ONE_UPDATE, "first commitment again, two updates");

        // An archive replays the consumed blocks: the first opens on the restored commitment but its vote is for a
        // consumed update nonce (BadAuth); the second opens on the intermediate model (BadConfig).
        _reject(b0.acct, blockAway, errBadAuth());
        _reject(b0.acct, blockBack, errBadConfig());
        // A block presigned on the intermediate model by a signer that never saw the second update is stale too.
        Replace memory late = Replace(0, 1, 1, makeKey(3, 0x8203), keccak256("assurance.aba.late"), 3);
        _reject(b0.acct, _replace(b1, late), errBadConfig());

        // The parked spend executes once its configuration is current again, then never again.
        _spendOk(b0.acct, parked);
        _reject(b0.acct, parked, errBadAuth());

        // The restored configuration keeps authorizing blocks and spends.
        BBirth memory b3 = _configOk(b2, late);
        _spendOk(b0.acct, _spend(b3, _sp(0, 1, 1)));
        assertEq(_updateNonceOf(b0.acct), 3, "three updates");
        assertEq(_nonceOf(b0.acct), 2, "two spends");
    }
}
