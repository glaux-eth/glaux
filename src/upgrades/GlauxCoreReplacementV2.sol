// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxChecks} from "../GlauxChecks.sol";
import {
    Configured,
    Discover,
    Executed,
    KeyChanged,
    Migrated,
    ModuleChanged,
    PqChanged
} from "../lib/GlauxConstants.sol";
import "../lib/GlauxConstants.sol" as G;
import {GlauxChecksBridge} from "../lib/GlauxChecksBridge.sol";
import {GlauxCodec} from "../lib/GlauxCodec.sol";
import {GlauxCommit} from "../lib/GlauxCommit.sol";
import {GlauxDigest} from "../lib/GlauxDigest.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxVerify} from "../lib/GlauxVerify.sol";

import {CHECKS_HASH} from "../GlauxCold.sol";
import {GlauxSlhVerifier} from "../GlauxSlhVerifier.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";

/// @notice External stateless PQ verifier (e.g., SLH-DSA-SHA2-192s) called via STATICCALL.
interface IPqCoreVerifier {
    /// @return bytes4(this.verifyCoreSpend.selector) on valid quorum proof; bytes4(0) on invalid proof.
    function verifyCoreSpend(uint8 schemeId, bytes32 digest, bytes32 extKeysRoot, uint8 threshold, bytes calldata proof)
        external
        view
        returns (bytes4);

    /// @return bytes4(this.verifyCoreMessage.selector) on valid quorum proof; bytes4(0) on invalid proof.
    function verifyCoreMessage(
        uint8 schemeId,
        bytes32 digest,
        bytes32 extKeysRoot,
        uint8 threshold,
        bytes calldata proof
    ) external view returns (bytes4);
}

// --- V2 Compact Selectors ---
bytes4 constant SEL_V2_ENROLL_PQ_EXT = bytes4(keccak256("glaux.v2.enrollPqExt"));
bytes4 constant SEL_V2_PQ_SPEND = bytes4(keccak256("glaux.v2.pqSpend"));
bytes4 constant SEL_V2_REVOKE_PQ_EXT = bytes4(keccak256("glaux.v2.revokePqExt"));

// --- V2 Typehashes (all wrapped via EIP-191 0x1900 || account || structHash) ---
bytes32 constant V2_ENROLL_PQ_EXT_TYPEHASH = keccak256(
    "GlauxV2EnrollPqExt(bytes32 pqRoot,uint32 extEpoch,address verifier,bytes32 verifierCodeHash,uint8 schemeId,uint8 threshold,bytes32 extKeysRoot)"
);
bytes32 constant V2_REVOKE_PQ_EXT_TYPEHASH = keccak256("GlauxV2RevokePqExt(bytes32 pqRoot,uint32 extEpoch)");
bytes32 constant V2_PQ_SPEND_TYPEHASH = keccak256(
    "GlauxV2PqSpend(bytes32 pqRoot,uint32 extEpoch,uint8 schemeId,bytes32 extKeysRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
);
bytes32 constant V2_PQ_MSG_TYPEHASH = keccak256(
    "GlauxV2PqMessage(bytes32 pqRoot,uint32 extEpoch,uint8 schemeId,bytes32 extKeysRoot,uint256 chainId,bytes32 hash,uint40 validUntil)"
);

// --- V2 Storage Slots (strictly disjoint from the 8 core-guarded slots) ---
uint256 constant V2_PUBLISHED_SLOT = uint256(keccak256("glaux.v2.published")) - 1;
uint256 constant V2_SCHEME_POLICY_SLOT = uint256(keccak256("glaux.v2.schemePolicy")) - 1;

// --- V2 PQ extension registry ---
// The extension record is not account storage: a module that ran in the account before the upgrade could have
// written any slot there. The record lives in the storage of the replacement core itself, three words at
// keccak256(account, pqRoot), and changes only after two keys of that root have signed for that account.
// A certificate that rotates the root therefore leaves the old record behind.
// Word 0 packs: verifier (bits 0..159) | schemeId (160..167) | extEpoch (168..199) | threshold (200..207)
// Word 1 is the verifier code hash.
// Word 2 is the extension keys root, nonzero exactly while an extension is enrolled.

contract GlauxCoreReplacementV2 is GlauxChecksBridge {
    address private immutable SELF;
    address private immutable P256_SOFT;
    address private immutable SLH_VERIFIER;

    // Both are emitted by the replacement core, not by the account.
    event V2PqExtEnrolled(
        address indexed account,
        uint32 indexed extEpoch,
        uint8 schemeId,
        address verifier,
        bytes32 verifierCodeHash,
        uint8 threshold,
        bytes32 extKeysRoot,
        bytes32 boundPqRoot
    );
    event V2PqExtRevoked(address indexed account, uint32 indexed extEpoch, bytes32 boundPqRoot);

    uint256 private constant READY = G.ANCHORED | G.UPGRADED;
    uint256 private constant PQ_CALLS_AT = 9 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;
    // Where the root that ends a registry operation sits: after the fields, the PqOpening and the two proofs.
    uint256 private constant ENROLL_ROOT_AT = 94 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;
    uint256 private constant REVOKE_ROOT_AT = 8 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;
    uint256 private constant STOP_ON_MODE_CHANGE = 1 << 255;
    uint256 private constant CALL_OVERHEAD = 39_456;
    uint256 private constant CALL_OVERHEAD_NEW_ACCOUNT = 250_000;
    bytes4 private constant INVALID = 0xffffffff;

    constructor(address p256Soft, address checks, address slhVerifier) GlauxChecksBridge(checks) {
        if (
            p256Soft.codehash != G.P256_SOFT_HASH || checks.codehash != CHECKS_HASH
                || slhVerifier.codehash != G.SLH_VERIFIER_HASH
        ) _BadState();
        SELF = address(this);
        P256_SOFT = p256Soft;
        SLH_VERIFIER = slhVerifier;
    }

    function glauxCoreUpgradeLayout() external pure returns (bytes32) {
        return G.CORE_LAYOUT;
    }

    function _store(uint256 slot, bytes32 value) private {
        assembly ("memory-safe") { sstore(slot, value) }
    }

    function _direct() private view returns (bool direct) {
        address self = SELF;
        assembly ("memory-safe") { direct := eq(address(), self) }
    }

    fallback() external payable {
        bytes4 sel = msg.sig;
        bool enroll = sel == SEL_V2_ENROLL_PQ_EXT;
        bool change = enroll || sel == SEL_V2_REVOKE_PQ_EXT;
        if (_direct()) {
            // The registry is the only port of this contract in its own storage. It keeps no value.
            if (!change || msg.value != 0) _BadState();
            return _register(enroll);
        }
        uint256 st = GlauxState.loadState();
        if (st & (READY | G.LOCK) != READY) _BadState();
        if (sel == G.SEL_PUBLISH) return _publish(st);
        if (sel == G.SEL_PQ_CERT) return _certificates(st, false);
        if (change) return _toRegistry();
        if (st & G.MODE_PQ == 0) {
            if (sel == G.SEL_SPEND) return _spend(st, 4);
            if (sel == G.SEL_EXEC4337) return _execute4337(st);
            if (sel == G.SEL_CONFIG || sel == G.SEL_UPDATE_SPEND) return _update(st, sel == G.SEL_CONFIG);
            if (sel == G.SEL_MIGRA) return _certificates(st, true);
        } else {
            if (sel == G.SEL_PQ_SPEND) return _pqSpend(st);
            if (sel == SEL_V2_PQ_SPEND) return _extendedSpend(st);
            if (sel == G.SEL_PQ_MODULE) return _pqModule();
        }
        _BadState();
    }

    // Fixed-width reads are speculative. Every parser bounds the final cursor against its own slice
    // before using the result. A malformed validation payload must produce failure data without reverting.
    function _word(uint256 p) private pure returns (bytes32 value) {
        assembly ("memory-safe") { value := calldataload(p) }
    }

    function _byte(uint256 p) private pure returns (uint8) {
        return uint8(_word(p)[0]);
    }

    function _offset(bytes calldata data) private pure returns (uint256 p) {
        assembly ("memory-safe") { p := data.offset }
    }

    struct Voter {
        uint256 index;
        uint256 key;
        uint256 sig;
        bytes32 slotHash;
    }

    struct Pair {
        uint8 n;
        bytes32[4] slots;
        Voter a;
        Voter b;
        bytes32 config;
        uint256 end;
    }

    function _keyEnd(uint256 p) private pure returns (uint256) {
        unchecked {
            uint8 kind = _byte(p);
            if (kind == 0 || kind > 4) return 0;
            return p + (kind <= 2 ? 65 : 21);
        }
    }

    function _sigEnd(uint256 key, uint256 p) private pure returns (uint256) {
        unchecked {
            if (_byte(key) == G.KIND_P256_WEBAUTHN) {
                uint256 ad = _byte(p);
                p += 1 + ad;
                uint256 fields = uint16(bytes2(_word(p)));
                if (ad < G.AD_LEN_MIN || fields > G.CF_LEN_MAX) return 0;
                p += 2 + fields;
            }
            return p + 64;
        }
    }

    /// @dev CurveOpening and two signatures. end == 0 denotes a grammar failure.
    function _pair(uint256 p, uint256 limit) private pure returns (Pair memory o) {
        unchecked {
            uint8 h = _byte(p++);
            o.n = 3 + ((h >> 4) & 1);
            o.a.index = h & 3;
            o.b.index = (h >> 2) & 3;
            if (h >= 32 || o.a.index >= o.b.index || o.b.index >= o.n) return o;
            for (uint256 i; i < o.n; ++i) {
                if (i == o.a.index || i == o.b.index) {
                    Voter memory v = i == o.a.index ? o.a : o.b;
                    v.key = p;
                    uint256 end = _keyEnd(p);
                    if (end == 0 || end > limit) return o;
                    v.slotHash = _hashSlice(p, end);
                    o.slots[i] = v.slotHash;
                    p = end;
                } else {
                    o.slots[i] = _word(p);
                    p += 32;
                }
            }
            o.config = _commit(o.n, o.slots, _word(p));
            o.a.sig = p + 32;
            o.b.sig = _sigEnd(o.a.key, o.a.sig);
            if (o.b.sig == 0) return o;
            p = _sigEnd(o.b.key, o.b.sig);
            if (p <= limit) o.end = p;
        }
    }

    // For ordinary votes sign the wrapped operation digest. Typed voters sign the full readable
    // operation with their own index and slot hash appended.
    struct Vote {
        bytes32 digest;
        bytes32 hash;
        uint40 expiry;
        uint64 nonce;
        uint8 voteType;
    }

    function _hashSlice(uint256 start, uint256 end) private pure returns (bytes32 hash) {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            calldatacopy(buf, start, sub(end, start))
            hash := keccak256(buf, sub(end, start))
        }
    }

    function _keyMaterial(uint256 p) private pure returns (bytes32) {
        unchecked {
            return _hashSlice(p + 1, _keyEnd(p));
        }
    }

    function _verifyPair(Pair memory o, Vote memory vote) private view returns (bool) {
        if (_keyMaterial(o.a.key) == _keyMaterial(o.b.key)) return false;
        return _verifyVote(o.a, vote) && _verifyVote(o.b, vote);
    }

    function _verifyVote(Voter memory v, Vote memory vote) private view returns (bool) {
        uint8 kind = _byte(v.key);
        uint8 i = uint8(v.index);
        bytes32 d;
        if (kind != G.KIND_SECP256K1_EIP712) {
            d = GlauxDigest.wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, vote.digest, i, v.slotHash)));
        } else if (vote.voteType == 1) {
            d = GlauxDigest.spendVoteStructHash(block.chainid, vote.nonce, vote.expiry, vote.hash, i, v.slotHash);
        } else if (vote.voteType == 2) {
            d = GlauxDigest.userOpVoteStructHash(vote.hash, vote.expiry, i, v.slotHash);
        } else {
            d = GlauxDigest.messageVoteStructHash(block.chainid, vote.hash, vote.expiry, i, v.slotHash);
        }
        return _signature(v, kind, d);
    }

    function _signature(Voter memory v, uint8 kind, bytes32 d) private view returns (bool) {
        unchecked {
            uint256 p = v.sig;
            uint256 key = v.key + 1;
            if (kind >= G.KIND_SECP256K1_RAW) {
                if (kind == G.KIND_SECP256K1_EIP712) d = GlauxDigest.eip712TypedDigest(d);
                return GlauxVerify.secp256k1(d, _word(p), _word(p + 32), address(bytes20(_word(key))));
            }
            bytes32 x = _word(key);
            bytes32 y = _word(key + 32);
            if (kind == G.KIND_P256_RAW) return GlauxVerify.p256(d, _word(p), _word(p + 32), x, y, P256_SOFT);
            WebVote memory web;
            web.d = d;
            web.x = x;
            web.y = y;
            uint256 end = p + 1 + _byte(p);
            bytes calldata ad = msg.data[p + 1:end];
            p = end + 2 + uint16(bytes2(_word(end)));
            web.r = _word(p);
            web.s = _word(p + 32);
            return _webauthn(web, ad, msg.data[end + 2:p]);
        }
    }

    struct WebVote {
        bytes32 d;
        bytes32 x;
        bytes32 y;
        bytes32 r;
        bytes32 s;
    }

    function _webauthn(WebVote memory v, bytes calldata ad, bytes calldata fields) private view returns (bool) {
        return GlauxVerify.webauthn(v.d, ad, fields, v.r, v.s, v.x, v.y, P256_SOFT);
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        payable
        returns (uint256 validationData)
    {
        if (_direct() || msg.sender != G.ENTRYPOINT) return 1;
        uint256 st = GlauxState.loadState();
        if (st & (READY | G.LOCK | G.MODE_PQ) != READY) return 1;
        bytes calldata execution = op.callData;
        if (execution.length < 4 || bytes4(execution) != G.SEL_EXEC4337) return 1;
        validationData = uint256(_classical(st, op.signature, userOpHash, execution)) << 160;
        if (validationData == 0) validationData = 1;
        if (missingAccountFunds != 0) {
            // The caller is the EntryPoint by the guard above.
            assembly ("memory-safe") { pop(call(gas(), caller(), missingAccountFunds, 0, 0, 0, 0)) }
        }
    }

    function _classical(uint256 st, bytes calldata signature, bytes32 hash, bytes calldata execution)
        private
        view
        returns (uint40)
    {
        unchecked {
            uint256 p = _offset(signature);
            uint256 limit = p + signature.length;
            uint40 expiry = uint40(bytes5(_word(p)));
            Pair memory o = _pair(p + 5, limit);
            if (expiry == 0 || o.end != limit || st & G.ROTATED == 0 || (st ^ uint256(o.config)) >> 64 != 0) return 0;
            Vote memory vote;
            vote.hash = hash;
            vote.expiry = expiry;
            if (execution.length != 0) {
                p = _offset(execution) + 4;
                if (!_executionBody(st, p, p + execution.length - 4) || _word(p) != o.config) return 0;
                vote.digest = GlauxDigest.userOpDigest(hash, expiry);
                vote.voteType = 2;
            } else {
                vote.digest = GlauxDigest.messageDigest(hash, expiry);
            }
            return _verifyPair(o, vote) ? expiry : 0;
        }
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        unchecked {
            if (_direct() || msg.sender != CHECKS || msg.data.length < 20) _BadState();
            uint256 st = GlauxState.loadState();
            if (_offset(signature) + signature.length > msg.data.length - 20 || st & READY != READY) return INVALID;
            if (st & G.MODE_PQ == 0) {
                uint40 expiry = _classical(st, signature, hash, msg.data[:0]);
                if (expiry == 0 || block.timestamp > expiry) return INVALID;
            } else if (!_extendedMessage(hash, signature)) {
                return INVALID;
            }
            return this.isValidSignature.selector;
        }
    }

    /// @dev The call grammar is identical for validation and execution. Zero end signals malformed input.
    struct Item {
        address target;
        uint256 value;
        uint256 minGas;
        uint256 data;
        uint256 end;
    }

    function _item(uint256 p, uint256 limit) private pure returns (Item memory item) {
        assembly ("memory-safe") {
            mstore(item, shr(96, calldataload(p)))
            let len := byte(20, calldataload(p))
            p := add(p, 21)
            let value := calldataload(p)
            mstore(add(item, 32), shr(mul(sub(32, len), 8), value))
            p := add(p, len)
            let m := shr(224, calldataload(p))
            mstore(add(item, 64), m)
            let start := add(p, 7)
            mstore(add(item, 96), start)
            let end := add(start, shr(232, calldataload(add(p, 4))))
            // Minimal value encoding, positive call gas and bounded payload.
            if and(
                and(iszero(gt(len, 32)), or(iszero(len), iszero(iszero(byte(0, value))))),
                and(gt(m, 0), iszero(gt(end, limit)))
            ) {
                mstore(add(item, 128), end)
            }
        }
    }

    function _executionBody(uint256 st, uint256 p, uint256 limit) private pure returns (bool) {
        unchecked {
            if (uint16(bytes2(_word(p + 32))) != GlauxState.updateNonceOf(st)) return false;
            p += 34;
            uint256 count = _byte(p++);
            for (uint256 i; i < count; ++i) {
                p = _item(p, limit).end;
                if (p == 0) return false;
            }
            return p == limit;
        }
    }

    function _execute4337(uint256 st) private {
        if (msg.sender != G.ENTRYPOINT) _BadState();
        if (!_executionBody(st, 4, msg.data.length)) _BadConfig();
        GlauxCommit.checkCommitment(st, _word(4), 0);
        _runCalls(38 | STOP_ON_MODE_CHANGE);
    }

    function _callsHash(uint256 p) private pure returns (bytes32 hash) {
        unchecked {
            uint256 count = _byte(p++);
            bytes32[] memory hashes = new bytes32[](count);
            for (uint256 i; i < count; ++i) {
                Item memory item = _item(p, msg.data.length);
                if (item.end == 0) _BadEncoding();
                hashes[i] =
                    GlauxDigest.callHash(item.target, item.value, uint32(item.minGas), msg.data[item.data:item.end]);
                p = item.end;
            }
            if (p != msg.data.length) _BadEncoding();
            assembly ("memory-safe") { hash := keccak256(add(hashes, 32), mul(count, 32)) }
        }
    }

    function _spend(uint256 st, uint256 p) private {
        unchecked {
            uint40 expiry = uint40(bytes5(_word(p)));
            GlauxCodec.checkValidUntil(expiry);
            Pair memory o = _pair(p + 5, msg.data.length);
            if (o.end == 0) _BadEncoding();
            GlauxCommit.checkCommitment(st, o.config, 0);
            bytes32 callsHash = _callsHash(o.end);
            uint64 nonce = uint64(GlauxState.nonceOf(st));
            bytes32 digest = GlauxDigest.spendDigest(nonce, expiry, callsHash);
            if (!_verifyPair(o, Vote(digest, callsHash, expiry, nonce, 1))) _BadAuth();
            _executeSpend(GlauxState.bumpNonce(st), o.end, digest);
        }
    }

    function _pqSpend(uint256 st) private {
        bytes32 root = GlauxState.loadPqRoot();
        uint256 reply = _callChecks(GlauxChecks.checkPqSpend.selector, st, root, 0, msg.data[4:], 32);
        bytes32 authenticated;
        assembly ("memory-safe") { authenticated := mload(reply) }
        bytes32 digest = GlauxDigest.pqSpendDigest(
            root, uint64(GlauxState.nonceOf(st)), uint40(bytes5(_word(4))), _callsHash(PQ_CALLS_AT)
        );
        if (digest != authenticated) _BadState();
        _executeSpend(GlauxState.bumpNonce(st), PQ_CALLS_AT, digest);
    }

    function _executeSpend(uint256 next, uint256 callsAt, bytes32 digest) private {
        GlauxState.storeState(next | G.LOCK);
        _runCalls(callsAt);
        GlauxState.storeState(next);
        emit Executed(digest);
    }

    /// @dev The entire list has been checked. Only an unlocked EntryPoint batch can change mode.
    function _runCalls(uint256 p) private {
        unchecked {
            bool stop = p & STOP_ON_MODE_CHANGE != 0;
            p &= ~STOP_ON_MODE_CHANGE;
            uint256 count = _byte(p++);
            for (uint256 i; i < count; ++i) {
                if (stop && i != 0 && GlauxState.loadState() & G.MODE_PQ != 0) _BadState();
                Item memory item = _item(p, msg.data.length);
                p = item.end;
                assembly ("memory-safe") {
                    let target := mload(item)
                    let value := mload(add(item, 32))
                    let m := mload(add(item, 64))
                    let start := mload(add(item, 96))
                    let size := sub(p, start)
                    let buf := mload(0x40)
                    calldatacopy(buf, start, size)
                    let b := CALL_OVERHEAD
                    if value {
                        if iszero(or(balance(target), extcodesize(target))) { b := CALL_OVERHEAD_NEW_ACCOUNT }
                    }
                    // EIP-150 threshold for the exact signed gas argument.
                    if lt(gas(), add(b, add(m, div(sub(m, 1), 63)))) {
                        mstore(0, 0x8523b62a)
                        revert(28, 4)
                    }
                    if iszero(call(m, target, value, buf, size, 0, 0)) {
                        returndatacopy(buf, 0, returndatasize())
                        revert(buf, returndatasize())
                    }
                }
            }
        }
    }

    function _commit(uint8 n, bytes32[4] memory slots, bytes32 x) private pure returns (bytes32 c) {
        // TAG_C || n || first n hashes || x. All callers have already constrained n to 3 or 4.
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let size := mul(n, 32)
            mstore8(buf, 0x10)
            mstore8(add(buf, 1), n)
            mcopy(add(buf, 2), slots, size)
            mstore(add(add(buf, 2), size), x)
            c := keccak256(buf, add(size, 34))
        }
    }

    function _ids(uint256 p) private pure returns (bytes32[4] memory ids) {
        assembly ("memory-safe") { calldatacopy(ids, p, 128) }
    }

    function _opening(uint256 p) private pure returns (uint8 n, bytes32[4] memory slots, uint256 epochAt) {
        n = _byte(p);
        if (n != 3 && n != 4) _BadEncoding();
        assembly ("memory-safe") {
            let size := mul(n, 32)
            calldatacopy(slots, add(p, 1), size)
            epochAt := add(add(p, 1), size)
        }
    }

    function _publish(uint256 st) private {
        unchecked {
            (uint8 n, bytes32[4] memory slots, uint256 p) = _opening(4);
            uint32 epoch = uint32(bytes4(_word(p)));
            bytes32[4] memory ids = _ids(p + 4);
            bytes32 root = GlauxCommit.pqRoot(epoch, ids);
            bytes32 salt = _word(p + 132);
            if (p + 164 != msg.data.length || epoch == 0) _BadEncoding();
            GlauxCommit.requirePqRoot(root, GlauxState.loadPqRoot());
            GlauxCommit.checkCommitment(st, _commit(n, slots, GlauxCommit.commitX(root, salt)), 0);
            bytes32 key = bytes32((1 << 48) | (GlauxState.updateNonceOf(st) << 32) | epoch);
            if (GlauxState.loadWord(G.PUBLISHED_SLOT) == key || GlauxState.loadWord(V2_PUBLISHED_SLOT) == key) {
                revert G.Duplicate();
            }
            _store(V2_PUBLISHED_SLOT, key);
            emit Configured(n, slots, epoch, ids, salt);
        }
    }

    function _initHash() private view returns (bytes32 hash) {
        bytes4 selector = bytes4(keccak256("initHash()"));
        bool ok;
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(gas(), address(), 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            hash := mload(0)
        }
        if (!ok) _BadState();
    }

    function _update(uint256 st, bool single) private {
        unchecked {
            uint256 count = single ? 1 : _byte(4);
            if (count == 0) _BadEncoding();
            uint256 p = single ? 4 : 5;
            bytes32 creationHash = _initHash();
            bytes32 root = GlauxState.loadPqRoot();
            for (uint256 i; i < count; ++i) {
                uint256 free;
                assembly ("memory-safe") { free := mload(0x40) }
                (st, p) = _change(st, p, root, creationHash);
                assembly ("memory-safe") { mstore(0x40, free) }
            }
            if (single) {
                if (p != msg.data.length) _BadEncoding();
                GlauxState.storeState(st);
            } else {
                _spend(st, p);
            }
        }
    }

    /// @dev Rebuild every word of the fixed-size reply from the signed block, including its extent.
    function _change(uint256 st, uint256 start, bytes32 root, bytes32 creationHash) private returns (uint256, uint256) {
        unchecked {
            uint256 limit = msg.data.length;
            Pair memory o = _pair(start, limit);
            if (o.end == 0 || o.end + 98 > limit) _BadEncoding();
            GlauxCommit.checkCommitment(st, o.config, 0);
            uint8 op = _byte(o.end);
            if (op == G.OP_INIT_RESERVE) _BadConfig();
            if (op == G.OP_SET_MODULE) _BadState();
            uint256 reply = _checkChange(st, start, root, creationHash);
            return _finishChange(st, start, root, reply, o, op);
        }
    }

    function _checkChange(uint256 st, uint256 start, bytes32 root, bytes32 creationHash)
        private
        view
        returns (uint256)
    {
        unchecked {
            uint256 limit = msg.data.length;
            return _callChecks(
                GlauxChecks.checkChange.selector,
                st,
                root,
                creationHash,
                msg.data[start:limit > start + 7254 ? start + 7254 : limit],
                224
            );
        }
    }

    function _finishChange(uint256 st, uint256 start, bytes32 root, uint256 reply, Pair memory o, uint8 op)
        private
        returns (uint256, uint256)
    {
        unchecked {
            GlauxChecks.ChangeReply memory r;
            r.op = op;
            r.index = _byte(o.end + 1);
            if (op == G.OP_REPLACE
                    ? r.index >= o.n
                    : r.index != 3 || (op == G.OP_ADD ? o.n != 3 : op != G.OP_REMOVE || o.n != 4)) _BadState();
            r.newSalt = _word(o.end + 66);
            uint256 end = o.end + 98;

            if (op == G.OP_REMOVE) {
                o.n = 3;
            } else {
                if (op == G.OP_ADD) o.n = 4;
                uint256 keyEnd = _keyEnd(end);
                if (keyEnd == 0 || keyEnd > msg.data.length) _BadEncoding();
                r.subject = _hashSlice(end, keyEnd);
                o.slots[r.index] = r.subject;
                end = _sigEnd(end, keyEnd);
                if (end == 0 || end > msg.data.length) _BadEncoding();
            }
            st = GlauxState.bumpUpdateNonce(st);
            r.updateNonce = uint16(GlauxState.updateNonceOf(st));
            r.commitment = _commit(o.n, o.slots, GlauxCommit.commitX(root, r.newSalt));
            r.consumed = end - start;
            bool equal;
            assembly ("memory-safe") { equal := eq(keccak256(reply, 224), keccak256(r, 224)) }
            if (!equal) _BadState();
            emit KeyChanged(uint16(r.updateNonce), op, uint8(r.index), r.subject, r.newSalt);
            if (op != G.OP_REMOVE) emit Discover(r.subject);
            return (GlauxCommit.withCommitment(st, r.commitment), end);
        }
    }

    /// @dev Standalone certificates and MIGRA share a 25-word prefix. Recreate that prefix,
    /// including zero padding and unused records, before committing any change.
    function _certificates(uint256 st, bool migrate) private {
        unchecked {
            bytes32 root = GlauxState.loadPqRoot();
            uint256 reply = migrate
                ? _callChecks(GlauxChecks.checkMigra.selector, 0, root, 0, msg.data[4:], 832)
                : _callChecks(GlauxChecks.checkCertificates.selector, st, root, _initHash(), msg.data[4:], 800);
            bytes32[26] memory local;
            local[0] = migrate ? bytes32(0) : bytes32(st);
            local[1] = root;
            uint256 count = _byte(4);
            if (count > 4 || (!migrate && count == 0)) _BadState();
            local[4] = bytes32(count);
            uint256 p = 5;
            for (uint256 i; i < count; ++i) {
                p = _readCertificate(local, 5 + 5 * i, p, !migrate && st & G.MODE_PQ == 0);
            }
            if (migrate) {
                GlauxCodec.ModulePolicy memory m = _policy(p + G.PQ_OPENING_LEN);
                local[2] = bytes32(uint256(uint160(m.module)));
                local[3] = m.codeHash;
                local[25] = m.initPolicyHash;
                _compare(reply, local, 832);
                GlauxState.storeState(st | G.MODE_PQ);
                (, uint32 old) = GlauxState.unpackModule(uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT)));
                _scheme(m, old == 0 && m.module == address(0) ? 0 : GlauxState.bumpEpoch(old));
                emit Migrated(m.module, m.codeHash, m.initPolicyHash);
            } else {
                if (p != msg.data.length) _BadState();
                _compare(reply, local, 800);
                if (st & G.MODE_PQ == 0) GlauxState.storeState(uint256(local[0]));
            }
            if (!migrate || local[1] != root) GlauxState.storePqRoot(local[1]);
        }
    }

    function _compare(uint256 reply, bytes32[26] memory local, uint256 size) private pure {
        bool ok;
        assembly ("memory-safe") { ok := eq(keccak256(reply, size), keccak256(local, size)) }
        if (!ok) _BadState();
    }

    function _policy(uint256 p) private pure returns (GlauxCodec.ModulePolicy memory m) {
        unchecked {
            if (p + 84 + G.PQ_PAIR_LEN != msg.data.length) _BadState();
            m.module = address(bytes20(_word(p)));
            m.codeHash = _word(p + 20);
            m.initPolicyHash = _word(p + 52);
            if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) _BadState();
        }
    }

    function _pqModule() private {
        uint256 word = uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT));
        uint256 reply =
            _callChecks(GlauxChecks.checkPqModule.selector, word, GlauxState.loadPqRoot(), 0, msg.data[4:], 128);
        GlauxCodec.ModulePolicy memory m = _policy(4 + G.PQ_OPENING_LEN);
        (, uint32 old) = GlauxState.unpackModule(word);
        uint32 next = GlauxState.bumpEpoch(old);
        bool equal;
        assembly ("memory-safe") {
            equal := and(eq(mload(reply), next), eq(keccak256(add(reply, 32), 96), keccak256(m, 96)))
        }
        if (!equal) _BadState();
        _scheme(m, next);
        emit ModuleChanged(next, m.module, m.codeHash, m.initPolicyHash);
    }

    function _scheme(GlauxCodec.ModulePolicy memory m, uint32 epoch) private {
        _store(G.PQ_SCHEME_SLOT, bytes32(GlauxState.packModule(m.module, epoch)));
        _store(G.PQ_SCHEME_HASH_SLOT, m.codeHash);
        _store(V2_SCHEME_POLICY_SLOT, m.initPolicyHash);
    }

    /// @dev Signatures were verified by the checks contract. Derive their extent from the two local key vectors.
    /// A certificate opens a HashOpening only when it stands alone and the account is not in PQ mode (spec §6.3).
    function _readCertificate(bytes32[26] memory local, uint256 at, uint256 p, bool classical)
        private
        returns (uint256)
    {
        unchecked {
            uint8 n;
            bytes32[4] memory slots;
            if (classical) (n, slots, p) = _opening(p);
            uint32 epoch = GlauxState.bumpEpoch(uint32(bytes4(_word(p))));
            bytes32[4] memory old = _ids(p + 4);
            p += 132;
            bytes32 salt = _word(p);
            if (classical) p += 32;
            bytes32[4] memory ids = _ids(p);
            local[at] = bytes32(uint256(epoch));
            assembly ("memory-safe") { mcopy(add(local, mul(add(at, 1), 32)), ids, 128) }
            emit PqChanged(epoch, ids);
            local[1] = GlauxCommit.pqRoot(epoch, ids);
            if (classical) {
                bytes32 c = _commit(n, slots, GlauxCommit.commitX(local[1], salt));
                local[0] = bytes32(GlauxCommit.withCommitment(uint256(local[0]), c));
            }
            p += 128 + G.PQ_PAIR_LEN;
            for (uint8 mask = GlauxCodec.newKeyMask(old, ids); mask != 0; mask &= mask - 1) {
                p += G.PQ_SIG_LEN;
            }
            return p;
        }
    }

    struct Extension {
        address verifier;
        bytes32 codeHash;
        uint8 scheme;
        uint32 epoch;
        uint8 threshold;
        bytes32 keys;
        bytes32 bound;
    }

    function _slot(address account, bytes32 pqRoot) private pure returns (uint256 slot) {
        assembly ("memory-safe") {
            mstore(0, and(account, 0xffffffffffffffffffffffffffffffffffffffff))
            mstore(32, pqRoot)
            slot := keccak256(0, 64)
        }
    }

    /// @dev Reads the storage of the frame it runs in, so only the frame of the replacement core may reach it.
    /// `bound` is the root of the record while an extension is enrolled and zero otherwise.
    function _record(uint256 slot, bytes32 pqRoot) private view returns (Extension memory e) {
        uint256 word = uint256(GlauxState.loadWord(slot));
        e.verifier = address(uint160(word));
        e.scheme = uint8(word >> 160);
        e.epoch = uint32(word >> 168);
        e.threshold = uint8(word >> 200);
        unchecked {
            e.codeHash = GlauxState.loadWord(slot + 1);
            e.keys = GlauxState.loadWord(slot + 2);
        }
        if (e.keys != 0) e.bound = pqRoot;
    }

    function _save(uint256 slot, Extension memory e) private {
        uint256 word =
            uint160(e.verifier) | uint256(e.scheme) << 160 | uint256(e.epoch) << 168 | uint256(e.threshold) << 200;
        unchecked {
            _store(slot, bytes32(word));
            _store(slot + 1, e.codeHash);
            _store(slot + 2, e.keys);
        }
    }

    /// @notice The extension record of `account` under the reserve root `pqRoot`, read on the replacement core.
    /// @dev `boundPqRoot` is `pqRoot` while an extension is enrolled under it and zero otherwise.
    function v2ExtensionOf(address account, bytes32 pqRoot)
        external
        view
        returns (
            address verifier,
            bytes32 verifierCodeHash,
            uint8 schemeId,
            uint32 extEpoch,
            uint8 threshold,
            bytes32 extKeysRoot,
            bytes32 boundPqRoot
        )
    {
        if (!_direct()) _BadState();
        Extension memory e = _record(_slot(account, pqRoot), pqRoot);
        // The seven words of the record in memory are the seven words of the reply.
        assembly ("memory-safe") { return(e, 224) }
    }

    /// @dev The record of this account under its current reserve root, read from the replacement core. No slot of
    /// the account takes part, so nothing written there before the upgrade can stand for an enrollment.
    function _extension() private view returns (Extension memory e) {
        address self = SELF;
        bytes32 root = GlauxState.loadPqRoot();
        bytes4 selector = this.v2ExtensionOf.selector;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, selector)
            mstore(add(buf, 4), address())
            mstore(add(buf, 36), root)
            let ok := staticcall(gas(), self, buf, 68, e, 224)
            if iszero(and(ok, eq(returndatasize(), 224))) {
                mstore(0, 0x8523b62a)
                revert(28, 4)
            }
        }
    }

    function v2PqExtension()
        external
        view
        returns (
            bool active,
            address verifier,
            bytes32 verifierCodeHash,
            uint8 schemeId,
            uint32 extEpoch,
            uint8 threshold,
            bytes32 extKeysRoot,
            bytes32 boundPqRoot
        )
    {
        if (_direct()) _BadState();
        Extension memory e = _extension();
        return (e.bound != 0, e.verifier, e.codeHash, e.scheme, e.epoch, e.threshold, e.keys, e.bound);
    }

    /// @dev Runs in the frame of the replacement core: the caller is the account that enrolls.
    function _reserved(address v) private view returns (bool reserved) {
        address checks = CHECKS;
        address slh = SLH_VERIFIER;
        assembly ("memory-safe") {
            v := and(v, 0xffffffffffffffffffffffffffffffffffffffff)
            reserved := or(or(eq(v, caller()), eq(v, address())), or(eq(v, checks), eq(v, slh)))
        }
    }

    /// @dev The account frame holds no record. It hands the operation to the replacement core with the current
    /// reserve root appended, and the core files the change under (this account, that root).
    function _toRegistry() private {
        address self = SELF;
        bytes32 root = GlauxState.loadPqRoot();
        assembly ("memory-safe") {
            let buf := mload(0x40)
            calldatacopy(buf, 0, calldatasize())
            mstore(add(buf, calldatasize()), root)
            if iszero(call(gas(), self, 0, buf, add(calldatasize(), 32), 0, 0)) {
                returndatacopy(buf, 0, returndatasize())
                revert(buf, returndatasize())
            }
        }
    }

    /// @dev Runs in the storage of the replacement core. The record belongs to the caller under the root that ends
    /// the operation, and changes only when two keys of that root sign for the caller. Whoever can make an account
    /// call this port, a module installed before the upgrade included, gains nothing without the reserve of that
    /// account: its own keys open a record under its own root, which the account never reads.
    function _register(bool enroll) private {
        uint256 rootAt = enroll ? ENROLL_ROOT_AT : REVOKE_ROOT_AT;
        unchecked {
            if (rootAt + 32 != msg.data.length) _BadEncoding();
        }
        bytes32 root = _word(rootAt);
        uint256 slot = _slot(msg.sender, root);
        (Extension memory e, bytes32 structHash) = _successor(enroll, _record(slot, root), root);
        _authorize(rootAt, root, GlauxDigest.wrapFor(msg.sender, structHash));
        _save(slot, e);
        if (enroll) {
            emit V2PqExtEnrolled(msg.sender, e.epoch, e.scheme, e.verifier, e.codeHash, e.threshold, e.keys, root);
        } else {
            emit V2PqExtRevoked(msg.sender, e.epoch, root);
        }
    }

    /// @dev The record that follows `old` under `root`, and the struct that the reserve signs for it.
    function _successor(bool enroll, Extension memory old, bytes32 root)
        private
        view
        returns (Extension memory e, bytes32 structHash)
    {
        e.epoch = GlauxState.bumpEpoch(old.epoch);
        if (uint32(bytes4(_word(4))) != e.epoch) _BadState();
        if (enroll) {
            address v = address(bytes20(_word(8)));
            e.verifier = v;
            e.codeHash = _word(28);
            e.scheme = _byte(60);
            e.threshold = _byte(61);
            e.keys = _word(62);
            if (e.scheme == 0 || e.threshold < 2 || e.keys == 0) _BadConfig();
            if (_reserved(v) || !GlauxState.admissible(v, e.codeHash)) _BadState();
            structHash = keccak256(
                abi.encode(V2_ENROLL_PQ_EXT_TYPEHASH, root, e.epoch, v, e.codeHash, e.scheme, e.threshold, e.keys)
            );
        } else {
            if (old.bound == 0) _BadState();
            structHash = keccak256(abi.encode(V2_REVOKE_PQ_EXT_TYPEHASH, root, e.epoch));
        }
    }

    /// @dev Two distinct, nonzero members of the opening of `root` imply at least two occupied slots. The opening and
    /// the two proofs end at `end`, which the caller has already bound to the length of the operation.
    function _authorize(uint256 end, bytes32 root, bytes32 digest) private view {
        unchecked {
            uint256 p = end - G.PQ_OPENING_LEN - G.PQ_PAIR_LEN;
            bytes32[4] memory ids = _ids(p + 4);
            uint32 epoch = uint32(bytes4(_word(p)));
            if (epoch == 0) _BadEncoding();
            GlauxCommit.requirePqRoot(GlauxCommit.pqRoot(epoch, ids), root);
            p += 132;
            uint256 q = p + G.PQ_SIG_LEN;
            uint8 i = _byte(p);
            uint8 j = _byte(q);
            if (j > 3) _BadEncoding();
            if (i >= j || ids[i] == 0 || ids[j] == 0 || ids[i] == ids[j]) _BadAuth();
            _slh(p + 1, ids[i], digest);
            _slh(q + 1, ids[j], digest);
        }
    }

    function _slh(uint256 p, bytes32 id, bytes32 digest) private view {
        address verifier = SLH_VERIFIER;
        bytes4 selector = GlauxSlhVerifier.verifyPure.selector;
        bool bound;
        bool ok;
        uint256 verdict;
        // verifyPure(pk, "", digest, signature). The pair length was checked before either proof.
        // Four dynamic heads, then 64, 32, 64 and 7904 bytes of tails respectively.
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, selector)
            mstore(add(buf, 4), 128)
            mstore(add(buf, 36), 192)
            mstore(add(buf, 68), 224)
            mstore(add(buf, 100), 288)
            mstore(add(buf, 132), 32)
            mstore(add(buf, 164), calldataload(p))
            bound := eq(id, keccak256(add(buf, 164), 32))
            if bound {
                mstore(add(buf, 196), 0)
                mstore(add(buf, 228), 32)
                mstore(add(buf, 260), digest)
                mstore(add(buf, 292), 7856)
                mstore(add(buf, 8164), 0) // Final 16 bytes of ABI padding.
                calldatacopy(add(buf, 324), add(p, 32), 7856)
                ok := staticcall(gas(), verifier, buf, 8196, 0, 32)
                ok := and(ok, eq(returndatasize(), 32))
                verdict := mload(0)
            }
        }
        if (!bound) _BadAuth();
        if (!ok || verdict > 1) _BadState();
        if (verdict == 0) _BadAuth();
    }

    /// @dev Bound return copying even for an enrolled verifier with an unexpected implementation.
    function _static(address target, bytes memory request) private view returns (bool ok, bytes32 result) {
        assembly ("memory-safe") {
            ok := staticcall(gas(), target, add(request, 32), mload(request), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            result := mload(0)
        }
    }

    function _proof(Extension memory e, bytes4 selector, bytes32 digest, bytes calldata proof)
        private
        view
        returns (bool ok, bytes32 verdict)
    {
        if (!GlauxState.admissible(e.verifier, e.codeHash)) return (false, 0);
        return _static(e.verifier, abi.encodeWithSelector(selector, e.scheme, digest, e.keys, e.threshold, proof));
    }

    function _extendedMessage(bytes32 hash, bytes calldata signature) private view returns (bool) {
        Extension memory e = _extension();
        if (e.bound == 0 || signature.length < 6 || signature[0] != 0x01) return false;
        uint40 expiry = uint40(bytes5(_word(_offset(signature) + 1)));
        if (expiry == 0 || block.timestamp > expiry) return false;
        bytes32 d = GlauxDigest.wrap(
            keccak256(abi.encode(V2_PQ_MSG_TYPEHASH, e.bound, e.epoch, e.scheme, e.keys, block.chainid, hash, expiry))
        );
        bytes4 selector = IPqCoreVerifier.verifyCoreMessage.selector;
        (bool ok, bytes32 verdict) = _proof(e, selector, d, signature[6:]);
        return ok && verdict == bytes32(selector);
    }

    function _extendedSpend(uint256 st) private {
        unchecked {
            Extension memory e = _extension();
            if (e.bound == 0) _BadState();
            uint40 expiry = uint40(bytes5(_word(4)));
            GlauxCodec.checkValidUntil(expiry);
            uint256 callsAt = 12 + uint256(uint24(bytes3(_word(9))));
            bytes32 callsHash = _callsHash(callsAt);
            uint256 next = GlauxState.bumpNonce(st);
            bytes32 d = GlauxDigest.wrap(
                keccak256(
                    abi.encode(
                        V2_PQ_SPEND_TYPEHASH,
                        e.bound,
                        e.epoch,
                        e.scheme,
                        e.keys,
                        block.chainid,
                        uint64(GlauxState.nonceOf(st)),
                        expiry,
                        callsHash
                    )
                )
            );
            bytes4 selector = IPqCoreVerifier.verifyCoreSpend.selector;
            (bool ok, bytes32 verdict) = _proof(e, selector, d, msg.data[12:callsAt]);
            if (!ok || (verdict != 0 && verdict != bytes32(selector))) _BadState();
            if (verdict == 0) _BadAuth();
            _executeSpend(next, callsAt, d);
        }
    }

    function _BadState() private pure {
        assembly ("memory-safe") {
            mstore(0, 0x8523b62a)
            revert(28, 4)
        }
    }

    function _BadAuth() private pure {
        assembly ("memory-safe") {
            mstore(0, 0xd386ef3e)
            revert(28, 4)
        }
    }

    function _BadEncoding() private pure {
        assembly ("memory-safe") {
            mstore(0, 0xb04d6d52)
            revert(28, 4)
        }
    }

    function _BadConfig() private pure {
        assembly ("memory-safe") {
            mstore(0, 0x07cc321c)
            revert(28, 4)
        }
    }
}
