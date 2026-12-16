// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";

import {GlauxCodec} from "../lib/GlauxCodec.sol";
import {GlauxCommit} from "../lib/GlauxCommit.sol";
import {ISlhVerifier} from "./GlauxKeystoreAnchor.sol";

interface IRelayableVouches {
    struct Vouch {
        bytes32 hash;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    function vouch(Vouch[] calldata vouches, uint256 deadline, bytes calldata authorization) external;
    function isVouched(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (bool);
    function vouchAuthorizationHash(Vouch[] calldata vouches, uint256 deadline) external view returns (bytes32);
}

/// @notice Authorize exact ecRecover inputs for a signed PQ call or a relayed transaction.
/// @dev The target and its descendants may use the vouch repeatedly until the target returns.
/// Recovery itself (including the recovered address) remains the precompile's responsibility.
contract Glaux8151VouchModule is IRelayableVouches {
    address private immutable SELF;
    address public immutable SLH_VERIFIER;
    bytes32 public immutable SLH_VERIFIER_HASH;

    error VouchAuthorizationExpired(uint256 deadline);
    error InvalidVouchAuthorization();
    error InvalidVouchV(uint8 v);

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant NAME_HASH = keccak256("RelayableVouches");
    bytes32 public constant VERSION_HASH = keccak256("1");
    bytes32 public constant VOUCH_TYPEHASH = keccak256("Vouch(bytes32 hash,uint8 v,bytes32 r,bytes32 s)");
    bytes32 public constant VOUCH_AUTHORIZATION_TYPEHASH = keccak256(
        "VouchAuthorization(Vouch[] vouches,uint256 deadline)Vouch(bytes32 hash,uint8 v,bytes32 r,bytes32 s)"
    );
    bytes32 public constant VOUCH_PREFIX = keccak256("EIP-8151 vouch");

    constructor(address verifier, bytes32 verifierHash) {
        if (!GlauxState.admissible(verifier, verifierHash)) revert G.BadConfig();
        SELF = address(this);
        SLH_VERIFIER = verifier;
        SLH_VERIFIER_HASH = verifierHash;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IRelayableVouches).interfaceId || interfaceId == 0x01ffc9a7;
    }

    function vouchAuthorizationHash(Vouch[] calldata vouches, uint256 deadline) public view returns (bytes32) {
        bytes32[] memory entries = new bytes32[](vouches.length);
        for (uint256 i; i < entries.length; ++i) {
            entries[i] = keccak256(abi.encode(VOUCH_TYPEHASH, vouches[i]));
        }
        bytes32 body =
            keccak256(abi.encode(VOUCH_AUTHORIZATION_TYPEHASH, keccak256(abi.encodePacked(entries)), deadline));
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, body));
    }

    function _slot(bytes32 hash, uint8 v, bytes32 r, bytes32 s) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(VOUCH_PREFIX, hash, uint256(v), r, s));
    }

    function isVouched(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (bool active) {
        bytes32 slot = _slot(hash, v, r, s);
        assembly ("memory-safe") { active := iszero(iszero(tload(slot))) }
    }

    /// @notice Any relayer (including the account) must present an opening and two reserve signatures.
    /// The authorization can be replayed until the deadline while the same reserve is live.
    function vouch(Vouch[] calldata vouches, uint256 deadline, bytes calldata authorization) external {
        if (address(this) == SELF) revert G.BadAuth();
        uint256 required = G.ANCHORED | G.MODE_PQ;
        if (GlauxState.loadState() & (required | G.LOCK | G.UPGRADED) != required) revert G.BadState();
        if (block.timestamp > deadline) revert VouchAuthorizationExpired(deadline);
        _authorize(vouchAuthorizationHash(vouches, deadline), authorization);
        for (uint256 i; i < vouches.length; ++i) {
            Vouch calldata x = vouches[i];
            if (x.v != 27 && x.v != 28) revert InvalidVouchV(x.v);
            bytes32 slot = _slot(x.hash, x.v, x.r, x.s);
            assembly ("memory-safe") { tstore(slot, 1) }
        }
    }

    function _authorize(bytes32 digest, bytes calldata authorization) private view {
        if (!GlauxState.admissible(SLH_VERIFIER, SLH_VERIFIER_HASH)) revert G.BadState();
        uint256 start;
        assembly ("memory-safe") { start := authorization.offset }
        uint256 limit = start + authorization.length;
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(start, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end, limit);
        if (pair.end != limit) revert G.BadEncoding();
        if (opening.pqRoot != GlauxState.loadPqRoot()) revert InvalidVouchAuthorization();
        bytes32 a = opening.keyIds[pair.a.index];
        bytes32 b = opening.keyIds[pair.b.index];
        if (pair.a.index >= pair.b.index || a == 0 || b == 0 || a == b) revert InvalidVouchAuthorization();
        if (GlauxCommit.keyId(pair.a.pk) != a || GlauxCommit.keyId(pair.b.pk) != b) revert InvalidVouchAuthorization();
        _verify(pair.a, digest, limit);
        _verify(pair.b, digest, limit);
    }

    function _verify(GlauxCodec.PqSig memory proof, bytes32 digest, uint256 limit) private view {
        bytes memory input = abi.encodeCall(
            ISlhVerifier.verifyPure,
            (abi.encodePacked(proof.pk), "", abi.encodePacked(digest), GlauxCodec.bytesAt(proof.sig, limit))
        );
        (bool ok, bytes memory result) = SLH_VERIFIER.staticcall(input);
        if (!ok || result.length != 32 || uint256(bytes32(result)) > 1) revert G.BadState();
        if (bytes32(result) == 0) revert InvalidVouchAuthorization();
    }

    /// @notice Add one vouch only for the dynamic extent of this signed PQ call.
    function vouchAndCall(
        bytes32 hash,
        uint8 v,
        bytes32 r,
        bytes32 s,
        address target,
        uint256 value,
        bytes calldata data
    ) external payable returns (bytes memory ret) {
        if (msg.sender != address(this)) revert G.BadAuth();
        uint256 required = G.ANCHORED | G.MODE_PQ | G.LOCK;
        if (GlauxState.loadState() & (required | G.UPGRADED) != required) revert G.BadState();
        if (target == address(this) || target == address(0)) revert G.BadConfig();
        if (v != 27 && v != 28) revert G.BadEncoding();

        // v occupies a full word. High-s twins have distinct slots.
        bytes32 slot = _slot(hash, v, r, s);
        // Preserve a transaction-scoped grant for the same tuple.
        uint256 previous;
        assembly ("memory-safe") {
            previous := tload(slot)
            tstore(slot, 1)
        }
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        assembly ("memory-safe") {
            tstore(slot, previous)
        }
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
