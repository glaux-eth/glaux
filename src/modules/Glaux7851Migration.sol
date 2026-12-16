// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxAccount} from "../GlauxAccount.sol";
import {GlauxChecks} from "../GlauxChecks.sol";
import {CHECKS_HASH} from "../GlauxCold.sol";
import {GlauxChecksBridge} from "../lib/GlauxChecksBridge.sol";
import {GlauxCodec} from "../lib/GlauxCodec.sol";
import {GlauxCommit} from "../lib/GlauxCommit.sol";
import {Configured, Migrated} from "../lib/GlauxConstants.sol";
import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";
import {Glaux8151VouchModule} from "./Glaux8151VouchModule.sol";

library Glaux7851ShellCode {
    bytes32 internal constant MAGIC = keccak256("glaux.eip7851.migrate.ok.v1");

    function cloneHash(address account) internal pure returns (bytes32 result) {
        bytes memory init = GlauxCommit.cloneInitCode(account);
        assembly ("memory-safe") {
            result := keccak256(add(init, 42), sub(mload(init), 10))
        }
    }

    /// @dev The prefix ends with PUSH20 anchor. Only the holder appends SETSELFDELEGATE.
    function prefix(address logic, address anchor) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3615603557", // empty calldata -> stop
            hex"333018606457", // caller XOR address -> fail
            hex"365f5f3760205f365f73",
            logic,
            hex"5af4", // copy input, delegate, copy up to 32 bytes
            hex"6037573d5f5f3e3d5ffd", // success -> check, otherwise bubble
            hex"5b00", // 0x35 stop
            hex"5b3d6020145f517f",
            MAGIC,
            hex"1416606857", // 0x37 exact length AND magic -> ok
            hex"5b5f5ffd", // 0x64 fail
            hex"5b73",
            anchor // 0x68 ok
        );
    }

    function runtime(address logic, address anchor) internal pure returns (bytes memory) {
        return bytes.concat(prefix(logic, anchor), hex"a7");
    }
}

/// @notice EIP-7702 bootstrap target. The last instruction halts exceptionally before EIP-7851.
contract Glaux7851Shell {
    constructor(address logic, address anchor) {
        bytes memory code = Glaux7851ShellCode.runtime(logic, anchor);
        assembly ("memory-safe") {
            return(add(code, 32), mload(code))
        }
    }
}

/// @notice One-way migration at the EOA address. Deploy with the reviewed account implementation
/// and the predicted CREATE address of its shell. The permanent delegate is an ordinary Glaux clone.
contract Glaux7851Migration is GlauxChecksBridge {
    address private immutable SELF;
    address public immutable ACCOUNT;
    address public immutable ANCHOR;
    address public immutable VOUCH_MODULE;
    address public immutable EXPECTED_SHELL;
    bytes32 public immutable ACCOUNT_HASH;
    bytes32 public immutable CLONE_CODE_HASH;
    bytes32 public immutable VOUCH_MODULE_HASH;
    bytes32 private immutable SHELL_HASH;
    uint256 private constant INITIAL = G.ANCHORED | G.MODE_PQ;
    uint256 private constant CALLS_AT = 4 + 5 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;

    constructor(address account, address checks, address anchor, address vouch, address shell)
        GlauxChecksBridge(checks)
    {
        SELF = address(this);
        ACCOUNT = account;
        ACCOUNT_HASH = account.codehash;
        ANCHOR = anchor;
        CLONE_CODE_HASH = Glaux7851ShellCode.cloneHash(account);
        VOUCH_MODULE = vouch;
        VOUCH_MODULE_HASH = vouch.codehash;
        if (!GlauxState.admissible(vouch, VOUCH_MODULE_HASH)) revert G.BadConfig();
        // Frozen GlauxChecks has no verifier getter. CHECKS_HASH binds its private immutable
        // to the pre-canonical V address in checks_hash_config.json.
        Glaux8151VouchModule module = Glaux8151VouchModule(vouch);
        if (
            module.SLH_VERIFIER() != 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9
                || module.SLH_VERIFIER_HASH() != G.SLH_VERIFIER_HASH
        ) revert G.BadConfig();
        EXPECTED_SHELL = shell;
        SHELL_HASH = keccak256(Glaux7851ShellCode.runtime(address(this), anchor));
        if (account.code.length == 0 || shell == address(0)) revert G.BadConfig();
        _checkPins();
    }

    function _checkPins() private view {
        if (ACCOUNT.codehash != ACCOUNT_HASH || CHECKS.codehash != CHECKS_HASH) revert G.BadState();
        if (ANCHOR.codehash != CLONE_CODE_HASH || VOUCH_MODULE.codehash != VOUCH_MODULE_HASH) revert G.BadState();
    }

    function _expectedShellHash() internal view virtual returns (bytes32) {
        return SHELL_HASH;
    }

    /// @param payload Version 1 (one byte), big-endian uint16 birth length, PQ birth, compact empty pqSpend.
    function migrate(bytes calldata payload) external returns (bytes32) {
        if (address(this) == SELF || msg.sender != address(this)) revert G.BadAuth();
        if (address(this).codehash != keccak256(abi.encodePacked(hex"ef0100", EXPECTED_SHELL))) revert G.BadState();
        if (EXPECTED_SHELL.codehash != _expectedShellHash()) revert G.BadState();
        _checkPins();
        if (payload.length < 3 || payload[0] != 0x01) revert G.BadEncoding();
        uint256 end = 3 + uint256(uint16(bytes2(payload[1:3])));
        if (end <= 3 || end > payload.length || payload[3] != 0) revert G.BadEncoding();
        _configure(payload[3:end]);
        bytes calldata canary = payload[end:];
        if (canary.length != CALLS_AT + 1 || bytes4(canary) != G.SEL_PQ_SPEND || canary[CALLS_AT] != 0) {
            revert G.BadEncoding();
        }
        _dispatch(canary, "");
        _dispatch(abi.encodeCall(GlauxAccount.state, ()), abi.encode(INITIAL | 1));
        return Glaux7851ShellCode.MAGIC;
    }

    function _configure(bytes calldata birth) private {
        uint256 start;
        assembly ("memory-safe") {
            start := birth.offset
        }
        GlauxCodec.BirthSegment memory b = GlauxCodec.pqBirthSegment(start, start + birth.length);
        if (b.end != start + birth.length) revert G.BadEncoding();
        GlauxCodec.HashOpening memory h = b.opening;
        if (h.salt != 0 || h.pqEpoch != 1 || b.pqProofs.items.length < 2) revert G.BadConfig();
        for (uint256 i; i < 4; ++i) {
            if (h.keyIds[i] == 0) continue;
            for (uint256 j = i + 1; j < 4; ++j) {
                if (h.keyIds[i] == h.keyIds[j]) revert G.BadConfig();
            }
        }
        GlauxCodec.ModulePolicy memory m = b.policy;
        if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadConfig();
        uint32 epoch;
        if (m.module != address(0)) {
            if (m.module != VOUCH_MODULE || m.codeHash != VOUCH_MODULE_HASH || m.initPolicyHash != 0) {
                revert G.BadConfig();
            }
            epoch = 1;
        }
        uint256 data = _callChecks(GlauxChecks.checkBirthProofs.selector, 0, 0, 0, birth, 32);
        uint256 verdict;
        assembly ("memory-safe") {
            verdict := mload(data)
        }
        if (verdict != 1) revert G.BadState();

        GlauxState.storeState(INITIAL);
        GlauxState.storePqRoot(h.pqRoot);
        GlauxState.storeModulePolicy(m.module, epoch, m.codeHash, m.initPolicyHash);
        uint256 scheme = G.PQ_SCHEME_SLOT;
        uint256 schemeHash = G.PQ_SCHEME_HASH_SLOT;
        uint256 published = G.PUBLISHED_SLOT;
        assembly ("memory-safe") {
            sstore(scheme, 0)
            sstore(schemeHash, 0)
            sstore(published, 0)
        }
        emit Configured(0, h.slotHashes, h.pqEpoch, h.keyIds, h.salt);
        emit Migrated(m.module, m.codeHash, m.initPolicyHash);
        _dispatch(abi.encodeCall(GlauxAccount.state, ()), abi.encode(INITIAL));
        _dispatch(abi.encodeCall(GlauxAccount.isPqMode, ()), abi.encode(true));
        _dispatch(abi.encodeCall(GlauxAccount.pqRoot, ()), abi.encode(h.pqRoot));
        _dispatch(abi.encodeCall(GlauxAccount.module, ()), abi.encode(m.module, epoch, m.codeHash));
    }

    function _dispatch(bytes memory input, bytes memory expected) private {
        (bool ok, bytes memory result) = ANCHOR.delegatecall(input);
        if (!ok || keccak256(result) != keccak256(expected)) revert G.BadState();
    }
}
