// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IModule} from "../interfaces/IERC7579Account.sol";
import {IGlauxNamespaceAware} from "../interfaces/IGlauxNamespaceAware.sol";
import {GlauxCommit} from "../lib/GlauxCommit.sol";

// Post-quantum account facts for Glaux accounts. Nothing here changes an account: every contract of this file is
// stateless and reads an account only through two of its public getters, isPqMode() and pqRoot().

/// @title IPostQuantumAccount
/// @notice The six facts an account states about its post-quantum posture.
/// @dev The interface and its ERC-165 identifier follow the credited proposal.
/// @custom:credit ERCs PR 2327 (Post-Quantum Account Facts).
/// @custom:interop The account-facts reader in stealth-receive is by Sirius (@siriusthemaster).
interface IPostQuantumAccount {
    /// @notice Emitted when an account rotates to a new post-quantum key under the proposal.
    event PQKeyRotated(uint256 indexed keyIndex, bytes32 nextCommitment);

    /// @notice Name of the post-quantum signature scheme, empty when the account holds no post-quantum key.
    function pqScheme() external view returns (string memory);

    /// @notice Commitment to the post-quantum key material, zero when there is none.
    function pqKeyCommitment() external view returns (bytes32);

    /// @notice Leaf counter of a stateful scheme. A stateless scheme states zero.
    function pqKeyIndex() external view returns (uint256);

    /// @notice Addresses that can authorize without a post-quantum signature, alone or with other signers.
    function classicalAuthorities() external view returns (address[] memory);

    /// @notice Addresses whose classical key must sign together with the post-quantum key.
    function classicalCosigners() external view returns (address[] memory);

    /// @notice Addresses that can change the rules of the account. The account itself may be listed.
    function upgradeAuthorities() external view returns (address[] memory);
}

// ERC-165 id of IPostQuantumAccount: the XOR of its six selectors.
bytes4 constant PQ_ACCOUNT_INTERFACE_ID = type(IPostQuantumAccount).interfaceId;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @dev The two Glaux account getters this file reads.
interface IGlauxAccountPqViews {
    function isPqMode() external view returns (bool);
    function pqRoot() external view returns (bytes32);
}

/// @dev The target is outside the configured Glaux deployment or its two getters do not return consistent facts.
error UnsupportedAccount();

/// @dev The call carries too little gas to read the account. Refused, so that a starved read is never reported as
/// an account that states nothing.
error ProbeGasTooLow();

/// @notice Shared read path: the state of a Glaux account from its getters, and the facts that follow from it.
/// @dev Truthful mapping, from `pqMode = isPqMode()` and `root = pqRoot()` only:
///
/// | state                               | scheme            | commitment | classicalAuthorities | upgradeAuthorities |
/// | ----------------------------------- | ----------------- | ---------- | -------------------- | ------------------ |
/// | pqMode (PQ-only birth, or migrated) | SLH-DSA-SHA2-128s | root       | []                   | [account]          |
/// | not pqMode, root != 0 (reserve)     | SLH-DSA-SHA2-128s | root       | [account]            | [account]          |
/// | not pqMode, root == 0               | ""                | 0          | [account]            | []                 |
///
/// `pqKeyIndex` is always zero (SLH-DSA is stateless, FIPS 205) and `classicalCosigners` is always empty. A reserve
/// that is enrolled but dormant leaves the curve keys of the account able to spend, so the account stays `classical`
/// until its migration executes. An account that was never initialized reads as the third row.
///
/// Scope. The facts describe the pinned Glaux core's dispatcher. The account address represents the core quorum,
/// whose individual classical keys are committed in storage. Read `module()` and `state()` to identify routed code
/// that authorizes under its own rules. Glaux emits its own configuration events when the root changes.
abstract contract GlauxPqAccountFactsReader {
    /// @dev FIPS 205 parameter set behind every Glaux post-quantum root.
    string internal constant PQ_SCHEME = "SLH-DSA-SHA2-128s";

    /// @dev Gas given to each getter read. A Glaux getter costs a few thousand gas; the bound keeps a hostile
    /// address from spending the gas of the caller.
    uint256 private constant PROBE_GAS = 100_000;

    /// @dev Least gas before a read for EIP-150 to forward PROBE_GAS in full: a cold account access, then
    /// ceil(PROBE_GAS * 64 / 63), with margin.
    uint256 private constant PROBE_GAS_FLOOR = 110_000;

    uint256 private constant EIP7702_PREFIX = 0xef0100;

    address public immutable GLAUX_IMPLEMENTATION;
    bytes32 private immutable IMPLEMENTATION_CODE_HASH;
    bytes32 private immutable CLONE_CODE_HASH;

    /// @param implementation The deployed, reviewed Glaux core for this reader.
    constructor(address implementation) {
        if (implementation.code.length == 0) revert UnsupportedAccount();
        GLAUX_IMPLEMENTATION = implementation;
        IMPLEMENTATION_CODE_HASH = implementation.codehash;
        bytes memory initcode = GlauxCommit.cloneInitCode(implementation);
        bytes32 runtimeHash;
        assembly ("memory-safe") {
            // The clone creation prefix is ten bytes. Hash only the deployed code.
            runtimeHash := keccak256(add(initcode, 42), sub(mload(initcode), 10))
        }
        CLONE_CODE_HASH = runtimeHash;
    }

    /// @dev Read one getter that returns exactly one 32-byte word.
    function _probe(address target, bytes4 selector) private view returns (bool ok, uint256 word) {
        if (gasleft() < PROBE_GAS_FLOOR) revert ProbeGasTooLow();
        uint256 limit = PROBE_GAS;
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(limit, target, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            word := mul(ok, mload(0))
        }
    }

    /// @notice Read `account`.
    /// @return delegated The code is an EIP-7702 delegation designator (0xef0100 || 20 bytes).
    /// @return glaux The account is a clone of the pinned implementation and both getters answered.
    /// @return pqMode Whether post-quantum spending mode is active.
    /// @return root The post-quantum root, never zero when `pqMode` is set.
    function _readAccount(address account)
        internal
        view
        returns (bool delegated, bool glaux, bool pqMode, bytes32 root)
    {
        if (account.code.length == 23) {
            uint256 prefix;
            assembly ("memory-safe") {
                extcodecopy(account, 0, 0, 3)
                prefix := shr(232, mload(0))
            }
            if (prefix == EIP7702_PREFIX) return (true, false, false, bytes32(0));
        }
        if (account.codehash != CLONE_CODE_HASH || GLAUX_IMPLEMENTATION.codehash != IMPLEMENTATION_CODE_HASH) {
            return (false, false, false, bytes32(0));
        }

        (bool ok, uint256 mode) = _probe(account, IGlauxAccountPqViews.isPqMode.selector);
        if (!ok || mode > 1) return (false, false, false, bytes32(0));
        uint256 word;
        (ok, word) = _probe(account, IGlauxAccountPqViews.pqRoot.selector);
        // No Glaux account is in post-quantum mode without a root.
        if (!ok || (mode == 1 && word == 0)) return (false, false, false, bytes32(0));
        return (false, true, mode == 1, bytes32(word));
    }

    /// @dev The scheme behind a root: none for the zero root.
    function _schemeOf(bytes32 root) internal pure returns (string memory scheme) {
        if (root != bytes32(0)) scheme = PQ_SCHEME;
    }

    /// @dev `[account]` when `present`, the empty list otherwise.
    function _only(address account, bool present) internal pure returns (address[] memory list) {
        if (!present) return new address[](0);
        list = new address[](1);
        list[0] = account;
    }
}

/// @title GlauxPqAccountFactsLens
/// @notice Stateless reader of the post-quantum facts and labels of clones of one Glaux deployment.
/// @custom:credit Facts and label ordering adapted from ERCs PR 2327 (Post-Quantum Account Facts).
/// @custom:interop The account-facts reader in stealth-receive is by Sirius (@siriusthemaster).
contract GlauxPqAccountFactsLens is GlauxPqAccountFactsReader {
    constructor(address implementation) GlauxPqAccountFactsReader(implementation) {}

    struct PqAccountFacts {
        string pqScheme;
        bytes32 pqKeyCommitment;
        uint256 pqKeyIndex;
        address[] classicalAuthorities;
        address[] classicalCosigners;
        address[] upgradeAuthorities;
    }

    /// @dev The tracker labels of ERCs PR 2327, in this order: `not-stated`, `classical`, `upgradeable-by-others`,
    /// `hybrid`, `post-quantum-only`.
    enum PqAccountLabel {
        NotStated,
        Classical,
        UpgradeableByOthers,
        Hybrid,
        PostQuantumOnly
    }

    /// @notice The six facts of `account`.
    /// @dev Reverts with UnsupportedAccount() for an address without code, an EIP-7702 delegated address and a
    /// contract that is not a Glaux account.
    function factsOf(address account) external view returns (PqAccountFacts memory) {
        (, bool glaux, bool pqMode, bytes32 root) = _readAccount(account);
        if (!glaux) revert UnsupportedAccount();
        return _facts(account, pqMode, root);
    }

    /// @notice The Glaux core label for `account`.
    /// @dev EIP-7702 delegated addresses are `classical`. Addresses without supported facts, including those
    /// without code, are `not-stated`. For supported clones, `labelFacts` applies the proposal's authority ordering.
    function labelOf(address account) external view returns (PqAccountLabel) {
        (bool delegated, bool glaux, bool pqMode, bytes32 root) = _readAccount(account);
        if (delegated) return PqAccountLabel.Classical;
        if (!glaux) return PqAccountLabel.NotStated;
        return labelFacts(account, _facts(account, pqMode, root));
    }

    /// @notice Steps 3 to 6 of the labelling rule, on the facts that `account` states.
    /// @dev Step 3: any classical authority is `classical`. Step 4: any upgrade
    /// authority other than `account` is `upgradeable-by-others`; the account listing itself is allowed. Step 5: any
    /// classical cosigner is `hybrid`. Step 6: otherwise `post-quantum-only`.
    function labelFacts(address account, PqAccountFacts memory facts) public pure returns (PqAccountLabel) {
        if (facts.classicalAuthorities.length > 0) return PqAccountLabel.Classical;
        for (uint256 i; i < facts.upgradeAuthorities.length; ++i) {
            if (facts.upgradeAuthorities[i] != account) return PqAccountLabel.UpgradeableByOthers;
        }
        if (facts.classicalCosigners.length > 0) return PqAccountLabel.Hybrid;
        return PqAccountLabel.PostQuantumOnly;
    }

    function _facts(address account, bool pqMode, bytes32 root) private pure returns (PqAccountFacts memory facts) {
        facts.pqScheme = _schemeOf(root);
        facts.pqKeyCommitment = root;
        facts.pqKeyIndex = 0;
        facts.classicalAuthorities = _only(account, !pqMode);
        facts.classicalCosigners = new address[](0);
        facts.upgradeAuthorities = _only(account, root != bytes32(0));
    }
}

/// @title GlauxPqAccountFactsAccountMixin
/// @notice IPostQuantumAccount and ERC-165 over the live state of one Glaux account.
/// @dev The account is `_pqAccount()`, by default the address the code runs at: code that an account reaches by
/// DELEGATECALL (a module, or an upgraded core) inherits this contract and answers the six functions at the address
/// of the account, so `upgradeAuthorities()` lists the very address that was asked. All six functions revert with
/// UnsupportedAccount() when the account cannot be read.
///
/// ERC-165. `supportsInterface` is true for ERC-165 and for PQ_ACCOUNT_INTERFACE_ID. The frozen core answers
/// `supportsInterface` itself, before any routing, so this answer is visible only on a contract deployed on its own
/// (the shim below), never at the address of an account.
abstract contract GlauxPqAccountFactsAccountMixin is GlauxPqAccountFactsReader, IPostQuantumAccount, IERC165 {
    function pqScheme() external view returns (string memory) {
        (, bytes32 root) = _stated();
        return _schemeOf(root);
    }

    function pqKeyCommitment() external view returns (bytes32 root) {
        (, root) = _stated();
    }

    function pqKeyIndex() external view returns (uint256) {
        _stated();
        return 0;
    }

    function classicalAuthorities() external view returns (address[] memory) {
        (bool pqMode,) = _stated();
        return _only(_pqAccount(), !pqMode);
    }

    function classicalCosigners() external view returns (address[] memory) {
        _stated();
        return new address[](0);
    }

    function upgradeAuthorities() external view returns (address[] memory) {
        (, bytes32 root) = _stated();
        return _only(_pqAccount(), root != bytes32(0));
    }

    function supportsInterface(bytes4 interfaceId) external pure virtual returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == PQ_ACCOUNT_INTERFACE_ID;
    }

    /// @dev The account whose facts are stated.
    function _pqAccount() internal view virtual returns (address) {
        return address(this);
    }

    function _stated() private view returns (bool pqMode, bytes32 root) {
        bool glaux;
        (, glaux, pqMode, root) = _readAccount(_pqAccount());
        if (!glaux) revert UnsupportedAccount();
    }
}

/// @title GlauxPqAccountFactsShim
/// @notice Read-only IPostQuantumAccount surface pinned to one Glaux account, with ERC-165.
/// @dev The facts are those of ACCOUNT, not of the shim: `upgradeAuthorities()` lists ACCOUNT. A reader that labels
/// through a shim checks the code of the shim, reads ACCOUNT, and applies step 4 of the labelling rule to ACCOUNT;
/// applied to the address of the shim, step 4 gives `upgradeable-by-others`. Anyone may deploy a shim for any
/// address, deployed or not: the shim answers from the first block in which ACCOUNT is a readable Glaux account.
contract GlauxPqAccountFactsShim is GlauxPqAccountFactsAccountMixin {
    address public immutable ACCOUNT;

    constructor(address account, address implementation) GlauxPqAccountFactsReader(implementation) {
        ACCOUNT = account;
    }

    function _pqAccount() internal view override returns (address) {
        return ACCOUNT;
    }
}

/// @title GlauxPqAccountFactsAdapter
/// @notice ERC-7579 fallback handler (module type 3) that states the facts of the account calling it.
/// @dev An account routes each of the six selectors to this handler by CALL or STATICCALL, so the account is the
/// caller. Called by anything else, the handler reads the caller and reverts with UnsupportedAccount() unless that
/// caller is a Glaux account. It keeps no state, for any account or namespace, and may be installed again under a
/// new namespace. An ERC-7579 account that binds one handler address to one selector needs one deployment of this
/// contract per selector.
contract GlauxPqAccountFactsAdapter is GlauxPqAccountFactsAccountMixin, IModule, IGlauxNamespaceAware {
    constructor(address implementation) GlauxPqAccountFactsReader(implementation) {}

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 3;
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function onInstall(bytes calldata) external payable {}

    function onUninstall(bytes calldata) external payable {}

    function _pqAccount() internal view override returns (address) {
        return msg.sender;
    }
}
