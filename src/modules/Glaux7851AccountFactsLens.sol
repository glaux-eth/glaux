// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxAccount} from "../GlauxAccount.sol";
import {Glaux7851ShellCode} from "./Glaux7851Migration.sol";
import {
    GlauxPqAccountFactsLens as Base,
    IGlauxAccountPqViews as Views,
    ProbeGasTooLow,
    UnsupportedAccount
} from "./GlauxPqAccountFactsLens.sol";

/// @notice Extend the frozen lens's labelOf and factsOf to ECDSA-disabled delegation indicators.
contract Glaux7851AccountFactsLens {
    Base public immutable BASE_LENS;
    bytes32 public immutable CLONE_CODE_HASH;
    address private immutable IMPLEMENTATION;
    bytes32 private immutable IMPLEMENTATION_HASH;

    bytes32 public immutable VOUCH_MODULE_HASH;

    constructor(Base base, bytes32 vouchModuleHash) {
        if (vouchModuleHash == 0) revert G.BadConfig();
        VOUCH_MODULE_HASH = vouchModuleHash;
        BASE_LENS = base;
        IMPLEMENTATION = base.GLAUX_IMPLEMENTATION();
        IMPLEMENTATION_HASH = IMPLEMENTATION.codehash;
        CLONE_CODE_HASH = Glaux7851ShellCode.cloneHash(IMPLEMENTATION);
    }

    function _indicator(address account) internal view virtual returns (bytes memory) {
        if (account.code.length != 23) return "";
        return account.code;
    }

    function isEcdsaDisabled(address account) external view returns (bool) {
        return bytes3(_indicator(account)) == 0xef0101;
    }

    function labelOf(address account) external view returns (Base.PqAccountLabel label) {
        (label,) = getPqAccountFacts(account);
    }

    function factsOf(address account) external view returns (Base.PqAccountFacts memory facts) {
        Base.PqAccountLabel label;
        (label, facts) = getPqAccountFacts(account);
        if (
            label == Base.PqAccountLabel.NotStated
                || (label == Base.PqAccountLabel.Classical && facts.classicalAuthorities.length == 0)
        ) {
            revert UnsupportedAccount();
        }
    }

    /// @dev The base lens has separate label and facts calls. Unrecognized accounts and 7702
    /// designators carry a label only. Probe the authority, never the clone's own storage.
    function getPqAccountFacts(address account)
        public
        view
        returns (Base.PqAccountLabel label, Base.PqAccountFacts memory facts)
    {
        bytes memory code = _indicator(account);
        if (bytes3(code) != 0xef0101) {
            label = BASE_LENS.labelOf(account);
            if (label != Base.PqAccountLabel.NotStated && bytes3(code) != 0xef0100) facts = BASE_LENS.factsOf(account);
            return (label, facts);
        }
        address delegate = address(uint160(uint184(bytes23(code))));
        if (delegate.codehash != CLONE_CODE_HASH || IMPLEMENTATION.codehash != IMPLEMENTATION_HASH) {
            return (Base.PqAccountLabel.NotStated, facts);
        }
        (bool ok, uint256 st) = _probe(account, GlauxAccount.state.selector);
        if (!ok || (st & (G.ANCHORED | G.UPGRADED)) != G.ANCHORED) return (Base.PqAccountLabel.NotStated, facts);
        if (!_trustedModule(account)) return (Base.PqAccountLabel.NotStated, facts);
        uint256 mode;
        (ok, mode) = _probe(account, Views.isPqMode.selector);
        if (!ok || mode > 1) return (Base.PqAccountLabel.NotStated, facts);
        uint256 root;
        (ok, root) = _probe(account, Views.pqRoot.selector);
        if (!ok || (mode == 1 && root == 0)) return (Base.PqAccountLabel.NotStated, facts);
        if (root != 0) {
            facts.pqScheme = "SLH-DSA-SHA2-128s";
            facts.pqKeyCommitment = bytes32(root);
            facts.upgradeAuthorities = _only(account);
        }
        if (mode == 0) facts.classicalAuthorities = _only(account);
        label = BASE_LENS.labelFacts(account, facts);
    }

    /// @dev The delegation indicator cannot attest to the storage left by a previous shell.
    function _trustedModule(address account) private view returns (bool) {
        bytes4 selector = GlauxAccount.module.selector;
        bool ok;
        uint256 moduleWord;
        uint256 epoch;
        bytes32 hash;
        _requireProbeGas();
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            ok := staticcall(100000, account, ptr, 4, ptr, 96)
            ok := and(ok, eq(returndatasize(), 96))
            moduleWord := mload(ptr)
            epoch := mload(add(ptr, 32))
            hash := mload(add(ptr, 64))
        }
        if (!ok || moduleWord > type(uint160).max || epoch > type(uint32).max) return false;
        address module = address(uint160(moduleWord));
        return module == address(0) || (hash == VOUCH_MODULE_HASH && module.codehash == hash);
    }

    function _only(address account) private pure returns (address[] memory list) {
        list = new address[](1);
        list[0] = account;
    }

    function _requireProbeGas() private view {
        if (gasleft() < 110_000) revert ProbeGasTooLow();
    }

    function _probe(address account, bytes4 selector) private view returns (bool ok, uint256 word) {
        _requireProbeGas();
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(100000, account, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0)
        }
    }
}
