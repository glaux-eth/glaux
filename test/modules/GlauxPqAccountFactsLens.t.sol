// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: GlauxPqAccountFactsLensTest runs no real SLH verification (births with fingerprints, INIT_RESERVE and
// MIGRA run against the declared binding verifier double). GlauxPqAccountFactsPinnedCoreTest runs two real SLH
// verifications per test and none in setUp.

import {Test} from "forge-std/Test.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {EconomicPortsKit} from "../account/EconomicPortsKit.sol";
import {ReserveRef} from "../config/InitReserveFixture.sol";
import {GlauxEncoder, ECert, EPqOpening, EPqSig} from "../lib/GlauxEncoder.sol";
import {CoreTestBase, PinnedVerifierFixture} from "../GlauxV060Core.t.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {
    GlauxPqAccountFactsAccountMixin,
    GlauxPqAccountFactsAdapter,
    GlauxPqAccountFactsLens,
    GlauxPqAccountFactsReader,
    GlauxPqAccountFactsShim,
    IERC165,
    IPostQuantumAccount,
    PQ_ACCOUNT_INTERFACE_ID,
    ProbeGasTooLow,
    UnsupportedAccount
} from "../../src/modules/GlauxPqAccountFactsLens.sol";

// ================================================================================================== doubles

/// @dev Answers the two Glaux getters with fixed words, whatever they are: 0 or 1 as a mode, any other word as a
/// malformed one. It is not a Glaux account; it stands for any contract that states these two words.
contract PqFactsAnswering {
    uint256 private immutable MODE;
    bytes32 private immutable ROOT;

    constructor(uint256 mode, bytes32 root) {
        MODE = mode;
        ROOT = root;
    }

    function isPqMode() external view returns (uint256) {
        return MODE;
    }

    function pqRoot() external view returns (bytes32) {
        return ROOT;
    }
}

/// @dev Module code that carries the mixin: reached by DELEGATECALL from an account, it runs at the address of the
/// account, as the code of an upgraded core does.
contract PqFactsInFrameModule is GlauxPqAccountFactsAccountMixin {
    constructor(address implementation) GlauxPqAccountFactsReader(implementation) {}
}

/// @dev Model of the static fallback route of an ERC-7579 account, as module code of a Glaux account: the handler is
/// reached by STATICCALL from the account with the original caller appended to the calldata.
contract PqFactsStaticFallbackRouter {
    address private immutable HANDLER;

    constructor(address handler) {
        HANDLER = handler;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        (bool ok, bytes memory reply) = HANDLER.staticcall(abi.encodePacked(input, msg.sender));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(reply, 32), mload(reply))
            }
        }
        return reply;
    }
}

// ================================================================================================== shared checks

/// @notice Expected facts, written from the mapping alone: every expectation takes the mode and the root the test
/// states for the account, never a value read back from the contracts under test.
abstract contract PqFactsAsserts is Test {
    string internal constant PQF_SCHEME = "SLH-DSA-SHA2-128s";

    GlauxPqAccountFactsLens internal pqfLens;

    function _pqfDeploy(address implementation) internal {
        pqfLens = new GlauxPqAccountFactsLens(implementation);
    }

    function _pqfShim(address account) internal returns (GlauxPqAccountFactsShim) {
        return new GlauxPqAccountFactsShim(account, pqfLens.GLAUX_IMPLEMENTATION());
    }

    function _pqfScheme(bytes32 root) internal pure returns (string memory scheme) {
        if (root != bytes32(0)) scheme = PQF_SCHEME;
    }

    function _pqfList(address account, bool present) internal pure returns (address[] memory out) {
        out = new address[](present ? 1 : 0);
        if (present) out[0] = account;
    }

    function _pqfSelectors() internal pure returns (bytes4[6] memory s) {
        s[0] = IPostQuantumAccount.pqScheme.selector;
        s[1] = IPostQuantumAccount.pqKeyCommitment.selector;
        s[2] = IPostQuantumAccount.pqKeyIndex.selector;
        s[3] = IPostQuantumAccount.classicalAuthorities.selector;
        s[4] = IPostQuantumAccount.classicalCosigners.selector;
        s[5] = IPostQuantumAccount.upgradeAuthorities.selector;
    }

    function _pqfAssertLabel(address account, GlauxPqAccountFactsLens.PqAccountLabel expected, string memory tag)
        internal
        view
    {
        assertEq(uint256(pqfLens.labelOf(account)), uint256(expected), string.concat(tag, ": label"));
    }

    /// @dev factsOf and labelOf of the lens for an account in the stated mode over the stated root.
    function _pqfAssertLens(address account, bool pqMode, bytes32 root, string memory tag) internal view {
        GlauxPqAccountFactsLens.PqAccountFacts memory f = pqfLens.factsOf(account);
        assertEq(f.pqScheme, _pqfScheme(root), string.concat(tag, ": lens pqScheme"));
        assertEq(f.pqKeyCommitment, root, string.concat(tag, ": lens pqKeyCommitment"));
        assertEq(f.pqKeyIndex, 0, string.concat(tag, ": lens pqKeyIndex"));
        assertEq(f.classicalAuthorities, _pqfList(account, !pqMode), string.concat(tag, ": lens classicalAuthorities"));
        assertEq(f.classicalCosigners.length, 0, string.concat(tag, ": lens classicalCosigners"));
        assertEq(
            f.upgradeAuthorities, _pqfList(account, root != bytes32(0)), string.concat(tag, ": lens upgradeAuthorities")
        );
        GlauxPqAccountFactsLens.PqAccountLabel expected = pqMode
            ? GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly
            : GlauxPqAccountFactsLens.PqAccountLabel.Classical;
        _pqfAssertLabel(account, expected, tag);
        assertEq(uint256(pqfLens.labelFacts(account, f)), uint256(expected), string.concat(tag, ": labelFacts"));
    }

    /// @dev The six IPostQuantumAccount functions at `surface`, stating the facts of `account`.
    function _pqfAssertSurface(address surface, address account, bool pqMode, bytes32 root, string memory tag)
        internal
        view
    {
        IPostQuantumAccount s = IPostQuantumAccount(surface);
        assertEq(s.pqScheme(), _pqfScheme(root), string.concat(tag, ": pqScheme"));
        assertEq(s.pqKeyCommitment(), root, string.concat(tag, ": pqKeyCommitment"));
        assertEq(s.pqKeyIndex(), 0, string.concat(tag, ": pqKeyIndex"));
        assertEq(s.classicalAuthorities(), _pqfList(account, !pqMode), string.concat(tag, ": classicalAuthorities"));
        assertEq(s.classicalCosigners().length, 0, string.concat(tag, ": classicalCosigners"));
        assertEq(
            s.upgradeAuthorities(), _pqfList(account, root != bytes32(0)), string.concat(tag, ": upgradeAuthorities")
        );
    }

    /// @dev Each of the six functions at `surface` reverts with exactly UnsupportedAccount().
    function _pqfAssertSurfaceUnsupported(address surface, string memory tag) internal view {
        bytes4[6] memory s = _pqfSelectors();
        for (uint256 i; i < 6; ++i) {
            (bool ok, bytes memory ret) = surface.staticcall(abi.encodePacked(s[i]));
            assertFalse(ok, string.concat(tag, ": a fact was stated"));
            assertEq(ret, abi.encodePacked(UnsupportedAccount.selector), string.concat(tag, ": revert data"));
        }
    }

    /// @dev factsOf of the lens reverts with exactly UnsupportedAccount().
    function _pqfAssertFactsUnsupported(address account, string memory tag) internal view {
        (bool ok, bytes memory ret) =
            address(pqfLens).staticcall(abi.encodeCall(GlauxPqAccountFactsLens.factsOf, (account)));
        assertFalse(ok, string.concat(tag, ": factsOf answered"));
        assertEq(ret, abi.encodePacked(UnsupportedAccount.selector), string.concat(tag, ": factsOf revert data"));
    }

    /// @dev ERC-165 at `surface`: true for ERC-165 and for the interface id, false for 0xffffffff, and the answer
    /// fits the 30,000 gas of ERC-165 detection.
    function _pqfAssertErc165(address surface, string memory tag) internal view {
        IERC165 s = IERC165(surface);
        assertTrue(s.supportsInterface(0x01ffc9a7), string.concat(tag, ": ERC-165 id"));
        assertTrue(s.supportsInterface(PQ_ACCOUNT_INTERFACE_ID), string.concat(tag, ": IPostQuantumAccount id"));
        assertFalse(s.supportsInterface(0xffffffff), string.concat(tag, ": 0xffffffff"));
        (bool ok, bytes memory ret) =
            surface.staticcall{gas: 30_000}(abi.encodeCall(IERC165.supportsInterface, (PQ_ACCOUNT_INTERFACE_ID)));
        assertTrue(ok, string.concat(tag, ": detection within 30,000 gas"));
        assertEq(ret, abi.encode(true), string.concat(tag, ": detection answer"));
    }

    /// @dev The getters of the account, the lens, and a fresh shim pinned to the account all agree with the mapping
    /// for the stated mode and root.
    function _pqfAssertStated(address account, bool pqMode, bytes32 root, string memory tag) internal {
        assertEq(IGlauxAccount(account).isPqMode(), pqMode, string.concat(tag, ": isPqMode()"));
        assertEq(IGlauxAccount(account).pqRoot(), root, string.concat(tag, ": pqRoot()"));
        _pqfAssertLens(account, pqMode, root, tag);
        GlauxPqAccountFactsShim shim = _pqfShim(account);
        assertEq(shim.ACCOUNT(), account, string.concat(tag, ": shim ACCOUNT"));
        _pqfAssertSurface(address(shim), account, pqMode, root, string.concat(tag, ": shim"));
        _pqfAssertErc165(address(shim), string.concat(tag, ": shim"));
    }

    /// @dev `target` states no facts: `not-stated` from the lens, UnsupportedAccount() from factsOf and from every
    /// function of a shim pinned to it. The shim still answers ERC-165.
    function _pqfAssertFailsClosed(address target, string memory tag) internal {
        _pqfAssertLabel(target, GlauxPqAccountFactsLens.PqAccountLabel.NotStated, tag);
        _pqfAssertFactsUnsupported(target, tag);
        GlauxPqAccountFactsShim shim = _pqfShim(target);
        _pqfAssertSurfaceUnsupported(address(shim), string.concat(tag, ": shim"));
        _pqfAssertErc165(address(shim), string.concat(tag, ": shim"));
    }
}

// ================================================================================================== account tests

/// @notice The facts lens, the shim, the adapter and the mixin against real GlauxAccount clones: a classical birth
/// with no fingerprint, a classical birth with two fingerprints, a reserve enrolled after birth, and an account
/// after MIGRA, plus the addresses that state nothing.
/// @dev Births, INIT_RESERVE and MIGRA go through the real entry points of the account. Where they carry SLH proofs,
/// the verifier is the declared binding double of the kit: these tests are about the facts an account states in each
/// state, not about possession of a post-quantum key. The pinned-core suite below runs the real verifier.
contract GlauxPqAccountFactsLensTest is EconomicPortsKit, PqFactsAsserts {
    GlauxPqAccountFactsAdapter private pqfAdapter;
    GlauxPqAccountFactsShim private pqfDetachedShim;

    function setUp() public override {
        // The narrow build excludes the separate solc 0.8.21 P-256 anchor. Use the existing pinned packet.
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        _installEntryPoint();
        PinnedVerifierFixture fixture =
            PinnedVerifierFixture(vm.deployCode("GlauxV060Core.t.sol:PinnedVerifierFixture"));
        callOkValue(NICK, 0, fixture.p256());
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        deployCodeTo("GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR), IMPL_ADDR);
        impl = IGlauxAccount(IMPL_ADDR);
        installEntry();
        vm.warp(W_T0);
        reseed(keccak256("glaux.test.pq-facts"));
        _pqfDeploy(IMPL_ADDR);
        pqfAdapter = new GlauxPqAccountFactsAdapter(IMPL_ADDR);
        pqfDetachedShim = _pqfShim(address(0));
    }

    // ------------------------------------------------------------------------------------------ interface id

    /// @notice PQ_ACCOUNT_INTERFACE_ID is the XOR of the six selectors, each taken from its signature text, and is
    /// the interface id the compiler derives.
    function test_interfaceId_isTheXorOfTheSixSelectors() public {
        string[6] memory signatures = [
            "pqScheme()",
            "pqKeyCommitment()",
            "pqKeyIndex()",
            "classicalAuthorities()",
            "classicalCosigners()",
            "upgradeAuthorities()"
        ];
        bytes4[6] memory fromInterface = _pqfSelectors();
        bytes4 xored;
        for (uint256 i; i < 6; ++i) {
            bytes4 selector = bytes4(keccak256(bytes(signatures[i])));
            assertEq(bytes32(fromInterface[i]), bytes32(selector), signatures[i]);
            xored ^= selector;
        }
        assertEq(bytes32(PQ_ACCOUNT_INTERFACE_ID), bytes32(xored), "id is not the XOR of the six selectors");
        assertEq(
            bytes32(PQ_ACCOUNT_INTERFACE_ID), bytes32(type(IPostQuantumAccount).interfaceId), "not the interface id"
        );
        assertEq(bytes32(PQ_ACCOUNT_INTERFACE_ID), bytes32(bytes4(0xe8c2c2bc)), "ERCs PR 2327 interface id");
        emit log_named_bytes32("PQ_ACCOUNT_INTERFACE_ID (high 4 bytes)", bytes32(PQ_ACCOUNT_INTERFACE_ID));
    }

    /// @notice supportsInterface is true for exactly two ids, on the shim and on the adapter.
    function testFuzz_supportsInterface_onlyErc165AndTheFactsId(bytes4 id) public view {
        bool expected = id == 0x01ffc9a7 || id == PQ_ACCOUNT_INTERFACE_ID;
        assertEq(IERC165(address(pqfDetachedShim)).supportsInterface(id), expected, "shim");
        assertEq(IERC165(address(pqfAdapter)).supportsInterface(id), expected, "adapter");
    }

    /// @notice The exact ERC-165 answers of the shim and of the adapter.
    function test_supportsInterface_exactAnswers() public view {
        _pqfAssertErc165(address(pqfDetachedShim), "shim");
        _pqfAssertErc165(address(pqfAdapter), "adapter");
        bytes4[6] memory s = _pqfSelectors();
        for (uint256 i; i < 6; ++i) {
            assertFalse(IERC165(address(pqfDetachedShim)).supportsInterface(s[i]), "a single selector is not the id");
        }
        assertFalse(IERC165(address(pqfDetachedShim)).supportsInterface(bytes4(0)), "zero id");
    }

    // ------------------------------------------------------------------------- classical only (m = 0), real birth

    /// @notice A real birth with no fingerprint: no scheme, no commitment, the account as its only classical
    /// authority, no upgrade authority; `classical`. A shim deployed before the birth states nothing until the
    /// account exists, then states the same facts.
    function test_classicalOnly_realBirth_m0_isClassical() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 3, 0), 0x9f01);
        GlauxPqAccountFactsShim shim = _pqfShim(b.acct);
        assertEq(b.acct.code.length, 0, "setup: the account already exists");
        _pqfAssertLabel(b.acct, GlauxPqAccountFactsLens.PqAccountLabel.NotStated, "before the birth");
        _pqfAssertFactsUnsupported(b.acct, "before the birth");
        _pqfAssertSurfaceUnsupported(address(shim), "before the birth: shim");

        assertEq(bornAccount(b), b.acct, "setup: born account");
        assertEq(IGlauxAccount(b.acct).state(), birthWord(b.c), "setup: born state word");
        _pqfAssertStated(b.acct, false, bytes32(0), "m = 0");
        _pqfAssertSurface(address(shim), b.acct, false, bytes32(0), "m = 0: the shim deployed before the birth");
    }

    /// @notice A clone that was never initialized reads as the classical row: the weakest label, never a stronger
    /// one than the account can have once it is born.
    function test_uninitializedClone_readsAsClassical() public {
        (address acct,) = freshClone();
        assertEq(IGlauxAccount(acct).state(), 0, "setup: the clone is initialized");
        _pqfAssertStated(acct, false, bytes32(0), "uninitialized clone");
    }

    // ---------------------------------------------- classical with a dormant reserve (m = 2), real birth, then MIGRA

    /// @notice A real birth with two fingerprints states the scheme and commits to the root, and is still
    /// `classical`: its curve keys can spend. The MIGRA of the same account makes it `post-quantum-only`, with the
    /// account as its only upgrade authority. One shim follows the account through the migration.
    function test_dormantReserve_realBirth_m2_isClassical_thenMigra_isPostQuantumOnly() public {
        installSlhDouble();
        (BBirth memory b, bytes32[4] memory pks) = _pqfReserveBirth(0x9f02);
        bytes32 root = rootOf(b.h);
        assertEq(fingerprintCount(b.h.keyIds), 2, "setup: two fingerprints");
        assertTrue(root != bytes32(0), "setup: reserve root");
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        assertEq(IGlauxAccount(b.acct).state(), birthWord(b.c), "setup: born state word");
        GlauxPqAccountFactsShim shim = _pqfShim(b.acct);
        _pqfAssertStated(b.acct, false, root, "m = 2 before MIGRA");

        callOkValue(b.acct, 0, migraCalldata(b, pks, 0, 1));
        assertEq(IGlauxAccount(b.acct).state() & (ANCHORED | MODE_PQ), ANCHORED | MODE_PQ, "setup: MIGRA set MODE_PQ");
        _pqfAssertStated(b.acct, true, root, "after MIGRA");
        _pqfAssertSurface(address(shim), b.acct, true, root, "after MIGRA: the shim deployed before it");
    }

    /// @notice One account through its three states: born without a reserve, reserve enrolled by INIT_RESERVE (still
    /// `classical`), then MIGRA (`post-quantum-only`).
    function test_reserveEnrolledAfterBirth_thenMigra_threeStatesOfOneAccount() public {
        installSlhDouble();
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0x9f03);
        _pqfAssertStated(b.acct, false, bytes32(0), "born without a reserve");

        PChange memory ch = initReserveOf(
            0, 1, keccak256("glaux.test.pq-facts.reserve-salt"), keccak256("glaux.test.pq-facts.reserve-slh")
        );
        PBlock memory k = buildChange(b, updateNonceOf(b.acct), ch);
        callOkValue(b.acct, 0, configCalldata(k));
        bytes32 root = rootOf(k.post.h);
        assertEq(fingerprintCount(k.post.h.keyIds), 2, "setup: two fingerprints enrolled");
        assertTrue(root != bytes32(0), "setup: reserve root");
        _pqfAssertStated(b.acct, false, root, "reserve enrolled");

        callOkValue(b.acct, 0, migraCalldata(k.post, ch.pks, 0, 1));
        _pqfAssertStated(b.acct, true, root, "after MIGRA");
    }

    /// @notice On a real clone in any forged combination of MODE_PQ, LOCK and UPGRADED over a root with 0 to 4
    /// fingerprints, the facts follow the mode and the root alone. MODE_PQ over the zero root, which no operation of
    /// the account leaves, states nothing.
    function testFuzz_forgedStates_factsFollowTheModeAndTheRoot(bytes32 seed, bool modePq, bool locked, bool upgraded)
        public
    {
        reseed(seed);
        uint256 r = uint256(nextWord());
        (address acct,) = bornClone(randomBirthOpening(uint8(3 + (r & 1)), uint8((r >> 8) % 5)));
        uint256 bits = (modePq ? MODE_PQ : 0) | (locked ? LOCK : 0) | (upgraded ? UPGRADED : 0);
        if (bits != 0) orState(acct, bits);
        bytes32 root = pqRootOf(acct);
        if (modePq && root == bytes32(0)) {
            _pqfAssertFailsClosed(acct, "MODE_PQ over the zero root");
            return;
        }
        _pqfAssertStated(acct, modePq, root, "forged state");
    }

    // ------------------------------------------------------------ facts stated at the address of the account

    /// @notice Module code that carries the mixin, installed by a real MIGRA: the account states the six facts at
    /// its own address, and `upgradeAuthorities()` lists the address that was asked. Before the migration there is
    /// no route and the six selectors revert with NoModule(). The frozen core answers supportsInterface itself, so
    /// the interface id is not announced at the address of the account.
    /// @dev The lens labels the migrated account from its core state; it does not describe the installed module.
    function test_inFrameMixin_statesTheFactsAtTheAddressOfTheAccount() public {
        installSlhDouble();
        (BBirth memory b, bytes32[4] memory pks) = _pqfReserveBirth(0x9f04);
        bytes32 root = rootOf(b.h);
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        _pqfAssertNoRoute(b.acct, "before MIGRA");

        address module = address(new PqFactsInFrameModule(IMPL_ADDR));
        callOkValue(b.acct, 0, _pqfMigraTo(b, pks, module));
        _pqfAssertModule(b.acct, module);
        _pqfAssertSurface(b.acct, b.acct, true, root, "in frame");
        _pqfAssertLens(b.acct, true, root, "in frame");
        assertFalse(
            IGlauxAccount(b.acct).supportsInterface(PQ_ACCOUNT_INTERFACE_ID), "the account announced the interface id"
        );

        // At its own address the module code is not an account, and it still answers ERC-165.
        _pqfAssertSurfaceUnsupported(module, "the module at its own address");
        _pqfAssertErc165(module, "the module at its own address");
    }

    /// @notice The adapter behind a static fallback route, installed by a real MIGRA: the account states the six
    /// facts at its own address, read by the adapter from the account that called it.
    function test_adapter_behindAStaticFallbackRoute_statesTheFactsOfTheAccount() public {
        installSlhDouble();
        (BBirth memory b, bytes32[4] memory pks) = _pqfReserveBirth(0x9f05);
        bytes32 root = rootOf(b.h);
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));

        address router = address(new PqFactsStaticFallbackRouter(address(pqfAdapter)));
        callOkValue(b.acct, 0, _pqfMigraTo(b, pks, router));
        _pqfAssertModule(b.acct, router);
        _pqfAssertSurface(b.acct, b.acct, true, root, "static fallback route");
        _pqfAssertLens(b.acct, true, root, "static fallback route");
    }

    /// @notice The adapter states the facts of its caller in each of the three states, and nothing for a caller that
    /// is not a Glaux account.
    function test_adapter_statesTheFactsOfTheCallingAccount() public {
        (address classical,) = bornClone(randomBirthOpening(3, 0));
        (address reserve,) = bornClone(randomBirthOpening(4, 2));
        (address migrated,) = bornClone(randomBirthOpening(3, 3));
        orState(migrated, MODE_PQ);
        _pqfAssertAdapterAs(classical, false, bytes32(0), "classical only");
        _pqfAssertAdapterAs(reserve, false, pqRootOf(reserve), "dormant reserve");
        _pqfAssertAdapterAs(migrated, true, pqRootOf(migrated), "PQ mode");
        // Called by this test contract, which is not an account.
        _pqfAssertSurfaceUnsupported(address(pqfAdapter), "adapter called by a contract that is not an account");
    }

    /// @notice The adapter is an ERC-7579 fallback handler (type 3 only), namespace aware, with empty hooks.
    function test_adapter_moduleSurface() public {
        assertTrue(pqfAdapter.isModuleType(3), "type 3");
        uint256[5] memory others = [uint256(0), 1, 2, 4, 5];
        for (uint256 i; i < others.length; ++i) {
            assertFalse(pqfAdapter.isModuleType(others[i]), "a type other than 3");
        }
        assertTrue(pqfAdapter.supportsGlauxNamespace(), "namespace aware");
        pqfAdapter.onInstall("");
        pqfAdapter.onInstall(hex"e5a63915fe");
        pqfAdapter.onUninstall("");
        pqfAdapter.onUninstall(hex"e5a63915");
        _pqfAssertErc165(address(pqfAdapter), "adapter");
    }

    // ------------------------------------------------------------------------------- addresses that state nothing

    /// @notice An address without code is `not-stated` and states no facts.
    function test_addressWithoutCode_isNotStated_andStatesNoFacts() public {
        address eoa = address(uint160(0xE0A0000001));
        assertEq(eoa.code.length, 0, "setup: the address has code");
        _pqfAssertFailsClosed(eoa, "address without code");
        _pqfAssertFailsClosed(address(0), "zero address");
        _pqfAssertFailsClosed(address(1), "precompile");
    }

    /// @notice An EIP-7702 delegated address is `classical` and states no facts, also when the code it delegates to
    /// would read as an account in PQ mode.
    function test_eip7702DelegatedAddress_isClassical_andStatesNoFacts() public {
        bytes32 root = keccak256("glaux.test.pq-facts.delegate-root");
        address delegate = address(new PqFactsAnswering(1, root));
        _pqfAssertLabel(delegate, GlauxPqAccountFactsLens.PqAccountLabel.NotStated, "foreign delegate");
        _pqfAssertDelegated(delegate, 1, "designator of a contract that states PQ mode");

        (address migrated,) = bornClone(randomBirthOpening(3, 2));
        orState(migrated, MODE_PQ);
        _pqfAssertLabel(migrated, GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly, "control: the account");
        _pqfAssertDelegated(migrated, 2, "designator of a migrated account");
        _pqfAssertDelegated(IMPL_ADDR, 3, "designator of the implementation");
    }

    function test_nonGlauxContracts_failClosed() public {
        bytes32 root = keccak256("glaux.test.pq-facts.foreign-root");
        address foreign = address(new PqFactsAnswering(1, root));
        _pqfAssertFailsClosed(foreign, "foreign contract with both getters");
        _pqfAssertFailsClosed(createCloneOf(foreign, bytes32(uint256(1))), "clone of another implementation");
        _pqfAssertFailsClosed(IMPL_ADDR, "account implementation");
        _pqfAssertFailsClosed(address(pqfLens), "lens");
        _pqfAssertFailsClosed(address(pqfDetachedShim), "shim");
        _pqfAssertFailsClosed(address(this), "test contract");
    }

    function test_codeOfDesignatorLengthWithoutDelegationPrefix_isNotStated() public {
        address target = address(uint160(0x7702FAC7500004));
        vm.etch(target, abi.encodePacked(hex"600000", IMPL_ADDR));
        _pqfAssertFailsClosed(target, "different delegation prefix");
    }

    function test_pinsImplementationCode() public {
        (address account,) = freshClone();
        _pqfAssertLens(account, false, bytes32(0), "pinned Glaux clone");
        vm.etch(IMPL_ADDR, hex"00");
        _pqfAssertFailsClosed(account, "implementation code changed");
    }

    function test_constructorRequiresDeployedImplementation() public {
        vm.expectRevert(UnsupportedAccount.selector);
        new GlauxPqAccountFactsLens(address(0));
    }

    function test_inconsistentGetterResults_failClosed() public {
        (address account,) = freshClone();
        bytes4 mode = IGlauxAccount.isPqMode.selector;
        bytes4 root = IGlauxAccount.pqRoot.selector;
        vm.mockCallRevert(account, mode, "");
        _pqfAssertFailsClosed(account, "mode getter reverted");
        vm.clearMockedCalls();
        vm.mockCall(account, mode, abi.encode(uint256(2)));
        _pqfAssertFailsClosed(account, "mode outside bool range");
        vm.clearMockedCalls();
        vm.mockCall(account, root, abi.encode(bytes32(0), bytes32(0)));
        _pqfAssertFailsClosed(account, "root getter returned two words");
        vm.clearMockedCalls();
        vm.mockCall(account, mode, abi.encode(true));
        _pqfAssertFailsClosed(account, "PQ mode without a root");
    }

    /// @notice A read that cannot be given its full gas reverts with ProbeGasTooLow(): a starved call never reports
    /// an account as stating nothing. An address that needs no read is answered at the same gas.
    function test_starvedRead_revertsWithProbeGasTooLow() public {
        (address acct,) = bornClone(randomBirthOpening(3, 2));
        orState(acct, MODE_PQ);
        _pqfAssertLabel(acct, GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly, "control: full gas");
        GlauxPqAccountFactsShim shim = _pqfShim(acct);
        bytes memory starved = abi.encodePacked(ProbeGasTooLow.selector);

        (bool ok, bytes memory ret) =
            address(pqfLens).staticcall{gas: 80_000}(abi.encodeCall(GlauxPqAccountFactsLens.labelOf, (acct)));
        assertFalse(ok, "labelOf answered a starved read");
        assertEq(ret, starved, "labelOf revert data");
        (ok, ret) = address(pqfLens).staticcall{gas: 80_000}(abi.encodeCall(GlauxPqAccountFactsLens.factsOf, (acct)));
        assertFalse(ok, "factsOf answered a starved read");
        assertEq(ret, starved, "factsOf revert data");
        (ok, ret) = address(shim).staticcall{gas: 80_000}(abi.encodePacked(IPostQuantumAccount.pqScheme.selector));
        assertFalse(ok, "the shim answered a starved read");
        assertEq(ret, starved, "shim revert data");

        address eoa = address(uint160(0xE0A0000002));
        (ok, ret) = address(pqfLens).staticcall{gas: 80_000}(abi.encodeCall(GlauxPqAccountFactsLens.labelOf, (eoa)));
        assertTrue(ok, "an address without code needs no read");
        assertEq(ret, abi.encode(uint256(0)), "an address without code is not-stated");
    }

    // ------------------------------------------------------------------------------------- the six-step rule

    /// @notice Step 3: any classical authority gives `classical`, whatever the other lists hold. The account as its
    /// own classical authority counts.
    function test_labelFacts_step3_classicalAuthority_isClassical() public view {
        (address account, address other, address signer) = _pqfParties();
        address[] memory none = new address[](0);
        GlauxPqAccountFactsLens.PqAccountLabel label = GlauxPqAccountFactsLens.PqAccountLabel.Classical;
        _pqfAssertFactsLabel(account, _pqfOne(signer), none, none, label, "step 3");
        _pqfAssertFactsLabel(account, _pqfOne(account), none, _pqfOne(account), label, "step 3: the account");
        _pqfAssertFactsLabel(account, _pqfOne(signer), _pqfOne(signer), _pqfOne(other), label, "step 3 first");
    }

    /// @notice Step 4: one upgrade authority other than the account gives `upgradeable-by-others`, at any position
    /// of the list and before step 5.
    function test_labelFacts_step4_foreignUpgradeAuthority_isUpgradeableByOthers() public view {
        (address account, address other, address signer) = _pqfParties();
        address[] memory none = new address[](0);
        GlauxPqAccountFactsLens.PqAccountLabel label = GlauxPqAccountFactsLens.PqAccountLabel.UpgradeableByOthers;
        _pqfAssertFactsLabel(account, none, none, _pqfOne(other), label, "step 4");
        _pqfAssertFactsLabel(account, none, none, _pqfTwo(account, other), label, "step 4: after the account");
        _pqfAssertFactsLabel(account, none, none, _pqfTwo(other, account), label, "step 4: before the account");
        _pqfAssertFactsLabel(account, none, _pqfOne(signer), _pqfOne(other), label, "step 4 before step 5");
        _pqfAssertFactsLabel(account, none, none, _pqfOne(address(0)), label, "step 4: the zero address");
    }

    /// @notice Step 5: a classical cosigner gives `hybrid`, with and without the account as its own upgrade
    /// authority.
    function test_labelFacts_step5_classicalCosigner_isHybrid() public view {
        (address account,, address signer) = _pqfParties();
        address[] memory none = new address[](0);
        GlauxPqAccountFactsLens.PqAccountLabel label = GlauxPqAccountFactsLens.PqAccountLabel.Hybrid;
        _pqfAssertFactsLabel(account, none, _pqfOne(signer), none, label, "step 5");
        _pqfAssertFactsLabel(account, none, _pqfOne(account), _pqfOne(account), label, "step 5: self upgrade");
    }

    /// @notice Step 6: no classical authority, no cosigner and no upgrade authority other than the account give
    /// `post-quantum-only`. The account listing itself does not trigger step 4.
    function test_labelFacts_step6_selfUpgradeOrNone_isPostQuantumOnly() public view {
        (address account,,) = _pqfParties();
        address[] memory none = new address[](0);
        GlauxPqAccountFactsLens.PqAccountLabel label = GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly;
        _pqfAssertFactsLabel(account, none, none, none, label, "step 6");
        _pqfAssertFactsLabel(account, none, none, _pqfOne(account), label, "step 6: self upgrade authority");
        _pqfAssertFactsLabel(account, none, none, _pqfTwo(account, account), label, "step 6: self listed twice");
    }

    /// @notice The same rule on any lists.
    function testFuzz_labelFacts_followsTheSixSteps(
        address account,
        address[] memory classical,
        address[] memory cosigners,
        address[] memory upgrade
    ) public view {
        GlauxPqAccountFactsLens.PqAccountLabel expected = GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly;
        if (classical.length > 0) {
            expected = GlauxPqAccountFactsLens.PqAccountLabel.Classical;
        } else if (_pqfHasOther(upgrade, account)) {
            expected = GlauxPqAccountFactsLens.PqAccountLabel.UpgradeableByOthers;
        } else if (cosigners.length > 0) {
            expected = GlauxPqAccountFactsLens.PqAccountLabel.Hybrid;
        }
        _pqfAssertFactsLabel(account, classical, cosigners, upgrade, expected, "fuzzed facts");
    }

    /// @notice An upgrade list that holds only the account, any number of times, never gives upgradeable-by-others.
    function testFuzz_labelFacts_selfOnlyUpgradeList(address account, uint8 copies, bool cosigned) public view {
        address[] memory upgrade = new address[](copies % 9);
        for (uint256 i; i < upgrade.length; ++i) {
            upgrade[i] = account;
        }
        address[] memory cosigners = new address[](cosigned ? 1 : 0);
        GlauxPqAccountFactsLens.PqAccountLabel expected = cosigned
            ? GlauxPqAccountFactsLens.PqAccountLabel.Hybrid
            : GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly;
        _pqfAssertFactsLabel(account, new address[](0), cosigners, upgrade, expected, "self-only upgrade list");
    }

    /// @notice The numeric values of the labels are fixed for readers that decode them.
    function test_labelEnum_valuesAreFixed() public pure {
        assertEq(uint256(GlauxPqAccountFactsLens.PqAccountLabel.NotStated), 0, "not-stated");
        assertEq(uint256(GlauxPqAccountFactsLens.PqAccountLabel.Classical), 1, "classical");
        assertEq(uint256(GlauxPqAccountFactsLens.PqAccountLabel.UpgradeableByOthers), 2, "upgradeable-by-others");
        assertEq(uint256(GlauxPqAccountFactsLens.PqAccountLabel.Hybrid), 3, "hybrid");
        assertEq(uint256(GlauxPqAccountFactsLens.PqAccountLabel.PostQuantumOnly), 4, "post-quantum-only");
        assertEq(uint256(type(GlauxPqAccountFactsLens.PqAccountLabel).max), 4, "five labels");
    }

    // ------------------------------------------------------------------------------------ deployment properties

    /// @notice Runtime within EIP-170 and creation code within EIP-3860, for the lens, the shim and the adapter.
    function test_runtimeAndInitcode_fitEip170AndEip3860() public view {
        _pqfAssertSize(address(pqfLens).code.length, type(GlauxPqAccountFactsLens).creationCode.length + 32, "lens");
        _pqfAssertSize(
            address(pqfDetachedShim).code.length, type(GlauxPqAccountFactsShim).creationCode.length + 64, "shim"
        );
        _pqfAssertSize(
            address(pqfAdapter).code.length, type(GlauxPqAccountFactsAdapter).creationCode.length + 32, "adapter"
        );
    }

    /// @notice The lens, the shim and the adapter touch no storage slot of their own while they answer.
    function test_lensShimAndAdapter_touchNoStorageOfTheirOwn() public {
        (address acct,) = bornClone(randomBirthOpening(3, 2));
        bytes32 root = pqRootOf(acct);
        GlauxPqAccountFactsShim shim = _pqfShim(acct);
        vm.record();
        _pqfAssertLens(acct, false, root, "recorded");
        _pqfAssertSurface(address(shim), acct, false, root, "recorded: shim");
        _pqfAssertAdapterAs(acct, false, root, "recorded");
        _pqfAssertNoStorage(address(pqfLens), "lens");
        _pqfAssertNoStorage(address(shim), "shim");
        _pqfAssertNoStorage(address(pqfAdapter), "adapter");
        vm.stopRecord();
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev A birth with two fingerprints at positions 0 and 1 (epoch 1), n = 3, secp256k1 seats. Each BirthPqProof
    /// carries the binding tag of the declared verifier double over its BIRTHPQ digest.
    function _pqfReserveBirth(uint256 seed) private pure returns (BBirth memory b, bytes32[4] memory pks) {
        uint8[4] memory kinds = _k(3, 4, 3, 0);
        b.n = 3;
        for (uint256 j = 0; j < 3; j++) {
            b.keys[j] = makeKey(kinds[j], uint256(keccak256(abi.encode(seed, j))));
        }
        b.h = birthOpening(3, b.keys);
        b.h.pqEpoch = 1;
        for (uint256 i = 0; i < 2; i++) {
            pks[i] = ReserveRef.slhPk(keccak256(abi.encode("glaux.test.pq-facts.birth-slh", seed)), i);
            b.h.keyIds[i] = ReserveRef.keyIdOf(pks[i]);
        }
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint256 j = 0; j < 3; j++) {
            b.proofs[j] = curveProof(b.keys[j], signBirth(b.keys[j], b.c, uint8(j), b.h.slotHashes[j]));
        }
        bytes[] memory parts = new bytes[](3);
        parts[0] = rebuildSegment(b);
        for (uint256 i = 0; i < 2; i++) {
            bytes32 d = wrapFor(b.acct, keccak256(abi.encode(G.BIRTHPQ_TYPEHASH, b.c, uint8(i), b.h.keyIds[i])));
            parts[1 + i] = GlauxEncoder.pqSig(EPqSig(uint8(i), pks[i], ReserveRef.bindingTag(pks[i], d)));
        }
        b.segment = GlauxEncoder.concatAll(parts);
    }

    /// @dev SEL_MIGRA of `b` with no certificate and the module triple (module, its code hash, no init policy),
    /// signed by the fingerprints at positions 0 and 1 with the binding tag of the declared verifier double.
    function _pqfMigraTo(BBirth memory b, bytes32[4] memory pks, address module) private view returns (bytes memory) {
        bytes32 codeHash = module.codehash;
        bytes32 d = wrapFor(b.acct, keccak256(abi.encode(G.MIGRA_TYPEHASH, rootOf(b.h), module, codeHash, bytes32(0))));
        return GlauxEncoder.opMigra(
            new ECert[](0),
            EPqOpening(b.h.pqEpoch, b.h.keyIds),
            module,
            codeHash,
            EPqSig(0, pks[0], ReserveRef.bindingTag(pks[0], d)),
            EPqSig(1, pks[1], ReserveRef.bindingTag(pks[1], d))
        );
    }

    function _pqfAssertModule(address acct, address module) private view {
        (address installed,, bytes32 codeHash) = IGlauxAccount(acct).module();
        assertEq(installed, module, "setup: installed module");
        assertEq(codeHash, module.codehash, "setup: installed module code hash");
        assertTrue(IGlauxAccount(acct).isPqMode(), "setup: MIGRA set MODE_PQ");
    }

    /// @dev Without a module the six selectors reach no code: the account reverts with NoModule().
    function _pqfAssertNoRoute(address acct, string memory tag) private view {
        bytes4[6] memory s = _pqfSelectors();
        for (uint256 i; i < 6; ++i) {
            (bool ok, bytes memory ret) = acct.staticcall(abi.encodePacked(s[i]));
            assertFalse(ok, string.concat(tag, ": the account stated a fact"));
            assertEq(ret, errNoModule(), string.concat(tag, ": revert data"));
        }
    }

    /// @dev An address whose code is the EIP-7702 designator of `delegate`: `classical`, and no facts.
    function _pqfAssertDelegated(address delegate, uint160 serial, string memory tag) private {
        address delegated = address(uint160(0x7702FAC7500000) + serial);
        vm.etch(delegated, abi.encodePacked(hex"ef0100", delegate));
        _pqfAssertLabel(delegated, GlauxPqAccountFactsLens.PqAccountLabel.Classical, tag);
        _pqfAssertFactsUnsupported(delegated, tag);
        _pqfAssertSurfaceUnsupported(address(_pqfShim(delegated)), string.concat(tag, ": shim"));
    }

    /// @dev One selector of the adapter called by `sender`.
    function _pqfCallAs(address sender, bytes4 selector) private returns (bytes memory ret) {
        vm.prank(sender);
        bool ok;
        (ok, ret) = address(pqfAdapter).call(abi.encodePacked(selector));
        assertTrue(ok, "the adapter refused a Glaux account");
    }

    /// @dev The adapter, called by `account`, states the facts of `account` for the stated mode and root.
    function _pqfAssertAdapterAs(address account, bool pqMode, bytes32 root, string memory tag) private {
        bytes4[6] memory s = _pqfSelectors();
        assertEq(abi.decode(_pqfCallAs(account, s[0]), (string)), _pqfScheme(root), string.concat(tag, ": pqScheme"));
        assertEq(abi.decode(_pqfCallAs(account, s[1]), (bytes32)), root, string.concat(tag, ": pqKeyCommitment"));
        assertEq(abi.decode(_pqfCallAs(account, s[2]), (uint256)), 0, string.concat(tag, ": pqKeyIndex"));
        assertEq(
            abi.decode(_pqfCallAs(account, s[3]), (address[])),
            _pqfList(account, !pqMode),
            string.concat(tag, ": classicalAuthorities")
        );
        assertEq(
            abi.decode(_pqfCallAs(account, s[4]), (address[])).length, 0, string.concat(tag, ": classicalCosigners")
        );
        assertEq(
            abi.decode(_pqfCallAs(account, s[5]), (address[])),
            _pqfList(account, root != bytes32(0)),
            string.concat(tag, ": upgradeAuthorities")
        );
    }

    /// @dev The account of the labelling cases, an address that is not the account, and a classical signer.
    function _pqfParties() private pure returns (address account, address other, address signer) {
        return (address(0xACC0), address(0x07E4), address(0x516E));
    }

    function _pqfOne(address a) private pure returns (address[] memory list) {
        list = new address[](1);
        list[0] = a;
    }

    function _pqfTwo(address a, address b) private pure returns (address[] memory list) {
        list = new address[](2);
        list[0] = a;
        list[1] = b;
    }

    function _pqfHasOther(address[] memory list, address account) private pure returns (bool) {
        for (uint256 i; i < list.length; ++i) {
            if (list[i] != account) return true;
        }
        return false;
    }

    function _pqfAssertFactsLabel(
        address account,
        address[] memory classical,
        address[] memory cosigners,
        address[] memory upgrade,
        GlauxPqAccountFactsLens.PqAccountLabel expected,
        string memory tag
    ) private view {
        GlauxPqAccountFactsLens.PqAccountFacts memory f;
        f.pqScheme = PQF_SCHEME;
        f.pqKeyCommitment = keccak256("glaux.test.pq-facts.commitment");
        f.classicalAuthorities = classical;
        f.classicalCosigners = cosigners;
        f.upgradeAuthorities = upgrade;
        assertEq(uint256(pqfLens.labelFacts(account, f)), uint256(expected), tag);
    }

    function _pqfAssertSize(uint256 runtime, uint256 initcode, string memory tag) private pure {
        assertGt(runtime, 0, string.concat(tag, ": no runtime code"));
        assertLt(runtime, 24_576, string.concat(tag, ": runtime at or above EIP-170"));
        assertGt(initcode, runtime, string.concat(tag, ": creation code shorter than the runtime"));
        assertLt(initcode, 49_152, string.concat(tag, ": initcode at or above EIP-3860"));
    }

    function _pqfAssertNoStorage(address target, string memory tag) private view {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(target);
        assertEq(reads.length, 0, string.concat(tag, ": storage read"));
        assertEq(writes.length, 0, string.concat(tag, ": storage write"));
    }
}

// ================================================================================================== pinned core

/// @notice The lens and the shim against the pinned v0.6.0 deployment, with the real SLH-DSA verifier: a native
/// birth without curve seats (n = 0), and a MIGRA signed by two real SLH-DSA keys.
contract GlauxPqAccountFactsPinnedCoreTest is CoreTestBase, PqFactsAsserts {
    string private constant CELLS = "test/gas/cells/pq-spend.json";

    function setUp() public override {
        super.setUp();
        _pqfDeploy(IMPL);
    }

    /// @notice A native birth with no curve seat and two fingerprints, proved by real SLH-DSA signatures, is in PQ
    /// mode from its first block: `post-quantum-only`, the root as commitment, no classical authority, the account
    /// as its only upgrade authority. A shim deployed before the birth states the same facts after it.
    function test_nativePqOnlyBirth_n0_realSlh_isPostQuantumOnly() public {
        vm.roll(0);
        bytes memory body = invoke(vm.deployCode("GlauxV060Core.t.sol:BirthVector2Part0"), "");
        assertEq(body.length, 249 + 2 * 7889, "setup: birth vector");
        bytes32 root;
        assembly ("memory-safe") {
            let start := add(body, 32)
            mstore8(start, 0x12)
            root := keccak256(start, 133)
            mstore8(start, 0)
        }
        bytes32 c = GlauxCommit.commitPqBirth(GlauxCommit.commitX(root, 0), address(0), 0, 0);
        address account = GlauxCommit.create2Address(c, GlauxCommit.initHash(IMPL));
        GlauxPqAccountFactsShim shim = _pqfShim(account);
        _pqfAssertFailsClosed(account, "before the birth");

        bytes memory ret = invoke(ENTRY, abi.encodePacked(c, uint16(body.length), body));
        assertEq(abi.decode(ret, (address)), account, "setup: born account");
        assertEq(IGlauxAccount(account).state(), G.ANCHORED | G.MODE_PQ, "setup: state of a birth without seats");
        _pqfAssertStated(account, true, root, "n = 0 birth");
        _pqfAssertSurface(address(shim), account, true, root, "n = 0 birth: the shim deployed before it");
    }

    /// @notice An anchored classical account whose reserve holds three fingerprints is `classical`; the MIGRA signed
    /// by two of its real SLH-DSA keys makes it `post-quantum-only` over the same root.
    /// @dev The classical state is written by the fixture, as in the gas matrix that owns the packet; the migration
    /// itself is the real operation, verified by the real verifier.
    function test_dormantReserve_m3_isClassical_thenRealSlhMigra_isPostQuantumOnly() public {
        vm.chainId(31337);
        vm.roll(0);
        vm.warp(1);
        string memory cells = vm.readFile(CELLS);
        bytes32 root = vm.parseJsonBytes32(cells, ".root");
        bytes memory packet = vm.parseJsonBytes(cells, ".migra_0_0");
        assertEq(_pqfEnrolled(packet, root), 3, "setup: three fingerprints");

        address account = _pqfSeededClassical(root);
        GlauxPqAccountFactsShim shim = _pqfShim(account);
        _pqfAssertStated(account, false, root, "dormant reserve");

        invoke(account, packet);
        assertEq(IGlauxAccount(account).state() & (G.ANCHORED | G.MODE_PQ), G.ANCHORED | G.MODE_PQ, "setup: MODE_PQ");
        _pqfAssertStated(account, true, root, "after the real MIGRA");
        _pqfAssertSurface(address(shim), account, true, root, "after the real MIGRA: the shim deployed before it");
    }

    /// @dev The number of fingerprints of the PqOpening that a MIGRA without certificates carries
    /// (selector(4) || k(1) || pqEpoch(4) || keyId x 4), which must open `root`.
    function _pqfEnrolled(bytes memory packet, bytes32 root) private pure returns (uint256 enrolled) {
        assertEq(bytes32(bytes4(packet)), bytes32(G.SEL_MIGRA), "setup: not a MIGRA packet");
        assertEq(uint8(packet[4]), 0, "setup: the MIGRA carries certificates");
        bytes32[4] memory ids;
        for (uint256 i; i < 4; ++i) {
            ids[i] = _pqfWordAt(packet, 9 + 32 * i);
            if (ids[i] != bytes32(0)) ++enrolled;
        }
        uint32 epoch = uint32(uint256(_pqfWordAt(packet, 5)) >> 224);
        assertEq(GlauxCommit.pqRoot(epoch, ids), root, "setup: the packet does not open the root");
    }

    /// @dev The clone the packet was signed for, anchored on three secp256k1 seats over `root`.
    function _pqfSeededClassical(bytes32 root) private returns (address account) {
        account = clone(bytes32(uint256(1)));
        bytes32[4] memory hashes;
        for (uint256 i; i < 3; ++i) {
            hashes[i] = keccak256(abi.encodePacked(uint8(3), vm.addr(i + 1)));
        }
        bytes32 c = GlauxCommit.commitC(3, hashes, GlauxCommit.commitX(root, 0));
        setWord(account, G.PQ_ROOT_SLOT, uint256(root));
        setWord(account, G.STATE_SLOT, GlauxCommit.withCommitment(G.ANCHORED, c));
    }

    function _pqfWordAt(bytes memory data, uint256 at) private pure returns (bytes32 w) {
        require(at + 32 <= data.length, "word beyond the data");
        assembly ("memory-safe") {
            w := mload(add(add(data, 32), at))
        }
    }
}
