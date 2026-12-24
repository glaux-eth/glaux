// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {MigraPreseedKit, StorageVandal} from "../base/MigraPreseedKit.sol";
import {IERC7579Account, ModuleInit} from "../../src/interfaces/IERC7579Account.sol";
import {Glaux7579Adapter} from "../../src/modules/Glaux7579Adapter.sol";

/// @dev An executor without IGlauxNamespaceAware, the shape of an ordinary third-party module.
contract GenericExecutor {
    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 2;
    }

    function onInstall(bytes calldata) external pure {}
}

/// @dev An executor that pays itself one ether from the account. It keeps no state, so its namespace claim is sound.
contract ExecutorThief {
    receive() external payable {}

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 2;
    }

    function onInstall(bytes calldata) external pure {}

    function steal(address account) external {
        IERC7579Account(account).executeFromExecutor(bytes32(0), abi.encodePacked(address(this), uint256(1 ether)));
    }
}

/// @notice P1-1: adapter state written before MIGRA must give no authority after it.
contract Glaux7579AdapterPreseedTest is MigraPreseedKit {
    bytes32 private constant SALT = keccak256("owner secret, revealed only by bootstrapModules");
    uint256 private constant EXECUTOR = 2;

    address private adapter;
    ExecutorThief private thief;

    function setUp() public override {
        super.setUp();
        adapter = vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(C));
        thief = new ExecutorThief();
    }

    function none() private pure returns (ModuleInit[] memory) {
        return new ModuleInit[](0);
    }

    function executorList() private view returns (ModuleInit[] memory inits) {
        inits = new ModuleInit[](1);
        inits[0] = ModuleInit(EXECUTOR, address(thief), address(thief).codehash, "");
    }

    /// @dev The adapter's record that `module` was once installed as an executor. It outlives every namespace.
    function historySlot(address module) private pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("erc7579.glaux.module-history.v1"), EXECUTOR, module));
    }

    function openingOf(bytes32 salt, ModuleInit[] memory inits) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.7579.bootstrap.v2", salt, keccak256(abi.encode(inits))));
    }

    function legacyNamespace(bytes32 policy) private pure returns (bytes32) {
        return keccak256(abi.encode("erc7579.glaux.v1", true, MIGRA_EPOCH, policy));
    }

    function migratedNamespace(uint32 epoch, bytes32 policy, bytes32 opening) private pure returns (bytes32) {
        return keccak256(abi.encode("erc7579.glaux.v2", epoch, policy, opening));
    }

    /// @dev records[2][thief].codeHash of the namespace `ns`.
    function seedExecutor(bytes32 ns) private {
        bytes32 slot = keccak256(abi.encode(address(thief), keccak256(abi.encode(EXECUTOR, ns))));
        seed(slot, address(thief).codehash);
    }

    function bootstrap(bytes32 salt, ModuleInit[] memory inits) private {
        Glaux7579Adapter(payable(a)).bootstrapModules(salt, inits);
    }

    function assertRefused(bytes4 reason) private {
        uint256 funds = a.balance;
        failed(address(thief), abi.encodeCall(ExecutorThief.steal, (a)), reason);
        assertEq(a.balance, funds);
        assertEq(address(thief).balance, 0);
    }

    function installed() private view returns (bool) {
        return IERC7579Account(a).isModuleInstalled(EXECUTOR, address(thief), "");
    }

    /// @notice The reported exploit: `policy` is read from the pending MIGRA and used to derive the next namespace.
    function testPreseededExecutorHasNoAuthorityAfterMigra() public {
        bytes32 policy = activationPolicy(block.chainid, openingOf(SALT, none()));
        seedExecutor(legacyNamespace(policy));

        migrate(adapter, policy);
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);

        bootstrap(SALT, none());
        assertFalse(installed());
        assertRefused(Glaux7579Adapter.InvalidModule.selector);
    }

    /// @notice The thief knows the layout of the fix and plants an opening together with the namespace it selects.
    function testPreseededOpeningCannotActivate() public {
        bytes32 policy = activationPolicy(block.chainid, openingOf(SALT, none()));
        bytes32 guess = keccak256("guess");
        seed(openingSlot(), guess);
        seedExecutor(migratedNamespace(MIGRA_EPOCH, policy, guess));

        migrate(adapter, policy);
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        bootstrap(keccak256("wrong salt"), none());

        // The planted word does not block the owner either.
        bootstrap(SALT, none());
        assertEq(vm.load(a, openingSlot()), openingOf(SALT, none()));
        assertRefused(Glaux7579Adapter.InvalidModule.selector);
    }

    /// @notice Inside its own frame the hostile module can forge the guarded slots and run the real bootstrap.
    function testForgedPqFrameBeforeMigraLeavesNoAuthority() public {
        bytes32 policy = activationPolicy(block.chainid, openingOf(SALT, none()));
        bytes32 salt = keccak256("thief salt");
        ModuleInit[] memory inits = executorList();
        bytes memory payload = abi.encodeCall(Glaux7579Adapter.bootstrapModules, (salt, inits));

        // Without the preimage of the signed policy the forged frame cannot bootstrap it.
        failed(
            a,
            abi.encodeCall(StorageVandal.forge, (adapter, MIGRA_EPOCH, policy, payload)),
            Glaux7579Adapter.InvalidPolicy.selector
        );
        // Under a policy of its own it can, but MIGRA installs the signed one.
        bytes32 own = activationPolicy(block.chainid, openingOf(salt, inits));
        invoke(a, abi.encodeCall(StorageVandal.forge, (adapter, MIGRA_EPOCH, own, payload)));
        assertEq(vm.load(a, openingSlot()), openingOf(salt, inits));

        migrate(adapter, policy);
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);
        bootstrap(SALT, none());
        assertRefused(Glaux7579Adapter.InvalidModule.selector);
    }

    /// @notice MIGRA has no chain id. A salt revealed on the first chain must not arm a copy that is still classical.
    function testOpeningRevealedOnAnotherChainCannotActivate() public {
        bytes32 opening = openingOf(SALT, none());
        bytes32 policy = activationPolicy(block.chainid, opening);
        vm.chainId(block.chainid + 1);
        seed(openingSlot(), opening);
        seedExecutor(migratedNamespace(MIGRA_EPOCH, policy, opening));

        migrate(adapter, policy);
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        bootstrap(SALT, none());

        // The reserve recovers this copy with a policy for its own chain. The salt must be fresh: the revealed one
        // was known here while the account was still classical.
        bytes32 fresh = keccak256("fresh salt");
        setPqModule(adapter, MIGRA_EPOCH + 1, activationPolicy(block.chainid, openingOf(fresh, none())));
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);
        bootstrap(fresh, none());
        assertRefused(Glaux7579Adapter.InvalidModule.selector);
    }

    /// @notice Positive control: the same executor works when the signed list contains it.
    function testCommittedExecutorWorksAfterBootstrap() public {
        ModuleInit[] memory inits = executorList();
        bytes32 policy = activationPolicy(block.chainid, openingOf(SALT, inits));
        migrate(adapter, policy);
        assertRefused(Glaux7579Adapter.InvalidPolicy.selector);

        vm.prank(address(0xcafe));
        bootstrap(SALT, inits);
        assertTrue(installed());
        thief.steal(a);
        assertEq(address(thief).balance, 1 ether);

        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        bootstrap(SALT, inits);
    }

    /// @notice HISTORY is writable before MIGRA, so it cannot vouch for a generic module afterwards, set or cleared.
    function testGenericModuleIsRefusedAfterMigraWhateverItsHistory() public {
        GenericExecutor generic = new GenericExecutor();
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = ModuleInit(EXECUTOR, address(generic), address(generic).codehash, "");
        bytes32 slot = historySlot(address(generic));
        // The thief installed the module, then cleared the record to hide the state it left behind.
        seed(slot, bytes32(uint256(1)));
        seed(slot, 0);

        migrate(adapter, activationPolicy(block.chainid, openingOf(SALT, inits)));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        bootstrap(SALT, inits);

        vm.store(a, slot, bytes32(uint256(1)));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        bootstrap(SALT, inits);
    }

    /// @notice A planted record cannot block the signed bootstrap of a namespace-aware module.
    function testPreseededHistoryCannotBlockNamespaceAwareBootstrap() public {
        ModuleInit[] memory inits = executorList();
        seed(historySlot(address(thief)), bytes32(uint256(1)));

        migrate(adapter, activationPolicy(block.chainid, openingOf(SALT, inits)));
        bootstrap(SALT, inits);
        assertTrue(installed());
        thief.steal(a);
        assertEq(address(thief).balance, 1 ether);
    }
}
