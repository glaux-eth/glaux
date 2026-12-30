// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {CoreTestBase} from "../GlauxV060Core.t.sol";
import {GlauxPqDailyModule, DailyConfig, DailyRule} from "../../src/modules/GlauxPqDailyModule.sol";
import {GlauxPqPolicyModule, PolicyConfig, PolicyRule} from "../../src/modules/GlauxPqPolicyModule.sol";
import {ClassicalPolicyConfig} from "../../src/modules/GlauxClassicalPolicyModule.sol";
import {GlauxClassicalPolicyValidator} from "../../src/modules/GlauxClassicalPolicyValidator.sol";
import {GlauxCapabilityFragmentAccount as FragmentAccount} from "../../src/modules/GlauxCapabilityFragmentAccount.sol";
import {ChainCode} from "../base/ChainCode.sol";

/// @notice Size limits of the deployed components: EIP-170 (runtime) and EIP-3860 (initcode), read from the compiled
/// artifacts, plus boundary pairs through Nick's factory. Every component is born by CREATE2 through Nick's factory
/// on chain (spec §5.1, lines 916-920), so a component above either limit cannot exist at its address.
/// @dev Size claims belong to the build step of the execution profile, not to these tests: the
/// gate first runs `forge build --sizes` under foundry.osaka.toml and compares the bytecode of both profiles, then
/// runs the tests with the code-size and gas limits raised. Under that test step forge does not refuse an oversize
/// deployment, so no test here expects a refusal under foundry.osaka.toml. The artifact checks below hold in every
/// profile because they read lengths, not deployments.
/// Derives from Test, not from GlauxTestBase: the base embeds the EntryPoint runtime and makes every suite large.
/// The components are reached only by artifact name. Forge compiles only the sources the selected tests reach, so a
/// run filtered to this file alone does not build those artifacts: run it together with the suites that deploy them.
/// Forge 1.7.1 enforces neither limit in the default profile. The profile is read from FOUNDRY_CONFIG.
contract GlauxSizeTest is Test {
    address internal constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    // Constructor arguments in the test world (same values as the test base).
    address internal constant IMPL_ADDR = address(0xA001);
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x751d12235d348543E8e1E565653D6A9Af6487909;

    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant CHECKS_ARTIFACT = "GlauxChecks.sol:GlauxChecks";
    string internal constant ENTRY_ARTIFACT = "GlauxEntry.sol:GlauxEntry";
    string internal constant P256_SOFT_ARTIFACT = "P256Verifier.sol:P256Verifier";
    string internal constant SLH_VERIFIER_ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";

    uint256 internal constant MAX_RUNTIME = 24_576; // EIP-170
    uint256 internal constant MAX_INITCODE = 49_152; // EIP-3860: twice MAX_RUNTIME
    // Normative runtime target and action threshold of the account (spec §4.1). Exceeding either one prints a
    // marker for the reader, not a failure: only EIP-170 fails the test.
    uint256 internal constant ACCOUNT_RUNTIME_BUDGET = 23_500;
    uint256 internal constant ACCOUNT_RUNTIME_ACTION_THRESHOLD = 24_064;

    string internal constant DEFAULT_CONFIG = "foundry.toml";
    string internal constant OSAKA_CONFIG = "foundry.osaka.toml";

    /// @dev True when the selected profile is foundry.osaka.toml. Under its test step the limits are raised,
    /// so this flag only selects what is asserted, never an expected refusal.
    bool internal osakaProfile;

    function setUp() public {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        assertEq(NICK.codehash, ChainCode.NICK_RUNTIME_KECCAK, "Nick runtime hash");

        string memory config = vm.envOr("FOUNDRY_CONFIG", string(""));
        if (_isConfig(config, OSAKA_CONFIG)) {
            osakaProfile = true;
        } else if (_eq(config, "") || _isConfig(config, DEFAULT_CONFIG)) {
            osakaProfile = false;
        } else {
            // An unknown profile has no documented behaviour: refuse it instead of guessing.
            assertTrue(false, string.concat("unknown FOUNDRY_CONFIG: ", config));
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Components (spec §5.1, lines 916-920)
    // ---------------------------------------------------------------------------------------------------------------

    function test_EIP170_EIP3860_coreReplacementV2() public view {
        string memory artifact = "GlauxCoreReplacementV2.sol:GlauxCoreReplacementV2";
        uint256 size = vm.getDeployedCode(artifact).length;
        assertGt(size, 0);
        assertLt(size, 20_000);
        assertLe(vm.getCode(artifact).length + 96, MAX_INITCODE);
    }

    /// @notice The account runtime fits EIP-170 (spec §5.1, line 916: born by CREATE2 via Nick).
    function test_EIP170_accountRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(ACCOUNT_ARTIFACT).length;
        assertGt(runtime, 0, "account runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "account runtime above EIP-170");
    }

    /// @notice The account initcode, constructor arguments included, fits EIP-3860 (spec §5.1, line 916: the
    /// constructor binds the P-256, cold and checks contracts).
    function test_EIP3860_accountInitcode_withinLimit() public view {
        bytes memory initcode =
            abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "account initcode above EIP-3860");
    }

    /// @notice Reports the account runtime against the 23,500 B normative target (spec §4.1). Above the target it
    /// prints a notice, above the 24,064 B action threshold the STOP marker; it fails only above EIP-170.
    function test_N8_6_accountRuntime_reported() public view {
        uint256 runtime = vm.getDeployedCode(ACCOUNT_ARTIFACT).length;
        console.log(
            string.concat(
                "N8-6 GlauxAccount runtime=", vm.toString(runtime), " limit=", vm.toString(ACCOUNT_RUNTIME_BUDGET)
            )
        );
        if (runtime > ACCOUNT_RUNTIME_ACTION_THRESHOLD) {
            console.log(
                string.concat(
                    "N8-6 STOP: GlauxAccount runtime ",
                    vm.toString(runtime),
                    " exceeds action threshold ",
                    vm.toString(ACCOUNT_RUNTIME_ACTION_THRESHOLD),
                    " by ",
                    vm.toString(runtime - ACCOUNT_RUNTIME_ACTION_THRESHOLD)
                )
            );
        } else if (runtime > ACCOUNT_RUNTIME_BUDGET) {
            console.log(
                string.concat(
                    "N8-6 above normative target: GlauxAccount runtime ",
                    vm.toString(runtime),
                    " exceeds ",
                    vm.toString(ACCOUNT_RUNTIME_BUDGET),
                    " by ",
                    vm.toString(runtime - ACCOUNT_RUNTIME_BUDGET)
                )
            );
        }
        assertLe(runtime, MAX_RUNTIME, "account runtime above EIP-170");
    }

    /// @notice The entry runtime fits EIP-170 (spec §5.1, line 917: GlauxEntry is born by CREATE2 via Nick).
    function test_EIP170_entryRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(ENTRY_ARTIFACT).length;
        assertGt(runtime, 0, "entry runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "entry runtime above EIP-170");
    }

    /// @notice The entry initcode fits EIP-3860 (spec §5.1, line 917).
    /// @dev The spec does not fix the entry constructor. Assumption, declared and shared with the entry tests: one
    /// address argument, the implementation. A different constructor changes this length by a few words only.
    function test_EIP3860_entryInitcode_withinLimit() public view {
        bytes memory initcode = abi.encodePacked(vm.getCode(ENTRY_ARTIFACT), abi.encode(IMPL_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "entry initcode above EIP-3860");
    }

    /// @notice The cold runtime fits EIP-170 (spec §5.1: GlauxCold is born by CREATE2 via Nick).
    function test_EIP170_coldRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(COLD_ARTIFACT).length;
        assertGt(runtime, 0, "cold runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "cold runtime above EIP-170");
    }

    /// @notice The cold initcode, constructor arguments included, fits EIP-3860 (spec §5.1: the constructor binds the
    /// curve backend and the checks contract).
    function test_EIP3860_coldInitcode_withinLimit() public view {
        bytes memory initcode = abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(P256_SOFT_ADDR, CHECKS_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "cold initcode above EIP-3860");
    }

    /// @notice The checks runtime fits EIP-170 (spec §5.1: GlauxChecks is born by CREATE2 via Nick).
    function test_EIP170_checksRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(CHECKS_ARTIFACT).length;
        assertGt(runtime, 0, "checks runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "checks runtime above EIP-170");
    }

    /// @notice The checks initcode, constructor arguments included, fits EIP-3860 (spec §5.1: the constructor binds
    /// the curve backend and the SLH verifier).
    function test_EIP3860_checksInitcode_withinLimit() public view {
        bytes memory initcode =
            abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "checks initcode above EIP-3860");
    }

    /// @notice The software P-256 verifier runtime fits EIP-170 (spec §5.1, line 919: born by CREATE2 via Nick).
    /// @dev The artifact is the vendored verifier, compiled unmodified and reached by name only.
    function test_EIP170_p256SoftRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(P256_SOFT_ARTIFACT).length;
        assertGt(runtime, 0, "software P-256 verifier runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "software P-256 verifier runtime above EIP-170");
    }

    /// @notice The software P-256 verifier initcode fits EIP-3860 (spec §5.1, line 919). It has no constructor
    /// argument.
    function test_EIP3860_p256SoftInitcode_withinLimit() public view {
        uint256 initcode = vm.getCode(P256_SOFT_ARTIFACT).length;
        assertGt(initcode, 0, "software P-256 verifier initcode is empty");
        assertLe(initcode, MAX_INITCODE, "software P-256 verifier initcode above EIP-3860");
    }

    /// @notice The SLH verifier runtime fits EIP-170 (spec §5.1, line 920: born by CREATE2 via Nick).
    function test_EIP170_slhVerifierRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(SLH_VERIFIER_ARTIFACT).length;
        assertGt(runtime, 0, "SLH verifier runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "SLH verifier runtime above EIP-170");
    }

    /// @notice The SLH verifier initcode fits EIP-3860 (spec §5.1, line 920). It has no constructor argument.
    function test_EIP3860_slhVerifierInitcode_withinLimit() public view {
        uint256 initcode = vm.getCode(SLH_VERIFIER_ARTIFACT).length;
        assertGt(initcode, 0, "SLH verifier initcode is empty");
        assertLe(initcode, MAX_INITCODE, "SLH verifier initcode above EIP-3860");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Opt-in modules. The verifier stand-in supplies a nonempty, non-delegated runtime for constructor checks.
    // ---------------------------------------------------------------------------------------------------------------

    function test_EIP170_EIP3860_adapter() public {
        _deployModule("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(CHECKS_ADDR));
    }

    function test_EIP170_EIP3860_falconSessionValidator() public {
        _deployModule(
            "FalconSessionValidator.sol:FalconSessionValidator", abi.encode(address(this), address(this).codehash)
        );
    }

    function test_EIP170_EIP3860_starkBatchAggregator() public {
        _deployModule(
            "StarkBatchAggregator.sol:StarkBatchAggregator",
            abi.encode(
                address(0x4337), address(this), address(this).codehash, keccak256("program"), uint256(60), uint8(1)
            )
        );
    }

    function test_EIP170_EIP3860_dailyWithMaximumRules() public {
        DailyConfig memory config = DailyConfig(address(this), address(0), 1, 1, 1 days, 1 ether, 2 ether);
        DailyRule[] memory rules = new DailyRule[](16);
        for (uint256 i; i < rules.length; ++i) {
            rules[i] = DailyRule(address(0), bytes4(0), address(uint160(i + 1)), 1, 1);
        }
        GlauxPqDailyModule daily =
            GlauxPqDailyModule(_deployModule("GlauxPqDailyModule.sol:GlauxPqDailyModule", abi.encode(config, rules)));
        assertEq(daily.MAX_RULES(), rules.length);
        _checkTable(daily.RULES(), abi.encode(rules));
    }

    function test_EIP170_EIP3860_policyWithMaximumRules() public {
        PolicyConfig memory config = PolicyConfig(address(this), 1 ether, 2 ether, 1 hours, 1 days);
        PolicyRule[] memory rules = new PolicyRule[](32);
        for (uint256 i; i < rules.length; ++i) {
            rules[i] = PolicyRule(address(0), address(uint160(i)), 1);
        }
        GlauxPqPolicyModule policy = GlauxPqPolicyModule(
            _deployModule("GlauxPqPolicyModule.sol:GlauxPqPolicyModule", abi.encode(config, rules))
        );
        assertEq(policy.MAX_RULES(), rules.length);
        _checkTable(policy.RULES(), abi.encode(rules));
    }

    function test_EIP170_EIP3860_classicalPolicyModule() public {
        vm.etch(P256_SOFT_ADDR, vm.getDeployedCode(P256_SOFT_ARTIFACT));
        ClassicalPolicyConfig memory config = ClassicalPolicyConfig(P256_SOFT_ADDR, 1 ether, 2 ether, 1 hours, 1 days);
        _deployModule("GlauxClassicalPolicyModule.sol:GlauxClassicalPolicyModule", abi.encode(config));
    }

    function test_EIP170_EIP3860_stagioniEscrow() public {
        _deployModule("GlauxStagioniEscrow.sol:GlauxStagioniEscrow", abi.encode(uint64(30 days)));
    }

    function test_EIP170_EIP3860_classicalPolicyValidator() public {
        vm.etch(P256_SOFT_ADDR, vm.getDeployedCode(P256_SOFT_ARTIFACT));
        address validator = _deployModule(
            "GlauxClassicalPolicyValidator.sol:GlauxClassicalPolicyValidator", abi.encode(P256_SOFT_ADDR)
        );
        assertLt(validator.code.length, MAX_RUNTIME);
        assertEq(GlauxClassicalPolicyValidator(validator).SENTINEL().code, hex"00");
    }

    function test_EIP170_EIP3860_keystoreAnchor() public {
        _deployModule(
            "GlauxKeystoreAnchor.sol:GlauxKeystoreAnchor",
            abi.encode(address(this), address(this).codehash, address(this), keccak256("profile"))
        );
    }

    function test_EIP170_EIP3860_l2KeystoreAdapter() public {
        _deployModule(
            "GlauxL2KeystoreAdapter.sol:GlauxL2KeystoreAdapter",
            abi.encode(
                address(this),
                uint256(1),
                address(this),
                address(this).codehash,
                keccak256("profile"),
                keccak256("init")
            )
        );
    }

    function test_EIP170_EIP3860_opStackOracle() public {
        vm.etch(0x4200000000000000000000000000000000000015, hex"600160005260206000f3");
        _deployModule("GlauxOpStackL1StateRootOracle.sol:GlauxOpStackL1StateRootOracle", "");
    }

    function test_EIP170_EIP3860_arbitrumOracle() public {
        vm.etch(address(0x64), hex"4660005260206000f3");
        _deployModule("GlauxArbitrumL1StateRootOracle.sol:GlauxArbitrumL1StateRootOracle", abi.encode(address(0xB0B)));
    }

    function test_EIP170_EIP3860_arbitrumPusher() public {
        _deployModule("GlauxArbitrumL1StateRootOracle.sol:GlauxArbitrumL1BlockHashPusher", abi.encode(address(this)));
    }

    function test_EIP170_EIP3860_l1HeaderLibrary() public {
        _deployModule("GlauxL1Header.sol:GlauxL1Header", "");
    }

    function test_EIP170_EIP3860_starkDailyValidator() public {
        address agg = _deployModule(
            "StarkBatchAggregator.sol:StarkBatchAggregator",
            abi.encode(
                address(0x4337), address(this), address(this).codehash, keccak256("program"), uint256(60), uint8(1)
            )
        );
        _deployModule("GlauxStarkDailyValidator.sol:GlauxStarkDailyValidator", abi.encode(agg, agg.codehash));
    }

    function test_EIP170_EIP3860_transparentFriBatchVerifier() public {
        _deployModule("TransparentFriBatchVerifier.sol:TransparentFriBatchVerifier", abi.encode(uint8(16), uint8(8)));
    }

    function test_EIP170_EIP3860_poseidon2DeepFriBatchVerifier() public {
        _deployModule(
            "Poseidon2DeepFriBatchVerifier.sol:Poseidon2DeepFriBatchVerifier",
            abi.encode(bytes32(0), uint8(16), uint8(8))
        );
    }

    function test_EIP170_EIP3860_pqAccountFactsLens() public {
        _deployModule("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsLens", abi.encode(address(this)));
    }

    function test_EIP170_EIP3860_pqAccountFactsShim() public {
        _deployModule("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsShim", abi.encode(address(0xBEEF), address(this)));
    }

    function test_EIP170_EIP3860_pqAccountFactsAdapter() public {
        _deployModule("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsAdapter", abi.encode(address(this)));
    }

    function _deployModule(string memory artifact, bytes memory args) private returns (address deployed) {
        bytes memory initcode = bytes.concat(vm.getCode(artifact), args);
        assertLe(initcode.length, MAX_INITCODE, "module initcode above EIP-3860");
        deployed = _deployViaNick(keccak256(bytes(artifact)), initcode);
        assertGt(deployed.code.length, 0, "module runtime is empty");
        assertLe(deployed.code.length, MAX_RUNTIME, "module runtime above EIP-170");
    }

    function _checkTable(address table, bytes memory rules) private view {
        assertEq(table.code, bytes.concat(hex"00", rules), "rule table runtime");
        assertLe(table.code.length, MAX_RUNTIME, "rule table runtime above EIP-170");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Boundary pairs through Nick's factory, the path every component takes on chain (spec §5.1, lines 916-920)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A runtime of exactly 24,576 B deploys in every profile.
    function test_EIP170_runtime24576_deploys() public {
        address deployed = _deployViaNick(bytes32(uint256(1)), _initcodeReturning(MAX_RUNTIME));
        assertEq(deployed.code.length, MAX_RUNTIME, "deployed runtime length");
    }

    /// @notice A runtime of 24,576 + 1 B deploys in the default profile: forge 1.7.1 does not enforce EIP-170 there,
    /// which is why the tests make no size claim. Under foundry.osaka.toml the test step raises the limit:
    /// the outcome is only recorded, and the size claim stays with the build step.
    function test_EIP170_runtime24577_defaultDeploys_osakaRecorded() public {
        // Twin one byte smaller on the same path: a difference below can only come from the extra byte.
        _deployViaNick(bytes32(uint256(2)), _initcodeReturning(MAX_RUNTIME));

        bytes32 salt = bytes32(uint256(3));
        bytes memory initcode = _initcodeReturning(MAX_RUNTIME + 1);
        if (!osakaProfile) {
            address deployed = _deployViaNick(salt, initcode);
            assertEq(deployed.code.length, MAX_RUNTIME + 1, "default profile: oversize runtime deployed");
        } else {
            _recordViaNick("runtime24577", salt, initcode);
        }
    }

    /// @notice An initcode of exactly 49,152 B deploys in every profile.
    function test_EIP3860_initcode49152_deploys() public {
        address deployed = _deployViaNick(bytes32(uint256(4)), _paddedInitcode(MAX_INITCODE));
        assertEq(deployed.code.length, 1, "deployed runtime length");
    }

    /// @notice An initcode of 49,152 + 1 B deploys in the default profile; under foundry.osaka.toml the outcome is
    /// only recorded.
    function test_EIP3860_initcode49153_defaultDeploys_osakaRecorded() public {
        // Twin one byte smaller on the same path: a difference below can only come from the extra byte.
        _deployViaNick(bytes32(uint256(5)), _paddedInitcode(MAX_INITCODE));

        bytes32 salt = bytes32(uint256(6));
        bytes memory initcode = _paddedInitcode(MAX_INITCODE + 1);
        if (!osakaProfile) {
            address deployed = _deployViaNick(salt, initcode);
            assertEq(deployed.code.length, 1, "default profile: oversize initcode deployed");
        } else {
            _recordViaNick("initcode49153", salt, initcode);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------------

    /// @dev Creation code that returns `n` zero bytes as runtime: PUSH2 n, PUSH1 0, RETURN. Fresh memory is zero, and
    /// a runtime starting with 0x00 is not refused by EIP-3541.
    function _initcodeReturning(uint256 n) private pure returns (bytes memory) {
        require(n <= type(uint16).max, "runtime length does not fit PUSH2");
        return abi.encodePacked(hex"61", uint16(n), hex"6000f3");
    }

    /// @dev Creation code of exactly `len` bytes that returns a one-byte runtime: PUSH1 1, PUSH1 0, RETURN, followed
    /// by zero padding that never executes.
    function _paddedInitcode(uint256 len) private pure returns (bytes memory code) {
        bytes memory head = hex"60016000f3";
        require(len >= head.length, "initcode shorter than its head");
        code = new bytes(len);
        for (uint256 i; i < head.length; ++i) {
            code[i] = head[i];
        }
    }

    /// @dev Deploys through Nick and checks the returned address against the CREATE2 recipe.
    function _deployViaNick(bytes32 salt, bytes memory initcode) private returns (address deployed) {
        address expected = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        assertEq(expected.code.length, 0, "CREATE2 target already has code");
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(salt, initcode));
        assertTrue(ok, "Nick deployment reverted");
        assertEq(ret.length, 20, "Nick returndata length");
        deployed = address(bytes20(ret));
        assertEq(deployed, expected, "Nick deployed at another address");
    }

    /// @dev Tries the deployment through Nick and logs the outcome without asserting it. The empty target
    /// beforehand rules out a collision.
    function _recordViaNick(string memory label, bytes32 salt, bytes memory initcode) private {
        address expected = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        assertEq(expected.code.length, 0, "CREATE2 target already has code");
        (bool ok,) = NICK.call(abi.encodePacked(salt, initcode));
        console.log(
            string.concat(
                "G-OSAKA step 2 ",
                label,
                " call_ok=",
                vm.toString(ok),
                " deployed_len=",
                vm.toString(expected.code.length)
            )
        );
    }

    function testFuzz_configRequiresExactFinalComponent(bytes32 directory, bytes1 extra, uint8 cut) public pure {
        _assertConfigComponent(DEFAULT_CONFIG, OSAKA_CONFIG, directory, extra, cut);
        _assertConfigComponent(OSAKA_CONFIG, DEFAULT_CONFIG, directory, extra, cut);
    }

    function _assertConfigComponent(string memory name, string memory other, bytes32 directory, bytes1 extra, uint8 cut)
        private
        pure
    {
        bytes memory prefix = abi.encodePacked("/", other, "/", directory);
        string memory path = string(abi.encodePacked(prefix, "/", name));

        assertTrue(_isConfig(name, name), "bare name");
        assertTrue(_isConfig(path, name), "exact final component");
        assertFalse(_isConfig(path, other), "earlier component");

        if (extra == bytes1("/")) extra = bytes1("x");
        _assertUnknownConfig(abi.encodePacked(prefix, "/", extra, name));
        _assertUnknownConfig(abi.encodePacked(path, extra));
        _assertUnknownConfig(abi.encodePacked(path, "/"));
        _assertUnknownConfig(abi.encodePacked(prefix, "\\", name));

        bytes memory filename = bytes(name);
        bytes memory truncated = new bytes(uint256(cut) % filename.length);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = filename[i];
        }
        _assertUnknownConfig(abi.encodePacked(prefix, "/", truncated));
    }

    function _assertUnknownConfig(bytes memory candidate) private pure {
        string memory config = string(candidate);
        assertFalse(_isConfig(config, DEFAULT_CONFIG), "unexpected default match");
        assertFalse(_isConfig(config, OSAKA_CONFIG), "unexpected Osaka match");
    }

    /// @dev True when `config` is `name` itself or a path whose last component is exactly `name`.
    function _isConfig(string memory config, string memory name) private pure returns (bool) {
        bytes memory path = bytes(config);
        bytes memory file = bytes(name);
        if (path.length < file.length) return false;
        uint256 start = path.length - file.length;
        if (start != 0 && path[start - 1] != "/") return false;
        for (uint256 i; i < file.length; ++i) {
            if (path[start + i] != file[i]) return false;
        }
        return true;
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}

/// @dev Measure the deployed shell itself. The compiler's nominal runtime is replaced by its constructor.
contract Glaux7851SizeTest is CoreTestBase {
    function _bounded(string memory artifact, bytes memory args) private returns (address deployed) {
        uint256 init = vm.getCode(artifact).length + args.length;
        assertLe(init, 49_152);
        deployed = deployCode(artifact, args);
        assertGt(deployed.code.length, 0);
        assertLe(deployed.code.length, 24_576);
        console.log(artifact, deployed.code.length, init);
    }

    function test_EIP170_EIP3860_sameAddress() public {
        address anchor = clone(bytes32("anchor"));
        assertEq(anchor.code.length, 52);
        _bounded("Glaux7851Migration.sol:Glaux7851ShellCode", "");
        address vouch = _bounded("Glaux8151VouchModule.sol:Glaux8151VouchModule", abi.encode(V, V.codehash));
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        address logic =
            _bounded("Glaux7851Migration.sol:Glaux7851Migration", abi.encode(IMPL, C, anchor, vouch, predicted));
        address shell = _bounded("Glaux7851Migration.sol:Glaux7851Shell", abi.encode(logic, anchor));
        assertEq(shell.code.length, 127);
        assertEq(shell, predicted);
        address base = vm.deployCode("GlauxPqAccountFactsLens.sol:GlauxPqAccountFactsLens", abi.encode(IMPL));
        _bounded("Glaux7851AccountFactsLens.sol:Glaux7851AccountFactsLens", abi.encode(base, vouch.codehash));
    }
}

/// @dev Keep these deployments in a separate suite so the size harness also fits under Osaka.
contract GlauxFragmentSizeTest is Test {
    function _deployModule(string memory artifact, bytes memory args) private returns (address deployed) {
        assertLe(vm.getCode(artifact).length + args.length, 49_152, "initcode above EIP-3860");
        deployed = deployCode(artifact, args);
        assertGt(deployed.code.length, 0, "empty runtime");
        assertLe(deployed.code.length, 24_576, "runtime above EIP-170");
    }

    function test_EIP170_EIP3860_fragmentVerifiers() public {
        _deployModule("GlauxLeanSphincs160Verifier.sol:LeanSphincs160", "");
        _deployModule("GlauxLeanSphincs160Verifier.sol:GlauxLeanSphincs160Verifier", "");
        _deployModule("GlauxCalendarShrincsVerifier.sol:GlauxCalendarShrincsVerifier", "");
    }

    function test_EIP170_EIP3860_defiSessionValidator() public {
        _deployModule("GlauxDefiSessionValidator.sol:GlauxDefiSessionValidator", "");
    }

    function test_EIP170_EIP3860_coaValidator() public {
        address standIn = address(this);
        bytes32 runtimeHash = standIn.codehash;
        _deployModule(
            "GlauxCoA7579Validator.sol:GlauxCoa7579Validator", abi.encode(standIn, runtimeHash, standIn, runtimeHash)
        );
    }

    /// @dev The production runtime binds the EntryPoint immutable. Its hash is independent of spending policy.
    function testRuntimeIdentity() public {
        FragmentAccount.Key[3] memory guardians;
        for (uint160 i; i < 3; ++i) {
            guardians[i] = FragmentAccount.Key(bytes20("guardian"), bytes20(i + 1));
        }
        FragmentAccount.FragmentKey[] memory roots = new FragmentAccount.FragmentKey[](1);
        roots[0] = FragmentAccount.FragmentKey(
            bytes20("calendar"), 0, bytes20("root"), FragmentAccount.Key(bytes20("fallback"), bytes20("backup"))
        );
        FragmentAccount.Policy[] memory policies = new FragmentAccount.Policy[](1);
        FragmentAccount.Limits memory limits = FragmentAccount.Limits(1 ether, 2 ether);
        policies[0] = FragmentAccount.Policy(
            address(0), 1 days, keccak256(abi.encodePacked(address(0), address(this))), limits, limits
        );
        string memory artifact = "GlauxCapabilityFragmentAccount.sol:GlauxCapabilityFragmentAccount";
        address first = _deployModule(artifact, abi.encode(address(0x4337), guardians, roots, policies));
        policies[0].epochDuration = 1 hours;
        address second = _deployModule(artifact, abi.encode(address(0x4337), guardians, roots, policies));
        assertEq(first.codehash, second.codehash);
    }
}
