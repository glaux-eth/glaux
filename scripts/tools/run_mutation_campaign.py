"""Deterministic mutation campaign over Solidity security checks.

Each mutant changes exactly one line of a source file. Removed lines are
blanked so line numbers stay stable. Every mutant names the targeted tests
that must kill it. The campaign:

1. validates the catalog against the tree: every original line occurs exactly
   once in its file, every killer contract and test exists;
2. copies the repository into a fresh temporary directory outside the tree
   (build outputs, caches and `.git` are not copied);
3. builds the artifact-only test fixtures, then runs every distinct killer command once on the unmodified copy
   (the baseline: each command exits 0 and reports a pass for every named test);
4. applies each mutant to the copy alone, runs its killer command, classifies
   the result and restores the file byte for byte;
5. removes the copy and checks that `src/`, `test/` and the build
   configuration of the real tree are unchanged.

A mutant is killed when its command exits nonzero with at least one failing
test, survived when the command passes, and invalid otherwise (a compiler
error, a timeout or no test reported). The campaign succeeds only at a 100%
kill rate. The catalog is the specification: no mutant is generated at random,
so two runs on the same tree give the same report.

Usage:
    python scripts/tools/run_mutation_campaign.py --check-catalog --scope all
    python scripts/tools/run_mutation_campaign.py [--scope SCOPE] [--only ID ...] [--json-out PATH] [--verbose]
"""

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

if not __package__:
    # Run as a file: make the repository root importable for the imports below.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.tools import cli  # noqa: E402

TOOL = "run_mutation_campaign"

#: Seconds allowed to one forge invocation.
DEFAULT_TIMEOUT = 1800
#: Return code that the forge runner reports for a timeout.
TIMEOUT_RC = 124

#: Names never copied, at any depth.
ANY_IGNORED = frozenset({".git", "node_modules", "__pycache__", ".pytest_cache", ".ruff_cache"})
#: Names never copied at the repository root: build outputs and local environments.
ROOT_IGNORED = frozenset({"out", "out-osaka", "cache", "broadcast", ".venv"})
#: Parts of the real tree whose content must be identical before and after a campaign.
FINGERPRINT_PATHS = ("src", "test", "foundry.toml", "foundry.osaka.toml", "remappings.txt")
#: Directories that forge tests write to (fs_permissions read-write); left out of the fingerprint.
FINGERPRINT_SKIP = ("test/gas/out", "test/vectors/solidity_out")
P256_ANCHOR = "test/base/P256Anchor.sol"
#: The code-hash gate and configuration that compute the GlauxChecks runtime pin, and the source holding the pin.
CHECKS_HASH_TOOL = ".github/tools/check_checks_hash.py"
CHECKS_HASH_CONFIG = ".github/tools/checks_hash_config.json"
CHECKS_PIN_SOURCE = "src/GlauxCold.sol"

_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TEST_RESULT = re.compile(r"^\[(PASS|FAIL)(?:: [^\r\n]*)?\] (\w+)\(", re.MULTILINE)


@dataclass(frozen=True)
class Mutant:
    """One single-line mutation of a Solidity source and the tests that must kill it."""

    mutant_id: str
    path: str
    original: str
    replacement: str
    guard: str
    test_path: str
    test_contracts: tuple[str, ...]
    test_names: tuple[str, ...]


@dataclass(frozen=True)
class Outcome:
    """The classified result of one mutant."""

    mutant_id: str
    status: str
    returncode: int
    detail: str


#: A runner executes forge with `args` in `cwd` and returns (return code, combined output).
Runner = Callable[[Sequence[str], Path], tuple[int, str]]


def _i(width: int, text: str) -> str:
    """Return `text` indented by `width` spaces, as it appears in the source."""
    return " " * width + text


POLICY = "src/modules/GlauxPqPolicyModule.sol"
DAILY = "src/modules/GlauxPqDailyModule.sol"
STARK = "src/modules/StarkBatchAggregator.sol"
STARK_V2 = "src/modules/StarkBatchAggregatorV2.sol"
FALCON = "src/modules/FalconSessionValidator.sol"
DEFI_SESSION = "src/modules/GlauxDefiSessionValidator.sol"
COA = "src/modules/GlauxCoA7579Validator.sol"
ADAPTER = "src/modules/Glaux7579Adapter.sol"
CLASSICAL_POLICY = "src/modules/GlauxClassicalPolicyModule.sol"
CLASSICAL_VALIDATOR = "src/modules/GlauxClassicalPolicyValidator.sol"
KEYSTORE_ANCHOR = "src/modules/GlauxKeystoreAnchor.sol"
L2_KEYSTORE = "src/modules/GlauxL2KeystoreAdapter.sol"
L1_HEADER = "src/modules/GlauxL1Header.sol"
OP_ORACLE = "src/modules/GlauxOpStackL1StateRootOracle.sol"
ARBITRUM_ORACLE = "src/modules/GlauxArbitrumL1StateRootOracle.sol"
STARK_VALIDATOR = "src/modules/GlauxStarkDailyValidator.sol"
DEEP_FRI = "src/modules/Poseidon2DeepFriBatchVerifier.sol"
FRI_VERIFIER = "src/modules/TransparentFriBatchVerifier.sol"
PQ_FACTS = "src/modules/GlauxPqAccountFactsLens.sol"
MIGRATION = "src/modules/Glaux7851Migration.sol"
VOUCH = "src/modules/Glaux8151VouchModule.sol"
CAPABILITY_ACCOUNT = "src/modules/GlauxCapabilityFragmentAccount.sol"
CALENDAR_VERIFIER = "src/modules/GlauxCalendarShrincsVerifier.sol"
LEAN_SPHINCS = "src/modules/GlauxLeanSphincs160Verifier.sol"
STAGIONI = "src/modules/GlauxStagioniEscrow.sol"

POLICY_TESTS = "test/modules/GlauxPqPolicyModule.t.sol"
DAILY_TESTS = "test/modules/GlauxPqDailyModule.t.sol"
STARK_TESTS = "test/modules/StarkBatchAggregatorProd.t.sol"
STARK_V2_TESTS = "test/modules/StarkBatchAggregatorV2.t.sol"
ADAPTER_TESTS = "test/modules/Glaux7579Adapter.t.sol"
DEFI_SESSION_TESTS = "test/modules/GlauxDefiSessionValidator.t.sol"
COA_TESTS = "test/modules/GlauxCoA7579Validator.t.sol"
ADAPTER_AGGREGATOR_TESTS = "test/modules/Glaux7579AdapterAggregator.t.sol"
CLASSICAL_POLICY_TESTS = "test/modules/GlauxClassicalPolicyModule.t.sol"
CLASSICAL_VALIDATOR_TESTS = "test/GlauxClassicalPolicyValidator.t.sol"
CLASSICAL_VALIDATOR_SECURITY_TESTS = "test/GlauxClassicalPolicyValidatorSecurity.t.sol"
KEYSTORE_TESTS = "test/modules/GlauxKeystoreL1L2.t.sol"
ORACLE_TESTS = "test/modules/GlauxL1StateRootOracles.t.sol"
STARK_VALIDATOR_TESTS = "test/modules/GlauxStarkDailyValidator.t.sol"
DEEP_FRI_TESTS = "test/modules/Poseidon2DeepFriBatchVerifier.t.sol"
FRI_VERIFIER_TESTS = "test/modules/TransparentFriBatchVerifier.t.sol"
PQ_FACTS_TESTS = "test/modules/GlauxPqAccountFactsLens.t.sol"
MIGRATION_TESTS = "test/modules/eip7851/Glaux7851Migration.t.sol"
VOUCH_TESTS = "test/modules/eip7851/Glaux8151Vouch.t.sol"
CAPABILITY_TESTS = "test/modules/GlauxCapabilityFragmentAccount.t.sol"
STAGIONI_TESTS = "test/modules/GlauxStagioniEscrow.t.sol"

CATALOG: tuple[Mutant, ...] = (
    # ------------------------------------------------------------------------------ GlauxPqPolicyModule
    Mutant(
        mutant_id="policy-freeze-spend-admit",
        path=POLICY,
        original=_i(8, "if (_frozen(epoch)) revert Frozen();"),
        replacement="",
        guard="an emergency freeze blocks spend admission and execution",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdQueueTest",),
        test_names=("test_emergencyFreezeBlocksSpendsButNotReserve", "test_freezeBetweenValidationAndExecution"),
    ),
    Mutant(
        mutant_id="policy-freeze-refreeze",
        path=POLICY,
        original=_i(12, "if (_frozen(epoch)) revert Frozen();"),
        replacement="",
        guard="a frozen epoch rejects actions at validation",
        test_path=POLICY_TESTS,
        test_contracts=("PolicyFeeValidationTest",),
        test_names=("test_frozenAndUnknownActionsRejectedAtValidation",),
    ),
    Mutant(
        mutant_id="policy-gas-hash-binding",
        path=POLICY,
        original=_i(8, "o.gasHash = gasHash;"),
        replacement=_i(8, "o.gasHash = bytes32(0);"),
        guard="the policy signature binds the UserOperation gas fields",
        test_path=POLICY_TESTS,
        test_contracts=("PolicyFeeValidationTest",),
        test_names=("test_gasTamperingInvalidatesPolicySignature",),
    ),
    Mutant(
        mutant_id="policy-allowlist-counterparty",
        path=POLICY,
        original=_i(8, "_find(table, leg.asset, leg.counterparty);"),
        replacement="",
        guard="large spends and revocations need a listed asset and counterparty",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdWindowTest", "GlauxPqPolicyModuleProdQueueTest"),
        test_names=(
            "test_revocationRequiresListedTokenAndSpender",
            "test_largeSpendRequiresListedTransfersAtProposalAndExecution",
        ),
    ),
    Mutant(
        mutant_id="policy-ticket-single-use",
        path=POLICY,
        original=_i(8, "_tstore(ticket, 0);"),
        replacement="",
        guard="a validation ticket is consumed by its execution",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdValidationTest",),
        test_names=("test_ticketBindsAccountEpochGenerationNonceAndCallData",),
    ),
    Mutant(
        mutant_id="policy-reserve-self-only",
        path=POLICY,
        original=_i(8, "if (msg.sender != address(this)) revert Unauthorized();"),
        replacement="",
        guard="reserve entry points accept the account itself only",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdFrameTest",),
        test_names=("test_reserveEntryPointsRejectForeignCallers",),
    ),
    Mutant(
        mutant_id="policy-zero-valid-until",
        path=POLICY,
        original=_i(8, "if (validUntil == 0 || !_verify(digest, authority, op.signature[6:])) return 1;"),
        replacement=_i(8, "if (!_verify(digest, authority, op.signature[6:])) return 1;"),
        guard="a zero validUntil is a signature failure",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdValidationTest",),
        test_names=("test_signatureFailuresReturnOne",),
    ),
    Mutant(
        mutant_id="policy-queue-delay",
        path=POLICY,
        original=_i(8, "if (block.timestamp < eta || block.timestamp > eta + EXPIRY) revert NotExecutable();"),
        replacement=_i(8, "if (block.timestamp > eta + EXPIRY) revert NotExecutable();"),
        guard="a queued large spend waits for its delay",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdQueueTest",),
        test_names=("test_largeSpendDelayQueueLifecycle",),
    ),
    Mutant(
        mutant_id="policy-fee-cap",
        path=POLICY,
        original=_i(12, "if (gas > budget || op.preVerificationGas > budget - gas) revert FeeCapExceeded();"),
        replacement="",
        guard="the signed fee ceiling covers every gas field",
        test_path=POLICY_TESTS,
        test_contracts=("GlauxPqPolicyModuleProdValidationTest",),
        test_names=("test_feeCeilingCoversEveryGasField",),
    ),
    # ------------------------------------------------------------------------------- GlauxPqDailyModule
    Mutant(
        mutant_id="daily-nonzero-key-id",
        path=DAILY,
        original=_i(
            8,
            "if (n < THRESHOLD || n > MAX_SIGNERS || keyIds[0] == bytes32(0)) revert InvalidSignerSet();",
        ),
        replacement=_i(8, "if (n < THRESHOLD || n > MAX_SIGNERS) revert InvalidSignerSet();"),
        guard="the signer set rejects a zero key id",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleConfigTest",),
        test_names=("test_signerSetRules",),
    ),
    Mutant(
        mutant_id="daily-signers-self-only",
        path=DAILY,
        original=_i(8, "if (msg.sender != address(this)) revert Unauthorized();"),
        replacement="",
        guard="the signer set is replaced by the account itself only",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleConfigTest",),
        test_names=("test_signerSetRules",),
    ),
    Mutant(
        mutant_id="daily-gas-hash-binding",
        path=DAILY,
        original=_i(8, "a.gasHash = c.gasHash;"),
        replacement=_i(8, "a.gasHash = bytes32(0);"),
        guard="the daily signature binds the UserOperation gas fields",
        test_path=DAILY_TESTS,
        test_contracts=("DailyFeeAndTargetTest",),
        test_names=("test_gasTamperingInvalidatesDailySignature",),
    ),
    Mutant(
        mutant_id="daily-ticket-single-use",
        path=DAILY,
        original=_i(8, "_tstore(ticket, 0);"),
        replacement="",
        guard="a validation ticket is consumed by its execution",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleFrameTest",),
        test_names=("test_ticketBindsAccountEpochGenerationNonceAndCalls",),
    ),
    Mutant(
        mutant_id="daily-signed-limit",
        path=DAILY,
        original=_i(16, "leg.amount > limits[s].maxAmount - used[s]"),
        replacement=_i(16, "false"),
        guard="a spend stays within its signed per-token limit",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdPolicyTest",),
        test_names=("test_signedLimitsIntersectInstalledRules",),
    ),
    Mutant(
        mutant_id="daily-installed-rule-limit",
        path=DAILY,
        original=_i(20, "|| leg.amount > table[_findRule(table, leg)].maxAmount - used[s]"),
        replacement=_i(20, "|| false"),
        guard="a spend stays within the installed rule limit",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdPolicyTest",),
        test_names=("test_signedLimitsIntersectInstalledRules",),
    ),
    Mutant(
        mutant_id="daily-period-cap",
        path=DAILY,
        original=_i(8, "if (leg.amount > cap - spent) revert PeriodLimitExceeded();"),
        replacement="",
        guard="the per-period budget is enforced",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdPolicyTest",),
        test_names=("test_periodBudgetsAreSharedPerTokenAndReset",),
    ),
    Mutant(
        mutant_id="daily-aggregator-pin",
        path=DAILY,
        original=_i(12, "if (!GlauxState.admissible(AGGREGATOR, AGGREGATOR_HASH)) return 1;"),
        replacement="",
        guard="an aggregator that loses its pinned code fails closed",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdTest",),
        test_names=("test_aggregatorLosingAdmissibilityFailsClosed",),
    ),
    Mutant(
        mutant_id="daily-signer-root-binding",
        path=DAILY,
        original=_i(
            8,
            "if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH) || keccak256(abi.encode(keyIds)) != root)"
            " return false;",
        ),
        replacement=_i(8, "if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH)) return false;"),
        guard="the presented signer set matches the installed signer root",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdTest",),
        test_names=("test_directSignatureFailuresReturnOne",),
    ),
    Mutant(
        mutant_id="daily-fee-cap",
        path=DAILY,
        original=_i(12, "if (gas > budget || op.preVerificationGas > budget - gas) revert FeeCapExceeded();"),
        replacement="",
        guard="the signed fee ceiling covers every gas field",
        test_path=DAILY_TESTS,
        test_contracts=("GlauxPqDailyModuleProdPolicyTest",),
        test_names=("test_feeCeilingCoversEveryGasField",),
    ),
    # ------------------------------------------------------------------------------ StarkBatchAggregator
    Mutant(
        mutant_id="stark-constructor-scheme",
        path=STARK,
        original=_i(
            8,
            "if (schemeId_ != SCHEME_ID_SLH_DSA && schemeId_ != SCHEME_ID_P2SPX)"
            " revert UnsupportedScheme(schemeId_);",
        ),
        replacement="",
        guard="the aggregator only accepts supported signature schemes",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdConstructorTest",),
        test_names=("test_constructorPinsSupportedSchemesOnly",),
    ),
    Mutant(
        mutant_id="stark-duplicate-batch",
        path=STARK,
        original=_i(8, "if (batches[headerHash].opCount != 0) return headerHash;"),
        replacement="",
        guard="a batch header registers once, before any proof verification",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdSubmissionTest",),
        test_names=("test_duplicateReturnsBeforeProofVerification",),
    ),
    Mutant(
        mutant_id="stark-nonzero-key-id",
        path=STARK,
        original=_i(
            8,
            "if (s.keyIds[0] == bytes32(0) || (s.keyIds.length == 2 && s.keyIds[0] >= s.keyIds[1]))"
            " revert InvalidKeySet();",
        ),
        replacement=_i(8, "if (s.keyIds.length == 2 && s.keyIds[0] >= s.keyIds[1]) revert InvalidKeySet();"),
        guard="the key set rejects a zero key id",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_keySetShape",),
    ),
    Mutant(
        mutant_id="stark-strict-key-order",
        path=STARK,
        original=_i(
            8,
            "if (s.keyIds[0] == bytes32(0) || (s.keyIds.length == 2 && s.keyIds[0] >= s.keyIds[1]))"
            " revert InvalidKeySet();",
        ),
        replacement=_i(
            8,
            "if (s.keyIds[0] == bytes32(0) || (s.keyIds.length == 2 && s.keyIds[0] > s.keyIds[1]))"
            " revert InvalidKeySet();",
        ),
        guard="two key ids are strictly ascending, so never equal",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_keySetShape",),
    ),
    Mutant(
        mutant_id="stark-expected-header",
        path=STARK,
        original=_i(8, "if (bound && s.headerHash != expected) revert HeaderHashMismatch();"),
        replacement="",
        guard="a bound signature names the expected batch header",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_headerBinding",),
    ),
    Mutant(
        mutant_id="stark-valid-until",
        path=STARK,
        original=_i(8, "if (s.validUntil != rec.validUntil) revert ValidUntilMismatch();"),
        replacement="",
        guard="the signature expiry equals the registered batch expiry",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_batchRecordAndScheme",),
    ),
    Mutant(
        mutant_id="stark-leaf-index-range",
        path=STARK,
        original=_i(8, "if (s.leafIndex >= rec.opCount) revert LeafIndexOutOfRange();"),
        replacement="",
        guard="the leaf index lies inside the registered batch",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_batchRecordAndScheme",),
    ),
    Mutant(
        mutant_id="stark-header-chain-id",
        path=STARK,
        original=_i(8, "if (h.chainId != block.chainid) revert InvalidHeader(2);"),
        replacement="",
        guard="a batch header is bound to the current chain",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdSubmissionTest",),
        test_names=("test_headerFieldGuards",),
    ),
    Mutant(
        mutant_id="stark-exact-true-verdict",
        path=STARK,
        original=_i(12, "accepted := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))"),
        replacement=_i(12, "accepted := ok"),
        guard="only an exact 32-byte true verdict registers a batch",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdSubmissionTest",),
        test_names=("test_onlyAnExactTrueVerdictRegisters",),
    ),
    Mutant(
        mutant_id="stark-verifier-pin",
        path=STARK,
        original=_i(8, "if (!GlauxState.admissible(address(VERIFIER), VERIFIER_HASH)) revert VerifierUnavailable();"),
        replacement="",
        guard="a verifier whose code changed fails closed",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdSubmissionTest",),
        test_names=("test_verifierCodeChangeFailsClosed",),
    ),
    Mutant(
        mutant_id="stark-merkle-root",
        path=STARK,
        original=_i(8, "if (node != rec.merkleBatchRoot) revert MerkleRootMismatch();"),
        replacement="",
        guard="the Merkle path reaches the registered batch root",
        test_path=STARK_TESTS,
        test_contracts=("StarkProdVerificationTest",),
        test_names=("test_rootBindsPathIndexAndKeys",),
    ),
    # ---------------------------------------------------------------------------- StarkBatchAggregatorV2
    Mutant(
        mutant_id="stark-v2-duplicate-batch",
        path=STARK_V2,
        original=_i(8, "if (batches[headerHash].opCount != 0) revert BatchAlreadySubmitted(headerHash);"),
        replacement=_i(8, "if (batches[headerHash].opCount != 0) return headerHash;"),
        guard="a repeated header reverts before proof verification",
        test_path=STARK_V2_TESTS,
        test_contracts=("StarkV2SubmissionTest",),
        test_names=("test_duplicateBatchRejectedBeforeProofVerification",),
    ),
    Mutant(
        mutant_id="stark-v2-public-input",
        path=STARK_V2,
        original=_i(8, "return keccak256(abi.encode(header));"),
        replacement=_i(8, "return keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))));"),
        guard="the verifier receives the hash of the header alone",
        test_path=STARK_V2_TESTS,
        test_contracts=("StarkV2VectorsTest",),
        test_names=("test_headerHashAndPublicInputs",),
    ),
    Mutant(
        mutant_id="stark-v2-leaf-tag",
        path=STARK_V2,
        original=_i(4, 'bytes32 public constant OP_TAG_V2 = keccak256("glaux.stark.op.v2");'),
        replacement=_i(4, 'bytes32 public constant OP_TAG_V2 = keccak256("glaux.stark.op.v1");'),
        guard="the operation leaf uses the v2 domain",
        test_path=STARK_V2_TESTS,
        test_contracts=("StarkV2VectorsTest",),
        test_names=("test_leafCommitsToTheGoldenDigest",),
    ),
    Mutant(
        mutant_id="stark-v2-scheme",
        path=STARK_V2,
        original=_i(4, "uint8 public constant SCHEME_ID = 1;"),
        replacement=_i(4, "uint8 public constant SCHEME_ID = 3;"),
        guard="the daily validator reads the SLH-DSA scheme from the enveloped aggregator",
        test_path=STARK_V2_TESTS,
        test_contracts=("StarkV2DailyValidatorTest",),
        test_names=("test_dailyValidatorPairsWithTheEnvelopedAggregator",),
    ),
    Mutant(
        mutant_id="stark-v2-dirty-high-bits",
        path=STARK_V2,
        original=_i(8, ") revert MalformedSignature(7);"),
        replacement=_i(8, ") revert MalformedSignature(6);"),
        guard="dirty static words have a distinct decoding error after the adapter envelope",
        test_path=STARK_V2_TESTS,
        test_contracts=("StarkV2EncodingTest",),
        test_names=("test_nonCanonicalEnvelopedSignaturesRejected",),
    ),
    # ---------------------------------------------------------------------------- FalconSessionValidator
    Mutant(
        mutant_id="falcon-permission-allowlist",
        path=FALCON,
        original=_i(
            12,
            "if (!permissions[keccak256(abi.encode(key, item.target, bytes4(item.callData)))][msg.sender])"
            " return false;",
        ),
        replacement="",
        guard="a session call needs an allowlisted target and selector",
        test_path=ADAPTER_TESTS,
        test_contracts=("FalconPolicyTest",),
        test_names=("testChecksSelectorTargetSignatureAndVerifierPin",),
    ),
    Mutant(
        mutant_id="falcon-session-spend-limit",
        path=FALCON,
        original=_i(16, "|| valueSpent > s.perTx - maxGasCost || valueSpent > s.total - s.spent - reserved"),
        replacement=_i(16, "|| false"),
        guard="execution rechecks the per-transaction and total session value",
        test_path=ADAPTER_TESTS,
        test_contracts=("FalconPolicyTest",),
        test_names=("testExecutionRechecksRemainingValueAndExpiry",),
    ),
    Mutant(
        mutant_id="falcon-gas-reservation",
        path=FALCON,
        original=_i(8, "reservedGas[key][msg.sender] += cost;"),
        replacement="",
        guard="validation reserves the maximum gas cost against the session budget",
        test_path=ADAPTER_TESTS,
        test_contracts=("FalconPolicyTest",),
        test_names=("testSessionStorageFollowsErc7562AssociatedSlot",),
    ),
    Mutant(
        mutant_id="falcon-verifier-pin",
        path=FALCON,
        original=_i(8, "if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH)) return 1;"),
        replacement="",
        guard="a verifier whose code changed fails closed",
        test_path=ADAPTER_TESTS,
        test_contracts=("FalconPolicyTest",),
        test_names=("testChecksSelectorTargetSignatureAndVerifierPin",),
    ),
    # ---------------------------------------------------------------------- GlauxDefiSessionValidator
    Mutant(
        mutant_id="defi-session-allowlist",
        path=DEFI_SESSION,
        original=_i(
            12,
            "if (!permissions[_permissionKey(key, item.target, bytes4(item.callData))][msg.sender]) return (false, 0);",
        ),
        replacement="",
        guard="a session permission must match both the target and the selector",
        test_path=DEFI_SESSION_TESTS,
        test_contracts=("GlauxDefiSessionPolicyTest",),
        test_names=("test_nonAllowlistedTargetRejected", "test_nonAllowlistedSelectorRejected"),
    ),
    Mutant(
        mutant_id="defi-session-delegated-target",
        path=DEFI_SESSION,
        original=_i(8, "return prefix != 0xef0100;"),
        replacement=_i(8, "return true;"),
        guard="an allowlisted contract that acquires an EIP-7702 delegation cannot be called",
        test_path=DEFI_SESSION_TESTS,
        test_contracts=("GlauxDefiSessionPolicyTest",),
        test_names=("test_delegatedTargetRejectedAfterPermissionWasGranted",),
    ),
    Mutant(
        mutant_id="defi-session-lifetime-value",
        path=DEFI_SESSION,
        original=_i(8, "uint256 available = s.maxTotalWei - s.spentWei - fee;"),
        replacement=_i(8, "uint256 available = s.maxTotalWei - fee;"),
        guard="execution enforces the remaining session budget across a bundle",
        test_path=DEFI_SESSION_TESTS,
        test_contracts=("GlauxDefiSessionEntryPointTest",),
        test_names=("test_bundleRechecksLifetimeValueAfterBothOpsValidate",),
    ),
    Mutant(
        mutant_id="defi-session-lifetime-calls",
        path=DEFI_SESSION,
        original=_i(8, "if (calls.length > s.maxCalls - s.callsUsed) return (false, 0);"),
        replacement="",
        guard="zero-value calls debit the remaining session call count",
        test_path=DEFI_SESSION_TESTS,
        test_contracts=("GlauxDefiSessionEntryPointTest",),
        test_names=("test_bundleRechecksLifetimeCallsBeforeExecution",),
    ),
    Mutant(
        mutant_id="defi-session-ticket-generation",
        path=DEFI_SESSION,
        original=_i(8, "if (uint256(key) != validatedKey) revert StateChanged();"),
        replacement="",
        guard="a pending ticket cannot authorize a replacement session using the same ID",
        test_path=DEFI_SESSION_TESTS,
        test_contracts=("GlauxDefiSessionExecutionTest",),
        test_names=(
            "test_frozenTicketCannotAuthorizeReplacementSessionAfterUnfreeze",
            "test_pendingTicketCannotAuthorizeSessionAfterHookReinstall",
        ),
    ),
    # ----------------------------------------------------------------------------------- Glaux7579Adapter
    Mutant(
        mutant_id="adapter-aggregator-registration",
        path=ADAPTER,
        original=_i(8, "if (t.aggregator != address(0) && !_aggregatorOk(f.ns, t.aggregator)) revert Unauthorized();"),
        replacement="",
        guard="validation names only a registered live aggregator",
        test_path=ADAPTER_AGGREGATOR_TESTS,
        test_contracts=("AdapterAggregatorUnitTest",),
        test_names=("test_validationNamesOnlyARegisteredLiveAggregator",),
    ),
    Mutant(
        mutant_id="adapter-self-target",
        path=ADAPTER,
        original=_i(12, "if (calls[i].target == account) revert SelfTarget();"),
        replacement="",
        guard="a module batch never calls the account itself",
        test_path=ADAPTER_TESTS,
        test_contracts=("AdapterExecutionTest",),
        test_names=("testBatchCanonicalitySelfTargetAndTryEventLayout",),
    ),
    Mutant(
        mutant_id="adapter-reentrancy-guard",
        path=ADAPTER,
        original=_i(8, "if (_tload(GUARD) != 0) revert Reentrant();"),
        replacement="",
        guard="module callbacks cannot reenter state-changing entry points",
        test_path=ADAPTER_TESTS,
        test_contracts=("AdapterCallbackTest",),
        test_names=("testBootstrapMarkerAndReadOnlyIntrospectionDuringInstall",),
    ),
    Mutant(
        mutant_id="adapter-ticket-required",
        path=ADAPTER,
        original=_i(8, "if (count == 0) revert InvalidTicket();"),
        replacement="",
        guard="execution needs a live validation ticket",
        test_path=ADAPTER_TESTS,
        test_contracts=("AdapterExecutionTest",),
        test_names=("testNativeExecuteAndWrappedExecuteShareHookEncoding",),
    ),
    # ----------------------------------------------------------------------- GlauxClassicalPolicyModule
    Mutant(
        mutant_id="classical-policy-freeze-gate",
        path=CLASSICAL_POLICY,
        original=_i(8, "if (frozen) revert Frozen();"),
        replacement="",
        guard="a frozen classical policy module blocks non-revocation execution",
        test_path=CLASSICAL_POLICY_TESTS,
        test_contracts=("ClassicalPolicyQueueTest",),
        test_names=("test_freezeAfterValidationBlocksProposalExecution",),
    ),
    # -------------------------------------------------------------------- GlauxClassicalPolicyValidator
    Mutant(
        mutant_id="classical-validator-root-lock",
        path=CLASSICAL_VALIDATOR,
        original=_i(8, "if (_accountState(msg.sender) & G.LOCK == 0) _fail(uint32(Unauthorized.selector));"),
        replacement=_i(8, "_accountState(msg.sender);"),
        guard="policy administration requires the account's root lock",
        test_path=CLASSICAL_VALIDATOR_TESTS,
        test_contracts=("GlauxClassicalPolicyValidatorGuardTest",),
        test_names=("test_targetScreenAndRootLock",),
    ),
    Mutant(
        mutant_id="classical-validator-install-generation",
        path=CLASSICAL_VALIDATOR,
        original=_i(8, "if (gen == 0 || (st & G.LOCK == 0 && !_installed(msg.sender, tag))) {"),
        replacement=_i(8, "if (st & G.LOCK == 0 && !_installed(msg.sender, tag)) {"),
        guard="validator and hook installation require a nonzero adapter generation",
        test_path=CLASSICAL_VALIDATOR_TESTS,
        test_contracts=("GlauxClassicalPolicyValidatorTest",),
        test_names=("test_installContextAndUpgradedRefusal",),
    ),
    Mutant(
        mutant_id="classical-validator-emergency-fee",
        path=CLASSICAL_VALIDATOR,
        original=_i(12, "uint256 spent = fw.spentWei;"),
        replacement=_i(12, "uint256 spent = fw.spentWei + (emergency ? vs.opFee.spentWei : 0);"),
        guard="operator fees cannot consume the guardian's emergency fee budget",
        test_path=CLASSICAL_VALIDATOR_SECURITY_TESTS,
        test_contracts=("GlauxClassicalPolicyValidatorEntryPointTest",),
        test_names=("test_guardianAfterRevertingOperatorExecution",),
    ),
    Mutant(
        mutant_id="classical-validator-defense-replay",
        path=CLASSICAL_VALIDATOR,
        original=_i(8, "usedDefenses[hash] = true;"),
        replacement="",
        guard="a direct guardian freeze or cancellation signature can be used only once",
        test_path=CLASSICAL_VALIDATOR_SECURITY_TESTS,
        test_contracts=("GlauxClassicalPolicyValidatorDefenseTest",),
        test_names=("test_directFreezeReplayAfterUnfreeze", "test_directCancelReplayAfterRequeue"),
    ),
    Mutant(
        mutant_id="classical-validator-erc1271",
        path=CLASSICAL_VALIDATOR,
        original=_i(8, "return 0xffffffff;"),
        replacement=_i(8, "return 0x1626ba7e;"),
        guard="the policy validator rejects ERC-1271 signatures",
        test_path=CLASSICAL_VALIDATOR_TESTS,
        test_contracts=("GlauxClassicalPolicyValidatorTest",),
        test_names=("test_metadataAndTags",),
    ),
    # ------------------------------------------------------------------------------ GlauxKeystoreAnchor
    Mutant(
        mutant_id="keystore-anchor-live-state",
        path=KEYSTORE_ANCHOR,
        original=_i(8, "if (account.code.length != 0) _requireLiveState(account, s);"),
        replacement="",
        guard="an existing clone must match the birth mode and reserve",
        test_path=KEYSTORE_TESTS,
        test_contracts=("GlauxKeystoreAnchorLiveTest",),
        test_names=("test_liveRotatedReserveRejectsBirthConsent",),
    ),
    Mutant(
        mutant_id="keystore-anchor-sequential-epoch",
        path=KEYSTORE_ANCHOR,
        original=_i(8, "if (uint256(update.newEpoch) != uint256(r.revocationEpoch) + 1) revert NonSequentialEpoch();"),
        replacement="",
        guard="checkpoint updates advance the revocation epoch strictly by one",
        test_path=KEYSTORE_TESTS,
        test_contracts=("GlauxKeystoreAnchorStepTest",),
        test_names=("test_replayAndEpochOrderRevert",),
    ),
    # ---------------------------------------------------------------------------- GlauxL2KeystoreAdapter
    Mutant(
        mutant_id="l2-keystore-mirror-block",
        path=L2_KEYSTORE,
        original=_i(
            8, "return (m.pqRoot, m.revocationEpoch, m.modePq, m.checkpointHash, m.updatedAt, m.l1BlockNumber);"
        ),
        replacement=_i(8, "return (m.pqRoot, m.revocationEpoch, m.modePq, m.checkpointHash, m.updatedAt, 0);"),
        guard="the freshness view returns the L1 height of the proven checkpoint",
        test_path=KEYSTORE_TESTS,
        test_contracts=("GlauxL2KeystoreAdapterFlowTest",),
        test_names=("test_endToEndAnchorToMirror",),
    ),
    Mutant(
        mutant_id="l2-keystore-monotonic-epoch",
        path=L2_KEYSTORE,
        original=_i(8, "if (opening.revocationEpoch < m.revocationEpoch) revert StaleCheckpoint();"),
        replacement="",
        guard="L2 mirror sync rejects stale or rollback revocation epochs",
        test_path=KEYSTORE_TESTS,
        test_contracts=("GlauxL2KeystoreAdapterFlowTest",),
        test_names=("test_staleAndRollbackEpochsRevert",),
    ),
    # ------------------------------------------------------------------------------ L1 oracles and header
    Mutant(
        mutant_id="l1-header-zero-root",
        path=L1_HEADER,
        original=_i(8, "if (field < MIN_FIELDS || stateRoot == bytes32(0)) revert InvalidHeader();"),
        replacement=_i(8, "if (field < MIN_FIELDS) revert InvalidHeader();"),
        guard="execution headers must carry a nonzero state root",
        test_path=ORACLE_TESTS,
        test_contracts=("GlauxL1HeaderTest",),
        test_names=("test_missingFieldsAndInvalidRoots",),
    ),
    Mutant(
        mutant_id="op-oracle-origin-hash",
        path=OP_ORACLE,
        original=_i(8, "if (uint256(blockHash) != _read(IL1Block.hash.selector)) revert HeaderHashMismatch();"),
        replacement="",
        guard="the cached OP header must hash to the current L1 origin's hash",
        test_path=ORACLE_TESTS,
        test_contracts=("GlauxOpStackOracleTest",),
        test_names=("test_originAuthenticatesHashNumberAndTimestamp",),
    ),
    Mutant(
        mutant_id="arbitrum-oracle-pusher-alias",
        path=ARBITRUM_ORACLE,
        original=_i(8, "if (msg.sender != L1_PUSHER_ALIAS) revert UnauthorizedSender();"),
        replacement="",
        guard="only the pinned L1 pusher alias can deliver an L1 block hash",
        test_path=ORACLE_TESTS,
        test_contracts=("GlauxArbitrumOracleTest",),
        test_names=("test_receiveRejectsNonAliasInvalidAndConflictingHashes",),
    ),
    Mutant(
        mutant_id="arbitrum-pusher-blockhash",
        path=ARBITRUM_ORACLE,
        original=_i(8, "if (blockHash == 0) revert UnavailableBlockHash();"),
        replacement="",
        guard="the L1 pusher rejects unavailable block hashes",
        test_path=ORACLE_TESTS,
        test_contracts=("GlauxArbitrumPusherTest",),
        test_names=("test_pusherRejectsNoCodeAndUnavailableBlockHash",),
    ),
    # ------------------------------------------------------------------------- GlauxStarkDailyValidator
    Mutant(
        mutant_id="stark-validator-constructor-scheme",
        path=STARK_VALIDATOR,
        original=_i(
            8,
            "if (schemeId != SCHEME_ID_SLH_DSA && schemeId != SCHEME_ID_P2SPX)"
            " revert InvalidConfiguration();",
        ),
        replacement="",
        guard="the validator rejects an aggregator with an unsupported scheme",
        test_path=STARK_VALIDATOR_TESTS,
        test_contracts=("StarkDailyConstructorTest",),
        test_names=("test_constructorRejectsUnsupportedSchemes",),
    ),
    Mutant(
        mutant_id="stark-validator-strict-order",
        path=STARK_VALIDATOR,
        original=_i(16, "if (id <= previous) revert InvalidSignerSet();"),
        replacement="",
        guard="daily signer set key IDs are strictly sorted without duplicates",
        test_path=STARK_VALIDATOR_TESTS,
        test_contracts=("StarkDailySignerSetTest",),
        test_names=("test_invalidSignerSetsAreRejectedOnInstallAndOnRotation",),
    ),
    # ---------------------------------------------------------------------- TransparentFriBatchVerifier
    Mutant(
        mutant_id="fri-merkle-root-check",
        path=FRI_VERIFIER,
        original=_i(16, "if (_root(data, width, depth, q) != s.roots[r]) return false;"),
        replacement="",
        guard="each FRI query opening authenticates against its round Merkle root",
        test_path=FRI_VERIFIER_TESTS,
        test_contracts=("TransparentFriBatchVerifierTest",),
        test_names=("test_leafPathAndFold",),
    ),
    # -------------------------------------------------------------------- Poseidon2DeepFriBatchVerifier
    Mutant(
        mutant_id="deep-fri-ood",
        path=DEEP_FRI,
        original=_i(8, "if (!_checkOod(t)) return false;"),
        replacement="",
        guard="the out-of-domain quotient satisfies the Poseidon2 constraints",
        test_path=DEEP_FRI_TESTS,
        test_contracts=("Poseidon2DeepFriBatchVerifierTest",),
        test_names=("test_independentRejections",),
    ),
    Mutant(
        mutant_id="deep-fri-grinding",
        path=DEEP_FRI,
        original=_i(8, "if (work >> (256 - uint256(GRINDING_BITS)) != 0) return false;"),
        replacement="",
        guard="the nonce meets the configured grinding cost",
        test_path=DEEP_FRI_TESTS,
        test_contracts=("Poseidon2DeepFriBatchVerifierTest",),
        test_names=("test_independentRejections",),
    ),
    Mutant(
        mutant_id="deep-fri-round-zero",
        path=DEEP_FRI,
        original=_i(8, "if (!_deep(t, o)) return false;"),
        replacement="",
        guard="the first FRI layer matches the cross-multiplied DEEP fold",
        test_path=DEEP_FRI_TESTS,
        test_contracts=("Poseidon2DeepFriBatchVerifierTest",),
        test_names=("test_independentRejections",),
    ),
    Mutant(
        mutant_id="deep-fri-merkle",
        path=DEEP_FRI,
        original=_i(12, "if (o.nodes[0] != t.roots[layer]) return false;"),
        replacement="",
        guard="each multiproof authenticates against its committed root",
        test_path=DEEP_FRI_TESTS,
        test_contracts=("Poseidon2DeepFriBatchVerifierTest",),
        test_names=("test_independentRejections",),
    ),
    # -------------------------------------------------------------------------- GlauxPqAccountFactsLens
    Mutant(
        mutant_id="pq-facts-probe-gas-floor",
        path=PQ_FACTS,
        original=_i(8, "if (gasleft() < PROBE_GAS_FLOOR) revert ProbeGasTooLow();"),
        replacement="",
        guard="fact probes revert instead of misclassifying under starved gas",
        test_path=PQ_FACTS_TESTS,
        test_contracts=("GlauxPqAccountFactsLensTest",),
        test_names=("test_starvedRead_revertsWithProbeGasTooLow",),
    ),
    # Same-address migration and transient vouching
    Mutant(
        mutant_id="eip7851-shell",
        path=MIGRATION,
        original=_i(8, "if (EXPECTED_SHELL.codehash != _expectedShellHash()) revert G.BadState();"),
        replacement="",
        guard="only the pinned bootstrap shell can finish the migration",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationGuardsTest",),
        test_names=("test_selfAndShell",),
    ),
    Mutant(
        mutant_id="eip7851-account-pin",
        path=MIGRATION,
        original=_i(
            8,
            "if (ACCOUNT.codehash != ACCOUNT_HASH || "
            "CHECKS.codehash != CHECKS_HASH) revert G.BadState();",
        ),
        replacement=_i(8, "if (CHECKS.codehash != CHECKS_HASH) revert G.BadState();"),
        guard="the account implementation must retain its pinned code",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationGuardsTest",),
        test_names=("test_pins",),
    ),
    Mutant(
        mutant_id="eip7851-checks-pin",
        path=MIGRATION,
        original=_i(
            8,
            "if (ACCOUNT.codehash != ACCOUNT_HASH || "
            "CHECKS.codehash != CHECKS_HASH) revert G.BadState();",
        ),
        replacement=_i(8, "if (ACCOUNT.codehash != ACCOUNT_HASH) revert G.BadState();"),
        guard="the checks contract must retain its pinned code",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationGuardsTest",),
        test_names=("test_pins",),
    ),
    Mutant(
        mutant_id="eip7851-anchor-pin",
        path=MIGRATION,
        original=_i(
            8,
            "if (ANCHOR.codehash != CLONE_CODE_HASH || "
            "VOUCH_MODULE.codehash != VOUCH_MODULE_HASH) revert G.BadState();",
        ),
        replacement=_i(8, "if (VOUCH_MODULE.codehash != VOUCH_MODULE_HASH) revert G.BadState();"),
        guard="the clone anchor must retain its pinned code",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationGuardsTest",),
        test_names=("test_pins",),
    ),
    Mutant(
        mutant_id="eip7851-vouch-pin",
        path=MIGRATION,
        original=_i(
            8,
            "if (ANCHOR.codehash != CLONE_CODE_HASH || "
            "VOUCH_MODULE.codehash != VOUCH_MODULE_HASH) revert G.BadState();",
        ),
        replacement=_i(8, "if (ANCHOR.codehash != CLONE_CODE_HASH) revert G.BadState();"),
        guard="the vouch module must retain its pinned code",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationGuardsTest",),
        test_names=("test_pins",),
    ),
    Mutant(
        mutant_id="eip7851-distinct",
        path=MIGRATION,
        original=_i(16, "if (h.keyIds[i] == h.keyIds[j]) revert G.BadConfig();"),
        replacement="",
        guard="two fingerprints must represent distinct keys",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationBirthTest",),
        test_names=("test_oneKeyAndDuplicates",),
    ),
    Mutant(
        mutant_id="eip7851-possession",
        path=MIGRATION,
        original=_i(8, "if (verdict != 1) revert G.BadState();"),
        replacement="",
        guard="birth requires the affirmative proof verdict",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationBirthTest",),
        test_names=("test_zeroVerdict",),
    ),
    Mutant(
        mutant_id="eip7851-published",
        path=MIGRATION,
        original=_i(12, "sstore(published, 0)"),
        replacement="",
        guard="the publication slot must not survive the transition",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationStateTest",),
        test_names=("test_dirtySlots",),
    ),
    Mutant(
        mutant_id="eip7851-canary",
        path=MIGRATION,
        original=_i(8, "_dispatch(abi.encodeCall(GlauxAccount.state, ()), abi.encode(INITIAL | 1));"),
        replacement="",
        guard="the canary must advance the nonce to one",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationCanaryTest",),
        test_names=("test_readbackAndNonce",),
    ),
    Mutant(
        mutant_id="eip7851-empty",
        path=MIGRATION,
        original=_i(
            8, "if (canary.length != CALLS_AT + 1 || bytes4(canary) != G.SEL_PQ_SPEND || canary[CALLS_AT] != 0) {"
        ),
        replacement=_i(8, "if (bytes4(canary) != G.SEL_PQ_SPEND) {"),
        guard="the canary cannot carry call items",
        test_path=MIGRATION_TESTS,
        test_contracts=("MigrationCanaryTest",),
        test_names=("test_noCalls",),
    ),
    Mutant(
        mutant_id="eip7851-root",
        path="src/modules/Glaux7851AccountFactsLens.sol",
        original=_i(8, "if (!ok || (mode == 1 && root == 0)) return (Base.PqAccountLabel.NotStated, facts);"),
        replacement=_i(8, "if (!ok) return (Base.PqAccountLabel.NotStated, facts);"),
        guard="a disabled account cannot claim PQ-only mode without a root",
        test_path="test/modules/eip7851/Glaux7851Lens.t.sol",
        test_contracts=("Glaux7851LensTest",),
        test_names=("test_rawIndicators",),
    ),
    Mutant(
        mutant_id="policy-validation-freeze",
        path=POLICY,
        original=_i(12, "_setFrozen(epoch, true);"),
        replacement="",
        guard="freeze takes effect before execution even when the cancellation ring is full",
        test_path=POLICY_TESTS,
        test_contracts=("PolicyFeeValidationTest",),
        test_names=("test_fullCancellationRingCannotBlockValidationFreeze",),
    ),
    Mutant(
        mutant_id="classical-policy-cancel-role",
        path=CLASSICAL_POLICY,
        original=_i(
            16,
            "_slot(tag, epoch, uint8(op.signature[0]), 0), MAX_PERIOD_FEE_WEI, maxOpFee, validUntil, validAfter, true",
        ),
        replacement=_i(16, "_slot(tag, epoch, 0, 0), MAX_PERIOD_FEE_WEI, maxOpFee, validUntil, validAfter, true"),
        guard="cancellation fees are isolated by signer role",
        test_path=CLASSICAL_POLICY_TESTS,
        test_contracts=("ClassicalPolicyEmergencyFeesTest",),
        test_names=("test_operatorCannotBlockGuardianCancellationOrFreeze",),
    ),
    Mutant(
        mutant_id="classical-policy-freeze-exempt",
        path=CLASSICAL_POLICY,
        original=_i(8, "if (kind != FREEZE && maxOpFee != 0) {"),
        replacement=_i(8, "if (maxOpFee != 0) {"),
        guard="freeze bypasses fee rings",
        test_path=CLASSICAL_POLICY_TESTS,
        test_contracts=("ClassicalPolicyEmergencyFeesTest",),
        test_names=("test_cancelHitsEmergencyFeeCap",),
    ),
    Mutant(
        mutant_id="eip7851-module",
        path="src/modules/Glaux7851AccountFactsLens.sol",
        original=_i(8, "if (!_trustedModule(account)) return (Base.PqAccountLabel.NotStated, facts);"),
        replacement="",
        guard="a clone cannot attest to an arbitrary module left by a previous shell",
        test_path="test/modules/eip7851/Glaux7851Lens.t.sol",
        test_contracts=("Glaux7851LensTest",),
        test_names=("test_preWrittenModule",),
    ),
    Mutant(
        mutant_id="eip8151-relay-expiry",
        path=VOUCH,
        original=_i(8, "if (block.timestamp > deadline) revert VouchAuthorizationExpired(deadline);"),
        replacement="",
        guard="every relayer must respect the deadline",
        test_path=VOUCH_TESTS,
        test_contracts=("RelayVouchTest",),
        test_names=("test_relayExpiryAndSelfAuth",),
    ),
    Mutant(
        mutant_id="eip8151-relay-auth",
        path=VOUCH,
        original=_i(8, "_authorize(vouchAuthorizationHash(vouches, deadline), authorization);"),
        replacement="",
        guard="the live reserve must authorize the relay",
        test_path=VOUCH_TESTS,
        test_contracts=("RelayVouchTest",),
        test_names=("test_relayRequiresBothSignatures",),
    ),
    Mutant(
        mutant_id="eip8151-relay-v",
        path=VOUCH,
        original=_i(12, "if (x.v != 27 && x.v != 28) revert InvalidVouchV(x.v);"),
        replacement="",
        guard="each authorized tuple must have a valid recovery ID",
        test_path=VOUCH_TESTS,
        test_contracts=("RelayVouchTest",),
        test_names=("test_relayInvalidV",),
    ),
    Mutant(
        mutant_id="eip8151-self",
        path=VOUCH,
        original=_i(8, "if (msg.sender != address(this)) revert G.BadAuth();"),
        replacement="",
        guard="only a self-call can use vouchAndCall",
        test_path=VOUCH_TESTS,
        test_contracts=("VouchGuardsTest",),
        test_names=("test_selfAndLock",),
    ),
    Mutant(
        mutant_id="eip8151-lock",
        path=VOUCH,
        original=_i(8, "if (GlauxState.loadState() & (required | G.UPGRADED) != required) revert G.BadState();"),
        replacement="",
        guard="the call must hold the unupgraded PQ spend lock",
        test_path=VOUCH_TESTS,
        test_contracts=("VouchGuardsTest",),
        test_names=("test_selfAndLock",),
    ),
    Mutant(
        mutant_id="eip8151-target",
        path=VOUCH,
        original=_i(8, "if (target == address(this) || target == address(0)) revert G.BadConfig();"),
        replacement="",
        guard="self and zero cannot be voucher targets",
        test_path=VOUCH_TESTS,
        test_contracts=("VouchGuardsTest",),
        test_names=("test_targetsAndRecoveryId",),
    ),
    Mutant(
        mutant_id="eip8151-word",
        path=VOUCH,
        original=_i(8, "return keccak256(abi.encodePacked(VOUCH_PREFIX, hash, uint256(v), r, s));"),
        replacement=_i(8, "return keccak256(abi.encodePacked(VOUCH_PREFIX, hash, v, r, s));"),
        guard="the recovery ID must occupy one full word",
        test_path=VOUCH_TESTS,
        test_contracts=("VouchGuardsTest",),
        test_names=("test_exactSlotAndClear",),
    ),
    Mutant(
        mutant_id="eip8151-clear",
        path=VOUCH,
        original=_i(12, "tstore(slot, previous)"),
        replacement="",
        guard="the voucher must expire before the next item",
        test_path=VOUCH_TESTS,
        test_contracts=("VouchGuardsTest",),
        test_names=("test_exactSlotAndClear",),
    ),
    # ------------------------------------------------------------------ GlauxCapabilityFragmentAccount
    Mutant(
        mutant_id="capability-fragment-leaf-reuse",
        path=CAPABILITY_ACCOUNT,
        original=_i(8, "if (bits & mask != 0) revert LeafAlreadyUsed(epoch, replica, leaf);"),
        replacement="",
        guard="a fast calendar leaf cannot be reused on the same lane",
        test_path=CAPABILITY_TESTS,
        test_contracts=("GlauxCapabilityFragmentAccountTest",),
        test_names=("testLeafReuseAndInvalidSignaturePrecedence",),
    ),
    Mutant(
        mutant_id="capability-fragment-quorum-distinct",
        path=CAPABILITY_ACCOUNT,
        original=_i(12, "a.signer >= 3 || b.signer >= 3 || a.signer == b.signer"),
        replacement=_i(12, "a.signer >= 3 || b.signer >= 3"),
        guard="two distinct guardians must endorse a class root rotation",
        test_path=CAPABILITY_TESTS,
        test_contracts=("GlauxCapabilityFragmentAccountTest",),
        test_names=("testQuorumBindsBothKeysAndEpoch",),
    ),
    # ------------------------------------------------------------------- GlauxCalendarShrincsVerifier
    Mutant(
        mutant_id="calendar-shrincs-disabled-root",
        path=CALENDAR_VERIFIER,
        original=_i(8, "return root != bytes20(0) && root != DISABLED_CALENDAR_ROOT;"),
        replacement=_i(8, "return root != bytes20(0);"),
        guard="the reserved disabled calendar root is rejected",
        test_path=CAPABILITY_TESTS,
        test_contracts=("GlauxCapabilityFragmentAccountTest",),
        test_names=("testCalendarRejectsReservedRootsAndZeroParameters",),
    ),
    Mutant(
        mutant_id="calendar-shrincs-padding",
        path=CALENDAR_VERIFIER,
        original=_i(8, "if (sig.length != 2260 || sig[0] != 0 || bytes6(sig[6:12]) != 0) return (false, 0, 0, 0);"),
        replacement=_i(8, "if (sig.length != 2260 || sig[0] != 0) return (false, 0, 0, 0);"),
        guard="calendar signature padding bytes must be zero",
        test_path=CAPABILITY_TESTS,
        test_contracts=("GlauxCapabilityFragmentAccountTest",),
        test_names=("testInvalidCalendarCoordinatesAndPadding",),
    ),
    # -------------------------------------------------------------------- GlauxLeanSphincs160Verifier
    Mutant(
        mutant_id="lean-sphincs-profile-bound",
        path=LEAN_SPHINCS,
        original=_i(8, "if (index >> active != 0) return (false, 0);"),
        replacement="",
        guard="indices above the active profile depth are rejected",
        test_path=CAPABILITY_TESTS,
        test_contracts=("GlauxCapabilityFragmentAccountTest",),
        test_names=("testAutomatedSignatureOutsideStandardProfile",),
    ),
    # --------------------------------------------------------------------------- GlauxStagioniEscrow
    Mutant(
        mutant_id="stagioni-commitment-binding",
        path=STAGIONI,
        original=_i(
            16,
            "|| t.commitment != _commitmentOf(account, id, t.asset, amount, maturity, beneficiaryGlauxId, salt)",
        ),
        replacement="",
        guard="a claim opening must match the committed chain, escrow, and parameters",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniClaimsTest",),
        test_names=("testCommitmentRejectsDifferentChain", "testCommitmentRejectsDifferentEscrow"),
    ),
    Mutant(
        mutant_id="stagioni-maturity-gate",
        path=STAGIONI,
        original=_i(8, "if (block.timestamp < start + maturity) revert NotMature();"),
        replacement="",
        guard="a claim cannot open before the tranche inactivity maturity",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniClaimsTest",),
        test_names=("testVetoLocalOnlyAndCannotImmediatelyReopen",),
    ),
    Mutant(
        mutant_id="stagioni-veto-resets-anchor",
        path=STAGIONI,
        original=_i(8, "tranches[msg.sender][id].anchor = uint64(block.timestamp);"),
        replacement="",
        guard="vetoing a pending claim resets the tranche anchor so it cannot immediately reopen",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniClaimsTest",),
        test_names=("testVetoLocalOnlyAndCannotImmediatelyReopen",),
    ),
    Mutant(
        mutant_id="stagioni-contest-window",
        path=STAGIONI,
        original=_i(8, "if (block.timestamp < uint256(c.openedAt) + window) revert ContestedPeriod();"),
        replacement="",
        guard="finalization waits for the full contest window after opening",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniCurveTest",),
        test_names=("testFiveTranchesRenewAndSettle",),
    ),
    Mutant(
        mutant_id="stagioni-same-block-heartbeat",
        path=STAGIONI,
        original=_i(8, "return c.openedAt > heartbeat;"),
        replacement=_i(8, "return c.openedAt >= heartbeat;"),
        guard="a heartbeat in the same block invalidates a pending claim",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniClaimsTest",),
        test_names=("testSameBlockRenewalCancels",),
    ),
    Mutant(
        mutant_id="stagioni-transfer-from-return",
        path=STAGIONI,
        original=_i(
            12,
            "if (result.length != 0 && (result.length != 32 || uint256(bytes32(result)) != 1))"
            " revert InvalidFunding();",
        ),
        replacement="",
        guard="ERC-20 funding accepts only empty return data or ABI-encoded true",
        test_path=STAGIONI_TESTS,
        test_contracts=("StagioniReservesTest",),
        test_names=("testMalformedTransferFromReturnRevertsFunding", "testFalseTransferFromRevertsFunding"),
    ),
    # ------------------------------------------------------------------------ GlauxCoA7579Validator
    Mutant(
        mutant_id="coa-max-op-fee",
        path=COA,
        original=_i(8, "if (!_withinFeeCap(op, config.maxOpFeeWei)) return SIG_VALIDATION_FAILED;"),
        replacement="",
        guard="every CoA rotation UserOperation caps the account's native fee",
        test_path=COA_TESTS,
        test_contracts=("CoaFeeCapTest",),
        test_names=("test_rotationRejectsExcessivePreVerificationGas",),
    ),
    Mutant(
        mutant_id="coa-constructor-pin",
        path=COA,
        original=_i(
            8,
            "if (!GlauxState.admissible(adapter, adapterHash) || !GlauxState.admissible(verifier, verifierHash)) {",
        ),
        replacement=_i(8, "if (!GlauxState.admissible(adapter, adapterHash)) {"),
        guard="constructor pins both the adapter and the CoA policy verifier runtimes",
        test_path=COA_TESTS,
        test_contracts=("CoaInstallationTest",),
        test_names=("test_constructorRequiresBothAdmissibleRuntimesAndModuleSurface",),
    ),
    Mutant(
        mutant_id="coa-rotate-epoch",
        path=COA,
        original=_i(8, "if (expectedEpoch != config.epoch) revert InvalidEpoch();"),
        replacement="",
        guard="rotation execution rechecks the expected epoch",
        test_path=COA_TESTS,
        test_contracts=("CoaRoutingTest",),
        test_names=("test_executionEpochRecheckRejectsSecondValidatedOperation",),
    ),
    Mutant(
        mutant_id="coa-rotate-deadline",
        path=COA,
        original=_i(8, "if (validUntil == 0 || block.timestamp > validUntil) revert InvalidDeadline();"),
        replacement=_i(8, "if (validUntil == 0) revert InvalidDeadline();"),
        guard="rotation execution rejects expired deadlines",
        test_path=COA_TESTS,
        test_contracts=("CoaRoutingTest",),
        test_names=("test_expiryIsReturnedToEntryPointAndEnforcedOnExecution",),
    ),
    Mutant(
        mutant_id="coa-rotate-incumbent",
        path=COA,
        original=_i(8, "if (!_isIncumbent(config, oldHash)) revert InvalidIncumbent();"),
        replacement="",
        guard="rotation requires the presented incumbent roster to match the active policy hash",
        test_path=COA_TESTS,
        test_contracts=("CoaAuthorizationTest",),
        test_names=("test_incumbentHashRejectsSubstitutedRoster",),
    ),
    Mutant(
        mutant_id="coa-require-policy",
        path=COA,
        original=_i(8, "_requirePolicy(config, oldPolicy, newPolicy);"),
        replacement="",
        guard="rotation enforces the configured conservation-of-authority verifier verdict",
        test_path=COA_TESTS,
        test_contracts=("CoaPolicyTest",),
        test_names=(
            "test_safetyRejectsAuthorityExpansionWithWitness",
            "test_exactDispatchReportsLostCoalitionAndAcceptsEquivalentReplacement",
        ),
    ),
    Mutant(
        mutant_id="coa-retained-key-domain",
        path=COA,
        original=_i(
            16,
            "if (incumbent.keys[i] == proposal.keys[j] && incumbent.domains[i] != proposal.domains[j])"
            " return false;",
        ),
        replacement="",
        guard="a retained key cannot move between domains across a rotation",
        test_path=COA_TESTS,
        test_contracts=("CoaAuthorizationTest",),
        test_names=("test_retainedKeyCannotChangeDomainsEvenWithSameCoalitions",),
    ),
    Mutant(
        mutant_id="coa-quorum-low-s",
        path=COA,
        original=_i(12, "if (uint256(s) > HALF_ORDER || (v != 27 && v != 28)) return false;"),
        replacement=_i(12, "if (v != 27 && v != 28) return false;"),
        guard="quorum signatures reject high-s malleability",
        test_path=COA_TESTS,
        test_contracts=("CoaAuthorizationTest",),
        test_names=("test_rotationQuorumRejectsHighSBadVAndShortSignatures",),
    ),
    Mutant(
        mutant_id="coa-verifier-pin",
        path=COA,
        original=_i(8, "if (!GlauxState.admissible(verifier, VERIFIER_HASH)) return (false, 0, 0);"),
        replacement="",
        guard="policy verification fails closed if the pinned verifier code changes",
        test_path=COA_TESTS,
        test_contracts=("CoaVerifierTest",),
        test_names=("test_verifierCodePinIsRechecked",),
    ),
    Mutant(
        mutant_id="coa-live-generation",
        path=COA,
        original=_i(8, "if (generation != configs[ns][msg.sender].generation) return 0;"),
        replacement="",
        guard="live namespace resolution requires the adapter generation to match the stored generation",
        test_path=COA_TESTS,
        test_contracts=("CoaLifecycleTest",),
        test_names=("test_liveGenerationMustMatchStoredGeneration",),
    ),
    Mutant(
        mutant_id="coa-account-upgraded",
        path=COA,
        original=_i(8, "if (!ok || result.length != 32 || uint256(bytes32(result)) & G.UPGRADED != 0) return false;"),
        replacement=_i(8, "if (!ok || result.length != 32) return false;"),
        guard="an upgraded core account loses live validator authority",
        test_path=COA_TESTS,
        test_contracts=("CoaLifecycleTest",),
        test_names=("test_noLiveAuthorityAfterAdapterEpochChangeOrUpgrade",),
    ),
)


CORE_CATALOG: tuple[Mutant, ...] = (
    # GlauxAccount
    Mutant(
        mutant_id="account-cold-pin",
        path="src/GlauxAccount.sol",
        original=_i(
            8,
            "if (p256Soft.codehash != G.P256_SOFT_HASH || cold.codehash != COLD_HASH"
            " || checks.codehash != CHECKS_HASH) {",
        ),
        replacement=_i(8, "if (p256Soft.codehash != G.P256_SOFT_HASH || checks.codehash != CHECKS_HASH) {"),
        guard="account creation pins the cold runtime",
        test_path="test/size/GlauxColdHash.t.sol",
        test_contracts=("GlauxColdHashTest",),
        test_names=("test_accountConstructor_rejectsMissingOrChangedColdCode",),
    ),
    Mutant(
        mutant_id="account-upgraded-dispatch",
        path="src/GlauxAccount.sol",
        original=_i(12, "if (st & G.UPGRADED != 0) {"),
        replacement=_i(12, "if (st & G.UPGRADED != 0 && st & G.MODE_PQ != 0) {"),
        guard="an upgraded account routes compact spends to its replacement before migration",
        test_path="test/account/UpgradedForward.t.sol",
        test_contracts=("UpgradedForwardTest",),
        test_names=("test_FWD_compactSpendFamily_reachTheModule_modePqOff",),
    ),
    Mutant(
        mutant_id="account-module-frame-fault",
        path="src/GlauxAccount.sol",
        original=_i(12, "if (!fixedScheme || z.root != f.root || z.initPolicy != f.initPolicy) return true;"),
        replacement=_i(12, "if (!fixedScheme || z.initPolicy != f.initPolicy) return true;"),
        guard="a base account's module cannot change the PQ root",
        test_path="test/account/ModuleFrameTransitions.t.sol",
        test_contracts=("ModuleFrameTransitionsTest",),
        test_names=("test_R1_rootCleared_refused",),
    ),
    Mutant(
        mutant_id="account-new-target-call-gas",
        path="src/GlauxAccount.sol",
        original=_i(20, "if iszero(or(balance(target), extcodesize(target))) { b := CALL_OVERHEAD_NEW_ACCOUNT }"),
        replacement="",
        guard="value calls to empty targets need the new-account gas overhead",
        test_path="test/account/CallOverheadNewAccount.t.sol",
        test_contracts=("CallOverheadNewAccountTest",),
        test_names=("test_newAccount_overheadReplacesCallOverhead",),
    ),
    Mutant(
        mutant_id="account-execution-pq-mode",
        path="src/GlauxAccount.sol",
        original=_i(8, "if (st & (G.ANCHORED | G.LOCK | G.MODE_PQ | G.UPGRADED) != G.ANCHORED) revert G.BadState();"),
        replacement=_i(8, "if (st & (G.ANCHORED | G.LOCK | G.UPGRADED) != G.ANCHORED) revert G.BadState();"),
        guard="native EntryPoint execution is closed after PQ migration",
        test_path="test/account/ModePqExec4337Guards.t.sol",
        test_contracts=("ModePqExec4337GuardsTest",),
        test_names=("test_modePq_execute4337_refusedFromEntryPointAndForeignCallers_moduleUntouched",),
    ),
    Mutant(
        mutant_id="account-spend-distinct-keys",
        path="src/GlauxAccount.sol",
        original=_i(
            8, "if (GlauxCodec.sameKey(pair.opening.key0, pair.opening.key1, msg.data.length)) revert G.BadAuth();"
        ),
        replacement="",
        guard="classical spend requires two distinct signing keys",
        test_path="test/assurance/PreAuditSecurityAssurance.t.sol",
        test_contracts=("PreAuditSecurityAssuranceTest",),
        test_names=("test_sameMaterialRejectedBeforeBackendCall_spend",),
    ),
    # GlauxCold
    Mutant(
        mutant_id="cold-checks-pin",
        path="src/GlauxCold.sol",
        original=_i(
            8, "if (p256Soft.codehash != G.P256_SOFT_HASH || checks.codehash != CHECKS_HASH) revert G.BadState();"
        ),
        replacement=_i(8, "if (p256Soft.codehash != G.P256_SOFT_HASH) revert G.BadState();"),
        guard="cold runtime creation pins the checks contract",
        test_path="test/size/GlauxColdHash.t.sol",
        test_contracts=("GlauxColdHashTest",),
        test_names=("test_coldConstructor_rejectsChangedChecksCode",),
    ),
    Mutant(
        mutant_id="cold-p256-pin",
        path="src/GlauxCold.sol",
        original=_i(
            8, "if (p256Soft.codehash != G.P256_SOFT_HASH || checks.codehash != CHECKS_HASH) revert G.BadState();"
        ),
        replacement=_i(8, "if (checks.codehash != CHECKS_HASH) revert G.BadState();"),
        guard="cold runtime creation pins the curve backend",
        test_path="test/size/GlauxColdHash.t.sol",
        test_contracts=("GlauxColdHashTest",),
        test_names=("test_coldConstructor_rejectsCurveBackendWithoutCodeOrChanged",),
    ),
    Mutant(
        mutant_id="cold-upgrade-tag",
        path="src/GlauxCold.sol",
        original=_i(12, "else revert G.BadEncoding();"),
        replacement="",
        guard="the cold upgrade dispatcher rejects unknown tags",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_cold_v050_unknownUpgradeTag_and_classifyBadVerdict",),
    ),
    Mutant(
        mutant_id="cold-reserve-root",
        path="src/GlauxCold.sol",
        original=_i(8, "if (reply[0] != r.root) revert G.BadState();"),
        replacement="",
        guard="the reserve reply root must match the root recomputed locally",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_cold_initReserve_bodyCap_and_checkReserveGuards",),
    ),
    Mutant(
        mutant_id="cold-pq-module-length",
        path="src/GlauxCold.sol",
        original=_i(8, "if (msg.data.length != p + 84 + G.PQ_PAIR_LEN) revert G.BadState();"),
        replacement="",
        guard="PQ module installation enforces its exact calldata length",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_cold_pqSetModule_maxEpoch_and_wrongCalldataLength",),
    ),
    # GlauxChecks
    Mutant(
        mutant_id="checks-p256-pin",
        path="src/GlauxChecks.sol",
        original=_i(
            8,
            "if (p256Soft.codehash != G.P256_SOFT_HASH || slhVerifier.codehash != G.SLH_VERIFIER_HASH)"
            " revert G.BadState();",
        ),
        replacement=_i(8, "if (slhVerifier.codehash != G.SLH_VERIFIER_HASH) revert G.BadState();"),
        guard="checks creation pins the curve backend",
        test_path="test/size/GlauxChecksHash.t.sol",
        test_contracts=("GlauxChecksHashTest",),
        test_names=("test_checksConstructor_rejectsCurveBackendWithoutCode",),
    ),
    Mutant(
        mutant_id="checks-slh-pin",
        path="src/GlauxChecks.sol",
        original=_i(
            8,
            "if (p256Soft.codehash != G.P256_SOFT_HASH || slhVerifier.codehash != G.SLH_VERIFIER_HASH)"
            " revert G.BadState();",
        ),
        replacement=_i(8, "if (p256Soft.codehash != G.P256_SOFT_HASH) revert G.BadState();"),
        guard="checks creation pins the SLH verifier",
        test_path="test/size/GlauxChecksHash.t.sol",
        test_contracts=("GlauxChecksHashTest",),
        test_names=("test_checksConstructor_rejectsSlhVerifierWithoutCode",),
    ),
    Mutant(
        mutant_id="checks-pq-module-trailing",
        path="src/GlauxChecks.sol",
        original=_i(8, "if (pair.end != limit) revert G.BadEncoding();"),
        replacement="",
        guard="the PQ module authorization frame rejects trailing bytes",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_checks_pqModule_trailingByte_and_invalidModulePair",),
    ),
    Mutant(
        mutant_id="checks-certificate-distinct-ids",
        path="src/GlauxChecks.sol",
        original=_i(16, "if (ids[i] == ids[j]) revert G.BadConfig();"),
        replacement="",
        guard="a certificate cannot commit duplicate key IDs",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_checks_certificates_duplicateKeyId_underTwoKeys_badProofKey_and_trailingByte",),
    ),
    Mutant(
        mutant_id="checks-set-module-triple",
        path="src/GlauxChecks.sol",
        original=_i(
            12, "if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadConfig();"
        ),
        replacement="",
        guard="classical module removal requires zero code and policy hashes",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_v060_checksCommitAndSetModuleBadTriple",),
    ),
    # GlauxEntry
    Mutant(
        mutant_id="entry-init-hash",
        path="src/GlauxEntry.sol",
        original=_i(12, "ok := and(ok, and(eq(returndatasize(), 32), eq(mload(0), hash)))"),
        replacement=_i(12, "ok := and(ok, eq(returndatasize(), 32))"),
        guard="the reported clone init hash binds the supplied implementation",
        test_path="test/entry/GlauxEntryConstructor.t.sol",
        test_contracts=("GlauxEntryConstructorTest",),
        test_names=("test_ENTRY_ctor_wrongHash_badState",),
    ),
    Mutant(
        mutant_id="entry-uninitialized-clone",
        path="src/GlauxEntry.sol",
        original=_i(8, "if (_state(account) & ANCHORED == 0) {"),
        replacement=_i(8, "if (_state(account) & ANCHORED != 0) {"),
        guard="uninitialized clones require a birth segment",
        test_path="test/entry/GlauxEntry.t.sol",
        test_contracts=("GlauxEntryTest",),
        test_names=("test_ENTRY_4_uninitializedClone_birthLenZero_badEncoding",),
    ),
    # GlauxSlhVerifier
    Mutant(
        mutant_id="slh-context-length",
        path="src/GlauxSlhVerifier.sol",
        original=_i(8, "if (pk.length != 32 || sig.length != 7856 || ctx.length > 255) return false;"),
        replacement=_i(8, "if (pk.length != 32 || sig.length != 7856) return false;"),
        guard="SLH context lengths must fit the one-byte encoding",
        test_path="test/slh/SlhDiffMessageAndDomain.t.sol",
        test_contracts=("SlhDiffContextTest",),
        test_names=("test_SLH_context_above255_craftedSignatures_rejected",),
    ),
    Mutant(
        mutant_id="slh-root-equality",
        path="src/GlauxSlhVerifier.sol",
        original=_i(12, "valid := eq(x, nodeAt(pk.offset, 16))"),
        replacement=_i(12, "valid := eq(x, nodeAt(pk.offset, 0))"),
        guard="the computed SLH root must match the public key root",
        test_path="test/slh/SlhV17.t.sol",
        test_contracts=("SlhV17Test",),
        test_names=("test_V17_positive_pureEmptyContext32ByteDigest_accepted",),
    ),
    # GlauxVerify
    Mutant(
        mutant_id="verify-k1-zero-digest",
        path="src/lib/GlauxVerify.sol",
        original=_i(8, "if (h == 0 || uint256(h) == K1_N) return false;"),
        replacement=_i(8, "if (uint256(h) == K1_N) return false;"),
        guard="secp256k1 rejects the zero digest",
        test_path="test/verify/GlauxVerifySecp256k1.t.sol",
        test_contracts=("GlauxVerifySecp256k1ZeroDigestTest",),
        test_names=("test_V16_k1_forgedDigestZero_rejected",),
    ),
    Mutant(
        mutant_id="verify-k1-low-s",
        path="src/lib/GlauxVerify.sol",
        original=_i(8, "if (s == 0 || s > K1_N / 2) return false;"),
        replacement=_i(8, "if (s == 0) return false;"),
        guard="secp256k1 requires low-s signatures",
        test_path="test/verify/GlauxVerifySecp256k1.t.sol",
        test_contracts=("GlauxVerifySecp256k1RangeTest",),
        test_names=("test_V16_k1_sHalfPlus1_rejected",),
    ),
    Mutant(
        mutant_id="verify-webauthn-user-presence",
        path="src/lib/GlauxVerify.sol",
        original=_i(12, "ok := eq(and(byte(0, mload(0)), 5), 5)"),
        replacement=_i(12, "ok := eq(and(byte(0, mload(0)), 4), 4)"),
        guard="WebAuthn requires both user presence and verification",
        test_path="test/verify/GlauxVerifyWebAuthn.t.sol",
        test_contracts=("GlauxVerifyWebAuthnNegativeTest",),
        test_names=("test_V09_upOff_rejected",),
    ),
    # GlauxActivation
    Mutant(
        mutant_id="activation-chain-binding",
        path="src/lib/GlauxActivation.sol",
        original=_i(
            8, 'return keccak256(abi.encode("glaux.module.activation.v1", block.chainid, address(this), opening));'
        ),
        replacement=_i(8, 'return keccak256(abi.encode("glaux.module.activation.v1", address(this), opening));'),
        guard="a migrated module's activation commitment binds the current chain",
        test_path="test/modules/Glaux7579AdapterPreseed.t.sol",
        test_contracts=("Glaux7579AdapterPreseedTest",),
        test_names=("testOpeningRevealedOnAnotherChainCannotActivate",),
    ),
    Mutant(
        mutant_id="activation-delegated-pq-account",
        path="src/lib/GlauxActivation.sol",
        original=_i(8, "return prefix == 0xef01;"),
        replacement=_i(8, "return false;"),
        guard="PQ delegated EOAs require activation even when ROTATED is clear",
        test_path="test/modules/eip7851/Glaux7851ActivationPreseed.t.sol",
        test_contracts=("Glaux7851ActivationPreseedTest",),
        test_names=(
            "test_preseededDailyStorageBlockedAfterEip7851Migration",
            "test_preseededPolicyStorageBlockedAfterEip7851Migration",
            "test_preseeded7579AdapterBlockedAfterEip7851Migration",
        ),
    ),
    # GlauxState
    Mutant(
        mutant_id="state-update-nonce-overflow",
        path="src/lib/GlauxState.sol",
        original=_i(8, "if (updateNonceOf(st) == UPDATE_NONCE_MAX) revert Overflow();"),
        replacement="",
        guard="the update nonce cannot overflow into state flags",
        test_path="test/unit/GlauxState.t.sol",
        test_contracts=("GlauxStateTest",),
        test_names=("test_D4_bumpUpdateNonce_atMax_Overflow",),
    ),
    # GlauxCommit
    Mutant(
        mutant_id="commit-slot-kind-binding",
        path="src/lib/GlauxCommit.sol",
        original=_i(8, "return keccak256(abi.encodePacked(kind, key));"),
        replacement=_i(8, "return keccak256(key);"),
        guard="a slot hash commits to the key kind and material",
        test_path="test/unit/GlauxCommit.t.sol",
        test_contracts=("GlauxCommitTest",),
        test_names=("test_D4_slotHash_everyKindMatchesFormula",),
    ),
    # GlauxChecksBridge
    Mutant(
        mutant_id="bridge-bubble-bad-encoding",
        path="src/lib/GlauxChecksBridge.sol",
        original=_i(
            20, "reason == G.BadEncoding.selector || reason == G.BadConfig.selector || reason == G.BadAuth.selector"
        ),
        replacement=_i(20, "reason == G.BadConfig.selector || reason == G.BadAuth.selector"),
        guard="the bridge preserves the checks contract's BadEncoding selector",
        test_path="test/unit/SrcBranchCoverage.t.sol",
        test_contracts=("SrcBranchCoverageTest",),
        test_names=("test_cold_initReserve_bodyCap_and_checkReserveGuards",),
    ),
    # GlauxCodec
    Mutant(
        mutant_id="codec-valid-until-boundary",
        path="src/lib/GlauxCodec.sol",
        original=_i(8, "if (v == 0 || block.timestamp > v) revert Expired();"),
        replacement=_i(8, "if (v == 0 || block.timestamp >= v) revert Expired();"),
        guard="an operation is valid at its exact nonzero expiry",
        test_path="test/unit/GlauxCodec.t.sol",
        test_contracts=("GlauxCodecTest",),
        test_names=("test_F09_checkValidUntil_boundaries",),
    ),
    # GlauxConstants
    Mutant(
        mutant_id="constants-entry-head-length",
        path="src/lib/GlauxConstants.sol",
        original="uint256 constant ENTRY_HEAD_LEN = 34;",
        replacement="uint256 constant ENTRY_HEAD_LEN = 35;",
        guard="birth data starts immediately after the 34-byte entry head",
        test_path="test/entry/GlauxEntry.t.sol",
        test_contracts=("GlauxEntryTest",),
        test_names=("test_ENTRY_6_absent_n3_born_returnsAddress",),
    ),
    # GlauxDigest
    Mutant(
        mutant_id="digest-message-chain-binding",
        path="src/lib/GlauxDigest.sol",
        original=_i(8, "return wrap(keccak256(abi.encode(MESSAGE_TYPEHASH, block.chainid, hash, validUntil)));"),
        replacement=_i(8, "return wrap(keccak256(abi.encode(MESSAGE_TYPEHASH, hash, validUntil)));"),
        guard="ERC-1271 message signatures bind the current chain",
        test_path="test/unit/GlauxDigest.t.sol",
        test_contracts=("GlauxDigestTest",),
        test_names=("test_D4_messageDigest_bindsChain",),
    ),
)

UPGRADE_CATALOG: tuple[Mutant, ...] = (
    # GlauxCoreReplacementV2
    Mutant(
        mutant_id="upgrade-spend-lock",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(8, "GlauxState.storeState(next | G.LOCK);"),
        replacement=_i(8, "GlauxState.storeState(next);"),
        guard="spend callbacks run while the replacement core holds the lock",
        test_path="test/GlauxCoreReplacementV2.t.sol",
        test_contracts=("GlauxCoreReplacementV2SpendTest",),
        test_names=("testRelayDuringLockedSpend",),
    ),
    Mutant(
        mutant_id="upgrade-validation-pq-mode",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(8, "if (st & (READY | G.LOCK | G.MODE_PQ) != READY) return 1;"),
        replacement=_i(8, "if (st & (READY | G.LOCK) != READY) return 1;"),
        guard="PQ accounts cannot prefund native EntryPoint execution",
        test_path="test/GlauxCoreReplacementV2.t.sol",
        test_contracts=("GlauxCoreReplacementV2ValidationTest",),
        test_names=("testNoPrefundInPqMode",),
    ),
    Mutant(
        mutant_id="upgrade-validation-selector",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(8, "if (execution.length < 4 || bytes4(execution) != G.SEL_EXEC4337) return 1;"),
        replacement="",
        guard="the replacement does not prefund a non-execution selector",
        test_path="test/GlauxCoreReplacementV2.t.sol",
        test_contracts=("GlauxCoreReplacementV2ValidationTest",),
        test_names=("testNoPrefundForWrongSelector",),
    ),
    Mutant(
        mutant_id="upgrade-signature-expiry",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(16, "if (expiry == 0 || block.timestamp > expiry) return INVALID;"),
        replacement=_i(16, "if (expiry == 0) return INVALID;"),
        guard="expired classical messages are invalid on ERC-1271",
        test_path="test/GlauxCoreReplacementV2.t.sol",
        test_contracts=("GlauxCoreReplacementV2SpendTest",),
        test_names=("testRelayDuringLockedSpend",),
    ),
    Mutant(
        mutant_id="upgrade-extension-root-invalidation",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(12, "mstore(32, pqRoot)"),
        replacement=_i(12, "mstore(32, 0)"),
        guard="each PQ root has a separate extension record for the account",
        test_path="test/GlauxCoreReplacementV2Pq.t.sol",
        test_contracts=("GlauxCoreReplacementV2ExtensionTest",),
        test_names=("testBoundRootAndRevocation",),
    ),
    Mutant(
        mutant_id="upgrade-extension-verifier-pin",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(12, "if (_reserved(v) || !GlauxState.admissible(v, e.codeHash)) _BadState();"),
        replacement=_i(12, "if (_reserved(v)) _BadState();"),
        guard="extension enrollment requires the verifier runtime to match its signed hash",
        test_path="test/GlauxCoreReplacementV2Pq.t.sol",
        test_contracts=("GlauxCoreReplacementV2VerifierTest",),
        test_names=("testEnrollmentGrammarAndAuthority",),
    ),
    Mutant(
        mutant_id="upgrade-extension-epoch",
        path="src/upgrades/GlauxCoreReplacementV2.sol",
        original=_i(8, "if (uint32(bytes4(_word(4))) != e.epoch) _BadState();"),
        replacement=_i(8, "if (uint32(bytes4(_word(4))) <= e.epoch) _BadState();"),
        guard="an extension update must supply the next epoch",
        test_path="test/GlauxCoreReplacementV2Pq.t.sol",
        test_contracts=("GlauxCoreReplacementV2ExtensionTest",),
        test_names=("testBoundRootAndRevocation",),
    ),
)

ALL_MUTANTS = (*CATALOG, *CORE_CATALOG, *UPGRADE_CATALOG)

_CATALOGS = {"modules": CATALOG, "core": CORE_CATALOG, "upgrades": UPGRADE_CATALOG, "all": ALL_MUTANTS}
_SOURCE_ROOTS = ("src/modules", "src", "src/lib", "src/upgrades")
_SCOPE_ROOTS = {
    "modules": ("src/modules",),
    "core": ("src", "src/lib"),
    "upgrades": ("src/upgrades",),
    "all": _SOURCE_ROOTS,
}

# These tests load their harnesses by artifact name, outside their import graph.
_LIB_HARNESS = "test/harness/LibHarness.sol"
_VERIFY_HARNESS = "test/harness/VerifyHarness.sol"
_KILLER_HARNESSES = {
    "test/unit/GlauxCodec.t.sol": (_LIB_HARNESS,),
    "test/unit/GlauxCommit.t.sol": (_LIB_HARNESS,),
    "test/unit/GlauxDigest.t.sol": (_LIB_HARNESS, "test/harness/LibHarnessPure.sol"),
    "test/unit/GlauxState.t.sol": (_LIB_HARNESS,),
    "test/verify/GlauxVerifySecp256k1.t.sol": (_VERIFY_HARNESS,),
    "test/verify/GlauxVerifyWebAuthn.t.sol": (_VERIFY_HARNESS,),
}


# ------------------------------------------------------------------------------------------- catalog checks


def catalog_for_scope(scope: str) -> tuple[Mutant, ...]:
    """Return the catalog for a named scope, preserving catalog order."""
    try:
        return _CATALOGS[scope]
    except KeyError:
        raise cli.ToolError("UNKNOWN_SCOPE", scope) from None


def _indent(line: str) -> str:
    """Return the leading whitespace of `line`."""
    return line[: len(line) - len(line.lstrip(" \t"))]


def _mutant_problems(root: Path, m: Mutant, allowed_roots: Sequence[str] = _SOURCE_ROOTS) -> list[str]:
    """Return the problems of one catalog entry against the tree at `root`."""
    problems: list[str] = []
    path = PurePosixPath(m.path)
    if (
        path.as_posix() != m.path
        or path.suffix != ".sol"
        or ".." in path.parts
        or path.parent.as_posix() not in _SOURCE_ROOTS
        or path.parent.as_posix() not in allowed_roots
    ):
        problems.append(f"path {m.path} is outside the allowed Solidity source directories")
    for name, value in (("original", m.original), ("replacement", m.replacement)):
        if "\n" in value or "\r" in value:
            problems.append(f"{name} spans more than one line")
    if not m.original.strip():
        problems.append("original line is empty")
    if m.original == m.replacement:
        problems.append("replacement equals the original")
    if m.replacement and _indent(m.replacement) != _indent(m.original):
        problems.append("replacement changes the indentation")
    if not m.guard.strip():
        problems.append("guard description is empty")
    if not m.test_contracts or not m.test_names:
        problems.append("no killer test named")
    for name in (*m.test_contracts, *m.test_names):
        if not _IDENT.fullmatch(name):
            problems.append(f"{name!r} is not an identifier")
    if problems:
        return problems

    source = root / m.path
    try:
        if source.resolve() != root.resolve() / path:
            return [f"source {m.path} is a symlink or has a symlinked parent"]
        if not source.is_file():
            return [f"source {m.path} not found"]
    except (OSError, ValueError, RuntimeError):
        return [f"source {m.path} cannot be resolved"]
    count = source.read_text(encoding="utf-8").split("\n").count(m.original)
    if count != 1:
        problems.append(f"original line occurs {count} times in {m.path}, expected exactly once")

    tests = root / m.test_path
    test_parts = PurePosixPath(m.test_path).parts
    if not test_parts or test_parts[0] != "test" or ".." in test_parts or not m.test_path.endswith(".t.sol"):
        return [*problems, f"test path {m.test_path} is not a test file"]
    if not tests.is_file():
        return [*problems, f"test file {m.test_path} not found"]
    text = tests.read_text(encoding="utf-8")
    for contract in m.test_contracts:
        if not re.search(rf"\bcontract\s+{contract}\b", text):
            problems.append(f"contract {contract} not found in {m.test_path}")
    for test in m.test_names:
        if not re.search(rf"\bfunction\s+{test}\s*\(", text):
            problems.append(f"test {test} not found in {m.test_path}")
    return problems


def validate_catalog(
    root: Path, mutants: Sequence[Mutant], *, allowed_roots: Sequence[str] = _SOURCE_ROOTS
) -> list[str]:
    """Return one `CATALOG: id: problem` finding per problem of `mutants` against `root`."""
    findings: list[str] = []
    seen: set[str] = set()
    for m in mutants:
        if not _ID.fullmatch(m.mutant_id):
            findings.append(f"CATALOG: {m.mutant_id}: id is not lower-case kebab-case")
        if m.mutant_id in seen:
            findings.append(f"CATALOG: {m.mutant_id}: duplicate id")
        seen.add(m.mutant_id)
        findings.extend(f"CATALOG: {m.mutant_id}: {problem}" for problem in _mutant_problems(root, m, allowed_roots))
    return findings


def select(mutants: Sequence[Mutant], only: Sequence[str]) -> list[Mutant]:
    """Return the mutants named by `only` in catalog order, or all of them when `only` is empty."""
    if not only:
        return list(mutants)
    known = {m.mutant_id for m in mutants}
    unknown = sorted(set(only) - known)
    if unknown:
        raise cli.ToolError("UNKNOWN_MUTANT", ", ".join(unknown))
    wanted = set(only)
    return [m for m in mutants if m.mutant_id in wanted]


# ------------------------------------------------------------------------------------- mutation and commands


def apply_mutant(text: str, m: Mutant) -> str:
    """Return `text` with the single line equal to `m.original` replaced by `m.replacement`."""
    lines = text.split("\n")
    hits = [index for index, line in enumerate(lines) if line == m.original]
    if len(hits) != 1:
        raise cli.ToolError("MUTANT_LINE", f"{m.mutant_id}: {len(hits)} matching lines in {m.path}, expected 1")
    lines[hits[0]] = m.replacement
    return "\n".join(lines)


def killer_command(m: Mutant) -> list[str]:
    """Return the forge arguments that run exactly the killer tests of `m`."""
    contracts = "|".join(m.test_contracts)
    tests = "|".join(m.test_names)
    return [
        "test",
        "--offline",
        "--color",
        "never",
        "--match-path",
        m.test_path,
        "--match-contract",
        f"^({contracts})$",
        "--match-test",
        f"^({tests})(\\(|$)",
    ]


def classify(returncode: int, results: Sequence[tuple[str, str]], test_names: Sequence[str]) -> str:
    """Classify a killer run from the reported results of its named tests."""
    passed = {name for status, name in results if status == "PASS"}
    failed = {name for status, name in results if status == "FAIL"}
    if returncode == 0 and not failed and passed.issuperset(test_names):
        return "survived"
    if returncode not in (0, TIMEOUT_RC) and not failed.isdisjoint(test_names):
        return "killed"
    return "invalid"


def forge_runner(forge: str, timeout: int) -> Runner:
    """Return a runner that executes `forge` with a timeout and captures stdout and stderr."""

    def run(args: Sequence[str], cwd: Path) -> tuple[int, str]:
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        try:
            proc = subprocess.run(
                [forge, *args],
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return TIMEOUT_RC, "TIMEOUT"
        return proc.returncode, proc.stdout + proc.stderr

    return run


# ---------------------------------------------------------------------------------------------- campaign


def fingerprint(root: Path, parts: Sequence[str] = FINGERPRINT_PATHS) -> str:
    """Return a SHA-256 over the relative paths and contents of `parts` under `root`."""
    digest = hashlib.sha256()
    for part in parts:
        base = root / part
        if base.is_file():
            files = [base]
        elif base.is_dir():
            files = sorted((p for p in base.rglob("*") if p.is_file()), key=lambda p: p.as_posix())
        else:
            continue
        for path in files:
            rel = path.relative_to(root).as_posix()
            if any(rel.startswith(skip + "/") for skip in FINGERPRINT_SKIP):
                continue
            digest.update(rel.encode("utf-8") + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _ignore(root: Path) -> Callable[[str, list[str]], set[str]]:
    """Return a copytree filter that skips build outputs, caches and version-control data."""

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped = {name for name in names if name in ANY_IGNORED}
        if Path(directory) == root:
            skipped |= {name for name in names if name in ROOT_IGNORED}
        return skipped

    return ignore


def _copy_file(copy: Path, relative: str, label: str) -> Path:
    """Return the regular file `relative` of `copy`, refusing absolute paths, symlinks, and escapes."""
    rel_path = Path(relative)
    path = copy / rel_path
    try:
        copy_root = copy.resolve()
        resolved = path.resolve()
        safe = (
            not rel_path.is_absolute()
            and not path.is_symlink()
            and path.is_file()
            and resolved.is_relative_to(copy_root)
            and resolved == copy_root / rel_path
        )
    except (OSError, RuntimeError):
        safe = False
    if not safe:
        raise cli.ToolError("UNSAFE_TARGET", f"{label}: {relative} is not a regular file of the copy")
    return path


def _target(copy: Path, m: Mutant) -> Path:
    """Return the source file of `m` inside `copy`, refusing anything that leaves the copy."""
    return _copy_file(copy, m.path, m.mutant_id)


def _last_line(output: str) -> str:
    """Return the last non-empty line of `output`, shortened for a one-line finding."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    return (lines[-1] if lines else "no output")[:200]


def _build(copy: Path, runner: Runner, *args: str) -> tuple[int, str]:
    return runner(["build", "--offline", "--color", "never", *args], copy)


def _rebind_checks_pin(copy: Path, restore: ExitStack) -> None:
    """Bind the cold fixture to the mutated checks runtime while retaining its codehash comparison."""
    # Every file read, executed or rewritten here must be a regular file of the disposable copy.
    tool = _copy_file(copy, CHECKS_HASH_TOOL, "checks pin")
    config_path = _copy_file(copy, CHECKS_HASH_CONFIG, "checks pin")
    cold = _copy_file(copy, CHECKS_PIN_SOURCE, "checks pin")
    try:
        helper = runpy.run_path(str(tool))
        label = config_path.as_posix()
        config = helper["parse_config"](helper["read_json"](config_path, label), label)
        build = helper["Build"](copy, "out")
        artifact = build.artifact("GlauxChecks")
        binding = helper["resolve_immutables"](build, artifact, config.immutables["GlauxChecks"])
        runtime = helper["materialize"](artifact, binding, config.addresses["pre_canonical"])
        pin = helper["hex0x"](helper["keccak256"](runtime))
    except (ImportError, KeyError, OSError, ValueError) as exc:
        raise cli.ToolError("CHECKS_PIN", f"cannot compute the mutated GlauxChecks runtime hash: {exc}") from exc

    pristine = cold.read_bytes()
    pattern = rb"(bytes32 constant CHECKS_HASH = )0x[0-9a-f]{64}(;)"
    updated, count = re.subn(pattern, rb"\g<1>" + pin.encode("ascii") + rb"\g<2>", pristine)
    if count != 1:
        raise cli.ToolError("CATALOG", "expected one CHECKS_HASH definition in GlauxCold.sol")
    restore.callback(cold.write_bytes, pristine)
    cold.write_bytes(updated)


def _baseline(copy: Path, mutants: Sequence[Mutant], runner: Runner, log: Callable[[str], None] | None) -> None:
    """Run every distinct killer command once on the unmodified copy; each must pass every named test."""
    groups: dict[tuple[str, ...], list[Mutant]] = {}
    for m in mutants:
        groups.setdefault(tuple(killer_command(m)), []).append(m)
    for command, group in groups.items():
        if log:
            log(f"baseline {group[0].test_path} ({len(group)} mutants)")
        returncode, output = runner(list(command), copy)
        names = sorted({name for m in group for name in m.test_names})
        results = _TEST_RESULT.findall(output)
        missing = sorted(set(names) - {name for status, name in results if status == "PASS"})
        if classify(returncode, results, names) != "survived":
            raise cli.ToolError(
                "BASELINE",
                f"{group[0].test_path}: return code {returncode}, tests not passing: {', '.join(missing) or 'none'}",
            )


def _run_one(copy: Path, m: Mutant, runner: Runner, log: Callable[[str], None] | None) -> Outcome:
    """Apply `m` to the copy, run its killer command, restore the file and classify the result."""
    target = _target(copy, m)
    pristine = target.read_bytes()
    mutated = apply_mutant(pristine.decode("utf-8"), m).encode("utf-8")
    with ExitStack() as restore:
        restore.callback(target.write_bytes, pristine)
        target.write_bytes(mutated)
        returncode, output = 0, ""
        if m.path == "src/GlauxChecks.sol" and m.test_path == "test/unit/SrcBranchCoverage.t.sol":
            # These direct checks tests deploy Cold in setUp. Its only change is the fixture's runtime hash.
            returncode, output = _build(copy, runner, "--ast", "--out", "out", m.path)
            if returncode == 0:
                _rebind_checks_pin(copy, restore)
        elif harnesses := _KILLER_HARNESSES.get(m.test_path):
            returncode, output = _build(copy, runner, *harnesses)
        if returncode == 0:
            returncode, output = runner(killer_command(m), copy)
    if target.read_bytes() != pristine:
        raise cli.ToolError("RESTORE", f"{m.mutant_id}: {m.path} was not restored")
    results = _TEST_RESULT.findall(output)
    status = classify(returncode, results, m.test_names)
    if status == "killed":
        failures = sum(status == "FAIL" and name in m.test_names for status, name in results)
        detail = f"{failures} failing tests"
    elif status == "survived":
        detail = f"killer tests passed: {', '.join(m.test_names)}"
    else:
        detail = f"return code {returncode}: {_last_line(output)}"
    if log:
        log(f"{m.mutant_id}: {status}")
    return Outcome(m.mutant_id, status, returncode, detail)


def run_campaign(
    root: Path,
    mutants: Sequence[Mutant],
    runner: Runner,
    workdir_parent: Path | None = None,
    keep: bool = False,
    log: Callable[[str], None] | None = None,
    *,
    allowed_roots: Sequence[str] = _SOURCE_ROOTS,
) -> list[Outcome]:
    """Run `mutants` on an isolated copy of `root` and return one outcome per mutant, in order.

    The real tree is never written: every mutation happens in a copy under a new
    temporary directory outside `root`, and the tree is fingerprinted before and
    after the campaign.
    """
    root = root.resolve()
    problems = validate_catalog(root, mutants, allowed_roots=allowed_roots)
    if problems:
        raise cli.ToolError("CATALOG", f"{len(problems)} problems, first: {problems[0]}")
    if not mutants:
        raise cli.ToolError("CATALOG", "no mutant selected")
    parent = (workdir_parent if workdir_parent is not None else Path(tempfile.gettempdir())).resolve()
    if parent == root or parent.is_relative_to(root):
        raise cli.ToolError("WORKDIR", "the work directory must be outside the repository")
    if not parent.is_dir():
        raise cli.ToolError("WORKDIR", f"{parent} is not a directory")
    before = fingerprint(root)
    work = Path(tempfile.mkdtemp(prefix="mutation-campaign-", dir=parent))
    try:
        copy = work / "repo"
        shutil.copytree(root, copy, symlinks=True, ignore=_ignore(root))
        # Path-filtered tests load the verifier by artifact name, so they do not compile its separate source unit.
        if (copy / P256_ANCHOR).is_file():
            returncode, output = _build(copy, runner, P256_ANCHOR)
            if returncode != 0:
                raise cli.ToolError("BASELINE_BUILD", f"P-256 fixture: return code {returncode}: {_last_line(output)}")
        harnesses = tuple(sorted({path for m in mutants for path in _KILLER_HARNESSES.get(m.test_path, ())}))
        if harnesses:
            returncode, output = _build(copy, runner, *harnesses)
            if returncode != 0:
                raise cli.ToolError(
                    "BASELINE_BUILD", f"killer harnesses: return code {returncode}: {_last_line(output)}"
                )
        _baseline(copy, mutants, runner, log)
        outcomes = [_run_one(copy, m, runner, log) for m in mutants]
    finally:
        if keep:
            if log:
                log(f"work directory kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    if fingerprint(root) != before:
        raise cli.ToolError("WORKTREE_CHANGED", "the repository tree changed during the campaign")
    return outcomes


def report(outcomes: Sequence[Outcome], scope: str | None = None) -> dict:
    """Return the deterministic JSON report of a campaign."""
    killed = sum(1 for o in outcomes if o.status == "killed")
    result = {
        "tool": TOOL,
        "total": len(outcomes),
        "killed": killed,
        "kill_rate": f"{killed}/{len(outcomes)}",
        "mutants": [
            {"id": o.mutant_id, "status": o.status, "returncode": o.returncode, "detail": o.detail} for o in outcomes
        ],
    }
    if scope is not None:
        result["scope"] = scope
    return result


def findings_of(outcomes: Sequence[Outcome], mutants: Sequence[Mutant]) -> list[str]:
    """Return one finding per mutant that was not killed."""
    by_id = {m.mutant_id: m for m in mutants}
    findings: list[str] = []
    for o in outcomes:
        if o.status == "survived":
            m = by_id[o.mutant_id]
            findings.append(f"SURVIVED: {o.mutant_id}: {m.guard} ({m.path}); {o.detail}")
        elif o.status != "killed":
            findings.append(f"INVALID: {o.mutant_id}: {o.detail}")
    return findings


# --------------------------------------------------------------------------------------------------- CLI


def _positive_int(text: str) -> int:
    """Parse a strictly positive integer argument."""
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def _parser() -> cli.StrictArgumentParser:
    parser = cli.StrictArgumentParser(TOOL)
    parser.add_argument("--root", type=Path, default=cli.REPO_ROOT)
    parser.add_argument("--forge", default="forge")
    parser.add_argument("--scope", choices=tuple(_CATALOGS), help="catalog to run (default: modules)")
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--check-catalog", action="store_true")
    parser.add_argument("--workdir", type=Path)
    parser.add_argument("--keep-workdir", action="store_true")
    parser.add_argument("--timeout", type=_positive_int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--verbose", action="store_true")
    return parser


def _log(message: str) -> None:
    sys.stderr.write(cli.printable(f"{TOOL}: progress: {message}") + "\n")
    sys.stderr.flush()


def _run(args: argparse.Namespace) -> tuple[list[str], str]:
    root = args.root.resolve()
    scope = args.scope or "modules"
    mutants = select(catalog_for_scope(scope), args.only)
    allowed_roots = _SCOPE_ROOTS[scope]
    if args.check_catalog:
        return validate_catalog(root, mutants, allowed_roots=allowed_roots), f"OK {len(mutants)} mutants in catalog"
    forge = shutil.which(args.forge)
    if forge is None:
        raise cli.ToolError("FORGE_MISSING", f"{args.forge} not found on PATH")
    outcomes = run_campaign(
        root,
        mutants,
        forge_runner(forge, args.timeout),
        workdir_parent=args.workdir,
        keep=args.keep_workdir,
        log=_log if args.verbose else None,
        allowed_roots=allowed_roots,
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(report(outcomes, args.scope), indent=2, sort_keys=True)
        args.json_out.write_text(payload + "\n", encoding="utf-8")
    killed = sum(1 for o in outcomes if o.status == "killed")
    return findings_of(outcomes, mutants), f"OK {killed}/{len(outcomes)} mutants killed"


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    return cli.run(TOOL, argv, _parser(), _run)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
