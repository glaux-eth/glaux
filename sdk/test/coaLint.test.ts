// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type GovernancePolicy,
  type PhysicalCustodyLayout,
  COA_LINT_MAX_DOMAINS,
  COA_LINT_MAX_INPUT_BYTES,
  COA_LINT_MAX_SIGNERS,
  COA_LINT_MAX_U64,
  CodecError,
  analyzePhysicalCustody,
  comparePhysicalCustody,
  decodeCoalitionMask,
  lintPolicyRotation,
  parseGovernancePolicyJson,
  parsePhysicalCustodyJson,
} from "../src/index.js";

// ---------------------------------------------------------------------------------------------------------------
// Embedded reference fixtures.
// ---------------------------------------------------------------------------------------------------------------

const FIXTURE_CLEAN_JSON = `{
  "threshold": 2,
  "locations": ["home", "bank_box", "office"],
  "keys": {
    "K1": {"copies": [{"lost_with": ["home"], "exposed_with": ["home"]}]},
    "K2": {"copies": [{"lost_with": ["bank_box"], "exposed_with": ["bank_box"]}]},
    "K3": {"copies": [{"lost_with": ["office"], "exposed_with": ["office"]}]}
  }
}`;

const FIXTURE_FAKE_ICLOUD_JSON = `{
  "threshold": 2,
  "devices": ["phone"],
  "locations": ["home", "bank_box"],
  "cloud_accounts": ["icloud"],
  "keys": {
    "K1": {
      "copies": [{"lost_with": ["phone", "home"], "exposed_with": ["phone", "home"]}]
    },
    "K2": {
      "copies": [{"lost_with": ["phone", "home", "icloud"], "exposed_with": ["phone", "home", "icloud"]}]
    },
    "K3": {
      "copies": [{"lost_with": ["bank_box"], "exposed_with": ["bank_box"]}]
    }
  }
}`;

const FIXTURE_SIX_SUPPORTS_JSON = `{
  "threshold": 2,
  "devices": ["phone"],
  "locations": ["home", "office", "bank_box", "offline_safe"],
  "cloud_accounts": ["icloud"],
  "keys": {
    "K1": {"copies": [{"lost_with": ["phone"], "exposed_with": ["phone"]}]},
    "K2": {"copies": [{"lost_with": ["home"], "exposed_with": ["home"]}]},
    "K3": {"copies": [{"lost_with": ["office"], "exposed_with": ["office"]}]},
    "K4": {
      "shares": {
        "threshold": 2,
        "parts": {
          "A": [
            {"lost_with": ["home"], "exposed_with": ["home"]},
            {"lost_with": ["bank_box"], "exposed_with": ["bank_box"]}
          ],
          "B": [
            {"lost_with": ["offline_safe"], "exposed_with": ["offline_safe"]},
            {"lost_with": ["icloud"], "exposed_with": ["icloud"]}
          ]
        }
      }
    }
  }
}`;

const FIXTURE_COUNCIL_9OF12_JSON = `{
  "signers": ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L"],
  "threshold": 9
}`;

const FIXTURE_COUNCIL_12OF12_JSON = `{
  "signers": ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L"],
  "threshold": 12
}`;

const FIXTURE_COUNCIL_CONCENTRATED_JSON = `{
  "signers": ["A", "D", "E", "F", "G", "H", "I", "J", "K", "L"],
  "weights": {
    "A": 3,
    "D": 1,
    "E": 1,
    "F": 1,
    "G": 1,
    "H": 1,
    "I": 1,
    "J": 1,
    "K": 1,
    "L": 1
  },
  "threshold": 9
}`;

const FIXTURE_COUNCIL_DEADLOCK_JSON = `{
  "signers": ["A", "B", "C", "D", "E", "F", "G", "H"],
  "threshold": 9
}`;

const FIXTURE_COUNCIL_ROTATION_JSON = `{
  "signers": ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L2"],
  "threshold": 9
}`;

const CLEAN = parsePhysicalCustodyJson(FIXTURE_CLEAN_JSON);
const FAKE = parsePhysicalCustodyJson(FIXTURE_FAKE_ICLOUD_JSON);
const SIX = parsePhysicalCustodyJson(FIXTURE_SIX_SUPPORTS_JSON);
const COUNCIL = parseGovernancePolicyJson(FIXTURE_COUNCIL_9OF12_JSON);
const UNANIMOUS = parseGovernancePolicyJson(FIXTURE_COUNCIL_12OF12_JSON);
const CONCENTRATED = parseGovernancePolicyJson(FIXTURE_COUNCIL_CONCENTRATED_JSON);
const DEADLOCK = parseGovernancePolicyJson(FIXTURE_COUNCIL_DEADLOCK_JSON);
const ROTATION = parseGovernancePolicyJson(FIXTURE_COUNCIL_ROTATION_JSON);

function findScenario<T extends { readonly domains: readonly string[] }>(
  scenarios: readonly T[],
  domains: readonly string[],
): T {
  const target = [...domains].sort().join(",");
  const found = scenarios.find((s) => [...s.domains].sort().join(",") === target);
  assert.ok(found, `missing scenario for [${domains.join(", ")}]`);
  return found;
}

// ---------------------------------------------------------------------------------------------------------------
// Physical custody fixtures and invariants.
// ---------------------------------------------------------------------------------------------------------------

test("glaux-2of3-clean-3locations survives every single loss with zero single points", () => {
  const result = analyzePhysicalCustody(CLEAN);
  assert.equal(result.safe, true);
  assert.equal(result.recoverable, true);
  assert.equal(result.compromisedReachesQuorum, false);
  assert.deepEqual(result.singlePointsOfFailure, []);
  assert.deepEqual(result.singlePointsOfCompromise, []);
  assert.deepEqual(result.furtherPointsOfCompromise, []);
  assert.deepEqual(result.findings, []);
  assert.deepEqual(
    result.lossSurvival.map((r) => [r.recoverable, r.total]),
    [[1, 1], [3, 3], [0, 3], [0, 1]],
  );
  assert.deepEqual(
    result.compromiseQuorum.map((r) => [r.reachesQuorum, r.total]),
    [[0, 3], [3, 3]],
  );
  assert.deepEqual([result.allLoss.matching, result.allLoss.total], [4, 8]);
  assert.deepEqual([result.allCompromise.matching, result.allCompromise.total], [4, 8]);
});

test("glaux-2of3-fake-icloud flags phone and home as single points of failure and compromise", () => {
  const result = analyzePhysicalCustody(FAKE);
  assert.equal(result.safe, false);
  assert.equal(result.recoverable, true);
  assert.deepEqual(result.singlePointsOfFailure, ["phone", "home"]);
  assert.deepEqual(result.singlePointsOfCompromise, ["phone", "home"]);
  assert.deepEqual(
    result.findings.map((f) => f.code),
    ["SINGLE_POINT_OF_FAILURE", "SINGLE_POINT_OF_COMPROMISE"],
  );
  assert.deepEqual(
    result.lossSurvival.map((r) => [r.recoverable, r.total]),
    [[1, 1], [2, 4], [0, 6], [0, 4]],
  );
  assert.deepEqual(
    result.compromiseQuorum.map((r) => [r.reachesQuorum, r.total]),
    [[2, 4], [6, 6]],
  );
  assert.deepEqual([result.allLoss.matching, result.allLoss.total], [3, 16]);
  assert.deepEqual([result.allCompromise.matching, result.allCompromise.total], [13, 16]);
  assert.deepEqual(findScenario(result.lossScenarios, ["phone"]).survivingKeys, ["K3"]);
  assert.deepEqual(findScenario(result.compromiseScenarios, ["phone"]).exposedKeys, ["K1", "K2"]);
  assert.deepEqual(findScenario(result.compromiseScenarios, ["icloud"]).exposedKeys, ["K2"]);
});

test("glaux-2of4-six-supports matches exact 15/15, 13/15, 17/20, and 34/64 counts", () => {
  const baseline = analyzePhysicalCustody(SIX);
  assert.equal(baseline.safe, true);
  assert.deepEqual(baseline.findings, []);
  assert.deepEqual(
    baseline.lossSurvival.map((r) => [r.recoverable, r.total]),
    [[1, 1], [6, 6], [15, 15], [17, 20]],
  );
  assert.deepEqual([baseline.allLoss.matching, baseline.allLoss.total], [44, 64]);
  assert.deepEqual([baseline.allCompromise.matching, baseline.allCompromise.total], [44, 64]);

  const compromised = analyzePhysicalCustody(SIX, { compromisedDomains: ["phone"] });
  assert.equal(compromised.safe, false);
  assert.deepEqual(compromised.quarantinedKeys, ["K1"]);
  assert.equal(compromised.compromisedReachesQuorum, false);
  assert.deepEqual(compromised.furtherPointsOfCompromise, ["home", "office"]);
  assert.deepEqual(
    compromised.findings.map((f) => f.code),
    ["FURTHER_SINGLE_POINT_OF_COMPROMISE"],
  );
  assert.deepEqual(
    compromised.lossSurvival.map((r) => [r.recoverable, r.total]),
    [[1, 1], [6, 6], [13, 15], [11, 20]],
  );
  assert.equal(compromised.lossSurvival[2]?.percent?.toFixed(2), "86.67");
  assert.deepEqual(
    compromised.compromiseQuorum.map((r) => [r.reachesQuorum, r.total]),
    [[0, 6], [5, 15]],
  );
  assert.deepEqual([compromised.allLoss.matching, compromised.allLoss.total], [34, 64]);
  assert.deepEqual([compromised.allCompromise.matching, compromised.allCompromise.total], [44, 64]);

  const blocked = compromised.lossScenarios.filter((s) => !s.quorum);
  assert.equal(blocked.length, 2);
  for (const pair of [["home", "office"], ["home", "bank_box"]]) {
    assert.equal(findScenario(compromised.lossScenarios, pair).quorum, false);
  }
  // Two copies of share A count as one share; A and B together expose K4.
  assert.deepEqual(findScenario(compromised.compromiseScenarios, ["home", "bank_box"]).exposedKeys, ["K2"]);
  assert.deepEqual(findScenario(compromised.compromiseScenarios, ["bank_box", "icloud"]).exposedKeys, ["K4"]);
});

test("declared incident combines with one further compromise across all five cases", () => {
  const cases: readonly [readonly string[], readonly string[] | null][] = [
    [[], []],
    [["phone"], ["home", "office"]],
    [["icloud"], ["home"]],
    [["bank_box", "icloud"], ["phone", "home", "office"]],
    [["phone", "home"], null],
  ];
  for (const [incident, expectedFurther] of cases) {
    const result = analyzePhysicalCustody(SIX, { compromisedDomains: incident });
    assert.deepEqual(result.furtherPointsOfCompromise, expectedFurther, JSON.stringify(incident));
    assert.equal(result.compromisedReachesQuorum, expectedFurther === null);
    if (expectedFurther === null) {
      assert.equal(result.safe, false);
      assert.ok(result.findings.some((f) => f.code === "COMPROMISED_QUORUM"));
    }
  }
});

test("synced passkey copy eliminates single-point failure but not single-point compromise", () => {
  const syncedJson = FIXTURE_FAKE_ICLOUD_JSON.replace(
    `[{"lost_with": ["phone", "home", "icloud"], "exposed_with": ["phone", "home", "icloud"]}]`,
    `[{"lost_with": ["phone", "home"], "exposed_with": ["phone", "home"]},
      {"lost_with": ["icloud"], "exposed_with": ["icloud"]}]`,
  );
  assert.notEqual(syncedJson, FIXTURE_FAKE_ICLOUD_JSON);
  const result = analyzePhysicalCustody(parsePhysicalCustodyJson(syncedJson));
  assert.equal(result.safe, false);
  assert.deepEqual(result.singlePointsOfFailure, []);
  assert.deepEqual(result.singlePointsOfCompromise, ["phone", "home"]);
  assert.deepEqual(result.findings.map((f) => f.code), ["SINGLE_POINT_OF_COMPROMISE"]);
});

test("comparePhysicalCustody detects reused exposed keys during rotation", () => {
  const cleanRotation = comparePhysicalCustody(FAKE, CLEAN);
  assert.equal(cleanRotation.safe, true);
  assert.deepEqual(cleanRotation.reusedExposedKeys, []);
  assert.deepEqual(cleanRotation.findings, []);

  const unsafeReuse = comparePhysicalCustody(FAKE, CLEAN, { compromisedDomains: ["phone"] });
  assert.equal(unsafeReuse.before.compromisedReachesQuorum, true);
  assert.equal(unsafeReuse.before.recoverable, false);
  assert.equal(unsafeReuse.before.singlePointsOfFailure, null);
  assert.equal(unsafeReuse.before.furtherPointsOfCompromise, null);
  assert.deepEqual(unsafeReuse.before.quarantinedKeys, ["K1", "K2"]);
  assert.deepEqual(unsafeReuse.after.quarantinedKeys, []);
  assert.deepEqual(unsafeReuse.reusedExposedKeys, ["K1", "K2"]);
  assert.equal(unsafeReuse.safe, false);
  assert.deepEqual(unsafeReuse.findings.map((f) => f.code), ["REUSED_EXPOSED_KEYS"]);

  // Replacing exposed keys with fresh IDs clears REUSED_EXPOSED_KEYS.
  const freshAfter: PhysicalCustodyLayout = {
    threshold: 2,
    locations: ["home", "bank_box", "office"],
    keys: {
      K1_new: { copies: [{ lost_with: ["home"], exposed_with: ["home"] }] },
      K2_new: { copies: [{ lost_with: ["bank_box"], exposed_with: ["bank_box"] }] },
      K3: { copies: [{ lost_with: ["office"], exposed_with: ["office"] }] },
    },
  };
  const safeRotation = comparePhysicalCustody(FAKE, freshAfter, { compromisedDomains: ["phone"] });
  assert.equal(safeRotation.safe, true);
  assert.deepEqual(safeRotation.reusedExposedKeys, []);
  assert.deepEqual(safeRotation.findings, []);
});

test("comparePhysicalCustody detects an exposed share carried into the new layout", () => {
  const at = (domain: string) => [{ lost_with: [domain], exposed_with: [domain] }];
  const before: PhysicalCustodyLayout = {
    threshold: 1,
    locations: ["phone", "home", "bank"],
    keys: { K: { shares: { threshold: 2, parts: { A: at("phone"), B: at("home"), C: at("bank") } } } },
  };
  const afterWith = (firstShare: string): PhysicalCustodyLayout => ({
    threshold: 1,
    locations: ["home", "bank", "safe"],
    keys: { K: { shares: { threshold: 2, parts: { [firstShare]: at("safe"), B: at("home"), C: at("bank") } } } },
  });
  const incident = { compromisedDomains: ["phone"] };

  // The attacker already holds share A, so home or bank alone would complete the key.
  const moved = comparePhysicalCustody(before, afterWith("A"), incident);
  assert.equal(moved.after.safe, true);
  assert.deepEqual(moved.reusedExposedKeys, []);
  assert.deepEqual(moved.reusedExposedShares, [{ key: "K", share: "A" }]);
  assert.deepEqual(moved.findings.map((f) => f.code), ["REUSED_EXPOSED_SHARES"]);
  assert.equal(moved.safe, false);

  const reshared = comparePhysicalCustody(before, afterWith("A2"), incident);
  assert.deepEqual(reshared.reusedExposedShares, []);
  assert.equal(reshared.safe, true);
  assert.equal(comparePhysicalCustody(before, afterWith("A")).safe, true);
});

test("full key copies and threshold shares act as alternative recovery and exposure paths", () => {
  const layout: PhysicalCustodyLayout = {
    threshold: 1,
    locations: ["a", "b", "c"],
    cloud_accounts: ["backup"],
    keys: {
      K1: {
        copies: [{ lost_with: ["backup"], exposed_with: [] }],
        shares: {
          threshold: 2,
          parts: {
            S1: [{ lost_with: ["a"], exposed_with: ["a"] }],
            S2: [{ lost_with: ["b"], exposed_with: ["b"] }],
            S3: [{ lost_with: ["c"], exposed_with: ["c"] }],
          },
        },
      },
    },
  };
  const baseline = analyzePhysicalCustody(layout);
  assert.equal(findScenario(baseline.lossScenarios, ["a", "backup"]).quorum, true);
  assert.equal(findScenario(baseline.lossScenarios, ["a", "b"]).quorum, true);
  assert.equal(findScenario(baseline.compromiseScenarios, ["a", "c"]).quorum, true);
  assert.equal(findScenario(baseline.compromiseScenarios, ["a", "backup"]).quorum, false);

  const incident = analyzePhysicalCustody(layout, { compromisedDomains: ["a", "b"] });
  assert.equal(incident.safe, false);
  assert.deepEqual(incident.quarantinedKeys, ["K1"]);
  assert.equal(incident.allLoss.matching, 0);
  assert.equal(incident.singlePointsOfFailure, null);
});

test("physical domain limit accepts exactly 16 domains (65,536 subsets) and rejects 17", () => {
  const makeLayout = (n: number): PhysicalCustodyLayout => ({
    threshold: 1,
    locations: Array.from({ length: n }, (_, i) => `D${i}`),
    keys: { K: { copies: [{ lost_with: ["D15"], exposed_with: ["D15"] }] } },
  });
  const result = analyzePhysicalCustody(makeLayout(COA_LINT_MAX_DOMAINS));
  assert.deepEqual([result.allLoss.matching, result.allLoss.total], [32_768, 65_536]);
  assert.deepEqual([result.allCompromise.matching, result.allCompromise.total], [32_768, 65_536]);
  assert.deepEqual([result.lossSurvival[2]?.recoverable, result.lossSurvival[2]?.total], [105, 120]);
  assert.deepEqual([result.compromiseQuorum[1]?.reachesQuorum, result.compromiseQuorum[1]?.total], [15, 120]);

  assert.throws(() => analyzePhysicalCustody(makeLayout(COA_LINT_MAX_DOMAINS + 1)), /expected 1 to 16 domains/);
});

// ---------------------------------------------------------------------------------------------------------------
// Governance policy rotation linter fixtures and invariants.
// ---------------------------------------------------------------------------------------------------------------

test("council-9of12 unchanged passes with exact power indices", () => {
  const report = lintPolicyRotation(COUNCIL, COUNCIL);
  assert.equal(report.safe, true);
  assert.equal(report.verdict, "pass");
  assert.equal(report.exitCode, 0);
  assert.deepEqual(report.findings, []);
  assert.equal(report.gainedTotal, 0);
  assert.equal(report.lostTotal, 0);
  assert.equal(report.before.winning, 299);
  assert.equal(report.before.minimalWinning, 220);
  assert.equal(report.before.minSigners, 9);
  assert.equal(report.before.minBlockers, 4);
  assert.equal(report.before.maxToleratedLosses, 3);
  for (const p of report.power) {
    assert.equal(p.before.swings, 165);
    assert.equal(p.before.banzhaf.text, "1/12");
    assert.equal(p.before.shapley.text, "1/12");
  }
});

test("council-12of12 fails availability_floor unless explicitly overridden", () => {
  const report = lintPolicyRotation(COUNCIL, UNANIMOUS);
  assert.equal(report.safe, false);
  assert.equal(report.verdict, "availability_floor");
  assert.equal(report.exitCode, 1);
  assert.equal(report.before.winning, 299);
  assert.equal(report.after.winning, 1);
  assert.equal(report.gainedTotal, 0);
  assert.equal(report.lostTotal, 298);
  assert.equal(report.before.maxToleratedLosses, 3);
  assert.equal(report.after.maxToleratedLosses, 0);
  assert.deepEqual(report.availabilityFloor, { required: 3, explicit: false, violated: true });
  assert.deepEqual(report.findings.map((f) => f.code), ["AVAILABILITY_FLOOR_VIOLATED"]);

  const overridden = lintPolicyRotation(COUNCIL, UNANIMOUS, { minAvailabilityLoss: 0 });
  assert.equal(overridden.safe, true);
  assert.equal(overridden.verdict, "pass");
  assert.equal(overridden.exitCode, 0);
  assert.deepEqual(overridden.availabilityFloor, { required: 0, explicit: true, violated: false });

  // Boundary floors fail closed.
  for (const [floor, expectedVerdict] of [
    [3, "pass"],
    [4, "availability_floor"],
    [12, "availability_floor"],
    [13, "availability_floor"],
    [4_294_967_295, "availability_floor"],
  ] as const) {
    const r = lintPolicyRotation(COUNCIL, COUNCIL, { minAvailabilityLoss: floor });
    assert.equal(r.verdict, expectedVerdict, `floor=${floor}`);
  }
});

test("council-rotation requires explicit rename or allowGains declaration", () => {
  const undeclared = lintPolicyRotation(COUNCIL, ROTATION);
  assert.equal(undeclared.safe, false);
  assert.equal(undeclared.verdict, "unintended_gain");
  assert.equal(undeclared.minimalGained.length, 165);
  assert.equal(undeclared.minimalLost.length, 165);
  assert.equal(undeclared.gainedTotal, 165);
  assert.equal(undeclared.lostTotal, 165);
  assert.ok(undeclared.minimalGained.every((g) => g.members.includes("L2") && !g.allowed));
  assert.ok(undeclared.minimalLost.every((members) => members.includes("L")));

  const allowed = lintPolicyRotation(COUNCIL, ROTATION, { allowGains: [["L2"]] });
  assert.equal(allowed.safe, true);
  assert.equal(allowed.verdict, "pass");
  assert.equal(allowed.gainedTotal, 165);
  assert.equal(allowed.unintendedTotal, 0);

  const partialAllow = lintPolicyRotation(COUNCIL, ROTATION, { allowGains: [["A", "L2"]] });
  assert.equal(partialAllow.verdict, "unintended_gain");
  assert.ok(partialAllow.unintendedTotal > 0);

  const renamed = lintPolicyRotation(COUNCIL, ROTATION, { renames: [{ from: "L", to: "L2" }] });
  assert.equal(renamed.safe, true);
  assert.equal(renamed.verdict, "pass");
  assert.equal(renamed.gainedTotal, 0);
  assert.equal(renamed.lostTotal, 0);
});

test("allowGains accepts a renamed signer under its old or its new ID", () => {
  const before: GovernancePolicy = { signers: ["A", "B", "L"], threshold: 3 };
  const after: GovernancePolicy = { signers: ["A", "B", "L2"], weights: { A: 2, B: 1, L2: 2 }, threshold: 4 };
  const renames = [{ from: "L", to: "L2" }];
  assert.equal(lintPolicyRotation(before, after, { renames }).verdict, "unintended_gain");

  const byNewId = lintPolicyRotation(before, after, { renames, allowGains: [["A", "L2"]] });
  assert.equal(byNewId.verdict, "pass");
  assert.equal(byNewId.unintendedTotal, 0);
  assert.deepEqual(byNewId.minimalGained, [{ members: ["A", "L"], allowed: true }]);
  assert.deepEqual(byNewId, lintPolicyRotation(before, after, { renames, allowGains: [["A", "L"]] }));

  // The alias names one signer. It must not widen the allowance to another coalition.
  assert.equal(
    lintPolicyRotation(before, after, { renames, allowGains: [["B", "L2"]] }).verdict,
    "unintended_gain",
  );
  assert.throws(
    () => lintPolicyRotation(before, after, { renames, allowGains: [["A", "L2"], ["L", "L2"]] }),
    (error) => error instanceof CodecError && /allowGains\[1\].*both IDs/.test(error.message),
  );
  // Without the rename, L and L2 are two different signers.
  assert.doesNotThrow(() => lintPolicyRotation(before, after, { allowGains: [["L", "L2"]] }));
});

test("council-concentrated reproduces exact 288 gains, 63 losses, and power shifts", () => {
  const report = lintPolicyRotation(COUNCIL, CONCENTRATED);
  assert.equal(report.safe, false);
  assert.equal(report.verdict, "unintended_gain");
  assert.equal(report.after.winning, 524);
  assert.equal(report.gainedTotal, 288);
  assert.equal(report.unintendedTotal, 288);
  assert.equal(report.lostTotal, 63);
  assert.equal(report.after.minSigners, 7);
  assert.equal(report.after.minBlockers, 2);
  assert.equal(report.minimalGained.length, 84);
  assert.equal(report.minimalLost.length, 54);
  assert.deepEqual(report.minimalGained[0]?.members, ["A", "D", "E", "F", "G", "H", "I"]);
  assert.deepEqual(report.weightEscalations, [{ id: "A", before: 1n, after: 3n }]);
  assert.equal(report.signers.join(""), "ABCDEFGHIJKL");
  assert.deepEqual(report.power.slice(0, 4).map((p) => p.after.swings), [516, 0, 0, 228]);
  assert.equal(report.power[0]?.after.banzhaf.text, "43/214");
  assert.equal(report.power[3]?.after.banzhaf.text, "19/214");
  assert.equal(report.power[0]?.after.shapley.text, "3/10");
  assert.equal(report.power[1]?.after.shapley.text, "0/1");
  assert.equal(report.power[3]?.after.shapley.text, "7/90");
  assert.deepEqual(
    report.findings.map((f) => f.code),
    ["UNINTENDED_GAIN", "AVAILABILITY_FLOOR_VIOLATED", "WEIGHT_ESCALATION"],
  );

  const twoDoubles: GovernancePolicy = {
    signers: ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L"],
    weights: { A: 2, B: 0, C: 2, D: 0, E: 1, F: 1, G: 1, H: 1, I: 1, J: 1, K: 1, L: 1 },
    threshold: 9,
  };
  const report2 = lintPolicyRotation(COUNCIL, twoDoubles);
  assert.equal(report2.after.winning, 444);
  assert.equal(report2.gainedTotal, 212);
  assert.equal(report2.lostTotal, 67);
  assert.equal(report2.after.minSigners, 7);
  assert.equal(report2.after.minBlockers, 2);
  assert.equal(report2.minimalGained.length, 72);
});

test("council-deadlock returns verdict deadlock (exitCode 3) even with floor override", () => {
  const report = lintPolicyRotation(COUNCIL, DEADLOCK);
  assert.equal(report.safe, false);
  assert.equal(report.verdict, "deadlock");
  assert.equal(report.exitCode, 3);
  assert.equal(report.gainedTotal, 0);
  assert.equal(report.lostTotal, 299);
  assert.equal(report.after.deadlocked, true);
  assert.equal(report.after.minSigners, null);
  assert.equal(report.after.minBlockers, 0);
  assert.equal(report.after.maxToleratedLosses, null);
  assert.equal(report.power[0]?.after.banzhaf.text, "0/1");
  assert.equal(report.power[0]?.after.shapley.text, "0/1");
  assert.ok(report.findings.some((f) => f.code === "DEADLOCK"));

  assert.equal(lintPolicyRotation(COUNCIL, DEADLOCK, { minAvailabilityLoss: 0 }).verdict, "deadlock");
  assert.equal(lintPolicyRotation(COUNCIL, DEADLOCK, { minAvailabilityLoss: 13 }).exitCode, 3);

  // Repairing a deadlock grants power to coalitions that previously had none; no baseline floor exists.
  const repair = lintPolicyRotation(DEADLOCK, COUNCIL);
  assert.equal(repair.verdict, "unintended_gain");
  assert.equal(repair.gainedTotal, 299);
  assert.deepEqual(repair.availabilityFloor, { required: null, explicit: false, violated: false });
});

test("veto sets, equivalent rescaled weights, and known power game match exact reference values", () => {
  const open: GovernancePolicy = { signers: ["A", "B", "C"], threshold: 2 };
  const vetoed: GovernancePolicy = { signers: ["A", "B", "C"], threshold: 2, veto_sets: [["A"]] };

  const dropVeto = lintPolicyRotation(vetoed, open);
  assert.equal(dropVeto.verdict, "unintended_gain");
  assert.deepEqual(dropVeto.minimalGained.map((g) => g.members), [["B", "C"]]);
  assert.equal(dropVeto.before.minBlockers, 1);
  assert.equal(dropVeto.after.minBlockers, 2);

  const addVeto = lintPolicyRotation(open, vetoed);
  assert.equal(addVeto.verdict, "availability_floor");
  assert.deepEqual(addVeto.minimalLost, [["B", "C"]]);

  const pairVeto: GovernancePolicy = {
    signers: ["A", "B", "C", "D"],
    weights: { A: 1, B: 1, C: 1, D: 0 },
    threshold: 2,
    veto_sets: [["A", "D"]],
  };
  const pairReport = lintPolicyRotation(pairVeto, pairVeto);
  assert.deepEqual(
    pairReport.after.minimalMasks.map((m) => decodeCoalitionMask(pairReport.signers, m).join(" ")),
    ["A B", "A C", "B C D"],
  );

  // Rescaled weights with identical winning coalitions pass while recording info escalation.
  const rescaled: GovernancePolicy = {
    signers: ["A", "B", "C"],
    weights: { A: 2, B: 2, C: 1 },
    threshold: 3,
  };
  const eq = lintPolicyRotation(open, rescaled);
  assert.equal(eq.safe, true);
  assert.equal(eq.verdict, "pass");
  assert.equal(eq.gainedTotal, 0);
  assert.equal(eq.lostTotal, 0);
  assert.deepEqual(eq.weightEscalations.map((e) => e.id), ["A", "B"]);
  assert.deepEqual(eq.findings.map((f) => [f.code, f.severity]), [["WEIGHT_ESCALATION", "info"]]);

  // Known 3-player game (51; 50, 49, 1): Banzhaf = 3/5, Shapley-Shubik = 2/3.
  const game: GovernancePolicy = {
    signers: ["A", "B", "C"],
    weights: { A: 50, B: 49, C: 1 },
    threshold: 51,
  };
  const gameReport = lintPolicyRotation(game, game);
  assert.deepEqual(gameReport.power.map((p) => p.after.swings), [3, 1, 1]);
  assert.deepEqual(gameReport.power.map((p) => p.after.pivots), [4n, 1n, 1n]);
  assert.equal(gameReport.power[0]?.after.banzhaf.text, "3/5");
  assert.equal(gameReport.power[0]?.after.shapley.text, "2/3");

  // Rename preserves veto rights.
  const vetoBefore: GovernancePolicy = { signers: ["A", "B"], threshold: 1, veto_sets: [["A"]] };
  const vetoAfter: GovernancePolicy = { signers: ["A2", "B"], threshold: 1, veto_sets: [["A2"]] };
  const vetoRenamed = lintPolicyRotation(vetoBefore, vetoAfter, { renames: [{ from: "A", to: "A2" }] });
  assert.equal(vetoRenamed.safe, true);
  assert.equal(vetoRenamed.gainedTotal, 0);
  assert.equal(vetoRenamed.lostTotal, 0);
});

test("20 signers compute exact C(20,10) and 20! Shapley indices, and 21 signers are rejected", () => {
  const ids = Array.from({ length: COA_LINT_MAX_SIGNERS + 1 }, (_, i) => `S${i}`);
  const first: GovernancePolicy = { signers: ids.slice(0, COA_LINT_MAX_SIGNERS), threshold: 10 };
  const report = lintPolicyRotation(first, first);
  assert.equal(report.after.minimalWinning, 184_756);
  assert.equal(report.after.winning, 616_666);
  assert.equal(report.power[19]?.after.shapley.text, "1/20");

  // Combined union has 21 signers -> fail closed.
  const second: GovernancePolicy = { signers: ids.slice(1), threshold: 10 };
  assert.throws(() => lintPolicyRotation(first, second), /limit is 20/);
  assert.throws(() => lintPolicyRotation({ signers: ids, threshold: 10 }, first), /limit is 20/);
});

test("large u64 weights up to 2^64 - 1 work cleanly without floating-point rounding", () => {
  const half = 1n << 62n;
  const before: GovernancePolicy = {
    signers: ["A", "B", "C"],
    weights: { A: half, B: half, C: half },
    threshold: half * 2n,
  };
  const after: GovernancePolicy = {
    signers: ["A", "B", "C"],
    weights: { A: half + 1n, B: half, C: half - 1n },
    threshold: half * 2n,
  };
  const report = lintPolicyRotation(before, after);
  // B + C = 2*half - 1 < 2*half, so B+C loses quorum while A+B and A+C keep it.
  assert.equal(report.verdict, "availability_floor");
  assert.equal(report.gainedTotal, 0);
  assert.equal(report.lostTotal, 1);
  assert.deepEqual(report.minimalLost, [["B", "C"]]);
});

// ---------------------------------------------------------------------------------------------------------------
// Independent brute-force oracle over random policies.
// ---------------------------------------------------------------------------------------------------------------

test("random policies match independent brute-force permutation and subset oracle", () => {
  let state = 0x9e37_79b9_7f4a_7c15n;
  const MASK64 = COA_LINT_MAX_U64;
  const below = (n: number): number => {
    state = (state ^ ((state << 13n) & MASK64)) & MASK64;
    state = (state ^ (state >> 7n)) & MASK64;
    state = (state ^ ((state << 17n) & MASK64)) & MASK64;
    return Number(state % BigInt(n));
  };

  const randomPolicy = (): GovernancePolicy => {
    const signers: string[] = [];
    const weights: Record<string, number> = {};
    for (let i = 0; i < 5; i++) {
      if (i === 0 || below(4) > 0) {
        const id = `S${i}`;
        signers.push(id);
        weights[id] = below(4);
      }
    }
    const total = signers.reduce((sum, id) => sum + (weights[id] ?? 0), 0);
    const threshold = 1 + below(total + 1);
    const vetoSets: string[][] = [];
    const vetoCount = below(3);
    for (let v = 0; v < vetoCount; v++) {
      const set = signers.filter(() => below(2) === 0);
      if (set.length > 0) vetoSets.push(set);
    }
    return vetoSets.length > 0
      ? { signers, weights, threshold, veto_sets: vetoSets }
      : { signers, weights, threshold };
  };

  const oracleWins = (policy: GovernancePolicy, members: readonly string[]): boolean => {
    const memberSet = new Set(members);
    let weightSum = 0;
    for (const id of policy.signers) {
      if (memberSet.has(id)) weightSum += Number(policy.weights?.[id] ?? 1);
    }
    if (weightSum < Number(policy.threshold)) return false;
    return (policy.veto_sets ?? []).every((set) => set.some((id) => memberSet.has(id)));
  };

  const permutations = (n: number): number[][] => {
    if (n === 0) return [[]];
    const out: number[][] = [];
    for (const shorter of permutations(n - 1)) {
      for (let at = 0; at < n; at++) {
        const copy = shorter.slice();
        copy.splice(at, 0, n - 1);
        out.push(copy);
      }
    }
    return out;
  };

  const permCache = Array.from({ length: 6 }, (_, n) => permutations(n));
  const minimalElements = (masks: readonly number[]): number[] =>
    masks.filter((mask) => !masks.some((m) => m !== mask && (m & mask) === m)).sort((a, b) => a - b);

  for (let trial = 0; trial < 120; trial++) {
    const pBefore = randomPolicy();
    const pAfter = randomPolicy();
    const report = lintPolicyRotation(pBefore, pAfter);
    const n = report.signers.length;
    const total = 1 << n;
    const everyone = total - 1;

    const evalTable = (p: GovernancePolicy): boolean[] =>
      Array.from({ length: total }, (_, mask) => oracleWins(p, decodeCoalitionMask(report.signers, mask)));
    const bTable = evalTable(pBefore);
    const aTable = evalTable(pAfter);

    const gained: number[] = [];
    const lost: number[] = [];
    for (let mask = 0; mask < total; mask++) {
      if (!bTable[mask] && aTable[mask]) gained.push(mask);
      if (bTable[mask] && !aTable[mask]) lost.push(mask);
    }
    assert.equal(report.gainedTotal, gained.length);
    assert.equal(report.lostTotal, lost.length);

    const maskOf = (members: readonly string[]): number =>
      members.reduce((m, id) => m | (1 << report.signers.indexOf(id)), 0);
    assert.deepEqual(
      report.minimalGained.map((g) => maskOf(g.members)).sort((a, b) => a - b),
      minimalElements(gained),
    );
    assert.deepEqual(
      report.minimalLost.map(maskOf).sort((a, b) => a - b),
      minimalElements(lost),
    );

    const perms = permCache[n] as number[][];
    for (const [side, wins, key] of [
      [report.before, bTable, "before"],
      [report.after, aTable, "after"],
    ] as const) {
      let minBlockers = n + 1;
      let minSigners: number | null = null;
      for (let mask = 0; mask <= everyone; mask++) {
        let bits = 0;
        for (let b = mask; b !== 0; b &= b - 1) bits += 1;
        if (!wins[everyone ^ mask] && bits < minBlockers) minBlockers = bits;
        if (wins[mask] && (minSigners === null || bits < minSigners)) minSigners = bits;
      }
      assert.equal(side.minBlockers, minBlockers);
      assert.equal(side.minSigners, minSigners);

      const pivots = Array.from({ length: n }, () => 0n);
      for (const order of perms) {
        let mask = 0;
        for (const i of order) {
          const joined = mask | (1 << i);
          if (!wins[mask] && wins[joined]) pivots[i] = (pivots[i] as bigint) + 1n;
          mask = joined;
        }
      }
      for (let i = 0; i < n; i++) {
        let swings = 0;
        for (let mask = 0; mask <= everyone; mask++) {
          if (wins[mask] && !wins[mask & ~(1 << i)]) swings += 1;
        }
        const metric = key === "before" ? report.power[i]?.before : report.power[i]?.after;
        assert.equal(metric?.swings, swings);
        assert.equal(metric?.pivots, pivots[i]);
      }
    }
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Fail-closed validation (malformed JSON, invalid layouts, invalid policies, prototype attacks).
// ---------------------------------------------------------------------------------------------------------------

test("strict JSON parsers reject malformed JSON, duplicate keys, floats, and invalid layouts", () => {
  const deep = "[".repeat(40) + "]".repeat(40);
  for (const text of [
    "",
    "{",
    "[1,]",
    `{"a":1,}`,
    `{"a":1,"a":1}`,
    `{a:1}`,
    `01`,
    `1.`,
    `1e`,
    `-`,
    `+1`,
    `nul`,
    `truex`,
    `1 2`,
    `"a`,
    `"\n"`,
    `"\\x"`,
    `"\\u12g4"`,
    `"\\ud800"`,
    `"\\ud800\\u0041"`,
    `"\\udc00"`,
    deep,
  ]) {
    assert.throws(() => parseGovernancePolicyJson(text), CodecError, `accepted ${text.slice(0, 20)}`);
    assert.throws(() => parsePhysicalCustodyJson(text), CodecError, `accepted ${text.slice(0, 20)}`);
  }

  for (const [from, to, reason] of [
    [`"threshold": 2`, `"threshold": 0`, /layout threshold/],
    [`"threshold": 2`, `"threshold": 5`, /layout threshold/],
    [`"threshold": 2`, `"threshold": 2.5`, /whole number/],
    [`"office"]`, `"home"]`, /twice/],
    [`"exposed_with": ["office"]`, `"exposed_with": ["unknown"]`, /unknown domain/],
    [`"lost_with"`, `"lost_by"`, /not a field/],
    [`"lost_with": ["office"]`, `"lost_with": []`, /must name at least one domain/],
    [`"lost_with": ["office"]`, `"lost_with": ["office", "office"]`, /twice/],
    [`"exposed_with"`, `"exposed_with": [], "exposed_with"`, /duplicate key/],
  ] as const) {
    assert.throws(() => parsePhysicalCustodyJson(FIXTURE_CLEAN_JSON.replace(from, to)), reason);
  }

  const dupCrossCategory = FIXTURE_FAKE_ICLOUD_JSON.replace(
    `"devices": ["phone"]`,
    `"devices": ["home", "phone"]`,
  );
  assert.throws(() => parsePhysicalCustodyJson(dupCrossCategory), /declared twice/);

  const badSharesThreshold = FIXTURE_SIX_SUPPORTS_JSON.replaceAll(`"threshold": 2,`, `"threshold": 3,`);
  assert.throws(() => parsePhysicalCustodyJson(badSharesThreshold), /shares threshold/);
});

test("parsed documents keep `__proto__` and `constructor` as ordinary IDs", () => {
  const layout = parsePhysicalCustodyJson(`{
    "threshold": 1,
    "locations": ["a", "b"],
    "keys": {"__proto__": {"shares": {"threshold": 2, "parts": {
      "__proto__": [{"lost_with": ["a"], "exposed_with": ["a"]}],
      "constructor": [{"lost_with": ["b"], "exposed_with": ["b"]}]
    }}}}
  }`);
  const analysis = analyzePhysicalCustody(layout);
  assert.deepEqual(analysis.keys, ["__proto__"]);
  assert.deepEqual([analysis.allCompromise.matching, analysis.allCompromise.total], [1, 4]);

  const policy = parseGovernancePolicyJson(
    `{"signers":["__proto__","constructor"],"weights":{"__proto__":2,"constructor":1},"threshold":2}`,
  );
  const report = lintPolicyRotation(policy, policy);
  assert.deepEqual(report.before.weights, [2n, 1n]);
  assert.equal(report.before.winning, 2);
  assert.equal(report.verdict, "pass");
});

test("oversized input and IDs of a foreign type raise CodecError", () => {
  assert.throws(() => parseGovernancePolicyJson(" ".repeat(COA_LINT_MAX_INPUT_BYTES + 1)), /1 MiB limit/);
  assert.throws(
    () => parseGovernancePolicyJson(`{"signers":["A"],"threshold":${"9".repeat(100_000)}}`),
    /whole number/,
  );
  assert.throws(() => parseGovernancePolicyJson(`{"signers":["A"],"threshold":18446744073709551616}`), /whole number/);
  const cyclic: Record<string, unknown> = {};
  cyclic["self"] = cyclic;
  for (const from of [1n, cyclic, null, undefined]) {
    assert.throws(
      () => lintPolicyRotation(COUNCIL, ROTATION, { renames: [{ from: from as never, to: "L2" }] }),
      CodecError,
    );
  }
});

test("invalid governance policies, renames, allowances, and options fail closed", () => {
  for (const [json, reason] of [
    [`[]`, /plain object/],
    [`{"threshold":1}`, /missing field `signers`/],
    [`{"signers":["A"]}`, /missing field `threshold`/],
    [`{"signers":["A"],"threshold":1,"veto_set":[]}`, /not a field/],
    [`{"signers":[],"threshold":1}`, /must not be empty/],
    [`{"signers":["A","A"],"threshold":1}`, /twice/],
    [`{"signers":[1],"threshold":1}`, /must hold strings/],
    [`{"signers":["A,B"],"threshold":1}`, /invalid signer id/],
    [`{"signers":["\\u0410"],"threshold":1}`, /invalid signer id/],
    [`{"signers":["A"],"threshold":0}`, /at least 1/],
    [`{"signers":["A"],"threshold":1.0}`, /whole number/],
    [`{"signers":["A"],"threshold":-1}`, /whole number/],
    [`{"signers":["A"],"threshold":"1"}`, /must be a number/],
    [`{"signers":["A","B"],"threshold":1,"weights":{"A":1}}`, /no entry for B/],
    [`{"signers":["A"],"threshold":1,"weights":{"A":1,"B":1}}`, /not a signer/],
    [`{"signers":["A","B"],"threshold":1,"weights":{"A":18446744073709551615,"B":1}}`, /total weight/],
    [`{"signers":["A"],"threshold":1,"veto_sets":[[]]}`, /must not be empty/],
    [`{"signers":["A"],"threshold":1,"veto_sets":[["B"]]}`, /not a signer/],
  ] as const) {
    assert.throws(() => parseGovernancePolicyJson(json), reason, json);
  }

  for (const [from, to] of [["A", "L2"], ["L", "A"], ["L", "Z"], ["Z", "L2"], ["L", "L"]] as const) {
    assert.throws(() => lintPolicyRotation(COUNCIL, ROTATION, { renames: [{ from, to }] }), CodecError);
  }

  // Empty allowGains entry must never silently allow every coalition.
  assert.throws(() => lintPolicyRotation(COUNCIL, ROTATION, { allowGains: [[]] }), CodecError);
  assert.throws(() => lintPolicyRotation(COUNCIL, ROTATION, { allowGains: [["Z"]] }), CodecError);

  // Invalid minAvailabilityLoss bounds.
  for (const bad of [-1, 1.5, 4_294_967_296, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => lintPolicyRotation(COUNCIL, COUNCIL, { minAvailabilityLoss: bad }), CodecError);
  }

  // Unknown compromised domain.
  assert.throws(() => analyzePhysicalCustody(CLEAN, { compromisedDomains: ["unknown"] }), CodecError);
  assert.throws(() => comparePhysicalCustody(FAKE, CLEAN, { compromisedDomains: ["unknown"] }), CodecError);

  // Empty key object, missing copies/shares, non-plain objects, symbol keys, and prototype pollution.
  assert.throws(
    () => analyzePhysicalCustody({ threshold: 1, locations: ["home"], keys: { K1: {} } }),
    /at least one full copy or a set of shares/,
  );
  assert.throws(
    () => analyzePhysicalCustody({ threshold: 1, locations: ["home"], keys: { K1: { copies: [] } } }),
    /copies must not be empty/,
  );
  assert.throws(() => analyzePhysicalCustody(Object.create(CLEAN) as PhysicalCustodyLayout), CodecError);
  assert.throws(
    () => lintPolicyRotation(COUNCIL, COUNCIL, { [Symbol("x")]: 1 } as never),
    CodecError,
  );
});
