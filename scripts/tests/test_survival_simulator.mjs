// SPDX-License-Identifier: MIT
//
// Tests for docs/survival-simulator. Run from the repository root:
//
//   node --test scripts/tests/test_survival_simulator.mjs
//
// The simulator is a classic browser script. It is evaluated here in a fresh `vm` context with no DOM, so the
// tests exercise exactly the bytes that the page loads.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const ROOT = new URL("../../", import.meta.url);
const read = (path) => readFileSync(new URL(path, ROOT), "utf8");
const SOURCE = read("docs/survival-simulator/simulator.js");
const HTML = read("docs/survival-simulator/index.html");
const RECIPE = read("docs/recipes/agent-pocket.md");

function load() {
  const context = vm.createContext({});
  vm.runInContext(SOURCE, context, { filename: "simulator.js" });
  return context.GlauxSurvival;
}

const S = load();
const STATES = ["usable", "lost", "compromised"];
const DEVICES = ["phone-se", "synced-passkey", "hardware-wallet", "roaming-fido2"];
// Values from the vm realm carry foreign prototypes; compare their JSON form.
const plain = (value) => JSON.parse(JSON.stringify(value));

function scenario({ n, m, migrated = false, classical, pq, policy, artifacts, networks }) {
  return {
    migrated,
    classical: (classical || Array(n).fill("usable")).map((state, index) =>
      typeof state === "string" ? { device: DEVICES[index], domain: "", rpId: "", state } : state),
    pq: (pq || Array(m).fill("usable")).map((state) => (typeof state === "string" ? { domain: "", state } : state)),
    policy: policy || { type: "none", operating: "usable", guardian: "none" },
    artifacts: artifacts || { address: true, birthSegment: true, history: true, archivalRpc: true },
    networks: networks || { lagging: false, untouched: false },
  };
}

function* assignments(length) {
  for (let code = 0; code < 3 ** length; code++) {
    const states = [];
    let rest = code;
    for (let index = 0; index < length; index++) {
      states.push(STATES[rest % 3]);
      rest = Math.floor(rest / 3);
    }
    yield states;
  }
}

function withStates(base, changes) {
  const copy = plain(base);
  for (const [id, state] of Object.entries(changes)) {
    const seat = copy.classical.find((item) => item.id === id) || copy.pq.find((item) => item.id === id);
    assert.ok(seat, "unknown seat " + id);
    seat.state = state;
  }
  return copy;
}

// Array.from builds the array in this realm, so strict deep equality can compare it.
const ids = (items) => Array.from(items, (item) => item.id);
const network = (result, id) => result.networks.find((item) => item.id === id);

// A three-key reserve in which one compromised domain exposes P0 and P1. The holder keeps two usable reserve keys
// (P1, P2) but only one unexposed key, so the exposed quorum cannot be rotated out.
const irremovableReserve = () => [
  { domain: "Shared backup", state: "compromised" },
  { domain: "Shared backup", state: "usable" },
  "usable",
];
// A four-key reserve with two compromised keys and two clean keys, which can still rotate the quorum out.
const ROTATABLE_RESERVE = ["compromised", "compromised", "usable", "usable"];

// docs/client-guidance.md, "Keys left and what can be recovered", re-encoded row by row. A migrated hybrid copy
// follows the sentence after the table rows: after MIGRA the account spends only with post-quantum keys.
const ROWS = {
  classical: "Two or more classical keys",
  oneClassicalReserve: "One classical key and two or more reserve keys",
  oneClassicalNoReserve: "One classical key and fewer than two reserve keys",
  noClassicalReserve: "No classical key and two or more reserve keys",
  nativeShort: "Native n = 0 account with fewer than two reserve keys",
  single: "Any single key alone",
};

function documented({ n, m, migrated, usableClassical, usablePq }) {
  if ((n === 0 || migrated) && m < 2) return { row: null, verdict: "INVALID" };
  const rows = [];
  if (usableClassical + usablePq === 1) rows.push(ROWS.single);
  if (n === 0) {
    rows.push(usablePq >= 2 ? ROWS.noClassicalReserve : ROWS.nativeShort);
    return { rows, verdict: usablePq >= 2 ? "RECOVERABLE_PQ" : "LOCKOUT" };
  }
  if (migrated) return { rows, verdict: usablePq >= 2 ? "RECOVERABLE_PQ" : "LOCKOUT" };
  if (usableClassical >= 2) return { rows: rows.concat(ROWS.classical), verdict: "RECOVERABLE_CLASSICAL" };
  if (usableClassical === 1) {
    rows.push(usablePq >= 2 ? ROWS.oneClassicalReserve : ROWS.oneClassicalNoReserve);
  } else if (usablePq >= 2) {
    rows.push(ROWS.noClassicalReserve);
  }
  return { rows, verdict: usablePq >= 2 ? "RECOVERABLE_MIGRA" : "LOCKOUT" };
}

test("every seat combination matches the client guidance truth table", () => {
  const covered = new Set();
  let cases = 0;
  for (const n of [0, 3, 4]) {
    for (let m = 0; m <= 4; m++) {
      for (const migrated of n === 0 ? [false] : [false, true]) {
        for (const states of assignments(n + m)) {
          const classical = states.slice(0, n);
          const pq = states.slice(n);
          const usableClassical = classical.filter((state) => state === "usable").length;
          const usablePq = pq.filter((state) => state === "usable").length;
          const expected = documented({ n, m, migrated, usableClassical, usablePq });
          const result = S.evaluate(scenario({ n, m, migrated, classical, pq }));
          const label = JSON.stringify({ n, m, migrated, classical, pq });
          assert.equal(result.survival.verdict, expected.verdict, label);
          assert.equal(result.survival.recoverable, expected.verdict.startsWith("RECOVERABLE"), label);
          assert.equal(result.mode, n === 0 ? "native" : migrated ? "migrated" : "hybrid", label);
          if (usableClassical + usablePq === 1) assert.equal(result.survival.recoverable, false, label);
          for (const row of expected.rows || []) covered.add(row);
          cases++;
        }
      }
    }
  }
  assert.deepEqual([...covered].sort(), Object.values(ROWS).sort());
  assert.ok(cases > 20000, "expected an exhaustive sweep, ran " + cases);
});

test("verdictFor encodes the two-keys-of-one-group rule", () => {
  assert.equal(S.verdictFor("hybrid", 2, 0), "RECOVERABLE_CLASSICAL");
  assert.equal(S.verdictFor("hybrid", 1, 2), "RECOVERABLE_MIGRA");
  assert.equal(S.verdictFor("hybrid", 1, 1), "LOCKOUT");
  assert.equal(S.verdictFor("hybrid", 0, 2), "RECOVERABLE_MIGRA");
  assert.equal(S.verdictFor("native", 0, 2), "RECOVERABLE_PQ");
  assert.equal(S.verdictFor("native", 0, 1), "LOCKOUT");
  assert.equal(S.verdictFor("migrated", 4, 1), "LOCKOUT");
});

test("invalid seat counts are rejected", () => {
  assert.equal(S.evaluate(scenario({ n: 2, m: 3 })).survival.verdict, "INVALID");
  assert.equal(S.evaluate(scenario({ n: 4, m: 5 })).survival.verdict, "INVALID");
  assert.equal(S.evaluate(scenario({ n: 0, m: 1 })).survival.verdict, "INVALID");
  assert.equal(S.evaluate(scenario({ n: 3, m: 1, migrated: true })).survival.verdict, "INVALID");
  assert.equal(S.evaluate(null).survival.verdict, "INVALID");
  assert.equal(S.evaluate(scenario({ n: 3, m: 0 })).errors.length, 0);
});

test("presets match the specified topologies", () => {
  assert.deepEqual([...S.PRESET_IDS], ["everyday-exit", "everyday-3", "fido2-vault", "hardware-multisig", "native-pq"]);
  const shape = (id) => {
    const s = S.presetScenario(id);
    return { kinds: s.classical.map((seat) => seat.kind), m: s.pq.length };
  };
  assert.deepEqual(plain(shape("everyday-exit")), { kinds: [1, 2, 4, 2], m: 3 });
  assert.deepEqual(plain(shape("everyday-3")), { kinds: [1, 2, 4], m: 0 });
  assert.deepEqual(plain(shape("fido2-vault")), { kinds: [2, 2, 2, 2], m: 3 });
  assert.deepEqual(plain(shape("hardware-multisig")), { kinds: [4, 4, 4, 4], m: 2 });
  assert.deepEqual(plain(shape("native-pq")), { kinds: [], m: 3 });
  for (const id of S.PRESET_IDS) {
    const result = S.evaluate(S.presetScenario(id));
    assert.equal(result.errors.length, 0, id);
    assert.equal(result.survival.recoverable, true, id);
    assert.equal(result.threat, "NONE", id);
  }
});

test("correlated A+B domain warning uses the exact text", () => {
  const result = S.evaluate(S.presetScenario("everyday-exit"));
  const warning = result.warnings.find((item) => item.id === "SHARED_DOMAIN_CLASSICAL");
  assert.ok(warning);
  assert.equal(warning.text,
    "All classical pairs hold equal core authority (6 pairs in 2-of-4). If one unlocked phone or sync account can " +
    "trigger both A and B, they form a single compromise domain: an attacker controlling that domain can spend " +
    "through the core even during a module freeze. The exit pair C+D covers loss, not unlocked-phone theft.");
  const three = S.evaluate(S.presetScenario("everyday-3")).warnings.find((item) => item.id === "SHARED_DOMAIN_CLASSICAL");
  assert.match(three.text, /\(3 pairs in 2-of-3\)/);
  assert.match(three.text, /Seat C alone is not a quorum/);
  const hardware = S.evaluate(S.presetScenario("hardware-multisig"));
  assert.equal(hardware.warnings.some((item) => item.id === "SHARED_DOMAIN_CLASSICAL"), false);
});

test("shared rpId warning flags exit seats", () => {
  const vault = S.evaluate(S.presetScenario("fido2-vault")).warnings.find((item) => item.id === "SHARED_RPID");
  assert.ok(vault);
  assert.match(vault.text, /A, B, C, D/);
  assert.match(vault.text, /exit seats C and D/);
  const exit = S.evaluate(S.presetScenario("everyday-exit"));
  assert.equal(exit.warnings.some((item) => item.id === "SHARED_RPID"), false);
});

test("reserve size warnings", () => {
  const warningIds = (input) => S.evaluate(input).warnings.map((item) => item.id);
  assert.ok(warningIds(scenario({ n: 3, m: 0 })).includes("LOW_RESERVE"));
  const one = S.evaluate(scenario({ n: 4, m: 1 })).warnings.find((item) => item.id === "LOW_RESERVE");
  assert.match(one.text, /1 -> 3 or 1 -> 4/);
  assert.match(one.text, /INIT_RESERVE closes because m = 2/);
  assert.ok(warningIds(scenario({ n: 4, m: 2 })).includes("FRAGILE_RESERVE"));
  assert.ok(warningIds(scenario({ n: 0, m: 2 })).includes("FRAGILE_RESERVE"));
  assert.equal(warningIds(scenario({ n: 4, m: 3 })).includes("FRAGILE_RESERVE"), false);
  assert.equal(warningIds(scenario({ n: 0, m: 3 })).includes("LOW_RESERVE"), false);
  const lost = scenario({ n: 4, m: 2, pq: ["usable", "lost"] });
  assert.ok(warningIds(lost).includes("PQ_AUTHORITY_LOST"));
  assert.ok(warningIds(scenario({ n: 4, m: 3 })).includes("EQUIVOCATION"));
});

test("adversary verdicts", () => {
  const threatIds = (input) => ids(S.evaluate(input).threats);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3, classical: ["compromised", "compromised", "usable", "usable"] })),
    ["CRITICAL_CLASSICAL_QUORUM"]);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3, classical: ["compromised", "usable", "usable", "usable"] })),
    ["CONTAINED"]);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3, classical: ["compromised", "usable", "usable", "usable"],
    pq: ["compromised", "usable", "usable"] })), ["CONTAINED"]);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3, pq: ["compromised", "compromised", "usable"] })),
    ["CRITICAL_PQ_QUORUM"]);
  assert.deepEqual(threatIds(scenario({ n: 0, m: 3, pq: ["compromised", "compromised", "usable"] })),
    ["CRITICAL_PQ_QUORUM"]);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3, migrated: true,
    classical: ["compromised", "compromised", "usable", "usable"] })), ["CLASSICAL_INERT"]);
  assert.deepEqual(threatIds(scenario({ n: 4, m: 3 })), ["NONE"]);

  // One compromised seat exposes every seat that shares its compromise domain.
  const correlated = withStates(S.presetScenario("everyday-exit"), { A: "compromised" });
  const result = S.evaluate(correlated);
  assert.equal(result.threat, "CRITICAL_CLASSICAL_QUORUM");
  assert.equal(result.counts.exposed_classical, 2);
  assert.equal(result.survival.verdict, "RECOVERABLE_CLASSICAL");
  assert.equal(result.survival.contested, true);
  assert.equal(result.survival.tone, "bad");

  const lowReserve = S.evaluate(scenario({ n: 3, m: 1, classical: ["compromised", "compromised", "usable"] }));
  assert.match(lowReserve.threats[0].text, /INIT_RESERVE/);
});

test("policy module verdicts", () => {
  const base = S.presetScenario("hardware-multisig");
  const withPolicy = (type, operating, guardian) => Object.assign(plain(base), { policy: { type, operating, guardian } });
  const bounded = S.evaluate(withPolicy("module", "compromised", "usable"));
  assert.equal(bounded.threat, "BOUNDED");
  assert.match(bounded.threats[0].text, /16 debits per row/);
  assert.match(bounded.threats[0].text, /approve\(spender, 0\)/);
  const validator = S.evaluate(withPolicy("validator", "compromised", "none"));
  assert.equal(validator.threat, "BOUNDED");
  assert.match(validator.threats[0].text, /8 debits per row, at most 32 rows/);
  assert.match(validator.threats[0].text, /No usable guardian/);
  const guardian = S.evaluate(withPolicy("module", "usable", "compromised"));
  assert.deepEqual(ids(guardian.threats), ["GUARDIAN_COMPROMISED"]);
  assert.ok(guardian.warnings.some((item) => item.id === "POLICY_SCOPE"));
  const critical = S.evaluate(withStates(withPolicy("module", "compromised", "usable"),
    { A: "compromised", B: "compromised" }));
  assert.equal(critical.threat, "CRITICAL_CLASSICAL_QUORUM");
  assert.equal(critical.threats.some((item) => item.id === "BOUNDED"), false);
  const migrated = Object.assign(withPolicy("module", "compromised", "usable"), { migrated: true });
  const inactive = S.evaluate(migrated);
  assert.equal(inactive.threat, "NONE");
  assert.ok(inactive.warnings.some((item) => item.id === "POLICY_NOT_MODELED"));
});

test("record and transport blockers", () => {
  const blockerOf = (input, id) => S.evaluate(input).blockers.find((item) => item.id === id);
  const missing = { address: false, birthSegment: false, history: false, archivalRpc: false };
  const everyNetwork = { lagging: true, untouched: true };

  const hybrid = blockerOf(scenario({ n: 4, m: 3, artifacts: missing, networks: everyNetwork }), "BIRTH_UNTOUCHED");
  assert.equal(hybrid.severity, "red");
  const rebuilt = blockerOf(scenario({ n: 4, m: 3, networks: everyNetwork,
    artifacts: { address: true, birthSegment: false, history: false, archivalRpc: true } }), "BIRTH_UNTOUCHED");
  assert.equal(rebuilt.severity, "amber");

  assert.equal(blockerOf(scenario({ n: 4, m: 3, artifacts: missing, networks: everyNetwork }),
    "HISTORY_LAGGING").severity, "red");
  assert.equal(blockerOf(scenario({ n: 4, m: 3, artifacts: missing }), "LOCATE").severity, "red");

  // A current classical key with historical logs can find a hybrid copy through Discover.
  const discover = scenario({ n: 4, m: 3, artifacts: { address: false, birthSegment: false, history: false,
    archivalRpc: true } });
  assert.equal(blockerOf(discover, "LOCATE"), undefined);
  // MODE_PQ copies are never Discover results.
  const native = scenario({ n: 0, m: 3, artifacts: { address: false, birthSegment: false, history: true,
    archivalRpc: true } });
  assert.equal(blockerOf(native, "LOCATE").severity, "red");
  const migrated = Object.assign(discover, { migrated: true });
  assert.equal(blockerOf(migrated, "LOCATE").severity, "red");
  assert.deepEqual(plain(S.evaluate(scenario({ n: 4, m: 3 })).blockers), []);
});

test("network timeline", () => {
  const networks = { lagging: true, untouched: true };
  const byId = (input) => Object.fromEntries(S.evaluate(input).networks.map((item) => [item.id, item]));
  const quiet = byId(scenario({ n: 4, m: 3 }));
  assert.deepEqual(Object.keys(quiet), ["funded"]);
  assert.equal(quiet.funded.tone, "good");

  const leaked = byId(scenario({ n: 4, m: 3, networks, classical: ["compromised", "usable", "usable", "usable"] }));
  assert.deepEqual(Object.keys(leaked), ["funded", "lagging", "untouched"]);
  assert.match(leaked.funded.status, /Deliver 1 REPLACE block now/);
  assert.equal(leaked.lagging.tone, "bad");
  assert.match(leaked.lagging.detail, /exposed seats A/);
  assert.equal(leaked.untouched.status, "Create on demand");

  const migra = byId(scenario({ n: 4, m: 3, networks, classical: ["lost", "lost", "lost", "usable"] }));
  assert.equal(migra.funded.status, "Deliver SEL_MIGRA");
  assert.match(migra.untouched.status, /BirthSegment \|\| SEL_MIGRA/);

  const migratedRace = byId(scenario({ n: 4, m: 3, migrated: true, networks,
    classical: ["compromised", "compromised", "usable", "usable"] }));
  assert.equal(migratedRace.lagging.tone, "bad");
  assert.match(migratedRace.lagging.detail, /can still spend and REPLACE here/);
  assert.match(migratedRace.lagging.detail, /Deliver SEL_MIGRA/);

  const race = byId(scenario({ n: 4, m: 3, networks, classical: ["compromised", "compromised", "usable", "usable"] }));
  assert.match(race.funded.status, /^Race: /);
  assert.match(race.untouched.status, /^Race: /);
});

test("recovery steps name the protocol paths", () => {
  const classical = S.evaluate(scenario({ n: 4, m: 3, networks: { lagging: false, untouched: true },
    classical: ["lost", "compromised", "usable", "usable"] })).survival.steps.join("\n");
  assert.match(classical, /2 sequential REPLACE blocks \(OP_REPLACE = 1\) for seats B, A/);
  assert.match(classical, /SEL_UPDATE_SPEND \(updateAndSpend: 1 to 255/);
  assert.match(classical, /GlauxEntry/);
  const migra = S.evaluate(scenario({ n: 4, m: 3, classical: ["lost", "lost", "lost", "lost"],
    pq: ["usable", "usable", "lost"] })).survival.steps.join("\n");
  assert.match(migra, /SEL_MIGRA/);
  assert.match(migra, /rotates out P2/);
  assert.match(migra, /never index reserve fingerprints/);
  const native = S.evaluate(scenario({ n: 0, m: 3, pq: ["usable", "usable", "lost"] })).survival.steps.join("\n");
  assert.match(native, /SEL_MIGRA reverts with BadState/);
  assert.match(native, /SEL_PQ_CERT/);
  const lockout = S.evaluate(scenario({ n: 3, m: 1, classical: ["lost", "lost", "usable"], pq: ["usable"] }));
  assert.equal(lockout.survival.verdict, "LOCKOUT");
  assert.match(lockout.survival.steps[0], /1 classical \+ 1 PQ is not a quorum/);
});

test("shared classical exposure requires replacing both seats with the exit pair", () => {
  const result = S.evaluate(withStates(S.presetScenario("everyday-exit"), { A: "compromised" }));
  const steps = result.survival.steps.join("\n");
  assert.match(steps, /2 sequential REPLACE blocks \(OP_REPLACE = 1\) for seats A, B, in that order/);
  assert.match(steps, /two votes from surviving classical keys \(C, D\)/);
  assert.match(result.networks.find((item) => item.id === "funded").status, /Deliver 2 REPLACE blocks now/);
});

test("a compromised reserve key can expose a usable classical seat", () => {
  const input = withStates(S.presetScenario("everyday-exit"), { P0: "compromised" });
  input.pq[0].domain = "Phone + Cloud";
  input.classical[1].domain = "Separate passkey account";
  const result = S.evaluate(input);
  const steps = result.survival.steps.join("\n");
  assert.match(steps, /1 sequential REPLACE block \(OP_REPLACE = 1\) for seat A, in that order/);
  assert.match(steps, /two votes from surviving classical keys \(B, C, D\)/);
  assert.match(steps, /Deliver replacements for exposed seats immediately/);
  const funded = result.networks.find((item) => item.id === "funded");
  assert.equal(funded.tone, "warn");
  assert.match(funded.status, /Deliver 1 REPLACE block now/);
});

test("pqCert rotates out domain-exposed and lost reserve seats", () => {
  const input = scenario({ n: 4, m: 4, classical: [
    { device: "phone-se", domain: "Shared backup", state: "compromised" }, "usable", "usable", "usable",
  ], pq: [
    { domain: "Shared backup", state: "usable" },
    "lost",
    "usable",
    "usable",
  ] });
  const steps = S.evaluate(input).survival.steps.join("\n");
  assert.match(steps, /Rotate reserve seats P0, P1 with a certificate \(SEL_PQ_CERT, pqCert\)/);
});

test("PQ spending and rotation prefer unexposed reserve keys", () => {
  const input = scenario({ n: 0, m: 4, pq: [
    { domain: "Shared backup", state: "usable" },
    "usable",
    "usable",
    { domain: "Shared backup", state: "compromised" },
  ] });
  const steps = S.evaluate(input).survival.steps.join("\n");
  assert.match(steps, /SEL_PQ_SPEND \(pqSpend\) with two usable reserve keys \(P1, P2\)/);
  assert.match(steps, /Rotate reserve seats P0, P3 with a certificate \(SEL_PQ_CERT, pqCert\) signed by two usable reserve keys \(P1, P2\)/);
});

test("MIGRA includes a certificate for domain-exposed reserve seats", () => {
  const input = withStates(S.presetScenario("everyday-exit"), { A: "compromised", B: "lost", C: "lost" });
  input.pq[0].domain = "Phone + Cloud";
  const result = S.evaluate(input);
  assert.equal(result.survival.verdict, "RECOVERABLE_MIGRA");
  const step = result.survival.steps.find((item) => item.includes("SEL_MIGRA tail"));
  assert.match(step, /^Two usable reserve keys \(P1, P2\) sign the chain-agnostic SEL_MIGRA tail/);
  assert.match(step, /Include a certificate that rotates out P0\./);
});

test("MIGRA uses the updated reserve when fewer than two clean keys survive rotation", () => {
  const input = withStates(S.presetScenario("everyday-exit"),
    { A: "compromised", B: "lost", C: "lost", P2: "lost" });
  input.pq[0].domain = "Phone + Cloud";
  const result = S.evaluate(input);
  assert.equal(result.survival.verdict, "RECOVERABLE_MIGRA");
  const step = result.survival.steps.find((item) => item.includes("SEL_MIGRA tail"));
  assert.match(step, /^After the rotation certificate, two surviving or incoming reserve keys sign the chain-agnostic SEL_MIGRA tail/);
  assert.match(step, /Include a certificate that rotates out P0, P2\./);
});

test("a PQ quorum exposed through one domain puts the lagging copy at risk after MIGRA", () => {
  const input = scenario({ n: 4, m: 3, migrated: true, networks: { lagging: true },
    classical: ["lost", "lost", "usable", "usable"], pq: irremovableReserve() });
  const result = S.evaluate(input);
  assert.equal(result.survival.verdict, "RECOVERABLE_PQ");
  const lagging = result.networks.find((item) => item.id === "lagging");
  assert.equal(lagging.tone, "bad");
  assert.match(lagging.detail, /exposed reserve seats P0, P1 form a PQ quorum/i);
  // The holder cannot rotate that quorum out, so MIGRA must not be delivered to the lagging copy.
  assert.doesNotMatch(lagging.status + "\n" + lagging.detail, /Deliver SEL_MIGRA/);
  assert.equal(lagging.status, "Evacuate before MIGRA lands");
  assert.match(lagging.detail,
    /Evacuate funds on this lagging network with two classical keys before any SEL_MIGRA lands on this copy\./);
  assert.match(lagging.detail, /Do not send SEL_MIGRA here/);
});

test("lagging hybrid and migrated copies race through MIGRA when fewer than two classical keys remain", () => {
  const laggingOf = (input) => network(S.evaluate(input), "lagging");
  const networks = { lagging: true };
  const classical = ["lost", "lost", "lost", "usable"];

  for (const migrated of [false, true]) {
    const result = S.evaluate(scenario({ n: 4, m: 3, migrated, networks, classical, pq: irremovableReserve() }));
    assert.equal(result.survival.verdict, migrated ? "RECOVERABLE_PQ" : "RECOVERABLE_MIGRA");
    const lagging = network(result, "lagging");
    assert.equal(lagging.tone, "bad", result.mode);
    assert.equal(lagging.status, "Evacuate now", result.mode);
    assert.match(lagging.detail,
      /race the adversary by sending the holder's own SEL_MIGRA followed immediately by pqSpend/, result.mode);
    assert.doesNotMatch(lagging.detail, /Deliver SEL_MIGRA|Do not send SEL_MIGRA|Deliver pending updates/, result.mode);
  }

  // A quorum that the holder can rotate out keeps the ordinary delivery advice.
  const rotatable = laggingOf(scenario({ n: 4, m: 4, migrated: true, networks,
    pq: ROTATABLE_RESERVE }));
  assert.equal(rotatable.tone, "bad");
  assert.equal(rotatable.status, "MIGRA pending here");
  assert.match(rotatable.detail, /Deliver SEL_MIGRA/);
});

test("an irremovable reserve quorum replaces delivery advice with evacuation on a hybrid lagging copy", () => {
  const laggingOf = (input) => network(S.evaluate(input), "lagging");
  const networks = { lagging: true, untouched: false };

  const preset = withStates(S.presetScenario("everyday-exit"), { P0: "compromised", P1: "compromised" });
  preset.networks.lagging = true;
  const classical = laggingOf(preset);
  assert.equal(classical.tone, "bad");
  assert.equal(classical.status, "Evacuate now");
  assert.doesNotMatch(classical.status + "\n" + classical.detail, /Deliver pending updates|Deliver SEL_MIGRA/);
  assert.match(classical.detail, /No update is pending for this copy\./);
  assert.match(classical.detail,
    /Evacuate its funds immediately with two classical keys, before any SEL_MIGRA reaches this copy\./);

  const oneClassical = ["lost", "lost", "lost", "usable"];
  const locked = laggingOf(scenario({ n: 4, m: 3, networks, classical: oneClassical,
    pq: ["compromised", "compromised", "usable"] }));
  assert.equal(locked.tone, "bad");
  assert.equal(locked.status, "Locked: no two-key group");
  assert.doesNotMatch(locked.detail, /Deliver pending updates/);
  assert.match(locked.detail, /Stop depositing to this copy\./);

  // A quorum that the holder can rotate out still has updates to deliver.
  const rotatable = laggingOf(scenario({ n: 4, m: 4, networks, pq: ROTATABLE_RESERVE }));
  assert.equal(rotatable.status, "Exposed until delivery");
  assert.match(rotatable.detail, /Deliver pending updates in updateNonce order/);
});

test("an irremovable reserve quorum gives the same untouched-copy sweep advice in every recoverable mode", () => {
  const networks = { lagging: false, untouched: true };
  const advice = "Do not fund the untouched network copy. If deposits are already at the counterfactual address, " +
    "sweep them immediately as a race and move to a fresh account.";
  for (const [options, mode, verdict] of [
    [{ n: 4 }, "hybrid", "RECOVERABLE_CLASSICAL"],
    [{ n: 4, classical: ["lost", "lost", "lost", "usable"] }, "hybrid", "RECOVERABLE_MIGRA"],
    [{ n: 4, migrated: true }, "migrated", "RECOVERABLE_PQ"],
    [{ n: 0 }, "native", "RECOVERABLE_PQ"],
  ]) {
    const result = S.evaluate(scenario({ ...options, m: 3, networks, pq: irremovableReserve() }));
    const label = mode + " " + verdict;
    assert.equal(result.mode, mode, label);
    assert.equal(result.survival.verdict, verdict, label);
    const steps = result.survival.steps;
    assert.match(steps[0], /^Evacuate now/, label);
    assert.ok(steps.includes(advice), label);
    assert.doesNotMatch(steps.join("\n"), /BirthSegment \|\| SEL_MIGRA|replay the BirthSegment/i, label);

    const untouched = network(result, "untouched");
    assert.equal(untouched.status, "Race: Sweep existing deposits", label);
    assert.equal(untouched.tone, "bad", label);
    assert.ok(untouched.detail.startsWith(advice), label);
    assert.doesNotMatch(untouched.detail, /Create and migrate|Submit the BirthSegment/i, label);
  }

  // A quorum that the holder can rotate out keeps the atomic create-and-migrate path, as a race.
  const rotatable = S.evaluate(scenario({ n: 4, m: 4, migrated: true, networks, pq: ROTATABLE_RESERVE }));
  assert.match(rotatable.survival.steps.join("\n"), /carrying BirthSegment \|\| SEL_MIGRA/);
  assert.equal(network(rotatable, "untouched").status, "Race: Atomic BirthSegment || SEL_MIGRA");
});

test("a locked-out holder is not shown a race on the untouched copy", () => {
  const networks = { lagging: false, untouched: true };
  const exposedReserve = ["compromised", "compromised", "usable"];

  for (const input of [
    scenario({ n: 4, m: 3, migrated: true, networks, pq: exposedReserve }),
    scenario({ n: 4, m: 3, networks, classical: ["lost", "lost", "lost", "usable"], pq: exposedReserve }),
    scenario({ n: 0, m: 3, networks, pq: exposedReserve }),
  ]) {
    const result = S.evaluate(input);
    assert.equal(result.survival.verdict, "LOCKOUT");
    assert.equal(result.threat, "CRITICAL_PQ_QUORUM");
    const untouched = network(result, "untouched");
    assert.equal(untouched.status, "Locked: no two-key group", result.mode);
    assert.equal(untouched.tone, "bad", result.mode);
    assert.doesNotMatch(result.survival.steps.join("\n") + untouched.detail, /sweep them immediately/, result.mode);
    assert.match(untouched.detail, /The adversary can create this copy from the public BirthSegment/, result.mode);
    // Same rule as the funded card: a race needs a holder who can act.
    assert.equal(network(result, "funded").status, "Locked: no two-key group", result.mode);
  }

  // An exposed classical quorum follows the same rule.
  const classicalQuorum = network(S.evaluate(scenario({ n: 3, m: 0, networks,
    classical: ["compromised", "compromised", "usable"] })), "untouched");
  assert.equal(classicalQuorum.status, "Locked: no two-key group");
  assert.equal(classicalQuorum.tone, "bad");
  assert.match(classicalQuorum.detail, /spend classically first/);

  // A holder who cannot create the copy has no action there either.
  const blocked = network(S.evaluate(scenario({ n: 4, m: 4, networks, pq: ROTATABLE_RESERVE,
    artifacts: { address: true, birthSegment: false, history: true, archivalRpc: false } })), "untouched");
  assert.equal(blocked.status, "Blocked: BirthSegment unavailable");
  assert.equal(blocked.tone, "bad");

  // A holder who can still act on the copy keeps the race label.
  const native = network(S.evaluate(scenario({ n: 0, m: 4, networks, pq: ROTATABLE_RESERVE })), "untouched");
  assert.equal(native.status, "Race: Create on demand");
  assert.equal(native.tone, "bad");
  assert.match(native.detail, /spend through pqSpend first/);
});

test("an irremovable reserve quorum gives no sweep advice for an invalid account or unavailable BirthSegment", () => {
  const networks = { lagging: false, untouched: true };
  const pq = irremovableReserve();
  const missingBirth = { address: true, birthSegment: false, history: true, archivalRpc: false };
  for (const [input, verdict, status] of [
    [scenario({ n: 2, m: 3, networks, pq }), "INVALID", "Invalid configuration"],
    [scenario({ n: 0, m: 3, networks, pq, artifacts: missingBirth }),
      "RECOVERABLE_PQ", "Blocked: BirthSegment unavailable"],
  ]) {
    const result = S.evaluate(input);
    assert.equal(result.survival.verdict, verdict);
    const untouched = network(result, "untouched");
    assert.equal(untouched.status, status);
    assert.doesNotMatch(result.survival.steps.join("\n") + untouched.detail, /sweep them immediately/);
  }
});

test("a lagging copy is locked when neither group has two usable keys after MIGRA", () => {
  const input = scenario({ n: 4, m: 3, migrated: true, networks: { lagging: true },
    classical: ["lost", "lost", "lost", "usable"], pq: ["usable", "lost", "lost"] });
  const result = S.evaluate(input);
  assert.equal(result.survival.verdict, "LOCKOUT");
  const lagging = result.networks.find((item) => item.id === "lagging");
  assert.equal(lagging.tone, "bad");
  assert.equal(lagging.status, "Locked: no two-key group");
});

test("a lagging copy with only a classical quorum must evacuate funds before MIGRA", () => {
  const input = scenario({ n: 4, m: 3, migrated: true, networks: { lagging: true },
    classical: ["lost", "lost", "usable", "usable"], pq: ["usable", "lost", "lost"] });
  const result = S.evaluate(input);
  assert.equal(result.survival.verdict, "LOCKOUT");
  const lagging = result.networks.find((item) => item.id === "lagging");
  assert.equal(lagging.tone, "warn");
  assert.doesNotMatch(lagging.status + "\n" + lagging.detail, /Deliver SEL_MIGRA/);
  assert.match(lagging.detail, /Evacuate funds on this lagging network with two classical keys before any MIGRA reaches it\./);
});

test("Stage 3: lost seats remain exposed through a compromised domain", () => {
  const reserve = withStates(S.presetScenario("everyday-exit"), { P0: "compromised", P1: "lost" });
  reserve.pq[0].domain = reserve.pq[1].domain = "Backup";
  const pq = S.evaluate(reserve);
  assert.equal(pq.threat, "CRITICAL_PQ_QUORUM");
  assert.equal(pq.counts.exposed_pq, 2);
  assert.equal(pq.counts.usable_pq, 1);
  assert.equal(pq.survival.verdict, "RECOVERABLE_CLASSICAL");
  assert.equal(pq.survival.contested, true);

  const classical = withStates(S.presetScenario("everyday-exit"), { A: "compromised", B: "lost" });
  const result = S.evaluate(classical);
  assert.equal(result.threat, "CRITICAL_CLASSICAL_QUORUM");
  assert.equal(result.counts.exposed_classical, 2);
  assert.equal(result.counts.usable_classical, 2);
  assert.equal(result.survival.verdict, "RECOVERABLE_CLASSICAL");

  const stolen = S.applyScenario(withStates(S.presetScenario("everyday-exit"), { B: "lost" }), "phone-stolen");
  assert.match(stolen.message, /A, B/);
  assert.equal(stolen.scenario.classical[1].state, "lost");
  assert.equal(S.evaluate(stolen.scenario).threat, "CRITICAL_CLASSICAL_QUORUM");
});

test("Stage 3: an exposed reserve quorum requires evacuation or rotation before classical replacement", () => {
  const input = withStates(S.presetScenario("everyday-exit"), { P0: "compromised", P1: "compromised" });
  const result = S.evaluate(input);
  assert.match(result.survival.steps[0], /^Evacuate now/);
  assert.match(result.survival.steps[0], /classical spends on every network/);
  assert.match(result.survival.steps[0], /Stop depositing/);
  assert.doesNotMatch(result.survival.steps.join("\n"), /Classical recovery still works/);
  const funded = result.networks.find((item) => item.id === "funded");
  assert.equal(funded.tone, "bad");
  assert.match(funded.status, /Evacuate now/);
  assert.doesNotMatch(funded.status, /Operational/);

  const native = S.evaluate(scenario({ n: 0, m: 4, pq: [
    { domain: "Shared backup", state: "usable" }, "lost",
    { domain: "Shared backup", state: "compromised" }, "usable",
  ] }));
  assert.equal(native.survival.verdict, "RECOVERABLE_PQ");
  assert.match(native.survival.steps[0], /^Evacuate now/);
  assert.doesNotMatch(native.survival.steps.join("\n"), /Rotate reserve/);
  assert.match(native.networks.find((item) => item.id === "funded").status, /Evacuate now/);

  const rotatable = S.evaluate(scenario({ n: 4, m: 4, classical: ["lost", "usable", "usable", "usable"],
    pq: ["compromised", "compromised", "usable", "usable"] }));
  const rotation = rotatable.survival.steps.findIndex((step) => step.startsWith("Rotate reserve"));
  const replace = rotatable.survival.steps.findIndex((step) => step.includes("REPLACE"));
  assert.ok(rotation >= 0 && replace > rotation, rotatable.survival.steps.join("\n"));
  assert.match(rotatable.survival.steps[rotation], /signed by two usable reserve keys \(P2, P3\)/);
  assert.match(rotatable.networks.find((item) => item.id === "funded").status, /Rotate the reserve/);
});

test("Stage 3: sequential replacements keep a voting key active through its last vote", () => {
  const input = withStates(S.presetScenario("everyday-exit"), { A: "compromised", C: "lost" });
  const plan = S.evaluate(input).survival.steps.find((step) => step.startsWith("Sign 3 sequential REPLACE"));
  assert.match(plan, /for seats A, C, B, in that order/);
  assert.match(plan, /two votes from surviving classical keys \(B, D\)/);

  input.classical[3].domain = "Phone + Cloud";
  const twoStaleVoters = S.evaluate(input).survival.steps.find((step) => step.startsWith("Sign 4 sequential REPLACE"));
  assert.match(twoStaleVoters, /for seats A, C, B, D, in that order/);
  assert.match(twoStaleVoters, /use its incoming key for later votes/);
});

test("Stage 3: exposed reserve quorums put untouched networks at risk in every mode", () => {
  // With one usable reserve key left, only the hybrid holder (two classical keys) can still act and race.
  for (const [preset, migrated, route, status] of [
    ["everyday-exit", false, "SEL_MIGRA", "Race: Sweep existing deposits"],
    ["everyday-exit", true, "SEL_MIGRA", "Locked: no two-key group"],
    ["native-pq", false, "pqSpend", "Locked: no two-key group"],
  ]) {
    const input = withStates(S.presetScenario(preset), { P0: "compromised", P1: "compromised" });
    input.migrated = migrated;
    input.networks.untouched = true;
    const untouched = S.evaluate(input).networks.find((item) => item.id === "untouched");
    assert.equal(untouched.status, status);
    assert.equal(untouched.tone, "bad");
    assert.ok(untouched.detail.includes(route));
  }
});

test("Stage 3: Path A warns of a delayed full-balance transfer to any payee", () => {
  for (const guardian of ["none", "lost", "compromised", "usable"]) {
    const result = S.evaluate(scenario({ n: 4, m: 3, policy: { type: "module", operating: "compromised", guardian } }));
    const bounded = result.threats.find((item) => item.id === "BOUNDED");
    assert.match(bounded.text, /any payee/i);
    assert.match(bounded.text, /full balance/i);
    assert.equal(bounded.tone, guardian === "usable" ? "warn" : "bad");
  }
});

test("one-click scenarios", () => {
  const apply = (input, action) => S.applyScenario(input, action);
  const stolen = apply(S.presetScenario("everyday-exit"), "phone-stolen");
  assert.equal(S.evaluate(stolen.scenario).threat, "CRITICAL_CLASSICAL_QUORUM");
  assert.match(stolen.message, /A, B/);

  const vanished = apply(S.presetScenario("everyday-exit"), "phone-cloud-vanished");
  assert.equal(S.evaluate(vanished.scenario).survival.verdict, "RECOVERABLE_CLASSICAL");
  const vanishedThree = apply(S.presetScenario("everyday-3"), "phone-cloud-vanished");
  assert.equal(S.evaluate(vanishedThree.scenario).survival.verdict, "LOCKOUT");

  const domain = apply(S.presetScenario("fido2-vault"), "rpid-shutdown");
  assert.equal(S.evaluate(domain.scenario).survival.verdict, "RECOVERABLE_MIGRA");
  assert.match(domain.message, /wallet\.example/);

  const hardware = apply(S.presetScenario("hardware-multisig"), "hardware-lost");
  assert.deepEqual(Array.from(hardware.scenario.classical, (seat) => seat.state), ["lost", "usable", "usable", "usable"]);
  const reserve = apply(apply(S.presetScenario("hardware-multisig"), "pq-lost").scenario, "pq-lost");
  assert.equal(S.evaluate(reserve.scenario).warnings.some((item) => item.id === "PQ_AUTHORITY_LOST"), true);

  assert.match(apply(S.presetScenario("everyday-exit"), "agent-leaked").message, /policy module first/);
  const reset = apply(stolen.scenario, "reset");
  assert.equal(S.evaluate(reset.scenario).threat, "NONE");
  assert.deepEqual(Object.keys(S.SCENARIOS).sort(),
    ["agent-leaked", "hardware-lost", "phone-cloud-vanished", "phone-stolen", "pq-lost", "reset", "rpid-shutdown"]);
});

test("a vanished phone does not erase an earlier compromise", () => {
  const states = (outcome) => Array.from(outcome.scenario.classical, (seat) => seat.state);

  const stolen = S.applyScenario(S.presetScenario("everyday-exit"), "phone-stolen");
  assert.deepEqual(states(stolen), ["compromised", "compromised", "usable", "usable"]);
  const vanished = S.applyScenario(stolen.scenario, "phone-cloud-vanished");
  assert.deepEqual(states(vanished), ["compromised", "compromised", "usable", "usable"]);
  const result = S.evaluate(vanished.scenario);
  assert.notEqual(result.threat, "NONE");
  assert.equal(result.threat, "CRITICAL_CLASSICAL_QUORUM");
  assert.equal(result.counts.compromised_classical, 2);
  assert.match(vanished.message, /Seats already compromised stay compromised: A, B\./);
  assert.doesNotMatch(vanished.message, /^Lost /);

  // Usable seats of the same domain are still lost, next to the seat that stays compromised.
  const partial = S.applyScenario(withStates(S.presetScenario("everyday-exit"), { A: "compromised" }),
    "phone-cloud-vanished");
  assert.deepEqual(states(partial), ["compromised", "lost", "usable", "usable"]);
  assert.match(partial.message, /^Lost B\. Seats already compromised stay compromised: A\.$/);
  assert.equal(S.evaluate(partial.scenario).threat, "CRITICAL_CLASSICAL_QUORUM");

  // A compromised reserve key in the phone domain is kept as well.
  const reserve = withStates(S.presetScenario("everyday-exit"), { P0: "compromised" });
  reserve.pq[0].domain = "Phone + Cloud";
  const reserveVanished = S.applyScenario(reserve, "phone-cloud-vanished");
  assert.equal(reserveVanished.scenario.pq[0].state, "compromised");
  assert.deepEqual(states(reserveVanished), ["lost", "lost", "usable", "usable"]);
  assert.match(reserveVanished.message, /^Lost A, B\. Seats already compromised stay compromised: P0\.$/);
});

test("report is deterministic and keeps the candidate notice", () => {
  const input = withStates(S.presetScenario("everyday-exit"), { A: "compromised", P1: "lost" });
  const first = S.report(input);
  assert.equal(first, S.report(JSON.parse(JSON.stringify(input))));
  assert.ok(first.endsWith("}\n"));
  const parsed = JSON.parse(first);
  assert.equal(parsed.schema, "glaux-survival-simulator/1");
  assert.equal(parsed.canonical, false);
  assert.match(parsed.notice, /unaudited, pre-canonical candidate/);
  assert.equal(parsed.source, "docs/client-guidance.md#keys-left-and-what-can-be-recovered");
  assert.deepEqual(Object.keys(parsed), ["schema", "canonical", "notice", "source", "input", "result"]);
  assert.equal(parsed.result.threat, "CRITICAL_CLASSICAL_QUORUM");
  // Untrusted tags are carried as data and normalized.
  const tagged = scenario({ n: 3, m: 2, classical: [
    { device: "synced-passkey", domain: "  <img src=x>\u0000  ", rpId: "Wallet.Example", state: "usable" },
    { device: "nonsense", domain: "x".repeat(99), state: "bogus" },
    { device: "software", domain: "", rpId: "ignored", state: "lost" },
  ] });
  const normalized = S.normalize(tagged).scenario;
  assert.equal(normalized.classical[0].domain, "<img src=x>");
  assert.equal(normalized.classical[0].rpId, "wallet.example");
  assert.equal(normalized.classical[1].device, "hardware-wallet");
  assert.equal(normalized.classical[1].domain.length, 40);
  assert.equal(normalized.classical[1].state, "usable");
  assert.equal(normalized.classical[2].rpId, "");
});

test("page is zero-backend, CSP-locked and accessible", () => {
  const csp = HTML.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(csp, "missing CSP meta tag");
  const directives = Object.fromEntries(csp[1].split(";").map((part) => {
    const [name, ...values] = part.trim().split(/\s+/);
    return [name, values.join(" ")];
  }));
  assert.deepEqual(directives, {
    "default-src": "'none'",
    "script-src": "'self'",
    "style-src": "'unsafe-inline'",
    "img-src": "data:",
    "connect-src": "'none'",
    "base-uri": "'none'",
    "form-action": "'none'",
  });
  assert.equal(HTML.toLowerCase().split("<script").length - 1, 1);
  assert.equal(HTML.toLowerCase().split("</script").length - 1, 1);
  assert.ok(HTML.includes('<script src="simulator.js"></script>'));
  for (const tag of HTML.matchAll(/<[a-z][^>]*>/gi)) {
    assert.doesNotMatch(tag[0], /\son[a-z]+\s*=/i, "inline event handler in " + tag[0]);
    assert.doesNotMatch(tag[0], /\b(?:src|href|action)\s*=\s*"(?:[a-z]+:)?\/\//i, "external URL in " + tag[0]);
  }
  assert.doesNotMatch(SOURCE, /https?:\/\//);
  const forbidden = [
    /\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /EventSource/, /sendBeacon/, /\bethereum\b/,
    /navigator\.credentials/, /\beval\s*\(/, /new\s+Function/, /innerHTML/, /outerHTML/, /insertAdjacentHTML/,
    /document\.write/, /localStorage/, /sessionStorage/, /indexedDB/, /importScripts/, /\bimport\s*\(/,
  ];
  for (const pattern of forbidden) assert.doesNotMatch(SOURCE, pattern, String(pattern));
  for (const marker of ['lang="en"', "<main>", 'role="status"', 'name="color-scheme" content="light dark"',
    ":focus-visible", "prefers-color-scheme: dark", "aria-labelledby"]) {
    assert.ok(HTML.includes(marker), "missing " + marker);
  }
  for (const [, id] of SOURCE.matchAll(/\$\("([a-z0-9-]+)"\)/g)) {
    assert.ok(HTML.includes('id="' + id + '"'), "simulator.js references a missing element #" + id);
  }
  const buttons = [...HTML.matchAll(/data-scenario="([a-z-]+)"/g)].map((match) => match[1]).sort();
  assert.deepEqual(buttons, Object.keys(S.SCENARIOS).sort());
});

test("new files carry no internal identifiers", () => {
  // Assembled from fragments so that this file does not match itself.
  const words = ["clau" + "de", "co" + "dex", "anthro" + "pic", "open" + "ai", "fa" + "ble", "op" + "us",
    "son" + "net", "hai" + "ku", "as" + "tra", "ge" + "mini"];
  const patterns = [
    new RegExp("\\b(" + words.join("|") + ")\\b", "i"),
    new RegExp("\\bD" + "-\\d+\\b"),
    new RegExp("/Us" + "ers/|/ho" + "me/"),
    new RegExp("gla" + "ux[\\s_-]*v[1-4]\\b", "i"),
  ];
  for (const [name, text] of [["simulator.js", SOURCE], ["index.html", HTML], ["agent-pocket.md", RECIPE]]) {
    for (const pattern of patterns) assert.doesNotMatch(text, pattern, name + " matches " + pattern);
  }
  assert.doesNotMatch(RECIPE.replace(/`[^`]*`/g, ""), /\b(?:we|our|ours|ourselves|us)\b/i);
});

test("auditCustodyGeometry evaluates direct physical layouts with exact subset parity", () => {
  assert.equal(S.MAX_CUSTODY_DOMAINS, 16);

  const clean = S.auditCustodyGeometry({
    threshold: 2,
    locations: ["home", "bank_box", "office"],
    keys: {
      K1: { copies: [{ lost_with: ["home"], exposed_with: ["home"] }] },
      K2: { copies: [{ lost_with: ["bank_box"], exposed_with: ["bank_box"] }] },
      K3: { copies: [{ lost_with: ["office"], exposed_with: ["office"] }] },
    },
  });
  assert.equal(clean.mode, "physical");
  assert.equal(clean.safe, true);
  assert.deepEqual(plain(clean.singlePointsOfFailure), []);
  assert.deepEqual(plain(clean.singlePointsOfCompromise), []);
  assert.deepEqual(plain(clean.allLoss), { matching: 4, total: 8, percent: 50 });

  const fake = S.auditCustodyGeometry({
    threshold: 2,
    devices: ["phone"],
    locations: ["home", "bank_box"],
    cloud_accounts: ["icloud"],
    keys: {
      K1: { copies: [{ lost_with: ["phone", "home"], exposed_with: ["phone", "home"] }] },
      K2: { copies: [{ lost_with: ["phone", "home", "icloud"], exposed_with: ["phone", "home", "icloud"] }] },
      K3: { copies: [{ lost_with: ["bank_box"], exposed_with: ["bank_box"] }] },
    },
  });
  assert.equal(fake.safe, false);
  assert.deepEqual(plain(fake.singlePointsOfFailure), ["phone", "home"]);
  assert.deepEqual(plain(fake.singlePointsOfCompromise), ["phone", "home"]);

  const sixLayout = {
    threshold: 2,
    devices: ["phone"],
    locations: ["home", "office", "bank_box", "offline_safe"],
    cloud_accounts: ["icloud"],
    keys: {
      K1: { copies: [{ lost_with: ["phone"], exposed_with: ["phone"] }] },
      K2: { copies: [{ lost_with: ["home"], exposed_with: ["home"] }] },
      K3: { copies: [{ lost_with: ["office"], exposed_with: ["office"] }] },
      K4: {
        shares: {
          threshold: 2,
          parts: {
            A: [
              { lost_with: ["home"], exposed_with: ["home"] },
              { lost_with: ["bank_box"], exposed_with: ["bank_box"] },
            ],
            B: [
              { lost_with: ["offline_safe"], exposed_with: ["offline_safe"] },
              { lost_with: ["icloud"], exposed_with: ["icloud"] },
            ],
          },
        },
      },
    },
  };
  const sixBase = S.auditCustodyGeometry(sixLayout);
  assert.equal(sixBase.safe, true);
  assert.equal(sixBase.lossSurvival[2].recoverable, 15);
  assert.equal(sixBase.lossSurvival[2].total, 15);
  assert.equal(sixBase.lossSurvival[3].recoverable, 17);
  assert.equal(sixBase.lossSurvival[3].total, 20);
  assert.equal(sixBase.allLoss.matching, 44);
  assert.equal(sixBase.allLoss.total, 64);

  const sixPhone = S.auditCustodyGeometry(sixLayout, { compromisedDomains: ["phone"] });
  assert.equal(sixPhone.safe, false);
  assert.deepEqual(plain(sixPhone.quarantinedKeys), ["K1"]);
  assert.deepEqual(plain(sixPhone.furtherPointsOfCompromise), ["home", "office"]);
  assert.equal(sixPhone.lossSurvival[2].recoverable, 13);
  assert.equal(sixPhone.lossSurvival[2].total, 15);
  assert.equal(sixPhone.allLoss.matching, 34);
  assert.equal(sixPhone.allLoss.total, 64);
});

test("auditCustodyGeometry evaluates survival simulator presets and fails closed on invalid inputs", () => {
  const exit = S.auditCustodyGeometry(S.presetScenario("everyday-exit"));
  assert.equal(exit.mode, "scenario");
  assert.equal(exit.safe, false);
  assert.deepEqual(plain(exit.classical.singlePointsOfFailure), []);
  assert.deepEqual(plain(exit.classical.singlePointsOfCompromise), ["Phone + Cloud"]);
  assert.equal(exit.pq.safe, true);

  const vault = S.auditCustodyGeometry(S.presetScenario("fido2-vault"));
  assert.equal(vault.safe, false);
  assert.deepEqual(plain(vault.classical.singlePointsOfFailure), ["rpid:wallet.example"]);
  assert.deepEqual(plain(vault.classical.singlePointsOfCompromise), []);

  const native = S.auditCustodyGeometry(S.presetScenario("native-pq"));
  assert.equal(native.safe, true);
  assert.equal(native.classical, null);
  assert.equal(native.pq.safe, true);
  assert.deepEqual(plain(native.findings), []);

  // Cross-group shared domain between classical and PQ reserve is flagged.
  const cross = S.presetScenario("hardware-multisig");
  cross.pq.push({ id: "P2", domain: "Hardware-1", state: "usable" });
  const crossAudit = S.auditCustodyGeometry(cross);
  assert.equal(crossAudit.safe, false);
  assert.ok(plain(crossAudit.findings).some((f) => f.code === "CROSS_GROUP_SHARED_DOMAIN"));

  // Fail-closed invalid inputs.
  assert.throws(() => S.auditCustodyGeometry(null));
  assert.throws(() => S.auditCustodyGeometry({}));
  assert.throws(() => S.auditCustodyGeometry({
    threshold: 1,
    locations: Array.from({ length: 17 }, (_, i) => "D" + i),
    keys: { K: { copies: [{ lost_with: ["D0"], exposed_with: [] }] } },
  }));
  assert.throws(() => S.auditCustodyGeometry({
    threshold: 1,
    locations: ["home"],
    keys: { K: { copies: [{ lost_with: ["unknown"], exposed_with: [] }] } },
  }));
});

// Four classical and three reserve seats, each in its own domain.
function separated(changes = {}) {
  const base = plain(S.presetScenario("hardware-multisig"));
  base.pq.push({ id: "P2", domain: "PQ-Offline-3", state: "usable" });
  return withStates(base, changes);
}

const codes = (audit) => plain(audit.findings).map((item) => item.group + ":" + item.code);

test("auditCustodyGeometry does not count lost seats as recovery keys", () => {
  assert.equal(S.auditCustodyGeometry(separated()).safe, true);
  assert.equal(S.auditCustodyGeometry(separated({ D: "lost" })).safe, true);

  const pair = S.auditCustodyGeometry(separated({ A: "lost", B: "lost" }));
  assert.equal(pair.safe, false);
  assert.deepEqual(plain(pair.classical.singlePointsOfFailure), ["Hardware-3", "Hardware-4"]);

  const single = S.auditCustodyGeometry(separated({ A: "lost", B: "lost", C: "lost" }));
  assert.equal(single.safe, false);
  assert.equal(single.classical.recoverable, false);
  assert.deepEqual(codes(single), ["classical:UNRECOVERABLE"]);
  assert.deepEqual(plain(single.findings[0].keys), ["A", "B", "C"]);

  // A lost seat stays exposed through its domain.
  const shared = separated({ A: "compromised", B: "lost" });
  shared.classical[1].domain = "hardware-1";
  assert.equal(S.auditCustodyGeometry(shared).classical.compromisedReachesQuorum, true);
});

test("auditCustodyGeometry applies a compromised domain to both groups", () => {
  const input = separated({ A: "compromised" });
  input.migrated = true;
  assert.equal(S.auditCustodyGeometry(input).safe, true);
  input.pq[0].domain = "Hardware-1";
  const audit = S.auditCustodyGeometry(input);
  assert.deepEqual(plain(audit.pq.quarantinedKeys), ["P0"]);
  assert.equal(audit.safe, false);
  assert.ok(codes(audit).includes("pq:FURTHER_SINGLE_POINT_OF_COMPROMISE"));
});

test("auditCustodyGeometry keeps classical exposure after MIGRA while a copy can lag", () => {
  const exposed = separated({ A: "compromised", B: "compromised" });
  exposed.migrated = true;
  assert.equal(S.auditCustodyGeometry(exposed).safe, true);
  for (const field of ["lagging", "untouched"]) {
    const input = plain(exposed);
    input.networks[field] = true;
    const audit = S.auditCustodyGeometry(input);
    assert.equal(audit.safe, false, field);
    assert.ok(codes(audit).includes("classical:COMPROMISED_QUORUM"), field);
  }
  // Losing the classical keys after MIGRA is not a finding.
  const lost = separated({ A: "lost", B: "lost", C: "lost", D: "lost" });
  lost.migrated = true;
  lost.networks.lagging = true;
  assert.equal(S.auditCustodyGeometry(lost).safe, true);
});

test("auditCustodyGeometry rejects unknown domains and malformed scenarios", () => {
  const declared = S.auditCustodyGeometry(separated(), { compromisedDomains: [" hardware-1 "] });
  assert.deepEqual(plain(declared.classical.quarantinedKeys), ["A"]);
  assert.equal(declared.safe, false);
  assert.throws(() => S.auditCustodyGeometry(separated(), { compromisedDomains: ["Hardware-9"] }),
    /Unknown compromised domain/);

  const broken = [
    [(s) => { s.classical[0].state = "compromized"; }, /classical\[0\]\.state/],
    [(s) => { delete s.pq[0].state; }, /pq\[0\]\.state/],
    [(s) => { s.classical[0].domain = 42; }, /classical\[0\]\.domain/],
    [(s) => { s.classical[0].device = "constructor"; }, /classical\[0\]\.device/],
    [(s) => { s.classical[0].rpId = ["wallet.example"]; }, /classical\[0\]\.rpId/],
    [(s) => { s.classical = "none"; }, /classical must be a plain array/],
    [(s) => { delete s.classical; }, /Missing field classical/],
    [(s) => { delete s.pq; }, /Missing field pq/],
    [(s) => { s.migrated = "yes"; }, /migrated must be a boolean/],
    [(s) => { s.networks.lagging = 1; }, /networks\.lagging must be a boolean/],
    [(s) => { s.compromised = ["Hardware-1"]; }, /Unknown field "compromised"/],
  ];
  for (const [change, reason] of broken) {
    const input = separated();
    change(input);
    assert.throws(() => S.auditCustodyGeometry(input), reason);
  }

  const count = S.auditCustodyGeometry(scenario({ n: 2, m: 3 }));
  assert.equal(count.safe, false);
  assert.equal(count.findings[0].code, "INVALID_SCENARIO");
});
