// SPDX-License-Identifier: MIT
/*
 * Glaux personal survival simulator.
 *
 * A deterministic client-side model of the recovery rules in docs/client-guidance.md
 * ("Keys left and what can be recovered"). It makes no network, wallet or authenticator
 * request and stores nothing. The same file runs in index.html and under `node --test`.
 */
(function (root) {
  "use strict";

  const SCHEMA = "glaux-survival-simulator/1";
  const SOURCE = "docs/client-guidance.md#keys-left-and-what-can-be-recovered";
  const NOTICE = "Educational model of the glaux recovery rules for an unaudited, pre-canonical candidate " +
    "(canonical: false). It holds no keys and makes no network, wallet or authenticator request.";
  const TAG_MAX = 40;
  const SEAT_STATES = Object.freeze(["usable", "lost", "compromised"]);
  const GUARDIAN_STATES = Object.freeze(["none", "usable", "lost", "compromised"]);
  const POLICY_TYPES = Object.freeze(["none", "module", "validator"]);
  const CLASSICAL_IDS = Object.freeze(["A", "B", "C", "D"]);
  const PQ_IDS = Object.freeze(["P0", "P1", "P2", "P3"]);
  const DEFAULT_DEVICES = Object.freeze(["phone-se", "synced-passkey", "hardware-wallet", "roaming-fido2"]);

  const DEVICES = Object.freeze({
    "phone-se": Object.freeze({label: "Phone secure element", kind: 1}),
    "synced-passkey": Object.freeze({label: "Synced passkey", kind: 2}),
    "roaming-fido2": Object.freeze({label: "Roaming FIDO2 security key", kind: 2}),
    "software": Object.freeze({label: "Software key", kind: 3}),
    "hardware-wallet": Object.freeze({label: "Hardware wallet", kind: 4})
  });

  const KIND_NAMES = Object.freeze({1: "P256_RAW", 2: "P256_WEBAUTHN", 3: "SECP256K1_RAW", 4: "SECP256K1_EIP712"});

  const VERDICTS = Object.freeze({
    RECOVERABLE_CLASSICAL: Object.freeze({title: "Recoverable (classical)", tone: "good"}),
    RECOVERABLE_MIGRA: Object.freeze({title: "Recoverable through MIGRA (one-way to MODE_PQ)", tone: "warn"}),
    RECOVERABLE_PQ: Object.freeze({title: "Operational and recoverable (MODE_PQ)", tone: "good"}),
    LOCKOUT: Object.freeze({title: "Permanent lockout (unrecoverable)", tone: "bad"}),
    INVALID: Object.freeze({title: "Invalid configuration", tone: "bad"})
  });

  const SCENARIOS = Object.freeze({
    "phone-stolen": "Phone stolen and unlocked",
    "phone-cloud-vanished": "Phone, cloud account and original app vanished",
    "hardware-lost": "Hardware wallet lost",
    "pq-lost": "One reserve key lost",
    "rpid-shutdown": "Wallet app domain (rpId) shut down",
    "agent-leaked": "Agent key leaked",
    "reset": "Reset every seat to usable"
  });

  function seat(id, device, domain, rpId) {
    return {id, device, domain, rpId: rpId || "", state: "usable"};
  }

  function reserve(id, domain) {
    return {id, domain, state: "usable"};
  }

  const PRESETS = Object.freeze({
    "everyday-exit": Object.freeze({
      label: "Everyday mobile + independent exit (2-of-4, m = 3)",
      classical: [
        seat("A", "phone-se", "Phone + Cloud"),
        seat("B", "synced-passkey", "Phone + Cloud", "wallet.example"),
        seat("C", "hardware-wallet", "Hardware-1"),
        seat("D", "roaming-fido2", "YubiKey-Offsite", "exit.example")
      ],
      pq: [reserve("P0", "PQ-Offline-1"), reserve("P1", "PQ-Offline-2"), reserve("P2", "PQ-Offline-3")]
    }),
    "everyday-3": Object.freeze({
      label: "Everyday mobile (2-of-3, m = 0, no reserve)",
      classical: [
        seat("A", "phone-se", "Phone + Cloud"),
        seat("B", "synced-passkey", "Phone + Cloud", "wallet.example"),
        seat("C", "hardware-wallet", "Hardware-1")
      ],
      pq: []
    }),
    "fido2-vault": Object.freeze({
      label: "Zero-seed offline FIDO2 vault (2-of-4, m = 3)",
      classical: [
        seat("A", "roaming-fido2", "YubiKey-Home", "wallet.example"),
        seat("B", "roaming-fido2", "YubiKey-Office", "wallet.example"),
        seat("C", "roaming-fido2", "YubiKey-Offsite", "wallet.example"),
        seat("D", "roaming-fido2", "YubiKey-Bank", "wallet.example")
      ],
      pq: [reserve("P0", "PQ-Offline-1"), reserve("P1", "PQ-Offline-2"), reserve("P2", "PQ-Offline-3")]
    }),
    "hardware-multisig": Object.freeze({
      label: "Hardware-wallet multisig (2-of-4, m = 2)",
      classical: [
        seat("A", "hardware-wallet", "Hardware-1"),
        seat("B", "hardware-wallet", "Hardware-2"),
        seat("C", "hardware-wallet", "Hardware-3"),
        seat("D", "hardware-wallet", "Hardware-4")
      ],
      pq: [reserve("P0", "PQ-Offline-1"), reserve("P1", "PQ-Offline-2")]
    }),
    "native-pq": Object.freeze({
      label: "Native PQ-only (n = 0, m = 3)",
      classical: [],
      pq: [reserve("P0", "PQ-Offline-1"), reserve("P1", "PQ-Offline-2"), reserve("P2", "PQ-Offline-3")]
    })
  });

  const PRESET_IDS = Object.freeze(Object.keys(PRESETS));

  // ------------------------------------------------------------------ helpers

  const has = (object, key) => typeof key === "string" && Object.prototype.hasOwnProperty.call(object, key);
  const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
  const flag = (value) => value === true;
  const domainKey = (domain) => domain.toLowerCase();
  const plural = (count, word) => count + " " + word + (count === 1 ? "" : "s");
  const listIds = (ids) => (ids.length ? ids.join(", ") : "none");

  function tag(value) {
    if (typeof value !== "string") return "";
    return value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, TAG_MAX);
  }

  function record(value) {
    return value !== null && typeof value === "object" ? value : {};
  }

  // ------------------------------------------------------------------ input model

  /**
   * Return a canonical copy of a scenario and the configuration errors found in it. Unknown values fall back to
   * safe defaults so that the evaluation stays total.
   */
  function normalize(input) {
    const source = record(input);
    const errors = [];
    const classicalIn = Array.isArray(source.classical) ? source.classical : [];
    const pqIn = Array.isArray(source.pq) ? source.pq : [];
    if (classicalIn.length !== 0 && classicalIn.length !== 3 && classicalIn.length !== 4) {
      errors.push("Classical seats must number 0, 3 or 4 (got " + classicalIn.length + ").");
    }
    if (pqIn.length > 4) errors.push("The post-quantum reserve holds at most 4 keys (got " + pqIn.length + ").");
    if (classicalIn.length === 0 && pqIn.length < 2) {
      errors.push("A native n = 0 account requires 2 to 4 reserve keys at creation.");
    }
    const classical = classicalIn.slice(0, 4).map((item, index) => {
      const raw = record(item);
      const device = has(DEVICES, raw.device) ? raw.device : "hardware-wallet";
      const kind = DEVICES[device].kind;
      return {
        id: CLASSICAL_IDS[index],
        device,
        kind,
        domain: tag(raw.domain),
        rpId: kind === 2 ? tag(raw.rpId).toLowerCase() : "",
        state: pick(raw.state, SEAT_STATES, "usable")
      };
    });
    const pq = pqIn.slice(0, 4).map((item, index) => {
      const raw = record(item);
      return {id: PQ_IDS[index], domain: tag(raw.domain), state: pick(raw.state, SEAT_STATES, "usable")};
    });
    const migrated = classical.length !== 0 && flag(source.migrated);
    if (migrated && pq.length < 2) {
      errors.push("A migrated account has at least two reserve keys, because MIGRA needs two reserve signatures.");
    }
    const policy = record(source.policy);
    const artifacts = record(source.artifacts);
    const networks = record(source.networks);
    return {
      scenario: {
        preset: has(PRESETS, source.preset) ? source.preset : "custom",
        migrated,
        classical,
        pq,
        policy: {
          type: pick(policy.type, POLICY_TYPES, "none"),
          operating: pick(policy.operating, SEAT_STATES, "usable"),
          guardian: pick(policy.guardian, GUARDIAN_STATES, "none")
        },
        artifacts: {
          address: flag(artifacts.address),
          birthSegment: flag(artifacts.birthSegment),
          history: flag(artifacts.history),
          archivalRpc: flag(artifacts.archivalRpc)
        },
        networks: {lagging: flag(networks.lagging), untouched: flag(networks.untouched)}
      },
      errors
    };
  }

  /** Return the scenario of a preset with every seat usable and every artifact retained. */
  function presetScenario(id) {
    const key = has(PRESETS, id) ? id : "everyday-exit";
    const preset = PRESETS[key];
    return normalize({
      preset: key,
      migrated: false,
      classical: preset.classical,
      pq: preset.pq,
      policy: {type: "none", operating: "usable", guardian: "none"},
      artifacts: {address: true, birthSegment: true, history: true, archivalRpc: true},
      networks: {lagging: false, untouched: false}
    }).scenario;
  }

  /** Return a fresh classical seat for position `index` when the seat count grows. */
  function defaultSeat(index) {
    return {id: CLASSICAL_IDS[index], device: DEFAULT_DEVICES[index], domain: "", rpId: "", state: "usable"};
  }

  /** Return a fresh reserve seat for position `index` when the reserve grows. */
  function defaultReserve(index) {
    return {id: PQ_IDS[index], domain: "", state: "usable"};
  }

  // ------------------------------------------------------------------ evaluation

  /**
   * The recovery rule of the client guidance. Built-in recovery needs two usable keys of the same group: two
   * classical keys before MIGRA, or two reserve keys (MIGRA on a hybrid copy, direct use in MODE_PQ).
   */
  function verdictFor(mode, usableClassical, usablePq) {
    if (mode === "hybrid") {
      if (usableClassical >= 2) return "RECOVERABLE_CLASSICAL";
      return usablePq >= 2 ? "RECOVERABLE_MIGRA" : "LOCKOUT";
    }
    return usablePq >= 2 ? "RECOVERABLE_PQ" : "LOCKOUT";
  }

  function locateState(c) {
    const a = c.s.artifacts;
    const addressKnown = a.address || a.birthSegment;
    const discoverable = c.mode === "hybrid" && c.uc >= 1 && a.archivalRpc;
    const locatable = addressKnown || discoverable;
    return {
      addressKnown,
      discoverable,
      locatable,
      birthRecoverable: a.birthSegment || (locatable && a.archivalRpc),
      historyRecoverable: a.history || (locatable && a.archivalRpc)
    };
  }

  function isContested(c) {
    if (!c.verdict.startsWith("RECOVERABLE")) return false;
    const classicalQuorum = c.mode === "hybrid" && c.exposedC.length >= 2;
    return c.pqQuorumExposed || classicalQuorum;
  }

  function locateStep(c) {
    if (c.mode === "hybrid" && c.uc >= 1) {
      return "Locate the account from the retained address or BirthSegment, or look up " +
        "Discover(bytes32 indexed slotHash) with a current classical key and accept a candidate only after the code, " +
        "state (ANCHORED set, MODE_PQ clear) and history checks pass at one pinned block B.";
    }
    return "Locate the account from the retained address, BirthSegment or recovery descriptor. Discover logs never " +
      "index reserve fingerprints" + (c.mode === "hybrid"
      ? ", and no current classical key remains for a lookup."
      : ", and a MODE_PQ copy is never a valid discovery result.");
  }

  function pqSigners(c) {
    return c.unexposedP.length >= 2 ? c.unexposedP : c.usableP;
  }

  function pqRotationStep(c) {
    const stale = [...new Set(c.lostP.concat(c.exposedP))].sort();
    if (!stale.length || c.up < 2 || c.pqQuorumIrremovable) return null;
    return "Rotate reserve " + (stale.length === 1 ? "seat " : "seats ") + listIds(stale) +
      " with a certificate (SEL_PQ_CERT, pqCert) signed by two usable reserve keys (" + listIds(pqSigners(c)) +
      ") plus a possession proof from each incoming key.";
  }

  /** Advice for an untouched network while the adversary holds a reserve quorum the holder cannot rotate out. */
  function untouchedHoldStep() {
    return "Do not fund the untouched network copy. If deposits are already at the counterfactual address, " +
      "sweep them immediately as a race and move to a fresh account.";
  }

  function classicalSteps(c) {
    const steps = [locateStep(c)];
    if (c.pqQuorumIrremovable) return steps;

    const rotation = pqRotationStep(c);
    if (rotation && c.pqQuorumExposed) steps.push(rotation);
    const unexposed = c.usableC.filter((id) => !c.exposedC.includes(id));
    const signers = unexposed.length >= 2 ? unexposed
      : unexposed.concat(c.usableC.filter((id) => c.exposedC.includes(id))).slice(0, 2).sort();
    const replacementRank = (id) => signers.includes(id) ? 2 : Number(!c.exposedC.includes(id));
    const stale = c.s.classical.filter((x) => x.state !== "usable" || c.exposedC.includes(x.id))
      .map((x) => x.id)
      .sort((a, b) => replacementRank(a) - replacementRank(b));
    const k = stale.length;
    if (k > 0) {
      const replaceBothVoters = signers.every((id) => stale.includes(id));
      steps.push("Sign " + plural(k, "sequential REPLACE block") + " (OP_REPLACE = 1) for " +
        (k === 1 ? "seat " : "seats ") + listIds(stale) + ", in that order. Each block carries two votes from " +
        (replaceBothVoters ? "the current keys in seats " : "surviving classical keys ") +
        "(" + listIds(signers) + ") and the incoming key's possession proof over " +
        "GlauxConfig, at updateNonce u+1" + (k > 1 ? " to u+" + k : "") + "." + (replaceBothVoters
          ? " Once a voting seat is replaced, use its incoming key for later votes."
          : ""));
      steps.push("Deliver each block on every funded network through SEL_CONFIG (config), or atomically through " +
        "SEL_UPDATE_SPEND (updateAndSpend: 1 to 255 ordered blocks followed by a spend)." +
        (c.exposedC.length > 0 ? " Deliver replacements for exposed seats immediately." : ""));
      if (c.s.networks.untouched) {
        steps.push("On an untouched network, submit the original chainless BirthSegment through GlauxEntry, then " +
          "the ordered signed REPLACE blocks through config or updateAndSpend. Retired keys are never needed.");
      }
    }
    if (rotation && !c.pqQuorumExposed) steps.push(rotation);
    if (c.m < 2) {
      steps.push("Add reserve fingerprints with INIT_RESERVE, signed by two classical keys while m < 2. " +
        (c.m === 1
          ? "With m = 1, add at least two available fingerprints in one block (1 -> 3 or 1 -> 4)."
          : "Add at least two fingerprints, preferably three."));
    } else if (c.up < 2) {
      steps.push("Post-quantum authority cannot be restored on this account: fewer than two reserve keys remain " +
        "and INIT_RESERVE stays closed while m >= 2. Classical recovery still works.");
    }
    if (k === 0 && c.m >= 2 && c.up === c.m && c.exposedP.length === 0) {
      steps.push("No seat needs replacement. Keep the journal and the public artifacts current.");
    }
    return steps;
  }

  function migraSteps(c) {
    const steps = [locateStep(c)];
    const stale = c.pqQuorumIrremovable ? [] : [...new Set(c.lostP.concat(c.exposedP))].sort();
    const signers = pqSigners(c).slice(0, 2);
    const tailSigners = signers.some((id) => stale.includes(id))
      ? "After the rotation certificate, two surviving or incoming reserve keys"
      : "Two usable reserve keys (" + listIds(signers) + ")";
    steps.push(tailSigners + " sign the chain-agnostic SEL_MIGRA tail. The tail can follow up to 4 pqCert " +
      "certificates. Deliver any earlier certificates first through SEL_PQ_CERT in batches of 1 to 4." +
      (stale.length ? " Include a certificate that rotates out " + listIds(stale) + "." : ""));
    const untouched = c.s.networks.untouched;
    steps.push("Deliver SEL_MIGRA on each network" + (untouched && c.pqQuorumIrremovable
      ? " that already holds a copy."
      : untouched
        ? ". On an untouched network, send one native GlauxEntry transaction carrying BirthSegment || SEL_MIGRA; " +
          "it exceeds the ERC-7562 limits (8,192 bytes, 500,000 verification gas) and cannot travel as a " +
          "UserOperation."
        : "."));
    steps.push("MIGRA permanently retires the classical keys on each network where it lands. Afterwards spend " +
      "through SEL_PQ_SPEND (pqSpend), install a post-quantum module through SEL_PQ_MODULE, or replace the core " +
      "through SEL_UPGRADE.");
    return steps;
  }

  function pqSteps(c) {
    const steps = [locateStep(c)];
    if (c.mode === "native") steps.push("No MIGRA: SEL_MIGRA reverts with BadState on a native n = 0 account.");
    const rotation = pqRotationStep(c);
    if (rotation && c.pqQuorumExposed) steps.push(rotation);
    steps.push("Spend through SEL_PQ_SPEND (pqSpend) with two usable reserve keys (" +
      listIds(pqSigners(c).slice(0, 2)) + ").");
    if (rotation && !c.pqQuorumExposed) steps.push(rotation);
    if (c.s.networks.untouched && !c.pqQuorumIrremovable) {
      steps.push(c.mode === "native"
        ? "On an untouched network, replay the BirthSegment through GlauxEntry (native path), then the ordered " +
          "pqCert certificates and SEL_PQ_MODULE changes."
        : "On an untouched network, create and migrate atomically with GlauxEntry carrying BirthSegment || " +
          "SEL_MIGRA, so classical keys never become active on that copy.");
    }
    return steps;
  }

  function evacuationStep(c) {
    if (c.verdict === "LOCKOUT") {
      return "Stop depositing. The adversary holds a reserve quorum, and the holder has no spending quorum on the " +
        "active network.";
    }
    const spend = c.verdict === "RECOVERABLE_CLASSICAL"
      ? "with classical spends on every network before MIGRA lands"
      : c.verdict === "RECOVERABLE_MIGRA"
        ? "on every network through MIGRA followed immediately by pqSpend"
        : "on every network with the spending keys still active there";
    return "Evacuate now. Move all funds out immediately " + spend + ". Stop depositing. The holder lacks two " +
      "unexposed reserve keys for pqCert, and INIT_RESERVE is closed.";
  }

  function lockoutSteps(c) {
    const reason = c.mode === "hybrid"
      ? "No two-key group remains: " + plural(c.uc, "usable classical key") + " and " +
        plural(c.up, "usable reserve key") + ". A classical key and a reserve key cannot combine " +
        "(1 classical + 1 PQ is not a quorum), so neither REPLACE nor MIGRA can be authorized."
      : c.mode === "migrated"
        ? "MIGRA already retired the classical keys on this network, and " + plural(c.up, "usable reserve key") +
          " remain. Two are required."
        : "A native n = 0 account has no classical seats to fall back on, and " +
          plural(c.up, "usable reserve key") + " remain. Two are required.";
    return [reason, "Funds held by the account where this state applies are permanently inaccessible."];
  }

  function threatsFor(c) {
    const threats = [];
    const m = c.m;
    const criticalClassical = c.mode === "hybrid" && c.exposedC.length >= 2;
    const criticalPq = c.pqQuorumExposed;
    if (criticalClassical) {
      threats.push({
        id: "CRITICAL_CLASSICAL_QUORUM",
        severity: "critical",
        title: "CRITICAL: adversary holds a classical quorum",
        text: "Exposed classical seats: " + listIds(c.exposedC) + ". Two classical keys can spend immediately, " +
          "REPLACE any seat, bypass and revoke any policy module (a module freeze does not freeze the core) and " +
          "race MIGRA network by network, including untouched networks, because the BirthSegment is public once " +
          "creation lands on any network." + (m < 2
          ? " With m = " + m + ", they can also add their own fingerprints through INIT_RESERVE and take over or " +
            "block post-quantum authority."
          : c.up >= 2 && !c.pqQuorumIrremovable
            ? " The holder's strongest counter is MIGRA with two usable reserve keys, which retires classical keys " +
              "wherever it lands."
            : "")
      });
    }
    if (criticalPq) {
      threats.push({
        id: "CRITICAL_PQ_QUORUM",
        severity: "critical",
        title: "CRITICAL: adversary holds a post-quantum quorum",
        text: "Exposed reserve seats: " + listIds(c.exposedP) + ". " + (c.mode === "hybrid"
          ? "Two reserve keys can authorize MIGRA, which permanently disables the classical keys on each network " +
            "where it lands, as well as certificates (pqCert) and a replacement core (SEL_UPGRADE)."
          : "Two reserve keys can spend through pqSpend, rotate the reserve through pqCert, change the module " +
            "through pqSetModule and authorize a replacement core (SEL_UPGRADE).")
      });
    }
    const critical = criticalClassical || criticalPq;
    if (!critical && c.policyActive && c.s.policy.operating === "compromised") {
      const isModule = c.s.policy.type === "module";
      const guardian = c.s.policy.guardian;
      threats.push({
        id: "BOUNDED",
        severity: "bounded",
        tone: isModule && guardian !== "usable" ? "bad" : "warn",
        title: "BOUNDED: agent key compromised",
        text: (isModule
          ? "Immediate transfers and zero-first approvals use rolling 24-hour asset and counterparty caps " +
            "(16 debits per row). The agent key alone can queue an uncapped transfer of the full balance of any " +
            "asset with a configured row to any payee. It can execute after the delay of at least one hour unless " +
            "the pocket is frozen or the transfer is cancelled. Freeze with an " +
            "emergencyFreeze UserOperation from the guardian or a core self-call, cancel queued transfers with " +
            "cancelLargeSpend, rotate with setPolicyKeys, or revoke the module with OP_SET_MODULE = 5."
          : "The agent key is limited to the rolling 24-hour rule rows (8 debits per row, at most 32 rows), " +
            "transfers and zero-first approvals only, and the delay queue. Freeze with guardianEmergencyFreezeDirect, " +
            "a SENTINEL emergencyFreeze UserOperation or rootEmergencyFreeze from a native core spend, rotate with " +
            "setOperatingKey, or revoke the adapter with OP_SET_MODULE = 5.") +
          " Revoke outstanding ERC-20 approvals with approve(spender, 0)." + (guardian === "usable"
          ? ""
          : " No usable guardian: only a two-key core spend, or the agent key if the holder still has it, can " +
            "freeze the pocket.")
      });
    }
    if (!critical) {
      const parts = [];
      if (c.mode === "hybrid" && c.exposedC.length === 1) {
        parts.push("Replace seat " + c.exposedC[0] + " with REPLACE on every funded network now; it stays valid on " +
          "lagging networks until REPLACE lands there.");
      }
      if (c.exposedP.length === 1) {
        parts.push("Rotate reserve seat " + c.exposedP[0] + " out with pqCert" +
          (c.up >= 2 ? "." : ", which needs two usable reserve keys."));
      }
      if (parts.length) {
        threats.push({
          id: "CONTAINED",
          severity: "contained",
          title: "CONTAINED: no single key can spend or recover",
          text: "One compromised key, alone or beside one key of the other group, is not a quorum. " + parts.join(" ")
        });
      }
    }
    if (c.policyActive && c.s.policy.guardian === "compromised") {
      threats.push({
        id: "GUARDIAN_COMPROMISED",
        severity: "low",
        title: "LOW: guardian key compromised",
        text: "A compromised guardian can only freeze the pocket and cancel queued transfers. It cannot move funds. " +
          "Rotate it from the core with " + (c.s.policy.type === "module" ? "setPolicyKeys." : "setGuardianKey.")
      });
    }
    if (c.mode === "migrated" && c.exposedC.length) {
      threats.push({
        id: "CLASSICAL_INERT",
        severity: "info",
        title: "INFO: compromised classical seats are inert in MODE_PQ",
        text: "Classical seats " + listIds(c.exposedC) + " authorize nothing on copies where MIGRA landed. They " +
          "stay valid on any lagging copy where MIGRA has not landed yet."
      });
    }
    if (!threats.length) {
      threats.push({id: "NONE", severity: "none", title: "No compromise modeled", text: "No seat is compromised."});
    }
    return threats;
  }

  function groups(seats, keyOf) {
    const map = new Map();
    for (const item of seats) {
      const key = keyOf(item);
      if (!key) continue;
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(item);
    }
    return map;
  }

  function warningsFor(c) {
    const s = c.s;
    const n = c.n;
    const m = c.m;
    const warnings = [];
    const byDomain = groups(s.classical.concat(s.pq), (x) => (x.domain ? domainKey(x.domain) : ""));
    for (const members of byDomain.values()) {
      const classical = members.filter((x) => has(DEVICES, x.device)).map((x) => x.id);
      const reserveIds = members.filter((x) => !has(DEVICES, x.device)).map((x) => x.id);
      const label = members[0].domain;
      if (classical.length >= 2) {
        const others = s.classical.map((x) => x.id).filter((id) => !classical.includes(id));
        const both = classical.length === 2
          ? "both " + classical[0] + " and " + classical[1]
          : "all of " + classical.join(", ");
        let text = "All classical pairs hold equal core authority (" + (n * (n - 1)) / 2 + " pairs in 2-of-" + n +
          "). If one unlocked phone or sync account can trigger " + both + ", they form a single compromise " +
          "domain: an attacker controlling that domain can spend through the core even during a module freeze.";
        if (others.length >= 2) {
          text += " The exit pair " + others.slice(0, 2).join("+") + " covers loss, not unlocked-phone theft.";
        } else if (others.length === 1) {
          text += " Seat " + others[0] + " alone is not a quorum: losing that domain leaves one classical key.";
        } else {
          text += " No classical seat lies outside this domain.";
        }
        warnings.push({
          id: "SHARED_DOMAIN_CLASSICAL",
          severity: "warn",
          title: "Single compromise domain: " + classical.join("+") + " (\"" + label + "\")",
          text
        });
      }
      if (reserveIds.length >= 2) {
        warnings.push({
          id: "SHARED_DOMAIN_PQ",
          severity: "warn",
          title: "Shared reserve domain: " + reserveIds.join("+") + " (\"" + label + "\")",
          text: "One loss or compromise event in this domain affects " + plural(reserveIds.length, "reserve key") +
            " at once. Two reserve keys form a post-quantum quorum."
        });
      }
      if (classical.length && reserveIds.length) {
        warnings.push({
          id: "SHARED_DOMAIN_CROSS",
          severity: "warn",
          title: "Domain spans both groups: " + classical.concat(reserveIds).join("+") + " (\"" + label + "\")",
          text: "One event in this domain affects classical and reserve keys together, so it can remove both " +
            "recovery paths at once."
        });
      }
    }
    const byRpId = groups(s.classical.filter((x) => x.kind === 2), (x) => x.rpId);
    for (const [rpId, members] of byRpId) {
      if (members.length < 2) continue;
      const seatIds = members.map((x) => x.id);
      const exit = seatIds.filter((id) => id === "C" || id === "D");
      warnings.push({
        id: "SHARED_RPID",
        severity: "warn",
        title: "Shared WebAuthn rpId: " + seatIds.join("+") + " (\"" + rpId + "\")",
        text: "Seats " + listIds(seatIds) + " are WebAuthn (kind 2) credentials bound to rpId \"" + rpId + "\". The " +
          "contract ignores rpIdHash, but browsers and operating systems refuse to sign once that domain " +
          "disappears, so one domain shutdown removes all of them at once." + (exit.length
          ? " This includes exit " + (exit.length === 1 ? "seat " : "seats ") + exit.join(" and ") +
            "; keep the exit pair off a single relying-party domain."
          : "")
      });
    }
    if (c.mode === "hybrid" && m <= 1) {
      let text = "With m = " + m + " the account has no post-quantum authority. While m is 0 or 1, two " +
        "compromised classical keys can add their own fingerprints through INIT_RESERVE and take over or block " +
        "post-quantum authority.";
      if (m === 1) {
        text += " Single-fingerprint trap: adding one fingerprint K' beside K reaches authority only while K " +
          "stays available. If K is lost or retired while the reserve is [K, K'], post-quantum authority is lost " +
          "forever and INIT_RESERVE closes because m = 2. If K is already lost or retiring, add at least two " +
          "available fingerprints in one INIT_RESERVE (1 -> 3 or 1 -> 4).";
      }
      warnings.push({id: "LOW_RESERVE", severity: "warn", title: "Low reserve (m = " + m + ")", text});
    }
    if (m === 2) {
      warnings.push({
        id: "FRAGILE_RESERVE",
        severity: "warn",
        title: "Fragile reserve (m = 2)",
        text: c.mode === "hybrid"
          ? "With exactly two reserve keys, losing one permanently loses post-quantum authority: pqCert and MIGRA " +
            "each need two distinct reserve keys. Prefer three or more."
          : "With exactly two reserve keys, losing one ends post-quantum spending on this account and leaves no " +
            "fallback. Prefer three or more."
      });
    }
    if (c.mode === "hybrid" && m >= 2 && c.up < 2 && c.uc >= 2 && !c.pqQuorumIrremovable) {
      warnings.push({
        id: "PQ_AUTHORITY_LOST",
        severity: "warn",
        title: "Post-quantum authority lost",
        text: "Fewer than two reserve keys remain usable, so no certificate or MIGRA can be signed, and " +
          "INIT_RESERVE stays closed while m >= 2. Classical spending still works; regaining post-quantum " +
          "protection requires a new account."
      });
    }
    if (s.policy.type !== "none" && !c.policyActive) {
      warnings.push({
        id: "POLICY_NOT_MODELED",
        severity: "info",
        title: "Policy ignored in this mode",
        text: "The simulator models the classical policy only on a hybrid account before MIGRA. MIGRA writes its own " +
          "module record and bumps the module epoch, so a pre-MIGRA installation does not carry over."
      });
    }
    if (c.policyActive) {
      warnings.push({
        id: "POLICY_SCOPE",
        severity: "info",
        title: "Module freeze does not freeze the core",
        text: (s.policy.type === "module" ? "GlauxClassicalPolicyModule" : "GlauxClassicalPolicyValidator") +
          " bounds only the agent route. Two current classical keys still spend through the core during a freeze, " +
          "so keep core keys and the exit pair off the agent host. The policy never signs ERC-1271 messages, and " +
          "its configuration applies per network."
      });
    }
    if (c.mode === "hybrid") {
      warnings.push({
        id: "NO_ALARM",
        severity: "info",
        title: "No automatic alarm before MIGRA",
        text: "Until MIGRA lands on each network, ordinary spending uses classical signatures, and anyone who breaks " +
          "two classical keys first can spend and rotate keys there. MIGRA is a per-network race."
      });
    }
    warnings.push({
      id: "EQUIVOCATION",
      severity: "info",
      title: "Never equivocate",
      text: "Never sign two different updates for the same updateNonce, two certificates or MIGRA messages from " +
        "the same pqRoot, or two pqSetModule changes for the same pqRoot and module epoch. Conflicting " +
        "authorizations fork networks irreconcilably."
    });
    return warnings;
  }

  function blockersFor(c) {
    const blockers = [];
    const loc = c.locate;
    const a = c.s.artifacts;
    if (!loc.locatable) {
      blockers.push({
        id: "LOCATE",
        severity: "red",
        title: "Account cannot be located",
        text: c.mode === "hybrid"
          ? "No retained address or BirthSegment, and no usable classical key with historical log access for a " +
            "Discover lookup. Only a full-chain topic0 scan remains, and it needs historical logs."
          : "Discover lookups exclude MODE_PQ copies and never index reserve fingerprints. Without the address, the " +
            "BirthSegment or a recovery descriptor, the account cannot be located."
      });
    }
    if (c.s.networks.untouched && !a.birthSegment) {
      blockers.push(loc.birthRecoverable
        ? {
          id: "BIRTH_UNTOUCHED",
          severity: "amber",
          title: "BirthSegment must be rebuilt",
          text: "Read the BirthSegment from the calldata of the creation transaction through historical RPC before " +
            "acting on the untouched network."
        }
        : {
          id: "BIRTH_UNTOUCHED",
          severity: "red",
          title: "Untouched network unreachable",
          text: "The BirthSegment was not kept and cannot be read back. Deposits at the counterfactual address on " +
            "the untouched network are permanently inaccessible unless every original birth signer can re-sign " +
            "the creation proofs."
        });
    }
    if (c.s.networks.lagging && !a.history) {
      blockers.push(loc.historyRecoverable
        ? {
          id: "HISTORY_LAGGING",
          severity: "amber",
          title: "Signed history must be rebuilt",
          text: "Extract the signed update blocks and certificates from calldata on a network that carries them, " +
            "rebuild transport openings where required, then replay them in order on the lagging network."
        }
        : {
          id: "HISTORY_LAGGING",
          severity: "red",
          title: "Lagging network cannot catch up",
          text: "The signed history was not kept and historical transactions are unavailable. The contract rejects " +
            "skipped updateNonce and pqRoot steps, so the missing changes cannot be replayed, and old keys stay " +
            "valid there."
        });
    }
    return blockers;
  }

  function networksFor(c) {
    const networks = [];
    const verdict = c.verdict;
    const exposedC = c.exposedC;
    const race = c.contested;
    let funded;
    if (verdict === "INVALID") {
      funded = {tone: "bad", status: "Invalid configuration", detail: "Fix the configuration errors first."};
    } else if (verdict === "LOCKOUT") {
      funded = {tone: "bad", status: "Locked: no two-key group",
        detail: c.pqQuorumIrremovable ? evacuationStep(c) : lockoutSteps(c)[0]};
    } else if (c.pqQuorumIrremovable) {
      funded = {tone: "bad", status: "Evacuate now", detail: evacuationStep(c)};
    } else if (c.pqQuorumExposed && verdict !== "RECOVERABLE_MIGRA") {
      funded = {tone: "bad", status: "Rotate the reserve now",
        detail: "Deliver pqCert before other changes. The adversary can act until the rotation lands here."};
    } else if (verdict === "RECOVERABLE_CLASSICAL") {
      const k = new Set(c.lostC.concat(exposedC)).size;
      funded = k
        ? {tone: "warn", status: "Deliver " + plural(k, "REPLACE block") + " now",
          detail: "Old seats stay authorized here until each REPLACE lands."}
        : {tone: "good", status: "Operational: two-key classical spending", detail: "No seat needs replacement."};
    } else if (verdict === "RECOVERABLE_MIGRA") {
      funded = {tone: "warn", status: "Deliver SEL_MIGRA",
        detail: "Classical keys retire on this network once MIGRA lands."};
    } else {
      funded = {tone: "good", status: "Operational in MODE_PQ", detail: "Spend through pqSpend with two reserve keys."};
    }
    if (race) {
      funded.tone = "bad";
      funded.status = "Race: " + funded.status;
      funded.detail += " The adversary holds a quorum too; act here first.";
    }
    networks.push(Object.assign({id: "funded", label: "Active funded network"}, funded));

    if (c.s.networks.lagging) {
      const migraRace = "Evacuate its funds immediately. With fewer than two usable classical keys, race the " +
        "adversary by sending the holder's own SEL_MIGRA followed immediately by pqSpend.";
      let lagging;
      if (verdict === "INVALID") {
        lagging = {tone: "bad", status: "Invalid configuration", detail: "Fix the configuration errors first."};
      } else if (c.mode === "hybrid") {
        const exposed = exposedC.length || c.exposedP.length;
        let action;
        if (!c.pqQuorumIrremovable) {
          action = "Deliver pending updates in updateNonce order: updateAndSpend carries 1 to 255 classical blocks, " +
            "OP_SET_MODULE travels only through standalone config, and certificates through pqCert (1 to 4 per call).";
        } else {
          // The recovery plan stops at evacuation, so no update is pending for this copy.
          action = "The exposed reserve seats " + listIds(c.exposedP) + " form a quorum that can authorize MIGRA " +
            "here, and the holder cannot rotate them out. " + (verdict === "LOCKOUT"
            ? "The holder has no two-key group to move funds first. Stop depositing to this copy."
            : "No update is pending for this copy. " + (c.uc >= 2
              ? "Evacuate its funds immediately with two classical keys, before any SEL_MIGRA reaches this copy."
              : migraRace));
        }
        lagging = {
          tone: exposed ? "bad" : "warn",
          status: c.pqQuorumIrremovable ? "Evacuate now" : exposed ? "Exposed until delivery" : "Stale until delivery",
          detail: "Old classical keys" + (exposedC.length ? " (including exposed seats " + listIds(exposedC) + ")" : "") +
            " and old reserve fingerprints remain valid here until each REPLACE, certificate or MIGRA lands. " + action
        };
        if (verdict === "LOCKOUT") {
          lagging.tone = "bad";
          lagging.status = "Locked: no two-key group";
        }
      } else if (c.mode === "migrated") {
        const pqQuorumExposed = c.exposedP.length >= 2;
        const locked = verdict === "LOCKOUT" && c.uc < 2;
        // The exposed reserve can authorize MIGRA even if the holder holds it back.
        const hold = c.pqQuorumIrremovable && verdict !== "LOCKOUT";
        let recovery;
        if (locked) {
          recovery = " The holder has fewer than two usable keys in each group.";
        } else if (verdict === "LOCKOUT") {
          recovery = " Evacuate funds on this lagging network with two classical keys before any MIGRA reaches it. " +
            "MIGRA would retire those keys and strand the funds.";
        } else if (hold && c.uc >= 2) {
          recovery = " Evacuate funds on this lagging network with two classical keys before any SEL_MIGRA lands " +
            "on this copy. Do not send SEL_MIGRA here: it would retire those keys and leave the copy to a reserve " +
            "in which the adversary holds a quorum.";
        } else if (hold) {
          recovery = " " + migraRace;
        } else {
          recovery = (c.uc >= 2
            ? " The holder can still move funds here with two classical keys before MIGRA lands."
            : "") + " Deliver SEL_MIGRA with pending certificates at its head (0 to 4; earlier ones through pqCert).";
        }
        const pending = !hold ? "MIGRA pending here"
          : c.uc >= 2 ? "Evacuate before MIGRA lands" : "Evacuate now";
        lagging = {
          tone: exposedC.length >= 2 || pqQuorumExposed || locked ? "bad" : "warn",
          status: locked ? "Locked: no two-key group" : pending,
          detail: "MIGRA has not landed on this copy, so its classical keys stay active." +
            (exposedC.length >= 2
              ? " An adversary holding seats " + listIds(exposedC) + " can still spend and REPLACE here."
              : "") +
            (pqQuorumExposed
              ? " The exposed reserve seats " + listIds(c.exposedP) + " form a PQ quorum that can authorize MIGRA here."
              : "") + recovery
        };
      } else {
        lagging = {
          tone: c.exposedP.length ? "bad" : "warn",
          status: verdict === "LOCKOUT" ? "Locked: no two-key group" : "Pending reserve changes",
          detail: "Old reserve fingerprints" + (c.exposedP.length ? " (including " + listIds(c.exposedP) + ")" : "") +
            " stay valid here until each pqCert lands. Deliver certificates and SEL_PQ_MODULE changes in order."
        };
        if (verdict === "LOCKOUT") lagging.tone = "bad";
      }
      if (c.s.networks.lagging && !c.s.artifacts.history && !c.locate.historyRecoverable) {
        lagging.tone = "bad";
        lagging.detail += " The signed history is unavailable (see blockers).";
      }
      networks.push(Object.assign({id: "lagging", label: "Lagging network"}, lagging));
    }

    if (c.s.networks.untouched) {
      let untouched;
      // Set where the card gives the holder an action on this copy. Only then can an exposed quorum be a race.
      let actionable = false;
      if (verdict === "INVALID" || verdict === "LOCKOUT") {
        untouched = {tone: "bad", status: verdict === "LOCKOUT" ? "Locked: no two-key group" : "Invalid configuration",
          detail: "The holder needs a two-key group to create and operate this copy."};
      } else if (!c.locate.birthRecoverable) {
        untouched = {tone: "bad", status: "Blocked: BirthSegment unavailable",
          detail: "Deposits at the counterfactual address cannot be reached without the BirthSegment, unless every " +
            "original birth signer can re-sign the creation proofs."};
      } else if (c.pqQuorumIrremovable) {
        actionable = true;
        untouched = {tone: "bad", status: "Sweep existing deposits", detail: untouchedHoldStep()};
      } else if (c.mode === "native") {
        actionable = true;
        untouched = {tone: "good", status: "Create on demand",
          detail: "Submit the BirthSegment through GlauxEntry (native path only), then deliver the ordered pqCert " +
            "certificates and SEL_PQ_MODULE changes."};
      } else if (verdict === "RECOVERABLE_CLASSICAL") {
        actionable = true;
        untouched = {tone: "good", status: "Create on demand",
          detail: "No copy exists yet. Submit the BirthSegment through GlauxEntry, then replay the ordered signed " +
            "updates through config or updateAndSpend." +
            (c.m >= 1 ? " With reserve fingerprints (m >= 1), creation uses the native GlauxEntry path only." : "")};
      } else {
        actionable = true;
        untouched = {tone: "warn", status: "Atomic BirthSegment || SEL_MIGRA",
          detail: "Create and migrate in one native GlauxEntry transaction (c || birthLen || BirthSegment || " +
            "SEL_MIGRA calldata, zero value). It exceeds the ERC-7562 limits (8,192 bytes, 500,000 verification gas), " +
            "so it cannot travel as a UserOperation."};
      }
      const classicalQuorum = c.mode !== "native" && exposedC.length >= 2;
      if (classicalQuorum || c.pqQuorumExposed) {
        untouched.tone = "bad";
        if (actionable) untouched.status = "Race: " + untouched.status;
        if (classicalQuorum) {
          untouched.detail += " The adversary can create this copy from the public BirthSegment and spend " +
            "classically first.";
        }
        if (c.pqQuorumExposed) {
          untouched.detail += " The adversary can create this copy from the public BirthSegment and " +
            (c.mode === "native" ? "spend through pqSpend first." : "deliver SEL_MIGRA first.");
        }
      }
      networks.push(Object.assign({id: "untouched", label: "Untouched receive-only network"}, untouched));
    }
    return networks;
  }

  /** Evaluate a scenario. The result depends only on the input. */
  function evaluate(input) {
    const normalized = normalize(input);
    const s = normalized.scenario;
    const errors = normalized.errors;
    const n = s.classical.length;
    const m = s.pq.length;
    const mode = n === 0 ? "native" : (s.migrated ? "migrated" : "hybrid");
    const everySeat = s.classical.concat(s.pq);
    const hot = new Set(everySeat.filter((x) => x.state === "compromised" && x.domain !== "")
      .map((x) => domainKey(x.domain)));
    const isExposed = (x) => x.state === "compromised" ||
      (x.domain !== "" && hot.has(domainKey(x.domain)));
    const ids = (list, predicate) => list.filter(predicate).map((x) => x.id);
    const c = {
      s, n, m, mode,
      usableC: ids(s.classical, (x) => x.state === "usable"),
      lostC: ids(s.classical, (x) => x.state === "lost"),
      compromisedC: ids(s.classical, (x) => x.state === "compromised"),
      exposedC: ids(s.classical, isExposed),
      usableP: ids(s.pq, (x) => x.state === "usable"),
      lostP: ids(s.pq, (x) => x.state === "lost"),
      compromisedP: ids(s.pq, (x) => x.state === "compromised"),
      exposedP: ids(s.pq, isExposed)
    };
    c.uc = c.usableC.length;
    c.up = c.usableP.length;
    c.unexposedP = c.usableP.filter((id) => !c.exposedP.includes(id));
    c.pqQuorumExposed = m >= 2 && c.exposedP.length >= 2;
    c.pqQuorumIrremovable = c.pqQuorumExposed && c.unexposedP.length < 2;
    c.verdict = errors.length ? "INVALID" : verdictFor(mode, c.uc, c.up);
    c.policyActive = s.policy.type !== "none" && mode === "hybrid";
    c.locate = locateState(c);
    c.contested = isContested(c);

    let steps;
    if (c.verdict === "INVALID") steps = errors.slice();
    else if (c.verdict === "RECOVERABLE_CLASSICAL") steps = classicalSteps(c);
    else if (c.verdict === "RECOVERABLE_MIGRA") steps = migraSteps(c);
    else if (c.verdict === "RECOVERABLE_PQ") steps = pqSteps(c);
    else steps = lockoutSteps(c);
    if (c.pqQuorumIrremovable && c.verdict !== "INVALID") {
      steps.unshift(evacuationStep(c));
      if (c.verdict !== "LOCKOUT" && s.networks.untouched && c.locate.birthRecoverable) {
        steps.push(untouchedHoldStep());
      }
    }

    const threats = c.verdict === "INVALID"
      ? [{id: "NONE", severity: "none", title: "Not evaluated", text: "Fix the configuration errors first."}]
      : threatsFor(c);
    const info = VERDICTS[c.verdict];
    return {
      scenario: s,
      errors: errors.slice(),
      mode,
      counts: {
        n,
        m,
        usable_classical: c.uc,
        lost_classical: c.lostC.length,
        compromised_classical: c.compromisedC.length,
        exposed_classical: c.exposedC.length,
        usable_pq: c.up,
        lost_pq: c.lostP.length,
        compromised_pq: c.compromisedP.length,
        exposed_pq: c.exposedP.length
      },
      survival: {
        verdict: c.verdict,
        recoverable: c.verdict.startsWith("RECOVERABLE"),
        contested: c.contested,
        title: c.pqQuorumIrremovable && c.contested ? "Evacuate now" : info.title,
        tone: c.contested ? "bad" : info.tone,
        note: c.contested
          ? "Contested: the adversary also holds a quorum, so every network becomes a race. Act first on funded " +
            "networks."
          : "Compromised seats count as unavailable to the holder.",
        steps
      },
      threat: threats[0].id,
      threats,
      warnings: c.verdict === "INVALID" ? [] : warningsFor(c),
      blockers: c.verdict === "INVALID" ? [] : blockersFor(c),
      networks: networksFor(c)
    };
  }

  /** Return the deterministic JSON report of a scenario, ending with a newline. */
  function report(input) {
    const result = evaluate(input);
    return JSON.stringify({
      schema: SCHEMA,
      canonical: false,
      notice: NOTICE,
      source: SOURCE,
      input: result.scenario,
      result: {
        mode: result.mode,
        errors: result.errors,
        counts: result.counts,
        survival: result.survival,
        threat: result.threat,
        threats: result.threats,
        warnings: result.warnings,
        blockers: result.blockers,
        networks: result.networks
      }
    }, null, 2) + "\n";
  }

  // ------------------------------------------------------------------ scenario buttons

  /** Apply a one-click scenario and return the new scenario with a short description of the change. */
  function applyScenario(input, action) {
    const s = normalize(input).scenario;
    s.preset = "custom";
    const phone = s.classical.find((x) => x.device === "phone-se") || s.classical[0];
    const sameDomain = (x, target) => target.domain !== "" && domainKey(x.domain) === domainKey(target.domain);
    const changed = [];
    let message;
    switch (action) {
      case "phone-stolen": {
        if (!phone) {
          message = "No classical seat to steal.";
          break;
        }
        for (const x of s.classical.concat(s.pq)) {
          if (x === phone || sameDomain(x, phone)) {
            if (x === phone || x.state === "usable") x.state = "compromised";
            changed.push(x.id);
          }
        }
        message = "Exposed " + listIds(changed) + (phone.domain ? " (domain \"" + phone.domain + "\")." : ".");
        break;
      }
      case "phone-cloud-vanished": {
        if (!phone) {
          message = "No classical seat to lose.";
          break;
        }
        // Losing a device does not undo an earlier compromise: only usable seats become lost.
        const kept = [];
        for (const x of s.classical.concat(s.pq)) {
          if (x === phone || sameDomain(x, phone) || x.device === "synced-passkey") {
            if (x.state === "usable") {
              x.state = "lost";
              changed.push(x.id);
            } else if (x.state === "compromised") {
              kept.push(x.id);
            }
          }
        }
        message = (changed.length ? "Lost " + listIds(changed) + "." : "No usable seat left to lose.") +
          (kept.length ? " Seats already compromised stay compromised: " + listIds(kept) + "." : "");
        break;
      }
      case "hardware-lost": {
        const target = s.classical.find((x) => x.device === "hardware-wallet" && x.state === "usable");
        if (target) target.state = "lost";
        message = target ? "Lost " + target.id + "." : "No usable hardware wallet seat.";
        break;
      }
      case "pq-lost": {
        const target = s.pq.find((x) => x.state === "usable");
        if (target) target.state = "lost";
        message = target ? "Lost " + target.id + "." : "No usable reserve key.";
        break;
      }
      case "rpid-shutdown": {
        const tally = new Map();
        for (const x of s.classical) {
          if (x.kind === 2 && x.rpId) tally.set(x.rpId, (tally.get(x.rpId) || 0) + 1);
        }
        let chosen = "";
        for (const [rpId, total] of tally) {
          if (!chosen || total > tally.get(chosen)) chosen = rpId;
        }
        for (const x of s.classical) {
          if (chosen && x.kind === 2 && x.rpId === chosen) {
            x.state = "lost";
            changed.push(x.id);
          }
        }
        message = chosen
          ? "rpId \"" + chosen + "\" shut down: lost " + listIds(changed) + "."
          : "No WebAuthn seat records an rpId.";
        break;
      }
      case "agent-leaked": {
        if (s.policy.type === "none") {
          message = "Select a policy module first.";
        } else {
          s.policy.operating = "compromised";
          message = "Agent key compromised.";
        }
        break;
      }
      case "reset": {
        for (const x of s.classical.concat(s.pq)) x.state = "usable";
        s.policy.operating = "usable";
        if (s.policy.guardian !== "none") s.policy.guardian = "usable";
        message = "Every seat is usable again.";
        break;
      }
      default:
        message = "Unknown scenario.";
    }
    return {scenario: s, message};
  }

  // ------------------------------------------------------------------ page

  function initUi(doc) {
    const $ = (id) => doc.getElementById(id);
    let state = presetScenario("everyday-exit");

    function el(name, attributes, children) {
      const node = doc.createElement(name);
      for (const [key, value] of Object.entries(attributes || {})) {
        if (value === undefined || value === null || value === false) continue;
        if (key === "text") node.textContent = String(value);
        else if (key === "className") node.className = value;
        else node.setAttribute(key, value === true ? "" : String(value));
      }
      for (const child of children || []) node.append(child);
      return node;
    }

    function selectField(id, label, options, value, onChange) {
      const control = el("select", {id});
      for (const [optionValue, optionLabel] of options) {
        const option = el("option", {value: optionValue, text: optionLabel});
        option.selected = optionValue === value;
        control.append(option);
      }
      control.addEventListener("change", () => onChange(control.value));
      return el("label", {}, [label, control]);
    }

    function textField(id, label, value, placeholder, onInput) {
      const control = el("input", {
        id, type: "text", maxlength: TAG_MAX, placeholder, autocomplete: "off", autocapitalize: "off",
        spellcheck: "false"
      });
      control.value = value;
      control.addEventListener("input", () => onInput(control.value));
      return el("label", {}, [label, control]);
    }

    const stateOptions = [["usable", "Usable"], ["lost", "Lost or unavailable"], ["compromised", "Compromised"]];
    const DOT = " " + String.fromCharCode(0xb7) + " ";
    const kindText = (kind) => "kind " + kind + DOT + KIND_NAMES[kind];

    function renderSeats() {
      const classicalBox = $("classical-seats");
      classicalBox.replaceChildren();
      if (!state.classical.length) {
        classicalBox.append(el("p", {className: "hint", text: "Native n = 0 account: no classical seats. " +
          "MODE_PQ applies from creation."}));
      }
      state.classical.forEach((item, index) => {
        const prefix = "seat-" + item.id;
        const kindNote = el("p", {className: "hint", id: prefix + "-kind", text: kindText(item.kind)});
        const rpLabel = textField(prefix + "-rpid", "WebAuthn rpId", item.rpId, "wallet.example", (value) => {
          state.classical[index].rpId = value;
          update();
        });
        const rpInput = rpLabel.querySelector("input");
        rpInput.disabled = item.kind !== 2;
        const device = selectField(prefix + "-device", "Device class",
          Object.entries(DEVICES).map(([key, info]) => [key, info.label + " (kind " + info.kind + ")"]),
          item.device, (value) => {
            const kind = DEVICES[value].kind;
            state.classical[index].device = value;
            kindNote.textContent = kindText(kind);
            rpInput.disabled = kind !== 2;
            if (kind !== 2) {
              rpInput.value = "";
              state.classical[index].rpId = "";
            }
            update();
          });
        const domain = textField(prefix + "-domain", "Compromise domain", item.domain, "Phone + Cloud", (value) => {
          state.classical[index].domain = value;
          update();
        });
        const seatState = selectField(prefix + "-state", "State", stateOptions, item.state, (value) => {
          state.classical[index].state = value;
          update();
        });
        classicalBox.append(el("fieldset", {className: "seat"}, [
          el("legend", {text: "Seat " + item.id}), device, kindNote, domain, rpLabel, seatState
        ]));
      });

      const pqBox = $("pq-seats");
      pqBox.replaceChildren();
      if (!state.pq.length) {
        pqBox.append(el("p", {className: "hint", text: "No reserve keys (m = 0): no post-quantum authority."}));
      }
      state.pq.forEach((item, index) => {
        const prefix = "seat-" + item.id;
        const domain = textField(prefix + "-domain", "Compromise domain", item.domain, "PQ-Offline-1", (value) => {
          state.pq[index].domain = value;
          update();
        });
        const seatState = selectField(prefix + "-state", "State", stateOptions, item.state, (value) => {
          state.pq[index].state = value;
          update();
        });
        pqBox.append(el("fieldset", {className: "seat"}, [
          el("legend", {text: "Reserve " + item.id}),
          el("p", {className: "hint", text: "SLH-DSA-SHA2-128s"}),
          domain, seatState
        ]));
      });
    }

    function syncControls() {
      $("n").value = String(state.classical.length);
      $("m").value = String(state.pq.length);
      const native = state.classical.length === 0;
      for (const option of $("m").options) option.disabled = native && Number(option.value) < 2;
      $("migrated").checked = state.migrated;
      $("migrated").disabled = native;
      $("policy-type").value = state.policy.type;
      $("policy-operating").value = state.policy.operating;
      $("policy-guardian").value = state.policy.guardian;
      $("art-address").checked = state.artifacts.address;
      $("art-birth").checked = state.artifacts.birthSegment;
      $("art-history").checked = state.artifacts.history;
      $("art-archival").checked = state.artifacts.archivalRpc;
      $("net-lagging").checked = state.networks.lagging;
      $("net-untouched").checked = state.networks.untouched;
    }

    function finding(item, tone) {
      return el("li", {"data-tone": tone}, [
        el("span", {className: "badge", text: item.severity.toUpperCase()}),
        el("strong", {text: item.title}),
        el("span", {text: " " + item.text})
      ]);
    }

    const tones = {critical: "bad", bounded: "warn", contained: "warn", low: "warn", info: "info", none: "good",
      warn: "warn", red: "bad", amber: "warn"};

    function fillList(id, items, emptyText) {
      const list = $(id);
      list.replaceChildren();
      if (!items.length) {
        list.append(el("li", {className: "hint", text: emptyText}));
        return;
      }
      for (const item of items) list.append(finding(item, item.tone || tones[item.severity] || "info"));
    }

    function renderResults(result) {
      const survival = result.survival;
      const verdict = $("survival-verdict");
      verdict.textContent = survival.title + (survival.contested ? DOT + "contested" : "");
      verdict.dataset.tone = survival.tone;
      $("survival-note").textContent = survival.note;
      const counts = result.counts;
      $("survival-counts").textContent = "Mode " + result.mode + DOT + "classical usable " + counts.usable_classical +
        "/" + counts.n + DOT + "reserve usable " + counts.usable_pq + "/" + counts.m + DOT + "exposed " +
        counts.exposed_classical + " classical, " + counts.exposed_pq + " reserve";
      const steps = $("survival-steps");
      steps.replaceChildren();
      for (const step of survival.steps) steps.append(el("li", {text: step}));
      fillList("threat-list", result.threats, "No compromise modeled.");
      fillList("warning-list", result.warnings, "No warnings.");
      fillList("blocker-list", result.blockers, "No artifact or transport blocker.");
      const networks = $("network-list");
      networks.replaceChildren();
      for (const network of result.networks) {
        networks.append(el("div", {className: "network", "data-tone": network.tone}, [
          el("h3", {text: network.label}),
          el("p", {className: "status-line", text: network.status}),
          el("p", {className: "hint", text: network.detail})
        ]));
      }
      $("live-summary").textContent = survival.title + (survival.contested ? " (contested)" : "") + ". Threat: " +
        result.threats[0].title + ". " + plural(result.warnings.filter((w) => w.severity === "warn").length,
        "warning") + ", " + plural(result.blockers.length, "blocker") + ".";
    }

    function update() {
      state = normalize(state).scenario;
      renderResults(evaluate(state));
      $("report").value = report(state);
      $("export-result").textContent = "";
    }

    function rebuild() {
      state = normalize(state).scenario;
      syncControls();
      renderSeats();
      update();
    }

    const presetSelect = $("preset");
    for (const id of PRESET_IDS) presetSelect.append(el("option", {value: id, text: PRESETS[id].label}));
    $("load-preset").addEventListener("click", () => {
      state = presetScenario(presetSelect.value);
      rebuild();
      $("scenario-result").textContent = "Loaded preset: " + PRESETS[state.preset].label + ".";
    });
    $("n").addEventListener("change", () => {
      const n = Number($("n").value);
      if (n === 0) {
        state.classical = [];
        state.migrated = false;
        while (state.pq.length < 2) state.pq.push(defaultReserve(state.pq.length));
      } else {
        const next = [];
        for (let index = 0; index < n; index++) next.push(state.classical[index] || defaultSeat(index));
        state.classical = next;
      }
      state.preset = "custom";
      rebuild();
    });
    $("m").addEventListener("change", () => {
      const m = Number($("m").value);
      const next = [];
      for (let index = 0; index < m; index++) next.push(state.pq[index] || defaultReserve(index));
      state.pq = next;
      state.preset = "custom";
      rebuild();
    });
    $("migrated").addEventListener("change", () => {
      state.migrated = $("migrated").checked;
      update();
    });
    const bind = (id, apply) => $(id).addEventListener("change", () => {
      apply($(id));
      update();
    });
    bind("policy-type", (control) => { state.policy.type = control.value; });
    bind("policy-operating", (control) => { state.policy.operating = control.value; });
    bind("policy-guardian", (control) => { state.policy.guardian = control.value; });
    bind("art-address", (control) => { state.artifacts.address = control.checked; });
    bind("art-birth", (control) => { state.artifacts.birthSegment = control.checked; });
    bind("art-history", (control) => { state.artifacts.history = control.checked; });
    bind("art-archival", (control) => { state.artifacts.archivalRpc = control.checked; });
    bind("net-lagging", (control) => { state.networks.lagging = control.checked; });
    bind("net-untouched", (control) => { state.networks.untouched = control.checked; });

    for (const button of doc.querySelectorAll("button[data-scenario]")) {
      button.addEventListener("click", () => {
        const outcome = applyScenario(state, button.dataset.scenario);
        state = outcome.scenario;
        rebuild();
        $("scenario-result").textContent = outcome.message;
      });
    }

    $("copy").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("report").value);
        $("export-result").textContent = "Copied JSON.";
      } catch {
        $("report").select();
        $("export-result").textContent = "The browser blocked clipboard access. Copy the selected JSON manually.";
      }
    });
    $("download").addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([$("report").value], {type: "application/json"}));
      const link = doc.createElement("a");
      link.href = url;
      link.download = "glaux-survival-simulator.json";
      doc.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      $("export-result").textContent = "JSON download started.";
    });

    $("loading").hidden = true;
    $("survival-simulator").hidden = false;
    rebuild();
  }

  const MAX_CUSTODY_DOMAINS = 16;

  function isPlainObject(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value) || ArrayBuffer.isView(value)) {
      return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === null ||
      (Object.getPrototypeOf(proto) === null && Object.prototype.toString.call(value) === "[object Object]");
  }

  function ownPlainEntries(value, name) {
    if (!isPlainObject(value)) throw new TypeError(name + " must be a plain object.");
    const keys = Reflect.ownKeys(value);
    const entries = [];
    for (const key of keys) {
      if (typeof key === "symbol") throw new TypeError(name + " must not have symbol keys.");
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || !Object.prototype.hasOwnProperty.call(desc, "value")) {
        throw new TypeError(name + "." + key + " must be a data property.");
      }
      entries.push([key, desc.value]);
    }
    return entries;
  }

  function readAllowedObject(value, allowed, name) {
    const entries = ownPlainEntries(value, name);
    const out = Object.create(null);
    for (const [key, fieldValue] of entries) {
      if (!allowed.includes(key)) throw new Error("Unknown field " + JSON.stringify(key) + " in " + name + ".");
      out[key] = fieldValue;
    }
    return out;
  }

  function readDenseArray(value, name) {
    if (!Array.isArray(value)) throw new TypeError(name + " must be a plain array.");
    const proto = Object.getPrototypeOf(value);
    const grandProto = proto ? Object.getPrototypeOf(proto) : null;
    if (!proto || !grandProto || Object.getPrototypeOf(grandProto) !== null) {
      throw new TypeError(name + " must be a plain array.");
    }
    const keys = Reflect.ownKeys(value);
    if (keys.length !== value.length + 1) {
      throw new TypeError(name + " must be a dense array with no extra properties.");
    }
    const out = [];
    for (let index = 0; index < value.length; index++) {
      const desc = Object.getOwnPropertyDescriptor(value, index);
      if (!desc || !Object.prototype.hasOwnProperty.call(desc, "value")) {
        throw new TypeError(name + "[" + index + "] must be a data property.");
      }
      out.push(desc.value);
    }
    return out;
  }

  function checkStrictId(id, kind) {
    if (typeof id !== "string" || id.length === 0) {
      throw new Error("Invalid " + kind + " id: must be non-empty printable ASCII.");
    }
    for (let i = 0; i < id.length; i++) {
      const code = id.charCodeAt(i);
      if (code < 0x21 || code > 0x7e || code === 0x2c || code === 0x3d) {
        throw new Error("Invalid " + kind + " id " + JSON.stringify(id) + ".");
      }
    }
    return id;
  }

  function readStrictIdList(value, what, kind) {
    const items = readDenseArray(value, what);
    const ids = [];
    const seen = new Set();
    for (const item of items) {
      if (typeof item !== "string") throw new TypeError(what + " must hold strings.");
      const id = checkStrictId(item, kind);
      if (seen.has(id)) throw new Error(what + " lists " + id + " twice.");
      seen.add(id);
      ids.push(id);
    }
    return ids;
  }

  function popcount32(value) {
    let x = value >>> 0;
    x -= (x >>> 1) & 0x55555555;
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
  }

  function maskDomains(domains, mask) {
    const out = [];
    for (let i = 0; i < domains.length; i++) {
      if ((mask & (1 << i)) !== 0) out.push(domains[i]);
    }
    return Object.freeze(out);
  }

  function physicalKeyUsable(key, predicate) {
    for (const copy of key.copies) {
      if (predicate(copy)) return true;
    }
    if (key.shares !== null) {
      let availableParts = 0;
      for (const partCopies of key.shares.parts) {
        for (const copy of partCopies) {
          if (predicate(copy)) {
            availableParts += 1;
            break;
          }
        }
      }
      return availableParts >= key.shares.threshold;
    }
    return false;
  }

  function parsePhysicalCopies(value, domainIndex, what) {
    const list = readDenseArray(value, what);
    if (list.length === 0) throw new Error(what + ": copies must not be empty.");
    return list.map((item, index) => {
      const fields = readAllowedObject(item, ["lost_with", "exposed_with"], what + "[" + index + "]");
      if (fields.lost_with === undefined) throw new Error(what + "[" + index + "]: missing field lost_with.");
      if (fields.exposed_with === undefined) throw new Error(what + "[" + index + "]: missing field exposed_with.");
      const lost = readStrictIdList(fields.lost_with, what + "[" + index + "].lost_with", "domain");
      if (lost.length === 0) throw new Error(what + "[" + index + "]: lost_with must name at least one domain.");
      const exposed = readStrictIdList(fields.exposed_with, what + "[" + index + "].exposed_with", "domain");
      let lostWith = 0;
      let exposedWith = 0;
      for (const id of lost) {
        const bit = domainIndex.get(id);
        if (bit === undefined) throw new Error("Unknown domain " + JSON.stringify(id) + ".");
        lostWith |= 1 << bit;
      }
      for (const id of exposed) {
        const bit = domainIndex.get(id);
        if (bit === undefined) throw new Error("Unknown domain " + JSON.stringify(id) + ".");
        exposedWith |= 1 << bit;
      }
      return {lostWith, exposedWith};
    });
  }

  function parsePhysicalThreshold(value, count, what) {
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > count) {
      throw new RangeError(what + " threshold " + String(value) + " must be between 1 and " + count + ".");
    }
    return value;
  }

  function parsePhysicalGeometry(input) {
    const fields = readAllowedObject(
      input,
      ["threshold", "keys", "devices", "locations", "cloud_accounts"],
      "layout"
    );
    const domains = [];
    const domainIndex = new Map();
    for (const kind of ["devices", "locations", "cloud_accounts"]) {
      if (fields[kind] !== undefined) {
        for (const id of readStrictIdList(fields[kind], kind, "domain")) {
          if (domainIndex.has(id)) throw new Error("Domain " + JSON.stringify(id) + " is declared twice.");
          domainIndex.set(id, domains.length);
          domains.push(id);
        }
      }
    }
    if (domains.length < 1 || domains.length > MAX_CUSTODY_DOMAINS) {
      throw new RangeError("Expected 1 to " + MAX_CUSTODY_DOMAINS + " domains, found " + domains.length + ".");
    }
    if (fields.keys === undefined) throw new Error("Missing field keys.");
    if (fields.threshold === undefined) throw new Error("Missing field threshold.");
    const keyEntries = ownPlainEntries(fields.keys, "keys");
    const threshold = parsePhysicalThreshold(fields.threshold, keyEntries.length, "layout");
    const keys = keyEntries.map(([rawId, keyVal]) => {
      const id = checkStrictId(rawId, "key");
      const keyFields = readAllowedObject(keyVal, ["copies", "shares"], "key " + id);
      const copies = keyFields.copies !== undefined
        ? parsePhysicalCopies(keyFields.copies, domainIndex, "key " + id + ".copies")
        : [];
      let shares = null;
      if (keyFields.shares !== undefined) {
        const shareFields = readAllowedObject(keyFields.shares, ["threshold", "parts"], "key " + id + ".shares");
        if (shareFields.parts === undefined) throw new Error("key " + id + ": missing field parts.");
        if (shareFields.threshold === undefined) throw new Error("key " + id + ": missing field threshold.");
        const partEntries = ownPlainEntries(shareFields.parts, "key " + id + ".shares.parts");
        const shareThreshold = parsePhysicalThreshold(shareFields.threshold, partEntries.length, "shares");
        const parts = partEntries.map(([rawPartId, partVal]) => {
          const partId = checkStrictId(rawPartId, "share");
          return parsePhysicalCopies(partVal, domainIndex, "key " + id + " share " + partId);
        });
        shares = {threshold: shareThreshold, parts};
      }
      if (copies.length === 0 && shares === null) {
        throw new Error("key " + id + ": expected at least one full copy or a set of shares.");
      }
      return {id, copies, shares};
    });
    return {threshold, domains, domainIndex, keys};
  }

  function simulatePhysicalGeometry(parsed, compromisedMask) {
    const quarantined = parsed.keys.map((key) =>
      physicalKeyUsable(key, (copy) => (copy.exposedWith & compromisedMask) !== 0));
    const quarantinedKeys = parsed.keys.filter((_, i) => quarantined[i]).map((k) => k.id);
    // A key marked lost cannot sign for the holder, but its copies still count as exposed. Only scenarios mark keys lost.
    const unavailable = parsed.keys.map((key, i) => quarantined[i] || key.lost === true);
    const unavailableKeys = parsed.keys.filter((_, i) => unavailable[i]).map((k) => k.id);

    const reachesExposure = (mask) => {
      let count = 0;
      for (const key of parsed.keys) {
        if (physicalKeyUsable(key, (copy) => (copy.exposedWith & mask) !== 0)) count += 1;
      }
      return count >= parsed.threshold;
    };

    const compromisedReachesQuorum = reachesExposure(compromisedMask);
    let furtherPointsOfCompromise = null;
    if (!compromisedReachesQuorum) {
      let furtherMask = 0;
      for (let i = 0; i < parsed.domains.length; i++) {
        if (reachesExposure(compromisedMask | (1 << i))) furtherMask |= 1 << i;
      }
      furtherPointsOfCompromise = maskDomains(parsed.domains, furtherMask);
    }

    const lossMatch = [0, 0, 0, 0];
    const lossTotal = [0, 0, 0, 0];
    const expMatch = [0, 0, 0];
    const expTotal = [0, 0, 0];
    let allLossMatch = 0;
    let allLossTotal = 0;
    let allExpMatch = 0;
    let allExpTotal = 0;
    const lossScenarios1 = [];
    const lossScenarios2 = [];
    const expScenarios1 = [];
    const expScenarios2 = [];

    const totalSubsets = 1 << parsed.domains.length;
    for (let mask = 0; mask < totalSubsets; mask++) {
      const size = popcount32(mask);
      if (size === 1 || size === 2) {
        const survivingKeys = [];
        const exposedKeys = [];
        for (let i = 0; i < parsed.keys.length; i++) {
          const key = parsed.keys[i];
          if (!unavailable[i] && physicalKeyUsable(key, (copy) => (copy.lostWith & mask) === 0)) {
            survivingKeys.push(key.id);
          }
          if (physicalKeyUsable(key, (copy) => (copy.exposedWith & mask) !== 0)) {
            exposedKeys.push(key.id);
          }
        }
        const recovered = survivingKeys.length >= parsed.threshold;
        const reached = exposedKeys.length >= parsed.threshold;
        const domains = maskDomains(parsed.domains, mask);
        const lossCase = Object.freeze({
          domains,
          survivingKeys: Object.freeze(survivingKeys),
          keyCount: survivingKeys.length,
          quorum: recovered
        });
        const expCase = Object.freeze({
          domains,
          exposedKeys: Object.freeze(exposedKeys),
          keyCount: exposedKeys.length,
          quorum: reached
        });
        if (size === 1) {
          lossScenarios1.push(lossCase);
          expScenarios1.push(expCase);
        } else {
          lossScenarios2.push(lossCase);
          expScenarios2.push(expCase);
        }
        allLossTotal += 1;
        allExpTotal += 1;
        if (recovered) allLossMatch += 1;
        if (reached) allExpMatch += 1;
        lossTotal[size] += 1;
        if (recovered) lossMatch[size] += 1;
        expTotal[size] += 1;
        if (reached) expMatch[size] += 1;
      } else {
        let survivingCount = 0;
        let exposedCount = 0;
        for (let i = 0; i < parsed.keys.length; i++) {
          const key = parsed.keys[i];
          if (!unavailable[i] && physicalKeyUsable(key, (copy) => (copy.lostWith & mask) === 0)) survivingCount += 1;
          if (physicalKeyUsable(key, (copy) => (copy.exposedWith & mask) !== 0)) exposedCount += 1;
        }
        const recovered = survivingCount >= parsed.threshold;
        const reached = exposedCount >= parsed.threshold;
        allLossTotal += 1;
        allExpTotal += 1;
        if (recovered) allLossMatch += 1;
        if (reached) allExpMatch += 1;
        if (size < 4) {
          lossTotal[size] += 1;
          if (recovered) lossMatch[size] += 1;
        }
        if (size < 3) {
          expTotal[size] += 1;
          if (reached) expMatch[size] += 1;
        }
      }
    }

    const recoverable = lossMatch[0] !== 0;
    const singlePointsOfFailure = recoverable
      ? Object.freeze(lossScenarios1.filter((s) => !s.quorum).flatMap((s) => s.domains))
      : null;
    const singlePointsOfCompromise = Object.freeze(
      expScenarios1.filter((s) => s.quorum).flatMap((s) => s.domains)
    );
    const compromisedDomains = maskDomains(parsed.domains, compromisedMask);
    const findings = [];
    if (compromisedReachesQuorum) {
      findings.push(Object.freeze({
        code: "COMPROMISED_QUORUM",
        severity: "critical",
        message: "Declared compromise (" + listIds(compromisedDomains) + ") reaches quorum (" +
          listIds(quarantinedKeys) + ").",
        domains: compromisedDomains,
        keys: Object.freeze(quarantinedKeys.slice())
      }));
    }
    if (!recoverable) {
      findings.push(Object.freeze({
        code: "UNRECOVERABLE",
        severity: "critical",
        message: "Quorum is unreachable even without additional domain losses.",
        keys: Object.freeze(unavailableKeys)
      }));
    }
    if (singlePointsOfFailure !== null && singlePointsOfFailure.length > 0) {
      findings.push(Object.freeze({
        code: "SINGLE_POINT_OF_FAILURE",
        severity: "critical",
        message: "Single domain loss breaks recovery: " + listIds(singlePointsOfFailure) + ".",
        domains: singlePointsOfFailure
      }));
    }
    if (singlePointsOfCompromise.length > 0) {
      findings.push(Object.freeze({
        code: "SINGLE_POINT_OF_COMPROMISE",
        severity: "critical",
        message: "Single domain compromise reaches quorum: " + listIds(singlePointsOfCompromise) + ".",
        domains: singlePointsOfCompromise
      }));
    }
    const hasFurtherRisk =
      compromisedMask !== 0 && furtherPointsOfCompromise !== null && furtherPointsOfCompromise.length > 0;
    if (hasFurtherRisk) {
      findings.push(Object.freeze({
        code: "FURTHER_SINGLE_POINT_OF_COMPROMISE",
        severity: "warning",
        message: "One additional compromised domain reaches quorum: " + listIds(furtherPointsOfCompromise) + ".",
        domains: furtherPointsOfCompromise
      }));
    }

    const safe =
      recoverable &&
      !compromisedReachesQuorum &&
      singlePointsOfFailure !== null &&
      singlePointsOfFailure.length === 0 &&
      singlePointsOfCompromise.length === 0 &&
      !hasFurtherRisk;

    const pct = (m, t) => (t === 0 ? null : (100 * m) / t);
    return Object.freeze({
      mode: "physical",
      safe,
      threshold: parsed.threshold,
      keys: Object.freeze(parsed.keys.map((k) => k.id)),
      domains: Object.freeze(parsed.domains.slice()),
      compromisedDomains,
      quarantinedKeys: Object.freeze(quarantinedKeys),
      recoverable,
      compromisedReachesQuorum,
      furtherPointsOfCompromise,
      singlePointsOfFailure,
      singlePointsOfCompromise,
      lossSurvival: Object.freeze([0, 1, 2, 3].map((size) => Object.freeze({
        domains: size,
        recoverable: lossMatch[size],
        total: lossTotal[size],
        percent: pct(lossMatch[size], lossTotal[size])
      }))),
      compromiseQuorum: Object.freeze([1, 2].map((size) => Object.freeze({
        domains: size,
        reachesQuorum: expMatch[size],
        total: expTotal[size],
        percent: pct(expMatch[size], expTotal[size])
      }))),
      allLoss: Object.freeze({matching: allLossMatch, total: allLossTotal, percent: pct(allLossMatch, allLossTotal)}),
      allCompromise: Object.freeze({matching: allExpMatch, total: allExpTotal, percent: pct(allExpMatch, allExpTotal)}),
      lossScenarios: Object.freeze(lossScenarios1.concat(lossScenarios2)),
      compromiseScenarios: Object.freeze(expScenarios1.concat(expScenarios2)),
      findings: Object.freeze(findings)
    });
  }

  const seatDomainKey = (seatItem) =>
    (seatItem.domain ? "dom:" + domainKey(seatItem.domain) : "seat:" + seatItem.id);

  function readOptional(value, type, name) {
    if (value !== undefined && typeof value !== type) throw new TypeError(name + " must be a " + type + ".");
    return value;
  }

  function readAuditSeats(value, isClassical, name) {
    const allowed = isClassical ? ["id", "device", "kind", "domain", "rpId", "state"] : ["id", "domain", "state"];
    return readDenseArray(value, name).map((item, index) => {
      const label = name + "[" + index + "]";
      const fields = readAllowedObject(item, allowed, label);
      if (!SEAT_STATES.includes(fields.state)) {
        throw new Error(label + ".state must be one of " + SEAT_STATES.join(", ") + ".");
      }
      readOptional(fields.domain, "string", label + ".domain");
      if (isClassical) {
        if (!has(DEVICES, fields.device)) throw new Error(label + ".device is not a known device class.");
        readOptional(fields.rpId, "string", label + ".rpId");
      }
      return fields;
    });
  }

  /**
   * Read a scenario strictly before `normalize`. That function replaces unknown values with defaults such as
   * "usable", which keeps the page total but would let an audit call a malformed scenario safe.
   */
  function readAuditScenario(config) {
    const fields = readAllowedObject(
      config,
      ["preset", "migrated", "classical", "pq", "policy", "artifacts", "networks"],
      "scenario"
    );
    if (fields.classical === undefined) throw new Error("Missing field classical.");
    if (fields.pq === undefined) throw new Error("Missing field pq.");
    fields.classical = readAuditSeats(fields.classical, true, "classical");
    fields.pq = readAuditSeats(fields.pq, false, "pq");
    readOptional(fields.migrated, "boolean", "migrated");
    if (fields.networks !== undefined) {
      fields.networks = readAllowedObject(fields.networks, ["lagging", "untouched"], "networks");
      readOptional(fields.networks.lagging, "boolean", "networks.lagging");
      readOptional(fields.networks.untouched, "boolean", "networks.untouched");
    }
    return fields;
  }

  /** Domains compromised in either group, plus the declared ones. An unknown declared domain is an error. */
  function compromisedScenarioDomains(s, extraCompromised) {
    const known = new Set();
    const hot = new Set();
    for (const seatItem of s.classical.concat(s.pq)) {
      const key = seatDomainKey(seatItem);
      known.add(key);
      if (seatItem.kind === 2 && seatItem.rpId) known.add("rpid:" + seatItem.rpId);
      if (seatItem.state === "compromised") hot.add(key);
    }
    for (const domain of extraCompromised) {
      const labelKey = "dom:" + domainKey(tag(domain));
      const key = known.has(labelKey) ? labelKey : domain;
      if (!known.has(key)) throw new Error("Unknown compromised domain " + JSON.stringify(domain) + ".");
      hot.add(key);
    }
    return hot;
  }

  function auditScenarioGroup(seats, isClassical, hot) {
    if (seats.length < 2) return null;
    const domains = [];
    const keyToIndex = new Map();
    const registerDomain = (rawKey, label) => {
      const existing = keyToIndex.get(rawKey);
      if (existing !== undefined) return existing;
      const idx = domains.length;
      if (idx >= MAX_CUSTODY_DOMAINS) {
        throw new RangeError("Scenario exceeds " + MAX_CUSTODY_DOMAINS + " custody domains.");
      }
      keyToIndex.set(rawKey, idx);
      domains.push(label);
      return idx;
    };

    const keys = seats.map((seatItem) => {
      const label = seatItem.domain || ("seat:" + seatItem.id);
      const domBit = 1 << registerDomain(seatDomainKey(seatItem), label);
      let lostWith = domBit;
      const exposedWith = domBit;
      if (isClassical && seatItem.kind === 2 && seatItem.rpId) {
        const rpLabel = "rpid:" + seatItem.rpId;
        lostWith |= 1 << registerDomain(rpLabel, rpLabel);
      }
      return {id: seatItem.id, copies: [{lostWith, exposedWith}], shares: null, lost: seatItem.state === "lost"};
    });
    let compromisedMask = 0;
    for (const [key, idx] of keyToIndex) {
      if (hot.has(key)) compromisedMask |= 1 << idx;
    }
    return simulatePhysicalGeometry({threshold: 2, domains, domainIndex: keyToIndex, keys}, compromisedMask);
  }

  /**
   * Pure deterministic custody-domain geometry audit. Accepts either a direct physical custody layout
   * ({threshold, devices?, locations?, cloud_accounts?, keys}) over 1 to 16 domains, or a survival
   * simulator scenario ({classical, pq, ...}).
   *
   * Malformed input and an unknown compromised domain throw. A well-formed scenario with an invalid number of seats
   * returns `safe: false` with an INVALID_SCENARIO finding. In a scenario:
   * - a lost seat no longer supports recovery, but stays exposed through its domain;
   * - a compromised seat exposes its domain in both groups;
   * - a seat without a domain label counts as its own independent domain, as in `evaluate`;
   * - an rpId affects availability only;
   * - a group with fewer than two seats has no quorum to audit and is reported as null;
   * - after MIGRA, classical exposure still counts while a lagging or untouched network is declared.
   */
  function auditCustodyGeometry(config, options) {
    if (!isPlainObject(config)) throw new TypeError("config must be a plain object.");
    let extraCompromised = [];
    if (options !== undefined) {
      const optFields = readAllowedObject(options, ["compromisedDomains"], "options");
      if (optFields.compromisedDomains !== undefined) {
        const list = readDenseArray(optFields.compromisedDomains, "options.compromisedDomains");
        for (const item of list) {
          if (typeof item !== "string" || item.length === 0) {
            throw new TypeError("options.compromisedDomains must hold non-empty strings.");
          }
        }
        extraCompromised = list;
      }
    }

    if (has(config, "keys") || has(config, "threshold")) {
      const parsed = parsePhysicalGeometry(config);
      let compromisedMask = 0;
      for (const domain of extraCompromised) {
        const bit = parsed.domainIndex.get(domain);
        if (bit === undefined) throw new Error("Unknown compromised domain " + JSON.stringify(domain) + ".");
        compromisedMask |= 1 << bit;
      }
      return simulatePhysicalGeometry(parsed, compromisedMask);
    }

    if (!has(config, "classical") && !has(config, "pq")) {
      throw new Error("config must be a physical custody layout or a survival simulator scenario.");
    }

    const normalized = normalize(readAuditScenario(config));
    if (normalized.errors.length > 0) {
      return Object.freeze({
        mode: "scenario",
        safe: false,
        errors: Object.freeze(normalized.errors.slice()),
        classical: null,
        pq: null,
        findings: Object.freeze([Object.freeze({
          code: "INVALID_SCENARIO",
          severity: "critical",
          message: normalized.errors.join(" ")
        })])
      });
    }

    const s = normalized.scenario;
    const hot = compromisedScenarioDomains(s, extraCompromised);
    const classical = auditScenarioGroup(s.classical, true, hot);
    const pq = auditScenarioGroup(s.pq, false, hot);
    const findings = [];
    const activeClassical = s.classical.length > 0 && !s.migrated;
    // Classical keys still authorize spending on copies where MIGRA has not landed. Their loss no longer matters there.
    const staleClassical = s.migrated && (s.networks.lagging || s.networks.untouched);
    const availabilityCodes = ["UNRECOVERABLE", "SINGLE_POINT_OF_FAILURE"];
    const classicalFindings = classical === null || !(activeClassical || staleClassical) ? []
      : classical.findings.filter((item) => activeClassical || !availabilityCodes.includes(item.code));

    for (const item of classicalFindings) {
      findings.push(Object.freeze(Object.assign({group: "classical"}, item)));
    }
    if (pq !== null) {
      for (const item of pq.findings) {
        findings.push(Object.freeze(Object.assign({group: "pq"}, item)));
      }
    }
    if (activeClassical && pq !== null) {
      const classicalDomains = new Map();
      for (const seatItem of s.classical) {
        if (seatItem.domain) classicalDomains.set(domainKey(seatItem.domain), seatItem.domain);
      }
      const overlap = [];
      for (const seatItem of s.pq) {
        if (seatItem.domain && classicalDomains.has(domainKey(seatItem.domain))) {
          const label = classicalDomains.get(domainKey(seatItem.domain));
          if (!overlap.includes(label)) overlap.push(label);
        }
      }
      if (overlap.length > 0) {
        findings.push(Object.freeze({
          group: "cross",
          code: "CROSS_GROUP_SHARED_DOMAIN",
          severity: "warning",
          message: "Domain spans classical and reserve groups: " + listIds(overlap) + ".",
          domains: Object.freeze(overlap)
        }));
      }
    }

    const classicalSafe = activeClassical ? classical !== null && classical.safe : classicalFindings.length === 0;
    const pqSafe = pq === null || pq.safe;
    const crossSafe = !findings.some((f) => f.code === "CROSS_GROUP_SHARED_DOMAIN");
    return Object.freeze({
      mode: "scenario",
      safe: classicalSafe && pqSafe && crossSafe,
      errors: Object.freeze([]),
      classical,
      pq,
      findings: Object.freeze(findings)
    });
  }

  const api = Object.freeze({
    SCHEMA,
    SOURCE,
    DEVICES,
    KIND_NAMES,
    PRESETS,
    PRESET_IDS,
    SCENARIOS,
    SEAT_STATES,
    MAX_CUSTODY_DOMAINS,
    normalize,
    presetScenario,
    verdictFor,
    evaluate,
    report,
    applyScenario,
    auditCustodyGeometry
  });

  root.GlauxSurvival = api;
  if (typeof module === "object" && module !== null && module.exports) module.exports = api;
  if (typeof document !== "undefined" && document.getElementById("survival-simulator")) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => initUi(document));
    else initUi(document);
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
