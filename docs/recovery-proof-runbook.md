# Public recovery proof runbook

**Live proof artifacts for [Issue #46](https://github.com/glaux-eth/glaux/issues/46) are published in [docs/proofs/issue-46/](proofs/issue-46/README.md)** (`signer_class: software`, `canonical: false`, verified offline and via independent archive RPCs on Ethereum Sepolia `11155111` and Arbitrum Sepolia `421614`). The [Ethereum Sepolia](../deploy/chains/11155111.json) and [Arbitrum Sepolia](../deploy/chains/421614.json) records cover the shared contracts; the [candidate](../deploy/glaux-k1-testnet-candidate.json) has `canonical: false`. Use testnet ETH only.

One personal **2-of-4** Glaux account uses A+B daily and keeps C+D for exit. After simulated loss of A+B, C+D replace A with E and B with F on Ethereum Sepolia (11155111). A single transaction then creates the untouched Arbitrum Sepolia (421614) copy at the identical CREATE2 address, applies both signed changes and spends with E+F. All pairs have equal authority. See the [recovery walkthrough](recovery-walkthrough.md).

## Verify a published bundle

Use Python 3.11+ from the repository root. Both standalone verifiers need only the standard library. Obtain the source revision and release manifest independently. Save the published bundle as `proof.json` and the initial public recovery descriptor as `birth.json`. Compare both file digests with the published SHA-256 values before checking the contents.

```bash
MANIFEST=deploy/glaux-k1-testnet-candidate.json
python3 -I -S -c 'import hashlib, sys
for path in sys.argv[1:]:
    with open(path, "rb") as f:
        print(hashlib.file_digest(f, "sha256").hexdigest(), path)' proof.json birth.json
python3 -I -S scripts/tools/verify_recovery_proof.py --bundle proof.json \
  --manifest "$MANIFEST" --offline
python3 -I -S scripts/tools/verify_address.py --proofs all --json \
  --manifest "$MANIFEST" --allow-non-canonical birth.json
```

- **[Recovery](../scripts/tools/verify_recovery_proof.py)** exits 0 for `ok: true`. Require `mode: offline`, `deployment_pinned: true`, `canonical: false`, the reported `signer_class`, one `account` and `chain_pair: [11155111,421614]` in that order. The script accepts other declared pairs. The trusted release manifest pins all six bundle addresses and runtime hashes. The verifier checks CREATE2, distinct key material, classical signatures, calls, exact history replay, commitments, reserve root, counters, ordered account logs, evidence hashes and recorded rejection probes. Exit 1 reports the first failed `check` on stderr. Exit 2 means invalid arguments, mode or URL.
- **[Address](../scripts/tools/verify_address.py)** checks birth only. Require `scope: birth`, `proofs: all`, `n: 4`, `m: 0` and `proofs_checked: 4` for the software procedure below. Match `address` to both accounts, `init_hash` to both manifest chains, and `commitment` and `pqRoot` to `origin.birth.after`. Compare the ordered `curveKeys` and `slotHashes`. The descriptor's `birth.segment_bytes` must equal the bytes after the 32-byte commitment and two-byte big-endian length in `origin.birth.input`.
- **Address verdicts** include `VERIFIED` and `PARTIAL_VERIFIED` on exit 0. Expect `PARTIAL_VERIFIED` with the candidate alone. Read `unverified` and `limitations`. Exit 1 means `FAILED` (verification finding). Exit 2 means `ERROR` (input or file error) or CLI usage error.

For `VERIFIED`, supply independent pins. Use separately recorded public P-256 coordinates (64 bytes, x then y) for A and C and secp256k1 addresses (20 bytes) for B and D. Set `INIT_HASH` to the reviewed clone init hash. Never derive expectations from the file being checked.

```bash
python3 -I -S scripts/tools/verify_address.py --proofs all --json \
  --manifest "$MANIFEST" --allow-non-canonical --init-hash "$INIT_HASH" \
  --expect-curve-key "1:$PUBLIC_A" --expect-curve-key "3:$PUBLIC_B" \
  --expect-curve-key "1:$PUBLIC_C" --expect-curve-key "3:$PUBLIC_D" birth.json > address.json
cat address.json
```

**Confirm inclusion and state** with independent HTTPS archive endpoints. Offline checks cannot establish funding, inclusion or actual rejection.

```bash
python3 -I -S scripts/tools/verify_recovery_proof.py --bundle proof.json \
  --manifest "$MANIFEST" --rpc-origin "$ETH_SEPOLIA_RPC_URL" --rpc-lagging "$ARB_SEPOLIA_RPC_URL"
```

Require exit 0, `mode: rpc` and `deployment_pinned: true`. This read-only mode reruns offline checks, then checks chain IDs, parent-block code and balances, transaction inputs, targets, block identities, recorded receipt fields and logs, six runtime hashes, exact 52-byte clone, packed `state()` and `pqRoot()` at each receipt block. It repeats both negative calls. Missing history or revert data fails verification. There is no offline fallback.

## Operator procedure

Use Bash, Python 3.12 with [pinned dependencies](../scripts/requirements.lock), jq and Foundry Cast 1.7.1. Work from a clean checkout in a private environment. Keep shell tracing off and all generated files out of version control. Export the two RPC variables above. Set `PAYER` to a separate Foundry keystore account funded on both testnets. Stop on any error or unexpected result. Keep the same manifest and source revision throughout.

### 1. Check both deployments

```bash
set -euo pipefail
umask 077
MANIFEST=deploy/glaux-k1-testnet-candidate.json
for id in 11155111 421614; do
  python3 -m scripts.testnet.deploy_dag --manifest "$MANIFEST" \
    --chain-id "$id" --validate-record "deploy/chains/$id.json"
done
python3 -m scripts.testnet.qualify_network --custom-rpc "$ETH_SEPOLIA_RPC_URL" \
  --chain-id 11155111 --core-only --manifest "$MANIFEST" --json-out eth-check.json
python3 -m scripts.testnet.qualify_network --custom-rpc "$ARB_SEPOLIA_RPC_URL" \
  --chain-id 421614 --fee-oracle arb --core-only --manifest "$MANIFEST" --json-out arb-check.json
```

Require exit 0, `qualified: true`, all six nodes `deployed` and a passing `account_init_hash` on both chains. Resolve any discrepancy using [Add a chain](add-a-chain.md) before funding. The core is already recorded on both networks. Only the personal clone should be absent.

### 2. Create and verify the birth

This software simulation uses six distinct disposable signers and no reserve. Export 32-byte hex scalars through private environment variables only. Use `KEY_A`, `KEY_C`, `KEY_E` for raw P-256 (kind 1) and `KEY_B`, `KEY_D`, `KEY_F` for raw secp256k1 (kind 3). Load only A through D for the zero-salt birth. Keep C+D recoverable outside the daily device and sync account.

```bash
python3 - "$MANIFEST" <<'PY'
import json, os, sys
from pathlib import Path
from scripts.recovery import codec, descriptor as d, signers

dep = d.deployment_from_manifest(json.loads(Path(sys.argv[1]).read_text()))
keys = [signers.signer_from_secret_hex(k, os.environ["KEY_" + name])
        for name, k in zip("ABCD", (1, 3, 1, 3))]
account, c, segment = signers.build_birth_segment(keys, deployment=dep)
birth = d.BirthRecord(c, codec.encode_birth_segment(segment))
desc = d.RecoveryDescriptor(d.DESCRIPTOR_SCHEMA, d.protocol_version_for_deployment(dep.init_hash),
                            account, dep, birth, (), ())
d.validate_descriptor(desc)
Path("birth.json").write_text(d.dump_descriptor_json(desc))
PY
python3 -m scripts.recovery.cli validate-descriptor --descriptor birth.json --release-manifest "$MANIFEST"
ACCOUNT=$(jq -er .account birth.json)
ENTRY=$(jq -er .addresses.Entry "$MANIFEST")
jq .deployment birth.json > deployment.json
```

Require `deployment_pinned: true`, `release_canonical: false`, four seats and `update_nonce: 0`. Run the fully pinned address check above **before funding**. Require `VERIFIED` and match the four public keys in seat order. Keep `address.json` for discovery. Back up the descriptor and locator outside the wallet.

### 3. Fund and spend on Ethereum Sepolia

Set `FUND_WEI` and `SEND_WEI` to positive decimal wei amounts. Fund more than two spends per copy. Export `SEND_WEI`, `RECIPIENT` (a controlled testnet EOA in 0x hex), `MIN_CALL_GAS` (positive decimal call budget) and `VALID_UNTIL` (Unix seconds after both final receipt blocks). Review the recipient and amounts. Leave enough time for finality and both probes.

```bash
cast code "$ACCOUNT" --rpc-url "$ETH_SEPOLIA_RPC_URL"
cast code "$ACCOUNT" --rpc-url "$ARB_SEPOLIA_RPC_URL"
```

Require `0x` on both. Fund in earlier blocks than the first proof transactions.

```bash
cast send "$ACCOUNT" --value "$FUND_WEI" --account "$PAYER" --chain 11155111 --rpc-url "$ETH_SEPOLIA_RPC_URL"
cast send "$ACCOUNT" --value "$FUND_WEI" --account "$PAYER" --chain 421614 --rpc-url "$ARB_SEPOLIA_RPC_URL"
```

Wait for both transfers to settle. Define these helpers in both shells with `set -euo pipefail` and `umask 077`. The [recovery CLI](../scripts/recovery/cli.py) signs updates and plans delivery. The [signers](../scripts/recovery/signers.py) and [codec](../scripts/recovery/codec.py) build the remaining calldata. Cast submits it. Run each send once, check its receipt for success and wait for a new block before the next origin send. Keep all six transaction hashes.

```bash
prepare_step() {
  python3 - "$1" "$2" <<'PY'
import os, sys
from pathlib import Path
from scripts.recovery import codec, crypto, descriptor as d, signers

step, path = sys.argv[1:]
desc = d.load_descriptor_json(Path(path).read_text())
state = d.validate_descriptor(desc)
segment, _ = codec.parse_birth_segment(desc.birth.segment_bytes, 0)
updates = tuple(codec.parse_update_block(u.block_bytes)[0] for u in desc.updates)
def entry(tail):
    return codec.encode_entry_payload(codec.EntryPayload(desc.birth.commitment, segment, tail))
if step == "birth":
    data = entry(b"")
elif step in ("replace_a", "replace_b"):
    data = codec.encode_config_calldata(updates[-1])
elif step in ("initial_spend", "spend", "delivery"):
    pair = "AB" if step == "initial_spend" else "EF"
    a, b = [signers.signer_from_secret_hex(k, os.environ["KEY_" + name])
            for name, k in zip(pair, (1, 3))]
    call = crypto.CallSpec(bytes.fromhex(os.environ["RECIPIENT"].removeprefix("0x")),
                           int(os.environ["SEND_WEI"]), int(os.environ["MIN_CALL_GAS"]), b"")
    spend = signers.build_spend_payload(state, chain_id=421614 if step == "delivery" else 11155111,
        spend_nonce=1 if step == "spend" else 0, valid_until=int(os.environ["VALID_UNTIL"]),
        voter0=(0, a), voter1=(1, b), calls=(call,))
    data = codec.encode_spend_calldata(spend)
    if step == "delivery":
        data = entry(codec.encode_update_and_spend_calldata(codec.UpdateAndSpendPayload(updates, spend)))
else:
    raise SystemExit("unknown step")
print("0x" + data.hex())
PY
}
send_origin() {
  local data
  data=$(prepare_step "$1" "$2")
  cast send "$3" --data "$data" --account "$PAYER" --chain 11155111 \
    --rpc-url "$ETH_SEPOLIA_RPC_URL" --json > "$1.send.json"
  jq -er 'select(.status == "0x1") | .transactionHash' "$1.send.json"
}
```

Send the birth prefix alone to Entry, then the A+B spend directly to the clone. Preserve the original spend input for the rejection probes.

```bash
send_origin birth birth.json "$ENTRY"
send_origin initial_spend birth.json "$ACCOUNT"
```

### 4. Simulate loss and recover on Ethereum Sepolia

Remove access to A+B, phone, cloud sync and the original client. In a clean shell restore the public files, helper definitions and non-secret settings. Configure the payer and endpoints. Load only C+D and fresh E+F. Recompute `ACCOUNT` and `ENTRY` as above. Keep the CLI's default per-account signing journal across updates and retries. Use two fresh, distinct 32-byte hex salts `SALT_E` and `SALT_F`. Retain them for retries.

```bash
python3 -m scripts.recovery.cli inspect --rpc "$ETH_SEPOLIA_RPC_URL" \
  --descriptor birth.json --release-manifest "$MANIFEST"
```

Check `chain_id: 11155111`, `anchored: true`, `curve_view_authenticated: true`, `update_nonce: 0` and `spend_nonce: 1`. Sign two sequential `REPLACE` blocks with C+D at indices 2 and 3. Each incoming signer supplies its own possession proof. Check the first receipt before signing the second update.

```bash
replace_seat() {
  python3 -m scripts.recovery.cli sign-update --rpc "$ETH_SEPOLIA_RPC_URL" \
    --release-manifest "$MANIFEST" --descriptor "$1" --out "$2" \
    --op REPLACE --index "$3" --new-salt "$4" --new-kind "$5" --new-key-env "$6" \
    --voter0-index 2 --voter0-kind 1 --voter0-env KEY_C \
    --voter1-index 3 --voter1-kind 3 --voter1-env KEY_D
}
replace_seat birth.json first.json 0 "$SALT_E" 1 KEY_E
send_origin replace_a first.json "$ACCOUNT"
replace_seat first.json recovered.json 1 "$SALT_F" 3 KEY_F
send_origin replace_b recovered.json "$ACCOUNT"
send_origin spend recovered.json "$ACCOUNT"
```

Preserve both updated descriptors. The signed blocks carry no chain ID. Never sign a conflicting update at the same counter. Run the [origin probe](#retired-pair-probe) at the `spend` receipt block.

### 5. Catch up on virgin Arbitrum Sepolia

```bash
python3 -m scripts.recovery.cli plan-exit --rpc "$ARB_SEPOLIA_RPC_URL" \
  --descriptor recovered.json --release-manifest "$MANIFEST"
cast code "$ACCOUNT" --rpc-url "$ARB_SEPOLIA_RPC_URL"
```

Require `chain_id: 421614`, the same account, `deployed: false`, `needs_birth: true`, `pending_update_nonces: [1,2]` and code `0x`. Stop if any differ. The plan omits the spend. Send **one** transaction to `GlauxEntry` with the original birth prefix, `glaux.updateAndSpend` selector, count byte `0x02`, both original config bodies in order without selectors, then a fresh E+F spend body signed for chain 421614 and nonce 0.

```bash
DATA=$(prepare_step delivery recovered.json)
cast send "$ENTRY" --data "$DATA" --account "$PAYER" --chain 421614 \
  --rpc-url "$ARB_SEPOLIA_RPC_URL" --json > delivery.send.json
jq -er 'select(.status == "0x1") | .transactionHash' delivery.send.json
```

## Collect the six steps

These are **expected transitions**. Both copies start funded without code. Use distinct increasing origin blocks. Avoid other account operations during collection. Wait for finality, then record the actual before/after values and transaction links. The reserve root stays zero in this example. The full final commitments must match, even though the spend nonces differ.

| Chain | Bundle step | Active seats after | Commitment | updateNonce | nonce |
| --- | --- | --- | --- | ---: | ---: |
| Origin | `birth` | A B C D | Initial | 0 | 0 |
| Origin | `initial_spend` | A B C D | Initial | 0 | 1 |
| Origin | `replace_a` | E B C D | First replacement | 1 | 1 |
| Origin | `replace_b` | E F C D | Final | 2 | 1 |
| Origin | `spend` | E F C D | Final | 2 | 2 |
| Lagging | `delivery` | E F C D | Final | 2 | 1 |

### Retired-pair probe

Run the first probe after `spend` and the second after `delivery`. At each final receipt block, issue `eth_call` with `[{"to": account, "data": origin.initial_spend.input}, blockNumber]`. Require JSON-RPC error code `3`, `-32000` or `-32015` and exactly `error.data == "0x07cc321c"` (`BadConfig()`). Never broadcast this replay. The [spend checks](spec/spec-part-03.md#71-native-spending) test expiry and the configuration opening before nonce-bound vote checks. This isolates rejection of the old opening without new A+B signatures. Expiry, missing data or a generic failure is inconclusive.

```bash
probe_retired() {
  python3 - "$1" "$2" <<'PY'
import json, os, sys
from scripts.tools import verify_recovery_proof as p
url = os.environ[sys.argv[1]]
p.validate_url(url)
tx_hash = json.load(open(sys.argv[2]))["transactionHash"]
block = p.rpc(url, "eth_getTransactionReceipt", [tx_hash], "final")["blockNumber"]
txid = json.load(open("initial_spend.send.json"))["transactionHash"]
tx = p.rpc(os.environ["ETH_SEPOLIA_RPC_URL"], "eth_getTransactionByHash", [txid], "initial_spend")
p.rpc(url, "eth_call", [{"to": tx["to"], "data": tx["input"]}, block], "negative", replay=True)
print(json.dumps(dict(blockNumber=block, input=tx["input"], revertData=p.BAD_CONFIG)))
PY
}
probe_retired ETH_SEPOLIA_RPC_URL spend.send.json > origin.negative.json
probe_retired ARB_SEPOLIA_RPC_URL delivery.send.json > lagging.negative.json
```

## Bundle JSON schema

Build `proof.json` from the saved hashes and raw RPC results. Use UTF-8, unique keys, integer counters, lower-case `0x` byte strings and minimal hex RPC quantities. Keep supplementary reports outside the schema. The collector uses the verifier's RPC reader and checksum routine. Keep both probe results, all six Cast receipts and the three descriptors available.

```bash
python3 - "$MANIFEST" <<'PY'
import json, os, sys
from pathlib import Path
from scripts.recovery import descriptor as d
from scripts.tools import verify_recovery_proof as p

def read(path):
    return p.strict_json(Path(path).read_bytes(), path)

pins = {("Entry" if n["role"] == "E" else n["role"]):
        {k: n[k].lower() for k in ("address", "runtime_codehash")}
        for n in read(sys.argv[1])["nick_dag"]["nodes"]}
account = read("birth.json")["account"]
bundle = dict(schema=p.SCHEMA, canonical=False, signer_class="software",
              chain_pair=list(p.NETWORKS), limits=dict.fromkeys(p.LIMITS, True), manifest=pins)
for side, env, steps in [("origin", "ETH_SEPOLIA_RPC_URL", p.ORIGIN),
                         ("lagging", "ARB_SEPOLIA_RPC_URL", p.LAGGING)]:
    url = os.environ[env]
    p.validate_url(url)
    def rpc(method, *args):
        return p.rpc(url, method, list(args), side)
    chain = bundle[side] = dict(chainId=int(rpc("eth_chainId"), 16), account=account,
                                negative=read(side + ".negative.json"))
    for name in steps:
        txid = read(name + ".send.json")["transactionHash"]
        receipt = rpc("eth_getTransactionReceipt", txid)
        block = receipt["blockNumber"]
        if name == steps[0]:
            parent = hex(int(block, 16) - 1)
            chain["pre_delivery_code"] = rpc("eth_getCode", account, parent)
            chain["balance"] = rpc("eth_getBalance", account, parent)
            chain["codehashes"] = {role: p.hx(p.keccak(p.raw(
                rpc("eth_getCode", pin["address"], block), role))) for role, pin in pins.items()}
        tx = dict(input=rpc("eth_getTransactionByHash", txid)["input"], receipt=receipt)
        tx["sha256"] = p.checksum(tx)
        def view(key):
            return rpc("eth_call", {"to": account, "data": p.hx(p.VIEWS[key])}, block)
        word = int(view("state"), 16)
        u = (word >> 40) & 0xffff
        path = ("birth.json", "first.json", "recovered.json")[u]
        state = d.validate_descriptor(d.load_descriptor_json(Path(path).read_text()))
        tx["after"] = dict(commitment=p.hx(state.commitment), pqRoot=view("pqRoot"),
                           updateNonce=u, nonce=word & ((1 << 40) - 1))
        chain[name] = tx
p.verify(bundle)
Path("proof.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
PY
```

- `glaux.recovery-proof.v1` requires `canonical: false` and four true `limits` flags (`correlated_domains`, `gas_required`, `signed_history_required`, `lagging_chain_race`). Use `signer_class: software` for any simulated or software signer. Reserve `hardware` for an entirely hardware run. Map manifest role `E` to `Entry` and preserve `F`, `V`, `C`, `R`, `I`.
- At the **parent of each chain's first receipt**, require `pre_delivery_code: "0x"` and positive wei `balance`. Keep the full successful receipt, including non-account logs. Expect `Configured` then four `Discover` logs at birth, `KeyChanged` then `Discover` per replacement, and an anonymous `Executed` per spend. Delivery emits birth, both replacements and spend in order.
- Each `sha256` is the unprefixed hex digest of compact sorted JSON over `input`, `receipt` and optional nonempty `trace` only. The collector omits traces. `after.commitment` comes from the signed history because `state()` stores only the high 192 bits. Run the [offline and RPC checks](#verify-a-published-bundle) on the final files.

## Check discovery on a pruned RPC

Use the verified C+D slot hashes from `address.json` and the flat eight-field `deployment.json` extracted above. Set `ETH_FIRST`, `ETH_LAST` and `ARB_BLOCK` to the decimal receipt heights of `birth`, `spend` and `delivery`. Choose a positive `CHUNK` within the provider's log-range limit. Run on a pruned endpoint and repeat on an archive with identical bounds.

```bash
check_discovery() {
  python3 -m scripts.recovery.cli discover --rpc "$1" --deployment deployment.json \
    --release-manifest "$MANIFEST" --from-block "$2" --to-block "$3" --chunk-size "$CHUNK" \
    --slot-hash "$(jq -er '.slotHashes[2]' address.json)" \
    --slot-hash "$(jq -er '.slotHashes[3]' address.json)" --min-matching-keys 2
  python3 -m scripts.recovery.cli inspect --rpc "$1" --descriptor recovered.json \
    --release-manifest "$MANIFEST" --from-block "$2" --to-block "$3"
}
check_discovery "$ETH_SEPOLIA_RPC_URL" "$ETH_FIRST" "$ETH_LAST"
check_discovery "$ARB_SEPOLIA_RPC_URL" "$ARB_BLOCK" "$ARB_BLOCK"
```

`discover` queries `eth_getLogs` for `Discover(bytes32 indexed slotHash)` once per hash per chunk. Include birth in the inclusive range. At the end block it checks the clone, anchored classical mode and current seats reconstructed from signed history. Require the account in `candidates`, both `matching_slot_hashes` and matching birth or delivery `discover_logs`. Save `metrics` and per-hash `queries`. Check `inspect` against the final counters with `pending_updates_count: 0`.

The recovery CLI returns 0 even for an empty scan and 2 for usage or handled validation and RPC errors. Treat a missing match or failed scan as inconclusive. Reduce chunk size for range limits. If logs or calldata were pruned, report the gap, retry from an archive and reconcile the saved descriptor with `inspect` at a served block. Descriptor reconciliation alone cannot establish log availability.

## Declared limits

- **Correlated domains.** One phone or sync account may expose A+B together. Running software signers together cannot prove physical isolation or actual loss.
- **Gas and history.** A payer needs gas on each network. Keep the locator, birth proofs and complete ordered signed history independently. Missing or conflicting updates can prevent recovery.
- **Lagging-chain race.** Old authority remains usable until each replacement lands on that copy. Atomic delivery closes the gap inside one transaction. An earlier transaction can still win.
- **Evidence.** Checksums detect changes relative to a trusted digest. RPC verification relies on the selected providers for chain history. Results do not establish consensus or a global order across chains.

## Before publishing to Issue #46

- [ ] Confirm testnet ETH only, the two chain IDs, `canonical: false`, signer class and simulated loss. Keep unexecuted results `pending`.
- [ ] Include the source revision, manifest, sanitized qualification and discovery reports, initial public descriptor, `proof.json`, SHA-256 digests, transaction links, receipts, actual state table and verifier verdicts. Use only observed gas values.
- [ ] Inspect each file and attachment. Exclude private keys, seeds, keystores, signing journals, API keys, RPC URLs, credentials, environment dumps, shell logs, device identifiers, personal data and local paths. Never publish the working directory.
- [ ] Preserve signed bytes and receipts intact. If sensitive data entered the evidence, withhold it and rerun with disposable inputs. Recheck digests and repeat offline and RPC verification on the exact files for publication.
