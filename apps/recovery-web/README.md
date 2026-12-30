# Recovery web app

> Unaudited research software — testnets only; do not use with real funds.

A static page to inspect a glaux v0.6.0 account and to bring it to another chain from public data. There is no
server, no build step and no dependency. The only network traffic goes to the RPC URLs entered in the page.

## Run it

From the repository root:

```bash
python3 -m http.server -d apps/recovery-web 8080
```

Then open <http://localhost:8080>. Opening `index.html` from disk also works. Some browser wallets do not connect to
pages opened that way.

## What it does

1. **Network and account.** Reads the chain ID, balance, code and state of an account. It checks that the code is a
   clone of the pinned `GlauxAccount`. A glaux clone is a 52-byte variant of the EIP-1167 proxy, so a standard
   45-byte proxy is reported as something else.
2. **Public history.** Scans the account's event logs in bounded requests and collects the signed birth and update
   bytes from the transactions behind them. The history counts as complete only if those bytes replay to the
   configuration the account stores. The result can be saved as JSON, and a complete history also as an SDK recovery
   descriptor.
3. **Catch-up calldata.** Turns a descriptor, an exported bundle, or signed blocks into `GlauxEntry` calldata. It
   offers a `cast send` command, a dry run, and a send button when a browser wallet is present. An encrypted SDK backup
   is decrypted in the page first.
4. **Deployment check.** Compares the runtime code hashes on the selected network with the pinned hashes.
   This app pins the six deployed v0.6.0 (k1) testnet contracts. The v0.15.0 (k2) candidate has no recorded
   deployment and changes the GlauxCold, GlauxAccount and GlauxEntry addresses. Deployment checks and transaction
   planning support k1 only.
5. **All chains.** Compares exported data of one account from several chains, finds the ones that lag behind, and
   builds the transactions each one still needs. A whole history can be saved as one merged recovery descriptor. It
   works offline.
6. **Sign with two keys.** Signs a `REPLACE`, `ADD` or `REMOVE` valid across chains, or a spend for one chain.
   See [Sign with two keys](#sign-with-two-keys).
7. **Recovery capsule.** Checks a `glaux.recovery-capsule.v1` file offline and compares it with the chain, through one
   RPC or two. See [Recovery capsules](#recovery-capsules).

### Other EVM chains

Choose "Another EVM chain" in panel 1 and enter its chain ID and RPC URL. The page stops if the RPC reports another
chain ID. Enter the block that deployed the v0.6.0 contracts as the first block of a scan.

An account can only be recovered where the six v0.6.0 contracts exist at their pinned addresses. Account inspection,
history scans, planning from live state and dry runs check all six before reading account state on a custom chain.
The page builds calldata and a cast command for these chains. Wallet sending becomes available after panel 4 matches
all six contracts. Before sending, the page checks the wallet's active chain and reads all six runtimes through the
wallet. For an unknown chain (wallet error 4902), the optional wallet details in panel 1 supply the chain name,
currency and RPC URL for EIP-3085. The wallet may reject those details, including a loopback HTTP URL. The wallet
stores the URL, so this field is intended for public endpoints.

An RPC URL must use `https`, or `http` on `localhost` and `127.0.0.1`. A URL with a username or password is refused.
The app masks the URL field, drops fragments before sending requests, and redacts paths, queries and host labels
that look like keys in displayed and saved endpoints. RPC failures use locally generated messages.

### Panel 3 input

Panel 3 also reads this short form. `blocks` holds the signed update blocks in order, starting at update 1, without a
selector in front:

```json
{ "birth": "0x…", "blocks": ["0x…", "0x…"] }
```

If the account already exists on the target chain, `commitment` can replace `birth`. Account calldata that is already
complete goes in `account_calldata` instead of `blocks`.

### Encrypted backups

Panel 3 opens `glaux.encrypted-backup.v1` files from the SDK for the v0.6.0 testnet deployment. When the pasted text or
the loaded file is one, the page asks for its passphrase. "Decrypt backup" then replaces it with the recovery descriptor
inside. This step makes no request. Press "Check and build" afterwards to plan, or add the descriptor to panel 5.

- Decryption uses the WebCrypto of the browser: PBKDF2-SHA256 and AES-256-GCM. Browsers offer it over `https`, on
  `localhost` and usually for pages opened from disk, but not over plain `http` from another host.
- Passphrase decryption tries NFKD first, followed by the original spelling and NFC when distinct, for compatibility
  with older backups.
- The passphrase field preserves spaces and accepts a single line. It is never sent or stored, and the field is cleared
  once the backup is open. Use the SDK or `decryptBackup` for passphrases containing line breaks.
- A wrong passphrase and a changed file give the same error. The account named in the file is authenticated, and must
  be the account of the descriptor inside. If the content is not a descriptor this app can read, the error repeats
  nothing from it.
- Backups sealed with a raw AES key have no passphrase, and the page does not ask for keys. Open those with the SDK, or
  with `decryptBackup` in `lib/backup.js`.
- Panel 3 requires a descriptor of at most 4 MiB with chain IDs and block numbers at most 2^53 - 1.

### PQ reserve changes and MIGRA

Panel 3 plans a recovery descriptor that holds `pq_changes`, `migra` or both.

Without `migra`, the signed updates and the PQ certificates come in the order of the history, each certificate after
the update it names. Each certificate is one `glaux.pqCert` transaction.

With `migra`, on an account that is not yet in post-quantum mode, MIGRA is treated as an emergency and goes out as
early as possible. It can carry up to four certificates in front of its signed part. It runs on any copy that already
holds the PQ reserve that the first of them replaces, or the reserve MIGRA is signed for if it carries none. The
transactions come in this order:

1. Only what the chain needs to reach that reserve: the updates up to the last `INIT_RESERVE`, and the certificates
   that come before the ones inside MIGRA. Most plans have nothing here.
2. `glaux.migra`, with exactly the certificates that the chain still lacks. They are not sent on their own. Inside
   MIGRA they do not depend on the classical configuration, so another update that lands first cannot block them.
3. Certificates signed for a later reserve than the one MIGRA is signed for.

All other classical updates are left out, because MIGRA closes them. If the account does not exist on the target chain
and step 1 is empty, the birth and MIGRA share one transaction, so the account is never on that chain in classical
mode. A payload above the 131,072-byte limit is the one exception: the page then splits it and shows a warning.

MIGRA is permanent. It closes classical updates and spends on that chain, so a descriptor that holds it cannot be
combined with a spend. An account that is already in post-quantum mode only receives the certificates it lacks.

A certificate that the target chain still needs must be in the descriptor, either in `pq_changes` or inside `migra`. The
page reads `pqRoot()` to find out which certificates the chain already has, so for an existing account choose to read
the target chain. Where certificates reached a chain before an update, the page rewrites the unsigned opening of that
update to match.

If the code of an installed module is missing or different on the target chain, signed updates, certificates and MIGRA
can still be planned. Spends are refused.

### Catch up all chains

Panel 5 reads one JSON object or a list. All of it must belong to one account:

- recovery descriptors and the short form above, which hold the signed history. The anchors and snapshots in a
  descriptor also show where a chain stands;
- bundles exported by panel 2, including incomplete ones;
- event logs as `eth_getLogs` or `cast logs --json` returns them, together with the chain they come from:

```json
[{ "chain_id": 421614, "logs": [{ "address": "0x…", "topics": ["0x…"], "data": "0x…" }] }]
```

Each log needs all its JSON-RPC fields, which the example shortens. Logs are recognised by their first topic.
`publishConfig` has no event of its own: it emits `Configured` again, with the keys and salt of that moment. A
`Discover` log only names a key that was installed, so alone it gives a lower bound for the update nonce.

Logs show where a chain stands. The transactions are built from signed blocks, certificates and MIGRA only, so at least
one document must hold the signed birth, and together they must hold every signed update. Chains without the account are
listed by their ID.

Each chain is compared with the highest update nonce and PQ epoch seen anywhere:

| Result | Meaning |
| --- | --- |
| Up to date | The chain needs nothing from this data. |
| Lagging | The transactions are listed in order. Each one is marked `initialize`, `update`, `pq_cert` or `migra`, or `initialize` with the first of the others. |
| Blocked | The reason is shown and nothing is planned. |
| No data | The data shows no event on this chain, which does not prove that the account is missing there. |

Conflicting signed updates at one nonce, different reserves at one PQ epoch, and different MIGRA module settings at
one epoch block every chain. Equivalent updates with different unsigned openings can be combined. Gaps in the signed
update sequence also block every chain, including when a scan observes a newer nonce than its logs show. Bundles
preserve the nonce, PQ mode, upgrade flag and available PQ root read at the end of an anchored scan. A contradiction
between that state and the logs blocks the affected chain. A chain that needs a PQ reserve certificate is blocked
when the certificate is unavailable. The report can be saved as JSON.

The order of certificates and MIGRA follows the rules above. If a descriptor or snapshot holds a signed MIGRA, every
chain that has not migrated gets it.

### Save a merged descriptor

To bring an old backup up to date, scan a chain in panel 2 and press "Add to panel 5", add the old descriptor (decrypted
in panel 3 if needed), compare, and press "Download merged descriptor". The file has the canonical form of the SDK, so
`parseRecoveryDescriptor` reads it and `serializeRecoveryDescriptor` writes the same bytes.

It holds the birth, every signed update, every PQ certificate and the newest signed MIGRA, with the anchors and
snapshots of all documents. The rules follow `mergeRecoveryDescriptors`. Nothing is saved if the history has a gap or a
conflict, if a PQ certificate lacks its signed bytes, or if anchors, snapshots or birth signatures contradict each
other. A snapshot of a chain that applied certificates in another order than the merged history is left out, and the
page says so.

The file is not encrypted. It holds no key, but it shows the history of the account. The page does not verify the
signatures in it: check it with `validateRecoveryDescriptor`, and seal it with `encryptRecoveryBackup` if it should stay
private.

### Sign with two keys

Panel 6 reads recovery data with the birth segment and every signed update, finds the key behind each seat, and asks
two of them to sign.

- **Keys it can use:** wallet accounts (kind 4, `eth_signTypedData_v4`) and passkeys (kind 2, WebAuthn with user
  verification). Kinds 1 and 3 sign raw digests, so the page refuses them: use the SDK.
- **Key changes** require two votes from current keys. The signatures can be reused across chains. Add the signed
  update to the recovery data and use panel 3 to plan delivery for the target account's current state.
  - **`REPLACE`** replaces one key and requires proof of possession of the new key.
  - **`ADD`** activates seat 3 (3 → 4 keys) and requires proof of possession of the incoming key.
  - **`REMOVE`** removes seat 3 (4 → 3 keys) without an incoming proof.
- **Spend** is signed for the network in panel 1, one spend nonce and one expiry. A connected wallet must be on that
  network. A time that has already passed is refused.
- Every signature is verified in the page before it is used. Nothing is sent from panel 6.
- **Signing journal.** Before it asks for a signature, the page records the change in `localStorage`, by account and
  update nonce, or by account, chain and spend nonce. It then signs that content again if asked, but nothing else at
  the same place, even if the first attempt was declined or the spend has expired. To repeat a `REPLACE`, `ADD` or
  `REMOVE`, use the same operation details, including the salt. The journal uses Web Locks to coordinate tabs on
  the same origin. Signing requires a browser with Web Locks and access to local storage. The journal can only
  track what was recorded in that browser on that origin.
- Signing requires HTTPS or localhost. Open the app on the domain where the passkey was enrolled, or on a subdomain
  that the browser allows to use that enrollment domain. Enter that domain in the RP ID field when needed. A passkey
  enrolled on another site generally cannot sign from localhost or from a file. The browser enforces this domain
  rule. The account contract checks the signature and ignores the RP ID hash, so a valid signature that produces
  a domain warning can still be used.
- The page does not read the chain before signing. Check in panel 1 that the data is current, and dry-run the result.

#### Sign across two devices

1. On the first device, review the operation in panel 6 and choose **Sign first vote and export handoff**. For a
   replacement or addition, the first device also collects the new key's proof.
2. Transfer the downloaded JSON, or scan every numbered QR frame. The handoff contains the operation and signatures.
3. On the second device, load the same recovery data in panel 6. For a spend, select its network in panel 1. Paste
   the JSON or one scanned frame per line in any order under **Import Handoff (JSON / QR frames)**.
   Choose **Verify and review handoff**, check the operation, then choose **Sign as the second voter** to get the calldata.

The handoff transfer and verification work offline. The page checks the first signature and opening against the
recovery data and refuses a different handoff for the same nonce during the current page session.

### Recovery capsules

A `glaux.recovery-capsule.v1` file starts with the four bytes `GLXC`, followed by the JSON body length as an unsigned
32-bit big-endian integer. The entire frame can occupy up to 2 MiB. The body is ASCII JSON with sorted keys, decimal
integers and no whitespace between tokens. It contains a recovery descriptor and one SHA-256 checkpoint for the birth
and for each of up to 256 additional updates or PQ reserve changes. Each checkpoint binds the previous one, and the
envelope digest covers the descriptor and lineage. Panel 7 checks framing, digests and structural replay, and reports
`signatures_checked: false`. Use the SDK to authenticate imported signatures and pin a trusted deployment.

| Status | Meaning |
| --- | --- |
| `offline_unverified_freshness` | Checked offline only. |
| `live_fresh` | The observed state agrees with the capsule head at the block read. |
| `live_unconfirmed` | The observed state agrees with the capsule head, but the block read is too old or dated in the future, or the capsule uses a deployment other than the pinned v0.6.0 (k1) deployment. The page shows this in place of `live_fresh`, with the reason. |
| `chain_lagging` | The observed state is reachable but still behind the capsule. The result gives the last complete checkpoint and remaining update and PQ epoch counts. |
| `unanchored_counterfactual` | The account is not initialised on the chain. |
| `stale_against_chain` | The chain has a newer update or core upgrade, or a migration absent from the capsule. |
| `diverged_from_chain` | The chain disagrees with the capsule's reachable history, signed policy or snapshots. An unknown PQ root can produce this status. |
| `mismatch` | With two RPCs, their answers differ. No freshness is reported. |

The RPC must support canonical block-hash references (EIP-1898) for storage and code. The page resolves one
`finalized`, `safe` or `latest` block and checks its header again after the reads. It compares the state word, PQ
root, signed classical policy and active core where applicable. With two RPCs the chain ID, header, code and relevant
storage must agree. Equivalent endpoint URLs are refused. Endpoint independence depends on the operators.

With two RPCs, each one resolves the block tag by itself. If the two blocks are more than 64 blocks apart the result
is `mismatch` and nothing is compared. Otherwise both RPCs are read at the lower of the two blocks, so one RPC alone
cannot choose an old block for the other to confirm.

The result shows the time of the block read and its age by the clock of the device. A `latest` block older than 10
minutes, a `safe` block older than 30 minutes, a `finalized` block older than 60 minutes, or a block dated more than 5
minutes in the future is reported with a warning, and `live_fresh` is replaced by `live_unconfirmed`.

When panel 1 holds an account, a capsule made for another account is refused, both when the file is loaded and when
the chain is read. With no account in panel 1 the page warns that the capsule itself names the account. The page
does not check contracts for unpinned deployments.

On the recorded k1 testnets, `live_fresh` compares the account's clone and storage with the capsule at the selected block.
Use panel 4 to check the deployed contract code hashes separately.

A self-consistent k2 capsule can be inspected structurally. Its deployment is unpinned, so even a matching chain
read is reported as `live_unconfirmed` at best, never `live_fresh`. Its descriptor cannot be used for transaction
planning.

### Send the transactions

To use a generated command, set `PAYER` to a cast keystore account and `RPC_URL` to an RPC of the target chain. The
payer only pays gas. Before sending a spend, the browser wallet's RPC simulates the exact transaction on the selected
chain. Spends signed in the current page session also retain their signing chain when copied back into the planner.

## Limits

- **It never asks for a private key or a seed phrase.** It signs only through a wallet or a passkey (panel 6). Other
  signatures must already be in the data, or be made with the SDK. The only secret it ever asks for is the passphrase
  of an encrypted backup file, and only when one is loaded.
- **Local signature verification covers panel 6 signatures and signing handoffs.** For imported recovery data such
  as PQ certificates and MIGRA, the app checks framing, key hashes and commitments. The account contract checks
  those signatures, and the dry run shows whether it would accept them.
- **An RPC can lie or leave out logs.** Compare two independent RPCs for anything that matters. The RPC operator also
  sees the IP address and the account being looked up.
- **A spend is signed for one chain and one nonce.** Calldata does not show which, so dry-run it first.
- **Only direct transactions are unpacked.** Updates delivered through a bundler or a multicall contract are listed
  but not extracted.
- **The history scan does not rebuild PQ certificates or a migration.** For such an account, bring a descriptor made
  with the SDK or `scripts/recovery`. Upgraded accounts are only inspected.
- **Panel 5 is as good as its data.** It cannot see changes that happened after an export, or logs that an RPC left
  out at the end. Dry-run each transaction. The dry run uses the network and RPC of panel 1.
- **Sending is meant for testnets.** The four recorded ones are Ethereum, Arbitrum, Base and OP Sepolia. Another chain
  needs the six pinned v0.6.0 (k1) contracts. The k1 deployment is a candidate and may be replaced.

## Test

The tests run offline on Node.js 22 with no installation. They compare the app with the deployment manifests, the
shared test vectors and a recorded recovery from Ethereum Sepolia to Arbitrum Sepolia. Test wallets and passkeys are
made with the curves of Node. The offline bundle test also requires `python3`.

```bash
node --test apps/recovery-web/test/recovery-web.test.mjs
```
