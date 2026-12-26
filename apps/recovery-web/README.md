# Recovery web app

> Unaudited research software — testnets only; do not use with real funds.

A static page to inspect a glaux v0.6.0 account and to bring it to another chain from public data. There is no
server, no build step and no dependency. The only network traffic goes to the RPC URL in the page.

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
4. **Deployment check.** Compares the code of the six v0.6.0 contracts with the hashes pinned in the app.
5. **All chains.** Compares exported data of one account from several chains, finds the ones that lag behind, and
   builds the transactions each one still needs. A whole history can be saved as one merged recovery descriptor. It
   works offline.

### Other EVM chains

Choose "Another EVM chain" in panel 1 and enter its chain ID and RPC URL. The page stops if the RPC reports another
chain ID. Enter the block that deployed the v0.6.0 contracts as the first block of a scan.

An account can only be recovered where the six v0.6.0 contracts exist at their pinned addresses. Account inspection,
history scans, planning from live state and dry runs check all six before reading account state on a custom chain.
An offline plan carries a deployment warning. The page builds calldata and a cast command for these chains. Wallet
sending is available on the four recorded testnets.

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

Panel 3 opens the `glaux.encrypted-backup.v1` files that `encryptRecoveryBackup` of the SDK writes. When the pasted text
or the loaded file is one, the page asks for its passphrase. "Decrypt backup" then replaces it with the recovery
descriptor inside. This step makes no request, whatever is chosen in the rest of the form. Press "Check and build"
afterwards to plan, or add the descriptor to panel 5.

- Decryption uses the WebCrypto of the browser: PBKDF2-SHA256 and AES-256-GCM. Browsers offer it over `https`, on
  `localhost` and usually for pages opened from disk, but not over plain `http` from another host.
- The passphrase is used exactly as typed, including spaces. It is never sent or stored, and the field is cleared once
  the backup is open. It is the passphrase of the file, not a wallet seed phrase.
- A wrong passphrase and a changed file give the same error. The account named in the file is authenticated, and must
  be the account of the descriptor inside. If the content is not a descriptor this app can read, the error repeats
  nothing from it.
- Backups sealed with a raw AES key have no passphrase, and the page does not ask for keys. Open those with the SDK, or
  with `decryptBackup` in `lib/backup.js`.
- Chain IDs and block numbers above 2^53 - 1 are refused here. The SDK reads them.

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

### Send the transactions

To use a generated command, set `PAYER` to a cast keystore account and `RPC_URL` to an RPC of the target chain. The
payer only pays gas.

## Limits

- **It never asks for a private key or a seed phrase, and it cannot sign.** All signatures must already be in the
  data. New updates and spends are signed elsewhere, for example with the SDK. The only secret it ever asks for is the
  passphrase of an encrypted backup file, and only when one is loaded.
- **It does not verify signatures,** including those of PQ certificates and MIGRA. It checks framing, key hashes and
  commitments. The account contract checks the signatures, and the dry run shows whether it would accept them.
- **An RPC can lie or leave out logs.** Compare two independent RPCs for anything that matters. The RPC operator also
  sees the IP address and the account being looked up.
- **A spend is signed for one chain and one nonce.** Calldata does not show which, so dry-run it first.
- **Only direct transactions are unpacked.** Updates delivered through a bundler or a multicall contract are listed
  but not extracted.
- **The history scan does not rebuild PQ certificates or a migration.** For such an account, bring a descriptor made
  with the SDK or `scripts/recovery`. Upgraded accounts are only inspected.
- **Panel 5 is as good as its data.** It cannot see changes that happened after an export, or logs that an RPC left
  out at the end. Dry-run each transaction. The dry run uses the network and RPC of panel 1.
- **Sending is limited to the four recorded testnets:** Ethereum, Arbitrum, Base and OP Sepolia. The v0.6.0
  deployment there is a candidate and may be replaced.

## Test

The tests run offline on Node.js 22 with no installation. They compare the app with the deployment manifests, the
shared test vectors and a recorded recovery from Ethereum Sepolia to Arbitrum Sepolia.

```bash
node --test apps/recovery-web/test/recovery-web.test.mjs
```
