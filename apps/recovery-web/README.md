# Recovery web app

> Unaudited research software — testnets only; do not use with real funds.

A static page to inspect a glaux v0.6.0 account and to bring it to another testnet from public data. There is no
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
   offers a `cast send` command, a dry run, and a send button when a browser wallet is present.
4. **Deployment check.** Compares the code of the six v0.6.0 contracts with the hashes pinned in the app.

Panel 3 also reads this short form. `blocks` holds the signed update blocks in order, starting at update 1, without a
selector in front:

```json
{ "birth": "0x…", "blocks": ["0x…", "0x…"] }
```

If the account already exists on the target chain, `commitment` can replace `birth`. Account calldata that is already
complete goes in `account_calldata` instead of `blocks`.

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

To use a generated command, set `PAYER` to a cast keystore account and `RPC_URL` to an RPC of the target chain. The
payer only pays gas.

## Limits

- **It never asks for a private key or a seed phrase, and it cannot sign.** All signatures must already be in the
  data. New updates and spends are signed elsewhere, for example with the SDK.
- **It does not verify signatures,** including those of PQ certificates and MIGRA. It checks framing, key hashes and
  commitments. The account contract checks the signatures, and the dry run shows whether it would accept them.
- **An RPC can lie or leave out logs.** Compare two independent RPCs for anything that matters. The RPC operator also
  sees the IP address and the account being looked up.
- **A spend is signed for one chain and one nonce.** Calldata does not show which, so dry-run it first.
- **Only direct transactions are unpacked.** Updates delivered through a bundler or a multicall contract are listed
  but not extracted.
- **The history scan does not rebuild PQ certificates or a migration.** For such an account, bring a descriptor made
  with the SDK or `scripts/recovery`. Upgraded accounts are only inspected.
- **Sending is limited to the four recorded testnets:** Ethereum, Arbitrum, Base and OP Sepolia. The v0.6.0
  deployment there is a candidate and may be replaced.

## Test

The tests run offline on Node.js 22 with no installation. They compare the app with the deployment manifests, the
shared test vectors and a recorded recovery from Ethereum Sepolia to Arbitrum Sepolia.

```bash
node --test apps/recovery-web/test/recovery-web.test.mjs
```
