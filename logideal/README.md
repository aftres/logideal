# LogiDeal — Manual

> This is the manual. For the project overview, see the [repository README](../README.md).

**A local-first quest wallet with encrypted escrow and AI adjudication.**

Post a contract with the money locked in escrow, let another wallet accept it, submit proof, and an arbiter releases or refunds the money from the terms and the evidence. One wallet is one account and one identity. No third-party custody service, no npm dependencies. An optional Bitcoin 2-of-2 rail prepares the transaction; the software never broadcasts.

> **Status:** v0.2.11 (December 2026). Only failed transactions auto-burn ciphertext and key K; successful deals never auto-burn and repeat downloads stay byte-identical. A failed transaction keeps evidence, hashes and a dual-signed failure record, returns a `failurePrompt`, and lets only the client wallet authorize a one-click ciphertext reissue (`POST /deals/:id/reissue` or MCP `logideal_reissue_deal`). The file rail states its local-cracking limits honestly: a per-deal random 32-byte K, no brute-force promise, low-entropy plaintext `sha256` enumeration, preview-byte leakage, local wallet-reader risk, and zero extra rounds. Optional switchable/removable executor plugins support simultaneous multi-executor completion (`race`, `client-select`, `fallback`); optional split-deliverable plugins support k-of-n threshold K shares, independent plaintext-chunk encryption and independent full-copy capsules. Old contracts migrate capabilities/metadata on load without rewriting signatures, snapshots or `recordHash`. Folder mailboxes and local store writes use fsync plus atomic rename, content-addressed box verification, quarantine, and idempotent replay across crashes and duplicate/out-of-order delivery. Builds on v0.2.10's revocation time semantics, bare-mode `keyRelease` capsule and auditable verdicts; v0.2.9's party-signed revocation records and refund proofs; v0.2.8's immediate release by default (`reviewSec=0`) and optional confirmation window; v0.2.7's automatic file-card delivery; v0.2.6's combined task code; v0.2.5's receipts and Deal Proof; 29 MCP tools; and actionable UI error hints. Since v0.2.4, pairing is a one-line invite token (`logideal-pair:v1:...`), cards travel over pluggable channels, and `ld.mjs init` gives zero-config startup. Built-in channels are a shared folder, a self-hosted relay, and free public Nostr relays for small packages (sealed box ≤ 40 KB). Cross-machine delivery moves signed cards and verifiable receipts; it is not custody, and LogiDeal operates no transport service and holds no assets. The version-alignment rule (D-45/D-57) still applies: machines should run the same version to start a new trade; a newer build can finish an older in-flight deal, but an older build cannot read a newer deal or card.
> **License:** AGPL-3.0-only. See [License](#license).

---

## What it is

LogiDeal turns a promise into a small, verifiable transaction:

1. **A client wallet posts a quest** and deposits one asset — the asset *is* the money. It is either an encrypted file, or BTC on the optional 2-of-2 coin rail.
2. **A second wallet accepts** the quest and becomes the agent (the hero).
3. **The agent submits proof** — a deliverable, a hash, a reference.
4. **An arbiter settles**: the AI (or a party acting manually) releases the money to the agent, or fails the transaction and returns the money to the client. Only a failed transaction auto-burns ciphertext and key K; evidence, hashes and the dual-signed failure record are retained, and the client can authorize a one-click ciphertext reissue. A successful deal never auto-burns.

Posting, accepting and settlement are signed by the acting wallet; evidence is recorded but not separately signed. A settled record is only marked **verified** when both wallets' signatures are present and valid.

The same core is exposed two ways:

- a **single-file web UI** for people;
- a **REST API + MCP server** for AI agents, with the same rules and the same data.

---

## Highlights

- **Wallet = account = identity.** A wallet is an Ed25519 key pair; its ID is a fingerprint of the public key and never changes. Names are labels only.
- **Encrypted escrow at rest, one key per deal.** AES-256-GCM with a fresh per-deal random 32-byte key K; the key itself is wrapped by that wallet's `wallet.key` and never leaves the machine in plaintext. The plaintext is never written to disk; the deal exposes the file name, size and SHA-256. Success never auto-burns: the entitled party can download again with byte-identical output. Only failed transactions auto-burn ciphertext and K. The local-cracking risk is declared honestly: no brute-force promise, low-entropy plaintext can be enumerated from its public `sha256`, preview bytes leak metadata, local wallet files are the trust boundary, and no extra KDF/encryption rounds are added.
- **Cross-machine file delivery.** Posting commits to the ciphertext hash and the key commitment. As soon as a hero accepts, the client's software automatically pushes the encrypted `file-card` to the hero (directly into the hero's local copy when both wallets are on one machine; retried on later pulls if a channel is temporarily unavailable). The hero receives the ciphertext but cannot open it until a `release` verdict wraps the key in a capsule bound to the deal, its `recordHash` and the payee and travels inside the verdict card. A failed transaction releases no key and auto-burns ciphertext and K instead.
- **Automatic card delivery (pluggable transport).** Pair once with a one-line invite token (`logideal-pair:v1:...`); the UI, `ld.mjs` and MCP return your own pair card automatically. From v0.2.6, doing a deal needs only one **task code** (`logideal-task:v1:...`): it bundles the signed poster pair card with the deal id; sending, pasting or scanning it auto-selects the matching hero wallet, pairs once, and the poster's armed deal is pushed automatically (local delivery when both wallets are on the same machine). Pair cards carry a channel descriptor; exported cards are pushed to the counterparty and imported through a live receive watch (folder `fs.watch` or Nostr subscription), with a startup pull and a 30-second fallback. Built-in channels are a shared folder, a self-hosted HTTP relay, and free public Nostr relays for small packages. Users can register their own transport adapter; the project operates no hosted service.
- **Dual-copy records.** A deal is mirrored into both wallets; evidence, verdict and burn state stay in sync.
- **Dual-sign verification.** `clientSig` + `heroSig` + settlement confirmations. `record.real` is `true` only when both sides verify.
- **Optional Bitcoin 2-of-2 rail.** Both wallets contribute a per-deal key; the client funds a P2WSH 2-of-2 address, the hero pre-signs a refund, and the release signature travels with the verdict card. The software prepares release/refund transactions and **never broadcasts**; after an external broadcast, a read-only observer verifies the real txid.
- **Pluggable adjudication.** Deterministic `mock` (for tests), OpenAI-compatible `ai`, or `manual` self-adjudication by a deal party.
- **Signed deadlines and auto-release.** The client signs accept-by, deliver-by and review-window terms. By default `reviewSec = 0`: delivery releases immediately through the client's own software (same-machine at delivery, cross-machine when the deliver card reaches the client, or on its next startup/timer). An optional custom confirmation window (`0 < reviewSec ≤ 7 days`) starts on delivery; the hero UI states that the client is confirming the delivery and shows the exact deadline. The client can confirm or object during that window; if it expires with no objection, the client software releases the money. The agent cannot force a release. A missed delivery can be cancelled by the client after a 24-hour grace period; delivered deals never auto-refund.
- **Agent authority revocation with time semantics (v0.2.9, refined in v0.2.10).** A deal party can revoke an agent's authority on an active (`accepted` or `adjudicating`) deal. The revoking wallet signs the entry locally; request-body `pub`/`sig` are ignored, so the API never claims to have verified an external signature. Revocations only govern actions after the revocation timestamp, compared against the earliest of `delivery.at` / `verdict.at` / `objection.at` / `release.at` / `refund.at`: post-delivery revocations stay as offline notices and never downgrade a release to refund; pre-delivery revocations still block fulfilment actions (deliver, submit evidence, hearing answers, manual adjudication, auto-confirm) and downgrade release to refund. `refundQuest` cannot bypass an open objection review after a post-delivery revocation. An optional external authority provider (`registerAuthorityProvider`) takes precedence when it returns a strict `revokedAt`; without a timestamp it fails closed. Revocation entries are kept in the record once active, so both copies and the settlement record agree; `authorityRecordRef` remains an unverified external reference stored verbatim. Cross-machine `revocation-card` envelopes are accepted by `POST /deals/import` (and `makeRevocationCard`/`importRevocationCard` are exported from `src/index.js`).
- **Bare-mode release key capsule (v0.2.10).** In default `local` custody, a `release` verdict freezes the per-deal key capsule into `deal.keyRelease` and carries it in the verdict card/file key, bound to `recordHash`, `keyCommit`, `ciphertextSha256` and `payee`. Deleting the client wallet after release therefore cannot block the hero from decrypting the delivered file; pre-verdict wallet deletion still requires the optional independent custodian plugin (`src/plugins/keycustody-independent.js`), where manual release needs a second-party confirmation. `GET /plugins` and `POST /plugins` expose the pluggable registries.
- **Auditable verdicts (v0.2.10).** `commitVerdictInput` commits the deal terms, evidence/asset commitment, adjudicator identity (kind/model/baseUrl + prompt hash, no API key) and manual/auto-confirm verdict inputs before the verdict is rendered. `buildVerdictReceipt` emits an independent verdict receipt chained to the execution receipt commitment with a mandatory `negativeRecord` naming unchecked items; `verifyVerdictChain` recomputes the chain offline and `GET /deals/:id/verdict-audit` or MCP `logideal_verdict_audit` exposes it. It proves only that the recorded verdict is the one actually rendered and untampered, **not** that the verdict is correct. AER-1 (`src/plugins/aer1-evidence.js`) is an optional evidence plugin using the open spec and free local verification; without a local verifier it reports `unverified` and never claims verification. No paid hosted service is required.
- **Failure-only burn and client-authorized reissue (v0.2.11).** Only a failed transaction auto-burns ciphertext + K; a successful claim never burns, so retries are safe. Failure preserves evidence, hashes, snapshots, the dual-signed record and `recordHash`, and exports a failure receipt/proof (the internal wire value `outcome:"refund"` still means transaction failure, not a separate refund-closure concept). Download on a failed deal returns a `failurePrompt`; only the client wallet can authorize `POST /deals/:id/reissue` or MCP `logideal_reissue_deal` with the reissued ciphertext after verifying its `sha256`.
- **Pluggable multi-executor and split-deliverable modes (v0.2.11, optional).** With no plugin the default remains one client + one hero. Executor plugins (`race` first valid delivery wins, `client-select` client chooses, `fallback` promotes another accepted/delivered candidate if the first is rejected) and deliverable plugins (k-of-n threshold K shares, independent plaintext-chunk encryption, independent full-copy capsules) are switchable/removable via `GET/POST /plugins` or MCP `logideal_plugins`. Raw threshold shares stay local (`splits/<keyCommit>.json`, mode 0600) and never appear in public deal/card metadata. One-to-many, many-to-one and many-to-many are listed only as future boundaries, not implemented topologies.
- **Durable state and folder mailbox (v0.2.11).** `DealStore` writes via unique temp file, write loop, fsync and atomic rename; folder mailbox boxes are content-addressed (`<sha256>.box`), written via temp file → fsync → atomic rename, verified against the filename hash, and partial/corrupt files are ignored or quarantined. Crashes around deliver/settle/confirm, duplicate markers and duplicate/out-of-order mailbox replay converge to the same exact-once state and `recordHash`. Old contracts auto-align capabilities/metadata on load without rewriting signatures, snapshots or `recordHash`, and can use the new plugins.
- **AI-first interfaces.** Health/readiness hints, a machine-readable index (`/api`), an OpenAPI document, and 29 MCP tools — including pairing/transport, wallet setup, deadlines, authority revocation, verdict audit, failure reissue, plugin control, read-only chain checks, receipts and Deal Proof, and the optional coin rail.
- **Verifiable deal receipts and Deal Proof.** A settled deal can be exported as a self-contained receipt (`logideal-deal-receipt@1`, client or hero) or a full-chain proof (`logideal-deal-proof@1`, client only); a failed deal (including a dual-signed transaction-failure record) can also export a failure/refund receipt or proof. `logideal-verify` checks them offline: public-key fingerprints, `recordHash`, settlement confirmations, `real`, `clientSig`/`heroSig` snapshot bindings and consistency, confirmation status (`auto` / `reviewed` / legacy unknown), authority-revocation evidence counts/digest/signatures, and the rail release or refund receipt/body binding. A receipt or proof confirms consistency of signed records and receipts; it does not prove that money moved, off-line delivery, or real-world identity.
- **Actionable failures.** The UI maps common failures (not paired, no channel, file too large, version mismatch, offline, timeout, not yet downloadable) to short English/Chinese/Japanese next steps in both editions; unknown errors show the shortened original message.
- **Three-language UI.** English (default), Chinese, Japanese — with a separate manual for each of the two editions (logic / fantasy).
- **Zero runtime dependencies.** Node.js standard library only.

---

## Requirements

- **Node.js 18 or newer** (uses the built-in `fetch`, ESM and `node:crypto`).
- Windows, macOS or Linux. `start.bat` is a Windows convenience; the CLI works everywhere.

---

## Quick start

### Windows (double-click)

Run **`start.bat`** in the `logideal` folder. It starts the server, opens <http://127.0.0.1:8787/> and keeps running in that window. Closing the window stops the server.

### Command line

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal          # inside the repository, the app lives in logideal/
npm start                     # node bin/logideal.js — API + UI on http://127.0.0.1:8787
```

Useful flags and environment variables:

```bash
node bin/logideal.js --data ./my-data     # use a separate data directory (any shell)

# macOS / Linux
PORT=9000 npm start
LOGIDEAL_DATA=./my-data npm start

# Windows PowerShell
$env:PORT=9000; npm start
$env:LOGIDEAL_DATA='./my-data'; npm start

# Windows CMD
set PORT=9000 && npm start
```

The data directory defaults to `./data` next to the app. Deleting that directory resets the server-side state. The browser only keeps theme, language, API/AI settings and the selected wallet id in `localStorage`; deals and reviews are always reloaded from the local service. Clear the site data in your browser for a complete reset.

---

## First run

The first time you open the UI, choose an edition (LOGIDEAL or MAGIDEAL); LogiDeal then asks you to **name your wallet** and explains the full flow. The first wallet is created automatically with the placeholder name `me`; onboarding lets you replace it (for example `Main` or `Studio`) and optionally create a **second wallet** right away. A deal needs two identities, because a wallet cannot accept its own quest.

The same guidance is available to AI agents without any UI:

- `logideal_health` returns `ready`, `firstRun`, `hint` and `next`.
  - `ready: false` means only one wallet exists; `next` tells the agent to create a second one.
- `logideal_wallet` creates, renames, switches or deletes wallets (`action: list | create | rename | default | delete`).
- Errors are actionable one-liners: accepting your own quest says *“Create a second wallet … and accept with its wallet id or name.”*

Naming rules:

- The **wallet ID** (16 hex characters, derived from the public key) is permanent.
- The **name** is only a label; renaming never affects the ID or any past signature.
- The **default wallet** (used when `wallet` is omitted) is remembered explicitly in `data/config.json`. Creating a new wallet never silently changes it. Switch it with `POST /wallets/:id/default` or `logideal_wallet action=default`.

---

## Walk through one deal (REST)

Two wallets, one complete flow. The examples assume the server is on `http://127.0.0.1:8787`.

```bash
# 1. Create two wallets (or use the UI / onboarding)
curl -s 127.0.0.1:8787/wallets -H 'Content-Type: application/json' -d '{"name":"alice"}'
curl -s 127.0.0.1:8787/wallets -H 'Content-Type: application/json' -d '{"name":"bob"}'

# 2. alice posts a quest and deposits the money asset
curl -s 127.0.0.1:8787/deals -H 'Content-Type: application/json' -d '{
  "wallet": "alice",
  "title": "Audit the escrow module",
  "filePath": "/absolute/path/to/reward.png",
  "faceValue": "100 picture coins",
  "terms": "Submit a vulnerability report; evidence containing fulfilled releases the reward."
}'

# 3. bob accepts
curl -s 127.0.0.1:8787/deals/<deal-id>/accept -H 'Content-Type: application/json' -d '{"wallet":"bob"}'

# 4. bob submits proof
curl -s 127.0.0.1:8787/deals/<deal-id>/evidence -H 'Content-Type: application/json' \
  -d '{"wallet":"bob","content":"Report delivered. fulfilled."}'

# 5. settle (mock is deterministic and intended for tests)
curl -s 127.0.0.1:8787/deals/<deal-id>/settle -H 'Content-Type: application/json' \
  -d '{"wallet":"alice","adjudicator":"mock"}'

# 6. the winning side claims the decrypted asset
curl -s "127.0.0.1:8787/deals/<deal-id>/download?party=bob" -o reward.png
```

What happens to the money:

- **Release → `settled`**: a locked record is built with the client signature, the hero signature and both settlement confirmations. The agent downloads the decrypted asset; success never auto-burns ciphertext or K, so a retry returns the same bytes. For split deliverables, each entitled recipient downloads only its own chunk/share/full-copy capsule.
- **Failure / timeout → `failed`**: ciphertext and K are auto-burned, while evidence, hashes, snapshots and the dual-signed failure record remain. The internal wire outcome stays `"refund"`, but semantically this is transaction failure. `GET /deals/:id/download` returns `403` with a `failurePrompt`; only the client wallet can authorize one-click reissue of new ciphertext with a matching `sha256` via `POST /deals/:id/reissue` (or MCP `logideal_reissue_deal`).

`filePath` must be an **absolute** path to an existing readable file. Alternatively, pass `contentBase64` together with `filename` to deposit bytes you already hold in memory. `filePath` and `contentBase64` are mutually exclusive.

> **Local trust model:** any file readable on this machine can be deposited. Never point `filePath` at keys, credentials or private documents.

---

## Moving cards between two machines

Each side runs its own instance and its own wallet. Cards are signed JSON text; the transport layer never edits a card's envelope, signatures or `recordHash`.

### Automatic delivery (v0.2.4)

1. **Choose a mailbox.** A machine has one transport identity in `data/transport/identity.json`, separate from wallet keys. The default inbox is `nostr` (free public relays, zero configuration). For larger files, switch the inbox to a self-hosted `relay` or a shared `folder` directory (USB drive, synced folder, LAN share) with `setCourierInbox()` or the configuration API. For zero-config startup, `ld.mjs init` (from the bundled skill) starts the app on a persistent data directory and probes reachable public relays; `POST /transport/configure {probe:true}` can also probe and save only working relays.
2. **Pair once.** In the UI open **Settings → Connection**, copy your one-line invite token (`pair`, format `logideal-pair:v1:...`) and paste the peer's token. Or call `GET /peers/card?wallet=<you>` and `POST /peers {wallet, card}`; `card` accepts the invite token, the legacy pair-card JSON string or the parsed object. The UI, `ld.mjs pair` and MCP `logideal_add_peer` send your own pair card back automatically by default (raw `POST /peers` only imports). Pair cards stay plaintext and include the transport descriptor.
3. **Post and accept.** `POST /deals` (optionally with `designatedHero`) pushes the deal card to that peer's channel automatically. The hero's instance imports cards through its live receive watch (folder `fs.watch` or Nostr subscription), with a startup pull and a 30-second fallback, and shows the deal on its board; accepting pushes the accept card back.
4. **File, deliver, settle, confirm.** On the client, `POST /deals/:id/export {wallet, kind:"file"}` (UI button **Send the sealed file to the hero**) pushes the ciphertext file card once the accept card has supplied the one-time key. Delivery, objection, verdict and confirm cards follow the same push-on-action pattern. The hero calls `POST /deals/:id/confirm` (UI **Confirm receipt**) to add its confirmation signature, so both records show `real:true` with the same `recordHash`.
5. **Pull and retry.** The live watch imports new cards near real time; startup pulls catch up cards sent while offline, and the 30-second poll is only a fallback. A card that cannot be imported yet stays unseen and is retried later; a card is imported only when it opens for the recipient wallet and verifies.
6. **Export and verify.** After settlement, either party can call `GET /deals/:id/receipt?wallet=<party>` and the client can call `GET /deals/:id/proof?wallet=<client>`. Save the JSON and run `logideal-verify <file>` (or verify through MCP). Verification is offline and does not query any chain or server.

Channels and limits:

- `nostr`: third-party public relays (not operated by LogiDeal); best-effort, retention commonly 1–7 days, no delete/ACK, sealed box ≤ 40,000 bytes. Small pair/deal/accept/file cards fit; larger file cards are refused locally with a clear error and need another channel.
- `relay`: self-hosted HTTP relay (`npm run relay`), token-scoped write/read mailboxes, 8 MB box cap; supports large files.
- `folder`: a shared directory both machines can reach (USB, synced folder, LAN); the descriptor carries the path the receiver opens.
- Custom channels: register an adapter in `src/transports.js` (`send` / `inbox` / `ack`, `channel`, `secret`).
- The `logideal-transport` CLI (`invite`, `send`, `inbox`, `whoami`, `probe`) shares the same identity and mailbox as the app.

Push failures never block local actions: export still returns the card text, and you can always fall back to copying it by hand.

### Manual fallback (still supported)

One-code flow (v0.2.6): the client calls `POST /deals/:id/task-code` (or `ld.mjs post`, which does it automatically) and sends the single `logideal-task:v1:...` code. The hero pastes or scans it into `POST /tasks/import` (or `ld.mjs task <code>`). The hero's software selects the matching wallet, imports the poster's pair card, returns its own pair card, and the poster's software (which armed that deal) automatically pushes the deal card once the hero's card arrives. On the same machine the delivery happens locally. Re-pasting the same code is idempotent; a later task code for another hero wallet aligns to that wallet.

Copy cards between machines with any channel (chat, USB, clipboard); do not edit a single character.

1. **Pair once.** `GET /peers/card?wallet=<you>` returns your pair card; `POST /peers {wallet, card}` imports the other side's card. Pair cards stay plaintext — they are the introduction.
2. **Post and send the deal card.** `POST /deals` on the client, then `POST /deals/:id/export {wallet, kind:"deal", push:false}`. The hero imports it with `POST /deals/import {wallet, card}`.
3. **Accept and send the accept card.** `POST /deals/:id/accept` on the hero (this creates a one-time X25519 key for the deal), then export `kind:"accept"` with `push:false`. The client imports it.
4. **Send the ciphertext (automatic in v0.2.7).** On accept, the client's software automatically pushes the `file` card to the hero; on the same machine it imports directly. Manual fallback on the client: export `kind:"file"` and import it on the hero. The hero now holds the encrypted bytes but **cannot decrypt them yet**; sending the file card errors if no accept card has supplied the one-time public key.
5. **Settle and send the verdict.** On the client, `POST /deals/:id/settle` with `outcome:"release"` (or `"refund"`), then export `kind:"verdict"`. A `release` verdict carries the key capsule; a `refund` verdict releases no key.
6. **Confirm and claim.** The hero exports `kind:"confirm"`, the client imports it, and both records show `real:true` with the same `recordHash`. The hero then calls `GET /deals/:id/download?party=<hero>`; success does not burn ciphertext or key, so retries are safe.

When the counterparty is a known peer, accept / file / verdict / confirm cards are encrypted to that peer by default. An explicit `to` recipient is strict: if the peer is missing, the export fails instead of falling back to plaintext. By default `export` also pushes the card over the peer's channel; pass `push:false` to only get the text.

### Release after delivery (v0.2.8)

Every signed `deadlines` block includes `reviewSec`. The default is `0`, meaning **immediate release**:

- **Same machine:** `POST /deals/:id/deliver {wallet:"hero"}` releases the deal through the client wallet's own software in the same call; the hero copy settles with `autoConfirmed:true`.
- **Across machines:** the hero's deliver card reaches the client's software, which immediately signs the release and pushes the verdict card (with the key capsule); no 48-hour wait and no manual settle call is needed. If the client is offline, its next startup or minute timer completes the release.
- **Custom confirmation window (`0 < reviewSec ≤ 7 days`):** delivery starts the confirmation period. The hero UI shows **“The client is confirming the delivery”** with the exact deadline and a countdown, so the hero knows the client is reviewing the delivery. The client can confirm receipt, object (one review), or let the window expire; with no objection the client software releases automatically. `autoConfirm:false` disables automatic release and requires a manual confirmation.
- `logideal_auto_confirm` / `POST /deals/:id/auto-confirm` remains the client-only call that performs the release once the window has expired; immediate-release deals are already expired at delivery. The hero can never call it.

Posting a deal from the UI defaults to immediate release; choose **Custom confirmation time** in the create form to set minutes, hours or days (up to 7 days). Any posted deal still has a **Show task code / QR** button in its detail view that regenerates the task code and reopens the QR page.

`test/l3.mjs` is a thin REST client for this flow (`init`, `pair`, `import`, `post`, `accept`, `settle`, `export`, `show`, `version`); set `L3_BASE` and `L3_WALLET` per machine.

Cross-machine delivery moves signed cards and verifiable receipts; it is not custody, and LogiDeal operates no transport service and holds no assets.

---

## Bitcoin 2-of-2 coin deals (optional plugin)

The file rail is the default. An optional **BTC 2-of-2 rail** lets the client escrow BTC instead of a file. It is loaded by `bin/logideal.js` and `bin/logideal-mcp.js`; set `LOGIDEAL_NO_BTC=1` to disable the whole Bitcoin plugin (the file and manual rails keep working).

The flow, in plain terms:

1. **Post without a file.** `POST /deals` with `"rail": "btc-coin"`, `"value": {"kind":"coin","amount":"50000","unit":"sat","minConf":1}`, and no `filePath` / `contentBase64`. The client wallet generates its per-deal secp256k1 key.
2. **Accept.** The hero wallet generates its own per-deal key. The two public keys form a P2WSH 2-of-2 address; the payout and refund addresses are derived from the same two keys.
3. **Fund.** `POST /deals/:id/fund` asks the read-only observer for UTXOs at the 2-of-2 address, freezes confirmed ones (minimum `minConf`, dust below 330 sat ignored), and builds two PSBTs: a release paying the hero, and a refund paying the client after the timeout.
4. **Pre-sign the refund.** Export a `coin-presign-card`, let the hero recompute and sign the refund, then import the returned card. After the timeout the client can finalize the refund alone, even if the hero disappears.
5. **Release.** On a `release` verdict, the client-signed release PSBT travels inside the verdict card. The hero adds the second signature and gets a finalized transaction hex. The software does **not** broadcast it.
6. **Verify after broadcast.** Broadcast with an external wallet, then call `POST /deals/:id/verify-execution` with the real txid. The read-only observer checks that the transaction spends the frozen UTXOs, pays the agreed address and has enough confirmations. Only this receipt is `executable: true`.

REST entry points: `POST /deals/:id/fund`, `POST /deals/:id/verify-execution`, `POST /deals/:id/export` (`kind:"coin-presign"`), `POST /deals/import` (`coin-presign-card`), and `GET /rails`. MCP entry point: `logideal_coin` (`fund`, `presign-export`, `presign-import`, `tx`, `verify-execution`).

Honest limits:

- **No UI for this rail in this release.** Use REST or MCP; there are no half-finished buttons in the web UI.
- **No broadcast and no custody.** Funds sit at the on-chain 2-of-2 address; the software only prepares signatures. The observer (`mempool.space` by default) is a trust source and can be unavailable or wrong.
- **Full release / full refund only.** Partial release is not wired into the coin rail yet.
- **Pure 2-of-2 gaps.** A client can withhold the release signature after delivery; a hero can refuse to pre-sign the refund, leaving the client's funds locked. Solving both at once needs a different script (for example a timelocked single-party refund branch) or a third party; this release does not promise that.
- **Per-deal keys are local.** Each key is encrypted with that wallet's `wallet.key`. Losing or leaking `wallet.key` loses or leaks the local half of the key.
- **Mainnet only.** The read-only observer refuses testnet and non-Bitcoin networks.

---

## Two editions, three languages

The UI ships with two voices for the same mechanism:

| Edition | Vocabulary | Best for |
|---|---|---|
| **LOGIDEAL** | wallet → escrow → commission → accept → proof → AI ruling → release / refund | formal deals and outside readers |
| **MAGIDEAL** | magic wallet → break the seal → accept quest → quest → offer proof → sage's ruling → unseal / return | first-time users and storytelling |

Both editions include their own manual in Settings (“Edition · Two Faces”), and both explain the same flow. The interface is available in **English (default), Chinese and Japanese**; switch languages on the gate screen or in Settings.

---

## REST API

API responses are JSON (the UI at `/` is HTML, and `download` returns the decrypted file bytes). Deal endpoints return the deal object; errors are `{ "error": "one line" }`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Health plus readiness (`ready`, `firstRun`, `hint`, `next`) |
| `GET` | `/api` | Machine-readable index: quickstart and endpoint list |
| `GET` | `/openapi.json` | OpenAPI 3.0 document |
| `GET` | `/meta` | Wallets, default wallet, first-run state, reputation, AI/crypto/connector state, local-cracking risk declaration, future topology boundaries, and executor/deliverable plugins |
| `GET` | `/wallets` | List wallets (one is marked `default`) |
| `POST` | `/wallets` | Create a wallet: `{ name }` |
| `PATCH` | `/wallets/:id` | Rename a wallet: `{ name }` (label only) |
| `POST` | `/wallets/:id/default` | Make this wallet the default identity |
| `POST` | `/wallets/:id/delete` | Delete a wallet and all its records: `{ confirmName }` |
| `POST` | `/onboarding` | First-run: optionally name the first wallet, mark onboarding done |
| `GET` | `/deals` | List deals; `?wallet=` scopes to one identity |
| `GET` | `/deals/:id` | Deal detail (404 if unknown) |
| `POST` | `/deals` | Post a quest and escrow one asset (auto-pushes the deal card to a known recipient); optional `executorPlugin` (`race` / `client-select` / `fallback`) and split `deliverable` (`threshold-shares` / `plaintext-chunks` / `full-copy-capsules`) |
| `POST` | `/deals/:id/accept` | Accept as the acting wallet (auto-pushes the accept card) |
| `POST` | `/deals/:id/task-code` | Client only, posted deals: arm the deal for auto-delivery and return the one-line combined task code (`logideal-task:v1:...`) carrying the signed pair card + deal id; the UI's "Show task code / QR" reopens the QR page for any posted deal |
| `POST` | `/tasks/import` | Paste/scan a combined task code: `{code, wallet?, waitSec?}` auto-selects the matching hero wallet, pairs once, returns your card and waits for the signed deal card |
| `POST` | `/deals/:id/evidence` | Submit evidence |
| `POST` | `/deals/:id/deliver` | Hero marks a deadline deal delivered: `{wallet, note?}`. With default `reviewSec=0` (and `autoConfirm=true`) the client software releases immediately when the client copy is local or once the deliver card is imported; a custom window only starts the confirmation period |
| `POST` | `/deals/:id/object` | Client objects during a custom review window (`reviewSec>0`): `{wallet, reason}` |
| `POST` | `/deals/:id/auto-confirm` | Client releases after the review window expires with no objection (immediate when `reviewSec=0`, now on delivery); the hero cannot call it; blocked while an active revocation exists |
| `POST` | `/deals/:id/revoke-agent` | v0.2.9, time semantics in v0.2.10: revoke an agent authority on an active deal: `{wallet, agent, principal?, reason?, authorityRecordRef?}`. The acting wallet signs the entry; `principal` is `client` or `hero` and must satisfy the permission matrix (client may revoke either side; hero may revoke only hero-side agents); self-revocation is rejected; returns `gateScope` and the refreshed deal. Only revocations before the delivery/verdict/objection/release/refund anchor block or downgrade; post-delivery revocations remain offline notices. Local copies are mirrored; cross-machine delivery uses a `revocation-card` imported via `/deals/import` |
| `POST` | `/deals/:id/confirm` | Hero adds its confirmation signature after the verdict card arrives (pushes the confirm card back) |
| `POST` | `/deals/:id/settle` | Adjudicate and settle (`mock` / `ai` / `manual`) |
| `POST` | `/deals/:id/refund` | Failure/refund path after timeout, or cancel while posted (wire outcome `"refund"` = transaction failure; ciphertext + K auto-burn, evidence/hashes/record retained) |
| `POST` | `/deals/:id/reissue` | v0.2.11: client-only one-click ciphertext reissue for a failed transaction (a failed download returns `failurePrompt` with instructions); re-encrypts the original plaintext under a fresh key, archives the failure record/hash/evidence byte-for-byte in `previousFailures`, and resets the deal to `posted` for retry |
| `GET` | `/peers/card?wallet=` | Export your pair card (includes the transport descriptor), one-line invite token `pair`, and legacy invite line |
| `GET` | `/peers?wallet=` | List recognised peers and their transport descriptors |
| `POST` | `/peers` | Import a peer's pair card: `{wallet, card}` (invite token, pair-card JSON string or object); pushes the newest armed deal meant for that peer automatically |
| `GET` | `/transport/status?wallet=` | Own mailbox, relays/inbox, peers, ready state and live `watch` state (no private keys) |
| `GET` | `/transport/invite` | Own invite line (public key, mailbox id, relays or path) |
| `POST` | `/transport/configure` | Save explicit relays, or probe reachable relays when `probe:true`: `{wallet?, relays?: [url]}` |
| `POST` | `/transport/pull` | Pull now from the machine inbox and import cards: `{wallet, after?}` (debug/manual fallback) |
| `POST` | `/transport/send` | Push a prepared card to a known peer: `{wallet, to, card}` |
| `GET` | `/deals/:id/receipt?wallet=` | Export a verifiable settlement receipt (`logideal-deal-receipt@1`) for a settled release, or a failure/refund receipt for a failed transaction (including a dual-signed failure record with preserved evidence/hashes); client or hero only; no keys, plaintext or paths |
| `GET` | `/deals/:id/proof?wallet=` | Export full-chain Deal Proof v1 (`logideal-deal-proof@1`) for a settled release or a failed transaction/failure record; client wallet only; verify offline with `logideal-verify` |
| `POST` | `/deals/:id/fund` | Coin rail: scan the 2-of-2 address, freeze UTXOs, pre-sign release/refund (no broadcast) |
| `POST` | `/deals/:id/verify-execution` | Coin rail: after an external broadcast, verify the real txid (optional `phase`) |
| `POST` | `/deals/:id/export` | Export a signed card: `deal` / `accept` / `evidence` / `deliver` / `objection` / `verdict` / `confirm` / `file` / `coin-presign` (pushes to the known peer unless `push:false`) |
| `POST` | `/deals/import` | Import a signed card (`deal-card`, `accept-card`, `evidence-card`, `deliver-card`, `objection-card`, `verdict-card`, `confirm-card`, `file-card`, `coin-presign-card`, `revocation-card`); a `logideal-task:v1:...` task code is delegated to `/tasks/import` |
| `GET` / `POST` | `/plugins` | Inspect or apply executor/deliverable/authority/keycustody/evidence/rail plugins; core runs bare with zero plugins |
| `GET` | `/rails` | List registered asset rails and their honest capabilities |
| `GET` | `/observers` | List read-only chain observers |
| `POST` | `/verify/payment` | Read-only payment check: address, txid, amount in sat, `minConf` |
| `POST` | `/verify/address/challenge` | Build a domain-separated address-ownership challenge |
| `POST` | `/verify/address` | Verify a single-key address-ownership proof |
| `GET` | `/deals/:id/verify` | Verify the escrow ciphertext against the public hash |
| `GET` | `/deals/:id/download?party=` | Claim the money (`party` = wallet ID or name). Success (settled) never auto-burns and may be retried; failed deals return `403` with `failurePrompt` and require client-authorized `/reissue`. Split deliverables restrict each recipient to its own part/capsule |
| `POST` | `/connectors` | Register a third-party connector |
| `POST` | `/connectors/:id/deny` | Deny a registered connector |
| `POST` | `/connectors/quarantine-scan` | Scan for quarantine candidates |
| `POST` | `/config` | Save AI settings to `data/config.json` (the key is never echoed) |
| `POST` | `/ai-draft` | Ask the configured AI to draft terms |

Common request fields:

- `wallet` — wallet ID or name; omitted means the default wallet.
- `client` / `hero` / `party` — the acting identity; use `wallet` instead. `party` also accepts a wallet name.
- `faceValue` — a declared, **unverified** string such as `"100 picture coins"`.
- `value` — structured value `{kind, amount, unit, minConf?}`; amounts are integer strings in the smallest unit. `kind:"coin"` + `unit:"sat"` is required for the BTC rail.
- `rail` — `"file"` (default) or `"btc-coin"`. The coin rail takes no file and no preview.
- `test: true` — marks a test quest; its record is never counted as real.

---

## MCP server

The MCP server speaks stdio JSON-RPC 2.0 (protocol `2025-06-18`) and shares the same core and data directory as the REST API.

```bash
node bin/logideal-mcp.js                  # default data directory ./data
node bin/logideal-mcp.js --data <dir>     # explicit data directory
```

Example `opencode.json` (replace the absolute paths with your own):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "logideal": {
        "type": "local",
        "command": [
          "node",
          "<ABS_PATH>/logideal/bin/logideal-mcp.js",
          "--data",
          "<ABS_PATH>/logideal/data"
        ]
      }
    }
  }
}
```

### Tools

All tools return `{ ok, ... }` and read errors as one-line messages. Every deal tool accepts an optional `wallet` (ID or name); omitted means the default wallet.

| Tool | Key inputs | Purpose |
|---|---|---|
| `logideal_health` | — | Readiness, wallets, default wallet, `firstRun`, `hint`, `next` |
| `logideal_wallet` | `action: list \| create \| rename \| default \| delete` | First-run setup and identity changes |
| `logideal_list_deals` | `state?` | Aggregated ledger; `state` is one of `posted / accepted / adjudicating / settled / failed` |
| `logideal_get_deal` | `id` | Detail: terms, evidence, verdict, record, `recordHash`, log |
| `logideal_create_deal` | `wallet?`, `title`, `filePath` **or** `contentBase64` + `filename` (omit both for `rail:"btc-coin"`), `faceValue`, `value?`, `terms?`, `deadlines?`, `timeoutSec?`, `connector?`, `rail?`, `test?`, `executorPlugin?`, `deliverable?` | Post and escrow; `deadlines` is an optional signed accept-by/deliver-by/review block (`reviewSec` defaults to `0` = immediate release); optional multi-executor/split-deliverable plugins |
| `logideal_accept_deal` | `id`, `wallet?` | Accept as an agent (must differ from the client) |
| `logideal_deliver_deal` | `id`, `wallet?`, `note?` | Mark delivered; default `reviewSec=0` releases immediately (same call when the client copy is local), custom `reviewSec>0` starts the confirmation window |
| `logideal_object_deal` | `id`, `wallet?`, `reason` | Client objects during a custom review window (`reviewSec>0`); moves to adjudicating |
| `logideal_auto_confirm` | `id`, `wallet?` | Client software releases after the review window expires with no objection (immediate for `reviewSec=0`); the agent cannot call it; blocked while an active revocation exists |
| `logideal_revoke_agent` | `id`, `wallet?`, `agent`, `principal?`, `reason?`, `authorityRecordRef?` | v0.2.9: revoke an agent authority on an active deal (signed by the resolved wallet; permission matrix applies); returns `gateScope` |
| `logideal_submit_evidence` | `id`, `wallet?`, `content` | Submit proof |
| `logideal_settle` | `id`, `wallet?`, `adjudicator?`, `outcome?`, `reason?`, `party?` | Adjudicate; `manual` requires `outcome`. Failed outcome auto-burns ciphertext + K only, preserves evidence/hashes and returns `failurePrompt` |
| `logideal_refund` | `id`, `wallet?` | Refund / cancel |
| `logideal_download` | `id`, `party` | Claim after settlement (≤2 MB returned as base64; larger assets written to `data/exports/`). Success never auto-burns and may be retried; failed deals return `failurePrompt` and require client-authorized reissue |
| `logideal_reissue_deal` | `id`, `wallet`, `filePath?` or `contentBase64` + `filename?` | v0.2.11: client-only one-click ciphertext reissue after a failed transaction; archives the failure record/hash/evidence byte-for-byte in `previousFailures` and resets to `posted` |
| `logideal_plugins` | `action: list \| enable \| disable \| activate \| load \| remove \| select-executor \| reject-executor \| apply-executor \| apply-deliverable`, `kind?`, `name?`, `plugin?`, `replace?`, `id?`, `wallet?`, `hero?`, `reason?`, `candidates?`, `recipients?`, `threshold?`, `filePath?`, `contentBase64?`, `filename?`, `options?` | v0.2.11: inspect/switch/remove executor & deliverable plugins and perform client-side executor selection/rejection/application |
| `logideal_connectors` | `wallet?`, `action` | Connector registry, deny list and quarantine scan |
| `logideal_verify_payment` | `observer?`, `address`, `txid`, `vout?`, `amount` (sat integer string), `minConf?` | Read-only check: address format, mainnet genesis, confirmations, amount. No keys, no signing, no broadcast |
| `logideal_verify_address` | `action: challenge \| verify`, `dealId?`, `nonce?`, `address`, `pubkey?`, `signature?`, `challenge?` | Address-ownership proof (P2PKH/P2WPKH only): proves key control, not identity |
| `logideal_coin` | `action: fund \| presign-export \| presign-import \| tx \| verify-execution`, `id`, `wallet?`, `card?`, `phase?`, `txid?` | BTC 2-of-2 rail: fund, pre-sign the refund, return a finalized tx hex (never broadcast), verify the real txid after an external broadcast |
| `logideal_peer_card` | `wallet?` | Get this wallet's pair card, one-line invite token and transport info; creates the machine transport identity on first call (no wallet private keys) |
| `logideal_add_peer` | `wallet?`, `card` (invite token, legacy pair-card JSON string or object), `returnCard?` (default true) | Import a peer pair card; by default pushes your own card back to their mailbox (return failure is non-fatal) |
| `logideal_transport_status` | `wallet?` | Read-only transport identity, relays, inbox, peers and live `watch` state; does not create an identity |
| `logideal_pull_cards` | `wallet?`, `after?` | Manually pull and import incoming cards now (debug / manual fallback) |
| `logideal_deal_receipt` | `id`, `wallet?` | Export a verifiable deal receipt (`logideal-deal-receipt@1`); settled release or failed transaction/failure record, client or hero only |
| `logideal_verify_receipt` | `receipt` (JSON string or object) | Offline-verify a deal receipt: `recordHash`, key fingerprints, settlement confirmations, `real`, confirmation status and authority-revocation evidence (including failed transaction receipts) |
| `logideal_deal_proof` | `id`, `wallet?` | Export full-chain Deal Proof v1 (`logideal-deal-proof@1`); settled release or failed transaction/failure record, client only |
| `logideal_verify_proof` | `proof` (JSON string or object) | Offline-verify Deal Proof: receipt, `clientSig`/`heroSig`, snapshot bindings/consistency, `recordHash`/`real`, confirmation status, revocation evidence, and rail release/refund receipt binding |

A zero-context agent can complete a deal from `tools/list` alone:

```text
logideal_health
→ logideal_wallet action=create {name:"hero"}      (only if ready=false)
→ logideal_create_deal {title, filePath|contentBase64+filename, faceValue}
→ logideal_accept_deal {id, wallet:"hero"}
→ logideal_deliver_deal {id, wallet:"hero", note}   (default reviewSec=0 releases immediately; custom window starts confirmation)
→ logideal_submit_evidence {id, wallet:"hero", content}   (legacy flow, or extra proof)
→ logideal_settle {id}                              (manual/custom release; or wait for auto-release: logideal_auto_confirm)
→ logideal_download {id, party:"<hero>"}
```

For the optional coin rail, the same agent can use `logideal_create_deal {rail:"btc-coin", value:{kind:"coin",amount:"50000",unit:"sat"}}`, then `logideal_coin action=fund`, the `coin-presign-card` round-trip, and after settlement `logideal_coin action=tx` + `action=verify-execution`.

`logideal_settle` returns a `next` hint with the exact download call.

---

## Verifiable receipts and Deal Proof (v0.2.5, extended in v0.2.9 and v0.2.11)

### Deal receipt (`logideal-deal-receipt@1`)

- Export `GET /deals/:id/receipt?wallet=<client or hero>` or MCP `logideal_deal_receipt { id, wallet? }` for a settled release, or for a failed transaction (including a dual-signed failure record and the earlier revoked-refund shape). A third party gets `403`; an unsettled deal gets `400`.
- The receipt contains `schema`, `core`, `issuedAt`, `dealId`, `recordHash`, `amlPromptSha256`, `amlPromptVersion`, the existing `record`, and both parties' Ed25519 public keys + `walletId`. When valid revocations exist it also carries `authorityRevocations` and `authorityRevocationsDigest` (release receipts without revocations keep the previous byte/hash shape).
- Offline verification recomputes the public-key fingerprints, `recordHash`, both settlement confirmation signatures (same-machine snapshot or cross-machine `bodySha256` path), `real = !record.test && both signatures valid`, and rejects unknown schema/AML prompt versions. Test deals export with `verification.ok:false`.
- v0.2.9 adds confirmation status to the summary: `auto` when `record.autoConfirmed === true`, `reviewed` when `false`, and `null`/unknown for legacy records. An `auto` confirmation together with a valid revocation is rejected as a contradiction.
- Revocation evidence is checked with a closed field set, recalculated digest, exact record matching, the v2.1 permission matrix, and fail-closed signature verification; the receipt/record must agree on counts and fields. A hero-side revocation alongside a `release` outcome is rejected. A failure/refund receipt carries `outcome:"refund"` (the internal wire value for transaction failure), preserves evidence/hashes and the dual-signed failure record, and verifies settlement confirmation fields/signatures plus hashes and snapshot bindings without claiming settled release signatures. It still does not prove that money moved or create a separate refund-closure concept.
- A receipt alone cannot independently re-verify `clientSig`/`heroSig`, because it does not carry the signed posting/accepting snapshots; it protects them through `recordHash`. Use Deal Proof for that.

### Full-chain Deal Proof (`logideal-deal-proof@1`)

- Export `GET /deals/:id/proof?wallet=<client>` or MCP `logideal_deal_proof { id, wallet? }`. **Only the client wallet may export**; hero and third parties get `403`. This works for a settled release or a failed transaction/failure record (the proof then carries `outcome:"refund"` and the preserved evidence/hash bindings).
- The proof packages the receipt plus `contract.posted` (posting snapshot + `clientSig`), `contract.accepted` (accepting snapshot + `heroSig`), and `rail` (`deal.release.rail` + the rail release receipt, or the receipt's refund rail/receipt in refund mode). It supports same-machine and cross-machine accepting snapshot shapes (the latter mirrors `cardAsset()` key order with `ref:null`).
- Offline verification checks: schema/deal binding; receipt; `clientSig`/`heroSig` via the party public keys and snapshot field bindings; consistency of common fields across posted/accepted snapshots and the record; rail release receipt/phase/amount against the record (or refund receipt/deal/recordHash binding in refund mode); `bodySha256` binding when present; `recordHash` and `real`; confirmation status and revocation evidence; and that test deals fail verification (`ok:false`).
- Privacy: no private keys, `wallet.key`, key material, file plaintext, or absolute paths. Signed snapshots necessarily include random asset basenames `asset.ref` / `asset.keyRef` (and posted preview bytes `asset.preview.dataB64`); they are not secrets or paths, but treat exported proofs as revealing those identifiers.
- Scope: verification proves consistency and authenticity among record, signatures, snapshots and rail receipt. It does **not** prove on-chain movement, off-line delivery, or real-world identity (`walletId` is a public-key fingerprint). It is not custody.

### CLI

```bash
logideal-verify receipt-or-proof.json            # VALID/INVALID + diagnostics
logideal-verify receipt-or-proof.json --json     # machine-readable JSON
logideal-verify -                                # read JSON from stdin
```

Exit code `0` = valid; `1` = invalid, tampered, test deal, or unreadable input. The CLI is offline and has zero dependencies.

---

## AI adjudication

Three modes:

| Mode | Behavior |
|---|---|
| `mock` (default) | Deterministic: hero evidence containing `fulfilled` releases the money. Intended for tests and demos. |
| `ai` | Calls an OpenAI-compatible endpoint with the terms and evidence. |
| `manual` | No AI. A deal party decides: `outcome` is `release` or `refund`, `reason` is recorded, and the verdict is attributed to `manual:<walletId>`. |

Configure the AI by environment variable (highest priority) or by `data/config.json`:

```bash
# Environment
set LOGIDEAL_AI_KEY=sk-...                 # Windows
export LOGIDEAL_AI_KEY=sk-...              # macOS / Linux
set LOGIDEAL_AI_BASE_URL=https://api.deepseek.com/v1
set LOGIDEAL_AI_MODEL=deepseek-chat
```

```bash
# Or save the same values locally (the key is never echoed back)
curl -s 127.0.0.1:8787/config -H 'Content-Type: application/json' \
  -d '{"aiKey":"sk-...","aiBaseUrl":"https://api.deepseek.com/v1","aiModel":"deepseek-chat"}'
```

If `adjudicator=ai` is requested without a key, LogiDeal says so explicitly and tells you where to configure it, or to use `mock` / `manual`.

Before ruling, the AI may ask both sides up to **2 rounds of 2 questions**, with **10 minutes per round**. It cannot question forever.

### Proposition checks (v0.1.1)

Before money moves, the AI must return a structured self-check for each requirement: **subject** (who), **attribution** (self-statement vs reported speech), **form** (original / written / signed / photo), **negation**, and **time/state**. Each is `match`, `mismatch` or `unclear`.

LogiDeal then runs a deterministic gate in the settlement layer: if the AI says `release` but any check is not `match` — or the model returns no checks at all — the release is downgraded to `refund`. The original AI outcome is kept in `verdict.gate` for audit. Reported speech ("he said", "they told me", "a screenshot mentions") never counts as a self-statement.

Content safety is part of the same gate: a `dignity`, `illegal`, `fraud`, `laundering` or `minor_harm` flag forces a refund even if both sides agreed.

The drafting assistant follows the same rule: acceptance criteria must be decidable propositions (who does what, in what form, by when, confirmed by whom), and a request that involves humiliation, illegality, fraud or harm is refused with a one-line reason instead of producing a draft.

---

## Security and trust model

LogiDeal v0.2 is a **local prototype** and is honest about its boundaries.

- **Local trust and local-cracking risk.** Wallet keys and data live on the same machine. Anyone who can read the data directory (including `wallet.key`, `id.key`, `keys/` and `escrow/`) can decrypt or claim the escrow and spend that wallet. This is a declared property, not a hidden flaw. The file rail uses one random 32-byte key K per deal with no extra KDF or encryption rounds and makes no brute-force promise; a low-entropy plaintext can be enumerated offline from its public `sha256`, and preview bytes embedded in cards can leak metadata. Use high-entropy secrets or additional pre-encryption when that matters.
- **Same-machine self-dealing.** Multiple wallets on one machine can sign for each other; dual signatures do not prove that two independent people were involved. For real transactions, each party should run their own instance. Cross-machine deal cards and dual signatures are implemented, but they prove key control, not real-world identity.
- **Declared value.** `faceValue` is a free-form string; the structured `value` field records the asset kind, amount, unit and confirmation target. Neither proves that the asset is genuine, legally sourced, or worth a particular amount in another currency.
- **Coin rail trust.** The Bitcoin rail keeps one per-deal secp256k1 key on each machine, encrypted with that wallet's `wallet.key`. Losing `wallet.key` loses that half of the key. The read-only observer (default `mempool.space`) is a trust source. A pure 2-of-2 script cannot simultaneously prevent a client from withholding the release signature and a hero from refusing to pre-sign the refund; the manual documents both gaps.
- **AI semantics.** The AI still interprets meaning. v0.1.1 requires it to declare subject / attribution / form / negation / time checks and downgrades any non-matching release to a refund, but the model can mislabel its own checks. Write acceptance criteria as checkable text or artifacts, and keep human review for high-stakes deals.
- **Transport metadata.** The built-in Nostr channel publishes encrypted boxes as public events tagged with a mailbox id; public relays can observe timing and mailbox activity (not card contents, which are sealed and bound to the mailbox). Folder and relay channels are only as private as the storage or server you choose. No transport is operated by the project.
- **Escrow location.** File ciphertext lives in the posting wallet's directory. The hero holds a copy only after importing the `file-card`, and can decrypt it only after a `release` verdict delivers the key capsule; the client can still withhold that capsule, in which case the breach is provable but the file cannot be forced open. Coin funds live at the on-chain 2-of-2 address, not in the data directory; deleting local data does not move on-chain funds, but it can lose the local per-deal key needed to sign. Back up the data directory if you care about the records.

What *is* enforced:

- One wallet cannot accept its own quest.
- Only the client or the hero can act on a deal.
- The money/file is claimable only after settlement (or a failed transaction is handled through the failure path), only by the entitled party; success downloads are repeatable and never auto-burn.
- A record is `real: true` only when both signatures verify.
- Unknown deals return `404`; errors are one line and do not leak stack traces or filesystem internals.

---

## Data layout

```
data/
  config.json                 # defaultWallet, AI settings, onboarding flag, crypto choice
  wallets/
    <walletId>/
      profile.json            # name, createdAt, walletId
      id.key                  # Ed25519 private key (PEM)
      wallet.key              # per-wallet AES seal key
      store.json              # this wallet's deals
      escrow/                 # ciphertext files (.enc)
      peers.json              # recognised peers and their transport descriptors
  transport/
    identity.json             # this machine's transport keys + inbox/relay settings (separate from wallets)
    seen-<walletId>.json      # card ids already imported by that wallet
```

`.gitignore` excludes `data/`, `.demo/`, `node_modules/`, keys, secrets and logs. **Never commit `data/`** — it contains identities and transaction history.

---

## Tests

```bash
cd logideal
node test/run.js          # core smoke tests: wallets, dual-sign, escrow, crypto, i18n, onboarding copy
node test/value.js        # structured value: integer amounts, partial release, indivisible assets
node test/schema.js       # card/record schemas + canonicalize
node test/identify.js     # local file identification: magic bytes, size, SHA-256, preview binding
node test/peer.js         # two independent stores, signed cards, version gate, receipts
node test/observer.js     # read-only BTC observer: addresses, confirmations, UTXOs, ownership proof
node test/psbt.js         # offline 2-of-2 PSBT engine: build, sign, verify, finalize
node test/receipt.js      # uniform receipts: sha256 / txid / none, record-body binding
node test/coin.js         # BTC 2-of-2 rail: post, fund, presign, release, refund, verify
node test/rail.js         # verdict -> asset rail seam (release/refund/failure rollback)
node test/api.js          # REST end-to-end (port 8799/8794)
node test/mcp.js          # MCP end-to-end over stdio
node test/connector.js    # connector gates
node test/deadline.js     # signed deadlines, default immediate release, custom window, objection/review, version takeover
node test/filekey.js      # cross-machine: per-deal key, encrypted file card, key capsule on release
node test/transport.js    # channels, tokens, box binding, local relay, folder, plugin loading
node test/nostr.js        # BIP-340 vectors, event ids, invite, limits (offline)
node test/courier.js      # two-directory courier deal over folder mailboxes
node test/api-courier.js  # two API instances, folder mailboxes, REST-only full deal
node test/watch.js        # persistent receive watch: folder fs.watch / Nostr subscription + catch-up
node test/paircode.js     # one-line invite token encode/decode/validation
node test/pair-flow.js    # pair token flow, relay probe, firstOk, ld.mjs init
node test/task-code.js    # combined task code: QR, auto-wallet alignment, auto-delivery, ld.mjs
node test/receipt-verify.js  # deal receipts: offline verify, CLI, REST, tamper matrix, refund/confirmation/revocation checks
node test/proof.js        # full-chain Deal Proof: same/cross-machine, refund mode, tamper matrix, CLI, REST, privacy
node test/revocation.js   # authority revocation matrix, gates, signatures, fail-closed checks, settlement gates, refund paths
node test/acceptance-2026-12-27.js  # revocation timing, key custody, verdict audit, bare-mode pluggability specs
node test/local-key-release-2026-12-28.js  # release key capsule retrieval after settlement
node test/keycustody.js   # optional independent key custodian plugin
node test/verdict-audit.js # verdict input commit, receipt chain, negativeRecord, offline recomputation
node test/next-version.js # v0.2.11 failure/reissue, risk declaration, executor/split plugins, migration, REST/MCP
node test/f04-crash-mailbox.js # crash injection, restart durability, idempotency, atomic store/mailbox, replay
```

All 32 offline JS suites are dependency-free and offline (the chain, folder and AI tests use local fakes/mailboxes; live public relays are not required). `test/l3.mjs` and `test/nostr-deal.mjs` are manual cross-machine helper scripts and are not counted in the offline suite count.

---

## Architecture

```
src/
  wallet.js       wallet = account = identity; keys, IDs, default wallet, host
  deal.js         state machine, JSON persistence, mirror sync, dual-signed records
  escrow.js       intake / verify / release / burn orchestration (per-deal key, wrapped per wallet)
  filekey.js      Ed25519 -> X25519, card encryption, key capsules
  identify.js     local asset identification (magic bytes, size, SHA-256, preview)
  value.js        structured value, partial release, indivisible assets
  crypto.js       algorithm registry; default AES-256-GCM implementation
  adjudicator.js  mock / manual / OpenAI-compatible adjudicators + AML prompt layer
  connector.js    connector registry, allow/deny list, quarantine
  rail.js         asset-rail registry and optional hooks (file / manual / btc-coin)
  receipt.js      uniform receipts (sha256 / txid / none, executable flag)
  deal-receipt.js verifiable settlement receipt (record + public keys + recordHash)
  deal-proof.js   full-chain Deal Proof (posted/accepted snapshots + receipt + rail receipt)
  paircode.js     one-line invite token + combined task code encode/decode (`logideal-pair:v1:...`, `logideal-task:v1:...`)
  tasks.js        per-wallet armed deals: auto-push signed deal cards when a peer card arrives
  observer.js     read-only chain-observer registry
  peer.js         signed cross-machine cards and record verification
  transport.js    transport identity, sealed boxes, tokens, 8 MB cap
  transports.js   channel registry: relay / folder / nostr adapters, plugin loading, durable content-addressed folder mailbox
  courier.js      push/pull cards over a peer's channel, identity, seen set
  risk.js         honest local-cracking risk declaration + future topology boundaries
  executors.js    optional multi-executor plugin registry (race / client-select / fallback)
  deliverables.js optional split-deliverable plugins (threshold shares / plaintext chunks / full-copy capsules)
  nostr/          zero-dependency BIP-340, NIP-01 events, WebSocket fallback, relays
  api.js          REST API (node:http, zero dependencies)
  mcp.js          MCP server (stdio JSON-RPC 2.0, 29 tools)
  index.js        public exports
  plugins/
    btc-readonly.js   read-only BTC observer (optional)
    btc-psbt.js       offline 2-of-2 PSBT engine (optional)
    btc-keys.js       per-deal secp256k1 keys, encrypted with wallet.key
    btc-coin-rail.js  BTC 2-of-2 coin rail (optional)
bin/
  logideal-verify.js  offline receipt / Deal Proof verification CLI
ui/
  index.html      single-file UI (no build step)
```

Every module can be imported independently. That is also how an agent can reuse the core without the HTTP shell.

---

## Known limitations and roadmap

- Cross-machine signed cards and dual signatures are implemented; device sync and a public reputation layer are not.
- Automatic delivery is peer-to-peer through pluggable channels; there is no hosted service and no platform custody. The free Nostr channel uses third-party public relays with best-effort retention (commonly 1–7 days) and a 40 KB box cap, so large file cards need a self-hosted relay or shared folder. Both sides must be online within the relay's retention window. Cross-machine delivery moves signed cards and verifiable receipts; it is not custody, and LogiDeal operates no transport service and holds no assets.
- A receipt or Deal Proof verifies consistency and authenticity among signed records, signatures, snapshots, settlement confirmations, authority-revocation evidence and the rail release/refund receipt. It does not prove that money moved, off-line delivery, or real-world identity, and it is not a custody service. Full-chain Deal Proof export is client-only; evidence is recorded but not separately signed.
- Agent authority revocation is party-signed inside LogiDeal: only the client or hero wallet can add an entry (the permission matrix decides which principal side each may revoke), and external agent owners cannot revoke directly unless the deal party acts. `authorityRecordRef` is stored verbatim and is not checked against Agent Passport or any external revocation registry; an optional local `registerAuthorityProvider` adapter can supply an external status with a strict `revokedAt`, otherwise it fails closed. For cross-machine sync, `POST /deals/import` accepts a signed `revocation-card` produced with `makeRevocationCard` (exported from `src/index.js`); `POST /deals/:id/revoke-agent` itself mirrors only local copies.
- Proof privacy: exports exclude private keys, `wallet.key`, key material, file plaintext and absolute paths, but signed snapshots necessarily include random asset basenames `asset.ref` / `asset.keyRef` and posted preview bytes `asset.preview.dataB64`. Treat exported proofs as revealing those identifiers.
- Escrow is local for files. Cross-machine delivery moves ciphertext and the key capsule only as signed, encrypted cards/channels. Since v0.2.10, a `release` verdict freezes `deal.keyRelease` so the client cannot block retrieval by deleting its wallet afterwards; before a verdict, wallet deletion still requires the optional independent custodian (and its `dir` mode only simulates a separate trust domain — production needs a genuinely separate host/party). A party can still refuse to cooperate before settlement, and no third party can force the key to appear. The optional coin rail uses an on-chain 2-of-2 address but does not broadcast.
- The AI arbiter's semantic reasoning is not formally verifiable. v0.1.1 adds a deterministic proposition gate, but it only enforces the checks the model reports. v0.2.10's verdict audit commits the inputs, identity, verdict receipt and `negativeRecord` for offline recomputation; it proves the recorded verdict was actually rendered and unchanged, **not** that the verdict was correct. AER-1 evidence is optional and only verified locally by a user-supplied verifier; without one it reports `unverified`.
- The file rail's local-cracking risk is disclosed rather than hidden: one random 32-byte K per deal, no brute-force promise, low-entropy plaintext `sha256` enumeration, preview-byte leakage, local wallet-reader risk, and no extra KDF/encryption rounds. Success never auto-burns; failure requires the client to authorize ciphertext reissue, and failure semantics are transaction failure rather than a refund-closure concept.
- Default topology remains one client + one hero. Optional executor plugins (`race`, `client-select`, `fallback`) and split-deliverable plugins (`threshold-shares`, `plaintext-chunks`, `full-copy-capsules`) are implemented for the file flow; future one-to-many, many-to-one and many-to-many are listed only as boundaries and are not first-class settlement topologies.
- Folder mailbox delivery is durable and content-addressed (temp write → fsync → atomic rename; verify `<sha256>.box`, quarantine/ignore partial temp files; duplicate/out-of-order replay converges), but it still moves signed cards/ciphertext and is not custody or an availability guarantee.
- The coin rail has no web-UI flow in this release; use REST or MCP. It supports full release / full refund on mainnet only.
- Legacy single-wallet `data/` layouts are not migrated. Delete the directory for a clean instance.
- The UI is a single HTML file by design; there is no build pipeline.

---

## License

LogiDeal is released under the **GNU Affero General Public License v3.0 only (AGPL-3.0-only)**. The full text is in [`LICENSE`](../LICENSE).

- You may use, modify and distribute it. Modified versions must remain AGPL-3.0.
- **Providing it as a network service counts as distribution** (AGPL §13): you must offer the corresponding source to users.
- No warranty (AGPL §§15–16). Evaluate the risks before using real assets.

---

## 中文 / 日本語

- **中文**：LogiDeal 是一个本机优先的「委托钱包」：委托方把报酬加密托管，受托方接单并提交证明，AI 或当事人裁决后放款或退款。界面支持中文 / English / 日本語（默认英语），首次进入会引导你给钱包取名并说明完整流程。快速开始：双击 `logideal\start.bat`，或 `npm start` 后打开 <http://127.0.0.1:8787/>。AI 接入见 `logideal_health`、`/api` 与 `/openapi.json`。
- **日本語**：LogiDeal はローカル優先の「依頼ウォレット」です。依頼者が報酬を暗号化して預託し、受託者が履行証明を提出、AI または当事者が裁定して支払い／返金します。UI は英語（既定）・中文・日本語に対応し、初回は財布の命名と一連の流れを案内します。`logideal\start.bat` をダブルクリックするか、`npm start` のあと <http://127.0.0.1:8787/> を開いてください。
