# LogiDeal REST API Cheatsheet (v0.2.11)

All bodies are JSON. `wallet` accepts a wallet id or wallet name; omit it to
use the default wallet. Errors are `{ "error": "..." }` with HTTP 400/403/404.

## Health and Wallets

| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| GET | `/health` | — | `{ ok, version, wallets, defaultWallet, ready, hint }`. `ready:true` requires at least two wallets (same-machine flow). A single-wallet machine is fine for a cross-machine party. |
| GET | `/wallets` | — | Array of `{ walletId, short, name, createdAt, default }`. |
| POST | `/wallets` | `{ name }` | Create a wallet; returns `{ walletId, name, ... }`. |
| POST | `/wallets/:id/default` | `{}` | Set the default wallet. |

## Pairing and Transport

| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| GET | `/peers/card?wallet=` | — | Lazily creates the transport identity if missing. Returns `{ wallet, card, pair, invite, transport:{ kind, mailboxId, relays, path } }`. `card` is a JSON string (pair-card); `pair` is the same card as a one-line invite token (`logideal-pair:v1:...`). |
| POST | `/peers` | `{ wallet, card }` | Import the peer pair card. `card` accepts the one-line invite token, the legacy pair-card JSON string, or the parsed object. If this wallet has armed undelivered deals, the matching newest one is auto-pushed to the new peer. Returns `{ ok, walletId, name, isNew, transport, dispatched? }`. |
| GET | `/peers?wallet=` | — | `{ ok, wallet, peers:[{ walletId, name, transport }] }`. |
| GET | `/transport/status?wallet=` | — | `{ ok, wallet, ready, identity:{ pub, mailboxId }, relays, inbox, peers, watch }`. Read-only; does not create an identity. `watch` reports the live receive watcher. |
| POST | `/transport/configure` | `{ wallet?, probe?: true\|false, relays?: [url] }` | Save explicit relays, or (when `probe:true`) probe reachable relays and keep the working ones. Does not probe unless called. |
| POST | `/transport/pull` | `{ wallet, after? }` | Manual pull (debug only). Normal flow receives through the live watch (folder `fs.watch` / Nostr subscription) plus startup pull; a 30-second poll is only a fallback. |
| POST | `/transport/send` | `{ wallet, to, card }` | Push an already-produced card string to a peer (manual resend). |

### Channels

- The default inbox is `nostr`: public relays listed on the transport identity,
  sealed box limited to 40,000 bytes, no ACK or delete, and relay retention
  commonly 1–7 days.
- `folder`: a directory both machines can read (`inbox.kind = "folder"`, `path`).
  Suitable for large files, LAN, or synced folders.
- Prefer `ld.mjs init` (or `POST /transport/configure { probe: true }`) so only
  reachable relays end up in the pair card. Manual relay setup before creating
  the identity:

  ```
  node bin/logideal-transport.js invite --data <data-dir> \
    --relay wss://relay.nostr.net --relay wss://relay.fountain.fm --no-probe
  ```

  This creates `transport/identity.json` with only those relays.
- Switch the inbox to a shared folder (before generating pair cards) from the
  app directory:

  ```
  node --input-type=module -e "import { setCourierInbox } from './src/courier.js'; console.log(JSON.stringify(setCourierInbox('<abs data dir>', { kind:'folder', path:'<shared dir>' })))"
  ```

## Deals

| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| GET | `/deals?wallet=` | — | Array of deals visible to the wallet (own deals plus designated posted deals). |
| GET | `/deals/:id?wallet=` | — | Full deal copy. |
| POST | `/deals` | `{ wallet, title, terms, faceValue?, filePath? \| (filename + contentBase64), designatedHero?, pushTo?, deadlines?, rail?, executorPlugin?, deliverable? }` | Client posts. `filePath` must be absolute. `deadlines = { acceptBy, deliverBy, reviewSec, objectionSec, deliveryGraceSec, autoConfirm }` (ISO date strings and seconds). `reviewSec` defaults to `0` = release immediately on delivery; use `0..604800` (max 7 days, 0 = immediate), `autoConfirm` defaults to `true`. Optional v0.2.11 plugins: `executorPlugin` (`race` / `client-select` / `fallback`) and split `deliverable` (`threshold-shares` / `plaintext-chunks` / `full-copy-capsules`). Auto-pushes the deal card to `designatedHero` (or `pushTo`). Returns deal fields plus `push`. |
| POST | `/deals/:id/accept` | `{ wallet }` | Hero accepts. Auto-pushes the accept card to the client; the client then automatically pushes the encrypted file-card back (or, on the same machine, the ciphertext is imported into the hero wallet directly). Returns the deal plus `push`. |
| POST | `/deals/:id/task-code` | `{ wallet }` | Client only, posted deals only. Arms the deal for auto-delivery and returns `{ dealId, wallet, title, hero, armedAt, pair, code }`. `code` is the combined one-line task code (`logideal-task:v1:...`) carrying the signed pair card + deal id; `pair` is the ordinary pair invite token. Sending this one code to the hero is enough: no separate invite paste is needed. The UI exposes the same call as "Show task code / QR" on any client-owned posted deal, so the QR page can be reopened later. |
| POST | `/tasks/import` | `{ code, wallet?, waitSec? }` | Paste/scan a combined task code. Auto-picks the matching local wallet (explicit `wallet` → token `hero` if local → existing non-client copy → default non-client wallet), imports the poster pair card, auto-returns this wallet's pair card, and waits up to `waitSec` (default 20, clamp 0–60) for the signed deal card. Returns `{ ok, dealId, wallet, walletName, peer, returned, delivered, waitedSec, deal }`. `POST /deals/import { card, wallet?, waitSec? }` also recognizes task codes and delegates here. |
| POST | `/deals/:id/export` | `{ wallet, kind: "file" \| "deal" \| "accept" \| "deliver" \| "verdict" \| "confirm" \| ..., push?: false, to? }` | Generates a signed card and, unless `push:false`, pushes it to the peer. Since v0.2.7 `kind:"file"` is pushed automatically when the accept card arrives (and imported locally on the same machine); this endpoint remains for resends and manual fallback. |
| POST | `/deals/:id/deliver` | `{ wallet, note? }` | Hero marks the deal delivered (starts the client confirmation window: deadline = delivery time + `reviewSec`). Auto-pushes the deliver card. When `reviewSec=0` (default) and `autoConfirm=true`, the client software releases immediately: same-machine on this call if the client copy is local; cross-machine as soon as the deliver card is imported (or on the client's next startup/timer). Returns the caller's refreshed deal. |
| POST | `/deals/:id/object` | `{ wallet, reason }` | Client objects during a custom review window (`reviewSec>0`); moves the deal to adjudicating. Auto-pushes the objection card. With `reviewSec=0` the window is already over at delivery, so objections are rejected. |
| POST | `/deals/:id/auto-confirm` | `{ wallet }` | Client-side release after the review window expires with no objection; immediate when `reviewSec=0`, or at `review.deadline + 0` for a custom window. Only the client wallet may call it; requires `autoConfirm=true`. The hero cannot force a release. Blocked while an active authority revocation exists. |
| POST | `/deals/:id/revoke-agent` | `{ wallet, agent, principal?, reason?, authorityRecordRef? }` | v0.2.9, time semantics in v0.2.10: revoke an agent authority on an active (`accepted`/`adjudicating`) deal. The acting wallet signs the entry; request `pub`/`sig` are ignored. `principal` is `client` or `hero` (default inferred from wallet role) and follows the core permission matrix: client wallet may revoke hero-side or client-side agents (agent must differ from `by`); hero wallet may revoke only hero-side agents. Self-revocation is rejected; duplicate `(agent, principal)` returns 409. Returns `{ ok, gateScope, deal }`; local copies are mirrored. Only revocations before the earliest delivery/verdict/objection/release/refund anchor block or downgrade; post-delivery revocations are kept as offline notices. `authorityRecordRef` is stored verbatim, never verified (an optional local authority provider may supply `revokedAt` and fails closed otherwise). Cross-machine delivery uses a signed `revocation-card` imported via `/deals/import`. |
| GET | `/deals/:id/verdict-audit` | — | v0.2.10: exported verdict audit chain — pre-verdict `inputCommit`, independent `verdictReceipt` with `negativeRecord`, signer identity, and offline `verifyVerdictChain` result. Also MCP `logideal_verdict_audit`. |
| GET / POST | `/plugins` | `POST`: `{ kind, name?, action?, ... }` | v0.2.10/v0.2.11: inspect/activate/disable/enable/remove/load pluggable registries (`authority`, `keycustody`, `evidence`, `rail`, `executor`, `deliverable`); core runs bare with zero plugins. Executor actions include `race`, `client-select`, `fallback`; deliverable modes include `threshold-shares`, `plaintext-chunks`, `full-copy-capsules`. |
| POST | `/deals/:id/settle` | `{ wallet, adjudicator:"manual", outcome:"release"\|"refund", reason, party: wallet }` | Client or hero settles. Auto-pushes the verdict card (release includes the key capsule). A failed outcome auto-burns ciphertext + K only, preserves evidence/hashes and the dual-signed failure record, and returns `failurePrompt`. Wire `outcome:"refund"` means transaction failure. Returns the deal plus `push`. |
| POST | `/deals/:id/confirm` | `{ wallet }` | Hero confirms after the verdict card arrives, completing the record (`real:true`), and pushes the confirm card to the client. Returns `{ dealId, recordHash, real, push }`. |
| GET | `/deals/:id/download?party=` | — | Success (`settled`) returns 200 with decrypted bytes for the hero (or each entitled split recipient's own part/capsule) and never auto-burns; repeated calls stay byte-identical. Before settlement expect 403. Failed deals return 403 with `failurePrompt`; only the client wallet can authorize `/deals/:id/reissue`. |
| POST | `/deals/:id/reissue` | `{ wallet, filePath? \| contentBase64 + filename }` | v0.2.11: client-only one-click ciphertext reissue after a failed transaction (a failed download returns `failurePrompt` with instructions); plaintext must match the originally signed `sha256`; archives the failure record/hash/evidence byte-for-byte in `previousFailures` and resets the deal to `posted` for retry. |
| GET | `/deals/:id/receipt?wallet=` | — | `{ ok, receipt, verification }` for a settled release, or a failure/refund receipt for a failed deal (including a dual-signed failure record and earlier revoked-refund shape; client or hero only; 403 otherwise). Schema `logideal-deal-receipt@1`: record + party public keys + recordHash; v0.2.9 adds confirmation status, revocation evidence/digest, and refund conclusions; v0.2.11 supports failed transaction receipts. No private keys, plaintext or local paths. |
| GET | `/deals/:id/proof?wallet=` | — | `{ ok, proof, verification }` full-chain Deal Proof (`logideal-deal-proof@1`): signed posted/accepted snapshots + receipt + rail release receipt, or failure/refund record bindings (`outcome:"refund"` = transaction failure). Client wallet only (hero/third party 403). Verify offline with `logideal-verify` or MCP. |

Imports also accept `revocation-card` envelopes via `POST /deals/import { wallet, card }` (idempotent per `(agent, principal)`; requires an active deal and a registered peer).

## Push Result Shape

`push` is `null` only when `push:false` was requested; otherwise:

```
{ ok: true|false, to: "<walletId>", transport: "nostr"|"folder"|..., bytes: N, ref: "...", duplicate: false, error?: "..." }
```

If `push.ok` is false, the local action still happened (the card was signed and
saved). Use `resend --kind <kind>` after fixing connectivity.

## Common Errors

- `403 forbidden: money is downloadable only after settle (hero) or fail (client)` — normal before the verdict.
- `403 forbidden: transaction failed; ciphertext and key K were auto-burned...` plus `failurePrompt` — failed deal; only the client wallet can authorize `/deals/:id/reissue` (or MCP `logideal_reissue_deal`). Success downloads never auto-burn and may be retried.
- `only the hero can confirm this deal` or `only the client can export the file card` — wrong wallet or role.
- `deal is accepted, cannot take a delivery` (and similar) — out-of-order step.
- `channel max ... box ...` — sealed box exceeds 40 KB on Nostr; use folder or relay, configured before pair cards are exchanged.
- `timed out waiting ...` — the peer has not acted yet or its API is stopped; keep the API running on both sides. The live watch imports cards near real time (startup pull covers offline time; 30 s poll is only a fallback).

## Offline verification

- `logideal-verify <receipt-or-proof.json> [--json]` (or `-` for stdin) auto-detects
  `logideal-deal-receipt@1` / `logideal-deal-proof@1`; exit 0 valid, 1 invalid.
- MCP: `logideal_deal_receipt {id, wallet?}`, `logideal_verify_receipt {receipt}`,
  `logideal_deal_proof {id, wallet?}`, `logideal_verify_proof {proof}`,
  `logideal_revoke_agent {id, wallet?, agent, principal?, reason?, authorityRecordRef?}`,
  `logideal_verdict_audit {id, wallet?}`, `logideal_reissue_deal {id, wallet, ...}`,
  `logideal_plugins {action, ...}`.
- v0.2.9 receipt/proof summaries include `confirmation` (`auto` / `reviewed` /
  unknown legacy) and `authorityRevocations` counts (`count`, `validCount`,
  `signedCount`); refund receipts include `refund` and `outcome:"refund"`.
- v0.2.10: revocations are evaluated against the earliest delivery/verdict/objection/release/refund
  anchor (post-delivery revocation never downgrades release; pre-delivery still blocks/downgrades).
  A `release` verdict freezes `deal.keyRelease` so client wallet deletion cannot block retrieval.
  Verdict audit commits inputs/signer before rendering, emits an independent receipt plus mandatory
  `negativeRecord`, and supports offline recomputation — it proves the rendered verdict was not
  altered, not that the verdict was correct.
- v0.2.11: only failed transactions auto-burn ciphertext+K; successful downloads
  never auto-burn and may be retried. Failure returns `failurePrompt`; only the
  client wallet can authorize one-click reissue (`/deals/:id/reissue`,
  `logideal_reissue_deal`). Old contracts migrate capabilities/metadata on load
  without changing signatures/snapshots/recordHash. Optional executor and
  deliverable plugins are switchable/removable and keep raw threshold shares
  local. Local-cracking risk is declared (per-deal random 32-byte K, no
  brute-force promise, low-entropy plaintext sha256 enumeration, preview-byte
  leakage, local wallet-reader risk, no extra rounds); one-to-many/many-to-one/
  many-to-many remain future boundaries.
- A valid receipt/proof confirms consistency of signed records, settlement
  confirmations, revocation evidence and rail receipt; it does not prove that
  money moved, off-line delivery, or real-world identity. Test deals export with
  verification `ok:false`.
