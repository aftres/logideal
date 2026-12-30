---
name: logideal-deal
description: Operate a LogiDeal deal end to end as client or hero — since v0.2.11 only failed transactions auto-burn ciphertext+key K, successful downloads never auto-burn and may be retried, a failed deal returns a failurePrompt and only the client wallet can authorize one-click ciphertext reissue, and optional executor/deliverable plugins add race/client-select/fallback multi-executor and k-of-n threshold-shares/plaintext-chunks/full-copy-capsules split modes while old contracts migrate on load; since v0.2.10 revocation only governs actions after revocation (post-delivery revocation never downgrades release; release freezes the key capsule so client wallet deletion cannot block retrieval; verdicts are auditable with pre-verdict input commit, signer identity, negativeRecord and offline recomputation), since v0.2.9 a deal party can revoke an agent authority on an active deal (signed locally), since v0.2.8 delivery releases immediately by default (reviewSec=0) or after an optional custom confirmation window, and v0.2.7+ sends the encrypted file-card automatically when a hero accepts; one combined task code auto-pairs the matching wallet and delivers the deal (pair-card invites still work); posted deals can reopen their task code/QR; post, accept, deliver, settle, confirm, verify recordHash and download. Use when the user asks to run, accept, revoke an agent authority on, audit the verdict of, reissue a failed deal, apply plugins, or verify a LogiDeal deal, pastes or scans a LogiDeal task code or pair card, or works with this repo or a LogiDeal release.
---

# LogiDeal Deal Operator

A LogiDeal deal is a two-party signed record: **client** and **hero**.
This skill drives a running LogiDeal app through its local REST API using the
bundled helper `scripts/ld.mjs`. Every command prints one JSON line with an
`ok` field. Never hand-write card JSON or call low-level card endpoints unless
the user explicitly asks.

## Hard Rules

1. **One task code per deal replaces the separate invite paste (v0.2.6).**
   `ld.mjs post` returns a combined task code (`code` field,
   `logideal-task:v1:...`) that carries the signed client pair card plus the
   deal id, and arms that deal in the client wallet. Send that one line to the
   hero. The hero runs `ld.mjs task '<code>' [--wait-sec 30] [--accept]`
   (or pastes/scans it in the UI): the app auto-selects the matching local
   wallet (explicit wallet → designated hero wallet if local → existing hero
   copy → default non-client wallet), imports the client pair card, pushes its
   own pair card back automatically, and waits for the client's software to
   push the signed deal card. The client never has to paste anything, and a
   later deal aimed at another wallet aligns to that wallet automatically.
   Same-machine dual-wallet delivery is local. The older pair-card invite flow
   below still works for pre-pairing and fallback (`logideal-pair:v1:...`).
   Never run a task code on the client wallet that issued it. After the hero
   has the deal card, continue with accept/settle as usual (or let `--accept`
   take it immediately). `ld.mjs task-code <dealId>` reprints a task code for
   an already posted deal; `ld.mjs pair '<task-code>'` also delegates to the
   same one-paste flow.
2. **Pair cards still work once per side.** `ld.mjs pair-card` returns a
   one-line invite token (`pair` field, `logideal-pair:v1:...`). After the
   other side imports it with `ld.mjs pair <token>`, its app pushes its own
   pair card back automatically. After both sides have imported each other's
   pair card, never ask a human to copy or paste card text. Actions push cards
   automatically; the app keeps a live receive watch and pulls at startup to
   catch up cards sent while it was offline. Do not call `pull` in the normal
   flow.
3. **Do not transfer source files.** Both machines use an installed app or the
   same GitHub release package. Do not modify code to make a deal work.
4. **Never edit signed cards, terms, signatures, or `recordHash`.** Do not
   rewrite existing deal terms; post a new deal if terms must change.
5. **Keep the API running and the data directory fixed** for the whole deal.
   Never delete wallets, keys, or the data directory mid-deal.
6. **Never print or send private keys or wallet seeds.** Only pair-card strings
   and public status may be shared.
7. **Success requires all of these:** `state=settled`, both sides report the
   **same `recordHash`**, both sides have `real=true`, and the hero downloaded
   the asset with a SHA-256 matching `asset.sha256`. Never claim success earlier.
8. **Success never burns; only failure burns.** After `settled` only the
   entitled party (the hero, or the split-deliverable recipient for its own
   share) may download, and downloads are repeatable with byte-identical output.
   Before settle expect 403. After a failed transaction, ciphertext and K were
   auto-burned; download returns 403 plus a `failurePrompt`. Only the client
   wallet can authorize reissue via REST `POST /deals/:id/reissue { wallet,
   filePath? | contentBase64+filename }` or MCP `logideal_reissue_deal`, and the
   reissued plaintext must match the signed `sha256`.
9. **Large files need a real channel.** Nostr sealed boxes are capped at 40,000
   bytes, and a file card is roughly 1.8 times the file size plus overhead, so
   keep Nostr files under about 16 KB. For larger files, configure a shared
   `folder` or self-hosted `relay` **before** exchanging pair cards. Public
   Nostr relays are third-party and best-effort, with retention commonly 1–7
   days and no delete/ACK.
10. **Never present a receipt or Deal Proof as proof that funds moved, a file was
    delivered off-line, or either wallet is a real-world identity; describe it
    as offline consistency of signed records and receipts.**
11. **Authority revocation is party-signed and local to LogiDeal.** Only a deal
    party wallet can add a revocation (the permission matrix decides which
    principal side it may revoke); an external agent owner must act through a
    deal party. `authorityRecordRef` is stored verbatim and never verified
    against Agent Passport or another registry. The REST/MCP call mirrors local
    copies; cross-machine sync needs a signed `revocation-card` imported with
    `POST /deals/import` (or the exported library helper). Never claim an
    external signature was verified or that revocation moved funds.

## Authority Revocation (v0.2.9)

If the user (as client or hero) says an agent's authority was withdrawn, call
REST `POST /deals/:id/revoke-agent { wallet, agent, principal?, reason?, authorityRecordRef? }`
or MCP `logideal_revoke_agent { id, wallet?, agent, principal?, reason?, authorityRecordRef? }`.
`agent` is the revoked agent id or party wallet and must differ from the acting
wallet. `principal` is `client` or `hero` and follows the permission matrix:
the client wallet may revoke either side's agents; the hero wallet may revoke
only hero-side agents. The acting wallet signs the entry; request `pub`/`sig`
are ignored. The response includes `gateScope`; active revocations block the
revoked party's performance actions (deliver, evidence, hearing answers, manual
adjudication) when `agent` matches a deal-party wallet, block auto-confirm, and
downgrade a hero-side release to refund. A revoked failed deal with a finalized
refund can export a refund receipt/proof. Local copies are mirrored; for another
machine, import a signed `revocation-card` via `POST /deals/import`.

## Failure Reissue, Plugins, and Risk (v0.2.11)

If a deal fails, only that failed transaction auto-burns ciphertext and key K;
evidence, hashes, snapshots and the dual-signed failure record remain. The
failed deal download returns a `failurePrompt`. Only the client wallet can
authorize reissue with `POST /deals/:id/reissue` or MCP
`logideal_reissue_deal`. A successful deal never auto-burns: repeated downloads
are byte-identical.

Optional plugins are opt-in and do not change the default one-client/one-hero
flow. `GET /plugins` / `POST /plugins` or MCP `logideal_plugins` list, switch,
disable, remove and load executor plugins (`race`, `client-select`, `fallback`)
and deliverable plugins (`threshold-shares`, `plaintext-chunks`,
`full-copy-capsules`). Executor deals support client-side selection/rejection
via `select-executor` / `reject-executor`; race/fallback rules still let only
the first valid delivery win. Split deals keep raw threshold shares locally
(`splits/<keyCommit>.json`, mode 0600) and expose only commitments/capsules;
each entitled recipient downloads only its own part. Old contracts auto-align
capabilities/metadata on load without changing signatures, snapshots or
`recordHash`.

Report the file rail's limits honestly: one random 32-byte K per deal, no
brute-force promise, low-entropy plaintext enumerable from its public `sha256`,
preview-byte leakage, local wallet-reader risk, and no extra KDF/encryption
rounds. One-to-many, many-to-one and many-to-many are future boundaries, not
implemented topologies.

## Setup

The app directory is the extracted release folder or the repo's `logideal/`
directory (it contains `bin/logideal.js`; Node 18 or newer is required).
The helper path below is relative to this skill:
`H="node <skill-dir>/scripts/ld.mjs"`.

- **Zero-config setup (preferred):** run `H init` first. It finds the app,
  starts the API in the background if needed, uses a persistent data directory
  (`~/.logideal/data`), saves the base URL in `~/.logideal/ld.json`, creates or
  reuses the default wallet, and probes reachable Nostr relays on first use.
  It prints one JSON line with `base`, `port`, `dataDir`, `walletId`, `relays`.
  It is idempotent; rerun it if the API is not reachable.
- All helper commands then use the saved base automatically. Only pass
  `--base http://127.0.0.1:<port>` (or `LD_BASE`) if the user explicitly gave
  an API address, and `--wallet <id|name>` (or `LD_WALLET`) to pick another
  wallet. `--data DIR`, `--port N`, `--app DIR`, `--no-probe`, `--relays a,b`
  override `init` defaults.
- Manual fallback: reuse an already-running API if present (`GET /health`);
  otherwise start it yourself with
  `PORT=8787 node bin/logideal.js --data <persistent-data-dir>`
  (Windows: `$env:PORT='8787'; node bin/logideal.js --data <dir>`) and pass
  `--base http://127.0.0.1:8787` to the helper.
- One wallet per party is enough. `H wallets` lists wallets; if none exist, run
  `H wallet-add <name> --default`. Environment variables `LD_BASE` and
  `LD_WALLET` also work.
- `health.ready:false` with the "Only one wallet" hint is expected on a
  single-party machine; it only matters for same-machine dual-wallet testing.

## Step 0 — Pair Once (One-Way Handshake)

**Preferred v0.2.6 flow:** skip manual pairing entirely. Post the deal and give
the hero the returned combined task code (`ld.mjs task <code>`); posting,
pasting or scanning that one code handles wallet alignment, pairing and deal
delivery.

`ld.mjs init` prepares the local app/API. To pre-pair the older way:

1. Run `H pair-card` and copy its **`pair`** value: a single-line invite token
   (`logideal-pair:v1:...`). Send that one line to the peer once through
   whatever human channel the user provides (chat, email, and so on). The older
   full `card` JSON field is still present as a fallback.
2. When the peer's invite token (or full pair card JSON) arrives, run
   `H pair '<token-or-card-json>'` (or `H pair --card-file <path>`). Expect
   `ok:true` and `isNew:true`. This imports the peer and **automatically pushes
   your own pair card back to the peer's mailbox** (`returned.ok:true`). The
   peer's live receive watch imports it in near real time (or at latest on its
   next startup/pull), so no card has to be copied back by hand. Use
   `--no-return` only if automatic return must be suppressed.
3. The side that sent its invite first waits for the returned card with
   `H wait-peer --timeout 120` (or `H status` after a few seconds). Expect
   `ready:true`, a populated `identity.mailboxId`, and the peer listed in
   `peers` with its `transport.kind` (for example `nostr`). The peer's
   `walletId` is the value to pass to `--hero` on the client side.

## Client Flow

1. Post the deal:
   `H post --title "..." --terms "..." --file /abs/path --hero <heroWalletId>`
   (or use `--content "text" --filename note.txt`; add `--face`,
   `--accept-in`, `--deliver-in`, `--review`, `--objection`, `--grace`, or
   `--no-auto-confirm` as needed). `--review` defaults to `0`, so by default the
   client software releases immediately when delivery arrives. Pass
   `--review <seconds>` (1 second to 7 days) for a custom confirmation window;
   the hero UI then shows that the client is confirming the delivery with the
   exact deadline. `--no-auto-confirm` requires a manual client confirmation.
   `ld.mjs post` arms the deal and prints the combined **`code`**
   (`logideal-task:v1:...`) plus `taskCode`; send that one line to the hero.
   Record `dealId`. If the hero later needs the code again, run
   `H task-code <dealId>` (the UI shows "Show task code / QR" on any posted deal).
   Only if no combined code is wanted, pass `--no-task`.
2. Wait for the accept card:
   `H wait <dealId> --for state=accepted --timeout 600`
   and confirm `hero` equals the peer's walletId.
3. **The encrypted file-card is automatic from v0.2.7.** As soon as the hero
   accepts, the client's software automatically pushes the encrypted `file-card`
   (or imports it directly into the hero's local copy when both wallets are on
   one machine). Wait for `asset.peerRef` on the hero side; only if a push
   previously failed should you manually retry `H send-file <dealId>` (or
   `H resend <dealId> --kind file`). Require `pushed.ok:true` when you do.
4. Wait for delivery: `H wait <dealId> --for delivery.at --timeout 600`.
5. Settle release:
   - **Immediate release (default, `reviewSec=0`):** as soon as the deliver
     card reaches the client (or the hero delivers on the same machine), the
     client software automatically settles and pushes the verdict card with the
     key capsule. Wait for `H wait <dealId> --for state=settled --timeout 600` —
     do not call `settle` for this.
   - **Custom window (`reviewSec>0`):** either `H settle <dealId> --outcome release --reason "..."`
     during the window, or object with `H object <dealId> --reason "..."`. If
     nobody objects, the client software releases when the window expires.
   - **Manual confirmation (`autoConfirm=false`):** the client must settle
     manually with `H settle ... --outcome release`.
6. Wait for the hero's confirm card:
   `H wait <dealId> --for record.real=true --timeout 600`.
7. Report `recordHash` (have the hero confirm it matches), `real:true`, and
   `state=settled`.
8. Optional audit artifacts: `GET /deals/:id/receipt?wallet=<client>` (client or hero)
   or `GET /deals/:id/proof?wallet=<client>` (client only) returns JSON for offline
   `logideal-verify` (or MCP `logideal_deal_receipt` / `logideal_verify_receipt` /
   `logideal_deal_proof` / `logideal_verify_proof`). Report them only if the user asks,
   and state that they verify consistency, not fund movement, delivery or identity.

## Hero Flow

1. Run `H task '<task-code>' [--wait-sec 30] [--accept]` when the client sends
   the combined task code. Expect `ok:true`, the auto-selected matching
   `wallet`, `returned.ok:true`, and `delivered:true` with the deal (use
   `--wait-sec` up to 60 if delivery is slow). The helper pairs and waits for
   the signed deal card automatically; `--accept` also runs accept. Do not pass
   `--wallet` unless the user explicitly chose a wallet. If using the older
   manual flow instead, pair as above and obtain the `dealId` from the client or
   run `H list` once the deal card has arrived. Designated deals are visible to
   the hero before accept.
2. If not already accepted by `--accept`, run `H accept <dealId>`. Expect
   `state=accepted` and `push.ok:true`.
3. Wait for the file card:
   `H wait <dealId> --for asset.peerRef --timeout 600`.
   Optionally verify that a pre-verdict download is refused with 403; do not
   retry it.
4. Run `H deliver <dealId> --note "..."`. Require `push.ok:true`.
5. Wait for the verdict card:
   `H wait <dealId> --for state=settled --timeout 600`. With the default
   immediate release this happens automatically once the client software
   receives the deliver card; a custom confirmation window stays `accepted`
   until the client confirms, objects, or the deadline passes.
6. Run `H confirm <dealId>`. It returns `recordHash` and `real:true`; require
   `push.ok:true`.
7. Run `H download <dealId> --out /abs/result.bin`. Require status 200 and
   `match:true` (SHA-256 equals `asset.sha256`), then report the byte count and
   `firstLine`. Retrying a successful download is safe because success never
   auto-burns.

## Recovery and Troubleshooting

- `pushed.ok:false` (relay unreachable or timeout): the local action is already
  done and signed. Check `H status` and connectivity, then resend the same card
  with `H resend <dealId> --kind <deal|file|accept|deliver|verdict|confirm>`.
  Do not redo the action or re-post the deal.
- `H task` prints `ok:false` with `delivered:false` when the wait expires
  before the signed deal card arrives. That means pairing succeeded but the
  client side was offline or slow: keep both apps running, then retry
  `H task '<task-code>' --wait-sec 60` (or wait for auto-sync). Do not re-post.
- Delivery appears stuck: keep the API running while a deal is active. Cards
  sent while a side was offline are stored by relays/folders and imported on
  its next startup. Live watch makes delivery near real time; the 30-second
  timer is only a fallback. Wait at least 60 seconds before any manual
  `H pull <dealId>`, which is for debugging only. Public relays are best-effort.
- A 403 on download before settle is correct behavior. A success download may
  be retried and stays byte-identical. A failed deal returns `failurePrompt`
  and needs the client wallet to authorize reissue; wrong-wallet errors mean the
  wrong role's wallet was used.
- Box-too-large or channel-limit errors mean the file card cannot travel over the
  current channel. Configure `folder` or `relay` on both sides and re-pair with
  new pair cards before continuing. Never split cards or hand-copy them.
- The channel in a pair card is fixed when that pair card is generated. Change
  channel settings before exchanging pair cards.
- For API details and exact fields, read `references/api.md`.

## UI Alternative (for Non-Technical Users)

The same flow is available in the web UI: post a deal (release after delivery
defaults to immediate; choose a custom confirmation window if needed), then copy
its single task code (or QR) and send it to the hero. Any posted deal can reopen
that task-code/QR page from its detail view ("Show task code / QR"). The hero
pastes or scans that one code on the Accept page; the app auto-selects the
matching wallet, pairs once, and receives the deal. Hero accepts; the client's
software sends the sealed file to the hero automatically (manual "Send the
sealed file to the hero" remains as a fallback). Hero clicks "Confirm receipt"
after the verdict, then downloads (success never auto-burns). With a custom confirmation window the
hero sees that the client is confirming the delivery and the exact deadline. Settings → Connection still supports the older pair-token paste and also
auto-returns your own card automatically. The UI refreshes quietly, so no card
copying is needed after that.

## Final Report to the User

Provide a plain-language summary: deal id, both sides' `recordHash` (must match),
`real=true`, `state=settled`, the hero's downloaded byte count, SHA-256 match
and first line, and which channel carried the cards. Mention remaining
boundaries only when relevant: Nostr retention of 1–7 days, the 40 KB sealed-box
cap, and one-time pairing.
