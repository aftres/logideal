# Tofu v3 — Noise-Anchored Monolith (experimental branch)

This branch adds an **opt-in** experimental layer to LogiDeal v0.2.11: a one-shot, verdict-gated, whole-key release mechanism ("tofu key"). The legacy path is unchanged: nothing turns on unless a deal is created with `tofu: true`.

> Status: experimental, isolated branch. **Do not merge to `main` yet** — it is waiting for the next upstream version so compatibility can be re-verified. Anchor and adjudicator are software stand-ins for a hardware root of trust and an external signing service (see Boundaries).

## What the tofu key does

- **One whole block.** A 32-byte deal key `K` is sealed into a single AES-256-GCM box. The box key is derived (HKDF) from a root secret held by a **Local Noise Anchor (LNA)** in a directory outside the wallet directory. The wallet stores only the box and public policy — no key shares, no warden round trips.
- **Only the verdict cuts, once.** Each deal has one monotonic anchor handle (`sealed -> released | shattered`) with an attempt counter and a state `seq`. The only transition that opens the box is inserting one Ed25519 **verdict token** signed by the pinned adjudicator key. The anchor unseals `K`, verifies `H(K) == keyCommit`, mints exactly one X25519 capsule for the payee (AAD: `dealId`, record body hash, payee), zeroizes `K`, and remembers the verdict hash so replaying the same token returns the same capsule. Any other token is refused; a refund token shatters the slot.
- **Cross-process serialization.** Every mutating anchor transition (`anchorSeal`, `anchorInsert`, `anchorDestroy`) takes an `O_EXCL` lock file (`anchor.json.lock`, stale only if the pid is dead or the lock is older than 15 s), **re-reads** the persisted anchor under the lock, then writes back from that fresh state — a stale in-memory snapshot can never be written back. A concurrent insertion of the same token therefore mints one capsule and the loser gets an idempotent replay, and concurrent invalid insertions lose no attempt increments. Requester envelopes carry `seq`; the anchor rejects a stale/missing `seq` (`stale-seq`, no attempt counted) and the client re-signs once with the current seq so a crash-window replay still returns the same capsule.
- **Anything else shatters — key-using paths.** Every non-verdict path that uses the key (`decryptToBuffer`, `exportKey`, `exportRawKey`, `releaseTo`, download of a sealed deal, guard calls with any context string) shatters a sealed deal at once: local box + ciphertext are zeroized (fsync) and removed, a marker is written, and the anchor handle is destroyed. The anchor only accepts a destroy request signed by the handle's own sealed client key and bound to `(anchorId, handleId, dealId, keyCommit)`. If the anchor is unreachable the destroy is queued in `tofu/anchor-pending/` and retried on the next tofu seal/insert (or explicitly via `flushTofuAnchorQueue(root)`).
- **Read-only verify is safe.** `escrow.verify` on a tofu asset never touches the key and never shatters: it only compares the stored ciphertext bytes against the signed `ciphertextSha256` commitment (`tofu.mode = "ciphertext-commitment-only"`), so a harmless `GET /deals/:id/verify` cannot destroy escrowed funds. The recipient-side guard bypass needs a real local key: `asset.keyRef` is accepted only when `keys/<keyRef>` exists, unwraps with `wallet.key`, and hashes to the signed `asset.keyCommit` — a planted `keyRef` stays fail-closed.
- **Threshold = shatter.** A wrong insertion signed by the deal's client increments `attempts` and shatters at `maxAttempts` (default 3, range 1–10). Unauthenticated or badly signed requests never count.
- **Destruction is scoped (no registry fan-out).** Shattering removes only this deal's key slot and ciphertext; evidence, signed verdicts and `recordHash` stay untouched. Registry resolution is strict: every identifier an asset carries (`tofu.dealId`, `keyCommit`, `ciphertextSha256`, `ref`) must agree with the record, so a repointed `ref` / borrowed `keyCommit` resolves to nothing (fail-closed) and never shatters, burns or destroys another deal's ciphertext or anchor handle. The ciphertext is deleted only when this record is its unique tofu owner and its bytes match `ciphertextSha256`; `escrow.burn` refuses an asset that merely names a tofu-owned `ref` without the owning `dealId`.
- **Anchor-signed pin.** `tofu-anchor.json` carries the anchor's Ed25519 signature over `{v, type:"tofu3-anchor-pin", anchorDir, anchorId, edPublicB64, at}`. `readAnchorPin` verifies it and the resolver requires the pin identity, the loaded anchor, the sealed block and the signed `asset.tofu.anchorId` to agree — editing the pin, or swapping in a self-made anchor, is rejected fail-closed before any shatter or settlement. The anchor zeroizes the decoded noise root after each box key derivation.
- **Fail-closed settlement.** Release settlement requires the pinned adjudicator signer (verified with a probe signature), a bound hero with a valid X25519 file key, and deal-ownership checks (a repointed `asset.ref` cannot redirect a verdict into another deal's handle). A refund with a provided signer runs the same pre-flight (a mismatched judge is rejected before it can count an attempt). If the single insertion fails, settlement restores the pre-settlement snapshot and rethrows — there is never a "settled" deal without a capsule. The capsule binds the immutable record body hash, so the verdict card imports and decrypts end-to-end at the hero. `makeVerdictCard` persists its recomposed record (`opts.store`, or the non-enumerable store back-reference from `DealStore.get`), so the card's `recordHash` and the disk record never diverge; `importConfirmCard` composes and checks the record hash on a probe copy before mutating anything (a mismatching confirm card leaves the local deal untouched).
- **Durable writes.** Anchor state, the tofu block, the ciphertext, the pin, the pending queue and the zeroizing overwrite on shatter are written via temp file → `fsync(file)` → atomic rename → `fsync(dir, best effort)`, closing the power-loss window.

## Files changed

New files:

| File | Purpose |
|---|---|
| `src/tofu3-protocol.js` | Canonical JSON, Ed25519 helpers, verdict-token, release-receipt and anchor-pin shapes, hashing |
| `src/tofu3-anchor.js` | Local Noise Anchor: root key, box seal/open, per-deal handle state machine, single insertion channel, O_EXCL lock + reload-under-lock, signed pin, durable persistence |
| `src/tofu3-judge.js` | Adjudicator role: Ed25519 keypair, `signVerdict`, `judgeFromEnv` |
| `src/tofu.js` | Client: whole-block seal, registry-scan guard, read-only verify, shatter + pending queue, insert/release/refund, recipient open |
| `test/tofu.js` | 21 unit / state-machine test groups |
| `test/tofu-integration.js` | 13 integration test groups (A–M, incl. REST/MCP wiring) |
| `tools/tofu-race-worker.mjs` | Two-process race worker used by the cross-process tests |
| `tools/reversibility-audit.mjs` | Action-surface reversibility / avalanche audit |

Minimal hooks (tofu-only branches; legacy defaults unchanged): `src/escrow.js`, `src/deal.js`, `src/peer.js`, `src/api.js`, `src/mcp.js`, `src/index.js`.

## Quick start

Requires Node.js >= 22. No runtime dependencies.

```bash
cd logideal

node test/tofu.js                 # 21 groups
node test/tofu-integration.js     # 13 groups A-M
node tools/reversibility-audit.mjs
```

Full regression sweep (32 pre-existing test files plus the 2 new tofu files):

```bash
for t in test/*.js; do node "$t" >/dev/null 2>&1 || echo "FAILED $t"; done
```

Using it from code (opt-in):

```js
import { createAnchor, createJudge, postQuest, settleQuest, escrow, tofuOpenRecipient } from './src/index.js';

const anchor = createAnchor(anchorDir); // Local Noise Anchor, outside the wallet directory (production: TPM/SE/PUF)
const judge = createJudge(judgeDir);    // adjudicator signer (production: external signing service)

await postQuest(storeClient, { /* ... */ tofu: true, tofuOpts: { anchorDir, judge, maxAttempts: 3 } });
// normal deal-card -> accept-card -> file-card flow (cards carry no key material)
await settleQuest(storeClient, dealId, 'manual', { outcome: 'release', /* ... */ tofuJudge: judge });
const d = storeClient.get(dealId); // d.keyRelease.capsule was produced once by the anchor on insertion
```

Using it over REST (opt-in; never a silent downgrade):

```http
POST /deals {"wallet":"...","title":"...","filePath":"/abs/file","faceValue":"1",
             "tofu":{"anchorDir":"/abs/anchor","judgeId":"...","judgePub":"...","maxAttempts":3}}
```

`tofu: true` without an anchor directory and the pinned adjudicator identity is rejected with `400` (it never falls back to a legacy deal); `tofu` with a non-file rail, split deliverables or previews is rejected with `400` too. `GET /deals/:id/download` returns the exact original bytes (the 32-byte envelope salt is stripped); `GET /deals/:id/verify` is read-only and does not shatter a sealed deal.

The MCP tool `logideal_create_deal` is wired the same way: `tofu: true` or `tofu: {anchorDir, judgeId, judgePub, maxAttempts?}` (or the env vars `LOGIDEAL_TOFU3_ANCHOR_DIR` / `LOGIDEAL_TOFU3_JUDGE_ID` / `LOGIDEAL_TOFU3_JUDGE_PUB`); a missing anchor/judge is an explicit error, never a silent legacy deal. `logideal_download` strips the 32-byte envelope salt for tofu deals.

Release settlement still needs the adjudicator signer (`settleQuest(..., {tofuJudge})`). In this prototype the REST and MCP shells resolve the signer from `LOGIDEAL_TOFU3_JUDGE_DIR` (a judge directory created by `createJudge`): when it is unset, a tofu release settlement fails closed (no state change); when it is set, `POST /deals/:id/settle`, auto-confirm and `logideal_settle` complete normally and return the anchor capsule. In production that env hook is replaced by the external adjudication service.

## Boundaries (read before quoting any security claim)

1. The prototype anchor and adjudicator are software simulations. `anchor.json` holds the root key and `judge.json` holds the judge's private key; reading either directory breaks the design. Production maps the anchor to TPM 2.0 NV + sealed blob / Secure Enclave / PUF, and the judge to an external signing service whose public key is pinned at seal time.
2. Same-host root / same-user code execution is out of scope; a same-machine software anchor is engineering isolation, not a security boundary.
3. Anchor transitions are serialized across processes by an `O_EXCL` lock file with reload-under-lock; a crashed process leaves a lock that is broken only if its pid is dead or it is older than 15 s. It is not an OS `fcntl` lock and anchor-directory rollback is outside the model; production needs hardware monotonic counters or transparency logs.
4. Shattering is also a denial-of-service primitive for the parties: whoever holds the wallet's `id.key` can burn attempts or shatter their own deal. That is the semantics of "touch = shatter", not a confidentiality break. Wallet-directory write access can delete local files (availability is not protected); the signed pin, the identity cross-checks and the anchor's own state keep key release single and unfooled.
5. Adjudication correctness is orthogonal: this layer guarantees the verdict is executed once and failure destroys the key; whether the adjudicator judged correctly is the wallet's proposition-gate / audit problem.
6. No formal proof, no external audit, not post-quantum. Evidence, record hash and file metadata (`size`, `mime`) leak as before.
7. `escrow.verify` on a tofu asset is a ciphertext-commitment check only (no key access, no shatter). Downloading/decrypting a sealed deal, `exportKey`, `exportRawKey` and `releaseTo` still shatter at once; there is no plaintext verification before a verdict because the key is anchor-held.
8. The pin is signed by the anchor key it names; a wallet-dir writer can still create a self-consistent fake pin + fake anchor, but it cannot match the anchor identity bound in the sealed block and the signed `asset.tofu.anchorId`, so resolution fails closed before anything is settled or shattered.
9. Memory zeroization is best-effort in JavaScript (`K`, decoded root key, AEAD keys are zeroed after use; V8 strings such as `rootKeyB64` cannot be reliably wiped).

## License

AGPL-3.0-only, same as the repository.
