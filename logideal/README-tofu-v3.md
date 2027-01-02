# Tofu v3 — Noise-Anchored Monolith (experimental branch)

This branch adds an **opt-in** experimental layer to LogiDeal v0.2.11: a one-shot, verdict-gated, whole-key release mechanism ("tofu key"). The legacy path is unchanged: nothing turns on unless a deal is created with `tofu: true`.

> Status: experimental, isolated branch. **Do not merge to `main` yet** — it is waiting for the next upstream version so compatibility can be re-verified. Anchor and adjudicator are software stand-ins for a hardware root of trust and an external signing service (see Boundaries).

## What the tofu key does

- **One whole block.** A 32-byte deal key `K` is sealed into a single AES-256-GCM box. The box key is derived (HKDF) from a root secret held by a **Local Noise Anchor (LNA)** in a directory outside the wallet directory. The wallet stores only the box and public policy — no key shares, no warden round trips.
- **Only the verdict cuts, once.** Each deal has one monotonic anchor handle (`sealed -> released | shattered`) with an attempt counter. The only transition that opens the box is inserting one Ed25519 **verdict token** signed by the pinned adjudicator key. The anchor unseals `K`, verifies `H(K) == keyCommit`, mints exactly one X25519 capsule for the payee (AAD: `dealId`, record body hash, payee), zeroizes `K`, and remembers the verdict hash so replaying the same token returns the same capsule. Any other token is refused; a refund token shatters the slot.
- **Anything else shatters.** Every non-verdict entry point (`escrow.verify`, `decryptToBuffer`, `exportKey`, `exportRawKey`, release, and guard calls with any context string) shatters a sealed deal at once: local box + ciphertext are zeroized and removed, a marker is written, and the anchor handle is destroyed. The anchor only accepts a destroy request signed by the handle's own sealed client key and bound to `(anchorId, handleId, dealId, keyCommit)`. If the anchor is unreachable the destroy is queued in `tofu/anchor-pending/` and retried on the next tofu seal/insert (or explicitly via `flushTofuAnchorQueue(root)`).
- **Threshold = shatter.** A wrong insertion signed by the deal's client increments `attempts` and shatters at `maxAttempts` (default 3, range 1–10). Unauthenticated or badly signed requests never count.
- **Destruction is scoped.** Shattering removes only this deal's key slot and ciphertext; evidence, signed verdicts and `recordHash` stay untouched. Registry resolution is strict: every identifier an asset carries (`tofu.dealId`, `keyCommit`, `ciphertextSha256`, `ref`) must agree with the record, so a repointed `ref` / borrowed `keyCommit` resolves to nothing (fail-closed) and never shatters, burns or destroys another deal's ciphertext or anchor handle.
- **Fail-closed settlement.** Release settlement requires the pinned adjudicator signer (verified with a probe signature), a bound hero with a valid X25519 file key, and deal-ownership checks (a repointed `asset.ref` cannot redirect a verdict into another deal's handle). If the single insertion fails, settlement restores the pre-settlement snapshot and rethrows — there is never a "settled" deal without a capsule. The capsule binds the immutable record body hash, so the verdict card imports and decrypts end-to-end at the hero.
- **Durable writes.** Anchor state, the tofu block, the ciphertext, the pin and the pending queue are written via temp file → `fsync(file)` → atomic rename → `fsync(dir, best effort)`, closing the power-loss window.

## Files changed

New files:

| File | Purpose |
|---|---|
| `src/tofu3-protocol.js` | Canonical JSON, Ed25519 helpers, verdict-token and release-receipt shapes, hashing |
| `src/tofu3-anchor.js` | Local Noise Anchor: root key, box seal/open, per-deal handle state machine, single insertion channel, atomic persistence |
| `src/tofu3-judge.js` | Adjudicator role: Ed25519 keypair and `signVerdict` |
| `src/tofu.js` | Client: whole-block seal, registry-scan guard, shatter + pending queue, insert/release/refund, recipient open |
| `test/tofu.js` | 17 unit / state-machine test groups |
| `test/tofu-integration.js` | 10 integration test groups (A–J) |
| `tools/reversibility-audit.mjs` | Action-surface reversibility / avalanche audit |

Minimal hooks (tofu-only branches; legacy defaults unchanged): `src/escrow.js`, `src/deal.js`, `src/peer.js`, `src/index.js`.

## Quick start

Requires Node.js >= 22. No runtime dependencies.

```bash
cd logideal

node test/tofu.js                 # 17 groups
node test/tofu-integration.js     # 10 groups A-J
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

`tofu: true` without an anchor directory and the pinned adjudicator identity is rejected with `400` (it never falls back to a legacy deal); `tofu` with a non-file rail, split deliverables or previews is rejected with `400` too. `GET /deals/:id/download` returns the exact original bytes (the 32-byte envelope salt is stripped). Release settlement still needs the adjudicator signer (`settleQuest(..., {tofuJudge})`); the REST settle route does not expose the signer in this experimental branch and fails closed for tofu releases.

## Boundaries (read before quoting any security claim)

1. The prototype anchor and adjudicator are software simulations. `anchor.json` holds the root key and `judge.json` holds the judge's private key; reading either directory breaks the design. Production maps the anchor to TPM 2.0 NV + sealed blob / Secure Enclave / PUF, and the judge to an external signing service whose public key is pinned at seal time.
2. Same-host root / same-user code execution is out of scope; a same-machine software anchor is engineering isolation, not a security boundary.
3. The anchor state is a single JSON file without an OS file lock in the prototype (in-process concurrency is serialized; 6-way concurrent insertion yields one release). Anchor-directory rollback is outside the model; production needs hardware monotonic counters or transparency logs.
4. Shattering is also a denial-of-service primitive for the parties: whoever holds the wallet's `id.key` can burn attempts or shatter their own deal. That is the semantics of "touch = shatter", not a confidentiality break.
5. Adjudication correctness is orthogonal: this layer guarantees the verdict is executed once and failure destroys the key; whether the adjudicator judged correctly is the wallet's proposition-gate / audit problem.
6. No formal proof, no external audit, not post-quantum. Evidence, record hash and file metadata (`size`, `mime`) leak as before.
7. The REST create path is wired for tofu (explicit `400` instead of a silent legacy downgrade); REST settle does not take an adjudicator signer, so releasing a tofu deal over REST fails closed — use `settleQuest` with `tofuJudge`.

## License

AGPL-3.0-only, same as the repository.
