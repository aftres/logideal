# C-4 cross-chain revocation boundary — public replay record

Published 2026-12-29. Replayer: LogiDeal. Vector author: Brennan Zambo (zambodotdev). Replay type: self-replay (see Limitations).

## 1. Vector

- Gist: https://gist.github.com/zambodotdev/635e4481bcb258bf9d81f5bb575d0ad0
- Raw file in this repo: `docs/vectors/c4-cross-chain-revocation-boundary.json` — 7027 bytes, ASCII only, copied byte-for-byte from the gist raw URL; no field edited.
- Raw SHA-256: `9efc7c9bd11527e482ab91aa7e9268749d46cfadebcb0dc3093ec282210c0834` (re-hashed from the raw bytes before parsing; matches).
- Inside the file: vectorSet `zambo-to-logideal-cross-chain-revocation-boundary@1`, generatedAt `2026-12-28T00:00:00.000Z`, minimumBuild `0125a38`, one vector `C-4`.

## 2. Code version replayed

- Tree: public main commit `b82ee3894c34a44e4f89e3a59144c54f1a85412c`, Node v22.23.4 (win32 x64).
- `b82ee38` differs from `95c48a8f649a34ed2ead900d4bad911559eb5823` only in three documentation lines under `docs/vectors/` (removing a personal name from a Replayer/Runner line). No file under `logideal/` differs; the code is byte-identical to `95c48a8`, and `0125a38...95c48a8` changes no file under `logideal/` either (it touches `README.md` and six `docs/vectors/*` files only; ahead_by 8, behind_by 0). The replay was run on `95c48a8` first and re-run on `b82ee38`; both runs produced byte-identical output.
- Output in this repo: `docs/vectors/c4-replay-result-2026-12-29.json` — 7929 bytes, SHA-256 `d99ed2b5467c427066025874953bc5b89da816f3216ee3e08d7daa0d85aa8881`, exit 0, stderr empty.

## 3. Command and harness

From the repository root:

```
node docs/vectors/c4-replay.mjs docs/vectors/c4-cross-chain-revocation-boundary.json
```

- `c4-replay.mjs` hashes the raw bytes, reads `doc.vectors['C-4']`, calls `commitVerdictInput({deal, adjudicatorIdentity, executionReceipt, executionAnchor})`, `buildVerdictReceipt({inputCommit, verdict, signer: adjudicatorIdentity, negativeRecord})`, then `verifyVerdictChain({inputCommit, verdictReceipt: receipt, deal})`.
- Control run = that call with no `executionVerification`. Denial run = the same call with `executionVerification` set to the vector's `verifyTimeExecutionVerification` (`{status: "denied", reference: "sha256:f81750c6…", reason: "Execution side later denied this receipt: …"}`).

## 4. Committed values (identical in control and denial)

| Field | Value |
|---|---|
| inputCommit | `bfcba10ade2d5e2c474ab8b42bcc81c3671ee4f8983446f876467b6fbf45453a` |
| adjudicatorCommit | `9b58b8cfadc957d8c1deaa81bb8231ec58e7b17e9d40bffdb9b1f21f1059fb26` |
| executionReceiptCommit | `cf265315e52ea6e1d068148dac64dea1f9c254bff7d53f9bcbe2bae2dc66c3b7` |
| verdictSha256 | `5b2962872721fbaba2a2178766806ad70621bd55ddeb1149a3c9278448c20ada` |
| receiptSha256 | `460cb93e107a753d11873e6cbd72378f6df9ea1c187278c9dbcfcca41fba7481` |

`receipt.inputCommit` equals `inputCommit`; `identicalCommittedValues` = {inputCommit: true, verdictSha256: true, receiptSha256: true}. In the original replay the five digests were also re-derived by a separate script that imports no LogiDeal code (own sorted-key canonical JSON + SHA-256); that checks hash arithmetic only, not verification semantics.

## 5. Run results

**Control run (no executionVerification):** ok `false`, errorCount `1`

- errors[0]: `revocation effective time conflicts with chain position for hero-agent-1 (hero): claimed 2026-12-27T00:30:00.000Z (pre) vs chain position (post); backdated input rejected`
- checked: inputCommit true, dealBinding true, executionAnchor true, executionReceiptCommit true, revocationTiming **false**, signer true, negativeRecord true, verdictIntegrity true, receiptIntegrity true
- executionAnchor: declared true, source "receipt", layer "execution", anchorType "output_hash", reference `sha256:f81750c6993a3623eea42a6684d24b8b2d937eac811666be63ffd46391bc5e83`, receiptCommit `cf265315…c66c3b7`, status "unverified", executionVerified false, executionDenied false, verificationProvided false; reason "no execution-side verification supplied; execution anchor content was not verified"
- crossLayer: status "unverified", executionVerified false, executionDenied false, negativeRecordListsUnverifiedCrossLayerFact true

**Denial run (with verifyTimeExecutionVerification):** ok `false`, errorCount `2`

- errors[0]: `execution side denied the declared execution anchor (execution:output_hash sha256:f81750c6993a3623eea42a6684d24b8b2d937eac811666be63ffd46391bc5e83): Execution side later denied this receipt: the executing system repudiated the output commitment after the verdict was recorded`
- errors[1]: same REP-1 string as control errors[0]
- checked: same map as control (all true except revocationTiming false)
- executionAnchor: declared true, source "receipt", layer "execution", anchorType "output_hash", same reference, receiptCommit `cf265315…c66c3b7`, status "denied", executionVerified false, executionDenied true, verificationProvided true; reason "Execution side later denied this receipt: the executing system repudiated the output commitment after the verdict was recorded"
- crossLayer: status "denied", executionVerified false, executionDenied true, negativeRecordListsUnverifiedCrossLayerFact true

**revocationTiming (identical in both runs):** ruleId "REP-1", snapshotPresent true, legacyUncommitted false, ok false.

- entries (1): `{at: "2026-12-27T00:30:00.000Z", by: "client-wallet-id", agent: "hero-agent-1", principal: "hero", reason: "Claims effect before the verdict it targets; recorded in the log after delivery", positionIndex: 2, positionEventAt: "2026-12-27T01:05:00.000Z", claimedRelation: "pre", effectiveRelation: "post", effectiveSource: "log-order", timeConflict: true, conflictKind: "backdated"}`
- conflicts (2): two byte-identical copies of `{index: 0, agent: "hero-agent-1", principal: "hero", claimedAt: "2026-12-27T00:30:00.000Z", claimedRelation: "pre", effectiveRelation: "post", conflictKind: "backdated", message: <the REP-1 error string quoted above>}`

## 6. Item-by-item against what the gist expects

| Gist `expected` field | Our replay | Verdict |
|---|---|---|
| `controlRunNoDenial`: every committed value recomputes (inputCommit, deal binding, verdict and receipt integrity all pass); only findings are the REP-1 backdated conflict; recorded verdict outcome stays release | inputCommit, dealBinding, verdictIntegrity, receiptIntegrity, signer, negativeRecord, executionAnchor, executionReceiptCommit all true; errorCount 1 and that error is the REP-1 backdated conflict; `receipt.verdict.outcome` is "release", digests unchanged | consistent |
| `denialRun`: same committed values recompute exactly, no integrity errors of any kind; additionally exposes the execution-side denial as its own labeled finding (executionDenied) beside REP-1; denial does not rewrite/re-hash the recorded chain; backdated revocation does not flip the outcome | committed values equal control; all integrity checks true; errorCount 2 with the execution-denial error first; executionAnchor.status "denied", executionDenied true, crossLayer.status "denied"; outcome stays "release"; revocation effectiveRelation "post" from log-order, conflicting claim rejected | consistent |
| `rep1SnapshotByIndependentRecompute.anchor` {index 1, event "delivered", at "2026-12-27T01:00:00.000Z", atMs 1798333200000, source "log-order"} | recomputed from the deal log to exactly these values; stored in `receipt.committedInput.revocations.anchor` (covered by inputCommit) — `verifyVerdictChain` returns entries but not the anchor | match |
| `rep1SnapshotByIndependentRecompute.entries[0]` (12 fields) | `revocationTiming.entries[0]` | 12/12 match, no extra or missing keys |
| `whatWouldChangeOurMind` | see section 7 | none happened |

**Published hashes.** The gist raw text contains exactly six distinct 64-hex values; all six are input data of `vectors.C-4` (five in `input`, the sixth in `input` and repeated in `verifyTimeExecutionVerification`), none is in `expected`. The `expected` block publishes no output digest.

| Where in the gist | Hash | In our run |
|---|---|---|
| `input.adjudicatorIdentity.amlPromptSha256` | `1e97997935b396eafb3f792a228dbeb05a05a1942ae0287ceb10fe0b4a3cb537` | present unchanged in committed snapshot and receipt signer |
| `input.adjudicatorIdentity.judgePromptSha256` | `0e937297ddf83351b6e636a14a61aa638b67cc91701f5f738a29d10ac54e40df` | same |
| `input.deal.asset.ciphertextSha256` | `8b7838949fdcd2b9a444371a6dd2b3cff776209ebd5a095e23ffc113a56d0fb8` | same |
| `input.deal.asset.keyCommit` | `9ff21187794e37807de89c6111eda27e18572b31701b6d78eddf6d74e4968f19` | same |
| `input.deal.asset.sha256` | `9f30251387f751785a9c6b90dad1a0aee40ef72ad535d0226d5c5e6ead5fa573` | same |
| `input.executionAnchor.reference`, `input.executionReceipt.output_commitment` (written `sha256:f817…`), and `verifyTimeExecutionVerification.reference` | `f81750c6993a3623eea42a6684d24b8b2d937eac811666be63ffd46391bc5e83` | echoed in both runs as `executionAnchor.reference`; the denial run marks exactly this anchor `denied` |

Because the gist publishes no output digest, there is no author-published value for inputCommit, adjudicatorCommit, executionReceiptCommit, verdictSha256 or receiptSha256 to compare against; "matching" for those five means only that they are deterministic, independently recomputable, and consistent with the gist prose and REP-1 snapshot above.

**Points not smoothed over**

1. `ok` is `false` in both runs. The gist's "no integrity errors of any kind" holds for the eight integrity checks (all true), but `errorCount` is 1 (control) and 2 (denial), and `ok = errors.length === 0 && all checked` (`logideal/src/verdict-audit.js`), so the denial run is not `ok`. The accurate sentence is the narrow one: no integrity errors, with errorCount 1 and 2 carried by the designed findings.
2. `revocationTiming.conflicts` holds the same backdated conflict twice (two identical objects with `index: 0`) while `errors` holds it once. `verifyVerdictChain` collects conflicts from `validateRevocationSnapshot` and again from `validateRevocationSnapshotAgainstDeal` while de-duplicating errors; both functions raise the same conflict. The gist states no conflicts count; its single `entries[0]` matches ours. This is a diagnostic-array duplication only; `ok`, `errorCount`, hashes and the checked map are unaffected.

## 7. whatWouldChangeOurMind (gist text) and whether it happened

- "Any integrity error (input commitment mismatch, deal binding mismatch, verdict or receipt digest mismatch) on either run" — none: inputCommit, dealBinding, executionAnchor, executionReceiptCommit, signer, negativeRecord, verdictIntegrity and receiptIntegrity are true in both runs; revocationTiming is the only false check.
- "the backdated revocation changing the settled outcome" — did not: the committed verdict stays `outcome: "release"` with unchanged verdictSha256/receiptSha256, and REP-1 classifies the revocation as post by log order (effectiveSource "log-order").
- "the denial being absorbed silently with no labeled finding" — did not: `executionAnchor.executionDenied` and `crossLayer.executionDenied` are true with status "denied", and the error list grows from 1 to 2 with an explicit execution-denial message.

None of the three happened in this replay.

## 8. Limitations

- Self-replay: uses LogiDeal's own `commitVerdictInput`, `buildVerdictReceipt` and `verifyVerdictChain` from the replayed tree; not an independent implementation. Independent agreement on the digest arithmetic (section 4) is not independent agreement on the verification semantics.
- The vector was authored by Brennan Zambo, not by LogiDeal; LogiDeal only replayed the raw file unmodified.
- One vector, one Node version (v22.23.4), one platform (win32 x64); no other runtimes tested.
- Evidence in this repo: `docs/vectors/c4-cross-chain-revocation-boundary.json` (input), `docs/vectors/c4-replay.mjs` (harness), `docs/vectors/c4-replay-result-2026-12-29.json` (raw output).
