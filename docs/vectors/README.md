# LogiDeal public vectors and raw replay results

All files here are fixed inputs or verbatim raw outputs. No private keys, no ciphertext, no absolute paths. Public core baseline: main `0125a38` (version string still `v0.2.10`; tag `v0.2.10` points to `d2c30cf`).

## Index

| File | What it is |
|---|---|
| `joint-vectors-2026-12-28.json` | Joint T/Z vector set: T-1 post-delivery revocation, T-2 pre-delivery revocation, Z-1 auditable verdict chain, Z-2 real Runseal output hash anchor |
| `public-challenge-2026-12-29.json` | Three-vector public challenge pack (C-1, C-2, C-3), inputs only, pure ASCII, `minimumBuild 0125a38` |
| `public-challenge-2026-12-29-questions.txt` | One-vector-one-question prompt template |
| `public-challenge-2026-12-29-result-table.txt` | Blank result table template |
| `public-challenge-2026-12-29-results.txt` | Raw two-build results for C-1/C-2/C-3, including the `0dfb902` mismatch and the `0125a38` honest refusal on C-3 |
| `revoked-agent-delivery-2026-12-29.json` | T-3: revoked agent attempting delivery is blocked, and revoking agent authority does not cancel the two-party deal |
| `aer1-corpus-replay-2026-12-29.txt` | Raw replay of Brennan Zambo's AER-1 public corpus (144 vectors / 147 checks, official Node and Python runners CONFORMANCE OK; our narrow evidence plugin is fail-closed and is not an AER-1 implementation) |
| `aps-conformance-suite-replay-2026-12-29.txt` | Raw replay of the APS public conformance suite at `51dfad1` (13 files, 97 vectors, 93 passed, 0 failed, 4 corpus-declared skips; Mode A reproduction of the official runner, not an APS implementation claim) |
| `c4-cross-chain-revocation-boundary.json` | C-4 cross-chain revocation boundary vector by Brennan Zambo, raw bytes from gist `635e4481`, SHA-256 `9efc7c9b…c0834` |
| `c4-replay.mjs` | C-4 replay harness (control + denial), zero dependencies beyond repo core |
| `c4-replay-result-2026-12-29.json` | Raw C-4 control/denial output on main `b82ee38` (SHA-256 `d99ed2b5…8881`) |
| `c4-cross-chain-revocation-replay-2026-12-29.md` | C-4 public replay record: committed values, control/denial findings, item-by-item check against gist expectations, limitations |

## Rerun commands

- T-3 and the revocation semantics: `cd logideal && node test/revocation.js`
- Full local suite: `cd logideal && for f in test/*.js; do node "$f" || exit 1; done` (skips `test/run.js`)
- C-1/C-2/C-3, one command from the repository root (no need to read our code, no expected values embedded):

````bash
node --input-type=module -e '
import fs from "node:fs";
import { commitVerdictInput, buildVerdictReceipt, verifyVerdictChain } from "./logideal/src/index.js";
import { normalizeAer1Receipt } from "./logideal/src/plugins/aer1-evidence.js";
const pack = JSON.parse(fs.readFileSync("./docs/vectors/public-challenge-2026-12-29.json", "utf8"));
for (const [id, entry] of Object.entries(pack.vectors)) {
  const inp = entry.input;
  let executionReceipt = null;
  if (inp.executionReceipt !== undefined) executionReceipt = structuredClone(inp.executionReceipt);
  else if (inp.aer1Receipt != null) executionReceipt = normalizeAer1Receipt(inp.aer1Receipt);
  else if (typeof inp.executionReceiptAnchor === "string") executionReceipt = inp.executionReceiptAnchor;
  const args = { deal: inp.deal, adjudicatorIdentity: inp.adjudicatorIdentity, executionReceipt };
  if (inp.executionAnchor !== undefined) args.executionAnchor = inp.executionAnchor;
  const commit = commitVerdictInput(args);
  const receipt = buildVerdictReceipt({ inputCommit: commit, verdict: inp.verdict, signer: inp.adjudicatorIdentity, negativeRecord: inp.negativeRecord });
  const vargs = { inputCommit: commit, verdictReceipt: receipt, deal: inp.deal };
  if (inp.executionVerification) vargs.executionVerification = inp.executionVerification;
  const res = verifyVerdictChain(vargs);
  console.log(`${id} | ${receipt.receiptSha256} | ok=${res.ok} | errors=${res.errors.length}`);
}'
````

Observed on public main `0125a38` (Node 22.23.4, Windows):

````text
C-1 | 208c76f7a6812c12a4af90fbe5351ae3e0fd095616ebaa3d04a6268067fb30e3 | ok=true | errors=0
C-2 | 80d23fa22d00f51f77510165cdfc157815fc80c10068bc716fd4bd1150375787 | ok=true | errors=0
C-3 | 8a443cddca3eefc4e5f3eac5616fc967429c9978e1aaf1d52abb34695a2181dc | ok=false | errors=3
````

Expected values are deliberately not embedded in the command; see `public-challenge-2026-12-29-results.txt` for the raw two-build comparison.
- AER-1 and APS corpora: exact download URLs, pins, commands and verbatim output digests are in their respective replay records.

- C-4 cross-chain revocation boundary (one command from repository root, raw bytes unmodified):

```bash
node docs/vectors/c4-replay.mjs docs/vectors/c4-cross-chain-revocation-boundary.json
```


## Scope

A replay record states what one machine observed under one pinned environment. It is not an endorsement, not an APS or AER-1 conformance claim by LogiDeal, and not a conformance verdict issued by any lab. Divergences are kept on the record alongside passes. LogiDeal is an early local-first prototype with zero real users and zero real deals.
