// C-4 cross-chain revocation boundary: verbatim replay runner (control + denial).
// Reads the vector file bytes as downloaded; no field edited.
// Usage (from repository root): node docs/vectors/c4-replay.mjs [vectorPath]
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..');
const vectorPath = process.argv[2] ? resolve(process.argv[2]) : resolve(here, 'c4-cross-chain-revocation-boundary.json');
const mod = await import(pathToFileURL(resolve(repoRoot, 'logideal/src/index.js')).href);
const { commitVerdictInput, buildVerdictReceipt, verifyVerdictChain } = mod;

const rawBytes = readFileSync(vectorPath);
const rawText = rawBytes.toString('utf8');
const fileSha256 = createHash('sha256').update(rawBytes).digest('hex');
const doc = JSON.parse(rawText);
const vec = doc.vectors['C-4'];
const inp = vec.input;
const clone = (v) => JSON.parse(JSON.stringify(v));

function run(label, verifyExtra) {
  const args = {
    deal: clone(inp.deal),
    adjudicatorIdentity: clone(inp.adjudicatorIdentity),
    executionReceipt: clone(inp.executionReceipt),
    executionAnchor: clone(inp.executionAnchor),
  };
  const commit = commitVerdictInput(args);
  const receipt = buildVerdictReceipt({
    inputCommit: commit,
    verdict: clone(inp.verdict),
    signer: clone(inp.adjudicatorIdentity),
    negativeRecord: clone(inp.negativeRecord),
  });
  const vargs = { inputCommit: commit, verdictReceipt: receipt, deal: clone(inp.deal) };
  if (verifyExtra) vargs.executionVerification = clone(verifyExtra);
  const res = verifyVerdictChain(vargs);
  return {
    label,
    inputCommit: commit.inputCommit,
    adjudicatorCommit: commit.adjudicatorCommit,
    executionReceiptCommit: commit.executionReceiptCommit,
    verdictSha256: receipt.verdictSha256,
    receiptSha256: receipt.receiptSha256,
    receiptInputCommit: receipt.inputCommit,
    ok: res.ok,
    errorCount: res.errors.length,
    errors: res.errors,
    checked: res.checked,
    executionAnchor: res.executionAnchor,
    crossLayer: res.crossLayer,
    revocationTiming: res.revocationTiming,
  };
}

const control = run('control-no-executionVerification', null);
const denial = run('denial-verifyTimeExecutionVerification', vec.verifyTimeExecutionVerification);

const out = {
  runner: {
    node: process.version,
    vectorFileSha256: fileSha256,
    vectorFileBytes: rawBytes.length,
    asciiOnly: !/[^\x00-\x7F]/.test(rawText),
    vectorSet: doc.vectorSet,
    minimumBuild: doc.minimumBuild,
    generatedAt: doc.generatedAt,
  },
  control,
  denial,
  identicalCommittedValues: {
    inputCommit: control.inputCommit === denial.inputCommit,
    verdictSha256: control.verdictSha256 === denial.verdictSha256,
    receiptSha256: control.receiptSha256 === denial.receiptSha256,
  },
};
console.log(JSON.stringify(out, null, 2));
