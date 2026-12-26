#!/usr/bin/env node
// LogiDeal standalone receipt / deal-proof verifier — offline, zero dependencies.
// Usage: logideal-verify <receipt.json|proof.json>
//        logideal-verify -                       (read JSON from stdin)
//        logideal-verify <receipt.json|proof.json> --json   (machine-readable result only)
// Dispatches on schema: logideal-deal-receipt@1 -> receipt verifier;
//                       logideal-deal-proof@1   -> full-chain Deal Proof verifier.
// Exit code: 0 = valid real settlement / valid full proof; 1 = invalid or unreadable.
import { readFileSync } from 'node:fs';
import { verifyDealReceipt } from '../src/deal-receipt.js';
import { verifyDealProof, DEAL_PROOF_SCHEMA } from '../src/deal-proof.js';

const argv = process.argv.slice(2);
const jsonOnly = argv.includes('--json');
const file = argv.find((a) => !a.startsWith('--')) ?? '-';

let input;
try {
  input = file === '-' ? readFileSync(0, 'utf8') : readFileSync(file, 'utf8');
} catch (e) {
  if (jsonOnly) console.log(JSON.stringify({ ok: false, errors: [`cannot read receipt: ${e.message}`] }));
  else console.error(`INVALID receipt: cannot read ${file}: ${e.message}`);
  process.exit(1);
}

// 先解析一次只为分派 schema；坏 JSON 仍交给收据校验器，保持既有输出与退出码不变。
let parsed = null;
try { parsed = JSON.parse(input); } catch { /* receipt verifier reports bad JSON */ }
const schema = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed.schema : null;

if (schema === DEAL_PROOF_SCHEMA) {
  const result = verifyDealProof(input);
  if (jsonOnly) {
    console.log(JSON.stringify(result));
    process.exit(result.ok ? 0 : 1);
  }

  const s = result.summary;
  console.log(result.ok ? 'VALID deal proof (verified full chain)' : 'INVALID deal proof');
  if (s) {
    console.log(`  deal:       ${s.dealId}`);
    console.log(`  title:      ${s.title}`);
    console.log(`  outcome:    ${s.outcome}${s.payAmount != null ? ` (payAmount ${s.payAmount})` : ''}`);
    if (s.date) console.log(`  date:       ${s.date}`);
  }
  const receipt = result.receipt ?? {};
  console.log(`  recordHash: ${receipt.recordHashMatches ? 'matches' : 'MISMATCH'}${result.recordHash ? ` (${result.recordHash})` : ''}`);
  console.log(`  receipt:    ${receipt.ok ? 'ok' : 'FAIL'} (keys bound: ${receipt.partiesBound ? 'yes' : 'NO'}, confirm client ${receipt.signatures?.client ? `ok/${receipt.signatures.mode?.client}` : 'FAIL'}, hero ${receipt.signatures?.hero ? `ok/${receipt.signatures.mode?.hero}` : 'FAIL'}, real ${receipt.real})`);
  const c = result.contract;
  console.log(`  contract:   clientSig ${c.clientSig ? 'ok' : 'FAIL'}, heroSig ${c.heroSig ? 'ok' : 'FAIL'}; bindings posted ${c.bindings.posted ? 'ok' : 'FAIL'}, accepted ${c.bindings.accepted ? 'ok' : 'FAIL'}, consistent ${c.bindings.consistent ? 'ok' : 'FAIL'}`);
  const r = result.rail;
  const body = r.bodyBound === null ? 'none' : (r.bodyBound ? 'matches' : 'MISMATCH');
  console.log(`  rail:       ${r.name ?? '(missing)'} · proof ${r.proofType ?? 'invalid'} · executable ${r.executable} · body binding ${body}`);
  if (result.errors.length) {
    console.log('  problems:');
    for (const e of result.errors) console.log(`    - ${e}`);
  }
  console.log('  scope: full-chain offline check of recordHash, party key fingerprints, settlement confirmations, clientSig/heroSig snapshots, snapshot consistency, and the rail release receipt/body binding; it does not prove on-chain movement, off-line delivery, or real-world identity.');
  process.exit(result.ok ? 0 : 1);
}

const result = verifyDealReceipt(input);
if (jsonOnly) {
  console.log(JSON.stringify(result));
  process.exit(result.ok ? 0 : 1);
}

const s = result.summary;
const settlementLabel = s?.outcome === 'refund' ? 'verified refund settlement' : 'verified real settlement';
console.log(result.ok ? `VALID receipt (${settlementLabel})` : 'INVALID receipt');
if (s) {
  console.log(`  deal:       ${s.dealId}`);
  console.log(`  title:      ${s.title}`);
  console.log(`  outcome:    ${s.outcome}${s.payAmount != null ? ` (payAmount ${s.payAmount})` : ''}`);
  if (s.date) console.log(`  date:       ${s.date}`);
  if ('confirmation' in s) {
    const label = s.confirmation === 'auto' ? 'auto (automatic release, no review)'
      : (s.confirmation === 'reviewed' ? 'reviewed (manual/judged confirmation)' : 'unknown (legacy record)');
    console.log(`  confirmation: ${label}`);
  }
  if (s.authorityRevocations) {
    console.log(`  authority revocations: ${s.authorityRevocations.count} (valid ${s.authorityRevocations.validCount}, signed ${s.authorityRevocations.signedCount})`);
  }
}
console.log(`  recordHash: ${result.recordHashMatches ? 'matches' : 'MISMATCH'}${result.recordHash ? ` (${result.recordHash})` : ''}`);
console.log(`  parties:    keys bound: ${result.partiesBound ? 'yes' : 'NO'}`);
console.log(`  confirm:    client ${result.signatures.client ? `ok/${result.signatures.mode.client}` : 'FAIL'}, hero ${result.signatures.hero ? `ok/${result.signatures.mode.hero}` : 'FAIL'}`);
console.log(`  real:       ${result.real} (record claims ${result.claimedReal})`);
if (result.errors.length) {
  console.log('  problems:');
  for (const e of result.errors) console.log(`    - ${e}`);
}
console.log('  scope: recordHash + settlement confirmation signatures + party key fingerprints; clientSig/heroSig are covered by recordHash but need the full deal snapshot to re-verify.');
process.exit(result.ok ? 0 : 1);
