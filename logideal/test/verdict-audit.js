// LogiDeal v0.2 — 裁决可审计 + AER-1 可选插件测试（零依赖，node test/verdict-audit.js）
// 覆盖：裁决前 commit → 独立裁决收据 → 离线复算；条款/证据/模型身份/裁决任一字节篡改可检出；
// negativeRecord 缺失失败；无执行收据时不伪造上游证据；AER-1 插件 fail-closed 与无本地校验器 unverified；
// 未装插件时核心裸奔不受影响。
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  commitVerdictInput, buildVerdictReceipt, verifyVerdictChain,
  VERDICT_AUDIT_SEMANTICS,
} from '../src/verdict-audit.js';
import { canonicalize } from '../src/canonical.js';
import { adjudicatorIdentityOf, OpenAICompatibleAdjudicator } from '../src/adjudicator.js';
import { attachVerdictAudit, verifyVerdictAudit } from '../src/deal-proof.js';
import {
  normalizeAer1Receipt, verifyAer1Locally, aer1NegativeItems,
} from '../src/plugins/aer1-evidence.js';

const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');
const assertFails = (res, pattern, label) => {
  assert.equal(res.ok, false, `${label}: verification must fail`);
  assert.ok(res.errors.some((e) => pattern.test(e)), `${label}: expected error matching ${pattern}, got ${JSON.stringify(res.errors)}`);
};

const deal = {
  id: 'deal-audit-001',
  title: '交付一份本人签字收据',
  client: 'client-wallet-id',
  hero: 'hero-wallet-id',
  terms: '受托方本人以第一人称写下「我是受托人，已交付」',
  evidence: [{ by: 'hero-wallet-id', content: '我是受托人，已交付', at: '2026-12-27T00:00:00.000Z' }],
  asset: { kind: 'file', name: 'receipt.txt', sha256: 'a'.repeat(64), size: 42, ref: 'local-private.enc' },
  faceValue: '10 图片币',
  value: { amount: 10, currency: '图片币' },
  state: 'adjudicating',
  createdAt: '2026-12-27T00:00:00.000Z',
  verdict: { outcome: 'release' }, // 裁决后才有的字段，不得进入输入承诺
  log: [{ event: 'noise' }],
};
const verdict = {
  outcome: 'release',
  ratio: 1,
  reason: '受托方本人第一人称原话与条款一致',
  amlFlags: [],
  proposition: '受托方本人以第一人称说「我是受托人，已交付」',
  checks: { subject: 'match', attribution: 'match', form: 'match', negation: 'match', time: 'match' },
  judgePromptVersion: 'JUDGE_V2',
  adjudicator: 'ai',
  at: '2026-12-27T00:01:00.000Z',
};
const ai = new OpenAICompatibleAdjudicator({
  baseUrl: 'https://api.example.com/v1',
  apiKey: 'sk-secret-must-not-leak',
  model: 'deepseek-chat',
});
const identity = adjudicatorIdentityOf(ai, 'ai');
const negativeRecord = {
  unchecked: [{ item: 'offline_payment_check', reason: '未核查双方线下付款' }],
  note: '仅依据文本条款与证据裁决',
};

// ===== 1. 裁决前 commit → 构造 verdictReceipt → 离线复算 ok =====
const commit = commitVerdictInput({ deal, adjudicatorIdentity: identity });
assert.match(commit.inputCommit, /^[0-9a-f]{64}$/);
assert.match(commit.adjudicatorCommit, /^[0-9a-f]{64}$/);
assert.equal(commit.executionReceiptCommit, null, '无执行收据时不得伪造上游哈希');
assert.ok(!JSON.stringify(commit).includes('sk-secret-must-not-leak'), 'apiKey 不得进入输入承诺');
assert.equal(commitVerdictInput({ deal, adjudicatorIdentity: identity, committedAt: '2026-01-01T00:00:00.000Z' }).inputCommit, commit.inputCommit, '确定性哈希不依赖 committedAt');
assert.ok(!JSON.stringify(commit.input).includes('"verdict"'), '裁决后字段不入输入承诺');

const receipt = buildVerdictReceipt({ inputCommit: commit, verdict, signer: identity, negativeRecord });
assert.equal(receipt.signer.role, 'verdict-signer', 'AI 裁决器本身即签署者，不是无签署者');
assert.ok(!JSON.stringify(receipt).includes('sk-secret-must-not-leak'), 'apiKey 不得进入裁决收据');
assert.match(VERDICT_AUDIT_SEMANTICS, /不证明裁决正确/);
let res = verifyVerdictChain({ inputCommit: commit, verdictReceipt: receipt, deal });
assert.equal(res.ok, true, `happy path must verify: ${JSON.stringify(res.errors)}`);
assert.ok(Object.values(res.checked).every(Boolean));
res = verifyVerdictChain({ inputCommit: commit.inputCommit, verdictReceipt: receipt, deal });
assert.equal(res.ok, true, `bare hash path must verify via committedInput snapshot: ${JSON.stringify(res.errors)}`);

// 挂接到 deal-proof（只新增字段，既有 schema 不变）
const proof = { schema: 'logideal-deal-proof@1', dealId: deal.id, recordHash: 'f'.repeat(64) };
const attached = attachVerdictAudit(proof, { inputCommit: commit, verdictReceipt: receipt });
assert.equal(attached.schema, proof.schema);
assert.equal(attached.recordHash, proof.recordHash);
res = verifyVerdictAudit(attached, deal);
assert.equal(res.ok, true, `attached verdict audit must verify: ${JSON.stringify(res.errors)}`);

// ===== 2. 篡改条款 / 证据 / 模型身份 / 裁决任一字节 → 离线复算失败 =====
{
  const bad = clone(deal);
  bad.terms += ' ';
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: receipt, deal: bad }), /deal pre-verdict fields|committed terms/, 'tampered terms');
}
{
  const bad = clone(deal);
  bad.evidence[0].content += '!';
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: receipt, deal: bad }), /deal pre-verdict fields|committed terms\/evidence/, 'tampered evidence');
}
{
  const badIdentity = clone(identity);
  badIdentity.model = 'deepseek-reasoner';
  const badCommit = commitVerdictInput({ deal, adjudicatorIdentity: badIdentity });
  const badReceipt = buildVerdictReceipt({ inputCommit: badCommit, verdict, signer: badIdentity, negativeRecord });
  assert.notEqual(badCommit.inputCommit, commit.inputCommit, '身份变化必须改变输入承诺');
  // 事后篡改模型身份无法匹配裁决前已 commit 的输入哈希与签署者身份
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: badReceipt, deal }), /inputCommit|signer/, 'tampered model identity');
  assertFails(verifyVerdictChain({ inputCommit: badCommit, verdictReceipt: receipt, deal }), /inputCommit|signer/, 'tampered commitment identity');
  // 只换 signer 而不改 commit：签署者与提交身份不一致
  const swapped = clone(receipt);
  swapped.signer = { ...badIdentity, role: 'verdict-signer' };
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: swapped, deal }), /receiptSha256|signer/, 'swapped signer');
}
{
  const bad = clone(receipt);
  bad.verdict.reason += ' (改过)';
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: bad, deal }), /verdictSha256|receiptSha256/, 'tampered verdict');
}
{
  const bad = clone(receipt);
  bad.verdict.outcome = 'refund';
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: bad, deal }), /verdictSha256|receiptSha256/, 'tampered outcome');
}
{
  const bad = clone(receipt);
  bad.negativeRecord.unchecked[0].reason = '篡改成已核查';
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: bad, deal }), /receiptSha256/, 'tampered negativeRecord');
}

// ===== 3. negativeRecord 缺失 → 失败 =====
assert.throws(() => buildVerdictReceipt({ inputCommit: commit, verdict, signer: identity, negativeRecord: null }), /negativeRecord/);
assert.throws(() => buildVerdictReceipt({ inputCommit: commit, verdict, signer: identity, negativeRecord: { unchecked: [] } }), /negativeRecord/);
{
  const missing = clone(receipt);
  delete missing.negativeRecord;
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: missing, deal }), /negativeRecord/, 'missing negativeRecord');
}

// ===== 4. 无执行收据 → 明确未核查项，chain 仍可验证且不伪称验证过执行 =====
assert.equal(commit.executionReceiptCommit, null);
assert.equal(receipt.executionReceiptCommit, null);
const nlItems = receipt.negativeRecord.unchecked.map((i) => i.item);
assert.ok(nlItems.includes('execution_receipt'), '无执行收据时必须列出未核查执行收据');
assert.ok(nlItems.includes('external_execution_sandbox'), '必须列出未调用外部执行沙箱');
assert.ok(nlItems.includes('asset_face_value'), '必须列出未验证资产面值');
{
  const forged = clone(receipt);
  forged.executionReceiptCommit = 'b'.repeat(64);
  assertFails(verifyVerdictChain({ inputCommit: commit, verdictReceipt: forged, deal }), /executionReceiptCommit|receiptSha256/, 'forged execution receipt chain');
}

// ===== 5. AER-1 可选插件 =====
const canonicalBytes = Buffer.from('{"tool":"hash-file","result":"ok"}', 'utf8');
const aer1 = {
  id: '371218d5-5d21-4de6-9c44-0f0be6b77606',
  schema: 'aer1/0.4',
  created_at: '2026-12-27T00:00:30.000Z',
  tool: 'hash-file',
  tool_version: '1.0.0',
  caller_scope: 'logideal-adjudication',
  source_details: 'executed_by_system',
  status: 'completed',
  canonical_bytes: canonicalBytes.toString('base64'),
  output_commitment: `sha256:${sha256Hex(canonicalBytes)}`,
  evidence_refs: [],
};
const aer1Evidence = normalizeAer1Receipt(aer1);
assert.equal(aer1Evidence.receiptId, aer1.id);
assert.equal(aer1Evidence.tool, 'hash-file');
assert.equal(aer1Evidence.outputCommitment, aer1.output_commitment);
assert.equal(aer1Evidence.canonicalBytesSha256, aer1.output_commitment);

// 缺本地校验器：绝不伪造已验证
const noVerifier = verifyAer1Locally(aer1, { env: {} });
assert.equal(noVerifier.status, 'unverified');
assert.equal(noVerifier.ok, false);
assert.equal(noVerifier.checked, false);
assert.match(noVerifier.reason, /LOGIDEAL_AER1_VERIFIER/);
assert.ok(aer1NegativeItems(noVerifier).some((i) => i.item === 'aer1_local_verification'));

// 合法示例收据作为可选 executionReceipt 喂给 commitVerdictInput
const aer1Commit = commitVerdictInput({ deal, adjudicatorIdentity: identity, executionReceipt: aer1Evidence });
assert.match(aer1Commit.executionReceiptCommit, /^[0-9a-f]{64}$/);
const aer1Receipt = buildVerdictReceipt({
  inputCommit: aer1Commit,
  verdict,
  signer: identity,
  negativeRecord: { unchecked: aer1NegativeItems(noVerifier) },
});
assert.equal(aer1Receipt.executionReceiptCommit, aer1Commit.executionReceiptCommit);
res = verifyVerdictChain({ inputCommit: aer1Commit, verdictReceipt: aer1Receipt, deal });
assert.equal(res.ok, true, `AER-1 backed chain must verify: ${JSON.stringify(res.errors)}`);
assert.ok(aer1Receipt.negativeRecord.unchecked.some((i) => i.item === 'aer1_local_verification'), '不能把 unverified 说成已验证');

// 本地自装校验器（stdin JSON → stdout JSON）：verified / 拒绝 两种情况
const tmp = mkdtempSync(join(tmpdir(), 'logideal-aer1-'));
try {
  const okScript = join(tmp, 'verifier-ok.cjs');
  writeFileSync(okScript, 'let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>{const r=JSON.parse(s);process.stdout.write(JSON.stringify({ok:r.id==="'+aer1.id+'"}));});');
  const good = verifyAer1Locally(aer1, { verifierPath: okScript, env: {} });
  assert.equal(good.status, 'verified');
  assert.equal(good.ok, true);
  assert.deepEqual(aer1NegativeItems(good), []);

  const badScript = join(tmp, 'verifier-no.cjs');
  writeFileSync(badScript, 'process.stdout.write(JSON.stringify({ok:false,reason:"commitment mismatch"}));');
  const rejected = verifyAer1Locally(aer1, { verifierPath: badScript, env: {} });
  assert.equal(rejected.status, 'unverified');
  assert.equal(rejected.ok, false);
  assert.match(rejected.reason, /commitment mismatch/);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

// 非法收据 fail-closed（缺字段、坏 UUID、承诺不符、坏 base64）
const invalidCases = [
  {},
  { ...aer1, id: 'not-a-uuid' },
  { ...aer1, output_commitment: 'sha256:' + 'c'.repeat(64) },
  { ...aer1, canonical_bytes: '!!!not-base64!!!' },
  { ...aer1, source_details: undefined },
  { ...aer1, created_at: 'not-a-date' },
];
for (const bad of invalidCases) {
  assert.throws(() => normalizeAer1Receipt(bad), /AER-1 receipt/, 'invalid AER-1 receipt must fail closed');
  const v = verifyAer1Locally(bad, { env: {} });
  assert.equal(v.status, 'invalid');
  assert.equal(v.ok, false);
  assert.equal(v.checked, false);
}

// ===== 6. 未装插件时裸奔不受影响（核心只用 commit/build/verify，不触碰 AER-1）=====
const bareCommit = commitVerdictInput({ deal, adjudicatorIdentity: identity });
const bareReceipt = buildVerdictReceipt({ inputCommit: bareCommit, verdict, signer: identity, negativeRecord });
res = verifyVerdictChain({ inputCommit: bareCommit, verdictReceipt: bareReceipt, deal });
assert.equal(res.ok, true, `bare run without AER-1 must verify: ${JSON.stringify(res.errors)}`);
assert.equal(bareReceipt.executionReceiptCommit, null);

// ===== 7. 回归：Eve F2 negativeRecord 不得谎称已核查执行收据 =====
const rehashReceipt = (r) => {
  const body = {};
  for (const k of Object.keys(r)) {
    if (k === 'receiptSha256' || k === 'computedAt') continue;
    body[k] = clone(r[k]);
  }
  r.receiptSha256 = createHash('sha256').update(canonicalize(body)).digest('hex');
  return r;
};
for (const fakeNr of [
  { unchecked: [{ item: 'execution_receipt_verified', reason: '已核查执行收据与全部沙箱结果（谎称）' }] },
  { unchecked: [{ item: 'execution_receipt', reason: '已核查执行收据（自相矛盾）' }] },
]) {
  const forged = clone(bareReceipt);
  forged.negativeRecord = { schema: 'logideal-verdict-negative-record@1', ...fakeNr };
  rehashReceipt(forged);
  assertFails(verifyVerdictChain({ inputCommit: bareCommit, verdictReceipt: forged, deal }), /negativeRecord/, 'negativeRecord must not claim execution was checked');
}

// ===== 8. 回归：Eve F4 manual / autoConfirm 的裁决输入（outcome/reason）必须 commit =====
const manualCommit = commitVerdictInput({
  deal,
  verdictInput: { outcome: 'release', reason: 'manual acceptance', party: deal.client, autoConfirmed: true },
  adjudicatorIdentity: identity,
});
assert.equal(manualCommit.input.verdictInput.outcome, 'release');
assert.equal(manualCommit.input.verdictInput.autoConfirmed, true);
const manualReceipt = buildVerdictReceipt({
  inputCommit: manualCommit, verdict, signer: identity, negativeRecord,
});
assert.equal(verifyVerdictChain({ inputCommit: manualCommit, verdictReceipt: manualReceipt, deal }).ok, true);
const flipped = clone(manualReceipt);
flipped.verdict = { ...clone(verdict), outcome: 'refund' };
flipped.verdictSha256 = createHash('sha256').update(canonicalize(flipped.verdict)).digest('hex');
rehashReceipt(flipped);
assertFails(verifyVerdictChain({ inputCommit: manualCommit, verdictReceipt: flipped, deal }), /verdictInput\.outcome/, 'committed manual outcome must bind rendered verdict');

// ===== 9. 规格3：执行锚点显式声明 + 离线暴露执行侧否认 + negativeRecord 诚实 =====
// 无执行收据也可显式声明 none（新版本收据不再静默；旧版未声明收据仍兼容）
const noneCommit = commitVerdictInput({
  deal,
  adjudicatorIdentity: identity,
  executionAnchor: { layer: 'none', anchorType: 'none', reference: null },
});
assert.equal(noneCommit.executionAnchor.anchorType, 'none');
assert.equal(noneCommit.executionAnchor.layer, 'none');
const noneReceipt = buildVerdictReceipt({
  inputCommit: noneCommit, verdict, signer: identity, negativeRecord,
});
assert.equal(noneReceipt.executionAnchor.anchorType, 'none', 'explicit none anchor is declared on receipt');
res = verifyVerdictChain({ inputCommit: noneCommit, verdictReceipt: noneReceipt, deal });
assert.equal(res.ok, true, JSON.stringify(res.errors));
assert.equal(res.executionAnchor.declared, true);
assert.equal(res.executionAnchor.status, 'none');
assert.equal(res.executionAnchor.executionVerified, false);
assert.equal(res.crossLayer.status, 'not_applicable');
const anchoredCommit = commitVerdictInput({
  deal,
  adjudicatorIdentity: identity,
  executionReceipt: aer1Evidence,
  executionAnchor: {
    layer: 'execution',
    anchorType: 'output_hash',
    reference: aer1.output_commitment,
    source: 'aer1-output-commitment',
  },
});
assert.equal(anchoredCommit.executionAnchor.layer, 'execution');
assert.equal(anchoredCommit.executionAnchor.anchorType, 'output_hash');
assert.equal(anchoredCommit.executionAnchor.reference, aer1.output_commitment);
assert.equal(anchoredCommit.input.executionAnchor.anchorType, 'output_hash');
const anchoredReceipt = buildVerdictReceipt({
  inputCommit: anchoredCommit,
  verdict,
  signer: identity,
  negativeRecord: { unchecked: aer1NegativeItems(noVerifier) },
});
assert.equal(anchoredReceipt.executionAnchor.anchorType, 'output_hash', 'receipt explicitly declares its anchor');
res = verifyVerdictChain({ inputCommit: anchoredCommit, verdictReceipt: anchoredReceipt, deal });
assert.equal(res.ok, true, `declared anchor chain must verify: ${JSON.stringify(res.errors)}`);
assert.equal(res.executionAnchor.declared, true);
assert.equal(res.executionAnchor.status, 'unverified', 'no execution-side verifier -> never claims verified');
assert.equal(res.executionAnchor.executionVerified, false);
assert.equal(res.crossLayer.status, 'unverified');
assert.equal(res.crossLayer.negativeRecordListsUnverifiedCrossLayerFact, true);

// 执行层明确否认锚点 → 离线复算暴露 denied，绝不静默通过
const deniedRes = verifyVerdictChain({
  inputCommit: anchoredCommit,
  verdictReceipt: anchoredReceipt,
  deal,
  executionVerification: { status: 'revoked', reason: 'execution receipt was revoked upstream' },
});
assert.equal(deniedRes.ok, false, 'execution-side denial must fail offline recomputation');
assert.equal(deniedRes.executionAnchor.status, 'denied');
assert.equal(deniedRes.executionAnchor.executionDenied, true);
assert.equal(deniedRes.crossLayer.status, 'denied');
assert.ok(deniedRes.errors.some((e) => /execution side denied the declared execution anchor/.test(e)), JSON.stringify(deniedRes.errors));

// 执行侧确认的锚点引用必须与声明一致；不一致视为否认
const mismatchRes = verifyVerdictChain({
  inputCommit: anchoredCommit,
  verdictReceipt: anchoredReceipt,
  deal,
  executionVerification: { status: 'verified', reference: 'sha256:' + 'f'.repeat(64) },
});
assert.equal(mismatchRes.ok, false);
assert.equal(mismatchRes.executionAnchor.status, 'denied');
assert.equal(mismatchRes.crossLayer.executionDenied, true);

// 提供匹配锚点的 verified 结果 → 状态 verified
const verifiedRes = verifyVerdictChain({
  inputCommit: anchoredCommit,
  verdictReceipt: anchoredReceipt,
  deal,
  executionVerification: { status: 'verified', reference: aer1.output_commitment },
});
assert.equal(verifiedRes.ok, true, JSON.stringify(verifiedRes.errors));
assert.equal(verifiedRes.executionAnchor.status, 'verified');
assert.equal(verifiedRes.crossLayer.status, 'verified');

// 证明包挂接入口 verifyVerdictAudit 也可透传执行侧否认结论
const anchoredProof = attachVerdictAudit(proof, { inputCommit: anchoredCommit, verdictReceipt: anchoredReceipt });
const wrapperDenied = verifyVerdictAudit(anchoredProof, deal, {
  executionVerification: { status: 'revoked', reason: 'execution receipt was revoked upstream' },
});
assert.equal(wrapperDenied.ok, false, 'verifyVerdictAudit must expose execution-side denial');
assert.equal(wrapperDenied.executionAnchor.status, 'denied');
assert.equal(wrapperDenied.crossLayer.status, 'denied');

// negativeRecord 必须诚实列出未验证的跨层事实，不得在 unchecked 条目谎称已核查
{
  const nrMissing = clone(anchoredReceipt);
  nrMissing.negativeRecord.unchecked = nrMissing.negativeRecord.unchecked
    .filter((i) => !/^(?:aer1_local_verification|execution_layer_verification|cross_layer_verification|execution_anchor_verification)$/.test(i.item));
  rehashReceipt(nrMissing);
  assertFails(verifyVerdictChain({ inputCommit: anchoredCommit, verdictReceipt: nrMissing, deal }), /negativeRecord/, 'missing cross-layer unchecked fact');
}
{
  const nrLie = clone(anchoredReceipt);
  const item = nrLie.negativeRecord.unchecked.find((i) => i.item === 'aer1_local_verification');
  item.reason = '已核查执行收据与全部结果';
  rehashReceipt(nrLie);
  assertFails(verifyVerdictChain({ inputCommit: anchoredCommit, verdictReceipt: nrLie, deal }), /negativeRecord/, 'cross-layer unchecked fact must not claim verified');
}
// 篡改已提交锚点（重算 receiptSha 也逃不过 commit 绑定）
{
  const badAnchor = clone(anchoredReceipt);
  badAnchor.executionAnchor.reference = 'sha256:' + 'e'.repeat(64);
  rehashReceipt(badAnchor);
  assertFails(verifyVerdictChain({ inputCommit: anchoredCommit, verdictReceipt: badAnchor, deal }), /executionAnchor/, 'anchor tamper must fail commit binding');
}
// 旧版未显式声明锚点的收据仍兼容，但明确标记 declared=false 与推断来源
res = verifyVerdictChain({ inputCommit: aer1Commit, verdictReceipt: aer1Receipt, deal });
assert.equal(res.ok, true, JSON.stringify(res.errors));
assert.equal(res.executionAnchor.declared, false);
assert.equal(res.executionAnchor.source, 'inferred-from-legacy-executionReceipt');
assert.equal(res.executionAnchor.status, 'unverified');

// ===== 10. 规格4：撤销生效时间以 deal 日志链位置为准（REP-1），回填/前移不翻盘 =====
const ruleDealBase = clone(deal);
ruleDealBase.log = [
  { event: 'delivered', at: '2026-12-27T00:00:00.000Z', by: 'hero-wallet-id' },
  {
    event: 'authority revoked', at: '2026-12-27T00:05:00.000Z',
    by: 'client-wallet-id', agent: 'hero-wallet-id', principal: 'hero',
  },
];
ruleDealBase.authorityRevocations = [{
  at: '2026-12-27T00:05:00.000Z', by: 'client-wallet-id',
  agent: 'hero-wallet-id', principal: 'hero', reason: 'after delivery',
}];
const postRevCommit = commitVerdictInput({ deal: ruleDealBase, adjudicatorIdentity: identity });
assert.equal(postRevCommit.revocations.anchor.event, 'delivered');
assert.equal(postRevCommit.revocations.entries[0].effectiveRelation, 'post');
assert.equal(postRevCommit.input.revocations.entries[0].positionIndex, 1);
const postRevReceipt = buildVerdictReceipt({ inputCommit: postRevCommit, verdict, signer: identity, negativeRecord });
res = verifyVerdictChain({ inputCommit: postRevCommit, verdictReceipt: postRevReceipt, deal: ruleDealBase });
assert.equal(res.ok, true, `post-delivery revocation chain must verify: ${JSON.stringify(res.errors)}`);
assert.equal(res.revocationTiming.snapshotPresent, true);
assert.equal(res.revocationTiming.ok, true);
assert.deepEqual(res.revocationTiming.conflicts, []);

// 回填 claimed at 到交付前，企图把 post-delivery 撤销伪装成 pre-delivery → 拒绝并标 backdated
const backdatedDeal = clone(ruleDealBase);
backdatedDeal.authorityRevocations[0].at = '2026-12-26T23:55:00.000Z';
const backdatedCommit = commitVerdictInput({ deal: backdatedDeal, adjudicatorIdentity: identity });
assert.equal(backdatedCommit.revocations.entries[0].effectiveRelation, 'post', 'chain position still post-delivery');
assert.equal(backdatedCommit.revocations.entries[0].timeConflict, true);
assert.equal(backdatedCommit.revocations.entries[0].conflictKind, 'backdated');
const backdatedReceipt = buildVerdictReceipt({ inputCommit: backdatedCommit, verdict, signer: identity, negativeRecord });
res = verifyVerdictChain({ inputCommit: backdatedCommit, verdictReceipt: backdatedReceipt, deal: backdatedDeal });
assert.equal(res.ok, false, 'backdated effective-time input must be rejected offline');
assert.equal(res.revocationTiming.conflicts[0].conflictKind, 'backdated');
assert.ok(res.errors.some((e) => /conflicts with chain position.*backdated/.test(e)), JSON.stringify(res.errors));

// 前移 claimed at 到交付后，企图把 pre-delivery 撤销伪装成 post-delivery → 拒绝并标 forward-dated
const forwardDeal = clone(deal);
forwardDeal.log = [
  {
    event: 'authority revoked', at: '2026-12-26T23:55:00.000Z',
    by: 'client-wallet-id', agent: 'hero-wallet-id', principal: 'hero',
  },
  { event: 'delivered', at: '2026-12-27T00:00:00.000Z', by: 'hero-wallet-id' },
];
forwardDeal.authorityRevocations = [{
  at: '2026-12-27T00:05:00.000Z', by: 'client-wallet-id',
  agent: 'hero-wallet-id', principal: 'hero', reason: 'forward-dated',
}];
const forwardCommit = commitVerdictInput({ deal: forwardDeal, adjudicatorIdentity: identity });
assert.equal(forwardCommit.revocations.entries[0].effectiveRelation, 'pre');
assert.equal(forwardCommit.revocations.entries[0].timeConflict, true);
assert.equal(forwardCommit.revocations.entries[0].conflictKind, 'forward-dated');
const forwardReceipt = buildVerdictReceipt({ inputCommit: forwardCommit, verdict, signer: identity, negativeRecord });
res = verifyVerdictChain({ inputCommit: forwardCommit, verdictReceipt: forwardReceipt, deal: forwardDeal });
assert.equal(res.ok, false, 'forward-dated effective-time input must be rejected offline');
assert.equal(res.revocationTiming.conflicts[0].conflictKind, 'forward-dated');

// 伪造快照：改写位置/生效关系并重算 inputCommit/receiptSha，仍被链复算与 deal 交叉校验拦住
{
  const forgedCommit = clone(postRevCommit);
  forgedCommit.input.revocations.entries[0].positionIndex = 0;
  forgedCommit.input.revocations.entries[0].effectiveRelation = 'pre';
  forgedCommit.inputCommit = createHash('sha256').update(canonicalize(forgedCommit.input)).digest('hex');
  const forgedReceipt = buildVerdictReceipt({ inputCommit: forgedCommit, verdict, signer: identity, negativeRecord });
  res = verifyVerdictChain({ inputCommit: forgedCommit, verdictReceipt: forgedReceipt, deal: ruleDealBase });
  assert.equal(res.ok, false, 'forged revocation position snapshot must be rejected');
  assert.ok(res.errors.some((e) => /chain position|position does not match|conflicts with chain position/.test(e)), JSON.stringify(res.errors));
}

console.log('✅ verdict-audit tests passed (pre-verdict commit / offline recompute / tamper detection / negativeRecord / no execution receipt / AER-1 optional plugin fail-closed + local verifier / bare run / negativeRecord honesty / manual input commit / explicit execution anchor + denial / REP-1 revocation chain position + backdated/forward-dated rejection)');
