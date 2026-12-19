// LogiDeal v0.2 期二 — 资产轨道接缝（D-40）
// 只验证一件事：**裁判放行的那一刻，裁决有没有被正确交给轨道**，以及轨道失败时核心绝不谎报已放行。
// 不复测卡片传输（那是 test/peer.js 的事），也不模拟任何真实链。
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence, settleQuest, refundQuest,
  listRails, getRail, registerRail, registerAdjudicator,
} from '../src/index.js';

// 测试轨道用同一个公开接口注册——顺带证明这个接口足够外部插件用，不需要开后门。
function createRecordingRail(name = 'recording') {
  const calls = [];
  const snap = (ctx) => ({
    dealId: ctx?.deal?.id ?? null,
    amount: ctx?.amount ?? null,
    verdict: ctx?.verdict ? JSON.parse(JSON.stringify(ctx.verdict)) : null,
    keys: Object.keys(ctx ?? {}).sort(),
  });
  registerRail(name, {
    label: '测试记录轨道',
    capabilities: () => ({ escrow: true, atomic: true, custodian: 'third', requiresOnline: false, testOnly: true }),
    lock: (ctx) => { calls.push({ ...snap(ctx), method: 'lock' }); return { ref: `${name}-lock` }; },
    release: (ctx) => { calls.push({ ...snap(ctx), method: 'release' }); return { ref: `${name}-release`, receipt: { kind: 'recording' } }; },
    refund: (ctx) => { calls.push({ ...snap(ctx), method: 'refund' }); return { ref: `${name}-refund`, receipt: { kind: 'recording' } }; },
  });
  return { name, calls };
}

function registerFailingRail(name = 'failing', where = 'release') {
  registerRail(name, {
    label: '测试失败轨道',
    capabilities: () => ({ escrow: false, atomic: false, custodian: 'none', requiresOnline: false, testOnly: true }),
    lock: () => { if (where === 'lock') throw new Error('lock refused'); return { ref: 'ok' }; },
    release: () => { if (where === 'release') throw new Error('rail offline'); return { ref: 'ok' }; },
    refund: () => { if (where === 'refund') throw new Error('rail offline'); return { ref: 'ok' }; },
  });
  return name;
}

const root = mkdtempSync(join(tmpdir(), 'logideal-rail-'));
try {
  const alice = createWallet(root, 'alice'); // 委托方
  const bob = createWallet(root, 'bob');     // 受托方
  const store = new DealStore(alice.dir);
  const money = join(root, 'money.png');
  writeFileSync(money, Buffer.from('rail-test-money'));

  const post = (extra = {}) => postQuest(store, {
    client: alice.walletId, title: '轨道测试', filePath: money,
    faceValue: '10 图片币', terms: '送达即完成', timeoutSec: 3600,
    signer: alice, ...extra,
  });
  const fulfil = (id) => {
    acceptQuest(store, id, bob.walletId, { signer: bob });
    submitEvidence(store, id, bob.walletId, 'fulfilled: 已送达');
  };

  // ===== 1. 轨道清单：能力必须照实说（界面就靠它，不许美化）=====
  const rails = listRails();
  const file = rails.find((r) => r.name === 'file');
  const manual = rails.find((r) => r.name === 'manual');
  assert.ok(file && manual, 'file 与 manual 轨道内建可用');
  assert.equal(file.capabilities.escrow, true, 'file 轨道是真托管');
  assert.equal(file.capabilities.custodian, 'self', 'file 轨道的托管人是用户自己');
  assert.equal(manual.capabilities.escrow, false, 'manual 轨道不托管');
  assert.equal(manual.capabilities.custodian, 'none', 'manual 轨道没有托管人');

  // ===== 2. 默认轨道是 file，旧行为不变（回归）=====
  const d1 = await post();
  assert.equal(d1.rail, 'file', '不传 rail 时默认 file');
  assert.equal(d1.railLock.receipt.v, 1, 'D-51：挂单也留通用回执');
  assert.equal(d1.railLock.receipt.phase, 'lock', 'D-51：回执写明是上锁阶段');
  assert.equal(d1.railLock.receipt.dealId, d1.id, 'D-51：上锁回执绑定本单');
  assert.equal(d1.railLock.receipt.proof.type, 'sha256', 'D-51：文件托管用 sha256 证明存了什么');
  assert.equal(d1.railLock.receipt.proof.value, d1.asset.sha256, 'D-51：回执摘要与密文原件一致');
  fulfil(d1.id);
  await settleQuest(store, d1.id, 'mock');
  const s1 = store.get(d1.id);
  assert.equal(s1.state, 'settled', 'file 轨道照旧结案');
  assert.equal(s1.release.rail, 'file', '放行记录写明走的哪条轨道');
  assert.equal(s1.release.receipt.kind, 'file-custody', 'file 轨道回执类型正确');
  assert.equal(s1.release.receipt.claimableBy, bob.walletId, '回执写明谁可以取');
  assert.equal(s1.release.receipt.v, 1, 'D-51：放行回执有通用版本');
  assert.equal(s1.release.receipt.phase, 'release', 'D-51：放行回执写明阶段');
  assert.equal(s1.release.receipt.dealId, d1.id, 'D-51：放行回执绑定本单');
  assert.equal(s1.release.receipt.amount, '1', 'D-51：放行回执写明数量');
  assert.equal(s1.release.receipt.executable, false, 'D-51：文件回执不冒充“钱已经动了”');
  assert.equal(s1.release.receipt.proof.type, 'sha256', 'D-51：文件回执用托管摘要作证');

  // ===== 3. 接缝契约：轨道只拿到裁决，不拿到别的 =====
  const rec = createRecordingRail('rec-only-verdict');
  const d2 = await post({ rail: rec.name });
  assert.equal(d2.railLock.ref, 'rec-only-verdict-lock', '挂单时调用 lock');
  assert.deepEqual(rec.calls[0].keys, ['deal', 'store'], 'lock 只收到 deal + store');
  fulfil(d2.id);
  await settleQuest(store, d2.id, 'mock');
  const rel = rec.calls.find((c) => c.method === 'release');
  assert.ok(rel, '放行时调用 release');
  assert.deepEqual(rel.keys, ['amount', 'deal', 'store', 'verdict'], 'release 只收到 deal + store + verdict + 核核算好的金额');
  assert.equal(rel.amount, '1', 'file 类不可拆：默认值就是 1，轨道不许自己猜');
  assert.equal(rel.dealId, d2.id, '轨道知道是哪一单');
  assert.equal(rel.verdict.outcome, 'release', '轨道收到的裁决结果是 release');
  assert.equal(rel.verdict.adjudicator, 'mock', '轨道收到的裁决带裁决者');
  assert.equal(rel.verdict.reason, store.get(d2.id).verdict.reason, '轨道收到的裁决与落库的裁决逐字一致');
  assert.ok(rel.verdict.at, '裁决带时间戳（轨道据此刻执行，不再自己判断）');

  // ===== 4. manual 轨道：不托管，只出付款指引 =====
  const d3 = await post({ rail: 'manual' });
  fulfil(d3.id);
  await settleQuest(store, d3.id, 'mock');
  const s3 = store.get(d3.id);
  assert.equal(s3.release.receipt.kind, 'manual-instruction', 'manual 轨道回执是付款指引');
  assert.equal(s3.release.receipt.proof.type, 'none', 'D-51：人工轨道没有客观付款证据');
  assert.equal(s3.release.receipt.executable, false, 'D-51：人工指令不得声称钱已动');
  assert.equal(s3.release.receipt.phase, 'release', 'D-51：人工回执也写明阶段');
  assert.equal(s3.release.receipt.pay, '10 图片币', '指引写明金额');
  assert.equal(s3.release.receipt.to, bob.walletId, '指引写明收款方');
  assert.equal(s3.release.receipt.memo, d3.id, '指引写明备注（防串单）');
  assert.ok(String(s3.release.public.instruction).includes(bob.walletId), '给人看的一句话也在');

  // ===== 5. 轨道失败 → 绝不留下"已结算但钱没动" =====
  registerFailingRail('rail-down', 'release');
  const d4 = await post({ rail: 'rail-down' });
  fulfil(d4.id);
  await assert.rejects(() => settleQuest(store, d4.id, 'mock'), /rail rail-down\.release failed/, '轨道失败必须抛错');
  const s4 = store.get(d4.id);
  assert.equal(s4.state, 'accepted', '轨道失败后状态回滚，不是 settled');
  assert.equal(s4.release, undefined, '没有放行记录');
  assert.ok(s4.log.some((l) => l.event === 'release-failed'), '留痕：放行失败');
  assert.ok(!s4.log.some((l) => l.event === 'settled'), '绝不写入 settled 日志');

  // ===== 6. 退款同样走轨道，失败也不许结案 =====
  registerFailingRail('rail-down-refund', 'refund');
  const d5 = await post({ rail: 'rail-down-refund', timeoutSec: 1 });
  await new Promise((r) => setTimeout(r, 1100));
  await assert.rejects(() => refundQuest(store, d5.id, { caller: alice.walletId }), /rail rail-down-refund\.refund failed/, '轨道退款失败必须抛错');
  const s5 = store.get(d5.id);
  assert.equal(s5.state, 'posted', '退款失败后状态不动');
  assert.equal(s5.refund, undefined, '没有退款记录');

  // manual 轨道的退款回执（资产本就未托管）
  const d6 = await post({ rail: 'manual', timeoutSec: 1 });
  await new Promise((r) => setTimeout(r, 1100));
  await refundQuest(store, d6.id, { caller: alice.walletId });
  assert.equal(store.get(d6.id).refund.receipt.kind, 'manual-refund', 'manual 退款回执类型正确');

  // ===== 7. 未注册 / 拒绝上锁的轨道：挂单即拒，绝不落单 =====
  const before = Object.keys(store.deals).length;
  await assert.rejects(() => post({ rail: 'no-such-rail' }), /rail not found: no-such-rail/, '未知轨道直接拒');
  assert.equal(Object.keys(store.deals).length, before, '未知轨道不留下半成品');
  registerFailingRail('rail-lock-down', 'lock');
  await assert.rejects(() => post({ rail: 'rail-lock-down' }), /rail rail-lock-down\.lock failed/, '轨道拒绝上锁即拒单');
  assert.equal(Object.keys(store.deals).length, before, '上锁失败也不留下半成品');

  // ===== 8. 插件可注册、不可静默覆盖 =====
  assert.throws(() => registerRail('file', {
    capabilities: () => ({}), lock: () => ({}), release: () => ({}), refund: () => ({}),
  }), /already registered/, '重复注册直接拒，防静默顶掉内建轨道');
  assert.throws(() => registerRail('half-baked', { label: 'x' }), /must implement lock/, '接口不全直接拒');
  assert.equal(getRail('file').name, 'file', '内建轨道仍在');

  // ===== 9. D-44：结构化面值——「合适数量」由裁决算，轨道照数执行 =====
  registerAdjudicator('ratio-40', {
    adjudicate: () => ({ outcome: 'release', ratio: 0.4, reason: 'partial delivery, 40%' }),
  });
  // 挂单时就把非法面值挡掉（小数点、不可拆资产给多份、币缺单位）
  await assert.rejects(
    () => post({ value: { kind: 'coin', amount: '1.5', unit: 'sat' } }),
    /digits only/, '小数金额在挂单时就拒（全链路只用整数字符串）',
  );
  await assert.rejects(
    () => post({ value: { kind: 'file', amount: '2' } }),
    /indivisible/, '一份文件不能声明成两份',
  );
  await assert.rejects(
    () => post({ value: { kind: 'coin', amount: '1000' } }),
    /requires a unit/, '币必须带单位（聪/wei/USDT）',
  );

  const coinRail = createRecordingRail('rec-coin');
  const coinDeal = await post({
    rail: coinRail.name,
    faceValue: '100000 聪',
    value: { kind: 'coin', amount: '100000', unit: 'sat', minConf: 2 },
  });
  assert.equal(coinDeal.value.amount, '100000', '结构化面值存在单子上');
  assert.equal(coinDeal.rail, coinRail.name, '这单走币轨道（测试记录轨道）');
  fulfil(coinDeal.id);
  await settleQuest(store, coinDeal.id, 'ratio-40');
  const coinRel = coinRail.calls.find((c) => c.method === 'release');
  assert.equal(coinRel.amount, '40000', '40% 放行 = 40000 聪，由核核算出来交给轨道');
  const coinRec = store.get(coinDeal.id).record;
  assert.equal(coinRec.payAmount, '40000', '记录写下实际放行数量（收据闭环）');
  assert.equal(coinRec.value.unit, 'sat', '记录保留单位');
  assert.equal(coinRec.faceValue, '100000 聪', '人看的标签照旧保留');

  // 不可拆资产：中间比例必须当场拒，且绝不能先动轨道
  const fileRail = createRecordingRail('rec-file-ratio');
  const fileDeal = await post({ rail: fileRail.name });
  fulfil(fileDeal.id);
  await assert.rejects(
    () => settleQuest(store, fileDeal.id, 'ratio-40'),
    /indivisible: verdict.ratio must be 0 or 1/,
    '一份文件不能按 40% 放行',
  );
  assert.equal(store.get(fileDeal.id).state, 'accepted', '拒绝后状态不动，可重新裁决');
  assert.ok(!fileRail.calls.some((c) => c.method === 'release'), '算不出金额时绝不调用轨道');

  console.log('✅ rail (verdict→rail seam) passed (list/manual/file/only-verdict-passed/release-fail-rollback/refund-fail-rollback/unknown-rail/lock-fail/no-silent-replace/value-int/coin-partial/indivisible-rejected)');
} finally {
  rmSync(root, { recursive: true, force: true });
}
