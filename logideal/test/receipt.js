// 收据闭环（D-51）测试：通用回执契约 + 两条内建轨道的真实回执。
// 不联网、不碰真钱；只验证「凭什么说 / 是不是本单 / 金额对不对 / 有没有冒充移动」。
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  stampReceipt, bindReceiptToBody, checkReceipt, describeReceipt,
  DealStore, postQuest, acceptQuest, submitEvidence, settleQuest, refundQuest, createWallet,
} from '../src/index.js';

let passed = 0;
function check(name, fn) {
  try { fn(); passed += 1; console.log(`ok - ${name}`); }
  catch (e) { console.error(`FAIL - ${name}`); throw e; }
}

const SHA = 'a'.repeat(64);
const SHA2 = 'b'.repeat(64);
const TXID = 'c'.repeat(64);
const DEAL = 'deal_receipt_test';

// 1. 文件/托管类：sha256 推断，不可声称 executable
check('sha256 receipts are stamped, bound and described honestly', () => {
  const r = stampReceipt({ kind: 'file-locked', sha256: SHA }, {
    rail: 'file', phase: 'lock', dealId: DEAL, amount: '1', unit: null,
  });
  assert.equal(r.v, 1);
  assert.equal(r.rail, 'file');
  assert.equal(r.phase, 'lock');
  assert.equal(r.dealId, DEAL);
  assert.equal(r.amount, '1');
  assert.deepEqual(r.proof, { type: 'sha256', value: SHA });
  assert.equal(r.executable, false, 'a custody digest never claims money moved');
  assert.match(describeReceipt(r), /sha256/);
  assert.match(describeReceipt(r), /1/);
  assert.match(describeReceipt(r), new RegExp(SHA));
});

// 2. 链上类：txid 才允许 executable=true；金额必须是整数字符串
check('txid receipts may be executable and amounts stay integer strings', () => {
  const r = stampReceipt({ txid: TXID, executable: true }, {
    rail: 'btc-2of2', phase: 'release', dealId: DEAL, amount: '150000', unit: 'sat',
  });
  assert.deepEqual(r.proof, { type: 'txid', value: TXID });
  assert.equal(r.executable, true);
  assert.equal(r.unit, 'sat');
  assert.match(describeReceipt(r), /txid/);
  assert.throws(() => stampReceipt({}, { rail: 'x', phase: 'release', dealId: DEAL, amount: 1.5 }), /integer string/);
  assert.throws(() => stampReceipt({}, { rail: 'x', phase: 'release', dealId: DEAL, amount: '-1' }), /integer string/);
  assert.throws(() => stampReceipt({ sha256: SHA, executable: true }, {
    rail: 'x', phase: 'release', dealId: DEAL, amount: '1',
  }), /only be executable when it carries a txid/);
});

// 3. 记录正文绑定：稳定哈希，签名前后不变
check('receipts bind to the record body hash, not to a moving final hash', () => {
  const r = stampReceipt({ sha256: SHA }, { rail: 'file', phase: 'release', dealId: DEAL, amount: '1' });
  assert.equal(r.bodySha256, null);
  const bound = bindReceiptToBody(r, SHA2.toUpperCase());
  assert.equal(bound.bodySha256, SHA2);
  assert.equal(r.bodySha256, null, 'binding returns a copy, never mutates the original');
  assert.throws(() => bindReceiptToBody(r, 'nope'), /64-hex/);
});

// 4. 校验：本单 / 本轨道 / 本阶段 / 本金额 / 本记录正文，任何一项不符都拒
check('checkReceipt rejects foreign rail, phase, deal, amount and body hash', () => {
  const base = stampReceipt({ sha256: SHA }, {
    rail: 'file', phase: 'release', dealId: DEAL, amount: '1', bodySha256: SHA2,
  });
  assert.equal(checkReceipt(base, {
    rail: 'file', phase: 'release', dealId: DEAL, amount: '1', bodySha256: SHA2,
  }).ok, true);

  const cases = [
    [{ rail: 'manual' }, /rail/],
    [{ phase: 'refund' }, /phase/],
    [{ dealId: 'other' }, /different deal/],
    [{ amount: '2' }, /amount/],
    [{ bodySha256: SHA }, /not bound/],
  ];
  for (const [override, re] of cases) {
    const r = checkReceipt(base, { rail: 'file', phase: 'release', dealId: DEAL, amount: '1', bodySha256: SHA2, ...override });
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => re.test(e)), `expected ${re}, got ${r.errors.join('; ')}`);
  }
  const legacy = { ...base };
  delete legacy.v;
  assert.ok(checkReceipt(legacy, {}).errors.some((e) => /version/.test(e)), 'receipts without v:1 are refused');
});

// 5. 指令类回执：诚实标注，不能拿来冒充“已付款”
check('instruction-only receipts are allowed but never executable', () => {
  const r = stampReceipt({ kind: 'manual-instruction' }, {
    rail: 'manual', phase: 'release', dealId: DEAL, amount: '10', unit: '图片币',
  });
  assert.deepEqual(r.proof, { type: 'none', value: null });
  assert.equal(r.executable, false);
  assert.match(describeReceipt(r), /仅指令/);
  const strict = checkReceipt(r, { rail: 'manual', phase: 'release', dealId: DEAL, requireExecutable: true });
  assert.equal(strict.ok, false);
  assert.ok(strict.errors.some((e) => /txid/.test(e)));
});

// 6. 真实内置轨道：file 的上锁/放行/退款都带同一套回执
const root = mkdtempSync(join(tmpdir(), 'logideal-receipt-'));
try {
  const alice = createWallet(root, 'alice');
  const bob = createWallet(root, 'bob');
  const store = new DealStore(alice.dir);
  const money = join(root, 'money.png');
  writeFileSync(money, Buffer.from('receipt-test-money'));

  await (async () => {
    const d = await postQuest(store, {
      client: alice.walletId, title: '收据闭环', filePath: money,
      faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
    });
    assert.equal(d.railLock.receipt.phase, 'lock');
    assert.equal(d.railLock.receipt.bodySha256, null, 'lock receipts have no record body yet');
    assert.equal(d.railLock.receipt.proof.value, d.asset.sha256);

    acceptQuest(store, d.id, bob.walletId, { signer: bob });
    submitEvidence(store, d.id, bob.walletId, 'fulfilled: 已送达');
    await settleQuest(store, d.id, 'mock');
    const settled = store.get(d.id);
    const rel = settled.release.receipt;
    assert.equal(rel.phase, 'release');
    assert.equal(rel.dealId, d.id);
    assert.equal(rel.amount, '1');
    assert.equal(rel.recordHash, null, 'the final recordHash is not known when the receipt is made');
    assert.equal(rel.bodySha256, null, 'body binding happens when the verdict card is exported');
    assert.equal(checkReceipt(rel, { rail: 'file', phase: 'release', dealId: d.id, amount: '1' }).ok, true);

    const r = await postQuest(store, {
      client: alice.walletId, title: '退款回执', filePath: money,
      faceValue: '1 图片币', terms: '不做了', timeoutSec: 3600, signer: alice,
    });
    await refundQuest(store, r.id, { caller: alice.walletId });
    const refunded = store.get(r.id);
    assert.equal(refunded.refund.receipt.phase, 'refund');
    assert.equal(refunded.refund.receipt.dealId, r.id);
    assert.equal(refunded.refund.receipt.amount, '1');
    assert.equal(refunded.refund.receipt.proof.type, 'sha256');
    assert.equal(checkReceipt(refunded.refund.receipt, {
      rail: 'file', phase: 'refund', dealId: r.id, amount: '1',
    }).ok, true);
    console.log('ok - real file rail emits lock/release/refund receipts that pass the contract');
    passed += 1;
  })();
} finally {
  rmSync(root, { recursive: true, force: true });
}

console.log(`✅ receipts (D-51) passed (${passed} groups: sha256/txid/binding/foreign/instruction/real-rail)`);
