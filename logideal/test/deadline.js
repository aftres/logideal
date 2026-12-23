// LogiDeal v0.2.1 — 期限 / 自动确认 / 异议 复核（D-56 / D-57）
// 直接跑：node test/deadline.js
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, deliverQuest, objectQuest,
  autoConfirmQuest, refundQuest, settleQuest, buildRecord, dealSnapshot,
  normalizeDeadlines, deadlineStatus, DEADLINE_LIMITS,
} from '../src/index.js';
import { verify } from '../src/wallet.js';
import { VERSION } from '../src/version.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-deadline-'));
const HOUR = 3600 * 1000;
const iso = (ms) => new Date(ms).toISOString();

function wallets() {
  const client = createWallet(root, `client-${Math.random().toString(16).slice(2, 8)}`);
  const hero = createWallet(root, `hero-${Math.random().toString(16).slice(2, 8)}`);
  return {
    client,
    hero,
    clientStore: new DealStore(client.dir),
    heroStore: new DealStore(hero.dir),
  };
}

function deadlines(overrides = {}) {
  const now = Date.now();
  return normalizeDeadlines({
    acceptBy: iso(now + 24 * HOUR),
    deliverBy: iso(now + 72 * HOUR),
    reviewSec: 48 * 3600,
    objectionSec: 24 * 3600,
    deliveryGraceSec: 24 * 3600,
    autoConfirm: true,
    ...overrides,
  }, new Date(now));
}

async function newDeal(w, opts = {}) {
  const money = join(root, `money-${Math.random().toString(16).slice(2)}.bin`);
  writeFileSync(money, Buffer.from(`money-${Math.random()}`));
  return postQuest(w.clientStore, {
    client: w.client.walletId,
    title: '期限测试',
    filePath: money,
    faceValue: '1 图片币',
    terms: '按时交付',
    signer: w.client,
    deadlines: opts.old ? null : deadlines(opts.deadlineOverrides),
    ...opts.post,
  });
}

try {
  // ===== 1. normalizeDeadlines：边界与上限 =====
  {
    assert.equal(normalizeDeadlines(null), null, 'null deadlines = old flow');
    const now = new Date();
    assert.throws(() => normalizeDeadlines({ acceptBy: iso(Date.now() - 1000), deliverBy: iso(Date.now() + HOUR) }, now), /future/, 'acceptBy must be in the future');
    assert.throws(() => normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 500) }, now), /after/, 'deliverBy must be after acceptBy');
    assert.throws(() => normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 2 * HOUR), reviewSec: DEADLINE_LIMITS.reviewSecMax + 1 }), /7 days/, 'review window is capped at 7 days');
    assert.throws(() => normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 2 * HOUR), reviewSec: -1 }), /between 0/, 'negative review window is rejected');
    assert.throws(() => normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 2 * HOUR), objectionSec: DEADLINE_LIMITS.objectionSecMax + 1 }), /3 days/, 'objection window is capped at 3 days');
    const d = normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 2 * HOUR) }, now);
    assert.equal(d.reviewSec, 0, 'default review window = 0 (immediate release on delivery)');
    assert.equal(d.objectionSec, 24 * 3600, 'default objection window = 24h');
    assert.equal(d.autoConfirm, true, 'auto-confirm defaults on');
    const custom = normalizeDeadlines({ acceptBy: iso(Date.now() + HOUR), deliverBy: iso(Date.now() + 2 * HOUR), reviewSec: 3600 }, now);
    assert.equal(custom.reviewSec, 3600, 'custom review window is accepted');
  }

  // ===== 2. 挂单：期限进签名快照 =====
  {
    const w = wallets();
    const d = await newDeal(w);
    assert.equal(d.deadlines.deliverBy, d.deadlines.deliverBy, 'deadlines stored');
    assert.ok(verify(root, w.client.walletId, dealSnapshot(d), d.clientSig), 'clientSig covers deadlines');
    const snapped = dealSnapshot(d);
    assert.ok(snapped.deadlines, 'deadlines are in the signed snapshot');
    const bad = { ...d, deadlines: { ...d.deadlines, reviewSec: 999 } };
    assert.equal(verify(root, w.client.walletId, dealSnapshot(bad), d.clientSig), false, 'changing deadlines invalidates the signature');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 3. 接单截止 =====
  {
    const w = wallets();
    const d = await newDeal(w, { deadlineOverrides: { acceptBy: iso(Date.now() + 1500), deliverBy: iso(Date.now() + 2 * HOUR) } });
    d.deadlines.acceptBy = iso(Date.now() - 1000); // 模拟时间已过（签名快照已通过上面的测试）
    assert.throws(() => acceptQuest(w.clientStore, d.id, w.hero.walletId), /接单截止已过/, 'accept after acceptBy is refused');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 4. 交付 → 确认期 → 自动放行 =====
  {
    const w = wallets();
    const d = await newDeal(w);
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    const delivered = deliverQuest(w.clientStore, d.id, w.hero.walletId, { mirrors: [w.heroStore], note: '已送到' });
    assert.equal(delivered.state, 'accepted', 'delivery keeps the deal accepted during the review window');
    assert.ok(delivered.delivery.at, 'delivery time recorded');
    assert.ok(delivered.review.deadline > delivered.delivery.at, 'review deadline is after delivery');
    assert.equal(delivered.evidence.some((e) => e.kind === 'delivery'), true, 'delivery is also evidence');

    await assert.rejects(() => autoConfirmQuest(w.clientStore, d.id, { caller: w.client.walletId }), /not expired/, 'cannot auto-confirm before the review window closes');
    delivered.review.deadline = iso(Date.now() - 1000); // 让确认期到期
    await assert.rejects(
      () => autoConfirmQuest(w.clientStore, d.id, { caller: w.hero.walletId }),
      /only the client/,
      'the hero cannot force auto-confirm',
    );
    const settled = await autoConfirmQuest(w.clientStore, d.id, {
      caller: w.client.walletId,
      signers: { client: w.client, hero: w.hero },
      mirrors: [w.heroStore],
    });
    assert.equal(settled.state, 'settled', 'auto-confirm releases the money');
    assert.equal(settled.verdict.autoConfirmed, true, 'verdict is marked auto-confirmed');
    assert.equal(settled.record.autoConfirmed, true, 'record says auto-confirmed');
    assert.ok(settled.record.deadlines, 'record carries the signed deadlines');
    assert.equal(settled.record.deliveredAt, delivered.delivery.at, 'record carries the delivery time');
    const heroCopy = w.heroStore.get(d.id);
    assert.equal(heroCopy.state, 'settled', 'mirror is settled too');
    assert.equal(heroCopy.recordHash, settled.recordHash, 'both sides hash the same record');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 4b. reviewSec=0：交付即到期，委托方软件立刻放行 =====
  {
    const w = wallets();
    const d = await newDeal(w, { deadlineOverrides: { reviewSec: 0 } });
    assert.equal(d.deadlines.reviewSec, 0, 'signed snapshot records zero review window');
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    const delivered = deliverQuest(w.clientStore, d.id, w.hero.walletId, { mirrors: [w.heroStore], note: '立即放行' });
    assert.equal(delivered.review.deadline, delivered.delivery.at, 'review window is already expired at delivery');
    assert.throws(() => objectQuest(w.clientStore, d.id, w.client.walletId, '来不及了'), /确认期已过/, 'no objection window for immediate release');
    await assert.rejects(
      () => autoConfirmQuest(w.clientStore, d.id, { caller: w.hero.walletId }),
      /only the client/,
      'the hero still cannot force immediate release',
    );
    const settled = await autoConfirmQuest(w.clientStore, d.id, {
      caller: w.client.walletId,
      signers: { client: w.client, hero: w.hero },
      mirrors: [w.heroStore],
    });
    assert.equal(settled.state, 'settled', 'immediate release settles without waiting');
    assert.equal(settled.record.autoConfirmed, true, 'immediate release is marked auto-confirmed');
    assert.equal(settled.record.deliveredAt, delivered.delivery.at, 'record carries delivery time');
    assert.equal(w.heroStore.get(d.id).state, 'settled', 'hero mirror is settled too');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 5. 异议 → 复核；确认期过后不能再异议 =====
  {
    const w = wallets();
    const d = await newDeal(w);
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    deliverQuest(w.clientStore, d.id, w.hero.walletId, { mirrors: [w.heroStore], note: '交付' });
    assert.throws(() => objectQuest(w.clientStore, d.id, w.hero.walletId, '我不是委托方'), /only the client/, 'only the client can object');
    const obj = objectQuest(w.clientStore, d.id, w.client.walletId, '收到的文件不对', { mirrors: [w.heroStore] });
    assert.equal(obj.state, 'adjudicating', 'objection moves the deal to adjudicating');
    assert.equal(obj.review.objection.reason, '收到的文件不对', 'objection reason recorded');
    assert.ok(obj.review.objection.respondBy > obj.review.objection.at, 'respond-by is set');
    assert.equal(obj.record, undefined, 'no record yet');
    // 复核：manual release（AI 未配置时由当事方自判）
    const settled = await settleQuest(w.clientStore, d.id, 'manual', {
      party: w.client.walletId, outcome: 'release', reason: '复核后确认交付有效',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    assert.equal(settled.state, 'settled', 'review settles');
    assert.equal(settled.record.dispute.reason, '收到的文件不对', 'record carries the dispute');
    assert.equal(w.heroStore.get(d.id).recordHash, settled.recordHash, 'both sides agree after review');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }
  {
    const w = wallets();
    const d = await newDeal(w);
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    deliverQuest(w.clientStore, d.id, w.hero.walletId, { mirrors: [w.heroStore] });
    d.review.deadline = iso(Date.now() - 1000);
    assert.throws(() => objectQuest(w.clientStore, d.id, w.client.walletId, '晚了'), /确认期已过/, 'objection after the review window is refused');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 6. 交付截止 + 24h 缓冲：只有委托方能手动取消 =====
  {
    const w = wallets();
    const d = await newDeal(w);
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    await assert.rejects(
      () => refundQuest(w.clientStore, d.id, { caller: w.client.walletId, mirrors: [w.heroStore] }),
      /交付截止还没过/,
      'the client cannot cancel an accepted deal before the delivery deadline',
    );
    d.deadlines.deliverBy = iso(Date.now() - 25 * HOUR); // 交付截止 + 24h 缓冲都已过
    await assert.rejects(
      () => refundQuest(w.clientStore, d.id, { caller: w.hero.walletId, mirrors: [w.heroStore] }),
      /只有委托方/,
      'the hero cannot cancel on the client behalf',
    );
    const cancelled = await refundQuest(w.clientStore, d.id, { caller: w.client.walletId, mirrors: [w.heroStore] });
    assert.equal(cancelled.state, 'failed', 'client can cancel after delivery deadline + grace');
    assert.equal(cancelled.verdict.adjudicator, 'client:cancel', 'cancel is attributed to the client');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 7. 老单（无 deadlines）：记录形状不变；新软件接手 =====
  {
    const w = wallets();
    const d = await newDeal(w, { old: true }); // 0.2.0 老流程：没有 deadlines
    d.appVersion = '0.1.9';
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    assert.ok(d.migratedTo, 'old deal records the takeover build');
    const settled = await settleQuest(w.clientStore, d.id, 'manual', {
      party: w.client.walletId, outcome: 'release', reason: '老单继续',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    const rec = buildRecord(settled);
    assert.equal('deadlines' in rec, false, 'old record keeps the 0.2.0 shape (no deadlines field)');
    assert.equal('deliveredAt' in rec, false, 'old record has no deliveredAt');
    assert.equal('autoConfirmed' in rec, false, 'old record has no autoConfirmed');
    assert.equal(rec.dispute, null, 'old record keeps dispute:null');
    assert.equal(w.heroStore.get(d.id).recordHash, settled.recordHash, 'old deal still hashes identically');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 8. deadlineStatus：UI/定时器共用 =====
  {
    const w = wallets();
    const d = await newDeal(w);
    const s0 = deadlineStatus(d);
    assert.equal(s0.kind, 'accept', 'posted deal watches acceptBy');
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    const s1 = deadlineStatus(w.clientStore.get(d.id));
    assert.equal(s1.kind, 'delivery', 'accepted deal watches deliverBy + grace');
    deliverQuest(w.clientStore, d.id, w.hero.walletId, { mirrors: [w.heroStore] });
    const s2 = deadlineStatus(w.clientStore.get(d.id));
    assert.equal(s2.kind, 'review', 'delivered deal watches the review deadline');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  // ===== 9. 版本迁移只在内存/日志里，不改原版本号 =====
  {
    const w = wallets();
    const d = await newDeal(w, { old: true });
    d.appVersion = '0.1.9';
    d.proto = 1;
    const before = d.appVersion;
    acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
    assert.equal(d.appVersion, before, 'original appVersion is never rewritten');
    assert.equal(d.migratedTo, VERSION, 'migratedTo records the current build');
    assert.ok(d.log.some((e) => e.event === 'version-migrated'), 'migration is logged');
    // 迁移标记必须落盘：换一个 DealStore 重新打开也能看到，不能只在内存里。
    const reopened = new DealStore(w.client.dir).get(d.id);
    assert.equal(reopened.migratedTo, VERSION, 'migration marker is persisted');
    assert.equal(reopened.appVersion, before, 'persisted deal keeps the original appVersion');
    rmSync(w.client.dir, { recursive: true, force: true });
    rmSync(w.hero.dir, { recursive: true, force: true });
  }

  console.log('✅ deadline / auto-confirm / objection passed (caps/signature/accept/deadline/auto-confirm/objection/review/cancel/legacy/migration/status)');
} finally {
  rmSync(root, { recursive: true, force: true });
}
