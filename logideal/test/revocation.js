// 授权撤销 v2.1 门禁测试：by/principal 权限矩阵 + 签名验真 + 五处门禁 + 结算降级 + 即时退款闭环。
// 直接跑：node test/revocation.js
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, revokeAgentAuthority, activeAuthorityRevocations,
  authorityRevocationAllowed, checkAuthorityRevocationPolicy, authorityRevocationGateScope,
  checkAuthorityRevocationEntry, REVOCATION_CLOCK_SKEW_MS,
  deliverQuest, submitEvidence, settleQuest, autoConfirmQuest, refundQuest,
  buildRecord, dealSnapshot, normalizeDeadlines,
  sign as walletSign, makeDealReceipt, verifyDealReceipt,
  publicKeyB64, verifyWithKey, REVOCATION_OUTCOME_MATRIX,
} from '../src/index.js';
import { objectQuest, askHearing, answerHearing, isPostDeliveryRevocation, authorityEvaluationAnchorMs } from '../src/deal.js';
import { registerAuthorityProvider, setActiveAuthorityProvider } from '../src/authority.js';
import { publicKeyFromB64 } from '../src/peer.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-revocation-'));
const HOUR = 3600 * 1000;
const iso = (ms) => new Date(ms).toISOString();

function wallets(tag) {
  const client = createWallet(root, `owner-${tag}`);
  const hero = createWallet(root, `agent-${tag}`);
  return {
    client, hero,
    clientStore: new DealStore(client.dir),
    heroStore: new DealStore(hero.dir),
  };
}

function deadlines() {
  const now = Date.now();
  return normalizeDeadlines({
    acceptBy: iso(now + 24 * HOUR),
    deliverBy: iso(now + 72 * HOUR),
    reviewSec: 48 * 3600,
    objectionSec: 24 * 3600,
    deliveryGraceSec: 24 * 3600,
    autoConfirm: true,
  }, new Date(now));
}

async function newDeal(w, tag) {
  const money = join(root, `money-${tag}.bin`);
  writeFileSync(money, Buffer.from(`money-${tag}`));
  return postQuest(w.clientStore, {
    client: w.client.walletId,
    title: `授权撤销测试 ${tag}`,
    filePath: money,
    faceValue: '1 图片币',
    terms: '按时交付',
    signer: w.client,
    deadlines: deadlines(),
  });
}

function accept(w, d) {
  return acceptQuest(w.clientStore, d.id, w.hero.walletId, { signer: w.hero, mirrors: [w.heroStore] });
}

// 与 deal.js 内部写入逐字节一致的 7 键签名载荷（独立复算用）
function sigPayload(d, r) {
  return {
    id: d.id,
    at: r.at,
    by: r.by,
    agent: r.agent,
    principal: r.principal,
    reason: r.reason ?? '',
    authorityRecordRef: r.authorityRecordRef ?? '',
  };
}

try {
  // ===== 1. 权限矩阵全格 + client 侧撤销：sig 验真 / 幂等 / 镜像 / 快照 / record 全字段 =====
  {
    const w = wallets('client-agent');
    const d = await newDeal(w, 'client-agent');
    accept(w, d);
    const snapBefore = JSON.stringify(dealSnapshot(d));

    // 权限矩阵：by（授权者）× principal（被撤 agent 所代表方）
    assert.equal(authorityRevocationAllowed(d, w.client.walletId, 'client'), true);
    assert.equal(authorityRevocationAllowed(d, w.client.walletId, 'hero'), true);   // Tymofii 原始场景
    assert.equal(authorityRevocationAllowed(d, w.hero.walletId, 'hero'), true);
    assert.equal(authorityRevocationAllowed(d, w.hero.walletId, 'client'), false);  // 受托方越权
    assert.equal(authorityRevocationAllowed(d, 'outsider', 'client'), false);
    assert.equal(authorityRevocationAllowed(d, w.client.walletId, 'other'), false);

    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, { agent: w.client.walletId }),
      /self-revocation/,
      'cannot revoke own wallet (self-DoS)',
    );
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {}),
      /agent is required/,
      'agent is explicit, never implicitly d.hero',
    );
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, { agent: 'a', principal: 'bogus' }),
      (e) => e.status === 400 && /principal must be/.test(e.message),
      'invalid principal is 400',
    );
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, 'outsider-wallet', { agent: 'a' }),
      (e) => e.status === 403 && /only a deal party/.test(e.message),
      'non-party wallet cannot revoke',
    );
    const forbidden = checkAuthorityRevocationPolicy(d, w.hero.walletId, 'client', 'client-agent-1');
    assert.equal(forbidden.ok, false);
    assert.equal(forbidden.status, 403);
    assert.throws(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: 'client-agent-1', principal: 'client' }),
      (e) => e.status === 403 && /only the client wallet/.test(e.message),
      'hero cannot revoke client-side agent (403)',
    );

    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: 'client-agent-1',
      principal: 'client',
      reason: 'owner withdrew agent authority',
      authorityRecordRef: 'caar:verdict-1',
      signer: w.client,
      signerWalletId: w.client.walletId,
      mirrors: [w.heroStore],
    });
    const r = revoked.authorityRevocations[0];
    assert.equal(r.by, w.client.walletId);
    assert.equal(r.agent, 'client-agent-1');
    assert.equal(r.principal, 'client');
    assert.equal(r.pub, publicKeyB64(w.client), 'pub is base64 DER SPKI');
    assert.ok(r.sig, 'signature stored');
    assert.equal(verifyWithKey(publicKeyFromB64(r.pub), sigPayload(d, r), r.sig), true, 'sig independently recomputes');
    assert.equal(activeAuthorityRevocations(revoked).length, 1);
    assert.equal(w.heroStore.get(d.id).authorityRevocations.length, 1, 'revocation mirrored to hero copy');
    assert.equal(JSON.stringify(dealSnapshot(revoked)), snapBefore, 'snapshot untouched (dual-sig compatible)');
    assert.equal(revoked.log.at(-1).event, 'authority revoked');
    assert.equal(revoked.log.at(-1).principal, 'client');
    assert.equal(revoked.log.at(-1).by, w.client.walletId);
    assert.equal(revoked.log.at(-1).gateScope.agentIsPartyWallet, false, 'non-wallet agent ID honestly marked as not gate-reachable');
    assert.deepEqual(revoked.log.at(-1).gateScope.gatedActions, []);
    assert.match(revoked.log.at(-1).gateScope.note, /cannot fire/);
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, { agent: 'client-agent-1', principal: 'client' }),
      /already revoked/,
      'same (agent, principal) idempotency guard',
    );
    assert.doesNotThrow(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, { agent: 'client-agent-2', principal: 'client' }),
      'a different agent on the same principal can still be revoked',
    );
    assert.doesNotThrow(
      () => submitEvidence(w.clientStore, d.id, w.client.walletId, 'owner note', { mirrors: [w.heroStore] }),
      'client-side revocation never blocks the client wallet itself',
    );

    const rec = buildRecord({
      ...w.clientStore.get(d.id),
      verdict: { outcome: 'release', ratio: 1, reason: 'ok', at: iso(Date.now()) },
    });
    assert.equal(rec.authorityRevocations.length, 2, 'record carries every active revocation');
    assert.equal(rec.authorityRevocations[0].principal, 'client');
    assert.equal(rec.authorityRevocations[0].pub, r.pub);
    assert.equal(rec.authorityRevocations[0].sig, r.sig);
    assert.equal(rec.authorityRevocations[0].authorityRecordRef, 'caar:verdict-1');
  }

  // ===== 2. hero 侧 agent 撤销：by=d.hero / 本人钱包不受阻 =====
  {
    const w = wallets('hero-agent');
    const d = await newDeal(w, 'hero-agent');
    accept(w, d);

    assert.throws(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: w.hero.walletId }),
      /self-revocation/,
      'hero cannot revoke its own wallet',
    );
    assert.throws(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: 'hero-agent-1', principal: 'client' }),
      /only the client wallet/,
      'hero cannot create a client-side revocation',
    );
    const revoked = revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, {
      agent: 'hero-agent-1',
      principal: 'hero',
      reason: 'hero withdrew sub-agent authority',
      signer: w.hero,
      signerWalletId: w.hero.walletId,
      mirrors: [w.clientStore],
    });
    const r = revoked.authorityRevocations[0];
    assert.equal(r.by, w.hero.walletId);
    assert.equal(r.principal, 'hero');
    assert.equal(verifyWithKey(publicKeyFromB64(r.pub), sigPayload(d, r), r.sig), true);
    assert.equal(w.clientStore.get(d.id).authorityRevocations.length, 1, 'mirrored to client copy');
    assert.equal(activeAuthorityRevocations(w.clientStore.get(d.id)).length, 1);
    assert.doesNotThrow(
      () => submitEvidence(w.heroStore, d.id, w.hero.walletId, 'hero own proof', { mirrors: [w.clientStore] }),
      'hero-side revocation never blocks hero wallet itself',
    );
    assert.doesNotThrow(
      () => deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] }),
      'hero wallet can still deliver',
    );
    assert.throws(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: 'hero-agent-1', principal: 'hero' }),
      /already revoked/,
    );
  }

  // ===== 3. 伪造 sig 被拒（fail-closed）：错密钥 / 漏字段 / 身份不绑定 / 篡改 / 缺 pub =====
  {
    const w = wallets('forged');
    const d = await newDeal(w, 'forged');
    accept(w, d);
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
        agent: 'a', signer: w.hero, signerWalletId: w.hero.walletId,
      }),
      /signerWalletId must equal by/,
      'signerWalletId must match by',
    );
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
        agent: 'a', signer: w.hero, signerWalletId: w.client.walletId,
      }),
      /signer public key does not match by walletId/,
      'signer key must match by walletId',
    );

    const at = iso(Date.now());
    const base = { at, by: w.client.walletId, agent: w.hero.walletId, principal: 'hero', reason: 'forged' };
    const good = sigPayload(d, base);
    d.authorityRevocations = [
      { ...base, pub: publicKeyB64(w.client), sig: walletSign(w.hero, good) }, // 错密钥签名
      { ...base, pub: publicKeyB64(w.client), sig: walletSign(w.client, { id: d.id, at, by: base.by, agent: base.agent }) }, // 载荷漏 principal/reason/ref
      { ...base, by: 'outsider', pub: publicKeyB64(w.client), sig: walletSign(w.client, { ...good, by: 'outsider' }) }, // pub 指纹 ≠ by
      { ...base, pub: publicKeyB64(w.client), sig: walletSign(w.client, { ...good, agent: 'someone-else' }) }, // 签后篡改 agent
      { ...base, pub: 'not-a-der-key', sig: 'AAAA' }, // 非法 pub
      { ...base, sig: walletSign(w.client, good) }, // 有 sig 无 pub：无法验证 = 无效
    ];
    assert.deepEqual(activeAuthorityRevocations(d), [], 'every forged entry is excluded');
    assert.equal(verifyWithKey(publicKeyFromB64(d.authorityRevocations[3].pub), good, d.authorityRevocations[3].sig), false);

    // 伪造的 hero 侧撤销不得触发结算降级
    submitEvidence(w.heroStore, d.id, w.hero.walletId, 'fulfilled', { mirrors: [w.clientStore] });
    const settled = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release',
      party: w.client.walletId,
      reason: 'ok',
      signers: { client: w.client, hero: w.hero },
      mirrors: [w.heroStore],
    });
    assert.equal(settled.verdict.outcome, 'release', 'forged revocation cannot downgrade release');
    assert.equal(settled.verdict.gate?.authorityRevoked, undefined);
  }

  // ===== 4. 无 sig 撤销可用，但 buildRecord 不伪称已验证；旧条目缺 principal 视作 'hero' =====
  {
    const w = wallets('unsigned');
    const d = await newDeal(w, 'unsigned');
    accept(w, d);
    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: w.hero.walletId,
      principal: 'client',
      reason: 'unsigned external notice',
      authorityRecordRef: 'caar:notice-2',
      mirrors: [w.heroStore],
    });
    const r = revoked.authorityRevocations[0];
    assert.equal(r.pub, undefined);
    assert.equal(r.sig, undefined);
    assert.equal(activeAuthorityRevocations(revoked).length, 1, 'unsigned revocation is still effective');
    deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] });
    w.clientStore.get(d.id).review.deadline = iso(Date.now() - 1000);
    await assert.rejects(
      () => autoConfirmQuest(w.clientStore, d.id, { caller: w.client.walletId }),
      /auto-confirm is blocked/,
      'unsigned revocation blocks auto-confirm',
    );
    const rec = buildRecord({
      ...revoked,
      verdict: { outcome: 'release', ratio: 1, reason: 'ok', at: iso(Date.now()) },
    });
    assert.equal(rec.authorityRevocations.length, 1);
    assert.equal('sig' in rec.authorityRevocations[0], false, 'no fake sig in record');
    assert.equal('pub' in rec.authorityRevocations[0], false, 'no fake pub in record');
    assert.equal(rec.authorityRevocations[0].authorityRecordRef, 'caar:notice-2');

    // 向后兼容：旧条目缺 principal → 视作 'hero'
    const dl = await newDeal(w, 'legacy-entry');
    accept(w, dl);
    dl.authorityRevocations = [{ at: iso(Date.now()), by: w.hero.walletId, agent: 'legacy-agent', reason: 'v1 entry' }];
    assert.equal(activeAuthorityRevocations(dl).length, 1);
    assert.equal(activeAuthorityRevocations(dl)[0].principal, undefined);
    const settledLegacy = await settleQuest(w.clientStore, dl.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'release',
    });
    assert.equal(settledLegacy.verdict.outcome, 'refund', 'legacy entry treated as hero-side revocation');
    assert.ok(settledLegacy.verdict.gate.authorityRevoked);
  }

  // ===== 5. Tymofii 原始场景：owner(by=client) 撤 hero agent → 五处门禁全部可达 =====
  {
    const w = wallets('gates');
    const d = await newDeal(w, 'gates');
    accept(w, d);
    // 官方入口：by=d.client, principal='hero', agent=d.hero（不再手工注入自撤条目）
    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: w.hero.walletId,
      principal: 'hero',
      reason: 'owner revoked hero agent between accept and complete',
      signer: w.client,
      signerWalletId: w.client.walletId,
      mirrors: [w.heroStore],
    });
    assert.equal(activeAuthorityRevocations(revoked).length, 1);
    assert.equal(revoked.authorityRevocations[0].by, w.client.walletId);
    assert.equal(revoked.authorityRevocations[0].principal, 'hero');
    assert.equal(revoked.authorityRevocations[0].agent, w.hero.walletId);
    assert.equal(verifyWithKey(publicKeyFromB64(revoked.authorityRevocations[0].pub), sigPayload(d, revoked.authorityRevocations[0]), revoked.authorityRevocations[0].sig), true);
    const scope = authorityRevocationGateScope(revoked, w.hero.walletId, 'hero');
    assert.equal(scope.agentIsPartyWallet, true);
    assert.equal(scope.partyRole, 'hero');
    assert.deepEqual(scope.gatedActions, ['deliver', 'submit evidence', 'answer hearing', 'manual adjudication']);
    assert.equal(scope.settlementReleaseDowngraded, true);

    // 1) deliver gate
    assert.throws(() => deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] }), /authority .* revoked/, 'deliver gate');
    // 2) submitEvidence gate
    assert.throws(() => submitEvidence(w.heroStore, d.id, w.hero.walletId, 'late proof'), /authority .* revoked/, 'submitEvidence gate');
    // 3) manual adjudication gate
    await assert.rejects(
      () => settleQuest(w.clientStore, d.id, 'manual', { outcome: 'release', party: w.hero.walletId, reason: 'self-serve' }),
      /authority .* revoked/,
      'manual adjudication gate',
    );
    assert.equal(w.clientStore.get(d.id).state, 'accepted', 'pre-check leaves state intact');
    // 4) answerHearing gate
    askHearing(w.clientStore, d.id, [{ to: 'hero', text: 'proof?' }], { mirrors: [w.heroStore] });
    assert.throws(
      () => answerHearing(w.heroStore, d.id, w.hero.walletId, [{ qid: 'r1q1', text: 'yes' }]),
      /authority .* revoked/,
      'answerHearing gate',
    );
    // 5) autoConfirmQuest 门禁 + 结算闸门降级 refund
    w.clientStore.get(d.id).state = 'accepted';
    w.clientStore.get(d.id).delivery = { at: iso(Date.now()), by: w.hero.walletId, note: 'done' };
    w.clientStore.get(d.id).review = { startedAt: iso(Date.now()), deadline: iso(Date.now() - 1000), objection: null, autoReleasedAt: null };
    await assert.rejects(
      () => autoConfirmQuest(w.clientStore, d.id, { caller: w.client.walletId }),
      /settleQuest\(store, id, 'manual', \{ outcome: 'refund', party: d\.client, reason \}\)/,
      'autoConfirm gate points to usable manual refund, not refundQuest',
    );
    const downgraded = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'owner tried to release',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    assert.equal(downgraded.verdict.outcome, 'refund', 'settlement gate downgrades release to refund');
    assert.equal(downgraded.verdict.gate.authorityRevoked, revoked.authorityRevocations[0].at);

    // client 侧撤销：按矩阵 by=d.client 且 agent!==by，d.client 钱包本身永不被自锁；
    // 非钱包 agent ID 只阻断 autoConfirm，不触达 4 处履约门禁（诚实标注 gateScope）。
    const dc = await newDeal(w, 'gates-client');
    accept(w, dc);
    revokeAgentAuthority(w.clientStore, dc.id, w.client.walletId, {
      agent: 'client-agent-1', principal: 'client', reason: 'client-side entry', mirrors: [w.heroStore],
    });
    assert.doesNotThrow(() => submitEvidence(w.clientStore, dc.id, w.client.walletId, 'x'), 'owner wallet cannot be self-DoS by the matrix');
    assert.doesNotThrow(() => submitEvidence(w.heroStore, dc.id, w.hero.walletId, 'x'), 'client-side non-wallet agent ID does not block hero');
    deliverQuest(w.heroStore, dc.id, w.hero.walletId, { mirrors: [w.clientStore] });
    w.clientStore.get(dc.id).review.deadline = iso(Date.now() - 1000);
    await assert.rejects(() => autoConfirmQuest(w.clientStore, dc.id, { caller: w.client.walletId }), /auto-confirm is blocked/);
  }

  // ===== 6. 结算闸门：hero 侧撤销降级所有裁决器；client 侧撤销不夺走 owner 自判权 =====
  {
    const w = wallets('downgrade');
    const d = await newDeal(w, 'downgrade-manual');
    accept(w, d);
    revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, {
      agent: 'hero-agent-1', principal: 'hero', signer: w.hero, signerWalletId: w.hero.walletId, mirrors: [w.clientStore],
    });
    const manual = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'owner tried to release',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    assert.equal(manual.verdict.outcome, 'refund', 'manual release downgraded');
    assert.equal(manual.verdict.ratio, 0);
    assert.match(manual.verdict.reason, /agent authority revoked/);
    assert.equal(manual.verdict.gate.authorityRevoked, manual.authorityRevocations[0].at);
    assert.equal(manual.state, 'failed');

    // mock 裁决器（release 分支）同样降级
    const dm = await newDeal(w, 'downgrade-mock');
    accept(w, dm);
    revokeAgentAuthority(w.heroStore, dm.id, w.hero.walletId, {
      agent: 'hero-agent-2', principal: 'hero', mirrors: [w.clientStore],
    });
    submitEvidence(w.heroStore, dm.id, w.hero.walletId, 'fulfilled', { mirrors: [w.clientStore] });
    const mocked = await settleQuest(w.clientStore, dm.id, 'mock', { mirrors: [w.heroStore] });
    assert.equal(mocked.verdict.outcome, 'refund', 'mock release downgraded');
    assert.equal(mocked.verdict.gate.authorityRevoked, mocked.authorityRevocations[0].at);

    // autoConfirmed 标记直接走 settleQuest 时也不能绕过闸门
    const da = await newDeal(w, 'downgrade-auto');
    accept(w, da);
    revokeAgentAuthority(w.heroStore, da.id, w.hero.walletId, {
      agent: 'hero-agent-3', principal: 'hero', mirrors: [w.clientStore],
    });
    const autoPath = await settleQuest(w.clientStore, da.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'auto', autoConfirmed: true,
    });
    assert.equal(autoPath.verdict.outcome, 'refund', 'autoConfirm settlement downgraded');
    assert.equal(autoPath.verdict.gate.authorityRevoked, autoPath.authorityRevocations[0].at);

    // client 侧撤销：只阻断 autoConfirm，manual release 仍由 client 裁决
    const dc = await newDeal(w, 'client-no-downgrade');
    accept(w, dc);
    revokeAgentAuthority(w.clientStore, dc.id, w.client.walletId, {
      agent: 'client-agent-1', principal: 'client', signer: w.client, signerWalletId: w.client.walletId, mirrors: [w.heroStore],
    });
    deliverQuest(w.heroStore, dc.id, w.hero.walletId, { mirrors: [w.clientStore] });
    w.clientStore.get(dc.id).review.deadline = iso(Date.now() - 1000);
    await assert.rejects(
      () => autoConfirmQuest(w.clientStore, dc.id, { caller: w.client.walletId }),
      /auto-confirm is blocked/,
    );
    const ownerRelease = await settleQuest(w.clientStore, dc.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'owner decides',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    assert.equal(ownerRelease.verdict.outcome, 'release', 'client-side revocation does not block owner manual adjudication');
    assert.equal(ownerRelease.verdict.gate?.authorityRevoked, undefined);
  }

  // ===== 7. 规格2：撤销不是取消，不提供绕过期限/复核窗口的即时退款捷径 =====
  {
    // (a) accepted + 无 delivery + client 撤销 agent → refundQuest 仍须等交付截止（无即时退款捷径）
    const w = wallets('refund-accepted');
    const d = await newDeal(w, 'refund-accepted');
    accept(w, d);
    revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: 'client-agent-1', principal: 'client', signer: w.client, signerWalletId: w.client.walletId, mirrors: [w.heroStore],
    });
    await assert.rejects(
      () => refundQuest(w.clientStore, d.id, { caller: w.client.walletId, mirrors: [w.heroStore] }),
      /交付截止还没过/,
      'client revocation does not create an immediate refund shortcut',
    );
    // 到期后按原期限规则可正常取消退款；原因记录为错过交付期限，不是撤销取消。
    const deadlineDeal = w.clientStore.get(d.id);
    deadlineDeal.deadlines.deliverBy = iso(Date.now() - 2 * HOUR);
    deadlineDeal.deadlines.deliveryGraceSec = 0;
    const refunded = await refundQuest(w.clientStore, d.id, { caller: w.client.walletId, mirrors: [w.heroStore] });
    assert.equal(refunded.state, 'failed');
    assert.match(refunded.verdict.reason, /hero missed the delivery deadline/);
    assert.equal(w.heroStore.get(d.id).state, 'failed', 'refund mirrored');

    // (b) accepted + 交付前撤权 + 已交付 → autoConfirmQuest 明确指向 manual settle refund，refundQuest 不可用但闭环可走通
    const wb = wallets('refund-delivered');
    const db = await newDeal(wb, 'refund-delivered');
    accept(wb, db);
    revokeAgentAuthority(wb.clientStore, db.id, wb.client.walletId, {
      agent: 'client-agent-1', principal: 'client', mirrors: [wb.heroStore],
    });
    deliverQuest(wb.heroStore, db.id, wb.hero.walletId, { mirrors: [wb.clientStore] });
    wb.clientStore.get(db.id).review.deadline = iso(Date.now() - 1000);
    await assert.rejects(
      () => refundQuest(wb.clientStore, db.id, { caller: wb.client.walletId }),
      /已经交付/,
      'refundQuest is not usable after delivery',
    );
    await assert.rejects(
      () => autoConfirmQuest(wb.clientStore, db.id, { caller: wb.client.walletId }),
      /settleQuest\(store, id, 'manual', \{ outcome: 'refund', party: d\.client, reason \}\)/,
      'error names the usable manual refund path',
    );
    const settledRefund = await settleQuest(wb.clientStore, db.id, 'manual', {
      outcome: 'refund', party: wb.client.walletId, reason: 'agent authority revoked', mirrors: [wb.heroStore],
    });
    assert.equal(settledRefund.state, 'failed');
    assert.equal(settledRefund.verdict.outcome, 'refund');

    // (c) 交付前撤销 + adjudicating → refundQuest 不得绕过 respondBy 异议复核窗口（规格2 明确要求）。
    //     复核时限过后才可按原兜底规则退款。
    const wc = wallets('refund-adjudicating');
    const dc = await newDeal(wc, 'refund-adjudicating');
    accept(wc, dc);
    revokeAgentAuthority(wc.clientStore, dc.id, wc.client.walletId, {
      agent: 'client-agent-1', principal: 'client', signer: wc.client, signerWalletId: wc.client.walletId, mirrors: [wc.heroStore],
    });
    deliverQuest(wc.heroStore, dc.id, wc.hero.walletId, { mirrors: [wc.clientStore] });
    objectQuest(wc.clientStore, dc.id, wc.client.walletId, 'not as described', { mirrors: [wc.heroStore] });
    assert.equal(wc.clientStore.get(dc.id).state, 'adjudicating');
    await assert.rejects(
      () => refundQuest(wc.clientStore, dc.id, { caller: wc.client.walletId, mirrors: [wc.heroStore] }),
      /异议复核还没结束，不能退款/,
      'client-side agent revocation must not bypass the objection review window',
    );
    const cd = wc.clientStore.get(dc.id);
    cd.review.objection.respondBy = iso(Date.now() - 1000);
    const afterWindow = await refundQuest(wc.clientStore, dc.id, { caller: wc.client.walletId, mirrors: [wc.heroStore] });
    assert.equal(afterWindow.state, 'failed');
    assert.match(afterWindow.verdict.reason, /timeout — fallback refund/);
    assert.equal(wc.heroStore.get(dc.id).state, 'failed');

    // (c2) 交付后撤权：adjudicating 未到 respondBy，refundQuest 必须拒绝即时退款
    const wd = wallets('refund-post-delivery-revoke');
    const dd = await newDeal(wd, 'refund-post-delivery-revoke');
    accept(wd, dd);
    deliverQuest(wd.heroStore, dd.id, wd.hero.walletId, { mirrors: [wd.clientStore] });
    objectQuest(wd.clientStore, dd.id, wd.client.walletId, 'not as described', { mirrors: [wd.heroStore] });
    const deliveredAt = wd.clientStore.get(dd.id).delivery.at;
    const rev = revokeAgentAuthority(wd.clientStore, dd.id, wd.client.walletId, {
      agent: 'client-agent-2', principal: 'client', signer: wd.client, signerWalletId: wd.client.walletId, mirrors: [wd.heroStore],
    });
    rev.authorityRevocations[0].at = new Date(Date.parse(deliveredAt) + 60000).toISOString();
    await assert.rejects(
      () => refundQuest(wd.clientStore, dd.id, { caller: wd.client.walletId }),
      /异议复核还没结束，不能退款/,
      'post-delivery revocation cannot bypass original terms via instant refund',
    );
  }

  // ===== 8. 状态限制 + adjudicating 可撤销 + 无撤销单向后兼容 =====
  {
    const w = wallets('compat');
    const d = await newDeal(w, 'compat');
    assert.throws(
      () => revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, { agent: 'a' }),
      /authority revocation needs an active deal/,
      'posted deal cannot revoke',
    );
    accept(w, d);
    deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] });
    objectQuest(w.clientStore, d.id, w.client.walletId, 'bad', { mirrors: [w.heroStore] });
    assert.doesNotThrow(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: 'adjudicating-agent', principal: 'hero' }),
      'adjudicating deal allows revocation',
    );
    await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'refund', party: w.client.walletId, reason: 'done', mirrors: [w.heroStore],
    });
    assert.throws(
      () => revokeAgentAuthority(w.heroStore, d.id, w.hero.walletId, { agent: 'x' }),
      /authority revocation needs an active deal/,
      'terminal state cannot revoke',
    );

    // 无撤销单：交付 + 自动确认照常，record 无 authorityRevocations 字段，收据可验证
    const w2 = wallets('clean');
    const dc = await newDeal(w2, 'clean');
    accept(w2, dc);
    deliverQuest(w2.heroStore, dc.id, w2.hero.walletId, { note: 'done', mirrors: [w2.clientStore] });
    w2.clientStore.get(dc.id).review.deadline = iso(Date.now() - 1000);
    const settled = await autoConfirmQuest(w2.clientStore, dc.id, {
      caller: w2.client.walletId,
      signers: { client: w2.client, hero: w2.hero },
      mirrors: [w2.heroStore],
    });
    assert.equal(settled.state, 'settled');
    assert.equal(settled.verdict.outcome, 'release');
    assert.equal(settled.verdict.autoConfirmed, true);
    assert.equal(buildRecord(settled).authorityRevocations, undefined, 'no revocation field on clean deals');
    const receipt = makeDealReceipt({
      deal: settled,
      clientPublicKey: publicKeyB64(w2.client),
      heroPublicKey: publicKeyB64(w2.hero),
    });
    assert.equal(verifyDealReceipt(receipt).ok, true, 'clean auto-confirmed receipt verifies');
    assert.equal(verifyDealReceipt(receipt).summary.confirmation, 'auto');
  }

  // ===== 9. activeAuthorityRevocations 加固：by / 矩阵 / 自撤 / reason / 严格 ISO / 时间 / 去重 =====
  {
    const w = wallets('hardening');
    const d = await newDeal(w, 'hardening');
    accept(w, d);
    const now = Date.now();
    const at = iso(now);
    const good = { at, by: w.client.walletId, agent: w.hero.walletId, principal: 'hero', reason: 'ok' };
    const signed = { ...good, pub: publicKeyB64(w.client), sig: walletSign(w.client, sigPayload(d, good)) };
    assert.equal(activeAuthorityRevocations({ ...d, authorityRevocations: [signed] }).length, 1, 'official by=client principal=hero agent=d.hero is active');

    const bad = [
      { ...good, by: 'outsider' },                                        // by 非当事钱包
      { ...good, by: w.hero.walletId, principal: 'client' },               // 越权矩阵
      { ...good, by: w.hero.walletId, agent: w.hero.walletId, principal: 'hero' }, // 自撤
      { ...good, principal: 'bogus' },                                    // 非法 principal
      { ...good, reason: 'x'.repeat(2001) },                              // reason 超长
      { ...good, at: 'not-an-iso' },                                      // 非 ISO
      { ...good, at: '2026-02-30T00:00:00.000Z' },                        // 非法日期（Date.parse 会归整）
      { ...good, at: iso(Date.parse(d.acceptedAt) - 1000) },              // 早于 acceptedAt
      { ...good, at: iso(now - REVOCATION_CLOCK_SKEW_MS - 60000) },       // 早于当前时间太多
    ];
    for (const entry of bad) {
      assert.equal(checkAuthorityRevocationEntry(d, entry, now).ok, false, `rejects ${JSON.stringify(entry).slice(0, 80)}`);
    }
    assert.equal(activeAuthorityRevocations({ ...d, authorityRevocations: bad.slice(0, -1) }, now).length, 0, 'all hardened rejections are excluded');
    // 新鲜度只在写入/导入时检查；已落盘的有效撤销不得随时间流逝失效（否则 1 小时后 Tymofii 场景会静默放行）
    assert.equal(activeAuthorityRevocations({ ...d, authorityRevocations: [signed] }, now + 24 * 3600e3).length, 1,
      'stored valid revocation stays active after 24h');

    // 同 (agent, principal) 去重：保留第一条有效条目
    const second = { ...good, at: iso(now + 1), reason: 'dup' };
    const pair = activeAuthorityRevocations({ ...d, authorityRevocations: [signed, second] }, now);
    assert.equal(pair.length, 1);
    assert.equal(pair[0].reason, 'ok');
    // 不同 principal 不算重复
    const otherPrincipal = { ...good, principal: 'client', agent: 'client-agent-1' };
    assert.equal(activeAuthorityRevocations({ ...d, authorityRevocations: [signed, otherPrincipal] }, now).length, 2);

    // fail-closed：伪造条目在前、合法条目在后，合法条目仍然生效
    const forged = { ...good, pub: publicKeyB64(w.client), sig: walletSign(w.hero, sigPayload(d, good)) };
    assert.equal(activeAuthorityRevocations({ ...d, authorityRevocations: [forged, signed] }, now).length, 1);
    // 诚实标注 gateScope：非钱包 agent ID 不可达 4 处履约门禁
    assert.equal(authorityRevocationGateScope(d, 'external-agent-id', 'hero').agentIsPartyWallet, false);
    assert.deepEqual(authorityRevocationGateScope(d, 'external-agent-id', 'hero').gatedActions, []);
    assert.equal(authorityRevocationGateScope(d, w.client.walletId, 'client').partyRole, 'client');
    assert.deepEqual(authorityRevocationGateScope(d, w.client.walletId, 'client').gatedActions,
      ['submit evidence', 'answer hearing', 'manual adjudication']);
  }

  // ===== 10. 规格1：交付后撤权不翻盘——release 保持 release，deal 结算为 settled =====
  {
    const tick = () => new Promise((r) => setTimeout(r, 5));
    const w = wallets('post-delivery-local');
    const d = await newDeal(w, 'post-delivery-local');
    accept(w, d);
    deliverQuest(w.heroStore, d.id, w.hero.walletId, { note: 'done on time', mirrors: [w.clientStore] });
    const deliveryAt = w.clientStore.get(d.id).delivery.at;
    await tick();
    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: w.hero.walletId, principal: 'hero', reason: 'owner withdrew agent after delivery',
      mirrors: [w.heroStore],
    });
    const rev = revoked.authorityRevocations[0];
    assert.equal(authorityEvaluationAnchorMs(revoked), Date.parse(deliveryAt), 'anchor is delivery.at');
    assert.equal(isPostDeliveryRevocation(revoked, rev), true, 'revocation after delivery is post-delivery');
    assert.equal(w.clientStore.get(d.id).authorityRevocations.length, 1, 'revocation record retained for offline notice');

    // 交付后的撤权仍阻断该 agent 之后的履约动作
    assert.throws(
      () => submitEvidence(w.heroStore, d.id, w.hero.walletId, 'post-revocation action'),
      /authority .* revoked/,
      'post-delivery revocation still gates subsequent agent actions',
    );

    w.clientStore.get(d.id).review.deadline = iso(Date.now() - 1000);
    const settled = await autoConfirmQuest(w.clientStore, d.id, {
      caller: w.client.walletId,
      signers: { client: w.client, hero: w.hero },
      mirrors: [w.heroStore],
    });
    assert.equal(settled.verdict.outcome, 'release', 'post-delivery revocation does not downgrade release');
    assert.equal(settled.verdict.gate?.authorityRevoked, undefined, 'no authorityRevoked gate recorded');
    assert.equal(settled.state, 'settled');
    assert.equal(w.heroStore.get(d.id).state, 'settled');
    assert.equal(settled.authorityRevocations.length, 1, 'authorityRevocations kept in record');

    // manual release 路径同样不因事后撤权降级
    const w2 = wallets('post-delivery-manual');
    const d2 = await newDeal(w2, 'post-delivery-manual');
    accept(w2, d2);
    deliverQuest(w2.heroStore, d2.id, w2.hero.walletId, { mirrors: [w2.clientStore] });
    await tick();
    revokeAgentAuthority(w2.clientStore, d2.id, w2.client.walletId, {
      agent: 'hero-subagent', principal: 'hero', mirrors: [w2.heroStore],
    });
    const manual = await settleQuest(w2.clientStore, d2.id, 'manual', {
      outcome: 'release', party: w2.client.walletId, reason: 'delivered work evaluated by original terms',
      signers: { client: w2.client, hero: w2.hero }, mirrors: [w2.heroStore],
    });
    assert.equal(manual.verdict.outcome, 'release', 'manual release preserved after post-delivery revocation');
    assert.equal(manual.state, 'settled');
  }

  // ===== 11. 规格1：交付前撤权按原规则阻断/降级 =====
  {
    const tick = () => new Promise((r) => setTimeout(r, 5));
    const w = wallets('pre-delivery-local');
    const d = await newDeal(w, 'pre-delivery-local');
    accept(w, d);
    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: w.hero.walletId, principal: 'hero', mirrors: [w.heroStore],
    });
    assert.equal(Number.isNaN(authorityEvaluationAnchorMs(revoked)), true, 'no delivery anchor before delivery');
    assert.equal(isPostDeliveryRevocation(revoked, revoked.authorityRevocations[0]), false);
    assert.throws(() => deliverQuest(w.heroStore, d.id, w.hero.walletId), /authority .* revoked/, 'deliver blocked');
    const downgraded = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'try release',
    });
    assert.equal(downgraded.verdict.outcome, 'refund', 'pre-delivery revocation still downgrades release');
    assert.equal(downgraded.verdict.gate.authorityRevoked, revoked.authorityRevocations[0].at);

    // 撤销在交付之前、但交付时间已存在时，仍按原规则降级
    const w2 = wallets('pre-delivery-anchor');
    const d2 = await newDeal(w2, 'pre-delivery-anchor');
    accept(w2, d2);
    const rev2 = revokeAgentAuthority(w2.clientStore, d2.id, w2.client.walletId, {
      agent: 'hero-subagent', principal: 'hero', mirrors: [w2.heroStore],
    });
    await tick();
    deliverQuest(w2.heroStore, d2.id, w2.hero.walletId, { mirrors: [w2.clientStore] });
    const atDelivery = w2.clientStore.get(d2.id);
    assert.equal(isPostDeliveryRevocation(atDelivery, rev2.authorityRevocations[0]), false, 'revocation precedes delivery');
    const down2 = await settleQuest(w2.clientStore, d2.id, 'manual', {
      outcome: 'release', party: w2.client.walletId, reason: 'try release',
    });
    assert.equal(down2.verdict.outcome, 'refund', 'pre-delivery revocation downgrades even after delivery');
  }

  // ===== 12/13. 规格1：外部 provider 的撤销时间语义（交付后不降级 / 交付前降级）=====
  {
    const tick = () => new Promise((r) => setTimeout(r, 5));
    const providerName = registerAuthorityProvider('spec1-time-provider', {
      verify(ctx) {
        if (ctx.side !== 'hero') return { status: 'valid' };
        const mode = ctx.deal?.title?.includes('ext-post') ? 'post' : 'pre';
        const deliveredMs = Date.parse(ctx.deliveredAt);
        const revokedAt = iso(Number.isFinite(deliveredMs)
          ? deliveredMs + (mode === 'post' ? 1000 : -1000)
          : Date.now());
        return { status: 'revoked', code: 'APS_REVOKED', revokedAt, reference: 'aps:record-1' };
      },
    });
    registerAuthorityProvider('spec1-no-timestamp', {
      verify(ctx) {
        if (ctx.side !== 'hero') return { status: 'valid' };
        return { status: 'revoked', code: 'APS_REVOKED', reference: 'aps:fallback-1' };
      },
    });

    try {
      // (12) 外部报 revoked，但撤销发生在交付后 → release 不降级，autoConfirm 可放行
      const w = wallets('ext-post');
      const d = await newDeal(w, 'ext-post');
      accept(w, d);
      deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] });
      const deliveryAt = w.clientStore.get(d.id).delivery.at;
      await tick();
      setActiveAuthorityProvider(providerName);
      w.clientStore.get(d.id).review.deadline = iso(Date.now() - 1000);
      const settled = await autoConfirmQuest(w.clientStore, d.id, {
        caller: w.client.walletId,
        signers: { client: w.client, hero: w.hero },
        mirrors: [w.heroStore],
      });
      assert.equal(settled.verdict.outcome, 'release', 'post-delivery external revocation does not downgrade release');
      assert.equal(settled.verdict.gate?.externalAuthority, undefined);
      assert.equal(settled.state, 'settled');
      setActiveAuthorityProvider(null);

      // 无 revokedAt 但有本地同引用撤销记录（时间晚于交付）→ 同样不翻盘
      const wf = wallets('ext-post-fallback');
      const df = await newDeal(wf, 'ext-post-fallback');
      accept(wf, df);
      deliverQuest(wf.heroStore, df.id, wf.hero.walletId, { mirrors: [wf.clientStore] });
      await tick();
      revokeAgentAuthority(wf.clientStore, df.id, wf.client.walletId, {
        agent: wf.hero.walletId, principal: 'hero', authorityRecordRef: 'aps:fallback-1', mirrors: [wf.heroStore],
      });
      setActiveAuthorityProvider('spec1-no-timestamp');
      const fallbackRelease = await settleQuest(wf.clientStore, df.id, 'manual', {
        outcome: 'release', party: wf.client.walletId, reason: 'original terms',
        signers: { client: wf.client, hero: wf.hero }, mirrors: [wf.heroStore],
      });
      assert.equal(fallbackRelease.verdict.outcome, 'release', 'local rev.at used when provider omits revokedAt');
      setActiveAuthorityProvider(null);

      // (13) 外部报 revoked 且发生在交付前 → 降级 refund；退款安全路径永不阻断
      const wb = wallets('ext-pre');
      const db = await newDeal(wb, 'ext-pre');
      accept(wb, db);
      deliverQuest(wb.heroStore, db.id, wb.hero.walletId, { mirrors: [wb.clientStore] });
      setActiveAuthorityProvider(providerName);
      wb.clientStore.get(db.id).review.deadline = iso(Date.now() - 1000);
      await assert.rejects(
        () => autoConfirmQuest(wb.clientStore, db.id, { caller: wb.client.walletId }),
        /external authority check blocked auto-confirm/,
        'pre-delivery external revocation blocks auto-confirm',
      );
      const downgraded = await settleQuest(wb.clientStore, db.id, 'manual', {
        outcome: 'release', party: wb.client.walletId, reason: 'try release', mirrors: [wb.heroStore],
      });
      assert.equal(downgraded.verdict.outcome, 'refund', 'pre-delivery external revocation downgrades release');
      assert.equal(downgraded.verdict.gate.externalAuthority.status, 'revoked');
      assert.equal(downgraded.state, 'failed');

      // 退款/超时安全路径永不因外部 provider 阻断（但撤销本身不再给出即时退款捷径）
      const wc = wallets('ext-refund-safety');
      const dc = await newDeal(wc, 'ext-refund-safety');
      accept(wc, dc);
      revokeAgentAuthority(wc.clientStore, dc.id, wc.client.walletId, {
        agent: 'client-agent-1', principal: 'client', mirrors: [wc.heroStore],
      });
      await assert.rejects(
        () => refundQuest(wc.clientStore, dc.id, { caller: wc.client.walletId, mirrors: [wc.heroStore] }),
        /交付截止还没过/,
        'revocation is not cancellation: normal deadline still applies',
      );
      const cdd = wc.clientStore.get(dc.id);
      cdd.deadlines.deliverBy = iso(Date.now() - 2 * HOUR);
      cdd.deadlines.deliveryGraceSec = 0;
      const safeRefund = await refundQuest(wc.clientStore, dc.id, { caller: wc.client.walletId, mirrors: [wc.heroStore] });
      assert.equal(safeRefund.state, 'failed', 'refundQuest deadline path never blocked by external provider');
      setActiveAuthorityProvider(null);
    } finally {
      setActiveAuthorityProvider(null);
    }
  }

  // ===== 14. 规格4：链位置优先——回填/前移 claimed at 不能翻转已裁决结果 =====
  {
    const tick = () => new Promise((r) => setTimeout(r, 5));
    // (a) 交付后撤权被回填到交付前：链位置仍是 post-delivery，release 保持 release，并明确标记 backdated
    const w = wallets('backdated-post-revoke');
    const d = await newDeal(w, 'backdated-post-revoke');
    accept(w, d);
    await tick();
    deliverQuest(w.heroStore, d.id, w.hero.walletId, { mirrors: [w.clientStore] });
    const deliveredAt = w.clientStore.get(d.id).delivery.at;
    const revoked = revokeAgentAuthority(w.clientStore, d.id, w.client.walletId, {
      agent: w.hero.walletId, principal: 'hero', reason: 'after delivery', mirrors: [w.heroStore],
    });
    // 篡改 claimed at 到交付前 1ms（仍晚于 acceptedAt），企图触发 release→refund 降级
    revoked.authorityRevocations[0].at = new Date(Date.parse(deliveredAt) - 1).toISOString();
    assert.equal(isPostDeliveryRevocation(revoked, revoked.authorityRevocations[0]), true,
      'chain position controls: revocation log entry is after delivered');
    const kept = await settleQuest(w.clientStore, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'delivered work evaluated under original terms',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.heroStore],
    });
    assert.equal(kept.verdict.outcome, 'release', 'backdated claimed at cannot flip post-delivery release into refund');
    assert.equal(kept.verdict.authorityRevocationTiming.ruleId, 'REP-1');
    assert.equal(kept.verdict.authorityRevocationTiming.conflicts[0].conflictKind, 'backdated');

    // (b) 交付前撤权被前移到交付后：链位置仍是 pre-delivery，release 仍降级 refund，并标记 forward-dated
    const w2 = wallets('forward-dated-pre-revoke');
    const d2 = await newDeal(w2, 'forward-dated-pre-revoke');
    accept(w2, d2);
    await tick();
    const rev2 = revokeAgentAuthority(w2.clientStore, d2.id, w2.client.walletId, {
      agent: 'hero-subagent', principal: 'hero', reason: 'before delivery', mirrors: [w2.heroStore],
    });
    deliverQuest(w2.heroStore, d2.id, w2.hero.walletId, { mirrors: [w2.clientStore] });
    const d2delivered = w2.clientStore.get(d2.id).delivery.at;
    w2.clientStore.get(d2.id).authorityRevocations[0].at = new Date(Date.parse(d2delivered) + 60000).toISOString();
    assert.equal(isPostDeliveryRevocation(w2.clientStore.get(d2.id), w2.clientStore.get(d2.id).authorityRevocations[0]), false,
      'chain position controls: revocation log entry precedes delivered');
    const down = await settleQuest(w2.clientStore, d2.id, 'manual', {
      outcome: 'release', party: w2.client.walletId, reason: 'try release',
    });
    assert.equal(down.verdict.outcome, 'refund', 'forward-dated claimed at cannot avoid pre-delivery refund downgrade');
    assert.equal(down.verdict.authorityRevocationTiming.conflicts[0].conflictKind, 'forward-dated');

    // (c) 离线裁决链快照对上述回填输入拒绝（测试在 verdict-audit.js）；此处确认矩阵常量为 4 格齐全
    const matrix = REVOCATION_OUTCOME_MATRIX.cells;
    assert.deepEqual(Object.keys(matrix).sort(), [
      'post-delivery/client', 'post-delivery/hero', 'pre-delivery/client', 'pre-delivery/hero',
    ]);
  }

  console.log('✅ revocation v2.1 tests passed (matrix/by-client-revokes-hero/5-gates/sig-verify/fail-closed/hardening/unsigned/settlement-gate/3-refund-paths/idempotent/mirror/backward-compatible/post-delivery-time-semantics/external-provider-time-semantics/REP-1-chain-position/backdated+forward-dated)');
} finally {
  rmSync(root, { recursive: true, force: true });
}
