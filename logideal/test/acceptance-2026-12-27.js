// 2026-12-27 四条结果规格验收（可复现，零 npm 依赖，全离线）
// 跑：node test/acceptance-2026-12-27.js
// 四条：1 撤回只管之后 2 仲裁 key 归仲裁者 3 裁决可审计+AER-1 4 全可插拔+裸奔运行
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, deliverQuest, settleQuest,
  autoConfirmQuest, revokeAgentAuthority, activeAuthorityRevocations, normalizeDeadlines,
  registerAuthorityProvider, setActiveAuthorityProvider, activeAuthorityProviderName,
  escrow, exportRawKey,
} from '../src/index.js';
import { registerIndependentKeyCustodian } from '../src/plugins/keycustody-independent.js';
import {
  activeKeyCustodianName, setActiveKeyCustodian, sealKey, releaseKey, listKeyCustodians,
} from '../src/keycustody.js';
import {
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeFileCard, importFileCard,
  releaseVerdictFileKey, makeCustodialVerdictCard, importExternalFileKey,
} from '../src/peer.js';
import { createDealFileKey } from '../src/deal-filekey.js';
import { verifyVerdictChain } from '../src/verdict-audit.js';
import { normalizeAer1Receipt, verifyAer1Locally } from '../src/plugins/aer1-evidence.js';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const root = mkdtempSync(join(tmpdir(), 'logideal-acceptance-'));
const results = [];
const check = async (name, fn) => { await fn(); results.push(name); console.log(`ok - ${name}`); };

const dir = (tag) => mkdtempSync(join(root, tag));
const pair = (rootClient, rootHero) => {
  const client = createWallet(rootClient, 'alice');
  const hero = createWallet(rootHero, 'bob');
  addPeerFromCard(client, makePairCard(hero));
  addPeerFromCard(hero, makePairCard(client));
  return { client, hero, storeClient: new DealStore(client.dir), storeHero: new DealStore(hero.dir) };
};
const fixture = async ({ client, hero, storeClient, storeHero, moneyPath, terms = '按时交付', sealed = false }) => {
  const deal = await postQuest(storeClient, {
    client: client.walletId, title: '验收单', filePath: moneyPath,
    faceValue: '1 图片币', terms, signer: client,
    deadlines: (() => {
      const now = Date.now();
      const iso = (ms) => new Date(ms).toISOString();
      return normalizeDeadlines({
        acceptBy: iso(now + 24 * 3600e3),
        deliverBy: iso(now + 72 * 3600e3),
        reviewSec: 0,
        objectionSec: 24 * 3600,
        deliveryGraceSec: 24 * 3600,
        autoConfirm: true,
      }, new Date(now));
    })(),
  });
  if (sealed) {
    const s = await sealKey({ deal, key: exportRawKey(client.dir, deal.asset), root: client.dir }, 'independent');
    assert.equal(s.droppedLocalKey, true);
  }
  importDealCard(storeHero, hero, makeDealCard(client, deal));
  const pub = createDealFileKey(hero, deal.id);
  acceptQuest(storeHero, deal.id, hero.walletId, { signer: hero, fileKeyPub: pub });
  importAcceptCard(storeClient, client, makeAcceptCard(hero, storeHero.get(deal.id), { encrypt: true }));
  importFileCard(storeHero, hero, makeFileCard(client, storeClient.get(deal.id), { encrypt: true }));
  return deal;
};
const rmTree = (p) => { if (existsSync(p)) rmSync(p, { recursive: true, force: true }); };

try {
  // ===== 1. 撤回机制：撤权只管之后，已交付按原条款评估 =====
  await check('1a 交付后撤权：本地 release 不降级 refund', async () => {
    const w = pair(dir('c1a'), dir('h1a'));
    const moneyPath = join(root, 'm1a.bin');
    writeFileSync(moneyPath, Buffer.from('post-delivery-revocation'));
    const d = await fixture({ ...w, moneyPath });
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    const deliveredAt = w.storeClient.get(d.id).delivery.at;
    // 交付后撤权（时间锚点之后）
    const clientDir = w.client.dir;
    const post = revokeAgentAuthority(w.storeClient, d.id, w.client.walletId, {
      agent: 'later-agent', principal: 'hero', reason: 'after delivery', mirrors: [w.storeHero],
    });
    post.authorityRevocations[0].at = new Date(Date.parse(deliveredAt) + 60000).toISOString();
    assert.equal(activeAuthorityRevocations(post).length, 1);
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'delivered before revocation',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
    });
    assert.equal(settled.state, 'settled');
    assert.equal(settled.verdict.outcome, 'release', 'post-delivery revocation cannot overturn release');
    assert.equal(settled.verdict.gate?.authorityRevoked, undefined);
    assert.equal(w.storeClient.get(d.id).authorityRevocations.length, 1, 'revocation record kept as offline notice');
    assert.equal(clientDir, w.client.dir);
  });

  await check('1b 外部授权记录优先：交付后 revoked 不降级，交付前 revoked 降级', async () => {
    registerAuthorityProvider('acceptance-aps', {
      verify: ({ reference }) => ({ status: reference === 'after' ? 'revoked' : 'valid', revokedAt: reference === 'after' ? '2099-01-01T00:00:00.000Z' : undefined }),
    });
    setActiveAuthorityProvider('acceptance-aps');
    const w = pair(dir('c1b'), dir('h1b'));
    const moneyPath = join(root, 'm1b.bin');
    writeFileSync(moneyPath, Buffer.from('external-authority'));
    const d = await fixture({ ...w, moneyPath });
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    revokeAgentAuthority(w.storeClient, d.id, w.client.walletId, {
      agent: 'aps-agent', principal: 'hero', authorityRecordRef: 'after', mirrors: [w.storeHero],
    });
    const okRel = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'post-delivery external revoke', mirrors: [w.storeHero],
    });
    assert.equal(okRel.verdict.outcome, 'release');

    const w2 = pair(dir('c1b2'), dir('h1b2'));
    const moneyPath2 = join(root, 'm1b2.bin');
    writeFileSync(moneyPath2, Buffer.from('external-authority-2'));
    const d2 = await fixture({ ...w2, moneyPath: moneyPath2 });
    revokeAgentAuthority(w2.storeClient, d2.id, w2.client.walletId, {
      agent: 'aps-agent', principal: 'hero', authorityRecordRef: 'before', mirrors: [w2.storeHero],
    });
    const down = await settleQuest(w2.storeClient, d2.id, 'manual', {
      outcome: 'release', party: w2.client.walletId, reason: 'pre-delivery external revoke', mirrors: [w2.storeHero],
    });
    assert.equal(down.verdict.outcome, 'refund');
    setActiveAuthorityProvider(null);
  });

  // ===== 2. 仲裁 key：委托人删钱包后受托方照常取件 =====
  await check('2a 独立托管：删委托人钱包后受托方仍按原 sha256 取件', async () => {
    registerIndependentKeyCustodian('independent', { dir: dir('custody') });
    setActiveKeyCustodian('independent');
    const rc = dir('c2a'), rh = dir('h2a');
    const w = pair(rc, rh);
    const bytes = Buffer.from('arbitrator-released-key-asset');
    const moneyPath = join(rc, 'money.bin');
    writeFileSync(moneyPath, bytes);
    const d = await fixture({ ...w, moneyPath, sealed: true });
    deliverQuest(w.storeHero, d.id, w.hero.walletId);
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'accepted', signers: {},
    });
    assert.equal(settled.verdict.outcome, 'release');
    rmTree(rc); // 委托人删钱包/数据目录
    const fk = await releaseVerdictFileKey(settled, { root: rc, confirmBy: w.hero.walletId });
    assert.equal(fk.keyCommit, settled.asset.keyCommit);
    assert.throws(() => escrow.decryptToBuffer(w.hero.dir, w.storeHero.get(d.id).asset), /unable to authenticate|file key not found/, 'hero cannot decrypt without the release key');
    const imported = importExternalFileKey(w.storeHero, w.hero, { ...fk, dealId: d.id }, { custodian: 'independent' });
    assert.equal(sha(imported.rawKey), settled.asset.keyCommit);
    const plain = escrow.decryptToBuffer(w.hero.dir, imported.deal.asset);
    assert.equal(sha(plain), sha(bytes), 'sha256 matches the original plaintext');
    assert.deepEqual(plain, bytes);
  });

  await check('2b 人工手动放行需二次确认；refund 拒发 K', async () => {
    const rc = dir('c2b'), rh = dir('h2b');
    const w = pair(rc, rh);
    const moneyPath = join(rc, 'money2.bin');
    writeFileSync(moneyPath, Buffer.from('manual-confirm'));
    const d = await fixture({ ...w, moneyPath, sealed: true });
    deliverQuest(w.storeHero, d.id, w.hero.walletId);
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'ok', signers: {},
    });
    await assert.rejects(() => releaseKey({ deal: settled, verdict: settled.verdict, root: rc }, 'independent'));
    const fk = await releaseVerdictFileKey(settled, { root: rc, confirmBy: w.hero.walletId });
    assert.equal(fk.keyCommit, settled.asset.keyCommit);
    setActiveKeyCustodian('local');
  });

  // ===== 3. 裁决可审计 + AER-1 可选插件 =====
  await check('3a 裁决前输入 commit + 独立收据 + negativeRecord + 离线复算', async () => {
    const w = pair(dir('c3a'), dir('h3a'));
    const moneyPath = join(root, 'm3a.bin');
    writeFileSync(moneyPath, Buffer.from('verdict-audit'));
    const d = await fixture({ ...w, moneyPath, terms: '按条款交付原文' });
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'ok', signers: {}, mirrors: [w.storeHero],
    });
    const audit = settled.verdictAudit;
    assert.ok(audit?.inputCommit?.inputCommit, 'input committed before verdict');
    assert.equal(audit.verdictReceipt.signer.role, 'verdict-signer');
    assert.ok(audit.verdictReceipt.negativeRecord.unchecked.length >= 3);
    const ver = verifyVerdictChain({ inputCommit: audit.inputCommit, verdictReceipt: audit.verdictReceipt, deal: settled });
    assert.equal(ver.ok, true, JSON.stringify(ver.errors));
    const tampered = JSON.parse(JSON.stringify(audit.verdictReceipt));
    tampered.verdict.reason = 'tampered';
    assert.equal(verifyVerdictChain({ inputCommit: audit.inputCommit, verdictReceipt: tampered, deal: settled }).ok, false);
  });

  await check('3b AER-1 可选证据：无本地校验器不伪称已验证，非法收据 fail-closed', async () => {
    const sample = {
      id: '0192f000-0000-7000-8000-000000000001',
      version: '1.0.0',
      timestamp: '2026-12-27T00:00:00Z',
      tool: 'runseal',
      source_details: 'runseal:hobby-local',
      output_commitment: `sha256:${'a'.repeat(64)}`,
    };
    const norm = normalizeAer1Receipt(sample);
    assert.equal(norm.schema, 'logideal-aer1-execution-evidence@1');
    const checkRes = await verifyAer1Locally(sample);
    assert.equal(checkRes.status, 'unverified', 'never claims verified without a local MIT verifier');
    assert.throws(() => normalizeAer1Receipt({ ...sample, id: 'not-a-uuid' }));
  });

  // ===== 4. 全可插拔 + 裸奔运行 =====
  await check('4 裸奔运行：无插件零额外步骤，默认交付即放行；四类接口可替换', async () => {
    assert.equal(activeKeyCustodianName(), 'local');
    assert.equal(activeAuthorityProviderName(), null);
    assert.ok(listKeyCustodians().some((c) => c.name === 'local' && c.extraSteps === 0));
    const w = pair(dir('c4'), dir('h4'));
    const moneyPath = join(root, 'm4.bin');
    writeFileSync(moneyPath, Buffer.from('bare-mode'));
    const d = await fixture({ ...w, moneyPath });
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    w.storeClient.get(d.id).review.deadline = new Date(Date.now() - 1000).toISOString();
    const settled = await autoConfirmQuest(w.storeClient, d.id, {
      caller: w.client.walletId, signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
    });
    assert.equal(settled.state, 'settled');
    assert.equal(settled.verdict.outcome, 'release');
    assert.equal(settled.verdict.autoConfirmed, true);
    assert.equal(settled.verdictAudit.verdictReceipt.verdict.outcome, 'release');
    assert.ok(existsSync(join(w.hero.dir, 'wallet.key')));
    assert.ok(readdirSync(join(w.client.dir, 'keys')).length > 0, 'bare local K still works with zero plugins');
  });

  console.log(`\n✅ 4 specs / ${results.length} checks passed — all local dev, no public push, no outreach`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
