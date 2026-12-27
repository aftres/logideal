// 2026-12-28 规格2补救：默认 local 托管「裁决即固化 K 胶囊」，委托人删钱包不挡已裁决放行
// 跑：node test/local-key-release-2026-12-28.js（零 npm 依赖、全离线）
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, deliverQuest, settleQuest,
  normalizeDeadlines, escrow,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeFileCard, importFileCard,
  makeVerdictCard, importVerdictCard, importExternalFileKey,
} from '../src/peer.js';
import { createDealFileKey } from '../src/deal-filekey.js';
import { signCanonical } from '../src/peer.js';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const root = mkdtempSync(join(tmpdir(), 'logideal-local-release-'));
const dir = (tag) => mkdtempSync(join(root, tag));
const rmTree = (p) => { if (existsSync(p)) rmSync(p, { recursive: true, force: true }); };
const pair = (rc, rh) => {
  const client = createWallet(rc, 'alice');
  const hero = createWallet(rh, 'bob');
  addPeerFromCard(client, makePairCard(hero));
  addPeerFromCard(hero, makePairCard(client));
  return { client, hero, storeClient: new DealStore(client.dir), storeHero: new DealStore(hero.dir) };
};
const fixture = async (w, bytes) => {
  const moneyPath = join(root, `${w.client.walletId.slice(0, 8)}-${Date.now()}-${Math.random().toString(36).slice(2)}.bin`);
  writeFileSync(moneyPath, bytes);
  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString();
  const deal = await postQuest(w.storeClient, {
    client: w.client.walletId, title: 'local 删钱包验收', filePath: moneyPath,
    faceValue: '1 图片币', terms: '按约定交付', signer: w.client,
    deadlines: normalizeDeadlines({
      acceptBy: iso(now + 24 * 3600e3), deliverBy: iso(now + 72 * 3600e3),
      reviewSec: 0, objectionSec: 24 * 3600, deliveryGraceSec: 24 * 3600, autoConfirm: true,
    }, new Date(now)),
  });
  importDealCard(w.storeHero, w.hero, makeDealCard(w.client, deal));
  const pub = createDealFileKey(w.hero, deal.id);
  acceptQuest(w.storeHero, deal.id, w.hero.walletId, { signer: w.hero, fileKeyPub: pub });
  importAcceptCard(w.storeClient, w.client, makeAcceptCard(w.hero, w.storeHero.get(deal.id), { encrypt: true }));
  importFileCard(w.storeHero, w.hero, makeFileCard(w.client, w.storeClient.get(deal.id), { encrypt: true }));
  return deal;
};

let passed = 0;
const check = async (name, fn) => { await fn(); passed++; console.log(`ok - ${name}`); };

try {
  await check('1 默认 local 裸奔：裁决后删掉委托人整个钱包，受托方照常取件（镜像同步）', async () => {
    const w = pair(dir('c1'), dir('h1'));
    const bytes = Buffer.from('local-custody-client-wallet-deleted-after-release');
    const d = await fixture(w, bytes);
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'accepted',
      signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
    });
    const copy = w.storeHero.get(d.id);
    assert.equal(copy.state, 'settled');
    assert.ok(copy.keyRelease, 'settlement froze the file-key capsule');
    assert.equal(copy.keyRelease.keyCommit, copy.asset.keyCommit);
    assert.equal(sha(bytes), copy.asset.sha256);
    rmTree(w.client.dir); // 委托人删钱包、关机、拒发新卡
    const imported = importExternalFileKey(w.storeHero, w.hero, copy.keyRelease, { dealId: d.id, custodian: 'local-release' });
    assert.equal(imported.rawKey.length, 32);
    const plain = escrow.decryptToBuffer(w.hero.dir, w.storeHero.get(d.id).asset);
    assert.deepEqual(plain, bytes);
  });

  await check('2 跨机卡片：裁决卡内联 keyRelease，删委托人钱包后仍可导入取件', async () => {
    const w = pair(dir('c2'), dir('h2'));
    const bytes = Buffer.from('cross-machine-verdict-card-key-release');
    const d = await fixture(w, bytes);
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'accepted',
      signers: { client: w.client, hero: w.hero },
    });
    const card = makeVerdictCard(w.client, settled, { encrypt: true });
    assert.equal(card.type, 'verdict-card');
    assert.ok(settled.keyRelease, 'settlement froze keyRelease for the verdict card');
    // 仅带 keyRelease 的裁决卡（去掉 p.fileKey 后按信封口径重签），复现 Alice 发现的 recordHash 分叉
    const onlyKeyRelease = JSON.parse(JSON.stringify(card));
    delete onlyKeyRelease.payload.fileKey;
    onlyKeyRelease.sig = signCanonical(w.client, onlyKeyRelease.payload);
    rmTree(w.client.dir); // 卡片发出后委托人钱包消失
    const res = importVerdictCard(w.storeHero, w.hero, onlyKeyRelease);
    assert.equal(res.deal.state, 'settled');
    // keyRelease 绑定裁决卡中间态 recordHash（与 p.fileKey 同口径），confirm 回环后双端记录才收敛到最终双签 recordHash
    assert.ok(settled.keyRelease.recordHash);
    const plain = escrow.decryptToBuffer(w.hero.dir, w.storeHero.get(d.id).asset);
    assert.deepEqual(plain, bytes);
  });

  await check('3 refund 不冻结放行钥匙胶囊', async () => {
    const w = pair(dir('c3'), dir('h3'));
    const d = await fixture(w, Buffer.from('refund-no-key-release'));
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    const failed = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'refund', party: w.client.walletId, reason: 'not accepted', mirrors: [w.storeHero],
    });
    assert.equal(failed.state, 'failed');
    assert.equal(failed.keyRelease, undefined);
    assert.equal(w.storeHero.get(d.id).keyRelease, undefined);
  });

  await check('4 篡改 keyRelease 的承诺 / 收款方 / 记录哈希一律拒收', async () => {
    const w = pair(dir('c4'), dir('h4'));
    const bytes = Buffer.from('tamper-key-release-rejected');
    const d = await fixture(w, bytes);
    deliverQuest(w.storeHero, d.id, w.hero.walletId, { mirrors: [w.storeClient] });
    const settled = await settleQuest(w.storeClient, d.id, 'manual', {
      outcome: 'release', party: w.client.walletId, reason: 'accepted',
      signers: { client: w.client, hero: w.hero },
    });
    const good = settled.keyRelease;
    assert.ok(good);
    for (const [field, value] of [
      ['payee', w.client.walletId],
      ['recordHash', 'f'.repeat(64)],
      ['capsuleCommit', 'e'.repeat(64)],
      ['keyCommit', 'd'.repeat(64)],
    ]) {
      const tampered = { ...good, [field]: value };
      assert.throws(
        () => importExternalFileKey(w.storeHero, w.hero, tampered, { dealId: d.id, custodian: 'local-release' }),
        /does not match|different payee|invalid record hash|unable to authenticate/,
      );
    }
  });
} finally {
  rmTree(root);
}
console.log(`✅ local key release tests passed (${passed}/4)`);
