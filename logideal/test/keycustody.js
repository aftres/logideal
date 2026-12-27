// LogiDeal 规格2 — 仲裁 key + 可插拔钥匙托管（真实可复现，零 npm 依赖）
// 覆盖：
//   1. 默认 local 裸奔：无插件、不增加来回步骤，makeVerdictCard / importVerdictCard 原样放行取件
//   2. 注册表 fail-closed：未注册 / 非法实现 / 非法返回值一律拒绝
//   3. 独立托管：挂单封存 → 接单 → 交付 → 裁决 release → 删除委托人整个 wallet 目录
//      → 托管方独立产出 K 胶囊 → 受托方解密取件，sha256 与原文一致
//   4. 人工手动放行：缺二次确认拒发 K；补齐另一方确认（或显式独立仲裁者）后放行
//   5. verdict = refund：托管方拒发 K
//   6. LOGIDEAL_KEY_CUSTODIAN_DIR 环境变量与未配置 fail-closed
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
  DealStore, postQuest, acceptQuest, submitEvidence, settleQuest, createWallet, escrow,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeFileCard, importFileCard,
  makeVerdictCard, importVerdictCard,
  releaseVerdictFileKey, makeCustodialVerdictCard, importExternalFileKey,
} from '../src/peer.js';
import { createDealFileKey } from '../src/deal-filekey.js';
import {
  registerKeyCustodian, getKeyCustodian, listKeyCustodians,
  setActiveKeyCustodian, activeKeyCustodianName, sealKey, releaseKey,
} from '../src/keycustody.js';
import { registerIndependentKeyCustodian } from '../src/plugins/keycustody-independent.js';
import { exportRawKey, openKeyFromDomain } from '../src/escrow.js';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const rootClient = mkdtempSync(join(tmpdir(), 'logideal-kc-client-'));
const rootHero = mkdtempSync(join(tmpdir(), 'logideal-kc-hero-'));
// 仅用另一个目录模拟独立信任域：生产必须由仲裁者在真正异机/异进程/异主体持有此目录或远端端点。
const rootCustody = mkdtempSync(join(tmpdir(), 'logideal-kc-custody-'));
let passed = 0;
const check = async (name, fn) => { await fn(); passed += 1; console.log(`ok ${passed} - ${name}`); };

let client = createWallet(rootClient, 'alice');
const hero = createWallet(rootHero, 'bob');
const moneyBytes = Buffer.from('spec2-keycustody-arbitrator-released-asset');
const moneyPath = join(rootClient, 'money.bin');
writeFileSync(moneyPath, moneyBytes);

const newStorePair = () => {
  addPeerFromCard(client, makePairCard(hero));
  addPeerFromCard(hero, makePairCard(client));
  return { storeClient: new DealStore(client.dir), storeHero: new DealStore(hero.dir) };
};

async function openDeal({ storeClient, storeHero, title, sealToCustody = false }) {
  const deal = await postQuest(storeClient, {
    client: client.walletId, title, filePath: moneyPath,
    faceValue: '1 图片币', terms: '送达即放行', signer: client,
  });
  if (sealToCustody) {
    const sealed = await sealKey({ deal, key: exportRawKey(client.dir, deal.asset), root: client.dir }, 'independent');
    assert.equal(sealed.keyCommit, deal.asset.keyCommit);
    assert.equal(sealed.independent, true);
    assert.equal(sealed.droppedLocalKey, true, 'client local K is dropped after custody sealing');
  }
  importDealCard(storeHero, hero, makeDealCard(client, deal));
  const pub = createDealFileKey(hero, deal.id);
  acceptQuest(storeHero, deal.id, hero.walletId, { signer: hero, fileKeyPub: pub });
  importAcceptCard(storeClient, client, makeAcceptCard(hero, storeHero.get(deal.id), { encrypt: true }));
  importFileCard(storeHero, hero, makeFileCard(client, storeClient.get(deal.id), { encrypt: true }));
  submitEvidence(storeClient, deal.id, hero.walletId, '已交付，fulfilled.');
  return deal;
}

function allFilesUnder(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p); else out.push(p);
    }
  };
  walk(dir);
  return out;
}

try {
  await check('default local custodian: bare mode keeps the exact v0.2.9 verdict flow', async () => {
    assert.equal(activeKeyCustodianName(), 'local');
    const desc = getKeyCustodian('local').describe();
    assert.equal(desc.independent, false);
    assert.equal(desc.extraSteps, 0);
    assert.match(desc.limitations, /wallet\.key/, 'local limitation is stated honestly');
    assert.ok(listKeyCustodians().some((c) => c.name === 'local' && c.active));

    const { storeClient, storeHero } = newStorePair();
    const deal = await openDeal({ storeClient, storeHero, title: '本地裸奔单' });
    const settled = await settleQuest(storeClient, deal.id, 'manual', {
      party: client.walletId, outcome: 'release', reason: '交付验收通过', signers: {},
    });
    assert.equal(settled.verdict.outcome, 'release');
    const card = makeVerdictCard(client, storeClient.get(deal.id), { encrypt: true });
    assert.ok(card.payload.enc, 'verdict card encrypted to hero');
    importVerdictCard(storeHero, hero, card);
    const d = storeHero.get(deal.id);
    assert.ok(d.asset.keyRef, 'hero holds K wrapped by its own wallet.key');
    const plain = escrow.decryptToBuffer(hero.dir, d.asset);
    assert.equal(sha256(plain), sha256(moneyBytes));
    assert.deepEqual(plain, moneyBytes);

    // 托管接口本身的 local 释放与 makeVerdictCard 内联胶囊同口径
    const viaCustodian = await releaseVerdictFileKey(storeClient.get(deal.id), { root: client.dir });
    assert.equal(viaCustodian.keyCommit, settled.asset.keyCommit);
    assert.equal(viaCustodian.payee, hero.walletId);
    const custCard = makeCustodialVerdictCard(client, storeClient.get(deal.id), viaCustodian, { encrypt: true });
    assert.equal(custCard.type, 'verdict-card');
  });

  await check('registry is fail-closed on unregistered names, bad impls and invalid results', async () => {
    assert.throws(() => getKeyCustodian('does-not-exist'), /未知的钥匙托管/);
    assert.throws(() => setActiveKeyCustodian('does-not-exist'), /未知的钥匙托管/);
    assert.throws(() => registerKeyCustodian('bad', null), /注册失败/);
    assert.throws(() => registerKeyCustodian('local', getKeyCustodian('local')), /已注册/);
    registerKeyCustodian('broken', {
      describe: () => ({ mode: 'broken' }),
      seal: () => ({}),
      release: () => ({}),
    }, { replace: true });
    const dummyDeal = { id: 'x', asset: { keyCommit: 'a'.repeat(64) }, hero: hero.walletId, heroFileKeyPub: 'AAAA' };
    await assert.rejects(() => sealKey({ deal: dummyDeal, key: Buffer.alloc(32, 7), root: rootClient }, 'broken'), /custodyRef/);
    await assert.rejects(() => releaseKey({
      deal: dummyDeal, verdict: { outcome: 'release' }, recordHash: 'b'.repeat(64),
    }, 'broken'), /capsule/);
    assert.equal(activeKeyCustodianName(), 'local', 'fail-closed checks never switch the active custodian');
  });

  await check('independent custody: client wallet deleted after release, hero still obtains K and decrypts', async () => {
    registerIndependentKeyCustodian('independent', { dir: rootCustody });
    setActiveKeyCustodian('independent');
    const { storeClient, storeHero } = newStorePair();
    const deal = await openDeal({ storeClient, storeHero, title: '独立托管单', sealToCustody: true });
    assert.throws(() => exportRawKey(client.dir, deal.asset), /file key not found|no local key/, 'client no longer holds K locally');
    assert.ok(existsSync(join(rootCustody, 'custodian.key.json')));
    assert.ok(existsSync(join(rootCustody, 'sealed', `${deal.id}.json`)));
    const domainKeyHex = readFileSync(join(client.dir, 'wallet.key'), 'utf8').trim();
    for (const f of allFilesUnder(rootCustody)) {
      assert.ok(!readFileSync(f).includes(domainKeyHex), 'client wallet.key never stored in the custody domain');
    }
    const opened = openKeyFromDomain(rootCustody, deal.id);
    assert.equal(sha256(opened.key), deal.asset.keyCommit);

    const settled = await settleQuest(storeClient, deal.id, 'mock');
    assert.equal(settled.verdict.outcome, 'release');
    const settledCopy = JSON.parse(JSON.stringify(settled));

    // 委托人删掉整个钱包目录（wallet.key / id.key / keys/ / escrow/ 全没），且关机不再参与
    const deletedClientDir = client.dir;
    rmSync(deletedClientDir, { recursive: true, force: true });
    assert.equal(existsSync(join(deletedClientDir, 'wallet.key')), false);

    const fileKey = await releaseVerdictFileKey(settledCopy, { root: deletedClientDir, custodian: 'independent' });
    assert.equal(fileKey.keyCommit, deal.asset.keyCommit);
    assert.equal(fileKey.payee, hero.walletId);
    const imported = importExternalFileKey(storeHero, hero, fileKey, { dealId: deal.id });
    const plain = escrow.decryptToBuffer(hero.dir, imported.deal.asset);
    assert.equal(sha256(plain), sha256(moneyBytes), 'sha256 matches the original plaintext');
    assert.deepEqual(plain, moneyBytes);
    client = createWallet(rootClient, 'alice'); // 后续用例重建委托人钱包
  });

  await check('independent custody: manual release refused without second confirmation, allowed with it', async () => {
    const { storeClient, storeHero } = newStorePair();
    const deal = await openDeal({ storeClient, storeHero, title: '人工二次确认单', sealToCustody: true });
    const settled = await settleQuest(storeClient, deal.id, 'manual', {
      party: client.walletId, outcome: 'release', reason: '人工验收通过', signers: {},
    });
    assert.equal(settled.verdict.adjudicator, `manual:${client.walletId}`);
    await assert.rejects(
      () => releaseVerdictFileKey(settled, { root: client.dir, custodian: 'independent' }),
      /second confirmer/, 'no second confirmation -> refuse K',
    );
    await assert.rejects(
      () => releaseVerdictFileKey(settled, { root: client.dir, custodian: 'independent', confirmBy: client.walletId }),
      /self-confirmed/, 'adjudicator cannot self-confirm',
    );
    await assert.rejects(
      () => releaseVerdictFileKey(settled, { root: client.dir, custodian: 'independent', confirmBy: 'stranger', secondConfirmation: true }),
      /confirmation by the other party|independent arbitrator/, 'unrecognised confirmer refused',
    );
    const fileKey = await releaseVerdictFileKey(settled, {
      root: client.dir, custodian: 'independent', confirmBy: hero.walletId,
    });
    const imported = importExternalFileKey(storeHero, hero, fileKey, { dealId: deal.id });
    assert.deepEqual(escrow.decryptToBuffer(hero.dir, imported.deal.asset), moneyBytes);

    // 显式配置的独立仲裁者二次确认
    registerIndependentKeyCustodian('independent', { dir: rootCustody, arbitratorId: 'arb-ai-01' });
    const fileKey2 = await releaseVerdictFileKey(settled, {
      root: rootCustody, custodian: 'independent',
      root: client.dir, confirmBy: 'arb-ai-01', secondConfirmation: true,
    });
    assert.equal(fileKey2.keyCommit, deal.asset.keyCommit);
  });

  await check('independent custody: refund verdict refuses to release K', async () => {
    const { storeClient, storeHero } = newStorePair();
    const deal = await openDeal({ storeClient, storeHero, title: '退款单', sealToCustody: true });
    const settled = await settleQuest(storeClient, deal.id, 'manual', {
      party: client.walletId, outcome: 'refund', reason: '未交付', signers: {},
    });
    assert.equal(settled.verdict.outcome, 'refund');
    await assert.rejects(
      () => releaseVerdictFileKey(settled, { root: client.dir, custodian: 'independent', confirmBy: hero.walletId }),
      /refuses to release|not a release/, 'refund never releases K',
    );
    assert.equal(sha256(openKeyFromDomain(rootCustody, deal.id).key), deal.asset.keyCommit, 'K stays sealed in custody');
    assert.throws(() => escrow.decryptToBuffer(hero.dir, storeHero.get(deal.id).asset),
      /Unsupported state|unable to authenticate|no local key|ciphertext not found/, 'hero cannot decrypt after refund');
  });

  await check('independent custody: env var config and unconfigured fail-closed', async () => {
    process.env.LOGIDEAL_KEY_CUSTODIAN_DIR = rootCustody;
    try {
      registerIndependentKeyCustodian('env-independent');
      assert.equal(getKeyCustodian('env-independent').describe().dir, rootCustody);
      assert.equal(getKeyCustodian('env-independent').describe().configured, true);
    } finally {
      delete process.env.LOGIDEAL_KEY_CUSTODIAN_DIR;
    }
    registerIndependentKeyCustodian('unconfigured', {});
    await assert.rejects(
      () => sealKey({ deal: { id: 'x', asset: { keyCommit: 'a'.repeat(64) } }, key: Buffer.alloc(32, 1) }, 'unconfigured'),
      /未配置/, 'missing custody dir fails closed',
    );
    setActiveKeyCustodian('local');
    assert.equal(activeKeyCustodianName(), 'local', 'bare default restored');
  });
} finally {
  for (const dir of [rootClient, rootHero, rootCustody]) rmSync(dir, { recursive: true, force: true });
}
console.log(`\nALL PASS: ${passed} checks (key custody)`);
