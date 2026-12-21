// Deal Proof v1 离线测试：同机/跨机完整证明包、篡改矩阵、测试单、CLI、REST。
// 全部离线，临时目录自建自清。
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence, settleQuest,
  makeDealReceipt, DEAL_RECEIPT_SCHEMA, publicKeyB64,
  DEAL_PROOF_SCHEMA, makeDealProof, verifyDealProof,
  startApi,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeEvidenceCard, importEvidenceCard,
  makeVerdictCard, importVerdictCard, makeConfirmCard, importConfirmCard,
} from '../src/peer.js';
import { VERSION } from '../src/version.js';

const roots = [];
const makeRoot = (prefix) => {
  const r = mkdtempSync(join(tmpdir(), prefix));
  roots.push(r);
  return r;
};
const clone = (v) => JSON.parse(JSON.stringify(v));
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const cli = fileURLToPath(new URL('../bin/logideal-verify.js', import.meta.url));

try {
  // ===== 1. 同机完整流程 + 隐私边界 =====
  const root = makeRoot('logideal-proof-');
  const alice = createWallet(root, 'alice');
  const bob = createWallet(root, 'bob');
  const store = new DealStore(alice.dir);
  const secret = 'proof-secret-plaintext-bytes-DO-NOT-LEAK';
  const money = join(root, 'money.bin');
  writeFileSync(money, secret);

  const dealA = await postQuest(store, {
    client: alice.walletId, title: '同机证明单', filePath: money,
    faceValue: '1 文件', terms: '送达即完成', timeoutSec: 3600, signer: alice,
  });
  acceptQuest(store, dealA.id, bob.walletId, { signer: bob });
  submitEvidence(store, dealA.id, bob.walletId, 'fulfilled: delivered');
  await settleQuest(store, dealA.id, 'mock', { signers: { client: alice, hero: bob } });
  const settled = store.get(dealA.id);
  assert.equal(settled.record.real, true, 'same-machine settlement is real=true');
  const dealBefore = JSON.stringify(settled);

  const clientPub = publicKeyB64(alice);
  const heroPub = publicKeyB64(bob);
  const proof = makeDealProof({ deal: settled, clientPublicKey: clientPub, heroPublicKey: heroPub });
  assert.equal(JSON.stringify(settled), dealBefore, 'makeDealProof must not mutate the deal');
  assert.equal(proof.schema, DEAL_PROOF_SCHEMA);
  assert.equal(proof.core, VERSION);
  assert.equal(proof.dealId, dealA.id);
  assert.equal(proof.receipt.schema, DEAL_RECEIPT_SCHEMA);
  assert.equal(proof.receipt.dealId, dealA.id);
  assert.equal(proof.receipt.recordHash, settled.recordHash);
  assert.equal(proof.contract.posted.sig, settled.record.clientSig);
  assert.equal(proof.contract.accepted.sig, settled.record.heroSig);
  assert.equal(proof.contract.posted.snapshot.hero, null);
  assert.equal(proof.contract.posted.snapshot.state, 'posted');
  assert.equal(proof.contract.posted.snapshot.terms, '送达即完成');
  assert.equal(proof.contract.accepted.snapshot.hero, bob.walletId);
  assert.equal(proof.contract.accepted.snapshot.state, 'accepted');
  assert.equal(proof.rail.name, 'file');
  assert.equal(proof.rail.receipt.rail, 'file');
  assert.equal(proof.rail.receipt.phase, 'release');
  assert.equal(proof.rail.receipt.dealId, dealA.id);
  assert.equal(proof.rail.receipt.amount, '1');
  assert.notEqual(proof.receipt.record, settled.record, 'proof must deep-copy the record');

  const proofText = JSON.stringify(proof);
  assert.equal(proofText.includes('PRIVATE KEY'), false, 'no PEM private key');
  assert.equal(proofText.includes('privateKey'), false, 'no privateKey field');
  assert.equal(proofText.includes(secret), false, 'no file plaintext');
  assert.equal(proofText.includes(root), false, 'no absolute temp root path');

  const r = verifyDealProof(proof);
  assert.equal(r.ok, true, `valid same-machine proof rejected: ${r.errors.join('; ')}`);
  assert.equal(r.schema, DEAL_PROOF_SCHEMA);
  assert.equal(r.dealId, dealA.id);
  assert.equal(r.recordHash, settled.recordHash);
  assert.equal(r.receipt.ok, true);
  assert.equal(r.receipt.real, true);
  assert.equal(r.receipt.recordHashMatches, true);
  assert.equal(r.receipt.signatures.client, true);
  assert.equal(r.receipt.signatures.hero, true);
  assert.equal(r.contract.ok, true);
  assert.equal(r.contract.clientSig, true);
  assert.equal(r.contract.heroSig, true);
  assert.deepEqual(r.contract.bindings, { posted: true, accepted: true, consistent: true });
  assert.equal(r.rail.ok, true);
  assert.equal(r.rail.name, 'file');
  assert.equal(r.rail.proofType, 'sha256');
  assert.equal(r.rail.executable, false);
  assert.equal(r.rail.bodyBound, null, 'same-machine rail receipt has no bodySha256');
  assert.equal(r.rail.bodySha256, null);
  assert.deepEqual(r.errors, []);
  assert.ok(r.summary && r.summary.dealId === dealA.id);
  assert.equal(r.summary.contract.clientSig, true);
  assert.equal(r.summary.contract.heroSig, true);
  assert.equal(r.summary.rail.proofType, 'sha256');
  assert.equal(r.summary.rail.bodyBound, null);

  // 字符串与对象输入都通过；校验不修改输入
  assert.equal(verifyDealProof(proofText).ok, true, 'JSON string input verifies');
  assert.equal(verifyDealProof(clone(proof)).ok, true, 'parsed object input verifies');
  const proofBefore = JSON.stringify(proof);
  verifyDealProof(proof);
  assert.equal(JSON.stringify(proof), proofBefore, 'verifyDealProof must not mutate its input');

  // ===== 2. 同机缺失字段导出报错 =====
  assert.throws(
    () => makeDealProof({ deal: { ...clone(settled), release: undefined }, clientPublicKey: clientPub, heroPublicKey: heroPub }),
    /no settled release receipt|release receipt/i,
  );
  {
    const b = clone(settled); delete b.record.heroSig;
    assert.throws(() => makeDealProof({ deal: b, clientPublicKey: clientPub, heroPublicKey: heroPub }), /clientSig and heroSig/);
  }
  {
    const b = clone(settled); delete b.record;
    assert.throws(() => makeDealProof({ deal: b, clientPublicKey: clientPub, heroPublicKey: heroPub }), /no settled record/);
  }

  // ===== 3. 篡改必须失败 =====
  {
    const t = clone(proof);
    t.contract.posted.snapshot.terms = 'tampered terms';
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.ok, false);
    assert.equal(tr.contract.clientSig, false);
    assert.equal(tr.contract.bindings.posted, false);
    assert.ok(tr.errors.some((e) => /clientSig|posted/i.test(e)));
  }
  {
    const t = clone(proof);
    t.contract.posted.snapshot.hero = bob.walletId;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.clientSig, false);
    assert.equal(tr.contract.bindings.posted, false);
    assert.ok(tr.contract.errors.some((e) => /hero must be null/i.test(e)), 'posted binding requires hero=null');
  }
  {
    const t = clone(proof);
    t.contract.accepted.snapshot.hero = alice.walletId;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.heroSig, false);
    assert.equal(tr.contract.bindings.accepted, false);
  }
  {
    const t = clone(proof);
    t.contract.accepted.snapshot.state = 'posted';
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.heroSig, false);
    assert.equal(tr.contract.bindings.accepted, false);
    assert.ok(tr.contract.errors.some((e) => /state/i.test(e)));
  }
  {
    const t = clone(proof);
    t.contract.accepted.snapshot.timeoutSec = 1;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.heroSig, false);
    assert.equal(tr.contract.bindings.accepted, false);
  }

  // 另一单的有效快照/签名换进来 → 签名不匹配当前 record，绑定失败
  {
    const dealB = await postQuest(store, {
      client: alice.walletId, title: '另一张单', filePath: money,
      faceValue: '2 文件', terms: '另一条款', timeoutSec: 3600, signer: alice,
    });
    acceptQuest(store, dealB.id, bob.walletId, { signer: bob });
    submitEvidence(store, dealB.id, bob.walletId, 'fulfilled: other');
    await settleQuest(store, dealB.id, 'mock', { signers: { client: alice, hero: bob } });
    const proofB = makeDealProof({ deal: store.get(dealB.id), clientPublicKey: clientPub, heroPublicKey: heroPub });
    const t = clone(proof);
    t.contract.posted = clone(proofB.contract.posted);
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.clientSig, false);
    assert.equal(tr.contract.bindings.posted, false);
    assert.ok(tr.contract.errors.some((e) => /does not match record\.clientSig/.test(e)));
  }

  // 收据篡改：改标题不重算哈希
  {
    const t = clone(proof);
    t.receipt.record.title = 'tampered title';
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.receipt.ok, false);
    assert.equal(tr.receipt.recordHashMatches, false);
    assert.ok(tr.errors.some((e) => /recordHash mismatch/.test(e)));
  }
  // 收据伪造：删 hero 结算确认签名并重算 recordHash，伪造 real=true
  {
    const t = clone(proof);
    delete t.receipt.record.settleConfirmedSig.hero;
    t.receipt.record.real = true;
    t.receipt.recordHash = sha256(JSON.stringify({ record: t.receipt.record, amlPromptSha256: t.receipt.amlPromptSha256 }));
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.receipt.ok, false);
    assert.equal(tr.receipt.signatures.hero, false);
    assert.equal(tr.receipt.real, false);
    assert.ok(tr.errors.some((e) => /settlement confirmation|real/i.test(e)));
  }
  // rail 回执字段篡改
  for (const [field, value, label] of [
    ['amount', '2', 'amount'],
    ['rail', 'manual', 'rail'],
    ['phase', 'refund', 'phase'],
    ['dealId', 'deal_other', 'deal'],
  ]) {
    const t = clone(proof);
    t.rail.receipt[field] = value;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false, `rail ${label} tamper must fail`);
    assert.equal(tr.rail.ok, false, `rail ${label} tamper must fail rail check`);
    assert.ok(tr.rail.errors.length > 0, `rail ${label} tamper reports errors`);
  }
  // dealId 与 receipt 不一致
  {
    const t = clone(proof);
    t.dealId = 'deal_other';
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.ok(tr.errors.some((e) => /dealId does not match receipt\.dealId/.test(e)));
  }

  // ===== 4. 坏输入永不抛错 =====
  for (const bad of [
    '{not json', null, [], {}, { ...clone(proof), schema: 'logideal-deal-proof@9' },
  ]) {
    let br;
    assert.doesNotThrow(() => { br = verifyDealProof(bad); });
    assert.equal(br.ok, false);
    assert.ok(br.errors.length > 0);
  }
  {
    const t = clone(proof); delete t.contract;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.contract.ok, false);
    assert.equal(tr.contract.clientSig, false);
    assert.equal(tr.contract.heroSig, false);
    assert.ok(tr.errors.some((e) => /contract/i.test(e)));
  }
  {
    const t = clone(proof); delete t.rail;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.rail.ok, false);
    assert.equal(tr.rail.name, null);
    assert.ok(tr.errors.some((e) => /rail/i.test(e)));
  }
  {
    const t = clone(proof); delete t.receipt;
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.receipt.ok, false);
    assert.ok(tr.errors.some((e) => /receipt/i.test(e)));
  }
  {
    const t = clone(proof);
    t.receipt.dealId = 'deal_other';
    t.dealId = 'deal_other';
    const tr = verifyDealProof(t);
    assert.equal(tr.ok, false);
    assert.equal(tr.receipt.ok, false);
  }

  // ===== 5. 测试单：允许导出，但校验必须失败并如实报测试/real =====
  {
    const tDeal = await postQuest(store, {
      client: alice.walletId, title: '测试证明单', filePath: money,
      faceValue: '1 文件', terms: '测试', timeoutSec: 3600, signer: alice, test: true,
    });
    acceptQuest(store, tDeal.id, bob.walletId, { signer: bob });
    submitEvidence(store, tDeal.id, bob.walletId, 'fulfilled: test');
    await settleQuest(store, tDeal.id, 'mock', { signers: { client: alice, hero: bob } });
    const tSettled = store.get(tDeal.id);
    const tProof = makeDealProof({ deal: tSettled, clientPublicKey: clientPub, heroPublicKey: heroPub });
    assert.equal(tProof.schema, DEAL_PROOF_SCHEMA);
    const tr = verifyDealProof(tProof);
    assert.equal(tr.ok, false, 'test deal proof must not verify as real');
    assert.equal(tr.receipt.ok, false);
    assert.equal(tr.receipt.real, false);
    assert.ok(tr.errors.some((e) => /test deal|real/i.test(e)));
  }

  // ===== 6. CLI：自动分派 receipt / proof，stdin 与 --json，退出码 0/1 =====
  {
    const receipt = makeDealReceipt({ deal: settled, clientPublicKey: clientPub, heroPublicKey: heroPub });
    const receiptPath = join(root, 'receipt.json');
    writeFileSync(receiptPath, JSON.stringify(receipt));
    const rc = spawnSync(process.execPath, [cli, receiptPath], { encoding: 'utf8' });
    assert.equal(rc.status, 0, `receipt CLI failed: ${rc.stdout}${rc.stderr}`);
    assert.match(rc.stdout, /VALID receipt/);
    assert.match(rc.stdout, /recordHash: matches/);
    const rcj = spawnSync(process.execPath, [cli, receiptPath, '--json'], { encoding: 'utf8' });
    assert.equal(rcj.status, 0);
    assert.equal(JSON.parse(rcj.stdout).ok, true);

    const proofPath = join(root, 'proof.json');
    writeFileSync(proofPath, proofText);
    const pc = spawnSync(process.execPath, [cli, proofPath], { encoding: 'utf8' });
    assert.equal(pc.status, 0, `proof CLI failed: ${pc.stdout}${pc.stderr}`);
    assert.match(pc.stdout, /VALID deal proof/);
    assert.match(pc.stdout, /recordHash: matches/);
    assert.match(pc.stdout, /clientSig ok, heroSig ok/);
    assert.match(pc.stdout, /rail:.*file/);
    assert.match(pc.stdout, /body binding none/);

    const pcj = spawnSync(process.execPath, [cli, proofPath, '--json'], { encoding: 'utf8' });
    assert.equal(pcj.status, 0);
    const parsed = JSON.parse(pcj.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.schema, DEAL_PROOF_SCHEMA);
    assert.equal(parsed.contract.ok, true);
    assert.equal(parsed.rail.ok, true);
    assert.equal(parsed.rail.bodyBound, null);

    const stdin = spawnSync(process.execPath, [cli, '-', '--json'], { encoding: 'utf8', input: proofText });
    assert.equal(stdin.status, 0);
    assert.equal(JSON.parse(stdin.stdout).ok, true);
    const stdinHuman = spawnSync(process.execPath, [cli, '-'], { encoding: 'utf8', input: proofText });
    assert.equal(stdinHuman.status, 0);
    assert.match(stdinHuman.stdout, /VALID deal proof/);

    const tamperedPath = join(root, 'proof-tampered.json');
    const badProof = clone(proof);
    badProof.contract.posted.snapshot.terms = 'tampered';
    writeFileSync(tamperedPath, JSON.stringify(badProof));
    const bad = spawnSync(process.execPath, [cli, tamperedPath], { encoding: 'utf8' });
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /INVALID deal proof/);
    const badj = spawnSync(process.execPath, [cli, tamperedPath, '--json'], { encoding: 'utf8' });
    assert.equal(badj.status, 1);
    const badParsed = JSON.parse(badj.stdout);
    assert.equal(badParsed.ok, false);
    assert.ok(badParsed.errors.length > 0);
    const missing = spawnSync(process.execPath, [cli, join(root, 'nope.json')], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
  }

  // ===== 7. REST：GET /deals/:id/proof（仅 client；403/400/404；既有 /receipt 不变）=====
  {
    const apiRoot = makeRoot('logideal-proof-api-');
    const a = createWallet(apiRoot, 'alice');
    const b = createWallet(apiRoot, 'bob');
    const c = createWallet(apiRoot, 'charlie');
    const server = startApi({ port: 0, root: apiRoot, opencodeProbe: async () => null });
    await new Promise((res) => server.once('listening', res));
    const base = `http://127.0.0.1:${server.address().port}`;
    const raw = async (method, p, body) => {
      const resp = await fetch(base + p, {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
      });
      return { status: resp.status, json: await resp.json() };
    };
    try {
      const apiSecret = 'api-proof-secret-bytes';
      const posted = await raw('POST', '/deals', {
        wallet: a.walletId, title: 'API 证明单',
        contentBase64: Buffer.from(apiSecret).toString('base64'), filename: 'money.bin',
        faceValue: '1 文件', terms: '送达即完成', timeoutSec: 3600,
      });
      assert.equal(posted.status, 200, JSON.stringify(posted.json));
      const id = posted.json.id;
      assert.equal((await raw('POST', `/deals/${id}/accept`, { wallet: b.walletId })).status, 200);
      assert.equal((await raw('POST', `/deals/${id}/evidence`, { wallet: b.walletId, content: 'fulfilled: done' })).status, 200);
      const settledResp = await raw('POST', `/deals/${id}/settle`, { wallet: a.walletId, adjudicator: 'mock' });
      assert.equal(settledResp.status, 200, JSON.stringify(settledResp.json));
      assert.equal(settledResp.json.record.real, true);

      const asClient = await raw('GET', `/deals/${id}/proof?wallet=${a.walletId}`);
      assert.equal(asClient.status, 200, JSON.stringify(asClient.json));
      assert.equal(asClient.json.ok, true);
      assert.equal(asClient.json.proof.schema, DEAL_PROOF_SCHEMA);
      assert.equal(asClient.json.proof.dealId, id);
      assert.equal(asClient.json.verification.ok, true, asClient.json.verification.errors?.join('; '));
      assert.equal(asClient.json.verification.contract.ok, true);
      assert.equal(asClient.json.verification.rail.ok, true);
      assert.equal(asClient.json.verification.receipt.ok, true);
      assert.equal(asClient.json.verification.rail.bodyBound, null);
      const asClientText = JSON.stringify(asClient.json);
      assert.equal(asClientText.includes(apiSecret), false, 'proof response never contains plaintext');
      assert.equal(asClientText.includes(apiRoot), false, 'proof response leaks no absolute path');
      assert.equal(asClientText.includes('privateKey'), false);
      assert.equal(asClientText.includes('PRIVATE KEY'), false);
      assert.equal(verifyDealProof(asClient.json.proof).ok, true);

      const asHero = await raw('GET', `/deals/${id}/proof?wallet=${b.walletId}`);
      assert.equal(asHero.status, 403, 'hero cannot export the full proof');
      assert.ok(String(asHero.json.error).includes('only the client wallet'));
      const asOther = await raw('GET', `/deals/${id}/proof?wallet=${c.walletId}`);
      assert.equal(asOther.status, 403, 'third party cannot export the full proof');

      const open = await raw('POST', '/deals', {
        wallet: a.walletId, title: '未结算证明', contentBase64: Buffer.from('x').toString('base64'),
        filename: 'x.bin', faceValue: '1 文件', terms: 't', timeoutSec: 3600,
      });
      const openProof = await raw('GET', `/deals/${open.json.id}/proof?wallet=${a.walletId}`);
      assert.equal(openProof.status, 400);
      assert.match(openProof.json.error, /no settled/);
      const unknown = await raw('GET', `/deals/deal_nope/proof?wallet=${a.walletId}`);
      assert.equal(unknown.status, 404);

      // 既有 /receipt 行为不变（hero 仍可导出）
      const heroReceipt = await raw('GET', `/deals/${id}/receipt?wallet=${b.walletId}`);
      assert.equal(heroReceipt.status, 200);
      assert.equal(heroReceipt.json.ok, true);
      assert.equal(heroReceipt.json.receipt.schema, DEAL_RECEIPT_SCHEMA);
      assert.equal(heroReceipt.json.verification.ok, true);
    } finally {
      await new Promise((res) => server.close(res));
    }
  }

  // ===== 8. 跨机完整流程：accepted 走 cardAsset+ref:null 候选，rail bodySha 绑定成立 =====
  {
    const rootA = makeRoot('logideal-proof-cross-a-');
    const rootB = makeRoot('logideal-proof-cross-b-');
    const aliceX = createWallet(rootA, 'alice');
    const bobX = createWallet(rootB, 'bob');
    const storeA = new DealStore(aliceX.dir);
    const storeB = new DealStore(bobX.dir);
    const crossSecret = 'cross-machine-secret-plaintext';
    const moneyX = join(rootA, 'money.png');
    writeFileSync(moneyX, crossSecret);
    // 带合法 PNG 头/IHDR 的小缩略图，覆盖 preview.dataB64 在快照里的公开字段处理
    const thumb = Buffer.alloc(24);
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(thumb, 0);
    thumb.writeUInt32BE(13, 8); thumb.write('IHDR', 12, 'ascii');
    thumb.writeUInt32BE(40, 16); thumb.writeUInt32BE(30, 20);
    const thumbPath = join(rootA, 'thumb.png');
    writeFileSync(thumbPath, thumb);

    addPeerFromCard(aliceX, makePairCard(bobX));
    addPeerFromCard(bobX, makePairCard(aliceX));

    const dealX = await postQuest(storeA, {
      client: aliceX.walletId, title: '跨机证明单', filePath: moneyX,
      faceValue: '10 图片币', terms: '受托方本人提交送达证明', timeoutSec: 3600,
      signer: aliceX, previewPath: thumbPath, claim: { name: '送信记录', category: 'document' },
    });
    importDealCard(storeB, bobX, makeDealCard(aliceX, dealX));
    acceptQuest(storeB, dealX.id, bobX.walletId, { signer: bobX });
    importAcceptCard(storeA, aliceX, makeAcceptCard(bobX, storeB.get(dealX.id)));

    const evidence = 'fulfilled: delivered to the market';
    submitEvidence(storeB, dealX.id, bobX.walletId, evidence);
    importEvidenceCard(storeA, aliceX, makeEvidenceCard(bobX, storeB.get(dealX.id), evidence));

    await settleQuest(storeA, dealX.id, 'mock', { signers: {} });
    const verdictCard = makeVerdictCard(aliceX, storeA.get(dealX.id));
    assert.equal(importVerdictCard(storeB, bobX, verdictCard).needsConfirm, true);
    const confirmCard = makeConfirmCard(bobX, storeB.get(dealX.id));
    const confirmed = importConfirmCard(storeA, aliceX, confirmCard);
    assert.equal(confirmed.real, true, 'cross-machine record is real=true after confirm card');

    const finalA = storeA.get(dealX.id);
    const finalB = storeB.get(dealX.id);
    assert.equal(finalA.recordHash, finalB.recordHash, 'both machines agree on recordHash');

    const proofX = makeDealProof({
      deal: finalA, clientPublicKey: publicKeyB64(aliceX), heroPublicKey: publicKeyB64(bobX),
    });
    const postedAsset = proofX.contract.posted.snapshot.asset;
    const acceptedAsset = proofX.contract.accepted.snapshot.asset;
    assert.ok(typeof postedAsset.ref === 'string' && postedAsset.ref.length > 0, 'posted snapshot keeps client local ciphertext basename');
    assert.ok(typeof postedAsset.keyRef === 'string' && postedAsset.keyRef.length > 0, 'posted snapshot keeps client local key basename');
    assert.equal(String(postedAsset.ref).includes(rootA), false, 'posted snapshot ref is a basename, not an absolute path');
    assert.equal(acceptedAsset.ref, null, 'cross-machine accepted snapshot uses ref:null');
    assert.equal('keyRef' in acceptedAsset, false, 'cross-machine accepted snapshot has no local keyRef');
    assert.deepEqual(Object.keys(acceptedAsset), [
      'kind', 'name', 'sha256', 'size', 'mime', 'mimeFrom', 'preview', 'claim',
      'crypto', 'keyCommit', 'ciphertextSha256', 'ref',
    ], 'accepted snapshot mirrors cardAsset() order plus ref:null');
    assert.equal(acceptedAsset.preview.dataB64, thumb.toString('base64'), 'preview bytes travel with the signed cross-machine snapshot');
    assert.equal(postedAsset.preview.dataB64, thumb.toString('base64'), 'posted snapshot keeps original preview');
    assert.equal(proofX.rail.name, 'file');
    assert.ok(typeof proofX.rail.receipt.bodySha256 === 'string' && proofX.rail.receipt.bodySha256.length === 64, 'verdict card binds release receipt to record body');

    const rx = verifyDealProof(proofX);
    assert.equal(rx.ok, true, `valid cross-machine proof rejected: ${rx.errors.join('; ')}`);
    assert.equal(rx.receipt.ok, true);
    assert.equal(rx.receipt.recordHashMatches, true);
    assert.equal(rx.receipt.signatures.mode.client, 'body', 'client confirmation is bodyHash mode cross-machine');
    assert.equal(rx.receipt.signatures.mode.hero, 'body', 'hero confirmation is bodyHash mode cross-machine');
    assert.equal(rx.contract.ok, true);
    assert.equal(rx.contract.clientSig, true);
    assert.equal(rx.contract.heroSig, true);
    assert.deepEqual(rx.contract.bindings, { posted: true, accepted: true, consistent: true });
    assert.equal(rx.rail.ok, true);
    assert.equal(rx.rail.bodySha256, proofX.rail.receipt.bodySha256);
    assert.equal(rx.rail.bodyBound, true, 'rail receipt bodySha256 matches the record body');
    assert.equal(rx.rail.proofType, 'sha256');
    assert.equal(rx.rail.executable, false);
    assert.deepEqual(rx.errors, []);

    const proofXText = JSON.stringify(proofX);
    assert.equal(proofXText.includes('PRIVATE KEY'), false);
    assert.equal(proofXText.includes('privateKey'), false);
    assert.equal(proofXText.includes(crossSecret), false, 'proof contains no file plaintext');
    assert.equal(proofXText.includes(rootA), false, 'proof leaks no client absolute path');
    assert.equal(proofXText.includes(rootB), false, 'proof leaks no hero absolute path');
    assert.equal(verifyDealProof(proofXText).ok, true, 'serialized cross-machine proof verifies');

    // 篡改 bodySha256 → bodyBound=false 且 rail 失败
    {
      const t = clone(proofX);
      t.rail.receipt.bodySha256 = 'f'.repeat(64);
      const tr = verifyDealProof(t);
      assert.equal(tr.ok, false);
      assert.equal(tr.rail.ok, false);
      assert.equal(tr.rail.bodyBound, false);
      assert.ok(tr.rail.errors.some((e) => /not bound to this record body|bodySha256/i.test(e)));
    }
    // 篡改接受快照 → heroSig 失败
    {
      const t = clone(proofX);
      t.contract.accepted.snapshot.terms = 'tampered cross terms';
      const tr = verifyDealProof(t);
      assert.equal(tr.ok, false);
      assert.equal(tr.contract.heroSig, false);
    }
  }

  console.log('ok deal-proof passed (same-machine/cross-machine/tamper/test-deal/cli/api/privacy)');
  process.exit(0);
} finally {
  for (const r of roots) {
    try { rmSync(r, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}
