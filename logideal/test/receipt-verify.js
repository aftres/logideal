// 独立成交收据校验测试（离线）：核心验收 + 篡改/伪造/测试单 + 跨机 bodyHash 签名路径 + CLI + REST 导出。
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence, settleQuest,
  makeDealReceipt, verifyDealReceipt, DEAL_RECEIPT_SCHEMA,
  publicKeyB64, composeRecord, bodyHash, signCanonical,
  AML_SYSTEM_PROMPT_SHA256, AML_SYSTEM_PROMPT_VERSION, startApi,
} from '../src/index.js';

const hashReceipt = (receipt) => createHash('sha256')
  .update(JSON.stringify({ record: receipt.record, amlPromptSha256: receipt.amlPromptSha256 }))
  .digest('hex');

const root = mkdtempSync(join(tmpdir(), 'logideal-receipt-verify-'));
const apiRoot = mkdtempSync(join(tmpdir(), 'logideal-receipt-api-'));
try {
  const alice = createWallet(root, 'alice');
  const bob = createWallet(root, 'bob');
  const charlie = createWallet(root, 'charlie');
  const store = new DealStore(alice.dir);
  const money = join(root, 'money.png');
  writeFileSync(money, Buffer.from('receipt-verify-bytes'));

  // ===== 1. 同机双签流程：收据有效 =====
  const deal = await postQuest(store, {
    client: alice.walletId, title: '收据测试', filePath: money,
    faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
  });
  acceptQuest(store, deal.id, bob.walletId, { signer: bob });
  submitEvidence(store, deal.id, bob.walletId, 'fulfilled: delivered');
  await settleQuest(store, deal.id, 'mock', { signers: { client: alice, hero: bob } });
  const settled = store.get(deal.id);
  assert.equal(settled.record.real, true, 'precondition: both confirmations present, real=true');

  const receipt = makeDealReceipt({
    deal: settled,
    clientPublicKey: publicKeyB64(alice),
    heroPublicKey: publicKeyB64(bob),
  });
  assert.equal(receipt.schema, DEAL_RECEIPT_SCHEMA);
  assert.equal(receipt.recordHash, settled.recordHash);
  assert.equal(receipt.amlPromptSha256, AML_SYSTEM_PROMPT_SHA256);
  assert.equal(receipt.amlPromptVersion, AML_SYSTEM_PROMPT_VERSION);
  assert.equal(JSON.stringify(receipt).includes('PRIVATE KEY'), false, 'receipt never contains private keys');
  assert.equal(JSON.stringify(receipt).includes('privateKey'), false);

  let r = verifyDealReceipt(receipt);
  assert.equal(r.ok, true, `valid receipt rejected: ${r.errors.join('; ')}`);
  assert.equal(r.recordHashMatches, true);
  assert.equal(r.partiesBound, true);
  assert.equal(r.signatures.client, true);
  assert.equal(r.signatures.hero, true);
  assert.equal(r.signatures.mode.client, 'record', 'same-machine confirmation uses record snapshot');
  assert.equal(r.signatures.mode.hero, 'record');
  assert.equal(r.real, true);
  assert.equal(r.claimedReal, true);
  assert.deepEqual(r.errors, []);
  assert.equal(r.summary.dealId, deal.id);
  assert.equal(r.summary.outcome, 'release');
  assert.equal(r.summary.payAmount, settled.record.payAmount);
  assert.equal(r.summary.parties.client, alice.walletId);
  assert.equal(r.summary.parties.hero, bob.walletId);
  assert.equal(verifyDealReceipt(JSON.stringify(receipt)).ok, true, 'string input accepted');

  // ===== 2. 篡改：改名但不改哈希 → 哈希不符；改了记录还重算哈希 → 签名不符 =====
  const renamed = JSON.parse(JSON.stringify(receipt));
  renamed.record.title = '被改过的标题';
  r = verifyDealReceipt(renamed);
  assert.equal(r.ok, false);
  assert.equal(r.recordHashMatches, false, 'recordHash must fail after editing the record');
  assert.equal(r.signatures.client, false);
  assert.ok(r.errors.some((e) => /recordHash mismatch/.test(e)));

  const forgedHash = JSON.parse(JSON.stringify(renamed));
  forgedHash.recordHash = hashReceipt(forgedHash);
  r = verifyDealReceipt(forgedHash);
  assert.equal(r.ok, false, 'a recomputed hash does not make the record valid');
  assert.equal(r.recordHashMatches, true, 'hash is internally consistent again');
  assert.equal(r.signatures.client, false, 'confirm signatures still fail after tamper');
  assert.equal(r.signatures.hero, false);
  assert.ok(r.errors.some((e) => /client settlement confirmation signature/.test(e)));

  // ===== 3. 换掉对方公钥 → 指纹绑定失败 =====
  const swapped = JSON.parse(JSON.stringify(receipt));
  swapped.parties.hero.publicKey = publicKeyB64(charlie);
  r = verifyDealReceipt(swapped);
  assert.equal(r.ok, false);
  assert.equal(r.partiesBound, false);
  assert.ok(r.errors.some((e) => /fingerprint/.test(e)));

  // ===== 4. 伪造 real=true（删掉受托方确认签名 + 重算哈希）→ 不通过 =====
  const forgedReal = JSON.parse(JSON.stringify(receipt));
  delete forgedReal.record.settleConfirmedSig.hero;
  forgedReal.record.real = true;
  forgedReal.recordHash = hashReceipt(forgedReal);
  r = verifyDealReceipt(forgedReal);
  assert.equal(r.ok, false);
  assert.equal(r.recordHashMatches, true);
  assert.equal(r.signatures.hero, false);
  assert.equal(r.real, false);
  assert.equal(r.claimedReal, true);
  assert.ok(r.errors.some((e) => /signature is missing or invalid/.test(e)));
  assert.ok(r.errors.some((e) => /record\.real is true but signature verification says false/.test(e)));

  // ===== 5. 改 AML 提示词哈希 / 未知版本 / 结构错误 =====
  const badAml = JSON.parse(JSON.stringify(receipt));
  badAml.amlPromptSha256 = '0'.repeat(64);
  r = verifyDealReceipt(badAml);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /unsupported amlPromptSha256/.test(e)));

  const badSchema = JSON.parse(JSON.stringify(receipt));
  badSchema.schema = 'logideal-deal-receipt@99';
  r = verifyDealReceipt(badSchema);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /unsupported receipt schema/.test(e)));

  assert.equal(verifyDealReceipt('not json').ok, false);
  assert.equal(verifyDealReceipt(null).ok, false);
  assert.equal(verifyDealReceipt({}).ok, false);

  // ===== 6. 测试单：签名齐全但 test=true → 不算真实成交 =====
  const tDeal = await postQuest(store, {
    client: alice.walletId, title: '测试单', filePath: money,
    faceValue: '1 图片币', terms: '测试', timeoutSec: 3600, signer: alice, test: true,
  });
  acceptQuest(store, tDeal.id, bob.walletId, { signer: bob });
  submitEvidence(store, tDeal.id, bob.walletId, 'fulfilled: test');
  await settleQuest(store, tDeal.id, 'mock', { signers: { client: alice, hero: bob } });
  const tSettled = store.get(tDeal.id);
  assert.equal(tSettled.record.test, true);
  assert.equal(tSettled.record.real, false);
  const tReceipt = makeDealReceipt({
    deal: tSettled, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
  });
  r = verifyDealReceipt(tReceipt);
  assert.equal(r.ok, false, 'test deal must never verify as a real settlement');
  assert.equal(r.real, false);
  assert.equal(r.recordHashMatches, true);
  assert.equal(r.signatures.client, true);
  assert.ok(r.errors.some((e) => /test deal/.test(e)));

  // ===== 7. 跨机路径：确认签名是 { dealId, bodySha256 } 的 canonical 签名（composeRecord），不是完整记录快照 =====
  {
    const cDeal = await postQuest(store, {
      client: alice.walletId, title: '跨机签名测试', filePath: money,
      faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
    });
    acceptQuest(store, cDeal.id, bob.walletId, { signer: bob });
    submitEvidence(store, cDeal.id, bob.walletId, 'fulfilled: delivered');
    await settleQuest(store, cDeal.id, 'mock');
    const live = store.get(cDeal.id);
    const hash = bodyHash(live);
    const confPayload = { dealId: live.id, bodySha256: hash };
    composeRecord(live, {
      client: signCanonical(alice, confPayload),
      hero: signCanonical(bob, confPayload),
    });
    assert.equal(live.record.real, true);
    const cross = makeDealReceipt({
      deal: live, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(cross);
    assert.equal(r.ok, true, `cross-machine receipt rejected: ${r.errors.join('; ')}`);
    assert.equal(r.signatures.mode.client, 'body');
    assert.equal(r.signatures.mode.hero, 'body');
    assert.equal(r.real, true);
  }

  // ===== 8. CLI：有效退出 0 / 篡改退出 1 / stdin + --json =====
  {
    const cli = fileURLToPath(new URL('../bin/logideal-verify.js', import.meta.url));
    const goodPath = join(root, 'receipt.json');
    writeFileSync(goodPath, JSON.stringify(receipt));
    const g = spawnSync(process.execPath, [cli, goodPath], { encoding: 'utf8' });
    assert.equal(g.status, 0, `CLI should accept valid receipt: ${g.stdout}${g.stderr}`);
    assert.match(g.stdout, /VALID receipt/);
    assert.match(g.stdout, /recordHash: matches/);

    const gj = spawnSync(process.execPath, [cli, goodPath, '--json'], { encoding: 'utf8' });
    assert.equal(gj.status, 0);
    assert.equal(JSON.parse(gj.stdout).ok, true);

    const stdin = spawnSync(process.execPath, [cli, '-', '--json'], { encoding: 'utf8', input: JSON.stringify(receipt) });
    assert.equal(stdin.status, 0);
    assert.equal(JSON.parse(stdin.stdout).ok, true);

    const badPath = join(root, 'receipt-bad.json');
    writeFileSync(badPath, JSON.stringify(forgedHash));
    const b = spawnSync(process.execPath, [cli, badPath], { encoding: 'utf8' });
    assert.equal(b.status, 1, 'CLI must fail on tampered receipt');
    assert.match(b.stdout, /INVALID receipt/);
    const bj = spawnSync(process.execPath, [cli, badPath, '--json'], { encoding: 'utf8' });
    assert.equal(bj.status, 1);
    assert.equal(JSON.parse(bj.stdout).ok, false);
    const missing = spawnSync(process.execPath, [cli, join(root, 'nope.json')], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
  }

  // ===== 9. REST：GET /deals/:id/receipt（双方可取，第三方 403，无明文）=====
  {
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
      const secret = 'api-receipt-secret-bytes';
      const posted = await raw('POST', '/deals', {
        wallet: a.walletId, title: 'API 收据单',
        contentBase64: Buffer.from(secret).toString('base64'), filename: 'money.bin',
        faceValue: '1 文件', terms: '送达即完成', timeoutSec: 3600,
      });
      assert.equal(posted.status, 200, JSON.stringify(posted.json));
      const id = posted.json.id;
      assert.equal((await raw('POST', `/deals/${id}/accept`, { wallet: b.walletId })).status, 200);
      assert.equal((await raw('POST', `/deals/${id}/evidence`, { wallet: b.walletId, content: 'fulfilled: done' })).status, 200);
      const settledResp = await raw('POST', `/deals/${id}/settle`, { wallet: a.walletId, adjudicator: 'mock' });
      assert.equal(settledResp.status, 200, JSON.stringify(settledResp.json));
      assert.equal(settledResp.json.record.real, true);

      const asClient = await raw('GET', `/deals/${id}/receipt?wallet=${a.walletId}`);
      assert.equal(asClient.status, 200, JSON.stringify(asClient.json));
      assert.equal(asClient.json.ok, true);
      assert.equal(asClient.json.verification.ok, true, asClient.json.verification.errors.join('; '));
      assert.equal(asClient.json.receipt.recordHash, asClient.json.verification.recordHash);
      assert.equal(JSON.stringify(asClient.json.receipt).includes(secret), false, 'receipt never contains file plaintext');
      assert.equal(verifyDealReceipt(asClient.json.receipt).ok, true);

      const asHero = await raw('GET', `/deals/${id}/receipt?wallet=${b.walletId}`);
      assert.equal(asHero.status, 200, JSON.stringify(asHero.json));
      assert.equal(asHero.json.verification.ok, true, asHero.json.verification.errors.join('; '));
      assert.equal(asHero.json.receipt.recordHash, asClient.json.receipt.recordHash);

      const asOther = await raw('GET', `/deals/${id}/receipt?wallet=${c.walletId}`);
      assert.equal(asOther.status, 403, 'non-party cannot export the receipt');

      const unknown = await raw('GET', `/deals/deal_nope/receipt?wallet=${a.walletId}`);
      assert.equal(unknown.status, 404);

      // 未结算的单没有收据
      const openDeal = await raw('POST', '/deals', {
        wallet: a.walletId, title: '未结算', contentBase64: Buffer.from('x').toString('base64'),
        filename: 'x.bin', faceValue: '1 文件', terms: 't', timeoutSec: 3600,
      });
      const openReceipt = await raw('GET', `/deals/${openDeal.json.id}/receipt?wallet=${a.walletId}`);
      assert.equal(openReceipt.status, 400);
      assert.match(openReceipt.json.error, /no settled record/);
    } finally {
      await new Promise((res) => server.close(res));
    }
  }

  console.log('ok receipt-verify passed (valid/tamper/forged-key/forged-real/test-deal/cross-machine/cli/api)');
} finally {
  rmSync(root, { recursive: true, force: true });
  rmSync(apiRoot, { recursive: true, force: true });
}
