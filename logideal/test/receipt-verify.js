// 独立成交收据校验测试（离线）：核心验收 + 篡改/伪造/测试单 + 跨机 bodyHash 签名路径 + CLI + REST 导出。
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  DealStore, createWallet, postQuest, acceptQuest, submitEvidence, settleQuest, refundQuest,
  revokeAgentAuthority, makeDealReceipt, verifyDealReceipt, DEAL_RECEIPT_SCHEMA,
  publicKeyB64, composeRecord, bodyHash, signCanonical, canonicalize,
  AML_SYSTEM_PROMPT_SHA256, AML_SYSTEM_PROMPT_VERSION, startApi,
  sign,
} from '../src/index.js';
import { VERSION } from '../src/version.js';

const hashReceipt = (receipt) => createHash('sha256')
  .update(JSON.stringify({ record: receipt.record, amlPromptSha256: receipt.amlPromptSha256 }))
  .digest('hex');

// 撤销签名载荷与 deal.js 的 walletSign 固定 7 键一致；纯本地构造，不依赖核心导出。
const revPayload = (dealId, e) => ({
  id: dealId, at: e.at, by: e.by, agent: e.agent, principal: e.principal,
  reason: e.reason ?? '', authorityRecordRef: e.authorityRecordRef ?? '',
});
const signedRevocation = (dealId, principalWallet, agent, signer, opts = {}) => {
  const e = {
    at: opts.at ?? '2026-12-26T00:00:00.000Z',
    by: principalWallet.walletId,
    agent,
    principal: opts.principal,
    reason: opts.reason ?? '',
    ...(opts.authorityRecordRef ? { authorityRecordRef: opts.authorityRecordRef } : {}),
  };
  return { ...e, pub: publicKeyB64(signer), sig: sign(signer, revPayload(dealId, e)) };
};
const attachRevocation = (deal, entry, client, hero, opts = {}) => {
  const d = JSON.parse(JSON.stringify(deal));
  d.authorityRevocations = [...(d.authorityRevocations ?? []), entry];
  d.record.authorityRevocations = [...(d.record.authorityRevocations ?? []), entry];
  if (opts.autoConfirmed !== undefined) d.record.autoConfirmed = opts.autoConfirmed;
  const snap = JSON.parse(JSON.stringify(d.record));
  delete snap.settleConfirmedSig;
  delete snap.real;
  delete snap.realLabel;
  d.record.settleConfirmedSig = { client: sign(client, snap), hero: sign(hero, snap) };
  d.record.real = true;
  d.recordHash = hashReceipt({ record: d.record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 });
  return d;
};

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

  // ===== 10. 授权撤销可复算（0.2.9）=====
  // 10.0 无撤销时旧收据字节与字段完全不变
  {
    const oldBytes = JSON.stringify(receipt);
    assert.deepEqual(Object.keys(receipt), [
      'schema', 'core', 'issuedAt', 'dealId', 'recordHash', 'amlPromptSha256',
      'amlPromptVersion', 'record', 'parties',
    ], 'no revocations -> no extra receipt fields');
    const legacyShape = {
      schema: DEAL_RECEIPT_SCHEMA,
      core: VERSION,
      issuedAt: receipt.issuedAt,
      dealId: receipt.dealId,
      recordHash: receipt.recordHash,
      amlPromptSha256: AML_SYSTEM_PROMPT_SHA256,
      amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
      record: receipt.record,
      parties: receipt.parties,
    };
    assert.equal(oldBytes, JSON.stringify(legacyShape), 'no revocations -> legacy receipt bytes unchanged');
    assert.equal(receipt.recordHash, hashReceipt(receipt), 'no revocations -> recordHash unchanged');
    const vr = verifyDealReceipt(receipt);
    assert.equal(vr.authorityRevocations.count, 0);
    assert.equal(vr.summary.authorityRevocations.confirmationConflict, false);
    assert.equal(vr.summary.confirmation, null, 'old record without autoConfirmed still gives null');
  }

  // 10.1 合法（已签名）撤销：复算通过且摘要含 pub/sig/验签结果
  const rev = signedRevocation(deal.id, alice, bob.walletId, alice, {
    principal: 'client', reason: 'agent 授权已撤销', authorityRecordRef: 'authrec-001',
  });
  const revokedDeal = attachRevocation(settled, rev, alice, bob);
  const revReceipt = makeDealReceipt({
    deal: revokedDeal, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
  });
  assert.equal(revReceipt.authorityRevocations.length, 1);
  assert.equal(typeof revReceipt.authorityRevocationsDigest, 'string');
  r = verifyDealReceipt(revReceipt);
  assert.equal(r.ok, true, `valid revocation receipt rejected: ${r.errors.join('; ')}`);
  assert.equal(r.authorityRevocations.count, 1);
  assert.equal(r.authorityRevocations.validCount, 1);
  assert.equal(r.authorityRevocations.signedCount, 1);
  assert.equal(r.authorityRevocations.digestMatches, true);
  const e0 = r.authorityRevocations.entries[0];
  assert.equal(e0.at, rev.at);
  assert.equal(e0.by, alice.walletId);
  assert.equal(e0.agent, bob.walletId);
  assert.equal(e0.principal, 'client');
  assert.equal(e0.reason, 'agent 授权已撤销');
  assert.equal(e0.authorityRecordRef, 'authrec-001');
  assert.equal(e0.pub, rev.pub);
  assert.equal(e0.sig, rev.sig);
  assert.equal(e0.signed, true);
  assert.equal(e0.sigValid, true);
  assert.equal(e0.valid, true);
  assert.deepEqual(r.summary.authorityRevocations.principals, ['client']);
  assert.equal(r.summary.authorityRevocations.confirmationConflict, false);
  assert.equal(verifyDealReceipt(JSON.stringify(revReceipt)).ok, true);

  // 10.2 外部篡改撤销条目（只改收据顶层）→ digest 与 record 比对均失败
  {
    const t = JSON.parse(JSON.stringify(revReceipt));
    t.authorityRevocations[0].reason = '被篡改的理由';
    r = verifyDealReceipt(t);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.digestMatches, false);
    assert.ok(r.errors.some((e) => /authorityRevocationsDigest mismatch/.test(e)));
    assert.ok(r.errors.some((e) => /does not match record\.authorityRevocations/.test(e)));
  }
  // 10.3 篡改摘要字段本身 → 失败
  {
    const t = JSON.parse(JSON.stringify(revReceipt));
    t.authorityRevocationsDigest = '0'.repeat(64);
    r = verifyDealReceipt(t);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.digestMatches, false);
  }
  // 10.4 删除整条撤销 → 与 record 条目数不一致且 digest 失败
  {
    const t = JSON.parse(JSON.stringify(revReceipt));
    delete t.authorityRevocations;
    delete t.authorityRevocationsDigest;
    r = verifyDealReceipt(t);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /missing authority revocations present in the record/.test(e)));
  }
  // 10.5 内外同步篡改 at 并重算哈希与双签 → 签名验不过（fail-closed）
  {
    const t = JSON.parse(JSON.stringify(revokedDeal));
    t.authorityRevocations[0].at = '2026-12-26T01:00:00.000Z';
    t.record.authorityRevocations[0].at = '2026-12-26T01:00:00.000Z';
    const snap = JSON.parse(JSON.stringify(t.record));
    delete snap.settleConfirmedSig;
    delete snap.real;
    delete snap.realLabel;
    t.record.settleConfirmedSig = { client: sign(alice, snap), hero: sign(bob, snap) };
    t.recordHash = hashReceipt({ record: t.record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 });
    const forged = makeDealReceipt({
      deal: t, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(forged);
    assert.equal(r.ok, false);
    assert.equal(r.recordHashMatches, true, 'recordHash and confirmations were recomputed');
    assert.equal(r.authorityRevocations.entries[0].sigValid, false);
    assert.equal(r.authorityRevocations.entries[0].valid, false);
    assert.ok(r.errors.some((e) => /authority revocation signature is invalid/.test(e)));
  }
  // 10.6 伪造 sig（第三方签名 / 换 pub）被识别
  {
    const bad = { ...rev, sig: sign(charlie, revPayload(deal.id, rev)) };
    const forged = makeDealReceipt({
      deal: attachRevocation(settled, bad, alice, bob),
      clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(forged);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.entries[0].sigValid, false);
    assert.ok(r.errors.some((e) => /authority revocation signature is invalid/.test(e)));
  }
  {
    const bad = { ...rev, pub: publicKeyB64(charlie), sig: sign(charlie, revPayload(deal.id, rev)) };
    const forged = makeDealReceipt({
      deal: attachRevocation(settled, bad, alice, bob),
      clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(forged);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.entries[0].sigValid, false);
    assert.ok(r.errors.some((e) => /authority revocation signature is invalid/.test(e)));
  }
  // 10.7 无签名撤销：不伪称已验证，但仍算有效撤销；篡改其字段被 digest/record 比对拦住
  {
    const unsigned = {
      at: '2026-12-26T00:00:00.000Z', by: alice.walletId, agent: bob.walletId,
      principal: 'client', reason: 'unsigned revocation',
    };
    const uReceipt = makeDealReceipt({
      deal: attachRevocation(settled, unsigned, alice, bob),
      clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(uReceipt);
    assert.equal(r.ok, true, `unsigned revocation receipt rejected: ${r.errors.join('; ')}`);
    assert.equal(r.authorityRevocations.entries[0].signed, false);
    assert.equal(r.authorityRevocations.entries[0].sigValid, null, 'unsigned must not claim verified');
    assert.equal(r.authorityRevocations.entries[0].valid, true);
    assert.equal(r.authorityRevocations.signedCount, 0);
    const t = JSON.parse(JSON.stringify(uReceipt));
    t.authorityRevocations[0].principal = 'hero';
    r = verifyDealReceipt(t);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.digestMatches, false);
  }
  // 10.8 reviewed 确认 + 有效撤销：语义一致，不报矛盾
  {
    const reviewedDeal = attachRevocation(settled, rev, alice, bob, { autoConfirmed: false });
    const reviewedReceipt = makeDealReceipt({
      deal: reviewedDeal, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    const vr = verifyDealReceipt(reviewedReceipt);
    assert.equal(vr.summary.confirmation, 'reviewed');
    assert.equal(vr.summary.authorityRevocations.confirmationConflict, false);
    assert.equal(vr.ok, true, `reviewed receipt with revocation rejected: ${vr.errors.join('; ')}`);
  }
  // 10.9 auto 确认与有效撤销并存 → 外部可见矛盾且校验失败
  {
    const autoDeal = attachRevocation(settled, rev, alice, bob, { autoConfirmed: true });
    const autoReceipt = makeDealReceipt({
      deal: autoDeal, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(autoReceipt);
    assert.equal(r.summary.confirmation, 'auto');
    assert.equal(r.summary.authorityRevocations.confirmationConflict, true);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /auto confirmation conflicts with active authority revocation/.test(e)));
  }
  // 10.10 畸形撤销输入永不抛错
  {
    const weird = { ...revReceipt, authorityRevocations: [123n] };
    assert.doesNotThrow(() => {
      const wr = verifyDealReceipt(weird);
      assert.equal(wr.ok, false);
      assert.ok(wr.errors.length > 0);
    });
  }

  // ===== 11. 撤销/退款收据（failed + 有效撤销 + 已裁决/已退款）与校验加固（v2.1）=====
  // 11.0 主场景：by=client, principal='hero', agent=bob.walletId（owner 撤销受托方 agent）
  //      hero 侧有效撤销使 manual release 强制降 refund → failed 无 record；导出撤销/退款收据。
  {
    const srcDeal = await postQuest(store, {
      client: alice.walletId, title: '撤销退款收据', filePath: money,
      faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
    });
    acceptQuest(store, srcDeal.id, bob.walletId, { signer: bob });
    revokeAgentAuthority(store, srcDeal.id, alice.walletId, {
      agent: bob.walletId, principal: 'hero', reason: 'owner revoked hero agent', signer: alice,
    });
    const failed = await settleQuest(store, srcDeal.id, 'manual', {
      outcome: 'release', party: alice.walletId, reason: 'delivered',
    });
    assert.equal(failed.state, 'failed');
    assert.ok(failed.record, 'failed transaction keeps a final record');
    assert.equal(failed.record.outcome, 'refund', 'failed record keeps wire outcome refund (transaction failure)');
    assert.ok(failed.recordHash, 'failed recordHash locked');
    assert.equal(failed.verdict.outcome, 'refund', 'hero revocation forces refund');
    assert.equal(failed.refund.rail, 'file');

    const refundReceipt = makeDealReceipt({
      deal: failed, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    assert.equal(refundReceipt.outcome, 'refund');
    assert.equal(refundReceipt.record.outcome, 'refund');
    assert.equal(refundReceipt.record.payAmount, '0');
    assert.equal(refundReceipt.record.date, failed.verdict.at);
    assert.equal(refundReceipt.record.clientSig, failed.clientSig);
    assert.equal(refundReceipt.record.heroSig, failed.heroSig);
    assert.equal(refundReceipt.recordHash, failed.recordHash, 'refund receipt reuses locked failed recordHash');
    assert.deepEqual(refundReceipt.record.settleConfirmedSig, {}, 'no signers supplied -> empty settlement confirmation fields');
    assert.equal(refundReceipt.record.real, false);
    assert.equal(refundReceipt.record.realLabel, '待对方核实');
    assert.equal(refundReceipt.refund.outcome, 'refund');
    assert.equal(refundReceipt.refund.at, failed.verdict.at);
    assert.equal(refundReceipt.refund.receipt.refundedTo, alice.walletId);
    assert.equal(refundReceipt.authorityRevocations.length, 1);
    assert.equal(refundReceipt.authorityRevocations[0].principal, 'hero');
    assert.equal(refundReceipt.authorityRevocations[0].by, alice.walletId);
    assert.equal(refundReceipt.authorityRevocations[0].agent, bob.walletId);
    assert.equal(refundReceipt.authorityRevocationsDigest,
      createHash('sha256').update(canonicalize(refundReceipt.authorityRevocations)).digest('hex'));
    assert.equal(refundReceipt.recordHash, hashReceipt(refundReceipt));
    assert.equal(JSON.stringify(refundReceipt).includes('PRIVATE KEY'), false);
    assert.equal(JSON.stringify(refundReceipt).includes('PRIVATE KEY'), false);

    r = verifyDealReceipt(refundReceipt);
    assert.equal(r.ok, true, `valid refund receipt rejected: ${r.errors.join('; ')}`);
    assert.equal(r.recordHashMatches, true);
    assert.equal(r.partiesBound, true);
    assert.equal(r.summary.outcome, 'refund');
    assert.equal(r.summary.refund.outcome, 'refund');
    assert.equal(r.summary.refund.rail, 'file');
    assert.equal(r.authorityRevocations.count, 1);
    assert.equal(r.authorityRevocations.validCount, 1);
    assert.equal(r.authorityRevocations.signedCount, 1);
    assert.equal(r.authorityRevocations.digestMatches, true);
    assert.equal(r.authorityRevocations.entries[0].principal, 'hero');
    assert.equal(r.authorityRevocations.entries[0].sigValid, true);
    assert.equal(r.summary.authorityRevocations.releaseRevocationConflict, false);
    assert.equal(verifyDealReceipt(JSON.stringify(refundReceipt)).ok, true);

    // 11.1 篡改退款结论/记录/撤销条目/退款回执均拒收
    const tamperedReason = JSON.parse(JSON.stringify(refundReceipt));
    tamperedReason.record.reason = 'tampered refund reason';
    tamperedReason.recordHash = hashReceipt(tamperedReason);
    r = verifyDealReceipt(tamperedReason);
    assert.equal(r.ok, false, 'record reason tamper must fail even with recomputed recordHash');
    assert.ok(r.errors.some((e) => /refund\.reason does not match record\.reason/.test(e)));

    const tamperedRail = JSON.parse(JSON.stringify(refundReceipt));
    tamperedRail.refund.receipt.refundedTo = charlie.walletId;
    r = verifyDealReceipt(tamperedRail);
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /refundedTo does not match client wallet/.test(e)));

    const tamperedRev = JSON.parse(JSON.stringify(refundReceipt));
    tamperedRev.authorityRevocations[0].reason = 'tampered';
    r = verifyDealReceipt(tamperedRev);
    assert.equal(r.ok, false);
    assert.equal(r.authorityRevocations.digestMatches, false);
    assert.ok(r.errors.some((e) => /does not match record\.authorityRevocations/.test(e)));

    // 11.2 refundQuest 路径（timeout + refund 记录）同样可导出并离线复算
    const qDeal = await postQuest(store, {
      client: alice.walletId, title: '取消退款收据', filePath: money,
      faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
    });
    acceptQuest(store, qDeal.id, bob.walletId, { signer: bob });
    revokeAgentAuthority(store, qDeal.id, alice.walletId, {
      agent: 'external-agent-42', principal: 'hero', reason: 'revoked external agent', signer: alice,
    });
    // 规格2：撤销不提供即时退款；走原超时兜底路径（将 createdAt 回拨到超时之前）。
    await assert.rejects(
      () => refundQuest(store, qDeal.id, { caller: alice.walletId }),
      /not timed out/,
      'revocation does not create an immediate refund shortcut',
    );
    store.get(qDeal.id).createdAt = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
    await refundQuest(store, qDeal.id, { caller: alice.walletId });
    const qFailed = store.get(qDeal.id);
    assert.equal(qFailed.state, 'failed');
    assert.ok(qFailed.record && qFailed.record.outcome === 'refund', 'refundQuest produces failed final record');
    const qReceipt = makeDealReceipt({
      deal: qFailed, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    r = verifyDealReceipt(qReceipt);
    assert.equal(r.ok, true, `refundQuest receipt rejected: ${r.errors.join('; ')}`);
    assert.equal(r.summary.outcome, 'refund');
    assert.equal(r.authorityRevocations.signedCount, 1);

    // 11.3 无撤销、无 release 的 failed 单：新失败单有双签 record 亦可导出校验；旧无 record 失败单仍按旧形状重建兼容
    const plainFailed = await postQuest(store, {
      client: alice.walletId, title: '无撤销失败单', filePath: money,
      faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600, signer: alice,
    });
    acceptQuest(store, plainFailed.id, bob.walletId, { signer: bob });
    await settleQuest(store, plainFailed.id, 'manual', {
      outcome: 'refund', party: alice.walletId, reason: 'plain refund',
    });
    const plainFailedDeal = store.get(plainFailed.id);
    assert.equal(plainFailedDeal.state, 'failed');
    assert.ok(plainFailedDeal.record && plainFailedDeal.record.outcome === 'refund', 'plain failed deal has final record');
    const plainReceipt = makeDealReceipt({
      deal: plainFailedDeal, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    assert.equal(plainReceipt.outcome, 'refund');
    r = verifyDealReceipt(plainReceipt);
    assert.equal(r.ok, true, `plain failed receipt rejected: ${r.errors.join('; ')}`);
    // 旧版本失败单没有 record：仍可导出并校验（向后兼容旧收据形状）
    const legacyFailed = JSON.parse(JSON.stringify(plainFailedDeal));
    delete legacyFailed.record;
    delete legacyFailed.recordHash;
    const legacyReceipt = makeDealReceipt({
      deal: legacyFailed, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
    });
    assert.equal(legacyReceipt.outcome, 'refund');
    assert.equal(legacyReceipt.record.outcome, 'refund');
    r = verifyDealReceipt(legacyReceipt);
    assert.equal(r.ok, true, `legacy recordless failed receipt rejected: ${r.errors.join('; ')}`);

    // 11.4 未知键 + 重算 digest 拒收（封闭键集合）
    {
      const t = JSON.parse(JSON.stringify(revReceipt));
      t.authorityRevocations[0].evil = 'injected';
      t.authorityRevocationsDigest = createHash('sha256').update(canonicalize(t.authorityRevocations)).digest('hex');
      r = verifyDealReceipt(t);
      assert.equal(r.ok, false);
      assert.ok(r.errors.some((e) => /unknown revocation field "evil"/.test(e)));
      assert.equal(r.authorityRevocations.digestMatches, false, 'digest must use cleaned canonical revocations');
    }

    // 11.5 外层补 pub/sig 伪签名拒收（签名状态只从 record 取）
    {
      const unsigned = {
        at: '2026-12-26T00:00:00.000Z', by: alice.walletId, agent: bob.walletId,
        principal: 'client', reason: 'unsigned revocation',
      };
      const uReceipt = makeDealReceipt({
        deal: attachRevocation(settled, unsigned, alice, bob),
        clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
      });
      const t = JSON.parse(JSON.stringify(uReceipt));
      t.authorityRevocations[0].pub = rev.pub;
      t.authorityRevocations[0].sig = rev.sig;
      t.authorityRevocationsDigest = createHash('sha256').update(canonicalize(t.authorityRevocations)).digest('hex');
      r = verifyDealReceipt(t);
      assert.equal(r.ok, false);
      assert.equal(r.authorityRevocations.signedCount, 0, 'outer pub/sig must not change signedCount');
      assert.equal(r.authorityRevocations.entries[0].signed, false);
      assert.equal(r.authorityRevocations.entries[0].sigValid, null);
      assert.ok(r.errors.some((e) => /pub does not match record\.authorityRevocations/.test(e)));
      assert.ok(r.errors.some((e) => /sig does not match record\.authorityRevocations/.test(e)));
    }

    // 11.6 无撤销带伪造 digest 拒收
    {
      const t = JSON.parse(JSON.stringify(receipt));
      t.authorityRevocationsDigest = 'f'.repeat(64);
      r = verifyDealReceipt(t);
      assert.equal(r.ok, false);
      assert.ok(r.errors.some((e) => /must not carry authorityRevocations or authorityRevocationsDigest/.test(e)));
      const t2 = JSON.parse(JSON.stringify(receipt));
      t2.authorityRevocations = [];
      t2.authorityRevocationsDigest = createHash('sha256').update(canonicalize([])).digest('hex');
      r = verifyDealReceipt(t2);
      assert.equal(r.ok, false);
      assert.ok(r.errors.some((e) => /must not carry authorityRevocations or authorityRevocationsDigest/.test(e)));
    }

    // 11.7 release + hero 侧有效撤销矛盾拒收（双签与撤销签名均有效，仍必须 ok=false）
    {
      const heroRev = signedRevocation(deal.id, alice, 'hero-agent-x', alice, {
        principal: 'hero', reason: 'hero agent revoked',
      });
      const conflictDeal = attachRevocation(settled, heroRev, alice, bob);
      const conflictReceipt = makeDealReceipt({
        deal: conflictDeal, clientPublicKey: publicKeyB64(alice), heroPublicKey: publicKeyB64(bob),
      });
      r = verifyDealReceipt(conflictReceipt);
      assert.equal(r.ok, false);
      assert.equal(r.signatures.client, true);
      assert.equal(r.signatures.hero, true);
      assert.equal(r.authorityRevocations.entries[0].sigValid, true);
      assert.equal(r.summary.authorityRevocations.releaseRevocationConflict, true);
      assert.ok(r.errors.some((e) => /release outcome conflicts with active hero-side authority revocation/.test(e)));
    }

    // 11.8 旧 release 收据字节/哈希形状不变（含带撤销的 release 收据）
    assert.equal(receipt.authorityRevocationsDigest, undefined);
    assert.equal(revReceipt.authorityRevocationsDigest,
      createHash('sha256').update(canonicalize(revReceipt.authorityRevocations)).digest('hex'));
  }

  console.log('ok receipt-verify passed (valid/tamper/forged-key/forged-real/test-deal/cross-machine/cli/api/revocations/refund-receipt/hardening)');
} finally {
  rmSync(root, { recursive: true, force: true });
  rmSync(apiRoot, { recursive: true, force: true });
}
