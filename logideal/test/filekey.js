// LogiDeal v0.2.2 — 跨机文件交付：一单一钥 + 卡片内层加密 + 密钥胶囊（T16.0 / 0.2.2）
// 两台「机器」= 两个互不相干的临时目录 + 两套钱包，只通过卡片文本传递。
// 覆盖：卡片加密往返 / 错钱包解不开 / 一单一钥 / 先给密文后给钥匙 / 胶囊 AAD 绑定 / 胶囊篡改拒绝 / 跨机取钱。
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, diffieHellman } from 'node:crypto';
import {
  DealStore, postQuest, acceptQuest, relinquishQuest, settleQuest, createWallet, escrow,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard,
  makeDealCard, importDealCard, makeAcceptCard, importAcceptCard,
  makeFileCard, importFileCard, makeVerdictCard, importVerdictCard,
  makeConfirmCard, importConfirmCard,
  signCanonical,
} from '../src/peer.js';
import {
  encryptCardPayload, decryptCardPayload, createCapsule, openCapsule,
  generateX25519Pair, generateFileKey, keyCommit, fileKeyAad, capsuleCommit,
  ed25519PublicToX25519, ed25519PrivateToX25519, sameCommit,
} from '../src/filekey.js';
import { createDealFileKey, readDealFileKey, hasDealFileKey } from '../src/deal-filekey.js';

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const rootA = mkdtempSync(join(tmpdir(), 'logideal-filekey-a-'));
const rootB = mkdtempSync(join(tmpdir(), 'logideal-filekey-b-'));
let passed = 0;
const check = async (name, fn) => { await fn(); passed += 1; console.log(`ok ${passed} - ${name}`); };

try {
  const alice = createWallet(rootA, 'alice'); // 机器 A：委托方
  const bob = createWallet(rootB, 'bob');     // 机器 B：受托方
  const storeA = new DealStore(alice.dir);
  const storeB = new DealStore(bob.dir);
  const moneyBytes = Buffer.from('filekey-test-money-bytes-0.2.2');
  const moneyPath = join(rootA, 'money.bin');
  writeFileSync(moneyPath, moneyBytes);

  addPeerFromCard(alice, makePairCard(bob));
  addPeerFromCard(bob, makePairCard(alice));

  await check('Ed25519 keys convert to X25519 and both sides derive the same secret', () => {
    const a = ed25519PrivateToX25519(alice.privateKey, alice.publicKey);
    const b = ed25519PrivateToX25519(bob.privateKey, bob.publicKey);
    const aPub = ed25519PublicToX25519(alice.publicKey);
    const bPub = ed25519PublicToX25519(bob.publicKey);
    assert.ok(sameCommit(sha256(diffieHellman({ privateKey: a, publicKey: bPub })), sha256(diffieHellman({ privateKey: b, publicKey: aPub }))));
  });

  await check('an encrypted card opens only for its recipient', () => {
    const payload = { hello: '跨机', n: 1 };
    const enc = encryptCardPayload(bob.publicKey, payload, { type: 'evidence-card', from: alice.walletId, at: 't' });
    assert.equal(enc.alg, 'x25519-hkdf-sha256-aes-256-gcm');
    assert.deepEqual(decryptCardPayload(bob, enc, { type: 'evidence-card', from: alice.walletId, at: 't' }), payload);
    assert.throws(() => decryptCardPayload(alice, enc, { type: 'evidence-card', from: alice.walletId, at: 't' }), 'the sender cannot open a card addressed to the recipient');
    assert.throws(() => decryptCardPayload(bob, enc, { type: 'deliver-card', from: alice.walletId, at: 't' }), 'changing the card metadata breaks the AAD');
  });

  let dealId;
  await check('posting commits to the file key and the ciphertext without revealing either', async () => {
    const deal = await postQuest(storeA, {
      client: alice.walletId, title: '跨机送钱', filePath: moneyPath,
      faceValue: '1 图片币', terms: '送达即完成', signer: alice,
    });
    dealId = deal.id;
    assert.equal(deal.asset.sha256, sha256(moneyBytes));
    assert.match(deal.asset.keyCommit, /^[0-9a-f]{64}$/);
    assert.match(deal.asset.ciphertextSha256, /^[0-9a-f]{64}$/);
    assert.ok(deal.asset.ref, 'the ciphertext name is local');
    assert.ok(deal.asset.keyRef, 'the wrapped key is local');
    assert.ok(!JSON.stringify(deal.asset).includes(moneyBytes.toString('base64')), 'no plaintext in the asset');
    // K 的承诺 = sha256(K)，但不等于 K 本身
    const k = escrow.exportKey(alice.dir, deal.asset);
    assert.equal(keyCommit(k), deal.asset.keyCommit);
    assert.equal(deal.asset.keyCommit, sha256(k));
    storeA.persist();
  });

  await check('the public deal card is plaintext and carries the commitments, never the key', () => {
    const card = makeDealCard(alice, storeA.get(dealId));
    assert.equal(card.payload.asset.keyCommit, storeA.get(dealId).asset.keyCommit);
    assert.equal(card.payload.asset.ciphertextSha256, storeA.get(dealId).asset.ciphertextSha256);
    assert.equal(card.payload.asset.ref, undefined);
    assert.equal(card.payload.asset.keyRef, undefined);
    assert.equal(card.payload.asset.crypto, 'aes-256-gcm');
    assert.ok(!JSON.stringify(card).includes(storeA.get(dealId).asset.keyCommit === undefined ? '' : 'PRIVATE'));
    importDealCard(storeB, bob, card);
    assert.equal(storeB.get(dealId).state, 'posted');
    assert.equal(storeB.get(dealId).asset.ref, null, 'the hero has no ciphertext yet');
  });

  await check('accepting generates a per-deal X25519 key; only the public half travels', () => {
    const pub = createDealFileKey(bob, dealId);
    assert.ok(hasDealFileKey(bob, dealId));
    acceptQuest(storeB, dealId, bob.walletId, { signer: bob, fileKeyPub: pub });
    const local = readDealFileKey(bob, dealId);
    assert.equal(local.publicB64, pub, 'the stored private key matches the published public key');
    assert.ok(!JSON.stringify(storeB.get(dealId)).includes('privateKey'), 'the deal never carries the private key');
    const card = makeAcceptCard(bob, storeB.get(dealId), { encrypt: true });
    assert.ok(card.payload.enc, 'the accept card is encrypted for the client');
    importAcceptCard(storeA, alice, card);
    assert.equal(storeA.get(dealId).hero, bob.walletId);
    assert.equal(storeA.get(dealId).heroFileKeyPub, pub, 'the client learned the one-time public key');
  });

  await check('the client sends ciphertext first; the hero still cannot open it', () => {
    const card = makeFileCard(alice, storeA.get(dealId), { encrypt: true });
    assert.ok(card.payload.enc, 'the file card is encrypted to the hero');
    const r = importFileCard(storeB, bob, card);
    assert.equal(r.skipped, false);
    const d = storeB.get(dealId);
    assert.ok(d.asset.peerRef, 'the hero stored the ciphertext locally');
    assert.equal(d.asset.ciphertextSha256, storeA.get(dealId).asset.ciphertextSha256);
    assert.throws(() => escrow.decryptToBuffer(bob.dir, d.asset), 'ciphertext alone must not decrypt');
  });

  await check('settling wraps K in a capsule bound to deal + recordHash + payee', async () => {
    await settleQuest(storeA, dealId, 'manual', { party: alice.walletId, outcome: 'release', reason: '交付验收通过', signers: {} });
    const card = makeVerdictCard(alice, storeA.get(dealId), { encrypt: true });
    assert.ok(card.payload.enc, 'the verdict card is encrypted to the hero');
    // 解密出 payload 仅供检查结构：真正导入会再验签/解密
    const payload = decryptCardPayload(bob, card.payload.enc, { type: 'verdict-card', from: alice.walletId, at: card.at });
    assert.ok(payload.fileKey, 'the verdict carries the file-key capsule');
    assert.equal(payload.fileKey.payee, bob.walletId);
    assert.equal(payload.fileKey.keyCommit, storeA.get(dealId).asset.keyCommit);
    assert.equal(payload.fileKey.recordHash, storeA.get(dealId).recordHash);
    assert.equal(capsuleCommit(payload.fileKey.capsule), payload.fileKey.capsuleCommit);
    const r = importVerdictCard(storeB, bob, card);
    assert.equal(r.needsConfirm, true);
    const d = storeB.get(dealId);
    assert.ok(d.asset.keyRef, 'the hero now holds K, wrapped by its own wallet.key');
    const plain = escrow.decryptToBuffer(bob.dir, d.asset);
    assert.equal(sha256(plain), d.asset.sha256, 'the hero decrypted the original bytes');
    assert.deepEqual(plain, moneyBytes);
  });

  await check('the hero can now decrypt the money from its own machine; success never auto-burns', () => {
    // 下载逻辑在 API/MCP；成功交易不自动焚毁密文/K：重复解密仍逐字节一致。
    const d = storeB.get(dealId);
    assert.deepEqual(escrow.decryptToBuffer(bob.dir, d.asset), moneyBytes);
    assert.deepEqual(escrow.decryptToBuffer(bob.dir, d.asset), moneyBytes, 'repeat decrypt works: success never auto-burns');
    // 显式调用 burn 原语仍可销毁密文+K（仅失败收尾/显式清理使用）。
    const burned = escrow.burn(bob.dir, d.asset);
    assert.equal(burned.burned, true);
    assert.equal(existsSync(join(bob.dir, 'escrow', d.asset.peerRef)), false, 'explicit burn removes ciphertext');
  });

  await check('a capsule moved to another deal or payee fails to open', () => {
    const K = generateFileKey();
    const pair = generateX25519Pair();
    const aad = fileKeyAad('deal-x', 'r'.repeat(64), bob.walletId);
    const capsule = createCapsule(pair.publicKey, K, aad);
    assert.deepEqual(openCapsule(pair.privateKey, capsule, aad), K);
    assert.throws(() => openCapsule(pair.privateKey, capsule, fileKeyAad('deal-y', 'r'.repeat(64), bob.walletId)), 'a capsule cannot be moved to another deal');
    assert.throws(() => openCapsule(pair.privateKey, capsule, fileKeyAad('deal-x', 'r'.repeat(64), alice.walletId)), 'a capsule cannot be re-addressed');
    const other = generateX25519Pair();
    assert.throws(() => openCapsule(other.privateKey, capsule, aad), 'only the intended private key opens the capsule');
  });

  await check('a tampered capsule or commitment is refused at import', async () => {
    // 重新做一单，篡改裁决卡里的胶囊，确认整卡拒收。
    const deal2 = await postQuest(storeA, {
      client: alice.walletId, title: '篡改测试', filePath: moneyPath,
      faceValue: '1 图片币', terms: '送达即完成', signer: alice,
    });
    const card = makeDealCard(alice, deal2);
    importDealCard(storeB, bob, card);
    const pub = createDealFileKey(bob, deal2.id);
    acceptQuest(storeB, deal2.id, bob.walletId, { signer: bob, fileKeyPub: pub });
    importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(deal2.id), { encrypt: true }));
    importFileCard(storeB, bob, makeFileCard(alice, storeA.get(deal2.id), { encrypt: true }));
    await settleQuest(storeA, deal2.id, 'manual', { party: alice.walletId, outcome: 'release', reason: '交付验收通过', signers: {} });
    const verdict = makeVerdictCard(alice, storeA.get(deal2.id), { encrypt: true });

    const decoded = JSON.parse(JSON.stringify(verdict));
    // 直接改密文 payload 会破坏签名；这里改的是签名覆盖的密文本身，必须被验签拦下。
    decoded.payload.enc.ct = Buffer.from('tampered').toString('base64url');
    assert.throws(() => importVerdictCard(storeB, bob, decoded), /signature verification/, 'tampering the encrypted payload breaks the signature');

    // 合法签名、但胶囊承诺被改：模拟恶意客户端自签一张假胶囊卡。
    const fake = JSON.parse(JSON.stringify(verdict));
    const payload = decryptCardPayload(bob, fake.payload.enc, { type: 'verdict-card', from: alice.walletId, at: fake.at });
    payload.fileKey.capsuleCommit = 'f'.repeat(64);
    fake.payload = { enc: encryptCardPayload(bob.publicKey, payload, { type: 'verdict-card', from: alice.walletId, at: fake.at }) };
    fake.sig = signCanonical(alice, fake.payload);
    assert.throws(() => importVerdictCard(storeB, bob, fake), /capsule hash does not match|record hash|key commitment|opened to a key/, 'a self-signed fake capsule is refused');
  });

  await check('the file card cannot be opened by the wrong wallet', async () => {
    const deal3 = await postQuest(storeA, {
      client: alice.walletId, title: '错钱包', filePath: moneyPath,
      faceValue: '1 图片币', terms: '送达即完成', signer: alice,
    });
    importDealCard(storeB, bob, makeDealCard(alice, deal3));
    const pub3 = createDealFileKey(bob, deal3.id);
    acceptQuest(storeB, deal3.id, bob.walletId, { signer: bob, fileKeyPub: pub3 });
    importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(deal3.id), { encrypt: true }));
    const fileCard = makeFileCard(alice, storeA.get(deal3.id), { encrypt: true });
    const mallory = createWallet(rootA, 'mallory');
    addPeerFromCard(mallory, makePairCard(alice));
    assert.throws(() => importFileCard(new DealStore(mallory.dir), mallory, fileCard), /not a recognised peer|signature verification|cannot be opened/, 'a stranger cannot import the file card');
  });

  await check('relinquish clears stale file-key pubs and verdict re-import preserves confirmation', async () => {
    const deal4 = await postQuest(storeA, {
      client: alice.walletId, title: '放弃与幂等', filePath: moneyPath,
      faceValue: '1 图片币', terms: '送达即完成', signer: alice,
    });
    importDealCard(storeB, bob, makeDealCard(alice, deal4));
    const pubOld = createDealFileKey(bob, deal4.id);
    acceptQuest(storeB, deal4.id, bob.walletId, { signer: bob, fileKeyPub: pubOld });
    importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(deal4.id), { encrypt: true }));
    assert.equal(storeA.get(deal4.id).heroFileKeyPub, pubOld);
    relinquishQuest(storeB, deal4.id, bob.walletId, { signer: bob, mirrors: [storeA] });
    assert.equal(storeB.get(deal4.id).fileKeyPub, undefined, 'relinquish clears local fileKeyPub');
    assert.equal(storeA.get(deal4.id).heroFileKeyPub, undefined, 'relinquish clears heroFileKeyPub');

    // 重新用新钥匙接单、走完全程，并在 confirm 后重复导入 verdict-card
    await new Promise((r) => setTimeout(r, 5));
    const pubNew = createDealFileKey(bob, deal4.id);
    assert.notEqual(pubNew, pubOld);
    acceptQuest(storeB, deal4.id, bob.walletId, { signer: bob, fileKeyPub: pubNew });
    importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(deal4.id), { encrypt: true }));
    importFileCard(storeB, bob, makeFileCard(alice, storeA.get(deal4.id), { encrypt: true }));
    await settleQuest(storeA, deal4.id, 'manual', { party: alice.walletId, outcome: 'release', reason: '验收通过', signers: {} });
    const verdict4 = makeVerdictCard(alice, storeA.get(deal4.id), { encrypt: true });
    importVerdictCard(storeB, bob, verdict4);
    const confirm4 = makeConfirmCard(bob, storeB.get(deal4.id), { encrypt: true });
    importConfirmCard(storeA, alice, confirm4);
    const hashBefore = storeB.get(deal4.id).recordHash;
    const keyCountBefore = readdirSync(join(bob.dir, 'keys')).length;
    const reimported = importVerdictCard(storeB, bob, verdict4);
    assert.equal(reimported.needsConfirm, false, 'already-confirmed verdict re-import does not ask to confirm again');
    assert.equal(storeB.get(deal4.id).record.real, true, 're-import keeps dual-signed real=true');
    assert.equal(storeB.get(deal4.id).recordHash, hashBefore, 're-import keeps final recordHash');
    assert.equal(readdirSync(join(bob.dir, 'keys')).length, keyCountBefore, 're-import does not duplicate wrapped key files');
  });

  await check('makeFileCard rejects assetless or keyless-accept deals cleanly', async () => {
    const deal5 = await postQuest(storeA, {
      client: alice.walletId, title: '边界单', filePath: moneyPath,
      faceValue: '1 图片币', terms: '送达即完成', signer: alice,
    });
    importDealCard(storeB, bob, makeDealCard(alice, deal5));
    acceptQuest(storeB, deal5.id, bob.walletId, { signer: bob });
    importAcceptCard(storeA, alice, makeAcceptCard(bob, storeB.get(deal5.id), { encrypt: true }));
    const saved5 = storeA.get(deal5.id);
    assert.throws(() => makeFileCard(alice, { ...saved5, asset: null }, { encrypt: true }), /no file asset/);
    assert.throws(() => makeFileCard(alice, saved5, { encrypt: true }), /per-deal file-key public key/);
  });

  console.log(`✅ filekey / cross-machine delivery passed (${passed} checks: ed25519→x25519 / card encryption / one-deal-key / ciphertext-first / capsule binding / capsule tamper / wrong-wallet / hero claim)`);
} finally {
  rmSync(rootA, { recursive: true, force: true });
  rmSync(rootB, { recursive: true, force: true });
}
