// End-to-end TOFU v3 ("Noise-Anchored Monolith") integration test in the isolated tree.
// Uses the real LogiDeal card flow (deal-card / accept-card / file-card / settleQuest /
// verdict-card) + the local noise anchor + the adjudicator (judge) signer.
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, createWallet, postQuest, acceptQuest, deliverQuest, settleQuest,
  normalizeDeadlines, escrow, tofuOpenRecipient, tofuSeal, createAnchor, loadAnchor, anchorState, createJudge, tofuState,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeFileCard, importFileCard, makeVerdictCard,
  importVerdictCard, makeConfirmCard, importConfirmCard,
} from '../src/peer.js';
import { createDealFileKey, readDealFileKey } from '../src/deal-filekey.js';
import { fileKeyAad, sha256Hex } from '../src/filekey.js';
import { startApi } from '../src/api.js';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const root = mkdtempSync(join(tmpdir(), 'logideal-tofu3-integration-'));
const anchorDir = join(root, 'anchor');
createAnchor(anchorDir);
const judge = createJudge(join(root, 'judge'), 'judge-int');
const plain = Buffer.from('100 USDC to Bob — tofu v3 integration');

function pair(tag) {
  const rc = mkdtempSync(join(root, `${tag}-client`));
  const rh = mkdtempSync(join(root, `${tag}-hero`));
  const client = createWallet(rc, 'alice');
  const hero = createWallet(rh, 'bob');
  addPeerFromCard(client, makePairCard(hero));
  addPeerFromCard(hero, makePairCard(client));
  return { client, hero, storeClient: new DealStore(client.dir), storeHero: new DealStore(hero.dir) };
}

async function fixture(w, tofu = true, opts = {}) {
  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString();
  const deal = await postQuest(w.storeClient, {
    client: w.client.walletId, title: 'tofu v3 验收', contentBuffer: plain, filename: 'deal.txt',
    faceValue: '1 图片币', terms: '按约定交付', signer: w.client, tofu,
    ...(tofu ? { tofuOpts: { anchorDir, judge, ...(opts.maxAttempts ? { maxAttempts: opts.maxAttempts } : {}) } } : {}),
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
}
const blockOf = (w, id) => JSON.parse(readFileSync(join(w.client.dir, 'tofu', `${id}.json`), 'utf8'));
const aState = (handleId) => anchorState(loadAnchor(anchorDir), handleId);

// A) One unauthorized touch through real escrow endpoints shatters immediately (local + anchor);
//    the deal store (evidence) is left untouched.
{
  const w = pair('bypass');
  const deal = await fixture(w, true);
  const d = w.storeClient.get(deal.id);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const evBefore = JSON.stringify(w.storeClient.get(deal.id).evidence);
  assert.equal(d.asset.sha256 !== sha(plain), true, 'public hash must not be bare plaintext sha256');
  assert.equal(d.asset.tofu?.schema, 'logideal-tofu-key@3');
  const rec = blockOf(w, deal.id);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.json`)), true, 'one whole tofu block');
  assert.equal(existsSync(join(w.client.dir, 'keys', d.asset.keyRef ?? 'none')), false, 'no wallet.key-wrapped K');
  assert.throws(() => escrow.decryptToBuffer(w.client.dir, d.asset), /shattered/);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.json`)), false, 'tofu block zeroed');
  assert.equal(existsSync(join(w.client.dir, 'escrow', d.asset.ref)), false, 'ciphertext zeroed');
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.shattered.json`)), true, 'shatter marker written');
  const st = aState(rec.anchor.handleId);
  assert.equal(st.state, 'shattered'); assert.match(st.shatterReason, /local-touch/); assert.equal(st.attempts, 0);
  assert.equal(JSON.stringify(w.storeClient.get(deal.id).evidence), evBefore, 'evidence untouched by the shatter');
  assert.equal(typeof w.storeClient.get(deal.id).recordHash === 'string' || w.storeClient.get(deal.id).state !== 'failed', true, 'deal record not destroyed by the shatter');
  console.log('A) real escrow.decryptToBuffer bypass -> immediate local + anchor shatter; evidence untouched');
}

// B) Single judge-signed verdict insertion through the real settlement flow -> capsule -> exact bytes
{
  const w = pair('verdict');
  const deal = await fixture(w, true);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const rec0 = blockOf(w, deal.id);
  const settled = await settleQuest(w.storeClient, deal.id, 'manual', {
    outcome: 'release', party: w.client.walletId, reason: 'accepted', tofuJudge: judge,
    signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
  });
  const d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'settled');
  assert.equal(typeof d.recordHash, 'string');
  assert.equal(!!d.keyRelease?.capsule, true, 'settlement inserted the verdict token and got the capsule');
  const st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'released'); assert.equal(st.attempts, 0); assert.equal(st.capsuleCommit, d.keyRelease.capsuleCommit);
  assert.equal(tofuState(w.client.dir, d.asset).state, 'released');
  const priv = readDealFileKey(w.hero, deal.id).privateKey;
  // The anchor capsule binds the immutable record BODY hash (bodySha256), which stays valid after
  // the confirmation signatures are composed (the full recordHash changes then).
  assert.match(d.keyRelease.recordHash, /^[0-9a-f]{64}$/);
  assert.notEqual(d.keyRelease.recordHash, d.recordHash, 'capsule binds the body hash, not the volatile recordHash');
  const aad = fileKeyAad(d.id, d.keyRelease.recordHash, d.hero);
  const opened = tofuOpenRecipient(w.client.dir, d.asset, d.keyRelease.capsule, priv, aad);
  assert.equal(opened.equals(plain), true, 'exact original plaintext recovered from the anchor capsule');
  // the verdict card now carries the anchor capsule (no local K exists on the client)
  const card = makeVerdictCard(w.client, d);
  assert.equal(card.payload.fileKey?.capsuleCommit, d.keyRelease.capsuleCommit);
  assert.equal(card.payload.keyRelease?.capsuleCommit, d.keyRelease.capsuleCommit);
  // END-TO-END handoff: the hero imports the verdict card, gets K from the capsule into keys/, and
  // decrypts through the normal escrow path; the confirm card makes both recordHashes identical.
  const imp = importVerdictCard(w.storeHero, w.hero, card);
  const dh = w.storeHero.get(deal.id);
  assert.equal(imp.deal.id, deal.id);
  assert.equal(dh.state, 'settled');
  assert.equal(!!dh.asset.keyRef, true, 'hero stored the capsule key via escrow.importKey');
  const heroEnv = escrow.decryptToBuffer(w.hero.dir, dh.asset);
  assert.equal(sha256Hex(heroEnv), dh.asset.sha256, 'hero decrypts the signed envelope (sha256 == asset.sha256)');
  assert.equal(heroEnv.subarray(32).equals(plain), true, 'hero recovers the exact original plaintext via the normal escrow path');
  assert.equal(tofuOpenRecipient(w.hero.dir, dh.asset, dh.keyRelease?.capsule ?? card.payload.fileKey.capsule, priv, aad).equals(plain), true, 'recipient-side open resolves peerRef');
  const cc = makeConfirmCard(w.hero, dh);
  importConfirmCard(w.storeClient, w.client, cc);
  assert.equal(w.storeClient.get(deal.id).recordHash, w.storeHero.get(deal.id).recordHash, 'recordHash converges after confirm');
  assert.equal(w.storeHero.get(deal.id).record.real, true, 'both confirmations -> real=true');
  console.log('B) settlement inserts the judge-signed verdict -> anchor capsule -> client+hero exact bytes; verdict card + confirm card round-trip (recordHash equal, real=true)');
}

// C) Refund verdict (judge-signed) destroys the slot; evidence + recordHash survive
{
  const w = pair('refund');
  const deal = await fixture(w, true);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const rec0 = blockOf(w, deal.id);
  const evBefore = JSON.stringify(w.storeClient.get(deal.id).evidence);
  await settleQuest(w.storeClient, deal.id, 'manual', {
    outcome: 'refund', party: w.hero.walletId, reason: 'not delivered', tofuJudge: judge,
    signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
  });
  const d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'failed');
  assert.equal(JSON.stringify(d.evidence), evBefore, 'evidence preserved after refund shatter');
  assert.equal(typeof d.recordHash, 'string', 'recordHash preserved after refund shatter');
  const st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'shattered'); assert.equal(st.shatterReason, 'refund-verdict'); assert.equal(st.capsuleCommit, null);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.json`)), false);
  assert.equal(existsSync(join(w.client.dir, 'escrow', d.asset.ref)), false);
  console.log('C) refund verdict shatters the anchor slot; evidence + recordHash preserved');
}

// D) Default (tofu=false) path unchanged: legacy escrow still works, anchor untouched
{
  const before = Object.keys(loadAnchor(anchorDir).record.handles).length;
  const w = pair('legacy');
  const deal = await fixture(w, false);
  const d = w.storeClient.get(deal.id);
  assert.equal(d.asset.tofu, undefined);
  assert.equal(escrow.decryptToBuffer(w.client.dir, d.asset).equals(plain), true);
  assert.equal(Object.keys(loadAnchor(anchorDir).record.handles).length, before, 'legacy deals never touch the anchor');
  console.log('D) default v0.2.11 path unchanged; legacy deals never touch the anchor');
}

// E) Stripping asset.tofu from the stored deal does not disarm the guard
{
  const w = pair('stripped');
  const deal = await fixture(w, true);
  const d = w.storeClient.get(deal.id);
  const stripped = { ...d.asset }; delete stripped.tofu;
  assert.throws(() => escrow.verify(w.client.dir, stripped), /shattered/);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.json`)), false);
  console.log('E) stripped asset.tofu still shatters via the registry scan');
}

// F) Settlement is fail-closed on a missing or mismatched judge: state rolls back, anchor untouched, then the honest judge succeeds
{
  const { createJudge } = await import('../src/index.js');
  const rogue = createJudge(join(root, 'judge-rogue'), 'rogue');
  const w = pair('judgecheck');
  const deal = await fixture(w, true);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const rec0 = blockOf(w, deal.id);
  const baseOpts = { outcome: 'release', party: w.client.walletId, reason: 'accepted', signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero] };
  // missing judge -> rejected before any state change
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', { ...baseOpts }), /tofuJudge|adjudicator signer/i);
  let d = w.storeClient.get(deal.id);
  assert.notEqual(d.state, 'settled'); assert.equal(d.keyRelease, undefined);
  assert.equal(tofuState(w.client.dir, d.asset).state, 'sealed');
  // rogue judge -> rejected, state rolled back to accepted, anchor attempts stay 0
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', { ...baseOpts, tofuJudge: rogue }), /does not match the adjudicator pinned/);
  d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'accepted'); assert.equal(d.keyRelease, undefined);
  let st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'sealed'); assert.equal(st.attempts, 0, 'mismatched judge is rejected before the anchor counts an attempt');
  // forged judge object: copies the honest labels but signs with another key -> probe fails, rolled back, attempts stay 0
  const forgedJudge = { judgeId: judge.judgeId, judgePub: judge.judgePub, signVerdict: (f) => rogue.signVerdict(f) };
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', { ...baseOpts, tofuJudge: forgedJudge }), /cannot sign under the pinned adjudicator key/);
  d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'accepted'); assert.equal(d.keyRelease, undefined);
  st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'sealed'); assert.equal(st.attempts, 0, 'forged signer rejected at pre-flight, before the anchor counts anything');
  // honest judge then succeeds
  await settleQuest(w.storeClient, deal.id, 'manual', { ...baseOpts, tofuJudge: judge });
  d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'settled'); assert.equal(!!d.keyRelease?.capsule, true);
  st = aState(rec0.anchor.handleId); assert.equal(st.state, 'released'); assert.equal(st.attempts, 0);
  console.log('F) settlement fail-closed on missing/rogue judge (state rolled back, anchor untouched); honest judge then succeeds');
}

// G) Tofu v3 red line at settlement: if the ONE verdict insertion fails (tampered box -> anchor
//    shatters the slot), settlement is rolled back whole instead of committing "settled" without a
//    capsule; the slot is shattered by the tamper itself (local block + ciphertext + anchor).
{
  const w = pair('box-tamper');
  const deal = await fixture(w, true);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const rec0 = blockOf(w, deal.id);
  // flip one bit in the sealed whole-key box before settlement
  const bpath = join(w.client.dir, 'tofu', `${deal.id}.json`);
  const blk = JSON.parse(readFileSync(bpath, 'utf8'));
  const ct = Buffer.from(blk.box.ct, 'base64'); ct[0] ^= 0xff; blk.box.ct = ct.toString('base64');
  writeFileSync(bpath, JSON.stringify(blk, null, 2));
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', {
    outcome: 'release', party: w.client.walletId, reason: 'accepted', tofuJudge: judge,
    signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
  }), /verdict insertion rejected \(unseal-failed/);
  const d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'accepted', 'settlement rolled back to the pre-settlement state');
  assert.equal(d.keyRelease, undefined, 'no capsule on the failed settlement');
  assert.ok(!d.verdict, 'no verdict committed');
  assert.ok(!d.record, 'no record committed');
  assert.equal(d.log.filter((x) => x.event === 'settled').length, 0);
  assert.equal(d.log.filter((x) => x.event === 'settle-rejected').length >= 1, true);
  assert.equal(w.storeHero.get(deal.id).state, 'accepted', 'mirror not left settled either');
  // the tamper itself already shattered the anchor slot and the local block/ciphertext
  const st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'shattered'); assert.equal(st.shatterReason, 'unseal-failed');
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.json`)), false);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${deal.id}.shattered.json`)), true);
  assert.equal(existsSync(join(w.client.dir, 'escrow', d.asset.ref)), false);
  console.log('G) tampered box: the one verdict insertion fails -> anchor shatters the slot, settlement rolls back whole (no "settled without capsule")');
}

// H) A release settlement for a hero that accepted WITHOUT a fileKeyPub fails closed in pre-flight:
//    no settled deal without a capsule, the anchor slot stays sealed+untouched (retryable path).
{
  const w = pair('nofk');
  const now = Date.now(); const iso = (ms) => new Date(ms).toISOString();
  const deal = await postQuest(w.storeClient, {
    client: w.client.walletId, title: 'tofu v3 no fileKeyPub', contentBuffer: plain, filename: 'deal.txt',
    faceValue: '1 图片币', terms: '按约定交付', signer: w.client, tofu: true,
    tofuOpts: { anchorDir, judge },
    deadlines: normalizeDeadlines({
      acceptBy: iso(now + 24 * 3600e3), deliverBy: iso(now + 72 * 3600e3),
      reviewSec: 0, objectionSec: 24 * 3600, deliveryGraceSec: 24 * 3600, autoConfirm: true,
    }, new Date(now)),
  });
  importDealCard(w.storeHero, w.hero, makeDealCard(w.client, deal));
  acceptQuest(w.storeHero, deal.id, w.hero.walletId, { signer: w.hero }); // no fileKeyPub
  importAcceptCard(w.storeClient, w.client, makeAcceptCard(w.hero, w.storeHero.get(deal.id), { encrypt: true }));
  // note: makeFileCard requires a hero file key, so no file card can be sent — only the accept
  // without fileKeyPub matters here (the release branch must fail closed before settling).
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const rec0 = blockOf(w, deal.id);
  assert.equal(w.storeClient.get(deal.id).heroFileKeyPub, undefined);
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', {
    outcome: 'release', party: w.client.walletId, reason: 'accepted', tofuJudge: judge,
    signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
  }), /bound hero file key/);
  const d = w.storeClient.get(deal.id);
  assert.equal(d.state, 'accepted'); assert.ok(!d.record); assert.ok(!d.keyRelease); assert.equal(d.recordHash, undefined);
  const st = aState(rec0.anchor.handleId);
  assert.equal(st.state, 'sealed'); assert.equal(st.attempts, 0);
  console.log('H) release without a hero file key fails closed in pre-flight (no settled deal, no dead sealed slot)');
}

// I) Confused deputy: repointing deal A's asset.ref at deal B's tofu block must NOT let a verdict
//    for A be inserted into B's anchor handle; the settlement is rejected and rolled back.
{
  const w = pair('confuse');
  const deal = await fixture(w, true);
  deliverQuest(w.storeHero, deal.id, w.hero.walletId, { mirrors: [w.storeClient] });
  const recA = blockOf(w, deal.id);
  const dealB = 'deal_confuse_b_01';
  const b = tofuSeal(w.client.dir, dealB, Buffer.from('second deal payload — must stay sealed'), { anchorDir, judge, filename: 'b.txt' });
  const recB = blockOf(w, dealB);
  const d = w.storeClient.get(deal.id);
  d.asset.ref = b.asset.ref; // repoint the ref only (keyCommit / ciphertextSha256 / tofu.dealId stay A's)
  // hide A's block so the registry scan tries to resolve the asset -> with strict per-deal
  // resolution the repointed ref matches NOTHING (fail closed) instead of resolving B's record.
  const aBlk = join(w.client.dir, 'tofu', `${deal.id}.json`);
  const { renameSync } = await import('node:fs');
  renameSync(aBlk, `${aBlk}.bak`);
  await assert.rejects(() => settleQuest(w.storeClient, deal.id, 'manual', {
    outcome: 'release', party: w.client.walletId, reason: 'accepted', tofuJudge: judge,
    signers: { client: w.client, hero: w.hero }, mirrors: [w.storeHero],
  }), /no local tofu record|does not belong to the deal/);
  assert.equal(d.state, 'accepted', 'settlement rolled back after the mismatch is caught');
  assert.ok(!d.keyRelease, 'no capsule for the repointed deal');
  const sA = aState(recA.anchor.handleId); const sB = aState(recB.anchor.handleId);
  assert.equal(sA.state, 'sealed'); assert.equal(sA.attempts, 0);
  assert.equal(sB.state, 'sealed', 'deal B anchor handle untouched'); assert.equal(sB.attempts, 0);
  assert.equal(existsSync(aBlk), false);
  assert.equal(existsSync(join(w.client.dir, 'tofu', `${dealB}.json`)), true, 'B block still intact');
  console.log('I) repointed asset.ref cannot redirect a verdict into another deal\'s anchor handle (confused-deputy rejected, rolled back, B untouched)');
}

// J) REST wiring: POST /deals honors `tofu` (never silently downgrades to legacy), rejects
//    incompatible options explicitly; GET download returns exact original bytes (no envelope salt).
{
  // ---- J1: create-path wiring on a fresh API root ----
  const apiRoot = mkdtempSync(join(root, 'api-create'));
  const server = startApi({ port: 0, root: apiRoot, opencodeProbe: async () => '1' });
  await new Promise((r) => setTimeout(r, 400));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  const postJson = async (p, b) => {
    const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b ?? {}) });
    return { status: r.status, body: await r.json() };
  };
  try {
    const wa = (await postJson('/wallets', { name: 'rest-alice' })).body;
    const wb = (await postJson('/wallets', { name: 'rest-bob' })).body;
    const money = join(apiRoot, 'money.bin');
    writeFileSync(money, 'rest secret bytes — salt-free download');
    // 1) tofu: true without anchor/adjudicator identity -> explicit 400, and NO legacy deal exists
    const bad = await postJson('/deals', { wallet: wa.walletId, title: 't', filePath: money, faceValue: '1', tofu: true });
    assert.equal(bad.status, 400, 'tofu without anchor/judge is a 400, not a silent legacy deal');
    assert.match(bad.body.error, /tofu mode requires/);
    const board = await fetch(`${base}/deals?wallet=${wa.walletId}`).then((r) => r.json());
    assert.equal(board.length, 0, 'no silently downgraded deal was created');
    // 2) tofu + deliverable / non-file rail -> explicit 400 (no silent exclusion)
    const tOpts = { anchorDir, judgeId: judge.judgeId, judgePub: judge.judgePub, maxAttempts: 2 };
    const dDeliv = await postJson('/deals', { wallet: wa.walletId, title: 't', filePath: money, faceValue: '1', tofu: { ...tOpts }, deliverable: { recipients: [wb.walletId] } });
    assert.equal(dDeliv.status, 400);
    assert.match(dDeliv.body.error, /does not support split deliverables/);
    const dRail = await postJson('/deals', { wallet: wa.walletId, title: 't', filePath: money, faceValue: '1', rail: 'manual', tofu: { ...tOpts } });
    assert.equal(dRail.status, 400);
    assert.match(dRail.body.error, /only available on the file rail/);
    // 3) proper tofu deal -> created with the tofu marker and the pinned adjudicator identity
    const created = await postJson('/deals', { wallet: wa.walletId, title: 'rest tofu', filePath: money, faceValue: '1', tofu: { ...tOpts } });
    assert.equal(created.status, 200);
    assert.equal(created.body.asset.tofu?.schema, 'logideal-tofu-key@3');
    assert.equal(created.body.asset.tofu.judgeId, judge.judgeId);
    assert.equal(created.body.asset.tofu.maxAttempts, 2);
    // 4) legacy create (no tofu field) stays legacy
    const legacy = await postJson('/deals', { wallet: wa.walletId, title: 'legacy', filePath: money, faceValue: '1' });
    assert.equal(legacy.status, 200);
    assert.equal(legacy.body.asset.tofu, undefined, 'legacy create untouched');
    console.log('J1) REST POST /deals: tofu is wired (explicit 400 without anchor/judge, 400 with deliverable/non-file rail, 200 tofu deal); legacy unchanged');
  } finally {
    await new Promise((res) => { try { server.closeAllConnections?.(); } catch { /* ignore */ } server.close(res); setTimeout(res, 1500); });
  }
  rmSync(apiRoot, { recursive: true, force: true });

  // ---- J2: REST download strips the 32-byte envelope salt for a released tofu deal ----
  const apiRoot2 = mkdtempSync(join(root, 'api-download'));
  const ca = createWallet(apiRoot2, 'dl-alice');
  const hb = createWallet(apiRoot2, 'dl-bob');
  addPeerFromCard(ca, makePairCard(hb));
  addPeerFromCard(hb, makePairCard(ca));
  const sc = new DealStore(ca.dir);
  const sh = new DealStore(hb.dir);
  const now2 = Date.now();
  const iso2 = (ms) => new Date(ms).toISOString();
  const deal = await postQuest(sc, {
    client: ca.walletId, title: 'dl tofu', contentBuffer: plain, filename: 'deal.txt',
    faceValue: '1 图片币', terms: '按约定交付', signer: ca, tofu: true, tofuOpts: { anchorDir, judge },
    deadlines: normalizeDeadlines({
      acceptBy: iso2(now2 + 24 * 3600e3), deliverBy: iso2(now2 + 72 * 3600e3),
      reviewSec: 0, objectionSec: 24 * 3600, deliveryGraceSec: 24 * 3600, autoConfirm: true,
    }, new Date(now2)),
  });
  importDealCard(sh, hb, makeDealCard(ca, deal));
  const fkPub = createDealFileKey(hb, deal.id);
  acceptQuest(sh, deal.id, hb.walletId, { signer: hb, fileKeyPub: fkPub });
  importAcceptCard(sc, ca, makeAcceptCard(hb, sh.get(deal.id), { encrypt: true }));
  importFileCard(sh, hb, makeFileCard(ca, sc.get(deal.id), { encrypt: true }));
  deliverQuest(sh, deal.id, hb.walletId, { mirrors: [sc] });
  await settleQuest(sc, deal.id, 'manual', {
    outcome: 'release', party: ca.walletId, reason: 'ok', tofuJudge: judge,
    signers: { client: ca, hero: hb }, mirrors: [sh],
  });
  importVerdictCard(sh, hb, makeVerdictCard(ca, sc.get(deal.id)));
  const server2 = startApi({ port: 0, root: apiRoot2, opencodeProbe: async () => '1' });
  await new Promise((r) => setTimeout(r, 400));
  try {
    const port2 = server2.address().port;
    const r = await fetch(`http://127.0.0.1:${port2}/deals/${deal.id}/download?party=${hb.walletId}`);
    assert.equal(r.status, 200, 'hero download of a released tofu deal succeeds');
    const buf = Buffer.from(await r.arrayBuffer());
    assert.equal(buf.length, plain.length, 'download length equals the original plaintext (32-byte salt stripped)');
    assert.equal(buf.equals(plain), true, 'REST download returns the exact original bytes');
    console.log('J2) REST download returns the exact original bytes for a tofu deal (envelope salt stripped)');
  } finally {
    await new Promise((res) => { try { server2.closeAllConnections?.(); } catch { /* ignore */ } server2.close(res); setTimeout(res, 1500); });
  }
  rmSync(apiRoot2, { recursive: true, force: true });
}

rmSync(root, { recursive: true, force: true });
console.log('ALL TOFU v3 INTEGRATION TESTS PASSED');
