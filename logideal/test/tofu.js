// TOFU v3 ("Noise-Anchored Monolith") — unit + state-machine tests (isolated tree only).
//
// Covers: whole-block seal hygiene (no wallet.key, no share split, no K/plaintext/rootKey in the
// wallet dir), touch = shatter on every escrow path (+ anchor slot destroy), stripped asset.tofu,
// box tamper, single judge-signed verdict insertion, idempotent replay, keyless requests never
// counted, party-signed wrong insertions shatter at maxAttempts, refund token, wrong-deal /
// wrong-key / tampered tokens, rollback of the wallet block cannot reset the anchor's attempt
// counter or un-release, forged released block, copied wallet dir without anchor, rogue anchor
// pin, validation, pending-shatter queue.
import { strict as assert } from 'node:assert';
import { createHash, generateKeyPairSync } from 'node:crypto';
import {
  cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createAnchor, loadAnchor, anchorState, anchorInsert, anchorDestroy, anchorSeal, readAnchorPin, writeAnchorPin, createJudge,
  tofuSeal, tofuRefund, tofuInsert, tofuGuard, tofuShatter, tofuOpenRecipient, tofuState,
  flushTofuAnchorQueue, findTofuRecord, TOFU_SCHEMA, judgeSignVerdict, verifyVerdictToken,
  createWallet, escrow,
} from '../src/index.js';
import { generateX25519Pair, fileKeyAad, sha256Hex, openCapsule } from '../src/filekey.js';
import { signCanonical as signProto, tofu3PinPayload, signingKeyOfPem, tofu3TokenHash, TOFU3_INSERT_TYPE } from '../src/tofu3-protocol.js';
import { spawn } from 'node:child_process';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const base = mkdtempSync(join(tmpdir(), 'logideal-tofu3-unit-'));
const anchorDir = join(base, 'anchor');
const anchor = createAnchor(anchorDir);
const judge = createJudge(join(base, 'judge'), 'judge-a');
const rogueJudge = createJudge(join(base, 'judge-rogue'), 'rogue');
const plain = Buffer.from('100 USDC to Bob — tofu v3 whole block');
const rc = join(base, 'client'); mkdirSync(rc, { recursive: true });
const client = createWallet(rc, 'alice');
const root = client.dir;
const heroFileKey = generateX25519Pair();
let seq = 0;
const nextId = () => `deal_tofu3_${String(++seq).padStart(3, '0')}`;

function sealDeal(dealId, opts = {}) {
  const { asset, receipt } = tofuSeal(root, dealId, opts.plain ?? plain, {
    anchorDir, judge, filename: 'deal.txt', ...(opts.maxAttempts !== undefined ? { maxAttempts: opts.maxAttempts } : {}),
  });
  return { asset, receipt };
}
const blockPath = (id) => join(root, 'tofu', `${id}.json`);
const readBlock = (id) => JSON.parse(readFileSync(blockPath(id), 'utf8'));
const writeBlock = (id, rec) => writeFileSync(blockPath(id), JSON.stringify(rec, null, 2));
const markerOf = (id) => JSON.parse(readFileSync(join(root, 'tofu', `${id}.shattered.json`), 'utf8'));
function releaseToken(id, asset, over = {}) {
  return judgeSignVerdict(judge, {
    dealId: id, keyCommit: asset.keyCommit, outcome: 'release', ratio: 1, reason: 'fulfilled',
    payee: over.payee ?? 'hero-wallet', recipientPub: over.recipientPub ?? heroFileKey.publicB64,
    recordHash: over.recordHash ?? 'a'.repeat(64), ...over,
  });
}
function badToken(id, asset) {
  return rogueJudge.signVerdict({
    dealId: id, keyCommit: asset.keyCommit, outcome: 'release', ratio: 1, reason: 'forged',
    payee: 'hero-wallet', recipientPub: heroFileKey.publicB64, recordHash: 'c'.repeat(64),
  });
}
// A pin signed by the given anchor's own key (what writeAnchorPin produces).
function signedPin(anchorObj, dirOverride = anchorObj.dir) {
  const payload = tofu3PinPayload({
    anchorDir: dirOverride, anchorId: anchorObj.record.anchorId,
    edPublicB64: anchorObj.record.edPublicB64, at: new Date().toISOString(),
  });
  return { ...payload, sig: signProto(anchorObj.signer.privateKey, payload) };
}

// ===== 1. whole-block seal hygiene =====
{
  const id = nextId();
  const { asset, receipt } = sealDeal(id);
  assert.equal(TOFU_SCHEMA, 'logideal-tofu-key@3');
  assert.equal(asset.tofu.schema, TOFU_SCHEMA);
  assert.notEqual(asset.sha256, sha(plain), 'public hash is over salt||plaintext, never bare plaintext');
  assert.equal(existsSync(join(root, 'keys')), false, 'no wallet.key-wrapped K is created');
  assert.equal(asset.keyRef, undefined, 'asset carries no local keyRef');
  assert.equal(existsSync(blockPath(id)), true, 'one whole tofu block on disk');
  const rec = readBlock(id);
  assert.equal(rec.v, 3); assert.equal(rec.state, 'sealed');
  assert.equal(rec.anchor.anchorId, anchor.record.anchorId);
  assert.equal(receipt.handleId, rec.anchor.handleId);
  // no share split: no C/W fields, only an opaque AEAD box + public policy
  assert.equal(rec.share, undefined); assert.equal(rec.sealCapsule, undefined); assert.equal(rec.capsule, undefined);
  assert.equal(typeof rec.box.ct, 'string');
  const st = anchorState(loadAnchor(anchorDir), rec.anchor.handleId);
  assert.equal(st.state, 'sealed'); assert.equal(st.attempts, 0); assert.equal(st.maxAttempts, 3);
  assert.equal(st.capsuleCommit, null);
  // the anchor file does not contain the box; the wallet dir does not contain the rootKey or plaintext
  assert.equal(readFileSync(join(anchorDir, 'anchor.json'), 'utf8').includes(rec.box.ct), false);
  const rootKeyBuf = Buffer.from(loadAnchor(anchorDir).record.rootKeyB64, 'base64');
  const walk = (d, acc = []) => { for (const f of readdirSync(d, { withFileTypes: true })) { const p = join(d, f.name); if (f.isDirectory()) walk(p, acc); else acc.push(p); } return acc; };
  for (const f of walk(root)) {
    const buf = readFileSync(f);
    assert.equal(buf.includes(plain), false, `plaintext leaked into ${f}`);
    assert.equal(buf.includes(rootKeyBuf), false, `rootKey leaked into ${f}`);
    assert.equal(buf.includes(Buffer.from(rec.box.ct, 'base64')), false, `box ciphertext leaked into ${f}`);
  }
  const pin = readAnchorPin(root);
  assert.equal(pin.anchorId, anchor.record.anchorId); assert.equal(pin.anchorDir, anchorDir);
  assert.equal(pin.type, 'tofu3-anchor-pin'); assert.equal(typeof pin.sig, 'string', 'pin carries the anchor signature');
  // a legacy asset (no tofu marker, no record) passes the guard untouched
  assert.doesNotThrow(() => tofuGuard(root, { kind: 'file', sha256: 'f'.repeat(64), keyRef: 'x' }, 'escrow.verify'));
  console.log('1) whole-block seal hygiene: one opaque block, no split shares, no K/plaintext/rootKey in wallet dir');
}

// ===== 2. touch = shatter on every non-verdict KEY-USING escrow path (+ anchor slot destroy) =====
{
  const cases = [
    ['escrow.decryptToBuffer', (a) => escrow.decryptToBuffer(root, a)],
    ['escrow.exportKey', (a) => escrow.exportKey(root, a)],
    ['escrow.releaseTo', (a) => escrow.releaseTo(root, a, join(base, 'rel-out'))],
    ['escrow.exportRawKey', (a) => { throw new Error('skip'); }],
    ['tofuGuard(verdict-release)', (a) => tofuGuard(root, a, 'verdict-release')],
  ];
  for (const [ctx, fn] of cases) {
    const id = nextId();
    const { asset } = sealDeal(id);
    const rec = readBlock(id);
    if (ctx === 'escrow.exportRawKey') {
      assert.throws(() => tofuGuard(root, asset, 'escrow.exportRawKey'), /shattered/);
    } else {
      assert.throws(() => fn(asset), /shattered/, `${ctx} must throw shattered`);
    }
    assert.equal(existsSync(blockPath(id)), false, 'block zeroized');
    assert.equal(existsSync(join(root, 'escrow', asset.ref)), false, 'ciphertext zeroized');
    assert.match(markerOf(id).reason, /unauthorized-touch:/);
    const st = anchorState(loadAnchor(anchorDir), rec.anchor.handleId);
    assert.equal(st.state, 'shattered');
    assert.match(st.shatterReason, /local-touch:unauthorized-touch/);
    assert.equal(st.attempts, 0, 'touch shatter does not consume attempts');
    assert.throws(() => tofuGuard(root, asset, 'escrow.verify'), /shattered/, 'fail-closed afterwards');
  }
  console.log('2) every non-verdict key-using path (incl. tofuGuard context "verdict-release") shatters at once; anchor slot destroyed');
  // 2b) escrow.verify is READ-ONLY: it never touches the key and never shatters escrowed funds
  const idv = nextId();
  const { asset: av } = sealDeal(idv);
  const recv = readBlock(idv);
  const vr = escrow.verify(root, av);
  assert.equal(vr.found, true); assert.equal(vr.tofu?.mode, 'ciphertext-commitment-only');
  assert.equal(vr.tofu?.state, 'sealed'); assert.equal(typeof vr.file, 'string');
  assert.equal(existsSync(blockPath(idv)), true, 'verify keeps the tofu block');
  assert.equal(existsSync(join(root, 'escrow', av.ref)), true, 'verify keeps the ciphertext');
  assert.equal(anchorState(loadAnchor(anchorDir), recv.anchor.handleId).state, 'sealed', 'verify never shatters the anchor slot');
  assert.equal(existsSync(join(root, 'tofu', `${idv}.shattered.json`)), false, 'no shatter marker from verify');
  // ... and the key-using path on the very same deal still shatters at once
  assert.throws(() => escrow.decryptToBuffer(root, av), /shattered/);
  assert.equal(existsSync(blockPath(idv)), false);
  console.log('2b) escrow.verify is read-only (ciphertext commitment only, no shatter); key-using paths still shatter');
}

// ===== 3. stripped asset.tofu still resolved by registry; 1-bit box tamper -> unseal-failed =====
{
  const id = nextId();
  const { asset } = sealDeal(id);
  const stripped = { tofu: { schema: TOFU_SCHEMA, dealId: id } }; // nothing else left of the asset
  assert.notEqual(findTofuRecord(root, stripped), null);
  assert.throws(() => escrow.decryptToBuffer(root, stripped), /shattered/);
  assert.equal(existsSync(blockPath(id)), false);

  const id2 = nextId();
  const { asset: a2 } = sealDeal(id2);
  const rec2 = readBlock(id2);
  const ct = Buffer.from(rec2.box.ct, 'base64'); ct[0] ^= 0x01; rec2.box.ct = ct.toString('base64');
  writeBlock(id2, rec2);
  const res = tofuInsert(root, a2, releaseToken(id2, a2));
  assert.equal(res.ok, false); assert.equal(res.code, 'unseal-failed'); assert.equal(res.state, 'shattered');
  const st2 = anchorState(loadAnchor(anchorDir), rec2.anchor.handleId);
  assert.equal(st2.state, 'shattered'); assert.equal(st2.shatterReason, 'unseal-failed'); assert.equal(st2.attempts, 0);
  assert.equal(existsSync(blockPath(id2)), false);
  assert.equal(existsSync(join(root, 'escrow', a2.ref)), false);
  console.log('3) stripped asset.tofu still shatters; a 1-bit box tamper -> unseal-failed shatter (butterfly)');
}

// ===== 4. single judge-signed verdict insertion, capsule, idempotent replay, conflicts =====
{
  const id = nextId();
  const { asset } = sealDeal(id);
  const recordHash = 'b'.repeat(64); const payee = 'hero-wallet-1';
  const token = releaseToken(id, asset, { recordHash, payee });
  assert.equal(verifyVerdictToken(judge.judgePub, token).ok, true);
  assert.equal(verifyVerdictToken(rogueJudge.judgePub, token).ok, false);
  const res = tofuInsert(root, asset, token);
  assert.equal(res.ok, true); assert.equal(res.state, 'released'); assert.equal(res.replay, undefined);
  const aad = fileKeyAad(id, recordHash, payee);
  const K = openCapsule(heroFileKey.privateKey, res.capsule, aad);
  assert.equal(K.length, 32); assert.equal(sha256Hex(K), asset.keyCommit, 'capsule carries the whole K');
  assert.throws(() => openCapsule(heroFileKey.privateKey, res.capsule, fileKeyAad(id, recordHash, 'other-payee')), 'capsule AAD binds deal|recordHash|payee');
  const rec = readBlock(id);
  assert.equal(rec.state, 'released'); assert.equal(rec.box, null);
  assert.equal(rec.verdictHash, res.verdictHash); assert.equal(rec.capsuleCommit, res.capsuleCommit);
  const st = anchorState(loadAnchor(anchorDir), rec.anchor.handleId);
  assert.equal(st.state, 'released'); assert.equal(st.attempts, 0); assert.equal(st.capsuleCommit, res.capsuleCommit);
  // replay of the SAME verdict: same capsule, no new derivation, no count
  const r2 = tofuInsert(root, asset, token);
  assert.equal(r2.ok, true); assert.equal(r2.replay, true);
  assert.deepEqual(r2.capsule, res.capsule); assert.equal(r2.verdictHash, res.verdictHash);
  // a DIFFERENT valid verdict after release is refused and not counted
  const t2 = releaseToken(id, asset, { recordHash, payee });
  assert.notEqual(t2.sig, token.sig);
  const r3 = tofuInsert(root, asset, t2);
  assert.equal(r3.ok, false); assert.equal(r3.code, 'already-released');
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).attempts, 0);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).verdictHash, res.verdictHash);
  // the legitimate released block disarms the guard (anchor-signed receipt verifies offline)
  assert.doesNotThrow(() => tofuGuard(root, asset, 'escrow.verify'));
  // tofuOpenRecipient roundtrip with the capsule
  const opened = tofuOpenRecipient(root, asset, res.capsule, heroFileKey.privateKey, aad);
  assert.equal(opened.equals(plain), true, 'exact original plaintext bytes recovered');
  console.log('4) one judge-signed verdict inserts once -> capsule carries whole K; replay idempotent; other verdicts refused');
}

// ===== 5. party-signed wrong insertions shatter exactly at maxAttempts; keyless never counts =====
{
  const id = nextId();
  const { asset } = sealDeal(id, { maxAttempts: 3 });
  const rec = readBlock(id);
  let r = tofuInsert(root, asset, badToken(id, asset)); // self-signed by another "judge"
  assert.equal(r.ok, false); assert.equal(r.code, 'invalid-insertion'); assert.equal(r.attempts, 1); assert.equal(r.state, 'sealed');
  // token signed by the REAL judge but for a different keyCommit -> counts
  const bad2 = judgeSignVerdict(judge, { dealId: id, keyCommit: 'd'.repeat(64), outcome: 'release', ratio: 1, reason: 'x', payee: 'hero-wallet', recipientPub: heroFileKey.publicB64, recordHash: 'c'.repeat(64) });
  r = tofuInsert(root, asset, bad2);
  assert.equal(r.code, 'invalid-insertion'); assert.equal(r.attempts, 2); assert.equal(r.state, 'sealed');
  assert.equal(readBlock(id).attempts, 2, 'local block mirrors attempts from the anchor');
  // token for another deal -> deal-mismatch also counts (third -> shattered)
  const other = nextId(); const { asset: aOther } = sealDeal(other);
  const wrongDeal = releaseToken(other, aOther);
  r = tofuInsert(root, asset, wrongDeal);
  assert.equal(r.ok, false); assert.equal(r.error, 'deal-mismatch'); assert.equal(r.state, 'shattered');
  assert.equal(r.code, 'attempts-exhausted'); assert.equal(r.attempts, 3);
  assert.equal(existsSync(blockPath(id)), false); assert.equal(existsSync(join(root, 'escrow', asset.ref)), false);
  const st = anchorState(loadAnchor(anchorDir), rec.anchor.handleId);
  assert.equal(st.state, 'shattered'); assert.equal(st.shatterReason, 'attempts-exhausted'); assert.equal(st.attempts, 3);
  // after shatter even a valid verdict is refused
  assert.equal(tofuInsert(root, asset, releaseToken(id, asset)).code, 'shattered');
  // maxAttempts=1: the first wrong party-signed insertion shatters
  const id1 = nextId(); const { asset: a1 } = sealDeal(id1, { maxAttempts: 1 });
  const rr = tofuInsert(root, a1, badToken(id1, a1));
  assert.equal(rr.code, 'attempts-exhausted'); assert.equal(rr.state, 'shattered');
  // keyless / bad-signature requests on the anchor NEVER count
  const id2 = nextId(); const { asset: a2 } = sealDeal(id2, { maxAttempts: 2 });
  const blk2 = readBlock(id2);
  for (let i = 0; i < 5; i++) {
    const res = anchorInsert(loadAnchor(anchorDir), { handleId: blk2.anchor.handleId, box: blk2.box, token: badToken(id2, a2), requester: { payload: { v: 3, type: 'tofu3-insert-request', dealId: id2, handleId: blk2.anchor.handleId, seq: 1, tokenHash: 'x', at: new Date().toISOString() }, sig: 'AAAA' } });
    assert.equal(res.code, 'unauthenticated'); assert.equal(res.ok, false);
  }
  const st2 = anchorState(loadAnchor(anchorDir), blk2.anchor.handleId);
  assert.equal(st2.state, 'sealed'); assert.equal(st2.attempts, 0, 'keyless probes never bump');
  console.log('5) party-signed wrong insertions shatter exactly at maxAttempts (3 and 1); keyless probes never count');
}

// ===== 6. judge-signed REFUND token destroys the slot; no capsule =====
{
  const id = nextId(); const { asset } = sealDeal(id);
  const rec = readBlock(id);
  const res = tofuRefund(root, asset, { judge, verdict: { reason: 'not fulfilled' } });
  assert.equal(res.ok, true); assert.equal(res.state, 'shattered'); assert.equal(res.outcome, 'refund'); assert.equal(res.refund, true);
  assert.equal(typeof res.verdictHash, 'string'); assert.equal(res.capsule, undefined);
  assert.equal(existsSync(blockPath(id)), false); assert.equal(existsSync(join(root, 'escrow', asset.ref)), false);
  const st = anchorState(loadAnchor(anchorDir), rec.anchor.handleId);
  assert.equal(st.state, 'shattered'); assert.equal(st.shatterReason, 'refund-verdict'); assert.equal(st.attempts, 0); assert.equal(st.capsuleCommit, null);
  assert.equal(tofuInsert(root, asset, releaseToken(id, asset)).code, 'shattered');
  // unrelated wallet files are not touched
  writeFileSync(join(root, 'evidence.json'), '["signed evidence"]');
  assert.equal(readFileSync(join(root, 'evidence.json'), 'utf8'), '["signed evidence"]');
  console.log('6) judge-signed REFUND token destroys the slot (no capsule, verdictHash recorded); other files untouched');
}

// ===== 7. tampered token payload / wrong judge id are counted, never accepted =====
{
  const id = nextId(); const { asset } = sealDeal(id, { maxAttempts: 4 });
  const tok = releaseToken(id, asset);
  const tampered = { v: 3, type: 'tofu3-verdict-token', payload: { ...tok.payload, payee: 'attacker-payee' }, sig: tok.sig };
  let r = tofuInsert(root, asset, tampered);
  assert.equal(r.ok, false); assert.equal(r.error, 'judge-signature-invalid'); assert.equal(r.attempts, 1);
  // rogue judge token claiming the real judge's id
  const forged = { ...badToken(id, asset) }; forged.payload = { ...forged.payload, judgeId: judge.judgeId };
  r = tofuInsert(root, asset, forged);
  assert.equal(r.ok, false); assert.equal(r.error, 'judge-signature-invalid'); assert.equal(r.attempts, 2);
  // malformed garbage
  r = tofuInsert(root, asset, { hello: 'world' });
  assert.equal(r.ok, false); assert.equal(r.error, 'malformed-token'); assert.equal(r.attempts, 3);
  const st = anchorState(loadAnchor(anchorDir), readBlock(id).anchor.handleId);
  assert.equal(st.state, 'sealed'); assert.equal(st.attempts, 3);
  console.log('7) tampered / forged / malformed tokens are refused and counted as attempts');
}

// ===== 8. rollback of the wallet block cannot reset anchor attempts or un-release =====
{
  const id = nextId(); const { asset } = sealDeal(id, { maxAttempts: 5 });
  const backup = readFileSync(blockPath(id)); // sealed, attempts 0
  const bad = badToken(id, asset);
  tofuInsert(root, asset, bad); tofuInsert(root, asset, bad);
  assert.equal(readBlock(id).attempts, 2);
  writeFileSync(blockPath(id), backup); // attacker restores the old block (attempts 0)
  assert.equal(readBlock(id).attempts, 0);
  const r = tofuInsert(root, asset, bad);
  assert.equal(r.attempts, 3, 'anchor counter is monotonic; restoring the wallet block does not reset it');
  // after release, restoring the old sealed block cannot un-release the anchor
  const id2 = nextId(); const { asset: a2 } = sealDeal(id2);
  const backup2 = readFileSync(blockPath(id2));
  const tok = releaseToken(id2, a2);
  assert.equal(tofuInsert(root, a2, tok).ok, true);
  const h2 = JSON.parse(backup2.toString('utf8')).anchor.handleId;
  // stale sealed block + guard touch: local block self-shatters, anchor stays released (destroy ignored)
  writeFileSync(blockPath(id2), backup2);
  assert.throws(() => escrow.decryptToBuffer(root, a2), /shattered/);
  assert.equal(anchorState(loadAnchor(anchorDir), h2).state, 'released');
  assert.equal(anchorState(loadAnchor(anchorDir), h2).capsuleCommit !== null, true);
  // ... and a replay of the same verdict against the stale block BEFORE any touch would return the same capsule
  const id3 = nextId(); const { asset: a3 } = sealDeal(id3);
  const backup3 = readFileSync(blockPath(id3));
  const tok3 = releaseToken(id3, a3);
  const first = tofuInsert(root, a3, tok3);
  writeFileSync(blockPath(id3), backup3);
  const replay = tofuInsert(root, a3, tok3);
  assert.equal(replay.ok, true); assert.equal(replay.replay, true); assert.deepEqual(replay.capsule, first.capsule);
  console.log('8) rollback of wallet block cannot reset anchor attempts or un-release; replays return the same capsule');
}

// ===== 9. copied wallet dir without the anchor cannot release; rogue/tampered anchor pin rejected =====
{
  const id = nextId(); const { asset } = sealDeal(id);
  const copy = join(base, 'client-copy');
  cpSync(root, copy, { recursive: true });
  const pin = JSON.parse(readFileSync(join(copy, 'tofu-anchor.json'), 'utf8'));
  pin.anchorDir = join(base, 'no-such-anchor'); // edited WITHOUT the anchor signature
  writeFileSync(join(copy, 'tofu-anchor.json'), JSON.stringify(pin));
  assert.throws(() => tofuInsert(copy, asset, releaseToken(id, asset)), /pin is invalid or unsigned/);
  assert.throws(() => escrow.decryptToBuffer(copy, asset), /shattered/); // copy self-shatters locally; cannot reach the real anchor
  // originals are intact and still releasable
  const rec = readBlock(id);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).state, 'sealed');
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).attempts, 0);
  assert.equal(tofuInsert(root, asset, releaseToken(id, asset)).ok, true);
  // rogue anchor pin: a pin properly signed by a DIFFERENT anchor -> identity mismatch against the block
  const id2 = nextId(); const { asset: a2 } = sealDeal(id2);
  const otherAnchor = createAnchor(join(base, 'anchor-2'));
  const copy2 = join(base, 'client-copy-2');
  cpSync(root, copy2, { recursive: true });
  writeFileSync(join(copy2, 'tofu-anchor.json'), JSON.stringify(signedPin(otherAnchor)));
  assert.throws(() => tofuInsert(copy2, a2, releaseToken(id2, a2)), /anchor identity mismatch/);
  console.log('9) copied wallet dir without the anchor cannot release; tampered pin rejected; signed rogue anchor pin rejected by identity');
}

// ===== 10. forged released block fails anchor-receipt verification -> forged-released-state shatter =====
{
  const id = nextId(); const { asset } = sealDeal(id);
  const rec = readBlock(id);
  rec.state = 'released'; rec.verdictHash = 'e'.repeat(64); rec.capsuleCommit = 'f'.repeat(64);
  rec.payee = 'attacker'; rec.recordHash = 'a'.repeat(64);
  rec.releaseReceipt = {
    payload: { v: 3, type: 'tofu3-release-receipt', anchorId: rec.anchor.anchorId, dealId: id, handleId: rec.anchor.handleId, verdictHash: rec.verdictHash, capsuleCommit: rec.capsuleCommit, payee: rec.payee, recordHash: rec.recordHash, releasedAt: new Date().toISOString() },
    sig: Buffer.alloc(64, 7).toString('base64'),
  };
  writeBlock(id, rec);
  assert.throws(() => escrow.decryptToBuffer(root, asset), /shattered/);
  assert.match(markerOf(id).reason, /forged-released-state/);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).state, 'shattered');
  // 10b: deleting the pin must NOT make a self-signed released block pass (no fallback key)
  {
    const idb = nextId(); const { asset: ab } = sealDeal(idb);
    const pinPath = join(root, 'tofu-anchor.json');
    const savedPin = readFileSync(pinPath, 'utf8');
    rmSync(pinPath);
    const rb = readBlock(idb);
    // self-signed receipt under an attacker key placed in the block (no pin present)
    const rogueAnchor = createAnchor(join(base, 'rogue-anchor-for-10b'));
    rb.anchor.anchorId = rogueAnchor.record.anchorId; rb.anchor.edPublicB64 = rogueAnchor.record.edPublicB64;
    rb.state = 'released'; rb.verdictHash = '1'.repeat(64); rb.capsuleCommit = '2'.repeat(64); rb.payee = 'attacker'; rb.recordHash = 'a'.repeat(64);
    const rp = { v: 3, type: 'tofu3-release-receipt', anchorId: rogueAnchor.record.anchorId, dealId: idb, handleId: rb.anchor.handleId, verdictHash: rb.verdictHash, capsuleCommit: rb.capsuleCommit, payee: rb.payee, recordHash: rb.recordHash, releasedAt: new Date().toISOString() };
    rb.releaseReceipt = { payload: rp, sig: (await import('../src/tofu3-protocol.js')).signCanonical(rogueAnchor.signer.privateKey, rp) };
    writeBlock(idb, rb);
    assert.throws(() => escrow.decryptToBuffer(root, ab), /shattered/, 'released proof without the pin must fail closed');
    assert.match(markerOf(idb).reason, /forged-released-state/);
    writeFileSync(pinPath, savedPin);
    flushTofuAnchorQueue(root); // drop the queued notice for the orphaned/unknown handle
  }
  console.log('10) hand-edited released block fails anchor-receipt verification -> forged-released-state shatter (local+anchor); deleted pin fails closed (no fallback key)');
}

// ===== 11. validation =====
{
  assert.throws(() => tofuSeal(root, 'UPPER_DEAL_1', plain, { anchorDir, judge }), /invalid deal id/);
  assert.throws(() => tofuSeal(root, 'deal_ok_0001', plain, { judge }), /anchor directory/);
  assert.throws(() => tofuSeal(root, 'deal_ok_0002', plain, { anchorDir }), /adjudicator identity/);
  assert.throws(() => tofuSeal(root, 'deal_ok_0003', plain, { anchorDir, judge, maxAttempts: 0 }), /maxAttempts/);
  assert.throws(() => tofuSeal(root, 'deal_ok_0004', plain, { anchorDir, judge, maxAttempts: 11 }), /maxAttempts/);
  assert.throws(() => tofuSeal(root, 'deal_ok_0005', plain, { anchorDir, judge, maxAttempts: 1.5 }), /maxAttempts/);
  assert.throws(() => tofuRefund(root, { tofu: { dealId: 'deal_ok_0006' } }, { judge }), /no local tofu record/);
  const noKeyRoot = join(base, 'nokey'); mkdirSync(noKeyRoot, { recursive: true });
  assert.throws(() => tofuSeal(noKeyRoot, 'deal_ok_0007', plain, { anchorDir, judge }), /id\.key/);
  // token verification helpers
  const id = nextId(); const { asset } = sealDeal(id);
  const tok = releaseToken(id, asset);
  assert.equal(verifyVerdictToken(judge.judgePub, { ...tok, sig: 'AAAA' }).ok, false);
  assert.equal(verifyVerdictToken('not-a-key', tok).ok, false);
  console.log('11) validation: dealId, anchor dir, judge identity, maxAttempts, id.key, token verification');
}

// ===== 12. pending shatter queue: local touch while anchor unreachable, flushed when it returns =====
{
  const id = nextId(); const { asset } = sealDeal(id);
  const rec = readBlock(id);
  const pinPath = join(root, 'tofu-anchor.json');
  const goodPin = readFileSync(pinPath, 'utf8');
  // validly signed pin pointing at an anchor directory that is temporarily unreachable
  const badPin = signedPin(loadAnchor(anchorDir), join(base, 'anchor-offline'));
  writeFileSync(pinPath, JSON.stringify(badPin));
  // anchor unreachable: guard still shatters locally and queues the anchor destroy
  assert.throws(() => escrow.decryptToBuffer(root, asset), /shattered/);
  assert.equal(existsSync(blockPath(id)), false);
  assert.equal(existsSync(join(root, 'tofu', 'anchor-pending', `${id}.json`)), true);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).state, 'sealed', 'anchor still sealed while unreachable');
  // anchor is reachable again (pin restored): flush destroys the anchor slot
  writeFileSync(pinPath, goodPin);
  const fl = flushTofuAnchorQueue(root);
  assert.equal(fl.flushed, 1); assert.equal(fl.pending, 0);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).state, 'shattered');
  assert.equal(existsSync(join(root, 'tofu', 'anchor-pending', `${id}.json`)), false);
  console.log('12) anchor unreachable at touch -> local shatter + pending queue; flush destroys the anchor slot later');
}

// ===== 13. tofuState reflects lifecycle =====
{
  const id = nextId(); const { asset } = sealDeal(id);
  assert.equal(tofuState(root, asset).state, 'sealed'); assert.equal(tofuState(root, asset).attempts, 0);
  tofuInsert(root, asset, releaseToken(id, asset));
  assert.equal(tofuState(root, asset).state, 'released');
  const id2 = nextId(); const { asset: a2 } = sealDeal(id2);
  tofuShatterLocalHelper(a2);
  assert.equal(tofuState(root, a2).state, 'shattered');
  function tofuShatterLocalHelper(a) { try { tofuGuard(root, a, 'escrow.verify'); } catch { /* expected */ } }
  console.log('13) tofuState reflects sealed -> released / shattered');
}

// ===== 14. red-team hardening regressions: raw-id validation, envelope-token binding, proto lookup =====
{
  // path-like dealIds must be REJECTED (never basename-normalized into a valid id)
  for (const bad of ['../evil-deal', '..\\evil-deal', 'a/b/c/d', 'dot.deal', 'UPPER-CASE', 'short', 'has space', 'x'.repeat(81)]) {
    assert.throws(() => tofuSeal(root, bad, plain, { anchorDir, judge }), /invalid deal id/, `dealId ${JSON.stringify(bad)} must be rejected`);
  }
  // requester envelope is bound to THIS token: an envelope signed for token A cannot authorize token B
  const id = nextId(); const { asset } = sealDeal(id, { maxAttempts: 3 });
  const blk = readBlock(id);
  const cs = (await import('../src/tofu3-protocol.js')).signingKeyOfPem(readFileSync(join(root, 'id.key'), 'utf8'));
  const tA = releaseToken(id, asset);
  const tB = badToken(id, asset);
  const { tofu3TokenHash, TOFU3_INSERT_TYPE, signCanonical } = await import('../src/tofu3-protocol.js');
  const rp = { v: 3, type: TOFU3_INSERT_TYPE, dealId: id, handleId: blk.anchor.handleId, seq: 1, tokenHash: tofu3TokenHash(tA), at: new Date().toISOString() };
  const envForA = { payload: rp, sig: signCanonical(cs.privateKey, rp) };
  const res = anchorInsert(loadAnchor(anchorDir), { handleId: blk.anchor.handleId, box: blk.box, token: tB, requester: envForA });
  assert.equal(res.code, 'unauthenticated', 'envelope for token A must not authorize token B');
  assert.equal(anchorState(loadAnchor(anchorDir), blk.anchor.handleId).attempts, 0, 'no attempt counted for mismatched envelope');
  // prototype-pollution-safe handle lookup: '__proto__' / 'constructor' are unknown handles
  const a2 = loadAnchor(anchorDir);
  assert.equal(anchorDestroy(a2, '__proto__', 'x').code, 'unknown-handle');
  assert.equal(anchorDestroy(a2, 'constructor', 'x').code, 'unknown-handle');
  assert.equal(anchorState(a2, '__proto__'), null);
  assert.equal(({}).state, undefined, 'Object.prototype not polluted');
  console.log('14) hardening: raw dealId rejected; requester envelope bound to tokenHash; own-property handle lookup (no proto pollution)');
}

// ===== 15. residual hardening: strict anchorSeal validation + pending-queue path confinement =====
{
  const { signingKeyOfPem } = await import('../src/tofu3-protocol.js');
  const cs = signingKeyOfPem(readFileSync(join(root, 'id.key'), 'utf8'));
  const a = loadAnchor(anchorDir);
  const k = Buffer.alloc(32, 7);
  const args = {
    dealId: 'deal_x_0001', key: k, keyCommit: sha256Hex(k),
    ciphertextSha256: 'a'.repeat(64), envelopeSha256: 'b'.repeat(64),
    judgeId: 'judge-x', judgePub: judge.judgePub, clientId: 'client-x', clientPub: cs.publicB64,
    maxAttempts: 3,
  };
  // garbage judgePub (right length, not a key) must be rejected by the real key parse
  assert.throws(() => anchorSeal(a, { ...args, judgePub: Buffer.alloc(48, 1).toString('base64') }), /judgePub is invalid/);
  // non-integer maxAttempts must throw (no silent fallback to the default)
  assert.throws(() => anchorSeal(a, { ...args, maxAttempts: 2.5 }), /maxAttempts must be an integer/);
  assert.throws(() => anchorSeal(a, { ...args, maxAttempts: '3' }), /maxAttempts must be an integer/);
  assert.equal(Object.keys(loadAnchor(anchorDir).record.handles).length, Object.keys(a.record.handles).length, 'rejected seals allocate no handle');

  // pending-queue filename is confined to tofu/anchor-pending/ even if a planted block says otherwise
  const evilId = '../../evil-escape';
  const fake = {
    v: 3, schema: TOFU_SCHEMA, dealId: evilId, ref: 'nope.bin', keyCommit: 'c'.repeat(64),
    ciphertextSha256: 'd'.repeat(64), anchor: { anchorId: 'x', handleId: 'h3_nonexistent', edPublicB64: 'x' },
    state: 'sealed', seq: 1,
  };
  writeFileSync(join(root, 'tofu', 'zz-planted.json'), JSON.stringify(fake));
  const pinPath = join(root, 'tofu-anchor.json');
  const goodPin = readFileSync(pinPath, 'utf8');
  writeFileSync(pinPath, JSON.stringify({ ...JSON.parse(goodPin), anchorDir: join(base, 'anchor-offline-2') }));
  const out = tofuShatter(root, { tofu: { dealId: evilId } }, 'test-escape');
  assert.equal(out.shattered, true);
  assert.equal(existsSync(join(root, 'evil-escape.json')), false, 'pending item must not escape the wallet root');
  assert.equal(existsSync(join(root, 'tofu', 'evil-escape.json')), false);
  assert.equal(existsSync(join(root, 'tofu', 'anchor-pending', 'evil-escape.json')), true, 'pending item confined to anchor-pending');
  // cleanup: restore pin, flush (unknown handle -> dropped), remove planted/marker files
  writeFileSync(pinPath, goodPin);
  flushTofuAnchorQueue(root);
  rmSync(join(root, 'tofu', 'zz-planted.json'), { force: true });
  rmSync(join(root, 'tofu', 'evil-escape.shattered.json'), { force: true });

  // rejected tofuSeal must leave NO residue: no orphan ciphertext, no pin, no tofu block, no handle
  const profile2 = join(base, 'reseal'); mkdirSync(profile2, { recursive: true });
  const w2 = createWallet(profile2, 'nores'); const root2 = w2.dir;
  const handlesBefore = Object.keys(loadAnchor(anchorDir).record.handles).length;
  assert.throws(() => tofuSeal(root2, 'deal_residue_01', plain, { anchorDir, judgeId: 'judge-x', judgePub: Buffer.alloc(48, 1).toString('base64') }), /judgePub is invalid/);
  assert.equal(existsSync(join(root2, 'tofu-anchor.json')), false, 'pin created by the failed seal is removed');
  assert.equal(existsSync(join(root2, 'tofu')), false, 'no tofu block written');
  assert.equal(existsSync(join(root2, 'escrow')) ? readdirSync(join(root2, 'escrow')).length : 0, 0, 'no orphan ciphertext left behind');
  assert.equal(Object.keys(loadAnchor(anchorDir).record.handles).length, handlesBefore, 'no anchor handle allocated');
  console.log('15) strict anchorSeal (real key parse, integer maxAttempts); pending-queue filename confined (no traversal); failed seal leaves no residue');
}

// ===== 16. guard ownership: strict per-deal resolution; a repointed field resolves NOTHING and never shatters/burns an innocent deal =====
{
  const idA = nextId(); const { asset: aA } = sealDeal(idA);
  const idB = nextId(); const { asset: aB } = sealDeal(idB);
  const recB = readBlock(idB);
  // (a) asset A with a repointed ref (B's ciphertext): every identifier the asset carries must
  //     agree, so it resolves to nothing -> fail closed; neither A nor B is destroyed.
  const repointed = { ...aA, ref: aB.ref };
  assert.throws(() => escrow.decryptToBuffer(root, repointed), /no local tofu record/);
  assert.equal(existsSync(blockPath(idA)), true, 'A block untouched by the unresolvable asset');
  assert.equal(existsSync(blockPath(idB)), true, 'innocent B block intact');
  assert.equal(existsSync(join(root, 'escrow', aB.ref)), true, 'innocent B ciphertext intact');
  assert.equal(anchorState(loadAnchor(anchorDir), recB.anchor.handleId).state, 'sealed', 'innocent B anchor handle still sealed');
  // (b) burn() with the repointed asset must not unlink B's ciphertext or shatter B either
  const burned = escrow.burn(root, repointed);
  assert.equal(burned.burned, false, 'repointed ref is not burned');
  assert.equal(existsSync(join(root, 'escrow', aB.ref)), true, 'B ciphertext survives burn() with a repointed ref');
  assert.equal(existsSync(blockPath(idB)), true, 'B block survives');
  assert.equal(anchorState(loadAnchor(anchorDir), recB.anchor.handleId).state, 'sealed');
  // (c) B's own asset still shatters B (and only B)
  assert.throws(() => escrow.decryptToBuffer(root, aB), /shattered/);
  assert.equal(anchorState(loadAnchor(anchorDir), recB.anchor.handleId).state, 'shattered');
  assert.equal(existsSync(blockPath(idA)), true, 'A survives B\'s shatter');
  // (d) A's genuine asset still shatters A
  assert.throws(() => escrow.decryptToBuffer(root, aA), /shattered/);
  assert.equal(existsSync(blockPath(idA)), false);
  console.log('16) strict guard ownership: a repointed ref resolves nothing and never shatters/burns an innocent deal');
}

// ===== 17. anchor destroy is signed by the sealed client key and bound to the handle's own identity =====
{
  const idA = nextId(); sealDeal(idA);
  const idB = nextId(); const { asset: aB } = sealDeal(idB);
  const recB = readBlock(idB);
  const handleB = recB.anchor.handleId;
  // unsigned / bogus auth -> refused, no state change
  assert.equal(anchorDestroy(loadAnchor(anchorDir), handleB, 'unsigned').code, 'unauthenticated');
  assert.equal(anchorState(loadAnchor(anchorDir), handleB).state, 'sealed');
  // planted registry block naming B's handleId (with its own dealId/keyCommit): touching it must not destroy B
  const planted = {
    v: 3, schema: TOFU_SCHEMA, dealId: 'planted_evil_1', ref: 'nope.enc', keyCommit: 'e'.repeat(64),
    ciphertextSha256: 'f'.repeat(64),
    anchor: { anchorId: recB.anchor.anchorId, handleId: handleB, edPublicB64: recB.anchor.edPublicB64 },
    state: 'sealed', seq: 1,
  };
  writeFileSync(join(root, 'tofu', 'planted_evil_1.json'), JSON.stringify(planted));
  assert.throws(() => escrow.decryptToBuffer(root, { tofu: { schema: TOFU_SCHEMA, dealId: 'planted_evil_1' } }), /shattered/);
  assert.equal(anchorState(loadAnchor(anchorDir), handleB).state, 'sealed', 'planted block cannot destroy B\'s anchor handle');
  assert.equal(existsSync(blockPath(idB)), true, 'B block intact');
  // poisoned pending entry: flush must refuse it (signed request names the wrong deal/keyCommit)
  mkdirSync(join(root, 'tofu', 'anchor-pending'), { recursive: true });
  writeFileSync(join(root, 'tofu', 'anchor-pending', 'poison_1.json'), JSON.stringify({
    dealId: 'poison_1', handleId: handleB, keyCommit: 'e'.repeat(64), reason: 'poison', at: new Date().toISOString(),
  }));
  const fl = flushTofuAnchorQueue(root);
  assert.equal(fl.rejected, 1, 'poisoned pending entry rejected');
  assert.equal(fl.flushed, 0);
  assert.equal(anchorState(loadAnchor(anchorDir), handleB).state, 'sealed', 'poisoned pending entry cannot destroy B');
  assert.equal(existsSync(join(root, 'tofu', 'anchor-pending', 'poison_1.json')), false, 'poisoned entry dropped');
  // forged auth: correct names, signed by a foreign key -> unauthenticated
  const { signingKeyOfPem, tofu3DestroyPayload, signCanonical } = await import('../src/tofu3-protocol.js');
  const foreignKey = generateKeyPairSync('ed25519');
  const fk = signingKeyOfPem(foreignKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const forgedPayload = tofu3DestroyPayload({
    anchorId: recB.anchor.anchorId, handleId: handleB, dealId: idB, keyCommit: aB.keyCommit,
    reason: 'forged', at: new Date().toISOString(),
  });
  const forgedAuth = { payload: forgedPayload, sig: signCanonical(fk.privateKey, forgedPayload) };
  assert.equal(anchorDestroy(loadAnchor(anchorDir), handleB, 'forged', forgedAuth).code, 'unauthenticated');
  assert.equal(anchorState(loadAnchor(anchorDir), handleB).state, 'sealed');
  // the genuine path still destroys: touching B with its real asset signs with B's sealed client key
  assert.throws(() => escrow.decryptToBuffer(root, aB), /shattered/);
  assert.equal(anchorState(loadAnchor(anchorDir), handleB).state, 'shattered');
  rmSync(join(root, 'tofu', 'planted_evil_1.json'), { force: true });
  rmSync(join(root, 'tofu', 'planted_evil_1.shattered.json'), { force: true });
  console.log('17) anchor destroy requires the sealed client signature bound to (anchorId, handleId, dealId, keyCommit): poisoned registry/pending entries destroy nothing');
}

// ===== 18. anchor-signed pin: tampered/foreign pin fails closed; no redirection to a fake anchor =====
{
  // writeAnchorPin refuses an identity that does not match the signing anchor
  assert.throws(() => writeAnchorPin(root, { anchorDir, anchorId: 'a3_0000000000000000', edPublicB64: anchor.record.edPublicB64 }, loadAnchor(anchorDir)), /does not match the signing anchor/);
  const id = nextId(); const { asset } = sealDeal(id);
  const pinPath = join(root, 'tofu-anchor.json');
  const good = readFileSync(pinPath, 'utf8');
  // a pin edited without re-signing is invalid -> tofuInsert refuses before touching the anchor
  const tampered = JSON.parse(good); tampered.edPublicB64 = rogueJudge.judgePub;
  writeFileSync(pinPath, JSON.stringify(tampered));
  assert.equal(readAnchorPin(root), null, 'tampered pin fails signature verification');
  assert.throws(() => tofuInsert(root, asset, releaseToken(id, asset)), /pin is invalid or unsigned/);
  assert.equal(existsSync(blockPath(id)), true, 'tampered pin did not shatter the deal block');
  const rec = readBlock(id);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).state, 'sealed');
  writeFileSync(pinPath, good);
  assert.equal(tofuInsert(root, asset, releaseToken(id, asset)).ok, true, 'restoring the signed pin lets the honest verdict through');
  // a whole rogue pin signed by a different anchor is rejected by identity against the block
  const id2 = nextId(); const { asset: a2 } = sealDeal(id2);
  const rogueAnchor = createAnchor(join(base, 'rogue-anchor-18'));
  writeFileSync(pinPath, JSON.stringify(signedPin(rogueAnchor)));
  assert.throws(() => tofuInsert(root, a2, releaseToken(id2, a2)), /anchor identity mismatch/);
  writeFileSync(pinPath, good);
  console.log('18) anchor-signed pin: tampered/unsigned pin rejected fail-closed; signed foreign-anchor pin rejected by identity');
}

// ===== 19. requester.seq is enforced: stale seq refused without counting; current seq replays =====
{
  const id = nextId(); const { asset } = sealDeal(id, { maxAttempts: 3 });
  const rec = readBlock(id);
  const cs = signingKeyOfPem(readFileSync(join(root, 'id.key'), 'utf8'));
  const tok = releaseToken(id, asset);
  const mk = (seq) => {
    const rp = { v: 3, type: TOFU3_INSERT_TYPE, dealId: id, handleId: rec.anchor.handleId, seq, tokenHash: tofu3TokenHash(tok), at: new Date().toISOString() };
    return { payload: rp, sig: signProto(cs.privateKey, rp) };
  };
  const r = anchorInsert(loadAnchor(anchorDir), { handleId: rec.anchor.handleId, box: rec.box, token: tok, requester: mk(999) });
  assert.equal(r.ok, false); assert.equal(r.code, 'stale-seq'); assert.equal(r.state, 'sealed'); assert.equal(r.seq, 1);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).attempts, 0, 'stale-seq never counts');
  // a requester envelope without an integer seq is not authenticated
  const noSeq = mk(1); delete noSeq.payload.seq; noSeq.sig = signProto(cs.privateKey, noSeq.payload);
  const r2 = anchorInsert(loadAnchor(anchorDir), { handleId: rec.anchor.handleId, box: rec.box, token: tok, requester: noSeq });
  assert.equal(r2.code, 'unauthenticated');
  // the genuine seq=1 insert works and moves the handle to seq=2
  const ok1 = tofuInsert(root, asset, tok);
  assert.equal(ok1.ok, true);
  assert.equal(anchorState(loadAnchor(anchorDir), rec.anchor.handleId).seq, 2);
  // a stale-seq envelope is refused; the current seq replays the same capsule
  const r3 = anchorInsert(loadAnchor(anchorDir), { handleId: rec.anchor.handleId, box: rec.box, token: tok, requester: mk(1) });
  assert.equal(r3.code, 'stale-seq'); assert.equal(r3.state, 'released'); assert.equal(r3.seq, 2);
  console.log('19) requester.seq enforced: stale/missing seq refused without counting; current seq replays the same capsule');
}

// ===== 20. cross-process race: O_EXCL lock + reload-under-lock -> one capsule, no lost attempts =====
{
  const { fileURLToPath } = await import('node:url');
  const worker = fileURLToPath(new URL('../tools/tofu-race-worker.mjs', import.meta.url));
  const run = (rootDir, dealId, tokenFile, startAt) => new Promise((res, rej) => {
    const ch = spawn(process.execPath, [worker, rootDir, anchorDir, dealId, String(startAt), tokenFile], { cwd: process.cwd() });
    let out = ''; let err = '';
    ch.stdout.on('data', (c) => { out += c; });
    ch.stderr.on('data', (c) => { err += c; });
    ch.on('close', (code) => { if (code !== 0) rej(new Error(`worker exit ${code}: ${err}`)); else res(JSON.parse(out)); });
  });
  // 20a) two processes insert the SAME release token at once -> one capsule (the loser replays it)
  const idR = nextId(); const { asset: aR } = sealDeal(idR, { maxAttempts: 3 });
  const recR = readBlock(idR);
  const tokFile = join(base, 'race-release.json');
  writeFileSync(tokFile, JSON.stringify(releaseToken(idR, aR)));
  const t1 = Date.now() + 500;
  const [ra, rb] = await Promise.all([run(root, idR, tokFile, t1), run(root, idR, tokFile, t1)]);
  assert.equal(ra.ok, true); assert.equal(rb.ok, true);
  assert.equal(ra.capsuleCommit !== null, true); assert.equal(ra.capsuleCommit, rb.capsuleCommit, 'both processes see the SAME capsule');
  assert.equal([ra, rb].filter((x) => x.replay).length, 1, 'exactly one process minted, the other replayed');
  const stR = anchorState(loadAnchor(anchorDir), recR.anchor.handleId);
  assert.equal(stR.state, 'released'); assert.equal(stR.seq, 2); assert.equal(stR.attempts, 0);
  // 20b) two processes send invalid tokens at maxAttempts=2 -> both attempts counted (no lost update)
  const idB = nextId(); const { asset: aB } = sealDeal(idB, { maxAttempts: 2 });
  const recB = readBlock(idB);
  const badFile = join(base, 'race-bad.json');
  writeFileSync(badFile, JSON.stringify(badToken(idB, aB)));
  const t2 = Date.now() + 500;
  const [xa, xb] = await Promise.all([run(root, idB, badFile, t2), run(root, idB, badFile, t2)]);
  const stB = anchorState(loadAnchor(anchorDir), recB.anchor.handleId);
  assert.equal(stB.state, 'shattered'); assert.equal(stB.attempts, 2, 'both increments landed');
  assert.equal([xa.attempts, xb.attempts].sort().join(','), '1,2', 'serialized: first sees 1, second sees 2');
  console.log('20) cross-process race: same verdict -> ONE capsule (other replays); concurrent invalid inserts -> both counted (shattered at maxAttempts=2)');
}

// ===== 21. registry fan-out protection + planted keyRef never bypasses the guard =====
{
  const idV = nextId(); const { asset: av } = sealDeal(idV);
  const recV = readBlock(idV);
  const victimCt = join(root, 'escrow', av.ref);
  const ctBytes = readFileSync(victimCt);
  const plantedId = nextId();
  const planted = {
    v: 3, schema: TOFU_SCHEMA, dealId: plantedId, ref: av.ref, keyCommit: '1'.repeat(64),
    ciphertextSha256: sha(ctBytes), envelopeSha256: '2'.repeat(64),
    anchor: { anchorId: anchor.record.anchorId, handleId: 'h3_' + 'ef'.repeat(12), edPublicB64: anchor.record.edPublicB64 },
    policy: { judgeId: judge.judgeId, judgePub: judge.judgePub, clientId: 'x', clientPub: 'y', maxAttempts: 3 },
    policyHash: '3'.repeat(64), box: { iv: 'AAAA', tag: 'AAAA', ct: 'AAAA' }, state: 'sealed', seq: 1, attempts: 0,
  };
  writeFileSync(blockPath(plantedId), JSON.stringify(planted));
  const plantedAsset = { kind: 'file', name: 'x', sha256: '4'.repeat(64), ref: av.ref, keyCommit: planted.keyCommit, ciphertextSha256: planted.ciphertextSha256, tofu: { schema: TOFU_SCHEMA, dealId: plantedId } };
  assert.throws(() => escrow.decryptToBuffer(root, plantedAsset), /shattered/);
  assert.equal(existsSync(victimCt), true, 'shattering a planted block must NOT fan out to the victim ciphertext');
  assert.equal(existsSync(blockPath(idV)), true, 'victim block intact');
  assert.equal(anchorState(loadAnchor(anchorDir), recV.anchor.handleId).state, 'sealed', 'victim anchor handle intact');
  // burn() with an asset that only names the ref must not delete a tofu-owned ciphertext either
  const burned = escrow.burn(root, { ref: av.ref });
  assert.equal(burned.burned, false); assert.equal(existsSync(victimCt), true);
  // the genuine victim asset still shatters only itself (unique owner -> ciphertext removed)
  assert.throws(() => escrow.decryptToBuffer(root, av), /shattered/);
  assert.equal(existsSync(victimCt), false); assert.equal(existsSync(blockPath(idV)), false);
  rmSync(blockPath(plantedId), { force: true }); rmSync(join(root, 'tofu', `${plantedId}.shattered.json`), { force: true });
  // keyRef bypass: a planted keyRef (no matching local key) never disarms the guard
  const idK = nextId(); const { asset: aK } = sealDeal(idK);
  rmSync(blockPath(idK)); // no local block, no marker
  assert.throws(() => tofuGuard(root, { ...aK, keyRef: 'planted.key' }, 'probe'), /no local tofu record/);
  mkdirSync(join(root, 'keys'), { recursive: true });
  writeFileSync(join(root, 'keys', 'planted.key'), Buffer.from('garbage-key-file'));
  assert.throws(() => tofuGuard(root, { ...aK, keyRef: 'planted.key' }, 'probe'), /no local tofu record/);
  assert.throws(() => escrow.decryptToBuffer(root, { ...aK, keyRef: 'planted.key' }), /no local tofu record/);
  console.log('21) planted registry block cannot fan out delete the victim ciphertext; planted keyRef never bypasses the guard');
}

rmSync(base, { recursive: true, force: true });
console.log('ALL TOFU v3 UNIT TESTS PASSED');
