// LogiDeal Tofu v3 — Local Noise Anchor (LNA), software reference model.
//
// WHAT THIS IS (honest): a local, offline, single-block trust anchor. It is the ONE place that
//   (1) owns the device-unique noise root (rootKey is derived from 64 bytes of local noise and is
//       never written into the wallet directory),
//       (2) performs the single lawful transition sealed -> released when — and only when — a
//       verdict token signed by the pinned adjudicator key (judgePub) is inserted, and
//       (3) keeps the per-deal state machine (attempts / consumed / destroyed) monotonic.
//
// PROTOTYPE BOUNDARY: here the anchor state lives in `anchorDir/anchor.json` (a separate local
// directory, NOT the wallet directory). That file stands in for a hardware root of trust:
//   - production mapping: TPM 2.0 NV index (monotonic state/attempts) + sealed blob under the
//     storage root key, or a Secure Enclave / OS keystore key that never exports, or a PUF.
// In the prototype an attacker who can read BOTH the wallet dir and the anchor dir owns the root
// key and can open everything. That is the same "root on the host" boundary every local-first
// design has; it is stated in every document and is not hidden.
//
// "NOISE": provisioning draws the device noise root from the local CSPRNG (production: TRNG /
// PUF / TPM primary seed). The box key is HKDF(rootKey, nonce) — a copy of the wallet directory
// alone contains only ciphertext and a public policy, never anything that can derive rootKey.
//
// "BUTTERFLY": EVERY state transition is bound into an authenticated measurement: the box AAD,
// the policy hash and the monotonic handle are all covered. Changing one bit anywhere (box, AAD,
// policy, token, receipt) avalanches into an AEAD/Ed25519 failure and is treated as tamper:
// sealed -> shattered at once. The state machine has a single absorbing catastrophe: a governed
// number of wrong party-signed insertions (maxAttempts, small) or ONE unauthorized touch ends the
// deal irreversibly.
import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, generateKeyPairSync, hkdfSync, randomBytes,
} from 'node:crypto';
import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createCapsule, capsuleCommit, x25519PublicFromB64, sha256Hex, fileKeyAad } from './filekey.js';
import { canonicalize } from './canonical.js';
import {
  TOFU3_ANCHOR_SCHEMA, TOFU3_TOKEN_TYPE, TOFU3_INSERT_TYPE, TOFU3_DESTROY_TYPE, TOFU3_PIN_TYPE, TOFU3_MAX_ATTEMPTS_LIMIT,
  TOFU3_DEFAULT_MAX_ATTEMPTS, TOFU3_RECEIPT_TYPE, publicKeyB64Of, signingKeyOfPem,
  signCanonical, verifyCanonical, tofu3TokenHash, tofu3ReleaseReceiptPayload, tofu3PinPayload, isHex64, isIso,
} from './tofu3-protocol.js';

const IV_LEN = 12;
const TAG_LEN = 16;
const nowIso = () => new Date().toISOString();
const anchorPath = (dir) => join(dir, 'anchor.json');
const BOX_DOMAIN = 'logideal/tofu3/box/v1';

function isPlainObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
// Own-property lookup only: attacker-supplied ids like '__proto__' / 'constructor' must never
// reach Object.prototype.
function ownGet(handles, id) {
  return handles && Object.prototype.hasOwnProperty.call(handles, id) ? handles[id] : null;
}

function renameWithRetry(from, to) {
  for (let i = 0; ; i++) {
    try { renameSync(from, to); return; } catch (e) {
      if (i >= 7 || !['EPERM', 'EACCES', 'EBUSY'].includes(e?.code)) { try { unlinkSync(from); } catch { /* ignore */ } throw e; }
      try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10 * (i + 1)); } catch { /* ignore */ }
    }
  }
}

// Crash-durable replace: write tmp -> fsync(file) -> rename -> fsync(dir, best effort). Without
// the file fsync a power loss right after the rename can leave a zero-length anchor/handle file.
function writeDurable(p, data, mode = 0o600) {
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const fd = openSync(tmp, 'w', mode);
  try {
    writeSync(fd, buf, 0, buf.length, 0);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameWithRetry(tmp, p);
  try {
    const dfd = openSync(dirname(p), 'r');
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } catch { /* directory fsync not supported on this platform: rename is still atomic */ }
}

function saveAnchor(anchor) {
  const p = anchorPath(anchor.dir);
  writeDurable(p, JSON.stringify(anchor.record, null, 2), 0o600);
  return p;
}

// ===== cross-process serialization (O_EXCL lock + reload-under-lock) =====
// anchor.json is a read-modify-write file. Without a cross-process lock two processes that both
// loaded the same `sealed` snapshot can each open the box and mint two different capsules for
// the same verdict token (and overwrite each other's attempt counter / seq). Every mutating
// anchor transition therefore takes an exclusive lock file, RE-READS the persisted state while
// holding it, and writes back from that fresh state. A lock left behind by a crashed process is
// broken only if its pid is dead or it is older than LOCK_STALE_MS.
const LOCK_WAIT_MS = 8000;
const LOCK_STALE_MS = 15000;
const lockPathOf = (dir) => join(dir, 'anchor.lock');

function sleepSync(ms) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* ignore */ }
}
function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e?.code === 'EPERM'; }
}

function acquireAnchorLock(dir) {
  mkdirSync(dir, { recursive: true });
  const lp = lockPathOf(dir);
  const token = `${process.pid}.${randomBytes(8).toString('hex')}`;
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      const fd = openSync(lp, 'wx', 0o600); // O_CREAT | O_EXCL: exactly one process wins
      try { writeSync(fd, JSON.stringify({ pid: process.pid, token, at: Date.now() })); } finally { closeSync(fd); }
      return { path: lp, token };
    } catch (e) {
      if (e?.code !== 'EEXIST') throw e;
    }
    try {
      const st = statSync(lp);
      let stale = Date.now() - st.mtimeMs > LOCK_STALE_MS;
      if (!stale) {
        try {
          const body = JSON.parse(readFileSync(lp, 'utf8'));
          if (Number.isInteger(body?.pid) && !pidAlive(body.pid)) stale = true;
        } catch { stale = Date.now() - st.mtimeMs > 1000; }
      }
      if (stale) { try { unlinkSync(lp); } catch { /* another waiter won */ } continue; }
    } catch { continue; } // lock vanished between EEXIST and stat: retry immediately
    if (Date.now() > deadline) throw new Error('tofu3 anchor is busy: lock held by another process');
    sleepSync(4 + Math.floor(Math.random() * 8));
  }
}

function releaseAnchorLock(lock) {
  try {
    if (!lock?.path) return;
    const body = JSON.parse(readFileSync(lock.path, 'utf8'));
    if (body?.token === lock.token) unlinkSync(lock.path);
  } catch { /* lock already gone */ }
}

function withAnchorLock(anchor, fn) {
  const lock = acquireAnchorLock(anchor.dir);
  try {
    // Reload under the lock: a stale in-memory snapshot must never be written back.
    const fresh = loadAnchor(anchor.dir);
    anchor.record = fresh.record;
    anchor.signer = fresh.signer;
    return fn();
  } finally {
    releaseAnchorLock(lock);
  }
}

function publicRecord(anchor) {
  const r = anchor.record;
  return { v: r.v, schema: r.schema, anchorId: r.anchorId, edPublicB64: r.edPublicB64, createdAt: r.createdAt };
}

/** Create (or open) the local anchor. The noise root is drawn once at provisioning. */
export function createAnchor(dir) {
  if (!dir) throw new Error('createAnchor requires a directory (the anchor lives outside the wallet directory)');
  const abs = resolve(String(dir));
  mkdirSync(abs, { recursive: true });
  const p = anchorPath(abs);
  if (!existsSync(p)) {
    const ed = generateKeyPairSync('ed25519');
    const edPublicB64 = publicKeyB64Of(ed.publicKey);
    const anchorId = 'a3_' + sha256Hex(Buffer.from(edPublicB64, 'base64')).slice(0, 16);
    // Local noise root: 64 bytes of fresh entropy, consumed once to derive rootKey, never stored.
    const noise = randomBytes(64);
    const rootKey = Buffer.from(hkdfSync('sha256', noise, Buffer.from(anchorId, 'utf8'), Buffer.from('logideal/tofu3/root/v1', 'utf8'), 32));
    noise.fill(0);
    const record = {
      v: 3, schema: TOFU3_ANCHOR_SCHEMA, anchorId, edPublicB64,
      edPrivatePem: ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      rootKeyB64: rootKey.toString('base64'),
      createdAt: nowIso(), handles: {},
    };
    rootKey.fill(0);
    writeDurable(p, JSON.stringify(record, null, 2), 0o600);
  }
  return loadAnchor(abs);
}

export function loadAnchor(dir) {
  const abs = resolve(String(dir));
  const p = anchorPath(abs);
  if (!existsSync(p)) throw new Error(`tofu3 anchor not found at ${abs}`);
  let record;
  try { record = JSON.parse(readFileSync(p, 'utf8')); } catch { throw new Error('tofu3 anchor file is not valid JSON'); }
  if (!record || record.v !== 3 || record.schema !== TOFU3_ANCHOR_SCHEMA || !record.anchorId || !record.rootKeyB64 || !record.edPrivatePem) {
    throw new Error('tofu3 anchor file is invalid');
  }
  return { dir: abs, record, signer: signingKeyOfPem(record.edPrivatePem) };
}

export function anchorPublicInfo(anchor) {
  return { v: 3, protocol: TOFU3_ANCHOR_SCHEMA, ...publicRecord(anchor), handleCount: Object.keys(anchor.record.handles || {}).length };
}

/**
 * Pin the anchor identity + location in the wallet root (tofu-anchor.json).
 * The pin is SIGNED by the anchor's Ed25519 key over {v, type, anchorDir, anchorId, edPublicB64,
 * at}; readAnchorPin() verifies that signature, so editing the pin in the wallet directory
 * (swapping anchorDir / anchorId / edPublicB64) yields an invalid pin that fails closed.
 */
export function writeAnchorPin(root, { anchorDir, anchorId, edPublicB64 }, anchor = null) {
  if (!anchor || !anchor.signer || !anchor.signer.privateKey) {
    throw new Error('writeAnchorPin requires the anchor signer (anchor-signed pin)');
  }
  const abs = resolve(String(anchorDir));
  if (anchorId !== anchor.record.anchorId || edPublicB64 !== anchor.record.edPublicB64) {
    throw new Error('writeAnchorPin: pin identity does not match the signing anchor');
  }
  const payload = tofu3PinPayload({ anchorDir: abs, anchorId, edPublicB64, at: nowIso() });
  const sig = signCanonical(anchor.signer.privateKey, payload);
  const pin = { ...payload, sig };
  writeDurable(join(root, 'tofu-anchor.json'), JSON.stringify(pin, null, 2), 0o600);
  return pin;
}

/** Read + verify the anchor-signed pin. A tampered / unsigned pin returns null (fail closed). */
export function readAnchorPin(root) {
  const p = join(root, 'tofu-anchor.json');
  if (!existsSync(p)) return null;
  try {
    const pin = JSON.parse(readFileSync(p, 'utf8'));
    if (!pin || pin.v !== 3 || pin.type !== TOFU3_PIN_TYPE || typeof pin.anchorDir !== 'string'
      || typeof pin.anchorId !== 'string' || !pin.anchorId || typeof pin.edPublicB64 !== 'string'
      || typeof pin.sig !== 'string' || !isIso(pin.at)) return null;
    const payload = tofu3PinPayload({ anchorDir: pin.anchorDir, anchorId: pin.anchorId, edPublicB64: pin.edPublicB64, at: pin.at });
    if (!verifyCanonical(pin.edPublicB64, payload, pin.sig)) return null;
    return pin;
  } catch { return null; }
}

function boxAad(h) {
  return `${BOX_DOMAIN}/aad|${h.handleId}|${h.dealId}|${h.keyCommit}|${h.policyHash}|${h.boxNonce}`;
}

function boxKey(anchor, h) {
  const rootKey = Buffer.from(anchor.record.rootKeyB64, 'base64');
  try {
    return Buffer.from(hkdfSync('sha256', rootKey, Buffer.from(h.boxNonce, 'utf8'), Buffer.from(`${BOX_DOMAIN}/key|${h.handleId}|${h.dealId}|${h.policyHash}`, 'utf8'), 32));
  } finally {
    rootKey.fill(0); // do not leave the decoded noise root lying around in memory
  }
}

function sealBox(anchor, h, keyBuf) {
  const k = boxKey(anchor, h);
  const iv = randomBytes(IV_LEN);
  const c = createCipheriv('aes-256-gcm', k, iv);
  c.setAAD(Buffer.from(boxAad(h), 'utf8'));
  const ct = Buffer.concat([c.update(keyBuf), c.final()]);
  k.fill(0);
  return { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}

function openBox(anchor, h, box) {
  if (!isPlainObj(box) || typeof box.iv !== 'string' || typeof box.tag !== 'string' || typeof box.ct !== 'string') {
    throw new Error('malformed box');
  }
  const k = boxKey(anchor, h);
  try {
    const d = createDecipheriv('aes-256-gcm', k, Buffer.from(box.iv, 'base64'));
    d.setAAD(Buffer.from(boxAad(h), 'utf8'));
    d.setAuthTag(Buffer.from(box.tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(box.ct, 'base64')), d.final()]);
  } finally { k.fill(0); }
}

function validPubB64(b64) {
  // Real key parse: an Ed25519 SPKI public key must actually decode and load. A length check
  // alone would let anchorSeal pin garbage that can never verify anything.
  try {
    if (typeof b64 !== 'string' || b64.length < 32) return false;
    const der = Buffer.from(b64, 'base64');
    if (der.length < 32) return false;
    const pub = createPublicKey({ key: der, format: 'der', type: 'spki' });
    return pub.asymmetricKeyType === 'ed25519';
  } catch { return false; }
}

/** Same key validation as anchorSeal — exported so callers can fail BEFORE writing any file. */
export function isValidEd25519PublicB64(b64) {
  return validPubB64(b64);
}

function shatterHandle(h, reason) {
  h.state = 'shattered';
  h.box = null;            // the anchor never stores the box; kept for symmetry if it ever does
  h.capsule = null;
  h.capsuleCommit = null;
  h.releasedAt = null;
  h.shatteredAt = nowIso();
  h.shatterReason = reason;
}

/**
 * Seal one whole key K (32 bytes) for a deal and allocate the monotonic handle.
 * Returns the opaque box that the wallet stores inside its single tofu block.
 */
export function anchorSeal(anchor, { dealId, key, keyCommit, ciphertextSha256, envelopeSha256, judgeId, judgePub, clientId, clientPub, maxAttempts }) {
  return withAnchorLock(anchor, () => {
  if (typeof dealId !== 'string' || !dealId) throw new Error('anchorSeal requires dealId');
  const keyBuf = Buffer.from(key);
  if (keyBuf.length !== 32) throw new Error('anchorSeal key must be 32 bytes');
  if (sha256Hex(keyBuf) !== keyCommit) throw new Error('anchorSeal key does not match keyCommit');
  if (!isHex64(ciphertextSha256) || !isHex64(envelopeSha256)) throw new Error('anchorSeal requires ciphertextSha256/envelopeSha256');
  if (typeof judgeId !== 'string' || !judgeId || typeof judgePub !== 'string' || !judgePub) throw new Error('anchorSeal requires the pinned adjudicator identity (judgeId, judgePub)');
  if (!validPubB64(judgePub)) throw new Error('anchorSeal judgePub is invalid');
  if (typeof clientId !== 'string' || !clientId || typeof clientPub !== 'string' || !clientPub || !validPubB64(clientPub)) throw new Error('anchorSeal requires the client identity (clientId, clientPub)');
  const ma = maxAttempts === undefined || maxAttempts === null ? TOFU3_DEFAULT_MAX_ATTEMPTS : maxAttempts;
  if (!Number.isInteger(ma) || ma < 1 || ma > TOFU3_MAX_ATTEMPTS_LIMIT) throw new Error(`anchorSeal maxAttempts must be an integer in [1, ${TOFU3_MAX_ATTEMPTS_LIMIT}]`);

  const policy = { dealId, keyCommit, ciphertextSha256, envelopeSha256, judgeId, judgePub, clientId, clientPub, maxAttempts: ma };
  const policyHash = sha256Hex(Buffer.from(canonicalize(policy), 'utf8'));
  const handleId = 'h3_' + randomBytes(12).toString('hex');
  const h = {
    handleId, dealId, state: 'sealed', attempts: 0, maxAttempts: ma,
    keyCommit, ciphertextSha256, envelopeSha256, policyHash,
    judgeId, judgePub, clientId, clientPub,
    boxNonce: randomBytes(18).toString('hex'),
    createdAt: nowIso(), seq: 1,
    verdictHash: null, capsule: null, capsuleCommit: null, releaseReceipt: null, releasedAt: null,
    shatteredAt: null, shatterReason: null,
  };
  const box = sealBox(anchor, h, keyBuf);
  const handles = anchor.record.handles || (anchor.record.handles = {});
  handles[handleId] = h;
  saveAnchor(anchor);
  return { anchorId: anchor.record.anchorId, handleId, policyHash, box, maxAttempts: ma };
  });
}

/** Validate a verdict token against this handle's pinned policy (no state change). */
export function checkVerdictTokenForHandle(h, token) {
  if (!isPlainObj(token) || token.v !== 3 || token.type !== TOFU3_TOKEN_TYPE || !isPlainObj(token.payload) || typeof token.sig !== 'string' || !token.sig) {
    return { ok: false, error: 'malformed-token' };
  }
  const p = token.payload;
  if (p.judgeId !== h.judgeId) return { ok: false, error: 'judge-id-mismatch' };
  if (!verifyCanonical(h.judgePub, p, token.sig)) return { ok: false, error: 'judge-signature-invalid' };
  if (p.dealId !== h.dealId) return { ok: false, error: 'deal-mismatch' };
  if (p.keyCommit !== h.keyCommit) return { ok: false, error: 'key-commit-mismatch' };
  if (p.outcome !== 'release' && p.outcome !== 'refund') return { ok: false, error: 'bad-outcome' };
  if (!isIso(p.at)) return { ok: false, error: 'bad-at' };
  if (p.outcome === 'release') {
    if (!isHex64(p.recordHash)) return { ok: false, error: 'bad-record-hash' };
    if (typeof p.payee !== 'string' || !p.payee) return { ok: false, error: 'bad-payee' };
    try { x25519PublicFromB64(p.recipientPub); } catch { return { ok: false, error: 'bad-recipient-pub' }; }
  }
  return { ok: true, payload: p, verdictHash: tofu3TokenHash(token) };
}

/**
 * The single insertion channel. `requester` must be signed by the pinned client key; only then
 * can an invalid token count as an attempt (a keyless stranger can never burn the deal).
 */
export function anchorInsert(anchor, { handleId, box, token, requester }) {
  return withAnchorLock(anchor, () => {
  const handles = anchor.record.handles || {};
  const h = ownGet(handles, handleId);
  if (!h) return { ok: false, code: 'unknown-handle', state: null };

  const finish = (res) => { saveAnchor(anchor); return res; };

  if (h.state === 'shattered') {
    return { ok: false, state: 'shattered', code: 'shattered', shatterReason: h.shatterReason, attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq };
  }

  // --- requester authentication (party signature; failures never count) ---
  let requesterOk = false;
  let seqOk = false;
  let seqSeen = null;
  try {
    const rp = requester && requester.payload;
    let expectTokenHash = 'invalid-token';
    try { expectTokenHash = tofu3TokenHash(token) || 'invalid-token'; } catch { expectTokenHash = 'invalid-token'; }
    requesterOk = isPlainObj(rp) && rp.v === 3 && rp.type === TOFU3_INSERT_TYPE
      && rp.dealId === h.dealId && rp.handleId === handleId && isIso(rp.at)
      && rp.tokenHash === expectTokenHash // the envelope is bound to THIS token (no bearer capability)
      && Number.isInteger(rp.seq)
      && verifyCanonical(h.clientPub, rp, requester.sig);
    if (requesterOk) { seqSeen = rp.seq; seqOk = rp.seq === h.seq; }
  } catch { requesterOk = false; }
  if (!requesterOk) {
    return { ok: false, state: h.state, code: 'unauthenticated', attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq };
  }
  if (!seqOk) {
    // A properly signed requester envelope from a stale state (e.g. seq=1 after the handle moved
    // to seq=2) is refused without counting an attempt. The current seq is returned so the honest
    // client can re-sign and retry; a replay of the same verdict then hits the idempotent branch.
    return { ok: false, state: h.state, code: 'stale-seq', attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq, seenSeq: seqSeen };
  }

  const chk = checkVerdictTokenForHandle(h, token);

  if (h.state === 'released') {
    if (chk.ok && chk.payload.outcome === 'release' && chk.verdictHash === h.verdictHash) {
      // idempotent replay of the SAME verdict: same capsule, no new derivation, no count
      return {
        ok: true, replay: true, state: 'released', capsule: h.capsule, capsuleCommit: h.capsuleCommit,
        verdictHash: h.verdictHash, receipt: h.releaseReceipt, payee: h.releasePayee, recordHash: h.releaseRecordHash,
        keyCommit: h.keyCommit, ciphertextSha256: h.ciphertextSha256, outcome: 'release', seq: h.seq,
      };
    }
    return { ok: false, state: 'released', code: 'already-released', attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq };
  }

  // --- sealed ---
  if (!chk.ok) {
    h.attempts += 1;
    if (h.attempts >= h.maxAttempts) {
      shatterHandle(h, 'attempts-exhausted');
      return finish({ ok: false, state: 'shattered', code: 'attempts-exhausted', error: chk.error, attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq });
    }
    return finish({ ok: false, state: 'sealed', code: 'invalid-insertion', error: chk.error, attempts: h.attempts, maxAttempts: h.maxAttempts, seq: h.seq });
  }

  const p = chk.payload;
  if (p.outcome === 'refund') {
    h.verdictHash = chk.verdictHash;
    shatterHandle(h, 'refund-verdict');
    return finish({ ok: true, state: 'shattered', outcome: 'refund', refund: true, verdictHash: chk.verdictHash, code: 'refund-verdict', seq: h.seq });
  }

  // release: unseal K inside the anchor, build the one capsule for the verdict payee, zeroize K
  let K;
  try {
    K = openBox(anchor, h, box);
    if (K.length !== 32) throw new Error('bad key length');
    if (sha256Hex(K) !== h.keyCommit) throw new Error('keyCommit mismatch');
    const recipient = x25519PublicFromB64(p.recipientPub);
    const capsule = createCapsule(recipient, K, fileKeyAad(h.dealId, p.recordHash, p.payee));
    const cc = capsuleCommit(capsule);
    const releasedAt = nowIso();
    const receiptPayload = tofu3ReleaseReceiptPayload({
      anchorId: anchor.record.anchorId, dealId: h.dealId, handleId, verdictHash: chk.verdictHash,
      capsuleCommit: cc, payee: p.payee, recordHash: p.recordHash, releasedAt,
    });
    const receipt = { payload: receiptPayload, sig: signCanonical(anchor.signer.privateKey, receiptPayload) };
    // success: consume the box, store the capsule for idempotent replays
    h.state = 'released';
    h.verdictHash = chk.verdictHash;
    h.capsule = capsule;
    h.capsuleCommit = cc;
    h.releasePayee = p.payee;
    h.releaseRecordHash = p.recordHash;
    h.releaseReceipt = receipt;
    h.releasedAt = releasedAt;
    h.attempts = h.attempts; // unchanged on success
    h.seq = (h.seq || 1) + 1;
    return finish({
      ok: true, state: 'released', capsule, capsuleCommit: cc, verdictHash: chk.verdictHash, receipt,
      payee: p.payee, recordHash: p.recordHash, keyCommit: h.keyCommit, ciphertextSha256: h.ciphertextSha256, outcome: 'release',
      seq: h.seq,
    });
  } catch (e) {
    if (K) K.fill(0);
    shatterHandle(h, 'unseal-failed');
    return finish({ ok: false, state: 'shattered', code: 'unseal-failed', error: String(e?.message || e), seq: h.seq });
  }
  });
}

/**
 * Destroy one handle (called by the local guard on any unauthorized touch). Released is final.
 *
 * The caller MUST prove it is the client the handle was sealed for: `auth` is a payload
 * {v:3, type:'tofu3-destroy-request', anchorId, handleId, dealId, keyCommit, reason, at}
 * signed by the handle's sealed client key. Anything else — an unsigned call, a wallet block
 * or pending entry that merely names somebody else's handleId — is refused with no state change.
 */
export function anchorDestroy(anchor, handleId, reason = 'shatter', auth = null) {
  return withAnchorLock(anchor, () => {
  const h = ownGet(anchor.record.handles || {}, handleId);
  if (!h) return { ok: false, code: 'unknown-handle' };
  // --- authorization: signed by the handle's own client key, bound to THIS handle ---
  let payload = null;
  try {
    payload = auth && isPlainObj(auth.payload) ? auth.payload : null;
    const authOk = !!payload && payload.v === 3 && payload.type === TOFU3_DESTROY_TYPE
      && payload.anchorId === anchor.record.anchorId
      && payload.handleId === handleId
      && payload.dealId === h.dealId
      && payload.keyCommit === h.keyCommit
      && typeof payload.reason === 'string' && payload.reason.length > 0 && payload.reason.length <= 200
      && isIso(payload.at)
      && verifyCanonical(h.clientPub, payload, auth.sig);
    if (!authOk) return { ok: false, code: 'unauthenticated', state: h.state };
  } catch {
    return { ok: false, code: 'unauthenticated', state: h.state };
  }
  if (h.state === 'released') {
    return { ok: true, state: 'released', ignored: true, note: 'already released; the capsule cannot be recalled' };
  }
  if (h.state === 'shattered') return { ok: true, state: 'shattered', already: true };
  h.attempts = h.attempts;
  shatterHandle(h, `local-touch:${String(payload.reason).slice(0, 120)}`);
  saveAnchor(anchor);
  return { ok: true, state: 'shattered' };
  });
}

/** Public view of a handle (no secrets: no capsule, no key material). */
export function anchorState(anchor, handleId) {
  const h = ownGet(anchor.record.handles || {}, handleId);
  if (!h) return null;
  return {
    handleId: h.handleId, dealId: h.dealId, state: h.state, attempts: h.attempts, maxAttempts: h.maxAttempts,
    seq: h.seq, keyCommit: h.keyCommit, policyHash: h.policyHash, judgeId: h.judgeId, clientId: h.clientId,
    verdictHash: h.verdictHash, capsuleCommit: h.capsuleCommit, releasedAt: h.releasedAt,
    shatteredAt: h.shatteredAt, shatterReason: h.shatterReason, createdAt: h.createdAt,
  };
}

/** Verify an anchor-signed release receipt against the pinned anchor identity. */
export function verifyReleaseReceipt(anchorEdPublicB64, receipt) {
  try {
    if (!isPlainObj(receipt) || !isPlainObj(receipt.payload) || typeof receipt.sig !== 'string') return false;
    const p = receipt.payload;
    if (p.v !== 3 || p.type !== TOFU3_RECEIPT_TYPE) return false;
    return verifyCanonical(anchorEdPublicB64, p, receipt.sig);
  } catch { return false; }
}
