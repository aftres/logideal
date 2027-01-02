// LogiDeal Tofu v3 ("Noise-Anchored Monolith") — client-side module (isolated tree only).
//
// ONE WHOLE KEY, ONE WHOLE TOFU BLOCK, ONE INSERTION:
//   - The deal key K (32 bytes, full entropy — "hard", never split) is sealed whole inside a
//     single opaque block `tofu/<dealId>.json`. There is no C/W share split and nothing key-like
//     travels inside file cards: the flow is exactly LogiDeal's normal deal-card / accept-card /
//     verdict-card / confirm-card flow.
//   - The block is an AEAD box under a key derived from the LOCAL NOISE ANCHOR's root key (see
//     tofu3-anchor.js); the anchor lives outside the wallet directory. A copy of the wallet
//     directory therefore contains only ciphertext + a public policy.
//   - The ONLY lawful transition sealed -> released is inserting a verdict token signed by the
//     pinned adjudicator key (judgePub) into the anchor. The anchor unseals K once, boxes it to
//     the verdict payee's X25519 key as the existing LogiDeal capsule, zeroizes K and stores the
//     capsule for idempotent replays of the SAME verdict. A different verdict afterwards is
//     refused. A refund verdict destroys the slot. Party-signed invalid insertions bump the
//     anchor's monotonic attempt counter; at maxAttempts (small) the slot is destroyed. Keyless
//     or bad-signature requests are refused and never counted.
//   - Any non-verdict path (escrow.verify / decryptToBuffer / exportKey / exportRawKey / burn...)
//     that touches a sealed tofu deal shatters it at once: the local block and ciphertext are
//     zeroized and the anchor handle is destroyed (local touch).
//   - Shattering removes only this deal's K slot and ciphertext; evidence, verdict audit and
//     recordHash are untouched.
//
// GUARD RESOLUTION: the guard scans `tofu/*.json` by dealId / keyCommit / ciphertextSha256 / ref,
// so stripping asset.tofu (or editing it) does not disarm it.
import {
  createCipheriv, createDecipheriv, randomBytes,
} from 'node:crypto';
import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, unlinkSync, writeFileSync, writeSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import {
  createCapsule, openCapsule, x25519PublicFromB64, sha256Hex, generateX25519Pair,
} from './filekey.js';
import {
  TOFU3_SCHEMA, TOFU3_SALT_LEN, TOFU3_DEFAULT_MAX_ATTEMPTS, TOFU3_MAX_ATTEMPTS_LIMIT,
  TOFU3_INSERT_TYPE, signingKeyOfPem, signCanonical, verifyCanonical, tofu3TokenHash, isHex64,
  tofu3DestroyPayload,
} from './tofu3-protocol.js';
import {
  loadAnchor, anchorSeal, anchorInsert, anchorDestroy, writeAnchorPin, readAnchorPin, verifyReleaseReceipt,
  isValidEd25519PublicB64,
} from './tofu3-anchor.js';
import { getCrypto, DEFAULT_CRYPTO } from './crypto.js';

export const TOFU_SCHEMA = TOFU3_SCHEMA;
export const TOFU_DOMAIN = 'tofu';
export const DEFAULT_MAX_ATTEMPTS = TOFU3_DEFAULT_MAX_ATTEMPTS;
export const SALT_LEN = TOFU3_SALT_LEN;

const IV_LEN = 12;
const TAG_LEN = 16;
const DEAL_ID_RE = /^[a-z0-9_-]{6,80}$/;
const nowIso = () => new Date().toISOString();

const tofuDir = (root) => join(root, TOFU_DOMAIN);
export const tofuSealPath = (root, dealId) => join(tofuDir(root), `${basename(String(dealId))}.json`);
export const tofuShatteredPath = (root, dealId) => join(tofuDir(root), `${basename(String(dealId))}.shattered.json`);
const pendingDir = (root) => join(tofuDir(root), 'anchor-pending');

// ===== small helpers =====
function gcmEncrypt(key, plain, aad) {
  const iv = randomBytes(IV_LEN);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return { iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}

function gcmDecrypt(key, box, aad) {
  if (!box || typeof box !== 'object') throw new Error('invalid tofu sealed block');
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(Buffer.from(box.tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(box.ct, 'base64')), d.final()]);
}

function renameWithRetry(from, to) {
  for (let i = 0; ; i++) {
    try { renameSync(from, to); return; } catch (e) {
      if (i >= 7 || !['EPERM', 'EACCES', 'EBUSY'].includes(e?.code)) { try { unlinkSync(from); } catch { /* ignore */ } throw e; }
      try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10 * (i + 1)); } catch { /* ignore */ }
    }
  }
}

function writeFileAtomic(p, data) {
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const fd = openSync(tmp, 'w', 0o600);
  try {
    writeSync(fd, buf, 0, buf.length, 0);
    fsyncSync(fd); // power-loss window: the data must be on disk BEFORE the rename is visible
  } finally {
    closeSync(fd);
  }
  renameWithRetry(tmp, p);
  try {
    const dfd = openSync(dirname(p), 'r');
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } catch { /* directory fsync not supported on this platform: rename is still atomic */ }
}

/** Overwrite (fsync) then unlink, best effort, so a shattered key slot does not linger. */
function unlinkWithRetry(p) {
  for (let i = 0; ; i++) {
    try { unlinkSync(p); return true; } catch (e) {
      if (e?.code === 'ENOENT') return false;
      if (i >= 7 || !['EPERM', 'EACCES', 'EBUSY'].includes(e?.code)) return false;
      try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10 * (i + 1)); } catch { /* ignore */ }
    }
  }
}

function zeroAndUnlink(p) {
  if (!existsSync(p)) return false;
  try {
    const len = readFileSync(p).length;
    if (len > 0) {
      const fd = openSync(p, 'r+');
      try {
        writeSync(fd, randomBytes(len), 0, len, 0);
        fsyncSync(fd); // the zeroing overwrite must reach disk before the file disappears
      } finally { closeSync(fd); }
    }
  } catch { /* ignore */ }
  return unlinkWithRetry(p);
}

/** True when root/keys/<keyRef> exists, unwraps with wallet.key and hashes to asset.keyCommit. */
function localKeyMatchesCommit(root, asset) {
  try {
    if (!asset?.keyRef || !isHex64(asset.keyCommit)) return false;
    const kp = join(root, 'keys', basename(String(asset.keyRef)));
    if (!existsSync(kp)) return false;
    const mp = join(root, 'wallet.key');
    if (!existsSync(mp)) return false;
    const hex = readFileSync(mp, 'utf8').trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) return false;
    const raw = getCrypto(DEFAULT_CRYPTO).decrypt(Buffer.from(hex, 'hex'), readFileSync(kp));
    return Buffer.isBuffer(raw) && raw.length === 32 && sha256Hex(raw) === asset.keyCommit;
  } catch { return false; }
}

function readClientSigner(root) {
  const p = join(root, 'id.key');
  if (!existsSync(p)) throw new Error('tofu: local wallet key (id.key) not found in this root');
  return signingKeyOfPem(readFileSync(p, 'utf8'));
}

function writeSeal(root, dealId, rec) {
  writeFileAtomic(tofuSealPath(root, dealId), JSON.stringify(rec, null, 2));
}

function readMarker(root, dealId) {
  const p = tofuShatteredPath(root, dealId);
  if (!existsSync(p)) return null;
  try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return { dealId, reason: 'shattered' }; }
}

function assetLookupKeys(asset) {
  return {
    id: typeof asset?.tofu?.dealId === 'string' && asset.tofu.dealId ? asset.tofu.dealId : null,
    kc: typeof asset?.keyCommit === 'string' && asset.keyCommit ? asset.keyCommit : null,
    ct: typeof asset?.ciphertextSha256 === 'string' && asset.ciphertextSha256 ? asset.ciphertextSha256 : null,
    ref: typeof asset?.ref === 'string' && asset.ref ? asset.ref : null,
  };
}

// Every identifier the asset carries must AGREE with the record. A repointed field (e.g. another
// deal's ref, or a borrowed keyCommit) therefore resolves to NOTHING instead of resolving — and
// shattering or burning — an innocent deal that merely shares one attribute.
function recordMatchesAsset(rec, want) {
  if (want.id && rec.dealId !== want.id) return false;
  if (want.kc && rec.keyCommit !== want.kc) return false;
  if (want.ct && rec.ciphertextSha256 !== want.ct) return false;
  if (want.ref && rec.ref !== want.ref) return false;
  return true;
}

function* iterTofuRecords(root) {
  const dir = tofuDir(root);
  if (!existsSync(dir)) return;
  let files;
  try { files = readdirSync(dir); } catch { return; }
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    let rec;
    try { rec = JSON.parse(readFileSync(join(dir, f), 'utf8')); } catch { continue; }
    if (!rec || rec.v !== 3 || rec.schema !== TOFU3_SCHEMA || typeof rec.dealId !== 'string') continue;
    yield rec;
  }
}

/** Resolve the tofu record for an asset by registry scan (dealId / keyCommit / ciphertextSha256 / ref). */
export function findTofuRecord(root, asset) {
  const want = assetLookupKeys(asset);
  if (!want.id && !want.kc && !want.ct && !want.ref) return null;
  for (const rec of iterTofuRecords(root)) {
    if (recordMatchesAsset(rec, want)) return { dealId: rec.dealId, rec };
  }
  return null;
}

/** The local tofu record (if any) whose ciphertext ref is `refName`. */
export function tofuRefOwner(root, refName) {
  if (!refName) return null;
  for (const rec of iterTofuRecords(root)) {
    if (rec.ref === refName) return { dealId: rec.dealId, rec };
  }
  return null;
}

/**
 * True when `refName` names a live tofu deal DIFFERENT from the one `asset` identifies — used by
 * the burn path so a repointed ref can never destroy another tofu deal's ciphertext.
 */
export function tofuRefBelongsToOther(root, asset, refName) {
  const owner = tofuRefOwner(root, refName);
  if (!owner) return false;
  const keys = assetLookupKeys(asset);
  // Only an asset that carries this tofu deal's own dealId (and any other identifier it presents,
  // all of which must agree with the record) may burn this ciphertext. An asset that merely
  // names the ref — or names another deal — belongs to "other" and is refused.
  if (!keys.id || keys.id !== owner.dealId) return true;
  return !recordMatchesAsset(owner.rec, keys);
}

function resolveAnchorForRecord(root, rec, opts = {}) {
  const pinFile = join(root, 'tofu-anchor.json');
  const hasPinFile = existsSync(pinFile);
  const pin = readAnchorPin(root);
  if (hasPinFile && !pin) throw new Error('tofu: tofu-anchor.json pin is invalid or unsigned (refusing a tampered anchor pin)');
  const anchorDir = opts.anchorDir || pin?.anchorDir || process.env.LOGIDEAL_TOFU3_ANCHOR_DIR || null;
  if (!anchorDir) throw new Error('tofu: no local anchor configured (tofu-anchor.json / LOGIDEAL_TOFU3_ANCHOR_DIR)');
  const anchor = loadAnchor(anchorDir);
  if (pin) {
    if (pin.anchorDir !== anchor.dir) throw new Error('tofu: anchor directory does not match the signed pin');
    if (pin.anchorId !== anchor.record.anchorId || pin.edPublicB64 !== anchor.record.edPublicB64) {
      throw new Error('tofu: anchor identity mismatch (tofu-anchor.json pin)');
    }
  }
  if (rec?.anchor) {
    if (rec.anchor.anchorId && rec.anchor.anchorId !== anchor.record.anchorId) throw new Error('tofu: anchor identity mismatch (block pin)');
    if (rec.anchor.edPublicB64 && rec.anchor.edPublicB64 !== anchor.record.edPublicB64) {
      throw new Error('tofu: anchor public key mismatch (block pin)');
    }
  }
  return anchor;
}

// ===== seal =====
/**
 * Seal plaintext as ONE whole tofu block bound to the local noise anchor.
 * Requires opts.anchorDir (or LOGIDEAL_TOFU3_ANCHOR_DIR) and the pinned adjudicator identity
 * opts.judge ({judgeId, judgePub} or a judge object) — the judge key must NOT live on this machine
 * in a real deployment. Returns { asset, receipt }.
 */
export function tofuSeal(root, dealId, plaintext, opts = {}) {
  // Validate the RAW id before any basename(): a path-like id must be rejected, never normalized.
  const rawId = String(dealId ?? '');
  if (!DEAL_ID_RE.test(rawId)) throw new Error('tofuSeal: invalid deal id (lowercase [a-z0-9_-], 6-80 chars)');
  const id = rawId;
  const plain = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext ?? '');
  const anchorDir = opts.anchorDir || process.env.LOGIDEAL_TOFU3_ANCHOR_DIR;
  if (!anchorDir) throw new Error('tofuSeal requires a local anchor directory (opts.anchorDir or LOGIDEAL_TOFU3_ANCHOR_DIR)');
  const judge = opts.judge || null;
  const judgeId = opts.judgeId ?? judge?.judgeId ?? null;
  const judgePub = opts.judgePub ?? judge?.judgePub ?? null;
  if (!judgeId || !judgePub) throw new Error('tofuSeal requires the pinned adjudicator identity (judgeId, judgePub)');
  // Validate the pinned judge key BEFORE touching the disk (no ciphertext / pin / block written
  // when the key is garbage). anchorSeal re-checks the same rule.
  if (!isValidEd25519PublicB64(judgePub)) throw new Error('tofuSeal: judgePub is invalid (not an Ed25519 SPKI public key)');
  const maxAttempts = opts.maxAttempts === undefined || opts.maxAttempts === null ? TOFU3_DEFAULT_MAX_ATTEMPTS : opts.maxAttempts;
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > TOFU3_MAX_ATTEMPTS_LIMIT) throw new Error(`tofuSeal: maxAttempts must be an integer in [1, ${TOFU3_MAX_ATTEMPTS_LIMIT}]`);

  retryAnchorPending(root); // apply any destroy queued while the anchor was unreachable
  const anchor = loadAnchor(anchorDir);
  const cs = readClientSigner(root);
  const pinFile = join(root, 'tofu-anchor.json');
  const pin = readAnchorPin(root);
  if (existsSync(pinFile) && !pin) throw new Error('tofuSeal: tofu-anchor.json pin is invalid or unsigned; refusing to use it');
  if (pin && (pin.anchorId !== anchor.record.anchorId || pin.edPublicB64 !== anchor.record.edPublicB64 || pin.anchorDir !== resolve(String(anchorDir)))) {
    throw new Error('tofuSeal: tofu-anchor.json already pins a different anchor; refusing to switch');
  }
  if (!pin) writeAnchorPin(root, { anchorDir, anchorId: anchor.record.anchorId, edPublicB64: anchor.record.edPublicB64 }, anchor);

  const salt = randomBytes(TOFU3_SALT_LEN);
  const envelope = Buffer.concat([salt, plain]);
  const K = randomBytes(32);
  const keyCommit = sha256Hex(K);
  const envelopeSha256 = sha256Hex(envelope);

  const dir = join(root, 'escrow');
  mkdirSync(dir, { recursive: true });
  const ref = `${Date.now().toString(36)}_${randomBytes(4).toString('hex')}_${id}.enc`;
  // No AEAD AAD on the escrow ciphertext: after the lawful verdict the hero imports K and the
  // stock escrow.decryptToBuffer (no-AAD AES-256-GCM) must be able to open it. Deal binding is
  // carried by keyCommit + asset.ciphertextSha256 (signed) + the anchor capsule AAD
  // (dealId|bodySha256|payee), exactly like the v2 fix.
  const ciphertext = gcmEncrypt(K, envelope, '');
  const ctBytes = Buffer.concat([
    Buffer.from(ciphertext.iv, 'base64'), Buffer.from(ciphertext.tag, 'base64'), Buffer.from(ciphertext.ct, 'base64'),
  ]);
  writeFileAtomic(join(dir, ref), ctBytes);
  const ciphertextSha256 = sha256Hex(ctBytes);

  let sealed;
  try {
    sealed = anchorSeal(anchor, {
      dealId: id, key: K, keyCommit, ciphertextSha256, envelopeSha256,
      judgeId, judgePub, clientId: cs.id, clientPub: cs.publicB64, maxAttempts,
    });
  } catch (e) {
    // Rejected seal (e.g. garbage judgePub caught by anchorSeal): leave NO residue behind —
    // zero+remove the ciphertext written above and drop the pin if this call created it.
    K.fill(0);
    try { zeroAndUnlink(join(dir, ref)); } catch { /* ignore */ }
    if (!pin) { try { const p = join(root, 'tofu-anchor.json'); if (existsSync(p)) { writeFileSync(p, randomBytes(64)); unlinkSync(p); } } catch { /* ignore */ } }
    throw e;
  }
  K.fill(0);

  const rec = {
    v: 3, schema: TOFU3_SCHEMA, dealId: id, ref, keyCommit, ciphertextSha256, envelopeSha256,
    anchor: { anchorId: anchor.record.anchorId, handleId: sealed.handleId, edPublicB64: anchor.record.edPublicB64 },
    policy: { judgeId, judgePub, clientId: cs.id, clientPub: cs.publicB64, maxAttempts },
    policyHash: sealed.policyHash,
    box: sealed.box, state: 'sealed', sealedAt: nowIso(), attempts: 0, seq: 1,
  };
  writeSeal(root, id, rec);

  const asset = {
    kind: 'file',
    name: String(opts.filename ?? 'tofu'),
    sha256: envelopeSha256, // public hash over salt(32) || plaintext, never bare plaintext
    size: plain.length,
    ref,
    crypto: 'aes-256-gcm',
    keyCommit,
    ciphertextSha256,
    tofu: {
      schema: TOFU3_SCHEMA, dealId: id, maxAttempts, saltLen: TOFU3_SALT_LEN,
      anchorId: anchor.record.anchorId, judgeId,
    },
  };
  return { asset, receipt: { dealId: id, ciphertextSha256, handleId: sealed.handleId, anchorId: anchor.record.anchorId } };
}

// ===== shatter =====
function queueAnchorPending(root, dealId, item) {
  try {
    // dealId can come from a block file inside the (attacker-writable) wallet dir: never let it
    // escape tofu/anchor-pending/ via path separators or dots.
    const safeId = basename(String(dealId ?? '')).replace(/[^a-z0-9_-]/gi, '_').slice(0, 80) || 'unknown';
    const body = { ...item, dealId: typeof item?.dealId === 'string' ? item.dealId : safeId };
    writeFileAtomic(join(pendingDir(root), `${safeId}.json`), JSON.stringify(body));
  } catch { /* ignore */ }
}

/**
 * Sign a local-touch destroy request with this root's client key (id.key). The anchor verifies it
 * against the handle's sealed clientPub and requires handleId/dealId/keyCommit/anchorId to match,
 * so naming another deal's handle in a planted block or pending file destroys nothing.
 */
function signDestroyRequest(root, { anchorId, handleId, dealId, keyCommit, reason }) {
  const cs = readClientSigner(root);
  const payload = tofu3DestroyPayload({ anchorId, handleId, dealId, keyCommit, reason, at: nowIso() });
  return { payload, sig: signCanonical(cs.privateKey, payload) };
}

// Opportunistic retry: called at the start of seal/insert so a destroy queued while the anchor was
// unreachable is applied as soon as the anchor answers again (before any new verdict can land).
function retryAnchorPending(root) {
  try { flushTofuAnchorQueue(root); } catch { /* best effort */ }
}

/** Retry anchor destroy for shatters that happened while the anchor was unreachable. */
export function flushTofuAnchorQueue(root) {
  const dir = pendingDir(root);
  if (!existsSync(dir)) return { flushed: 0, pending: 0, rejected: 0 };
  let flushed = 0; let pending = 0; let rejected = 0;
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.json')) continue;
    const p = join(dir, f);
    let item;
    try { item = JSON.parse(readFileSync(p, 'utf8')); } catch { pending++; continue; }
    try {
      const pin = readAnchorPin(root);
      const anchorDir = pin?.anchorDir || item?.anchorDir || process.env.LOGIDEAL_TOFU3_ANCHOR_DIR;
      if (!anchorDir) { pending++; continue; }
      const anchor = loadAnchor(anchorDir);
      const handles = anchor.record.handles || {};
      if (typeof item?.handleId !== 'string' || !Object.prototype.hasOwnProperty.call(handles, item.handleId)) {
        // handle does not exist (already destroyed / foreign / fabricated): nothing to do
        try { unlinkSync(p); } catch { /* ignore */ }
        flushed++;
        continue;
      }
      if (typeof item.dealId !== 'string' || typeof item.keyCommit !== 'string') {
        // old or fabricated entry without the full binding: never guess a handle's identity
        try { unlinkSync(p); } catch { /* ignore */ }
        rejected++;
        continue;
      }
      const reason = typeof item.reason === 'string' && item.reason ? item.reason : 'shatter';
      const auth = signDestroyRequest(root, {
        anchorId: anchor.record.anchorId, handleId: item.handleId,
        dealId: item.dealId, keyCommit: item.keyCommit, reason,
      });
      const res = anchorDestroy(anchor, item.handleId, reason, auth);
      if (res.ok || res.code === 'unknown-handle') { try { unlinkSync(p); } catch { /* ignore */ } flushed++; }
      else if (res.code === 'unauthenticated') { try { unlinkSync(p); } catch { /* ignore */ } rejected++; }
      else pending++;
    } catch { pending++; }
  }
  return { flushed, pending, rejected };
}

/**
 * Local + anchor shatter for one deal. Removes only this deal's tofu block and ciphertext; the
 * deal store (evidence / verdict / recordHash) is never touched here.
 */
function shatterDeal(root, dealId, rec, reason, opts = {}) {
  const removed = [];
  // 1) local: zeroize (fsync) + remove the whole tofu block and, when this record is the
  //    ciphertext's UNIQUE owner, the ciphertext too. A planted registry block may carry another
  //    deal's ref: shattering it must never fan out and delete an innocent deal's ciphertext.
  if (zeroAndUnlink(tofuSealPath(root, dealId))) removed.push(`${dealId}.json`);
  const ref = rec?.ref || null;
  if (ref) {
    const refName = basename(String(ref));
    let others = 0;
    for (const r of iterTofuRecords(root)) if (r.ref === ref) others += 1;
    const ctPath = join(root, 'escrow', refName);
    let hashOk = true;
    try { hashOk = !rec.ciphertextSha256 || sha256Hex(readFileSync(ctPath)) === rec.ciphertextSha256; } catch { hashOk = false; }
    if (others === 0 && hashOk && zeroAndUnlink(ctPath)) removed.push(refName);
  }
  // 2) marker (keeps evidence / recordHash untouched: this file is only about the key slot)
  try {
    writeFileAtomic(tofuShatteredPath(root, dealId), JSON.stringify({
      v: 3, kind: 'tofu3-shattered-marker', dealId, reason, at: nowIso(),
      anchorId: rec?.anchor?.anchorId ?? null, handleId: rec?.anchor?.handleId ?? null,
    }, null, 2));
  } catch { /* ignore */ }
  // 3) anchor slot destroy (monotonic; released slots ignore destroy) — signed by this root's
  //    client key and bound to the handle's own anchorId/handleId/dealId/keyCommit.
  let anchorRes = null;
  if (rec?.anchor?.handleId && !opts.anchorAlreadyDone) {
    try {
      const anchor = resolveAnchorForRecord(root, rec, opts);
      if (rec.keyCommit) {
        const auth = signDestroyRequest(root, {
          anchorId: anchor.record.anchorId, handleId: rec.anchor.handleId,
          dealId, keyCommit: rec.keyCommit, reason,
        });
        anchorRes = anchorDestroy(anchor, rec.anchor.handleId, reason, auth);
      } else {
        anchorRes = { ok: false, code: 'unauthenticated', note: 'record has no keyCommit to bind a destroy request' };
      }
    } catch {
      queueAnchorPending(root, dealId, {
        dealId, handleId: rec.anchor.handleId, keyCommit: rec.keyCommit ?? null, reason, at: nowIso(),
        anchorDir: readAnchorPin(root)?.anchorDir ?? null,
      });
    }
  }
  return { shattered: true, reason, removed, anchor: anchorRes };
}

/** Shatter by asset (guard / burn). Never touches evidence, verdict or recordHash. */
export function tofuShatter(root, asset, reason = 'unauthorized-touch') {
  const found = findTofuRecord(root, asset);
  const id = found?.dealId ?? asset?.tofu?.dealId ?? null;
  if (!id) return { shattered: false, reason };
  if (found) {
    if (readMarker(root, id)) return { shattered: true, already: true, reason };
    return shatterDeal(root, id, found.rec, reason);
  }
  // No local record resolved. Clean up the ciphertext only if the ref is not claimed by another
  // tofu record — a repointed ref must never destroy an innocent deal's ciphertext.
  const refName = asset?.ref ? basename(String(asset.ref)) : null;
  if (refName) {
    if (tofuRefOwner(root, refName)) {
      return { shattered: false, reason, note: 'ref belongs to another tofu deal; nothing destroyed' };
    }
    zeroAndUnlink(join(root, 'escrow', refName));
  }
  return { shattered: true, reason, note: 'no local tofu record' };
}

/** Offline verification of a `released` local block: anchor-signed receipt + pinned anchor id. */
function releasedProofValid(root, rec, dealId) {
  try {
    if (!rec || rec.state !== 'released' || !rec.releaseReceipt || !rec.verdictHash || !rec.capsuleCommit) return false;
    // The anchor identity MUST come from the pin file: if the pin is missing or names another
    // anchor, a released block is unverifiable and is treated as forged (fail closed). There is
    // no fallback to the key embedded in the editable block itself.
    const pin = readAnchorPin(root);
    if (!pin || !pin.edPublicB64 || !pin.anchorId) return false;
    if (!rec.anchor || rec.anchor.anchorId !== pin.anchorId) return false;
    if (!verifyReleaseReceipt(pin.edPublicB64, rec.releaseReceipt)) return false;
    const p = rec.releaseReceipt.payload;
    return p.anchorId === rec.anchor.anchorId && p.dealId === dealId && p.handleId === rec.anchor.handleId
      && p.verdictHash === rec.verdictHash && p.capsuleCommit === rec.capsuleCommit
      && p.payee === rec.payee && p.recordHash === rec.recordHash;
  } catch { return false; }
}

/**
 * Guard for every non-verdict path. A sealed tofu deal that is touched through any other entry
 * point shatters at once (local block + ciphertext + anchor slot). A `released` state only
 * disarms the guard when it carries a valid anchor-signed release receipt.
 */
export function tofuGuard(root, asset, context = 'non-verdict') {
  const found = findTofuRecord(root, asset);
  if (!found) {
    if (asset?.tofu?.dealId && readMarker(root, asset.tofu.dealId)) {
      throw new Error(`tofu: deal ${asset.tofu.dealId} is shattered; the key cannot be used`);
    }
    if (asset?.tofu?.schema === TOFU3_SCHEMA || asset?.tofu?.dealId) {
      // Recipient machine: no tofu block lives in this root at all. Only after the lawful verdict
      // card path imported the capsule's key into this root's keys/ may the key be used here.
      // A planted keyRef does NOT count: the local key file must exist, unwrap, and hash to the
      // signed asset.keyCommit. Anything else is fail-closed (and never silently disarms the guard).
      if (asset?.keyRef && localKeyMatchesCommit(root, asset)) return;
      // this machine holds no tofu record for that deal: fail closed, never hand out anything
      throw new Error(`tofu: no local tofu record for deal ${asset?.tofu?.dealId ?? '?'} on this machine`);
    }
    return; // legacy asset
  }
  const { dealId, rec } = found;
  const marker = readMarker(root, dealId);
  if (marker || rec.state === 'shattered') {
    throw new Error(`tofu: deal ${dealId} is shattered; the key cannot be used`);
  }
  if (rec.state === 'released') {
    if (releasedProofValid(root, rec, dealId)) return;
    shatterDeal(root, dealId, rec, `forged-released-state:${context}`);
    throw new Error(`tofu: unauthorized ${context} touches the key; tofu shattered`);
  }
  // sealed: ANY non-verdict touch shatters immediately
  shatterDeal(root, dealId, rec, `unauthorized-touch:${context}`);
  throw new Error(`tofu: unauthorized ${context} touches the key; tofu shattered`);
}

/**
 * Read-only integrity check for a tofu asset. It NEVER touches the key and NEVER shatters:
 * the sealed key lives in the anchor, not in this wallet, so "verify" only compares the stored
 * ciphertext bytes against the signed ciphertextSha256 commitment. A harmless GET /verify or
 * escrow.verify therefore cannot destroy escrowed funds. Key-using paths (decrypt / exportKey /
 * exportRawKey / download of a sealed deal) still go through tofuGuard and shatter at once.
 */
export function tofuVerifyReadOnly(root, asset) {
  const found = findTofuRecord(root, asset);
  const id = found?.dealId ?? asset?.tofu?.dealId ?? null;
  if (!id) return { found: false };
  const marker = readMarker(root, id);
  if (marker) return { found: false, tofu: { dealId: id, state: 'shattered', shatterReason: marker.reason, verified: false } };
  let p = null;
  for (const field of ['ref', 'peerRef']) {
    if (asset?.[field]) {
      const q = join(root, 'escrow', basename(String(asset[field])));
      if (existsSync(q)) { p = q; break; }
    }
  }
  if (!p) return { found: false, tofu: { dealId: id, state: found ? found.rec.state : null, verified: false } };
  const bytes = readFileSync(p);
  const verified = !asset?.ciphertextSha256 || sha256Hex(bytes) === asset.ciphertextSha256;
  return {
    found: verified, file: basename(p), size: bytes.length,
    tofu: { dealId: id, state: found ? found.rec.state : null, verified, mode: 'ciphertext-commitment-only' },
  };
}

// ===== the single insertion channel =====
/**
 * Insert a verdict token into the anchor for a sealed (or already released) deal.
 * `token` must be signed by the pinned adjudicator key. The requester signature is always made
 * with this root's client key (id.key), matching the policy pinned at seal time.
 */
export function tofuInsert(root, asset, token) {
  // A destroy queued while the anchor was unreachable must land BEFORE a verdict can: otherwise a
  // restored old block could be released against a handle that should already be shattered.
  retryAnchorPending(root);
  const found = findTofuRecord(root, asset);
  if (!found) {
    const mid = asset?.tofu?.dealId;
    if (mid && readMarker(root, mid)) return { ok: false, state: 'shattered', code: 'shattered' };
    throw new Error('tofu: no local tofu record for this deal on this machine');
  }
  // The asset must describe the very record the registry scan resolved; never let a repointed
  // asset (another deal's ref/keyCommit) silently redirect a verdict into a different slot.
  if (asset?.tofu?.dealId && asset.tofu.dealId !== found.dealId) {
    throw new Error('tofu: asset dealId does not match the local tofu record');
  }
  if (asset?.keyCommit && asset.keyCommit !== found.rec.keyCommit) {
    throw new Error('tofu: asset keyCommit does not match the local tofu record');
  }
  const { dealId, rec } = found;
  if (readMarker(root, dealId) || rec.state === 'shattered') {
    return { ok: false, state: 'shattered', code: 'shattered' };
  }
  const anchor = resolveAnchorForRecord(root, rec);
  if (asset?.tofu?.anchorId && asset.tofu.anchorId !== anchor.record.anchorId) {
    throw new Error('tofu: anchor identity mismatch (signed asset)');
  }
  const cs = readClientSigner(root);
  if (cs.publicB64 !== rec.policy.clientPub) throw new Error('tofu: local wallet key does not match the sealed client key');
  let res;
  for (let attempt = 0; attempt < 2; attempt++) {
    let tokenHash = null;
    try { tokenHash = tofu3TokenHash(token); } catch { tokenHash = null; }
    const rp = {
      v: 3, type: TOFU3_INSERT_TYPE, dealId, handleId: rec.anchor.handleId, seq: rec.seq ?? 1,
      tokenHash: tokenHash || 'invalid-token', at: nowIso(),
    };
    const requester = { payload: rp, sig: signCanonical(cs.privateKey, rp) };
    res = anchorInsert(anchor, { handleId: rec.anchor.handleId, box: rec.box, token, requester });
    // A stale local seq (e.g. crash after the anchor released but before the block was updated)
    // is retried once with the anchor's current seq; the replay then returns the same capsule.
    if (res.code === 'stale-seq' && Number.isInteger(res.seq) && res.seq !== (rec.seq ?? 1)) {
      rec.seq = res.seq;
      continue;
    }
    break;
  }

  if (res.state === 'released' && res.ok) {
    rec.state = 'released';
    rec.verdictHash = res.verdictHash;
    rec.capsule = res.capsule;
    rec.capsuleCommit = res.capsuleCommit;
    rec.releaseReceipt = res.receipt;
    rec.releasedAt = res.receipt?.payload?.releasedAt ?? nowIso();
    rec.payee = res.payee;
    rec.recordHash = res.recordHash;
    rec.seq = Number.isInteger(res.seq) ? res.seq : (rec.seq ?? 1) + 1;
    rec.box = null;
    writeSeal(root, dealId, rec);
    return res;
  }
  if (res.state === 'shattered') {
    if (!readMarker(root, dealId)) {
      const reason = res.code === 'refund-verdict' ? 'refund-verdict' : (res.code || 'shattered');
      shatterDeal(root, dealId, rec, reason, { anchorAlreadyDone: true });
    }
    return res;
  }
  if (res.state === 'sealed' && res.code === 'invalid-insertion') {
    rec.attempts = res.attempts;
    if (Number.isInteger(res.seq)) rec.seq = res.seq;
    writeSeal(root, dealId, rec);
    return res;
  }
  return res;
}

/**
 * The lawful release: called by settlement with the rendered verdict and the adjudicator signer.
 * The adjudicator signs a verdict token; the token is inserted into the anchor; the anchor returns
 * the one capsule for the payee.
 */
export function tofuRelease(root, asset, { dealId, verdict, recordHash, payee, recipientPub, judge } = {}) {
  const found = findTofuRecord(root, asset);
  if (!found) throw new Error('tofu: no local tofu record for this deal on this machine');
  // 结算的 deal 是权威：按 asset 反查到的 tofu 记录必须属于这个 deal。否则被改指的 asset
  // （如 asset.ref 指向另一单的块）会让「A 单的裁决」变成一张给 B 单锚句柄的签名 token（混淆代理）。
  const wantId = dealId ?? asset?.tofu?.dealId ?? null;
  if (wantId && found.dealId !== wantId) throw new Error('tofu: asset does not belong to the deal being settled (tofu record dealId mismatch)');
  if (asset?.keyCommit && asset.keyCommit !== found.rec.keyCommit) throw new Error('tofu: asset keyCommit does not match the local tofu record');
  const id = found.dealId;
  if (!judge || typeof judge.signVerdict !== 'function') {
    throw new Error('tofu: release requires an adjudicator-signed verdict (tofuJudge with an Ed25519 key outside the wallet)');
  }
  if (!isHex64(recordHash) || !payee || !recipientPub) throw new Error('tofuRelease requires recordHash, payee and recipientPub');
  const token = judge.signVerdict({
    dealId: id, keyCommit: found.rec.keyCommit, outcome: 'release',
    ratio: verdict?.ratio ?? 1, reason: verdict?.reason ?? '', payee, recipientPub, recordHash,
  });
  const res = tofuInsert(root, asset, token);
  if (!res.ok) {
    const extra = res.attempts != null ? `, attempts=${res.attempts}/${res.maxAttempts}` : '';
    throw new Error(`tofu: verdict insertion rejected (${res.code || 'error'}${extra})`);
  }
  return {
    capsule: res.capsule, capsuleCommit: res.capsuleCommit, keyCommit: found.rec.keyCommit,
    ciphertextSha256: found.rec.ciphertextSha256, recordHash, payee, verdictHash: res.verdictHash,
  };
}

/**
 * Pre-flight check (before any settlement state change): the provided judge MUST match the
 * adjudicator pinned by the anchor handle at seal time. Throws on missing/mismatched judge.
 */
export function tofuCheckJudge(root, asset, judge) {
  const found = findTofuRecord(root, asset);
  if (!found) throw new Error('tofu: no local tofu record for this deal on this machine');
  if (!judge || typeof judge.signVerdict !== 'function' || !judge.judgeId || !judge.judgePub) {
    throw new Error('tofu v3 release requires the pinned adjudicator signer (tofuJudge)');
  }
  const anchor = resolveAnchorForRecord(root, found.rec);
  if (asset?.tofu?.anchorId && asset.tofu.anchorId !== anchor.record.anchorId) {
    throw new Error('tofu: anchor identity mismatch (pinned asset)');
  }
  const h = anchor.record.handles && Object.prototype.hasOwnProperty.call(anchor.record.handles, found.rec.anchor.handleId)
    ? anchor.record.handles[found.rec.anchor.handleId] : null;
  if (!h) throw new Error('tofu: anchor handle not found for this deal');
  if (h.dealId !== found.dealId || h.keyCommit !== found.rec.keyCommit
    || h.ciphertextSha256 !== found.rec.ciphertextSha256 || h.envelopeSha256 !== found.rec.envelopeSha256
    || h.policyHash !== found.rec.policyHash) {
    throw new Error('tofu: anchor handle policy does not match the sealed block');
  }
  if (judge.judgeId !== h.judgeId || judge.judgePub !== h.judgePub) {
    throw new Error('tofu: provided judge does not match the adjudicator pinned for this deal');
  }
  // Challenge the signer: a real holder of the pinned key can produce a token whose signature
  // verifies under h.judgePub; a forged object that merely copies the labels cannot.
  try {
    const probe = judge.signVerdict({
      dealId: found.dealId, keyCommit: h.keyCommit, outcome: 'release', ratio: 1, reason: 'preflight',
      payee: 'preflight', recipientPub: generateX25519Pair().publicB64, recordHash: '0'.repeat(64),
    });
    const ok = probe && probe.payload && typeof probe.sig === 'string'
      && probe.payload.judgeId === h.judgeId && probe.payload.dealId === found.dealId
      && probe.payload.keyCommit === h.keyCommit && probe.payload.outcome === 'release'
      && verifyCanonical(h.judgePub, probe.payload, probe.sig);
    if (!ok) throw new Error('probe signature does not verify');
  } catch (e) {
    throw new Error(`tofu: provided judge cannot sign under the pinned adjudicator key (${String(e?.message || e).slice(0, 80)})`);
  }
  return { ok: true, judgeId: h.judgeId };
}

/** Insert a judge-signed REFUND verdict: the anchor shatters the slot and returns the verdict hash. */
export function tofuRefund(root, asset, { dealId, verdict, judge } = {}) {
  const found = findTofuRecord(root, asset);
  if (!found) throw new Error('tofu: no local tofu record for this deal on this machine');
  const wantId = dealId ?? asset?.tofu?.dealId ?? null;
  if (wantId && found.dealId !== wantId) throw new Error('tofu: asset does not belong to the deal being settled (tofu record dealId mismatch)');
  if (asset?.keyCommit && asset.keyCommit !== found.rec.keyCommit) throw new Error('tofu: asset keyCommit does not match the local tofu record');
  const id = found.dealId;
  if (!judge || typeof judge.signVerdict !== 'function') throw new Error('tofu: refund requires the adjudicator signer');
  const token = judge.signVerdict({
    dealId: id, keyCommit: found.rec.keyCommit, outcome: 'refund', ratio: 0, reason: verdict?.reason ?? '',
  });
  return tofuInsert(root, asset, token);
}

/** Public local state of a deal's tofu slot. */
export function tofuState(root, asset) {
  const found = findTofuRecord(root, asset);
  const id = found?.dealId ?? asset?.tofu?.dealId ?? null;
  if (!id) return null;
  const marker = readMarker(root, id);
  if (!found) return marker ? { dealId: id, state: 'shattered', shatterReason: marker.reason, attempts: null, maxAttempts: null } : null;
  const rec = found.rec;
  return {
    dealId: id, state: marker ? 'shattered' : rec.state, attempts: rec.attempts ?? 0, maxAttempts: rec.policy?.maxAttempts ?? null,
    verdictHash: rec.verdictHash ?? null, payee: rec.payee ?? null, shatterReason: marker?.reason ?? null,
    anchorId: rec.anchor?.anchorId ?? null, handleId: rec.anchor?.handleId ?? null,
  };
}

/** Recipient opens the verdict capsule and decrypts back the exact original plaintext. */
export function tofuOpenRecipient(root, asset, capsule, recipientPrivateKey, aad) {
  const K = openCapsule(recipientPrivateKey, capsule, aad);
  if (sha256Hex(K) !== asset.keyCommit) throw new Error('tofu: capsule key does not match keyCommit');
  // Client root keeps the ciphertext under asset.ref; a recipient root that imported the file card
  // keeps it under asset.peerRef. Try both (basename guards against path tricks).
  let p = null;
  for (const field of ['ref', 'peerRef']) {
    if (asset?.[field]) {
      const q = join(root, 'escrow', basename(String(asset[field])));
      if (existsSync(q)) { p = q; break; }
    }
  }
  if (!p) throw new Error('tofu: ciphertext missing');
  const blob = readFileSync(p);
  const plain = gcmDecrypt(K, {
    iv: blob.subarray(0, IV_LEN).toString('base64'),
    tag: blob.subarray(IV_LEN, IV_LEN + TAG_LEN).toString('base64'),
    ct: blob.subarray(IV_LEN + TAG_LEN).toString('base64'),
  }, '');
  if (sha256Hex(plain) !== asset.sha256) throw new Error('tofu: envelope hash mismatch');
  return plain.subarray(SALT_LEN); // exact original bytes
}

/**
 * REST delivery helper. The v3 tofu ciphertext encrypts salt(32) || plaintext (so the public
 * asset.sha256 never equals a bare-plaintext hash); raw downloads must strip the envelope salt
 * and return the exact original bytes. Legacy assets pass through untouched.
 */
export function tofuUnwrapEnvelopeForDelivery(asset, buf) {
  if (asset?.tofu?.schema === TOFU3_SCHEMA) {
    const sl = Number.isInteger(asset.tofu.saltLen) ? asset.tofu.saltLen : TOFU3_SALT_LEN;
    if (!Buffer.isBuffer(buf) || buf.length < sl) throw new Error('tofu: decrypted envelope is shorter than its salt');
    return buf.subarray(sl);
  }
  return buf;
}
