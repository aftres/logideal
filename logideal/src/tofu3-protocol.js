// LogiDeal Tofu v3 ("Noise-Anchored Monolith") — shared protocol helpers (isolated tree only).
//
// Everything a verdict token / anchor receipt needs to be signed and verified WITHOUT the
// local anchor: canonical JSON + Ed25519 over the canonical bytes.
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalize } from './canonical.js';
import { sha256Hex } from './filekey.js';

export const TOFU3_SCHEMA = 'logideal-tofu-key@3';
export const TOFU3_ANCHOR_SCHEMA = 'logideal-tofu3-anchor@1';
export const TOFU3_TOKEN_TYPE = 'tofu3-verdict-token';
export const TOFU3_RECEIPT_TYPE = 'tofu3-release-receipt';
export const TOFU3_INSERT_TYPE = 'tofu3-insert-request';
export const TOFU3_DESTROY_TYPE = 'tofu3-destroy-request';
export const TOFU3_PIN_TYPE = 'tofu3-anchor-pin';
export const TOFU3_DEFAULT_MAX_ATTEMPTS = 3;
export const TOFU3_MAX_ATTEMPTS_LIMIT = 10;
export const TOFU3_SALT_LEN = 32;

export function publicKeyB64Of(keyLike) {
  const pub = keyLike && keyLike.type === 'public' ? keyLike : createPublicKey(keyLike);
  return pub.export({ type: 'spki', format: 'der' }).toString('base64');
}

export function publicKeyFromB64(b64) {
  return createPublicKey({ key: Buffer.from(String(b64), 'base64'), format: 'der', type: 'spki' });
}

/** LogiDeal wallet-id convention: first 16 hex chars of SHA-256 over the SPKI DER bytes. */
export function idOfPublicKeyB64(b64) {
  return sha256Hex(Buffer.from(String(b64), 'base64')).slice(0, 16);
}

export function signCanonical(privateKey, payload) {
  return sign(null, Buffer.from(canonicalize(payload), 'utf8'), privateKey).toString('base64');
}

export function verifyCanonical(publicKeyB64, payload, sigB64) {
  try {
    if (typeof sigB64 !== 'string' || !sigB64) return false;
    return verify(null, Buffer.from(canonicalize(payload), 'utf8'), publicKeyFromB64(publicKeyB64), Buffer.from(sigB64, 'base64'));
  } catch {
    return false;
  }
}

export function privateKeyFromPem(pem) {
  return createPrivateKey(String(pem));
}

export function signingKeyOfPem(pem) {
  const privateKey = privateKeyFromPem(pem);
  const publicKey = createPublicKey(privateKey);
  const publicB64 = publicKeyB64Of(publicKey);
  return { privateKey, publicKey, publicB64, id: idOfPublicKeyB64(publicB64) };
}

/** Stable hash of a verdict token (payload + signature); the anchor's one-shot key. */
export function tofu3TokenHash(token) {
  return sha256Hex(Buffer.from(canonicalize({ payload: token.payload, sig: token.sig }), 'utf8'));
}

export function tofu3ReleaseReceiptPayload({ anchorId, dealId, handleId, verdictHash, capsuleCommit, payee, recordHash, releasedAt }) {
  return { v: 3, type: TOFU3_RECEIPT_TYPE, anchorId, dealId, handleId, verdictHash, capsuleCommit, payee, recordHash, releasedAt };
}

/**
 * Payload of a local-touch destroy request. The anchor only destroys a handle when this is
 * signed by the very client key the handle was sealed for, and (anchorId, handleId, dealId,
 * keyCommit) all match the handle — so a poisoned wallet block or pending entry that merely
 * names somebody else's handleId can never destroy it.
 */
export function tofu3DestroyPayload({ anchorId, handleId, dealId, keyCommit, reason, at }) {
  return {
    v: 3, type: TOFU3_DESTROY_TYPE, anchorId, handleId, dealId, keyCommit,
    reason: String(reason ?? 'shatter').slice(0, 200), at,
  };
}

/**
 * Payload of the anchor-signed pin (wallet/tofu-anchor.json). The anchor signs its own identity
 * + directory once; a pin whose signature does not verify under edPublicB64 is rejected (tampered
 * or forged), so simply editing the wallet pin cannot redirect a settlement to a fake anchor.
 */
export function tofu3PinPayload({ anchorDir, anchorId, edPublicB64, at }) {
  return { v: 3, type: TOFU3_PIN_TYPE, anchorDir, anchorId, edPublicB64, at };
}

export function isHex64(v) {
  return typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
}

export function isIso(v) {
  return typeof v === 'string' && Number.isFinite(Date.parse(v));
}
