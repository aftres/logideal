// Nostr 事件（NIP-01）——只做「签名、验签、id」，不引入任何库。
// 事件 id = sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content]))，
// 签名 = BIP-340 Schnorr(事件 id)。中继自己会验一遍，所以签名错了根本发不出去。
import { createHash } from 'node:crypto';
import { getPublicKey, schnorrSign, schnorrVerify, CURVE_ORDER } from './secp256k1.js';

export const NOSTR_KIND_TEXT = 1;

export function serializeEvent(ev) {
  return JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]);
}

export function eventId(ev) {
  return createHash('sha256').update(serializeEvent(ev)).digest('hex');
}

export function signEvent({ kind = NOSTR_KIND_TEXT, tags = [], content = '', created_at }, secretKey) {
  const pubkey = getPublicKey(secretKey).toString('hex');
  const ev = {
    pubkey,
    created_at: created_at ?? Math.floor(Date.now() / 1000),
    kind,
    tags: tags.map((t) => t.map(String)),
    content: String(content),
  };
  ev.id = eventId(ev);
  ev.sig = schnorrSign(Buffer.from(ev.id, 'hex'), secretKey).toString('hex');
  return ev;
}

export function verifyEvent(ev) {
  try {
    if (!ev || typeof ev.id !== 'string' || ev.id.length !== 64) return false;
    if (typeof ev.pubkey !== 'string' || ev.pubkey.length !== 64) return false;
    if (typeof ev.sig !== 'string' || ev.sig.length !== 128) return false;
    if (!Number.isInteger(ev.created_at) || typeof ev.kind !== 'number' || !Array.isArray(ev.tags)) return false;
    if (typeof ev.content !== 'string') return false;
    if (eventId(ev) !== ev.id) return false;
    return schnorrVerify(Buffer.from(ev.id, 'hex'), Buffer.from(ev.pubkey, 'hex'), Buffer.from(ev.sig, 'hex'));
  } catch {
    return false;
  }
}

// 从传输身份（Ed25519）派生出本机专用的 Nostr 签名键：不新增需要备份的东西，
// 换一台机器重新生成传输身份就得到一把新键，互不影响。
export function nostrSecretFromTransport(identity) {
  const jwk = identity.privateKey.export({ format: 'jwk' });
  const seed = Buffer.from(jwk.d, 'base64url');
  const digest = createHash('sha256').update(Buffer.from('logideal/nostr/v1|')).update(seed).digest();
  let n = BigInt('0x' + digest.toString('hex')) % CURVE_ORDER;
  if (n === 0n) n = 1n;
  return Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
}
