// LogiDeal transport v1 prototype — blind mailbox + outer box.
// This module never touches cards, signatures or recordHash: it only moves bytes.
// Design constraints:
//   - mailbox id is derived from a separate transport key, never from walletId
//   - write token and read token are separate (a sender can push, not pull)
//   - outer box binds the mailbox id in its AAD, so a blob moved to another
//     mailbox fails to open
//   - Ed25519 transport key is converted to X25519 for encryption, reusing the
//     same birational map as the card layer
import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes, sign, verify,
} from 'node:crypto';
import { ed25519PrivateToX25519, ed25519PublicToX25519, generateX25519Pair } from './filekey.js';

const INFO = 'logideal/transport/v1';
const MAGIC = Buffer.from('LDT1');

// 一个盒子能装多大：4 MiB 文件卡 base64 后约 5.6 MB，卡片信封再套一层加密 base64 约 7.5 MB。
// 上限取 8 MB，与现有 HTTP 卡片接口一致；中继也按这个数收，避免「能生成却发不出去」。
export const MAX_BOX_BYTES = 8 * 1024 * 1024;
const IV_LEN = 12;
const TAG_LEN = 16;
const SALT_LEN = 16;
const EPK_LEN = 32;
const HEADER_LEN = MAGIC.length + EPK_LEN + SALT_LEN + IV_LEN + TAG_LEN;

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(String(s), 'base64url');

function rawEd25519Public(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') throw new Error('expected an Ed25519 public key');
  return jwk.x;
}

export function mailboxIdOf(publicKey) {
  return b64u(createHash('sha256').update(unb64u(rawEd25519Public(publicKey))).digest().subarray(0, 16));
}

export function createTransportIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey,
    privateKey,
    pub: rawEd25519Public(publicKey),
    mailboxId: mailboxIdOf(publicKey),
  };
}

export function transportPublicFromB64(pub) {
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: String(pub) }, format: 'jwk' });
}

// 传输身份要能存盘：私钥只落本机（PKCS8 PEM），公钥/邮筒号可公开。
export function exportTransportIdentity(identity) {
  return {
    v: 1,
    privateKeyPem: identity.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
    pub: identity.pub,
    mailboxId: identity.mailboxId,
  };
}

export function importTransportIdentity(saved) {
  if (!saved?.privateKeyPem) throw new Error('saved transport identity has no private key');
  const privateKey = createPrivateKey(saved.privateKeyPem);
  const publicKey = createPublicKey(privateKey);
  const pub = rawEd25519Public(publicKey);
  if (saved.pub && saved.pub !== pub) throw new Error('saved transport public key does not match its private key');
  return { publicKey, privateKey, pub, mailboxId: mailboxIdOf(publicKey) };
}

// ===== tokens =====
// A token is self-certifying: it carries the transport public key, and the
// relay checks mailboxId == sha256(pub)[0..16]. No registration step.
export function issueToken(identity, role, ttlSec) {
  if (role !== 'read' && role !== 'write') throw new Error('token role must be read or write');
  if (!Number.isInteger(ttlSec) || ttlSec <= 0) throw new Error('token ttl must be a positive integer');
  const exp = Math.floor(Date.now() / 1000) + ttlSec;
  const body = `${identity.mailboxId}|${role}|${exp}`;
  const sig = sign(null, Buffer.from(body), identity.privateKey).toString('base64url');
  return b64u(JSON.stringify({ v: 1, pub: identity.pub, mailboxId: identity.mailboxId, role, exp, sig }));
}

export function verifyToken(token, expectedRole, nowSec = Math.floor(Date.now() / 1000)) {
  let t;
  try { t = JSON.parse(unb64u(token).toString('utf8')); } catch { throw new Error('malformed transport token'); }
  if (!t || t.v !== 1) throw new Error('unsupported transport token');
  if (t.role !== expectedRole) throw new Error(`token role mismatch (need ${expectedRole})`);
  if (!Number.isInteger(t.exp) || t.exp <= nowSec) throw new Error('transport token expired');
  const publicKey = transportPublicFromB64(t.pub);
  if (mailboxIdOf(publicKey) !== t.mailboxId) throw new Error('token mailbox does not match its key');
  const body = `${t.mailboxId}|${t.role}|${t.exp}`;
  if (!verify(null, Buffer.from(body), publicKey, unb64u(t.sig))) throw new Error('bad transport token signature');
  return { mailboxId: t.mailboxId, pub: t.pub, role: t.role, exp: t.exp };
}

// ===== outer box =====
// Wire format (binary, no second base64):
//   magic(4) | epk(32) | salt(16) | iv(12) | tag(16) | ciphertext
export function sealBox(recipientPublicKey, plaintext, mailboxId) {
  const recipientX = ed25519PublicToX25519(recipientPublicKey);
  const eph = generateX25519Pair();
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: recipientX });
  const salt = randomBytes(SALT_LEN);
  const aad = `${INFO}|${mailboxId}`;
  const key = Buffer.from(hkdfSync('sha256', shared, salt, Buffer.from(aad), 32));
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return Buffer.concat([MAGIC, unb64u(eph.publicB64), salt, iv, cipher.getAuthTag(), ct]);
}

export function openBox(identity, box, mailboxId) {
  const buf = Buffer.from(box);
  if (buf.length < HEADER_LEN || !buf.subarray(0, 4).equals(MAGIC)) throw new Error('not a transport box');
  let off = MAGIC.length;
  const epk = buf.subarray(off, off += EPK_LEN);
  const salt = buf.subarray(off, off += SALT_LEN);
  const iv = buf.subarray(off, off += IV_LEN);
  const tag = buf.subarray(off, off += TAG_LEN);
  const ct = buf.subarray(off);
  const recipientPriv = ed25519PrivateToX25519(identity.privateKey, identity.publicKey);
  const ephemeralPub = createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64u(epk) }, format: 'jwk' });
  const shared = diffieHellman({ privateKey: recipientPriv, publicKey: ephemeralPub });
  const aad = `${INFO}|${mailboxId}`;
  const key = Buffer.from(hkdfSync('sha256', shared, salt, Buffer.from(aad), 32));
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}
