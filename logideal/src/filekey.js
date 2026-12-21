// LogiDeal v0.2.2 — 卡片内层加密 + 一单一钥 + 密钥胶囊（T16.0a/b/c）
// 这里只做密码学原语，不碰卡片/交易状态：
//   1. Ed25519 -> X25519（RFC 7748 birational map；不新增钱包身份密钥）
//   2. 卡片 payload 加密：发送方每张卡临时 X25519 + 收件方长期 X25519，HKDF + AES-256-GCM
//   3. 文件钥匙胶囊：每单一次性 X25519 收件公钥 + 临时发送方公钥，AAD 绑定 dealId/recordHash/收款方
// 卡片外层仍保留 from/type/sig：传输通道可以完全不可信，签名与解密都不依赖通道。
import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, timingSafeEqual,
} from 'node:crypto';
import { canonicalize } from './canonical.js';

const P = (1n << 255n) - 19n;
const CARD_ALG = 'x25519-hkdf-sha256-aes-256-gcm';
const CAPSULE_ALG = 'x25519-hkdf-sha256-aes-256-gcm';
const HKDF_INFO = 'logideal/filekey/v1';
const IV_LEN = 12;
const TAG_LEN = 16;

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(String(s), 'base64url');

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function leToBigInt(buf) {
  let n = 0n;
  for (let i = buf.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(buf[i]);
  return n;
}

function bigIntToLe32(n) {
  const out = Buffer.alloc(32);
  let v = n;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 255n);
    v >>= 8n;
  }
  return out;
}

// Ed25519 公钥的 y 坐标（去掉最高位符号）→ X25519 的 u 坐标：u = (1+y)/(1-y) mod p
export function ed25519PublicToX25519(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') throw new Error('expected an Ed25519 public key');
  const yBytes = unb64u(jwk.x);
  yBytes[31] &= 0x7f;
  const y = leToBigInt(yBytes);
  const u = ((1n + y) % P) * modPow((1n - y + P) % P, P - 2n, P) % P;
  return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64u(bigIntToLe32(u)) }, format: 'jwk' });
}

// Ed25519 私钥（32 字节 seed）→ X25519 标量 = clamp(SHA-512(seed)[0..32])
export function ed25519PrivateToX25519(privateKey, publicKey) {
  const jwk = privateKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d) throw new Error('expected an Ed25519 private key');
  const seed = unb64u(jwk.d);
  const h = createHash('sha512').update(seed).digest();
  const scalar = Buffer.from(h.subarray(0, 32));
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  const pub = ed25519PublicToX25519(publicKey);
  return createPrivateKey({
    key: { kty: 'OKP', crv: 'X25519', d: b64u(scalar), x: pub.export({ format: 'jwk' }).x },
    format: 'jwk',
  });
}

export function x25519PublicB64(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'X25519') throw new Error('expected an X25519 public key');
  return jwk.x;
}

export function x25519PublicFromB64(value) {
  const x = String(value ?? '').trim();
  if (!x) throw new Error('missing X25519 public key');
  return createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x }, format: 'jwk' });
}

export function x25519PrivateFromJwk(jwk) {
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'X25519' || !jwk.d || !jwk.x) {
    throw new Error('invalid X25519 private key');
  }
  return createPrivateKey({ key: jwk, format: 'jwk' });
}

export function generateX25519Pair() {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  return { privateKey, publicKey, publicB64: x25519PublicB64(publicKey) };
}

export function generateFileKey() {
  return randomBytes(32);
}

export function keyCommit(key) {
  return sha256Hex(Buffer.from(key));
}

function hkdf(shared, salt, aad) {
  return Buffer.from(hkdfSync('sha256', shared, salt, Buffer.from(`${HKDF_INFO}|${aad}`), 32));
}

function aesEncrypt(key, plaintext, aad) {
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: b64u(iv), ct: b64u(ct), tag: b64u(cipher.getAuthTag()) };
}

function aesDecrypt(key, box, aad) {
  const iv = unb64u(box.iv);
  const tag = unb64u(box.tag);
  if (iv.length !== IV_LEN || tag.length !== TAG_LEN) throw new Error('encrypted card has an invalid IV or tag');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(unb64u(box.ct)), decipher.final()]);
}

// ===== 卡片 payload 加密 =====
// recipientPublicKey = 收件方的 Ed25519 公钥（KeyObject）。发送方每张卡生成一次性 X25519。
export function encryptCardPayload(recipientPublicKey, payload, meta = {}) {
  const recipientX = ed25519PublicToX25519(recipientPublicKey);
  const eph = generateX25519Pair();
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: recipientX });
  const salt = randomBytes(16);
  const aad = `${meta.type ?? ''}|${meta.from ?? ''}|${meta.at ?? ''}`;
  const key = hkdf(shared, salt, aad);
  const box = aesEncrypt(key, Buffer.from(JSON.stringify(payload)), aad);
  return {
    v: 1,
    alg: CARD_ALG,
    epk: eph.publicB64,
    salt: b64u(salt),
    iv: box.iv,
    ct: box.ct,
    tag: box.tag,
  };
}

// wallet = 收件方钱包（用它的 Ed25519 私钥转换出 X25519 私钥）
export function decryptCardPayload(wallet, enc, meta = {}) {
  if (!enc || enc.v !== 1 || enc.alg !== CARD_ALG) throw new Error('unsupported encrypted card format');
  const recipientPriv = ed25519PrivateToX25519(wallet.privateKey, wallet.publicKey);
  const ephPub = x25519PublicFromB64(enc.epk);
  const shared = diffieHellman({ privateKey: recipientPriv, publicKey: ephPub });
  const aad = `${meta.type ?? ''}|${meta.from ?? ''}|${meta.at ?? ''}`;
  const key = hkdf(shared, unb64u(enc.salt), aad);
  const plain = aesDecrypt(key, enc, aad);
  return JSON.parse(plain.toString('utf8'));
}

// ===== 文件钥匙胶囊 =====
// recipientPublicKey = 本单一次性 X25519 公钥；aad = dealId|recordHash|payeeWalletId
export function createCapsule(recipientPublicKey, fileKey, aad) {
  const key = Buffer.from(fileKey);
  if (key.length !== 32) throw new Error('file key must be 32 bytes');
  const eph = generateX25519Pair();
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: recipientPublicKey });
  const salt = randomBytes(16);
  const derived = hkdf(shared, salt, aad);
  const box = aesEncrypt(derived, key, aad);
  return {
    v: 1,
    alg: CAPSULE_ALG,
    epk: eph.publicB64,
    salt: b64u(salt),
    iv: box.iv,
    ct: box.ct,
    tag: box.tag,
  };
}

export function openCapsule(recipientPrivateKey, capsule, aad) {
  if (!capsule || capsule.v !== 1 || capsule.alg !== CAPSULE_ALG) throw new Error('unsupported file-key capsule');
  const ephPub = x25519PublicFromB64(capsule.epk);
  const shared = diffieHellman({ privateKey: recipientPrivateKey, publicKey: ephPub });
  const derived = hkdf(shared, unb64u(capsule.salt), aad);
  const key = aesDecrypt(derived, capsule, aad);
  if (key.length !== 32) throw new Error('file-key capsule did not contain a 32-byte key');
  return key;
}

export function capsuleCommit(capsule) {
  return sha256Hex(canonicalize(capsule));
}

export function sameCommit(a, b) {
  const x = String(a ?? '');
  const y = String(b ?? '');
  if (x.length !== y.length) return false;
  try {
    return timingSafeEqual(Buffer.from(x), Buffer.from(y));
  } catch {
    return false;
  }
}

export function fileKeyAad(dealId, recordHash, payeeWalletId) {
  return `${dealId}|${recordHash}|${payeeWalletId}`;
}

export const CARD_ENCRYPTION_ALG = CARD_ALG;
export const FILE_KEY_CAPSULE_ALG = CAPSULE_ALG;
