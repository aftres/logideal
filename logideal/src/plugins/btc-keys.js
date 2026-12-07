// 每单临时比特币密钥（D-52）——只在本机生成、只在本机使用、只为本单服务。
//
// 为什么是每单一把：
//   - 一把钥只影响一单；丢了/泄了不会连带其他单子。
//   - 2-of-2 里这把钥只是“两把中的一把”，另一把在对方手里；本机被攻破也只拿到一半。
//   - 不派生、不导出、不联网；私钥加密后落在钱包目录内（与 wallet.key 同机，沿用 v0.1 本机信任模型）。
//
// 这不是钱包，也不承诺“比硬件钱包更安全”。它只是让 2-of-2 的两把钥不来自同一个地方。
import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { getCrypto, activeCryptoName } from '../crypto.js';
import { loadOrCreateWalletKey } from '../escrow.js';
import { deriveBtcAddress, sha256 } from './btc-codec.js';

const KEY_DIR = 'coin-keys';
const DEAL_RE = /^[A-Za-z0-9_-]{1,120}$/;

function coinKeyDir(root) {
  return join(root, KEY_DIR);
}

function coinKeyPath(root, dealId) {
  if (!DEAL_RE.test(String(dealId ?? ''))) throw new Error('invalid deal id for a per-deal coin key');
  return join(coinKeyDir(root), `${dealId}.key.enc`);
}

function keyImpl() {
  return getCrypto(activeCryptoName());
}

function keyBytes(root) {
  const key = loadOrCreateWalletKey(root);
  const impl = keyImpl();
  const want = impl.keyLen ?? 32;
  if (key.length !== want) throw new Error(`coin key encryption needs ${want}-byte wallet.key (got ${key.length})`);
  return { key, impl };
}

// 33 字节压缩公钥：JPK 的 x/y 都是 32 字节，前缀由 y 的奇偶决定。
function compressedPubkey(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'secp256k1') {
    throw new Error('generated key is not secp256k1');
  }
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  if (x.length !== 32 || y.length !== 32) throw new Error('secp256k1 public key has an unexpected length');
  const prefix = (y[y.length - 1] & 1) === 1 ? 0x03 : 0x02;
  return Buffer.concat([Buffer.from([prefix]), x]);
}

export function generateCoinKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const pub = compressedPubkey(publicKey).toString('hex');
  const der = privateKey.export({ type: 'pkcs8', format: 'der' });
  return {
    privateKey,
    pub,
    address: deriveBtcAddress(pub, 'p2wpkh'),
    privateDer: der,
  };
}

export function saveCoinKey(root, dealId, generated) {
  const { key, impl } = keyBytes(root);
  const dir = coinKeyDir(root);
  mkdirSync(dir, { recursive: true });
  const payload = {
    v: 1,
    dealId,
    pub: generated.pub,
    der: Buffer.from(generated.privateDer).toString('base64'),
    createdAt: new Date().toISOString(),
    note: 'per-deal secp256k1 key; encrypted with this wallet wallet.key; never export',
  };
  writeFileSync(coinKeyPath(root, dealId), impl.encrypt(key, Buffer.from(JSON.stringify(payload), 'utf8')));
  return { dealId, pub: generated.pub, address: generated.address };
}

export function hasCoinKey(root, dealId) {
  try { return existsSync(coinKeyPath(root, dealId)); } catch { return false; }
}

export function loadCoinKey(root, dealId, expectedPub = null) {
  const p = coinKeyPath(root, dealId);
  if (!existsSync(p)) throw new Error(`no per-deal coin key for ${dealId} on this machine (was the deal created here?)`);
  const { key, impl } = keyBytes(root);
  let payload;
  try {
    payload = JSON.parse(impl.decrypt(key, readFileSync(p)).toString('utf8'));
  } catch {
    throw new Error(`coin key for ${dealId} cannot be decrypted with this wallet's wallet.key`);
  }
  if (payload?.v !== 1 || payload.dealId !== dealId || typeof payload.pub !== 'string' || typeof payload.der !== 'string') {
    throw new Error(`coin key file for ${dealId} is malformed`);
  }
  if (expectedPub && String(expectedPub).toLowerCase() !== payload.pub.toLowerCase()) {
    throw new Error(`coin key for ${dealId} belongs to a different public key`);
  }
  const privateKey = createPrivateKey({ key: Buffer.from(payload.der, 'base64'), format: 'der', type: 'pkcs8' });
  return { privateKey, pub: payload.pub };
}

// BIP143 P2WSH 签名：摘要 = dSHA256(preimage)。Node 的 crypto.sign('sha256', data) 会先算一次
// SHA-256，所以这里传 SHA-256(preimage)，最终被签的正好是 dSHA256(preimage) = sighash。
// 不自己实现 ECDSA，签名运算交给 OpenSSL；密钥只在本进程内存里。
export function signPreimage(privateKey, preimage) {
  return sign('sha256', sha256(preimage), privateKey);
}

// D-49 地址归属挑战：验证方按 SHA256(challenge) 验签，所以这里同样用 sha256 算法。
export function signChallenge(privateKey, challenge) {
  return sign('sha256', Buffer.from(String(challenge), 'utf8'), privateKey);
}
