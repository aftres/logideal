// BIP-340 Schnorr（secp256k1）——Nostr 事件签名的最小实现，只用 node:crypto 的哈希。
// 为什么自己写：Node 的 crypto 支持 Ed25519 和 ECDSA secp256k1，但不支持 Schnorr；
// Nostr 中继只认 BIP-340 签名，所以这笔账躲不开。这里只做签名/验签，不碰钱包身份。
// 坐标用 Jacobian，避免每步求逆；一次签名在本机约几毫秒。
import { createHash, randomBytes } from 'node:crypto';

const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const mod = (a, m = P) => ((a % m) + m) % m;

function powMod(base, exp, m = P) {
  let r = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const bytes32 = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
const toInt = (buf) => BigInt('0x' + Buffer.from(buf).toString('hex'));

function taggedHash(tag, ...parts) {
  const tagHash = createHash('sha256').update(tag).digest();
  return createHash('sha256').update(Buffer.concat([tagHash, tagHash, ...parts])).digest();
}

// Jacobian 点：(X, Y, Z)，Z = 0 表示无穷远
const INF = { X: 0n, Y: 1n, Z: 0n };
const G = { X: GX, Y: GY, Z: 1n };

function double(p) {
  if (p.Z === 0n || p.Y === 0n) return INF;
  const Y2 = mod(p.Y * p.Y);
  const S = mod(4n * p.X * Y2);
  const M = mod(3n * p.X * p.X);
  const X = mod(M * M - 2n * S);
  const Y = mod(M * (S - X) - 8n * Y2 * Y2);
  const Z = mod(2n * p.Y * p.Z);
  return { X, Y, Z };
}

function add(p, q) {
  if (p.Z === 0n) return q;
  if (q.Z === 0n) return p;
  const Z1Z1 = mod(p.Z * p.Z);
  const Z2Z2 = mod(q.Z * q.Z);
  const U1 = mod(p.X * Z2Z2);
  const U2 = mod(q.X * Z1Z1);
  const S1 = mod(p.Y * q.Z * Z2Z2);
  const S2 = mod(q.Y * p.Z * Z1Z1);
  if (U1 === U2) return S1 === S2 ? double(p) : INF;
  const H = mod(U2 - U1);
  const R = mod(S2 - S1);
  const H2 = mod(H * H);
  const H3 = mod(H2 * H);
  const X = mod(R * R - H3 - 2n * U1 * H2);
  const Y = mod(R * (U1 * H2 - X) - S1 * H3);
  const Z = mod(H * p.Z * q.Z);
  return { X, Y, Z };
}

function mul(p, k) {
  let r = INF;
  let b = p;
  let e = k;
  while (e > 0n) {
    if (e & 1n) r = add(r, b);
    b = double(b);
    e >>= 1n;
  }
  return r;
}

function affine(p) {
  if (p.Z === 0n) throw new Error('point at infinity');
  const zi = powMod(p.Z, P - 2n);
  const zi2 = mod(zi * zi);
  return { x: mod(p.X * zi2), y: mod(p.Y * zi2 * zi) };
}

function liftX(x) {
  if (x <= 0n || x >= P) return null;
  const c = mod(x * x * x + 7n);
  const y = powMod(c, (P + 1n) / 4n);
  if (mod(y * y) !== c) return null;
  return { x, y: (y & 1n) === 0n ? y : mod(P - y) };
}

export function randomSecretKey() {
  for (;;) {
    const sk = randomBytes(32);
    const n = toInt(sk);
    if (n > 0n && n < N) return sk;
  }
}

export function getPublicKey(secretKey) {
  const d0 = toInt(secretKey);
  if (d0 <= 0n || d0 >= N) throw new Error('secret key out of range');
  return bytes32(affine(mul(G, d0)).x);
}

// BIP-340：aux 省略时用全零（与参考实现一致，不影响安全性；有随机数更好）
export function schnorrSign(message, secretKey, aux = Buffer.alloc(32)) {
  if (message.length !== 32) throw new Error('message must be 32 bytes');
  if (secretKey.length !== 32) throw new Error('secret key must be 32 bytes');
  if (aux.length !== 32) throw new Error('aux must be 32 bytes');
  const d0 = toInt(secretKey);
  if (d0 <= 0n || d0 >= N) throw new Error('secret key out of range');
  const Ppt = affine(mul(G, d0));
  const d = (Ppt.y & 1n) === 0n ? d0 : N - d0;

  const t = Buffer.alloc(32);
  const auxHash = taggedHash('BIP0340/aux', aux);
  const dBytes = bytes32(d);
  for (let i = 0; i < 32; i += 1) t[i] = dBytes[i] ^ auxHash[i];

  const k0 = mod(toInt(taggedHash('BIP0340/nonce', t, bytes32(Ppt.x), message)), N);
  if (k0 === 0n) throw new Error('nonce is zero');
  const Rpt = affine(mul(G, k0));
  const k = (Rpt.y & 1n) === 0n ? k0 : N - k0;
  const e = mod(toInt(taggedHash('BIP0340/challenge', bytes32(Rpt.x), bytes32(Ppt.x), message)), N);
  const sig = Buffer.concat([bytes32(Rpt.x), bytes32(mod(k + e * d, N))]);
  if (!schnorrVerify(message, bytes32(Ppt.x), sig)) throw new Error('self-check failed: produced an invalid signature');
  return sig;
}

export function schnorrVerify(message, publicKey, signature) {
  try {
    if (message.length !== 32 || publicKey.length !== 32 || signature.length !== 64) return false;
    const Ppt = liftX(toInt(publicKey));
    if (!Ppt) return false;
    const r = toInt(signature.subarray(0, 32));
    const s = toInt(signature.subarray(32, 64));
    if (r >= P || s >= N) return false;
    const e = mod(toInt(taggedHash('BIP0340/challenge', signature.subarray(0, 32), publicKey, message)), N);
    const R = add(mul(G, s), mul({ X: Ppt.x, Y: Ppt.y, Z: 1n }, mod(N - e, N)));
    if (R.Z === 0n) return false;
    const a = affine(R);
    return (a.y & 1n) === 0n && a.x === r;
  } catch {
    return false;
  }
}

export const CURVE_ORDER = N;
