// BTC 编解码原语（插件内部共享，不是核心）。
//
// 这里只做「可复算的字节与数学」：哈希、base58check、bech32/bech32m、地址↔脚本、
// secp256k1 公钥点。没有网络、没有私钥、没有广播；上层插件（只读观察者 / PSBT）按需引用。
//
// D-40：核心不 import 这个文件；删掉整个 plugins/ 目录，判决、托管、卡片照常工作。
import { createHash } from 'node:crypto';

export const sha256 = (b) => createHash('sha256').update(b).digest();
export const dsha256 = (b) => sha256(sha256(b));

export function hash160(buf) {
  let h;
  try {
    h = createHash('ripemd160');
  } catch {
    throw new Error('ripemd160 is unavailable in this Node build; legacy P2PKH/P2SH addresses cannot be derived');
  }
  return h.update(sha256(buf)).digest();
}

// ===== base58check =====
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58Decode(s) {
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) return null;
    n = n * 58n + BigInt(i);
  }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (let i = 0; i < s.length && s[i] === '1'; i += 1) out.unshift(0);
  return Buffer.from(out);
}

export function base58Encode(buf) {
  let n = 0n;
  for (const byte of buf) n = (n << 8n) | BigInt(byte);
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (let i = 0; i < buf.length && buf[i] === 0; i += 1) out = '1' + out;
  return out;
}

export function base58CheckEncode(payload) {
  return base58Encode(Buffer.concat([payload, dsha256(payload).subarray(0, 4)]));
}

// 返回去掉校验和后的 payload；校验失败返回 null。
export function base58CheckDecode(s) {
  const raw = base58Decode(s);
  if (!raw || raw.length < 5) return null;
  const payload = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  if (!checksum.equals(dsha256(payload).subarray(0, 4))) return null;
  return payload;
}

// ===== bech32 / bech32m =====
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

export function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

export function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i += 1) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function convertBits(data, from, to, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const v of data) {
    if (v < 0 || (v >> from) !== 0) return null;
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) { bits -= to; out.push((acc >> bits) & maxv); }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    return null;
  }
  return out;
}

export function bech32Encode(hrp, words) {
  const version = words[0];
  const constant = version === 0 ? BECH32_CONST : BECH32M_CONST;
  const values = [...words, 0, 0, 0, 0, 0, 0];
  const pm = polymod(hrpExpand(hrp).concat(values)) ^ constant;
  const checksum = [];
  for (let i = 0; i < 6; i += 1) checksum.push((pm >> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...checksum].map((v) => CHARSET[v]).join('')}`;
}

// 返回 { hrp, words }；失败抛错（错误信息直接给人看）。
export function bech32Decode(address) {
  const a = String(address);
  if (a !== a.toLowerCase() && a !== a.toUpperCase()) {
    throw new Error('bech32 address must not mix upper and lower case');
  }
  const s = a.toLowerCase();
  if (s.length > 90) throw new Error('bech32 address is too long (max 90 chars)');
  const sep = s.lastIndexOf('1');
  if (sep < 1 || sep + 7 > s.length) throw new Error('bech32 address has no valid separator/checksum');
  const hrp = s.slice(0, sep);
  const dataChars = s.slice(sep + 1);
  if (!['bc', 'tb', 'bcrt'].includes(hrp)) throw new Error(`unknown bech32 network prefix "${hrp}"`);
  const data = [];
  for (const ch of dataChars) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) throw new Error(`invalid bech32 character "${ch}"`);
    data.push(v);
  }
  const version = data[0];
  if (version < 0 || version > 16) throw new Error('invalid witness version');
  const want = version === 0 ? BECH32_CONST : BECH32M_CONST;
  if (polymod(hrpExpand(hrp).concat(data)) !== want) {
    throw new Error(version === 0 ? 'bad bech32 checksum' : 'bad bech32m checksum');
  }
  return { hrp, version, words: data.slice(0, -6) };
}

// ===== secp256k1 公钥点（标准曲线运算）=====
const SECP_P = 2n ** 256n - 2n ** 32n - 977n;

export function modpow(base, exp, mod) {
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

export function pubkeyToPoint(buf) {
  if (buf.length === 33 && (buf[0] === 0x02 || buf[0] === 0x03)) {
    const x = BigInt(`0x${buf.subarray(1).toString('hex')}`);
    if (x >= SECP_P) throw new Error('pubkey x is out of range');
    const y2 = (modpow(x, 3n, SECP_P) + 7n) % SECP_P;
    let y = modpow(y2, (SECP_P + 1n) / 4n, SECP_P); // p ≡ 3 (mod 4)
    if ((y * y) % SECP_P !== y2) throw new Error('pubkey is not on secp256k1');
    if ((y & 1n) !== BigInt(buf[0] & 1)) y = SECP_P - y;
    return { x, y };
  }
  if (buf.length === 65 && buf[0] === 0x04) {
    const x = BigInt(`0x${buf.subarray(1, 33).toString('hex')}`);
    const y = BigInt(`0x${buf.subarray(33, 65).toString('hex')}`);
    if (x >= SECP_P || y >= SECP_P) throw new Error('pubkey coordinate is out of range');
    if ((y * y) % SECP_P !== (modpow(x, 3n, SECP_P) + 7n) % SECP_P) {
      throw new Error('pubkey is not on secp256k1');
    }
    return { x, y };
  }
  throw new Error('pubkey must be 33-byte compressed or 65-byte uncompressed secp256k1 hex');
}

export function pointToSpki({ x, y }) {
  const pad = (n) => n.toString(16).padStart(64, '0');
  // 30 56 30 10 06 07 2a8648ce3d0201 06 05 2b8104000a 03 42 00 04 || X || Y
  return Buffer.from(`3056301006072a8648ce3d020106052b8104000a03420004${pad(x)}${pad(y)}`, 'hex');
}

export function pubkeySpki(buf) {
  const point = pubkeyToPoint(buf);
  return createPublicKey({ key: pointToSpki(point), format: 'der', type: 'spki' });
}

// ===== ECDSA（raw digest）=====
// Node 的 crypto.sign/verify 对 EC 密钥会先做一次 SHA-256，不能直接验证比特币的
// sighash（它本身已经是哈希）。这里用标准曲线运算做「对 32 字节摘要」的验证，
// 不发明密码学，也不依赖任何第三方库。
export const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

const mod = (a, m = SECP_P) => { const r = a % m; return r >= 0n ? r : r + m; };

function pointDouble(p) {
  if (!p || p.y === 0n) return null;
  const l = mod(3n * p.x * p.x * modpow(2n * p.y, SECP_P - 2n, SECP_P));
  const x = mod(l * l - 2n * p.x);
  const y = mod(l * (p.x - x) - p.y);
  return { x, y };
}

function pointAdd(p, q) {
  if (!p) return q;
  if (!q) return p;
  if (p.x === q.x) {
    if (mod(p.y + q.y) === 0n) return null;
    return pointDouble(p);
  }
  const l = mod((q.y - p.y) * modpow(mod(q.x - p.x), SECP_P - 2n, SECP_P));
  const x = mod(l * l - p.x - q.x);
  const y = mod(l * (p.x - x) - p.y);
  return { x, y };
}

function pointMul(k, p) {
  let n = mod(k, SECP_N);
  let out = null;
  let addend = p;
  while (n > 0n) {
    if (n & 1n) out = pointAdd(out, addend);
    addend = pointDouble(addend);
    n >>= 1n;
  }
  return out;
}

function derReadInt(r, label) {
  if (r.u8() !== 0x02) throw new Error(`DER ${label} must be INTEGER`);
  const len = r.u8();
  if (len === 0) throw new Error(`DER ${label} must not be empty`);
  const raw = r.bytes(len);
  if (raw[0] & 0x80) throw new Error(`DER ${label} must be positive`);
  return BigInt(`0x${raw.toString('hex')}`);
}

export function decodeDerSignature(der) {
  const buf = Buffer.isBuffer(der) ? der : Buffer.from(String(der).trim(), 'hex');
  let pos = 0;
  const needBytes = (n) => {
    if (pos + n > buf.length) throw new Error('truncated DER signature');
    const out = buf.subarray(pos, pos + n);
    pos += n;
    return out;
  };
  const u8 = () => needBytes(1)[0];
  const r = { u8, bytes: needBytes, get done() { return pos === buf.length; } };
  if (u8() !== 0x30) throw new Error('signature must be DER (0x30)');
  const total = u8();
  if (total !== buf.length - 2) throw new Error(`DER length says ${total} but got ${buf.length - 2}`);
  const rr = derReadInt(r, 'r');
  const ss = derReadInt(r, 's');
  if (!r.done) throw new Error('DER signature has trailing bytes');
  if (rr <= 0n || rr >= SECP_N) throw new Error('signature r is out of range');
  if (ss <= 0n || ss >= SECP_N) throw new Error('signature s is out of range');
  return { r: rr, s: ss };
}

function derWriteInt(n) {
  if (n <= 0n) throw new Error('ECDSA integer must be positive');
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let b = Buffer.from(hex, 'hex');
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return Buffer.concat([Buffer.from([0x02, b.length]), b]);
}

export function encodeDerSignature(r, s) {
  const body = Buffer.concat([derWriteInt(r), derWriteInt(s)]);
  if (body.length > 127) throw new Error('DER signature body is too long');
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

// 低 S 规范化：只改编码，不改签名有效性；比特币标准性要求 low-S。
export function normalizeDerSignature(der) {
  const { r, s } = decodeDerSignature(der);
  return encodeDerSignature(r, s > SECP_N / 2n ? SECP_N - s : s);
}

// 验证「DER 签名对 32 字节摘要」；digest 已经是哈希结果，不再二次哈希。
export function verifyDigest(pubkey, digest, derSignature) {
  const buf = Buffer.isBuffer(digest) ? digest : Buffer.from(String(digest).trim(), 'hex');
  if (buf.length !== 32) throw new Error('digest must be 32 bytes');
  const { r, s } = decodeDerSignature(derSignature);
  const Q = pubkeyToPoint(Buffer.isBuffer(pubkey) ? pubkey : Buffer.from(String(pubkey).trim(), 'hex'));
  const z = BigInt(`0x${buf.toString('hex')}`);
  const w = modpow(s, SECP_N - 2n, SECP_N);
  const u1 = mod(z * w, SECP_N);
  const u2 = mod(r * w, SECP_N);
  const R = pointAdd(pointMul(u1, SECP_G), pointMul(u2, Q));
  if (!R) return false;
  return mod(R.x, SECP_N) === r;
}


// ===== 地址 ↔ 脚本 =====
const OP_DUP = 0x76;
const OP_HASH160 = 0xa9;
const OP_EQUAL = 0x87;
const OP_EQUALVERIFY = 0x88;
const OP_CHECKSIG = 0xac;

function pushScript(program) {
  if (program.length < 1 || program.length > 75) throw new Error('script push must be 1..75 bytes');
  return Buffer.concat([Buffer.from([program.length]), program]);
}

export function p2pkhScript(h) {
  return Buffer.concat([Buffer.from([OP_DUP, OP_HASH160, 0x14]), h, Buffer.from([OP_EQUALVERIFY, OP_CHECKSIG])]);
}

export function p2shScript(h) {
  return Buffer.concat([Buffer.from([OP_HASH160, 0x14]), h, Buffer.from([OP_EQUAL])]);
}

export function witnessScript(version, program) {
  if (version < 0 || version > 16) throw new Error('witness version must be 0..16');
  const op = version === 0 ? 0x00 : 0x50 + version;
  return Buffer.concat([Buffer.from([op, program.length]), program]);
}

// 解析主网/测试网/regtest 地址；返回 { valid, network, type, script, ... } 或 { valid:false, reason }。
export function decodeAddress(address) {
  const a = String(address ?? '').trim();
  if (!a) return { valid: false, network: null, type: null, reason: 'empty address' };
  const lower = a.toLowerCase();
  if (lower.startsWith('bc1') || lower.startsWith('tb1') || lower.startsWith('bcrt1')) {
    let d;
    try { d = bech32Decode(a); } catch (e) { return { valid: false, network: null, type: null, reason: e.message }; }
    const program = convertBits(d.words.slice(1), 5, 8, false);
    if (!program) return { valid: false, network: null, type: null, reason: 'invalid witness program padding' };
    if (d.version === 0 && ![20, 32].includes(program.length)) {
      return { valid: false, network: null, type: null, reason: 'v0 witness program must be 20 or 32 bytes' };
    }
    if (d.version !== 0 && (program.length < 2 || program.length > 40)) {
      return { valid: false, network: null, type: null, reason: 'witness program must be 2..40 bytes' };
    }
    const network = d.hrp === 'bc' ? 'mainnet' : d.hrp === 'tb' ? 'testnet' : 'regtest';
    const type = d.version === 0 ? (program.length === 20 ? 'p2wpkh' : 'p2wsh')
      : d.version === 1 && program.length === 32 ? 'p2tr' : `witness_v${d.version}`;
    return {
      valid: true, network, type, witnessVersion: d.version,
      program: Buffer.from(program),
      script: witnessScript(d.version, Buffer.from(program)),
    };
  }
  if (!/^[1-9A-HJ-NP-Za-km-z]{26,35}$/.test(a)) {
    return { valid: false, network: null, type: null, reason: 'not a base58 Bitcoin address (26..35 chars)' };
  }
  const payload = base58CheckDecode(a);
  if (!payload) return { valid: false, network: null, type: null, reason: 'bad base58 checksum' };
  if (payload.length !== 21) return { valid: false, network: null, type: null, reason: 'base58 payload must be 21 bytes' };
  const version = payload[0];
  const h = payload.subarray(1);
  if (version === 0x00) return { valid: true, network: 'mainnet', type: 'p2pkh', hash: h, script: p2pkhScript(h) };
  if (version === 0x05) return { valid: true, network: 'mainnet', type: 'p2sh', hash: h, script: p2shScript(h) };
  if (version === 0x6f) return { valid: true, network: 'testnet', type: 'p2pkh', hash: h, script: p2pkhScript(h) };
  if (version === 0xc4) return { valid: true, network: 'testnet', type: 'p2sh', hash: h, script: p2shScript(h) };
  return { valid: false, network: null, type: null, reason: `unsupported address version 0x${version.toString(16)}` };
}

// 地址 → 输出脚本；network 不匹配直接拒绝（默认主网）。
export function addressToScript(address, { network = 'mainnet' } = {}) {
  const d = decodeAddress(address);
  if (!d.valid) throw new Error(`invalid address ${address}: ${d.reason}`);
  if (d.network !== network) throw new Error(`address ${address} is ${d.network}, expected ${network}`);
  return d.script;
}

export function encodeP2wpkhAddress(h, hrp = 'bc') {
  return bech32Encode(hrp, [0, ...convertBits([...h], 8, 5, true)]);
}

export function encodeP2wshAddress(script, hrp = 'bc') {
  return bech32Encode(hrp, [0, ...convertBits([...sha256(script)], 8, 5, true)]);
}

export function deriveBtcAddress(pubkey, type = 'p2wpkh') {
  const buf = Buffer.isBuffer(pubkey) ? pubkey : Buffer.from(String(pubkey).trim(), 'hex');
  pubkeyToPoint(buf); // 先校验点在曲线上，避免对垃圾数据算地址
  const h = hash160(buf);
  if (type === 'p2pkh') return base58CheckEncode(Buffer.concat([Buffer.from([0x00]), h]));
  if (type === 'p2wpkh') return encodeP2wpkhAddress(h, 'bc');
  throw new Error(`deriveBtcAddress supports p2pkh/p2wpkh only (got ${type})`);
}
