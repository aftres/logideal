// LogiDeal v0.1 — encrypted money escrow（D-20：进托管的只有钱 = client 存入的资产文件）
// 本文件只做编排：算法实现统一在 src/crypto.js（算法注册表），密钥 = 该钱包目录内的 wallet.key（D-23 per-wallet）
// 托管文件落盘 .enc（默认实现布局 iv+tag+密文），明文永不落盘；公开的只有对明文计算的 sha256
// v0.1 本机信任模型：wallet.key 与数据同机，本机文件可读即可取钱（与 T3.5f 声明一致）
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync, mkdirSync, writeFileSync, existsSync, unlinkSync } from 'node:fs';
import { basename, join } from 'node:path';
import { getCrypto, activeCryptoName, DEFAULT_CRYPTO } from './crypto.js';

// ===== wallet.key：首次使用自动生成 64 hex 字符（32 字节 AES-256 密钥）=====
export function loadOrCreateWalletKey(root) {
  const p = join(root, 'wallet.key');
  if (existsSync(p)) {
    const k = readFileSync(p, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(k)) return Buffer.from(k, 'hex');
  }
  const key = randomBytes(32);
  mkdirSync(root, { recursive: true });
  writeFileSync(p, key.toString('hex'));
  return key;
}

// 算法选择：asset.crypto（新封印记录）→ 默认实现（旧数据无该字段，一律按 aes-256-gcm 解释）
function decryptWithAsset(asset, key, blob) {
  const name = asset?.crypto || DEFAULT_CRYPTO;
  const impl = getCrypto(name);
  const keyLen = impl.keyLen ?? 32;
  if (key.length !== keyLen) throw new Error(`加密算法「${name}」要求 ${keyLen} 字节密钥（实际 ${key.length} 字节）`);
  return impl.decrypt(key, blob);
}

// 共享落盘逻辑（T4.1）：intake / intakeBuffer 两个入口复用同一段代码，禁止复制逻辑
// 入手即加密：明文只在内存里算 sha256，落盘的只有 .enc 密文
// T9.9：返回值含 ref（唯一密文文件名）——同一内容可多次封印，每笔任务独立定位/独立开印
// T13 Step 2：asset 只增 crypto = 当次使用的注册算法名（record 面唯一允许的"只增"字段）
function storeBuffer(root, filename, buffer) {
  const dir = join(root, 'escrow');
  mkdirSync(dir, { recursive: true });
  const key = loadOrCreateWalletKey(root);
  const name = activeCryptoName();
  const impl = getCrypto(name);
  const keyLen = impl.keyLen ?? 32;
  if (key.length !== keyLen) throw new Error(`加密算法「${name}」要求 ${keyLen} 字节密钥（实际 ${key.length} 字节）`);
  const dest = join(dir, `${Date.now().toString(36)}_${randomBytes(4).toString('hex')}_${basename(filename)}.enc`);
  writeFileSync(dest, impl.encrypt(key, buffer));
  const sha256 = createHash('sha256').update(buffer).digest('hex'); // 公示哈希语义不变：仍对明文计算
  return { kind: 'file', name: basename(filename), sha256, size: buffer.length, ref: basename(dest), crypto: name };
}

// 按 asset.sha256 找到对应密文文件：逐个解密到内存比对（托管目录里没有明文可扫）
function findCiphertext(root, asset, key = loadOrCreateWalletKey(root)) {
  const dir = join(root, 'escrow');
  if (!existsSync(dir)) return null;
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.enc')) continue;
    try {
      const plain = decryptWithAsset(asset, key, readFileSync(join(dir, f)));
      if (createHash('sha256').update(plain).digest('hex') === asset.sha256) return join(dir, f);
    } catch { /* 无法解密的孤儿文件跳过 */ }
  }
  return null;
}

// T9.9 定位密文：asset.ref（本笔任务自己的密文文件名）优先——ref 是权威定位，
// ref 存在但文件没了 = 本笔已焚/丢失 → 返回 null（不回退扫描，防止捞走同 sha256 的他人封印）；
// 旧数据（asset 无 ref）→ 回退 sha256 扫描（findCiphertext）。basename 防路径穿越。
function resolveRef(root, asset, key = loadOrCreateWalletKey(root)) {
  const dir = join(root, 'escrow');
  if (asset && asset.ref) {
    const p = join(dir, basename(String(asset.ref)));
    return existsSync(p) ? p : null;
  }
  return findCiphertext(root, asset, key);
}

export const escrow = {
  // 接收钱文件：加密存入 escrow 目录，返回公开资产描述（不含原始路径）
  intake(root, filePath) {
    return storeBuffer(root, basename(filePath), readFileSync(filePath));
  },

  // T4.1 内存入口：与 intake 同逻辑，调用方已持有字节（REST base64 模式/UI 上传用）
  intakeBuffer(root, filename, buffer) {
    return storeBuffer(root, filename, Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer));
  },

  // 验证托管密文解密后与公示哈希一致（解密到内存，不落盘；任何一方可调用）
  verify(root, asset) {
    const enc = resolveRef(root, asset);
    if (!enc) return { found: false };
    const plain = decryptWithAsset(asset, loadOrCreateWalletKey(root), readFileSync(enc));
    return {
      found: createHash('sha256').update(plain).digest('hex') === asset.sha256,
      file: basename(enc),
      size: plain.length,
    };
  },

  // 解密到内存（download 端点用：明文只进响应体，永不落盘）
  decryptToBuffer(root, asset) {
    const enc = resolveRef(root, asset);
    if (!enc) throw new Error(`escrow ciphertext not found for sha256 ${asset.sha256}`);
    return decryptWithAsset(asset, loadOrCreateWalletKey(root), readFileSync(enc));
  },

  // 解密输出到指定目录（settle 交付勇者 / refund 退还委托方）；输出逐字节 = 存入原文件
  releaseTo(root, asset, toDir) {
    const plain = escrow.decryptToBuffer(root, asset);
    mkdirSync(toDir, { recursive: true });
    const out = join(toDir, asset.name);
    writeFileSync(out, plain);
    return { file: out, sha256: createHash('sha256').update(plain).digest('hex'), size: plain.length };
  },

  // 阅后即焚：只删 asset.ref 指向的本笔密文（同 sha256 的其他封印不受影响）；旧数据回退扫描定位
  burn(root, asset) {
    const enc = resolveRef(root, asset);
    if (!enc) return { burned: false };
    unlinkSync(enc);
    return { burned: true, file: basename(enc) };
  },
};
