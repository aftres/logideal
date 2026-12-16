// LogiDeal v0.2.2 — 一单一钥加密托管（T16.0）
// 旧模型：wallet.key 直接加密该钱包名下所有文件；一旦泄漏，全部文件全裸。
// 新模型：每单随机生成一把文件钥匙 K，文件用 K 加密；K 再用 wallet.key 包一层，存本地 keys/。
// 跨机只传 K 的胶囊（filekey.js），永远不传 wallet.key。
// 兼容：没有 keyRef 的旧 asset 仍然用 wallet.key 直接解密，旧 .enc 逐字节可读。
// 本文件只做编排：算法实现统一在 src/crypto.js（算法注册表）。
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync, mkdirSync, writeFileSync, existsSync, unlinkSync } from 'node:fs';
import { basename, join } from 'node:path';
import { getCrypto, activeCryptoName, DEFAULT_CRYPTO } from './crypto.js';

export const MAX_FILE_CARD_BYTES = 4 * 1024 * 1024; // 单张 file-card 的密文上限（base64 后约 5.3 MB）

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');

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

const keysDir = (root) => join(root, 'keys');

// K 用 wallet.key 再包一层（默认 AES-256-GCM；与文件算法注册表解耦，保证旧钥匙始终可解）
function wrapKey(root, fileKey) {
  const master = loadOrCreateWalletKey(root);
  return getCrypto(DEFAULT_CRYPTO).encrypt(master, Buffer.from(fileKey));
}

function unwrapKey(root, keyRef) {
  const p = join(keysDir(root), basename(String(keyRef)));
  if (!existsSync(p)) throw new Error(`file key not found: ${basename(String(keyRef))}`);
  const master = loadOrCreateWalletKey(root);
  return getCrypto(DEFAULT_CRYPTO).decrypt(master, readFileSync(p));
}

// 算法选择：asset.crypto（新封印记录）→ 默认实现（旧数据无该字段，一律按 aes-256-gcm 解释）
function decryptWithAsset(root, asset, blob, explicitKey = null) {
  const name = asset?.crypto || DEFAULT_CRYPTO;
  const impl = getCrypto(name);
  const keyLen = impl.keyLen ?? 32;
  const key = explicitKey ? Buffer.from(explicitKey) : (asset?.keyRef ? unwrapKey(root, asset.keyRef) : loadOrCreateWalletKey(root));
  if (key.length !== keyLen) throw new Error(`加密算法「${name}」要求 ${keyLen} 字节密钥（实际 ${key.length} 字节）`);
  return impl.decrypt(key, blob);
}

// 共享落盘逻辑（T4.1）：intake / intakeBuffer 两个入口复用同一段代码，禁止复制逻辑
// 入手即加密：明文只在内存里算 sha256，落盘的只有 .enc 密文。
// T16.0：文件用本单随机 K 加密；K 的包封存 keys/，不进 escrow/（旧测试仍可断言 escrow 只有 .enc）。
// T9.9：返回值含 ref（唯一密文文件名）——同一内容可多次封印，每笔任务独立定位/独立开印。
function storeBuffer(root, filename, buffer) {
  const dir = join(root, 'escrow');
  mkdirSync(dir, { recursive: true });
  const name = activeCryptoName();
  const impl = getCrypto(name);
  const keyLen = impl.keyLen ?? 32;
  const fileKey = randomBytes(keyLen);
  const dest = join(dir, `${Date.now().toString(36)}_${randomBytes(4).toString('hex')}_${basename(filename)}.enc`);
  const ciphertext = impl.encrypt(fileKey, buffer);
  writeFileSync(dest, ciphertext);
  const keyRef = `${Date.now().toString(36)}_${randomBytes(6).toString('hex')}.key`;
  mkdirSync(keysDir(root), { recursive: true });
  writeFileSync(join(keysDir(root), keyRef), wrapKey(root, fileKey));
  return {
    kind: 'file',
    name: basename(filename),
    sha256: sha256Hex(buffer), // 公示哈希语义不变：仍对明文计算
    size: buffer.length,
    ref: basename(dest),
    crypto: name,
    keyRef,                    // 本机私有：K 的包封文件名；不进卡片/记录
    keyCommit: sha256Hex(fileKey), // 公开承诺：证明挂单时就定下了钥匙，不提前给
    ciphertextSha256: sha256Hex(ciphertext), // 公开承诺：密文没被换过
  };
}

// 按 asset.sha256 找到对应密文文件：逐个解密到内存比对（托管目录里没有明文可扫）
function findCiphertext(root, asset) {
  const dir = join(root, 'escrow');
  if (!existsSync(dir)) return null;
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.enc')) continue;
    try {
      const plain = decryptWithAsset(root, asset, readFileSync(join(dir, f)));
      if (sha256Hex(plain) === asset.sha256) return join(dir, f);
    } catch { /* 无法解密的孤儿文件跳过 */ }
  }
  return null;
}

// T9.9 定位密文：asset.ref（本笔任务自己的密文文件名）优先——ref 是权威定位，
// ref 存在但文件没了 = 本笔已焚/丢失 → 返回 null（不回退扫描，防止捞走同 sha256 的他人封印）；
// T16.0：跨机导入的密文存 asset.peerRef（本机私有），也按同一规则定位。
// 旧数据（asset 无 ref/peerRef）→ 回退 sha256 扫描（findCiphertext）。basename 防路径穿越。
function resolveRef(root, asset) {
  const dir = join(root, 'escrow');
  for (const field of ['ref', 'peerRef']) {
    if (asset && asset[field]) {
      const p = join(dir, basename(String(asset[field])));
      return existsSync(p) ? p : null;
    }
  }
  return findCiphertext(root, asset);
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
    const plain = decryptWithAsset(root, asset, readFileSync(enc));
    return {
      found: sha256Hex(plain) === asset.sha256,
      file: basename(enc),
      size: plain.length,
    };
  },

  // 解密到内存（download 端点用：明文只进响应体，永不落盘）
  decryptToBuffer(root, asset, explicitKey = null) {
    const enc = resolveRef(root, asset);
    if (!enc) throw new Error(`escrow ciphertext not found for sha256 ${asset.sha256}`);
    return decryptWithAsset(root, asset, readFileSync(enc), explicitKey);
  },

  // 解密输出到指定目录（settle 交付勇者 / refund 退还委托方）；输出逐字节 = 存入原文件
  releaseTo(root, asset, toDir, explicitKey = null) {
    const plain = escrow.decryptToBuffer(root, asset, explicitKey);
    mkdirSync(toDir, { recursive: true });
    const out = join(toDir, asset.name);
    writeFileSync(out, plain);
    return { file: out, sha256: sha256Hex(plain), size: plain.length };
  },

  // 阅后即焚：只删本笔密文 + 本笔 K 的包封；同 sha256 的其他封印不受影响
  burn(root, asset) {
    const enc = resolveRef(root, asset);
    let burned = false;
    if (enc) {
      unlinkSync(enc);
      burned = true;
    }
    if (asset?.keyRef) {
      try { unlinkSync(join(keysDir(root), basename(String(asset.keyRef)))); } catch { /* 已删/不存在不阻塞 */ }
    }
    return { burned, file: enc ? basename(enc) : null };
  },

  // ===== T16.0：跨机密文交付（只传密文，不传钥匙）=====
  // 导出本单密文给受托方；钥匙 K 仍然只在本机 keys/ 里。
  exportCiphertext(root, asset) {
    const enc = resolveRef(root, asset);
    if (!enc) throw new Error('this deal has no ciphertext on this machine (client must export the file card)');
    const bytes = readFileSync(enc);
    const hash = sha256Hex(bytes);
    if (asset?.ciphertextSha256 && asset.ciphertextSha256 !== hash) {
      throw new Error('ciphertext hash does not match the signed asset commitment');
    }
    if (bytes.length > MAX_FILE_CARD_BYTES) {
      throw new Error(`file is too large for a card (${bytes.length} bytes; max ${MAX_FILE_CARD_BYTES}). Use a USB drive or a later direct-transfer rail.`);
    }
    return {
      b64: bytes.toString('base64'),
      ciphertextSha256: hash,
      size: bytes.length,
      crypto: asset.crypto || DEFAULT_CRYPTO,
      keyCommit: asset.keyCommit ?? null,
      plaintextSha256: asset.sha256,
      plaintextSize: asset.size,
      name: asset.name,
    };
  },

  // 受托方收下密文：只落盘密文，没有 K 仍打不开。返回本机私有 peerRef。
  importCiphertext(root, filename, bytes, meta = {}) {
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    const hash = sha256Hex(buf);
    if (meta.ciphertextSha256 && meta.ciphertextSha256 !== hash) {
      throw new Error('file card ciphertext hash does not match its declared sha256');
    }
    if (meta.keyCommit != null && !/^[0-9a-f]{64}$/.test(String(meta.keyCommit))) {
      throw new Error('file card has an invalid key commitment');
    }
    const dir = join(root, 'escrow');
    mkdirSync(dir, { recursive: true });
    const dest = join(dir, `${Date.now().toString(36)}_${randomBytes(4).toString('hex')}_${basename(filename || 'file')}.enc`);
    writeFileSync(dest, buf);
    return { peerRef: basename(dest), ciphertextSha256: hash, size: buf.length };
  },

  // 取出本单 K（只在本机；裁决卡用它做胶囊）
  exportKey(root, asset) {
    if (!asset?.keyRef) return null;
    return unwrapKey(root, asset.keyRef);
  },

  // 受托方收到胶囊后，把 K 用自己 wallet.key 包一层存本地；之后按普通托管解密。
  importKey(root, asset, key) {
    const buf = Buffer.from(key);
    if (!buf.length) throw new Error('file key is empty');
    const keyRef = `${Date.now().toString(36)}_${randomBytes(6).toString('hex')}.key`;
    mkdirSync(keysDir(root), { recursive: true });
    writeFileSync(join(keysDir(root), keyRef), wrapKey(root, buf));
    return { keyRef, keyCommit: sha256Hex(buf) };
  },

  hasCiphertext(root, asset) {
    return !!resolveRef(root, asset);
  },

  hasKey(asset) {
    return !!asset?.keyRef;
  },
};
