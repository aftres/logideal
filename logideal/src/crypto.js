// LogiDeal v0.1 — 加密接口 + 算法注册表（D-26 / D-27：core 不含加密实现，只认这一层）
// 默认实现 = 原 src/escrow.js 的 AES-256-GCM，逐字节原样搬入（blob 布局 iv(12)+authTag(16)+密文，未改）。
// escrow.js 只编排：intake/verify/releaseTo/burn 经 getCrypto() 取算法，不直接碰 createCipheriv。
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const IV_LEN = 12;  // GCM 推荐 12 字节 iv
const TAG_LEN = 16; // GCM auth tag 16 字节

export const DEFAULT_CRYPTO = 'aes-256-gcm';

// 注册表：name -> { label?, keyLen?, encrypt(key, plaintext)->blob, decrypt(key, blob)->plaintext }
const CRYPTO_REGISTRY = new Map();

// ===== 默认实现：AES-256-GCM（与拆分前 escrow.js 的 encryptBuffer/decryptBuffer 逐字节一致）=====
const AES_256_GCM = {
  label: 'AES-256-GCM',
  keyLen: 32,
  encrypt(key, buf) {
    const iv = randomBytes(IV_LEN);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const enc = Buffer.concat([cipher.update(buf), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), enc]);
  },
  decrypt(key, blob) {
    const iv = blob.subarray(0, IV_LEN);
    const tag = blob.subarray(IV_LEN, IV_LEN + TAG_LEN);
    const data = blob.subarray(IV_LEN + TAG_LEN);
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]);
  },
};

/**
 * 注册加密算法（进程内插件）。重复名字直接拒绝，避免外接模块静默顶掉默认实现。
 * @param {string} name 注册名（写入 asset.crypto / data/config.json）
 * @param {{label?: string, keyLen?: number, encrypt: Function, decrypt: Function}} impl
 * @returns {string} 注册名
 */
export function registerCrypto(name, impl) {
  const id = String(name ?? '').trim();
  if (!id) throw new Error('加密算法注册失败：名字不能为空');
  if (!impl || typeof impl.encrypt !== 'function' || typeof impl.decrypt !== 'function') {
    throw new Error(`加密算法「${id}」注册失败：必须实现 encrypt(key, plaintext) 与 decrypt(key, blob)`);
  }
  if (CRYPTO_REGISTRY.has(id)) throw new Error(`加密算法「${id}」已注册，请换一个名字`);
  CRYPTO_REGISTRY.set(id, impl);
  return id;
}

/**
 * 取算法实现；name 缺省 = 默认 aes-256-gcm（旧 asset 无 crypto 字段即走这里）。
 * @param {string} [name]
 */
export function getCrypto(name) {
  const id = String(name ?? '').trim() || DEFAULT_CRYPTO;
  const impl = CRYPTO_REGISTRY.get(id);
  if (!impl) {
    const known = [...CRYPTO_REGISTRY.keys()].join('、') || '（无）';
    throw new Error(`未知的加密算法「${id}」：尚未注册（可用：${known}）`);
  }
  return impl;
}

/** 已注册算法清单（UI 设置页"加密方式"下拉只列这些）。 */
export function listCryptos() {
  return [...CRYPTO_REGISTRY.entries()].map(([name, impl]) => ({
    name,
    label: impl.label || name,
    keyLen: impl.keyLen ?? 32,
  }));
}

// ===== 当前生效算法（新封印用；--crypto 外接模块注册后可切换）=====
let activeName = DEFAULT_CRYPTO;

export function activeCryptoName() {
  return activeName;
}

/** 切换新封印使用的算法；未注册的名字直接报错（不静默回退）。 */
export function setActiveCrypto(name) {
  const id = String(name ?? '').trim() || DEFAULT_CRYPTO;
  getCrypto(id); // 未注册 → 抛出人话错误
  activeName = id;
  return id;
}

registerCrypto(DEFAULT_CRYPTO, AES_256_GCM);
