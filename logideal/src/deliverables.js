// Optional split-deliverable plugins.
//
// Built-in selectable modes:
//   - threshold-shares    : one ciphertext, K split into n Shamir shares (threshold k)
//   - plaintext-chunks    : plaintext split into n chunks, each encrypted independently
//   - full-copy-capsules  : each recipient gets an independent full ciphertext + key capsule
//
// All plugins implement prepare({ root, bytes, filename, recipients, threshold, options }).
// Plugins are pluggable/removable/switchable like executor plugins.
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { escrow, sealKeyToPublic } from './escrow.js';
import { capsuleCommit, keyCommit, sha256Hex } from './filekey.js';

const DELIVERABLES = new Map();
let activeDeliverable = null;

export const DELIVERABLE_ALIASES = Object.freeze({
  'threshold-shares': 'threshold-shares',
  threshold: 'threshold-shares',
  shares: 'threshold-shares',
  'k-of-n': 'threshold-shares',
  'threshold-share': 'threshold-shares',
  'plaintext-chunks': 'plaintext-chunks',
  chunks: 'plaintext-chunks',
  chunked: 'plaintext-chunks',
  'full-copy-capsules': 'full-copy-capsules',
  'full-copy': 'full-copy-capsules',
  fullcopy: 'full-copy-capsules',
  capsules: 'full-copy-capsules',
});

function canonicalName(name) {
  const raw = String(name ?? '').trim();
  return DELIVERABLE_ALIASES[raw] || raw;
}

export function registerDeliverablePlugin(name, impl, opts = {}) {
  const n = canonicalName(name);
  if (!n) throw new Error('deliverable plugin name must be a non-empty string');
  if (!impl || typeof impl !== 'object') throw new Error(`deliverable plugin ${n} must be an object`);
  if (typeof impl.capabilities !== 'function') throw new Error(`deliverable plugin ${n} must implement capabilities()`);
  if (typeof impl.prepare !== 'function') throw new Error(`deliverable plugin ${n} must implement prepare()`);
  if (DELIVERABLES.has(n) && !opts.replace) {
    throw new Error(`deliverable plugin already registered: ${n} (refusing to replace silently)`);
  }
  const entry = {
    name: n,
    label: impl.label || n,
    builtin: !!opts.builtin,
    enabled: impl.enabled !== false,
    ...impl,
  };
  DELIVERABLES.set(n, entry);
  return n;
}

export function getDeliverablePlugin(name) {
  const n = canonicalName(name);
  const p = DELIVERABLES.get(n);
  if (!p) {
    throw new Error(`deliverable plugin not found: ${name} (registered: ${[...DELIVERABLES.keys()].join(', ') || 'none'})`);
  }
  if (p.enabled === false) throw new Error(`deliverable plugin is disabled/removed: ${n}`);
  return p;
}

export function hasDeliverablePlugin(name) {
  const p = DELIVERABLES.get(canonicalName(name));
  return !!p && p.enabled !== false;
}

export function listDeliverablePlugins({ includeDisabled = false } = {}) {
  return [...DELIVERABLES.values()]
    .filter((p) => includeDisabled || p.enabled !== false)
    .map((p) => ({
      name: p.name,
      label: p.label,
      builtin: !!p.builtin,
      enabled: p.enabled !== false,
      capabilities: p.capabilities(),
    }));
}

export function removeDeliverablePlugin(name) {
  const n = canonicalName(name);
  const p = DELIVERABLES.get(n);
  if (!p) return false;
  if (activeDeliverable === n) activeDeliverable = null;
  return DELIVERABLES.delete(n);
}

export function disableDeliverablePlugin(name) {
  const p = DELIVERABLES.get(canonicalName(name));
  if (!p) throw new Error(`deliverable plugin not found: ${name}`);
  p.enabled = false;
  if (activeDeliverable === p.name) activeDeliverable = null;
  return p.name;
}

export function enableDeliverablePlugin(name) {
  const p = DELIVERABLES.get(canonicalName(name));
  if (!p) throw new Error(`deliverable plugin not found: ${name}`);
  p.enabled = true;
  return p.name;
}

export function setActiveDeliverablePlugin(name) {
  if (name == null || name === '') { activeDeliverable = null; return null; }
  const p = getDeliverablePlugin(name);
  activeDeliverable = p.name;
  return activeDeliverable;
}

export function activeDeliverablePluginName() {
  return activeDeliverable;
}

// ===== GF(256) Shamir secret sharing over 32-byte keys =====
// GF(256) with AES polynomial 0x11b. Deterministic arithmetic, zero deps.
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x &= 0xff;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
const gfDiv = (a, b) => {
  if (b === 0) throw new Error('division by zero in GF(256)');
  if (a === 0) return 0;
  return GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
};
const gfInv = (a) => gfDiv(1, a);

export function splitKeyShares(key, { n, k } = {}) {
  const secret = Buffer.from(key);
  const nn = Number(n);
  const kk = Number(k);
  if (secret.length !== 32) throw new Error('threshold-shares requires a 32-byte key');
  if (!Number.isInteger(nn) || !Number.isInteger(kk) || nn < 1 || kk < 1 || kk > nn || nn > 255) {
    throw new Error('threshold-shares requires integers 1 <= k <= n <= 255');
  }
  const shares = [];
  for (let i = 0; i < nn; i++) {
    shares.push({ index: i + 1, share: Buffer.alloc(secret.length) });
  }
  for (let byte = 0; byte < secret.length; byte++) {
    const coeffs = [secret[byte]];
    for (let j = 1; j < kk; j++) coeffs.push(randomBytes(1)[0]);
    for (const s of shares) {
      let y = 0;
      let xPow = 1;
      for (let j = 0; j < kk; j++) {
        y ^= gfMul(coeffs[j], xPow);
        xPow = gfMul(xPow, s.index);
      }
      s.share[byte] = y;
    }
  }
  return shares;
}

export function combineKeyShares(shares, { k = null } = {}) {
  const list = (Array.isArray(shares) ? shares : []).map((s) => ({
    index: Number(s.index ?? s.x ?? s.id),
    share: Buffer.isBuffer(s.share) ? s.share : Buffer.from(String(s.share ?? s.y ?? ''), 'hex'),
  }));
  if (!list.length) throw new Error('combineKeyShares requires at least one share');
  if (k != null && list.length < Number(k)) {
    throw new Error(`not enough shares to reconstruct key (need ${k}, got ${list.length})`);
  }
  const seen = new Set();
  for (const s of list) {
    if (!Number.isInteger(s.index) || s.index < 1 || s.index > 255) throw new Error('invalid share index');
    if (s.share.length !== 32) throw new Error('each share must be 32 bytes');
    if (seen.has(s.index)) throw new Error(`duplicate share index: ${s.index}`);
    seen.add(s.index);
  }
  const out = Buffer.alloc(32);
  for (let byte = 0; byte < 32; byte++) {
    let acc = 0;
    for (let i = 0; i < list.length; i++) {
      let num = 1;
      let den = 1;
      for (let j = 0; j < list.length; j++) {
        if (i === j) continue;
        num = gfMul(num, list[j].index);
        den = gfMul(den, list[i].index ^ list[j].index);
      }
      acc ^= gfMul(list[i].share[byte], gfMul(num, gfInv(den)));
    }
    out[byte] = acc;
  }
  return out;
}

function normalizeRecipients(recipients) {
  if (!Array.isArray(recipients) || recipients.length === 0) {
    throw new Error('split deliverable requires a non-empty recipients array');
  }
  return recipients.map((r, i) => {
    if (typeof r === 'string') return { id: r, index: i };
    if (!r || typeof r !== 'object') throw new Error(`recipient[${i}] must be a wallet id/label or object`);
    return {
      id: String(r.id ?? r.walletId ?? r.hero ?? r.label ?? `recipient-${i + 1}`),
      publicKey: r.publicKey ?? r.x25519PublicKey ?? r.capsulePub ?? null,
      label: r.label ?? null,
      index: i,
    };
  });
}

function asSealablePublicKey(value) {
  if (!value) return null;
  if (typeof value === 'object' && typeof value.export === 'function') return value;
  return String(value);
}

function sealShareForRecipient(shareBuf, recipient, aad) {
  const pub = asSealablePublicKey(recipient.publicKey);
  if (!pub) return null;
  const capsule = sealKeyToPublic(shareBuf, pub, aad);
  return { capsule, capsuleCommit: capsuleCommit(capsule) };
}

function splitBytes(bytes, n) {
  const chunks = [];
  const size = Math.ceil(bytes.length / n);
  for (let i = 0; i < n; i++) {
    const start = i * size;
    const end = Math.min(bytes.length, start + size);
    chunks.push(bytes.subarray(start, end));
  }
  return chunks;
}

// ===== Built-ins =====
export function installBuiltinDeliverablePlugins({ replace = true } = {}) {
  registerDeliverablePlugin('threshold-shares', {
    label: '多受托方拆分 · k-of-n 门限 K 份额（threshold shares）',
    capabilities: () => ({
      split: true, mode: 'threshold-shares',
      threshold: true, fullCopy: false, chunks: false,
      note: '一份密文，K 被拆成 n 份，任意 k 份才能合成 K；单个受托方拿不到完整 K。',
    }),
    async prepare({ root, bytes, filename, recipients, threshold, k, options = {} } = {}) {
      if (!root) throw new Error('threshold-shares prepare requires root');
      const recips = normalizeRecipients(recipients);
      const nn = Number(options.n ?? recips.length);
      const kk = Number(threshold ?? k ?? options.k ?? options.threshold);
      if (recips.length !== nn) throw new Error(`threshold-shares needs exactly ${nn} recipients (got ${recips.length})`);
      const asset = escrow.intakeBuffer(root, filename || 'file', bytes);
      const rawKey = escrow.exportKey(root, asset);
      const shares = splitKeyShares(rawKey, { n: nn, k: kk });
      // 原始份额只保存在本机受托管目录（0600），绝不写进 deal/卡片/记录等公开元数据。
      const splitsDir = join(root, 'splits');
      mkdirSync(splitsDir, { recursive: true });
      const localSharesRef = `splits/${asset.keyCommit}.json`;
      writeFileSync(
        join(root, localSharesRef),
        JSON.stringify({ shares: shares.map((s) => ({ index: s.index, share: s.share.toString('hex') })) }, null, 2),
        { mode: 0o600 },
      );
      const splitShares = shares.map((s, i) => {
        const seal = sealShareForRecipient(s.share, recips[i], `logideal/split/threshold|${asset.keyCommit}|${i + 1}`);
        return {
          index: s.index,
          recipient: recips[i].id,
          commitment: sha256Hex(s.share),
          ...(seal ? { capsule: seal.capsule, capsuleCommit: seal.capsuleCommit } : {}),
        };
      });
      return {
        mode: 'threshold-shares',
        plugin: 'threshold-shares',
        k: kk,
        n: nn,
        threshold: kk,
        recipients: recips.map((r) => r.id),
        shares: splitShares,
        localSharesRef,
        asset,
        primaryAsset: asset,
        keyCommit: asset.keyCommit,
        ciphertextSha256: asset.ciphertextSha256,
        plaintextSha256: asset.sha256,
        note: 'Any k shares reconstruct K; fewer than k shares reveal nothing about K.',
      };
    },
    reconstruct({ split, shares = null, root = null, k = null } = {}) {
      const kk = k ?? split?.k ?? split?.threshold ?? null;
      let source = shares;
      if ((!Array.isArray(source) || !source.length) && split?.localSharesRef) {
        if (!root) throw new Error('threshold-shares reconstruct requires root or explicit shares');
        source = JSON.parse(readFileSync(join(root, split.localSharesRef), 'utf8')).shares ?? [];
      }
      const raw = combineKeyShares(source, { k: kk });
      const expected = split?.keyCommit;
      if (expected && keyCommit(raw) !== expected) throw new Error('reconstructed key does not match split keyCommit');
      return raw;
    },
  }, { builtin: true, replace });

  registerDeliverablePlugin('plaintext-chunks', {
    label: '多受托方拆分 · 独立明文分片加密（plaintext chunks）',
    capabilities: () => ({
      split: true, mode: 'plaintext-chunks',
      threshold: false, fullCopy: false, chunks: true,
      note: '明文按受托方人数切片，每片独立随机密钥加密；任何一方只有自己那一份明文。',
    }),
    async prepare({ root, bytes, filename, recipients, options = {} } = {}) {
      if (!root) throw new Error('plaintext-chunks prepare requires root');
      const recips = normalizeRecipients(recipients);
      const parts = splitBytes(Buffer.from(bytes), recips.length);
      const chunks = [];
      let offset = 0;
      for (let i = 0; i < recips.length; i++) {
        const part = parts[i];
        const name = `${filename || 'file'}.part-${i + 1}-of-${recips.length}`;
        const asset = escrow.intakeBuffer(root, name, part);
        const rawKey = escrow.exportKey(root, asset);
        const seal = sealShareForRecipient(rawKey, recips[i], `logideal/split/chunk|${asset.keyCommit}|${i + 1}`);
        chunks.push({
          index: i + 1,
          recipient: recips[i].id,
          offset,
          size: part.length,
          asset,
          sha256: asset.sha256,
          keyCommit: asset.keyCommit,
          ciphertextSha256: asset.ciphertextSha256,
          ...(seal ? { capsule: seal.capsule, capsuleCommit: seal.capsuleCommit } : {}),
        });
        offset += part.length;
      }
      const fullSha = sha256Hex(Buffer.from(bytes));
      const manifestAsset = {
        kind: 'split-file',
        splitMode: 'plaintext-chunks',
        name: filename || 'file',
        sha256: fullSha,
        size: Buffer.from(bytes).length,
        chunkCount: chunks.length,
        chunks: chunks.map((c) => ({
          index: c.index, recipient: c.recipient, offset: c.offset, size: c.size,
          sha256: c.sha256, keyCommit: c.keyCommit, ciphertextSha256: c.ciphertextSha256,
          ref: c.asset.ref, keyRef: c.asset.keyRef,
        })),
      };
      return {
        mode: 'plaintext-chunks',
        plugin: 'plaintext-chunks',
        n: recips.length,
        recipients: recips.map((r) => r.id),
        chunks,
        asset: manifestAsset,
        primaryAsset: manifestAsset,
        plaintextSha256: fullSha,
        size: Buffer.from(bytes).length,
        note: 'Each trustee holds one independently encrypted plaintext chunk, never the whole asset.',
      };
    },
    reconstruct({ split, root } = {}) {
      if (!split?.chunks?.length) throw new Error('plaintext-chunks reconstruct requires split.chunks');
      const bufs = [];
      for (const c of split.chunks) {
        if (!root) throw new Error('plaintext-chunks reconstruct requires root for local keys');
        bufs.push(escrow.decryptToBuffer(root, c.asset));
      }
      const out = Buffer.concat(bufs);
      if (split.plaintextSha256 && sha256Hex(out) !== split.plaintextSha256) {
        throw new Error('reconstructed chunks do not match plaintextSha256');
      }
      return out;
    },
  }, { builtin: true, replace });

  registerDeliverablePlugin('full-copy-capsules', {
    label: '多受托方拆分 · 独立全量副本 + 独立密钥胶囊（full-copy capsules）',
    capabilities: () => ({
      split: true, mode: 'full-copy-capsules',
      threshold: false, fullCopy: true, chunks: false,
      note: '每个受托方各得一份独立加密的完整副本和自己的密钥胶囊；彼此密文/密钥不共享。',
    }),
    async prepare({ root, bytes, filename, recipients, options = {} } = {}) {
      if (!root) throw new Error('full-copy-capsules prepare requires root');
      const recips = normalizeRecipients(recipients);
      const copies = [];
      for (let i = 0; i < recips.length; i++) {
        const asset = escrow.intakeBuffer(root, filename || 'file', bytes);
        const rawKey = escrow.exportKey(root, asset);
        const seal = sealShareForRecipient(rawKey, recips[i], `logideal/split/fullcopy|${asset.keyCommit}|${i + 1}`);
        copies.push({
          index: i + 1,
          recipient: recips[i].id,
          asset,
          sha256: asset.sha256,
          keyCommit: asset.keyCommit,
          ciphertextSha256: asset.ciphertextSha256,
          ...(seal ? { capsule: seal.capsule, capsuleCommit: seal.capsuleCommit } : {}),
        });
      }
      const primaryAsset = copies[0].asset;
      return {
        mode: 'full-copy-capsules',
        plugin: 'full-copy-capsules',
        n: recips.length,
        recipients: recips.map((r) => r.id),
        copies,
        asset: primaryAsset,
        primaryAsset,
        plaintextSha256: primaryAsset.sha256,
        keyCommit: primaryAsset.keyCommit,
        ciphertextSha256: primaryAsset.ciphertextSha256,
        note: 'Each recipient gets an independent ciphertext and its own key capsule; no shared K/ciphertext.',
      };
    },
    reconstruct({ split, index = 0, root } = {}) {
      const copy = split?.copies?.[index];
      if (!copy) throw new Error('full-copy-capsules reconstruct requires a valid copy index');
      if (!root) throw new Error('full-copy-capsules reconstruct requires root');
      return escrow.decryptToBuffer(root, copy.asset);
    },
  }, { builtin: true, replace });

  return listDeliverablePlugins().map((p) => p.name);
}

installBuiltinDeliverablePlugins({ replace: true });

export async function prepareDeliverable({
  root, bytes, filename, plugin = null, mode = null,
  recipients, threshold = null, k = null, options = {},
}) {
  const name = plugin ?? mode ?? activeDeliverable;
  if (!name) throw new Error('deliverable mode/plugin is required');
  const impl = getDeliverablePlugin(name);
  const split = await impl.prepare({
    root, bytes: Buffer.from(bytes), filename, recipients, threshold, k, options: options || {},
  });
  return { plugin: impl.name, split };
}

export async function loadDeliverablePlugin(spec, opts = {}) {
  if (!spec) return null;
  const path = resolve(String(spec));
  if (!existsSync(path)) throw new Error(`deliverable plugin not found: ${path}`);
  const mod = await import(pathToFileURL(path).href);
  const plugin = mod.default ?? mod.deliverable ?? mod.splitDeliverable ?? mod;
  if (typeof plugin === 'function') {
    const out = await plugin({
      registerDeliverablePlugin: (name, impl) => registerDeliverablePlugin(name, impl, { replace: !!opts.replace }),
      getDeliverablePlugin,
      listDeliverablePlugins,
    });
    const name = typeof out === 'object' && out ? out.name : out;
    if (typeof name !== 'string' || !name.trim()) {
      throw new Error('deliverable plugin register() must return the plugin name');
    }
    getDeliverablePlugin(name);
    return canonicalName(name);
  }
  if (plugin && typeof plugin === 'object' && plugin.name) {
    return registerDeliverablePlugin(plugin.name, plugin, { replace: !!opts.replace });
  }
  throw new Error('deliverable plugin must export { name, capabilities, prepare } or a register() function');
}
