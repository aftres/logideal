// LogiDeal 规格2 — 可插拔钥匙托管注册表（零 npm 依赖，仅 Node 标准库 + 本仓既有模块）
//
// 契约（同步或异步均可，统一由 sealKey / releaseKey 归一为 Promise；失败一律抛出，绝不静默当成功）：
//   seal({ deal, key, root, ... })                 -> { custodyRef, keyCommit, ... }
//   release({ deal, verdict, root, recipientPub, recordHash, payee, ... })
//                                                 -> { capsule, capsuleCommit, keyCommit, ciphertextSha256, recordHash, payee }
//                                                    或 { key }（由注册表按 recipientPub 现场装胶囊）
//   describe()                                    -> { mode, independent, ... }
//
// 默认 'local' = v0.2.9 原行为：K 仍在委托人 keys/<keyRef> 用 wallet.key 包封，
// makeVerdictCard 默认流程逐字节不变，无插件裸奔运行、不增加来回步骤。
// 诚实标注 local 限制：委托人删钱包 / 丢 wallet.key 即丢 K，仲裁方无法独立放行。
import { escrow, sealKeyToPublic } from './escrow.js';
import { capsuleCommit, fileKeyAad, keyCommit, sha256Hex } from './filekey.js';
import { canonicalize } from './canonical.js';

export const KEY_CUSTODY_CONTRACT_VERSION = 1;
export const DEFAULT_KEY_CUSTODIAN = 'local';

const CUSTODIANS = new Map();
let activeName = DEFAULT_KEY_CUSTODIAN;

const validateImpl = (name, impl) => {
  if (!impl || typeof impl !== 'object') throw new Error(`钥匙托管「${name}」注册失败：实现必须是对象`);
  for (const fn of ['seal', 'release', 'describe']) {
    if (typeof impl[fn] !== 'function') throw new Error(`钥匙托管「${name}」注册失败：必须实现 ${fn}()`);
  }
  if (typeof impl.describe() !== 'object' || impl.describe() === null) {
    throw new Error(`钥匙托管「${name}」注册失败：describe() 必须返回对象`);
  }
};

/** 注册托管实现；重复名字默认拒绝，显式 { replace: true } 才能替换（接口全可替换）。 */
export function registerKeyCustodian(name, impl, opts = {}) {
  const id = String(name ?? '').trim();
  if (!id) throw new Error('钥匙托管注册失败：名字不能为空');
  validateImpl(id, impl);
  if (CUSTODIANS.has(id) && opts.replace !== true) {
    throw new Error(`钥匙托管「${id}」已注册，请换名字或显式传 { replace: true }`);
  }
  CUSTODIANS.set(id, impl);
  return id;
}

/** 取实现；未注册直接抛，绝不回退 local 冒充成功。 */
export function getKeyCustodian(name = activeName) {
  const id = String(name ?? '').trim();
  const impl = CUSTODIANS.get(id);
  if (!impl) {
    const known = [...CUSTODIANS.keys()].join('、') || '（无）';
    throw new Error(`未知的钥匙托管「${id}」：尚未注册（可用：${known}）`);
  }
  return impl;
}

/** 清单（含 describe() 字段与 active 标记）。 */
export function listKeyCustodians() {
  return [...CUSTODIANS.entries()].map(([name, impl]) => ({
    name,
    active: name === activeName,
    ...impl.describe(),
  }));
}

/** 切换生效托管；未注册的名字直接拒。 */
export function setActiveKeyCustodian(name) {
  const id = String(name ?? '').trim();
  getKeyCustodian(id);
  activeName = id;
  return id;
}

export function activeKeyCustodianName() {
  return activeName;
}

const isHex64 = (v) => /^[0-9a-f]{64}$/.test(String(v ?? ''));

// ===== 默认本地托管：与 v0.2.9 逐字节一致，零额外步骤 =====
const localCustodian = {
  describe() {
    return {
      mode: 'local',
      label: '本机钱包托管（默认 / 裸奔）',
      independent: false,
      extraSteps: 0,
      contractVersion: KEY_CUSTODY_CONTRACT_VERSION,
      limitations: '挂单/接单时 K 仍用委托人 wallet.key 包封；但裁决放行落地即把 K 胶囊固化进本单并同步受托方，已裁决放行后委托人删钱包/关机/拒发卡都拦不住取件。仅在裁决前委托人删钱包需改用独立托管插件。',
    };
  },

  async seal({ deal, key, root }) {
    const raw = key != null ? Buffer.from(key) : escrow.exportRawKey(root, deal?.asset);
    if (raw.length !== 32) throw new Error('local key custody requires a 32-byte file key');
    if (deal?.asset?.keyCommit && keyCommit(raw) !== deal.asset.keyCommit) {
      throw new Error('local key custody: key does not match the signed key commitment');
    }
    // v0.2.9 里 escrow.intakeBuffer 已把 K 用 wallet.key 包封存进 keys/<keyRef>，此处不改动任何字节。
    if (!deal?.asset?.keyRef) throw new Error('local key custody: deal has no local keyRef');
    return { custodyRef: `local:${deal.asset.keyRef}`, keyCommit: keyCommit(raw) };
  },

  async release({ deal, verdict, root, recipientPub, recordHash, payee }) {
    if (verdict && verdict.outcome !== 'release') throw new Error('local key custody: non-release verdict cannot release the file key');
    const rawKey = escrow.exportKey(root, deal?.asset);
    if (!rawKey) throw new Error('this machine no longer has the file key for this deal');
    if (deal?.asset?.keyCommit && keyCommit(rawKey) !== deal.asset.keyCommit) {
      throw new Error('local file key does not match the signed key commitment');
    }
    const pub = recipientPub ?? deal?.heroFileKeyPub;
    const rh = recordHash ?? deal?.recordHash;
    const p = payee ?? deal?.hero;
    if (!pub || !isHex64(rh) || !p) throw new Error('local key custody: missing recipientPub, recordHash or payee');
    const capsule = sealKeyToPublic(rawKey, pub, fileKeyAad(deal.id, rh, p));
    return {
      capsule,
      capsuleCommit: capsuleCommit(capsule),
      keyCommit: keyCommit(rawKey),
      ciphertextSha256: deal?.asset?.ciphertextSha256 ?? null,
      recordHash: rh,
      payee: p,
    };
  },
};
registerKeyCustodian(DEFAULT_KEY_CUSTODIAN, localCustodian);

/** 统一入口：挂单时把 K 交给当前托管方；fail-closed 校验返回值。 */
export async function sealKey(ctx = {}, name = activeName) {
  const impl = getKeyCustodian(name);
  const res = await impl.seal(ctx);
  if (!res || typeof res !== 'object') throw new Error(`钥匙托管「${name}」seal() 返回了非法结果`);
  if (!res.custodyRef || typeof res.custodyRef !== 'string') {
    throw new Error(`钥匙托管「${name}」seal() 未返回 custodyRef`);
  }
  const expected = ctx.key != null ? keyCommit(Buffer.from(ctx.key)) : (ctx.deal?.asset?.keyCommit ?? null);
  if (res.keyCommit != null) {
    if (!isHex64(res.keyCommit)) throw new Error(`钥匙托管「${name}」seal() 返回了非法 keyCommit`);
    if (expected && res.keyCommit !== expected) throw new Error(`钥匙托管「${name}」seal() 的 keyCommit 与本单承诺不符`);
  }
  return res;
}

/** 统一入口：裁决放行时由当前托管方产出 K 胶囊；fail-closed 校验返回值。 */
export async function releaseKey(ctx = {}, name = activeName) {
  const impl = getKeyCustodian(name);
  const deal = ctx.deal;
  if (!deal?.id) throw new Error('releaseKey requires a deal with id');
  const verdict = ctx.verdict ?? deal.verdict;
  if (!verdict || verdict.outcome !== 'release') throw new Error('key custody refuses to release: verdict is not a release');
  const recordHash = ctx.recordHash ?? deal.recordHash
    ?? sha256Hex(canonicalize({ dealId: deal.id, verdict }));
  const payee = ctx.payee ?? deal.hero;
  const recipientPub = ctx.recipientPub ?? deal.heroFileKeyPub;
  if (!isHex64(recordHash) || !payee || !recipientPub) {
    throw new Error('releaseKey requires a valid recordHash, payee and recipientPub');
  }

  const res = await impl.release({ ...ctx, deal, verdict, root: ctx.root, recipientPub, recordHash, payee });
  if (!res || typeof res !== 'object') throw new Error(`钥匙托管「${name}」release() 返回了非法结果`);

  let out;
  if (Buffer.isBuffer(res.key) || typeof res.key === 'string') {
    const raw = Buffer.from(res.key);
    if (raw.length !== 32) throw new Error(`钥匙托管「${name}」release() 返回的 K 不是 32 字节`);
    if (deal.asset?.keyCommit && keyCommit(raw) !== deal.asset.keyCommit) {
      throw new Error(`钥匙托管「${name}」release() 返回的 K 与本单承诺不符`);
    }
    const capsule = sealKeyToPublic(raw, recipientPub, fileKeyAad(deal.id, recordHash, payee));
    out = {
      capsule,
      capsuleCommit: capsuleCommit(capsule),
      keyCommit: keyCommit(raw),
      ciphertextSha256: deal.asset?.ciphertextSha256 ?? null,
      recordHash,
      payee,
    };
  } else {
    if (!res.capsule || typeof res.capsule !== 'object') {
      throw new Error(`钥匙托管「${name}」release() 既没给 capsule 也没给 key`);
    }
    if (res.capsuleCommit !== capsuleCommit(res.capsule)) {
      throw new Error(`钥匙托管「${name}」release() 的 capsuleCommit 不符`);
    }
    if (!isHex64(res.keyCommit) || (deal.asset?.keyCommit && res.keyCommit !== deal.asset.keyCommit)) {
      throw new Error(`钥匙托管「${name}」release() 的 keyCommit 与本单承诺不符`);
    }
    if (res.recordHash !== recordHash || res.payee !== payee) {
      throw new Error(`钥匙托管「${name}」release() 的胶囊绑定信息不符`);
    }
    out = {
      capsule: res.capsule,
      capsuleCommit: res.capsuleCommit,
      keyCommit: res.keyCommit,
      ciphertextSha256: deal.asset?.ciphertextSha256 ?? null,
      recordHash,
      payee,
    };
  }
  return out;
}
