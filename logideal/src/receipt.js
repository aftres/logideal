// 收据闭环（D-51 · §10 第 6 步）——核心的通用「回执」契约，不是某条链的实现。
//
// 每条轨道都必须能回答三个问题：
//   1. 存进来了吗？        → phase:'lock'   回执
//   2. 凭什么说？          → proof（sha256 / txid / none）
//   3. 放行后怎么证明动了？→ phase:'release' 回执 + recordHash 绑定
//
// 这里只定义「一张回执长什么样、哪些字段必须对得上」，不碰私钥、不广播、不判断该不该放行。
// 轨道仍然可以返回自己的字段（claimableBy / pay / to / memo …），本模块只补齐通用字段并校验。
//
// 诚实边界：
//   - proof.type='sha256' 证明「托管了什么」，不证明「钱动了」；
//   - proof.type='txid'   证明「链上有这笔交易」，确认数仍要只读层另行核对；
//   - proof.type='none'   只能用于人工/线下指令，且 executable 必须为 false。
export const RECEIPT_VERSION = 1;
export const RECEIPT_PHASES = ['lock', 'release', 'refund'];

const HEX64 = /^[0-9a-f]{64}$/;
const INT_STRING = /^[0-9]+$/;
const PROOF_TYPES = ['sha256', 'txid', 'none'];

function isObject(v) {
  return v != null && typeof v === 'object' && !Array.isArray(v);
}

function normalizeProof(input) {
  if (input == null) return { type: 'none', value: null };
  if (typeof input === 'string') {
    const v = input.trim().toLowerCase();
    if (HEX64.test(v)) return { type: 'sha256', value: v }; // 旧回执只带 sha256 字符串时的兼容推断
    throw new Error('receipt proof string must be a 64-hex sha256');
  }
  if (!isObject(input)) throw new Error('receipt proof must be an object {type, value}');
  const type = String(input.type ?? '').trim().toLowerCase();
  if (!PROOF_TYPES.includes(type)) throw new Error(`unknown receipt proof type "${input.type}"`);
  if (type === 'none') return { type: 'none', value: null };
  const value = String(input.value ?? '').trim().toLowerCase();
  if (!HEX64.test(value)) throw new Error(`receipt proof ${type} value must be 64 hex chars`);
  return { type, value };
}

function inferProof(receipt) {
  if (isObject(receipt.proof)) return normalizeProof(receipt.proof);
  if (typeof receipt.txid === 'string' && HEX64.test(receipt.txid.trim().toLowerCase())) {
    return { type: 'txid', value: receipt.txid.trim().toLowerCase() };
  }
  if (typeof receipt.sha256 === 'string' && HEX64.test(receipt.sha256.trim().toLowerCase())) {
    return { type: 'sha256', value: receipt.sha256.trim().toLowerCase() };
  }
  return { type: 'none', value: null };
}

// 轨道返回的原始回执 → 带通用字段的最终回执。由 rail.js 统一盖章，轨道不用自己拼。
export function stampReceipt(receipt, {
  rail, phase, dealId, amount, unit = null, bodySha256 = null, recordHash = null, at = null,
} = {}) {
  if (!RECEIPT_PHASES.includes(phase)) throw new Error(`unknown receipt phase "${phase}"`);
  if (typeof rail !== 'string' || !rail.trim()) throw new Error('receipt stamp needs a rail name');
  if (typeof dealId !== 'string' || !dealId.trim()) throw new Error('receipt stamp needs a deal id');
  const amt = String(amount ?? '').trim();
  if (!INT_STRING.test(amt)) throw new Error('receipt amount must be an integer string in the asset\'s smallest unit');
  if (bodySha256 != null && !HEX64.test(String(bodySha256).trim().toLowerCase())) {
    throw new Error('receipt bodySha256 must be 64 hex chars');
  }
  if (recordHash != null && !HEX64.test(String(recordHash).trim().toLowerCase())) {
    throw new Error('receipt recordHash must be 64 hex chars');
  }
  const base = isObject(receipt) ? receipt : {};
  const proof = inferProof(base);
  // 只有 txid 能声明「钱真的动了」；sha256 只是托管摘要；none 只能是指令。
  const executable = base.executable === undefined ? proof.type === 'txid' : !!base.executable;
  if (executable && proof.type !== 'txid') {
    throw new Error('a receipt can only be executable when it carries a txid proof');
  }
  return {
    ...base,
    v: RECEIPT_VERSION,
    rail: String(rail).trim(),
    phase,
    dealId: String(dealId).trim(),
    amount: amt,
    unit: unit == null ? null : String(unit),
    proof,
    executable,
    bodySha256: bodySha256 == null ? (base.bodySha256 ?? null) : String(bodySha256).trim().toLowerCase(),
    recordHash: recordHash == null ? (base.recordHash ?? null) : String(recordHash).trim().toLowerCase(),
    at: base.at ?? at ?? new Date().toISOString(),
  };
}

// 把「放行回执」绑到记录正文上。为什么不是最终 recordHash：
//   最终 recordHash 含双方确认签名，而回执必须随裁决卡先到对方手里，那时还没签回执。
//   记录正文哈希（bodySha256）在双方签名前就已确定，签字前后都不变，正好用来绑定。
export function bindReceiptToBody(receipt, bodySha256) {
  if (!isObject(receipt)) throw new Error('bindReceiptToBody needs a receipt');
  const h = String(bodySha256 ?? '').trim().toLowerCase();
  if (!HEX64.test(h)) throw new Error('bindReceiptToBody needs a 64-hex record body hash');
  return { ...receipt, bodySha256: h };
}

// 校验一张回执是否属于本单、本轨道、本阶段、本金额（以及放行时的最终 recordHash）。
// 返回 { ok, errors }，不抛错——调用方决定是拒收还是仅提示。
export function checkReceipt(receipt, {
  rail, phase, dealId, amount = null, bodySha256 = null, recordHash = null, requireExecutable = false,
} = {}) {
  const errors = [];
  if (!isObject(receipt)) return { ok: false, errors: ['receipt is missing or not an object'] };
  if (receipt.v !== RECEIPT_VERSION) errors.push(`receipt version must be ${RECEIPT_VERSION} (got ${receipt.v})`);
  if (rail != null && receipt.rail !== rail) errors.push(`receipt is for rail ${receipt.rail}, expected ${rail}`);
  if (phase != null && receipt.phase !== phase) errors.push(`receipt is for phase ${receipt.phase}, expected ${phase}`);
  if (dealId != null && receipt.dealId !== dealId) errors.push('receipt is bound to a different deal');
  if (typeof receipt.amount !== 'string' || !INT_STRING.test(receipt.amount)) {
    errors.push('receipt amount must be an integer string');
  } else if (amount != null && receipt.amount !== String(amount)) {
    errors.push(`receipt amount ${receipt.amount} does not match expected ${amount}`);
  }
  if (receipt.bodySha256 != null && !HEX64.test(String(receipt.bodySha256).toLowerCase())) {
    errors.push('receipt bodySha256 must be 64 hex chars');
  }
  if (bodySha256 != null && receipt.bodySha256 !== String(bodySha256).toLowerCase()) {
    errors.push('receipt is not bound to this record body (bodySha256 differs)');
  }
  if (receipt.recordHash != null && !HEX64.test(String(receipt.recordHash).toLowerCase())) {
    errors.push('receipt recordHash must be 64 hex chars');
  }
  if (recordHash != null && receipt.recordHash !== String(recordHash).toLowerCase()) {
    errors.push('receipt is not bound to this record (recordHash differs)');
  }
  let proof;
  try {
    proof = normalizeProof(receipt.proof);
  } catch (e) {
    errors.push(e.message);
    proof = { type: 'none', value: null };
  }
  if (receipt.executable === true && proof.type !== 'txid') {
    errors.push('receipt claims executable but carries no txid proof');
  }
  if (requireExecutable && (proof.type !== 'txid' || receipt.executable !== true)) {
    errors.push('this rail must return an executable txid receipt');
  }
  return { ok: errors.length === 0, errors };
}

// 人看的摘要：把「凭什么说」压成一句话；不美化，不把指令说成事实。
export function describeReceipt(receipt) {
  if (!isObject(receipt)) return '无回执';
  const what = `${receipt.phase} ${receipt.amount}${receipt.unit ? ` ${receipt.unit}` : ''}`;
  if (receipt.proof?.type === 'txid') return `${what} · txid ${receipt.proof.value}`;
  if (receipt.proof?.type === 'sha256') return `${what} · sha256 ${receipt.proof.value}`;
  return `${what} · 仅指令，未证明资产移动`;
}
