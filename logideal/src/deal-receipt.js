// LogiDeal v0.2 — 公开可验证的成交收据（Deal Receipt v1）
// 目的：任何拿到收据 JSON 的人，都能离线独立复算，而不是只能“相信导出方的软件”。
//
// 收据只包装现有 record，不改任何卡片/信封/签名/recordHash 语义：
//   { schema, core, issuedAt, dealId, recordHash, amlPromptSha256, amlPromptVersion,
//     record, parties: { client:{walletId,publicKey}, hero:{walletId,publicKey} } }
//
// 0.2.9 增加两类扩展，且「无撤销的 release 收据」逐字节/哈希形状完全不变：
//   1. 撤销证据：带有效撤销时，顶层附 authorityRevocations 与 authorityRevocationsDigest；
//   2. 交易失败收据（state==='failed' 且已裁决/已退款，wire outcome 仍为 'refund'）：
//      top-level outcome:'refund' + refund 结论 + 失败结算时锁定的 record/recordHash。
//      旧版本失败单没有 record 时仍按 buildRecord 重建；新版本失败单保留双签确认字段。
//
// 校验内容：
//   1. 双方公钥指纹（walletId = sha256(SPKI DER) 前 16 hex）与 record.parties 一致；
//   2. recordHash = sha256(JSON.stringify({ record, amlPromptSha256 })) 逐字节复算一致；
//   3. release 收据：双方的结算确认签名（settleConfirmedSig）验签通过——兼容两种既有签名载荷：
//      · 本机同机流程：签名整个记录快照（去掉 settleConfirmedSig/real/realLabel 后的对象）
//      · 跨机流程：签名 { dealId, bodySha256 }，bodySha256 = sha256(canonicalize(同一快照))
//      refund 收据：不要求结算确认签名，核对 refund 结论与 record、rail 退款回执绑定；
//      发布/接单签名（clientSig/heroSig）由 Deal Proof 携带原始快照离线复核。
//   4. release 收据重算 record.real（双签齐全且验签通过、非测试单），并与记录声明值比对；
//      测试单 / 缺签 / 篡改一律不算有效真实成交。
//   5. 复算授权撤销（0.2.9）：REVOCATION_FIELDS 封闭键集合；digest 基于
//      canonicalize(revs.map(cleanRevocation))；与 record 逐键双向严格比对；
//      **签名状态只从 record 取**（外层补 pub/sig 不得改变 signedCount）；
//      验签口径只用 verifyWithKey（与 deal.js activeAuthorityRevocations 一致）；
//      权限矩阵按 v2.1（by = 撤销发起者、principal = 被撤销 agent 所代表的一方）。
//   6. 矛盾检测：auto 确认与有效撤销并存；outcome==='release' 与 hero 侧有效撤销并存 → ok=false。
//
// 边界（如实说明）：clientSig（发布）/ heroSig（接单）签的是含本机文件引用的完整挂单快照，
// 收据不携带该快照，所以只能确认“这份 record 在结算时被双方确认”或“record 内的两个签名字段存在”；
// 但这两个签名在 record 内，受 recordHash 保护，改动会被发现；离线复核签名见 deal-proof.js。
// refund 裁决/退款结论受 recordHash 保护，但不带独立裁决签名，不能仅凭收据断言资金已移动。
import { createHash } from 'node:crypto';
import { canonicalize } from './canonical.js';
import { AML_SYSTEM_PROMPT_SHA256, AML_SYSTEM_PROMPT_VERSION } from './adjudicator.js';
import { VERSION } from './version.js';
import { publicKeyB64, publicKeyFromB64, readPeers, verifyCanonical, walletIdOfPublicKeyB64 } from './peer.js';
import { verifyWithKey } from './wallet.js';
import { activeAuthorityRevocations, buildRecord } from './deal.js';

export const DEAL_RECEIPT_SCHEMA = 'logideal-deal-receipt@1';

const sha256Hex = (s) => createHash('sha256').update(s).digest('hex');
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));

// 授权撤销（0.2.9）契约固定形状：封闭键集合，未知键一律报错。
// 旧条目缺 principal 视作 'hero'（不伪称已签名）。
const REVOCATION_FIELDS = ['at', 'by', 'agent', 'principal', 'reason', 'authorityRecordRef', 'pub', 'sig'];
const REVOCATION_FIELD_SET = new Set(REVOCATION_FIELDS);

function cleanRevocation(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  const out = {};
  for (const k of REVOCATION_FIELDS) {
    if (entry[k] === undefined || entry[k] === null) continue;
    try { out[k] = JSON.parse(JSON.stringify(entry[k])); } catch { return null; }
  }
  if (out.principal === undefined) out.principal = 'hero';
  return out;
}

function revocationsDigest(revs) {
  return sha256Hex(canonicalize(revs.map(cleanRevocation)));
}

// 只从 record 取受 recordHash/双签保护的撤销集合；无 record 时取 deal 的有效撤销。
function revocationsOf(deal) {
  const src = Array.isArray(deal?.record?.authorityRevocations)
    ? deal.record.authorityRevocations
    : (Array.isArray(deal?.authorityRevocations) && deal.authorityRevocations.length
      ? deal.authorityRevocations
      : []);
  if (!Array.isArray(src) || !src.length) return [];
  const out = [];
  for (const entry of src) {
    const c = cleanRevocation(entry);
    if (c) out.push(c);
  }
  return out;
}

// 撤销签名载荷：与 deal.js 的 walletSign 固定 7 键顺序一致，reason/authorityRecordRef 缺失用 '' 占位。
function revocationPayload(dealId, entry) {
  return {
    id: dealId,
    at: entry.at,
    by: entry.by,
    agent: entry.agent,
    principal: entry.principal,
    reason: entry.reason ?? '',
    authorityRecordRef: entry.authorityRecordRef ?? '',
  };
}

// 验签口径统一为 verifyWithKey（与 deal.js activeAuthorityRevocations 一致；不再兼容 verifyCanonical）。
function verifyRevocationSig(dealId, entry) {
  if (typeof entry.sig !== 'string' || !entry.sig) return false;
  if (typeof entry.pub !== 'string' || !entry.pub) return false;
  try {
    if (typeof entry.by !== 'string' || walletIdOfPublicKeyB64(entry.pub) !== entry.by) return false;
    const key = checkPublicKey(entry.pub);
    return verifyWithKey(key, revocationPayload(dealId, entry), entry.sig);
  } catch {
    return false;
  }
}

// 离线复算撤销条目：封闭键集合、digest 逐键复算、与 record 双向严格比对、
// 按 v2.1 权限矩阵与主体绑定校验；签名状态只从 record 取，外层补 pub/sig 不改变 signedCount。
function checkAuthorityRevocations(receipt, record, bound, errors) {
  const hasRevocationsField = receipt.authorityRevocations !== undefined;
  const hasDigestField = receipt.authorityRevocationsDigest !== undefined;
  const revs = Array.isArray(receipt.authorityRevocations) ? receipt.authorityRevocations : [];
  const recRevs = Array.isArray(record.authorityRevocations) ? record.authorityRevocations : [];
  let computedDigest = null;
  try { if (revs.length) computedDigest = revocationsDigest(revs); } catch { /* malformed input */ }
  const digest = receipt.authorityRevocationsDigest;
  const digestMatches = computedDigest !== null && typeof digest === 'string' && digest === computedDigest;
  if (!revs.length && !recRevs.length && (hasRevocationsField || hasDigestField)) {
    errors.push('receipt must not carry authorityRevocations or authorityRevocationsDigest when there are no revocations');
  }
  if (revs.length && !digestMatches) {
    errors.push('authorityRevocationsDigest mismatch: authority revocations were tampered with or truncated');
  }
  if (!revs.length && recRevs.length) {
    errors.push('receipt is missing authority revocations present in the record');
  }
  if (revs.length !== recRevs.length) {
    errors.push(`receipt authorityRevocations count (${revs.length}) does not match record (${recRevs.length})`);
  }

  // 封闭键集合：未知键一律报错，即使重算 digest 也不能绕过。
  for (const [label, arr] of [
    ['authorityRevocations', revs],
    ['record.authorityRevocations', recRevs],
  ]) {
    for (let i = 0; i < arr.length; i++) {
      const entry = arr[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      for (const k of Object.keys(entry)) {
        if (!REVOCATION_FIELD_SET.has(k)) errors.push(`${label}[${i}]: unknown revocation field "${k}"`);
      }
    }
  }

  // 逐键双向严格比对（包括仅一侧存在的 pub/sig 等键）。
  if (revs.length === recRevs.length) {
    for (let i = 0; i < revs.length; i++) {
      const a = cleanRevocation(revs[i]);
      const b = cleanRevocation(recRevs[i]);
      if (!a || !b) {
        errors.push(`authorityRevocations[${i}]: revocation must be an object`);
        continue;
      }
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
        if (!Object.prototype.hasOwnProperty.call(a, k)
          || !Object.prototype.hasOwnProperty.call(b, k)
          || a[k] !== b[k]) {
          errors.push(`authorityRevocations[${i}].${k} does not match record.authorityRevocations[${i}].${k}`);
        }
      }
    }
  }

  const entries = [];
  const clientWallet = bound.client?.walletId;
  const heroWallet = bound.hero?.walletId;
  for (let i = 0; i < revs.length; i++) {
    const e = cleanRevocation(revs[i]);
    const rec = cleanRevocation(recRevs[i]); // 签名状态只从 record 取
    if (!e) {
      const err = 'authority revocation must be an object';
      errors.push(`authorityRevocations[${i}]: ${err}`);
      entries.push({ valid: false, signed: false, sigValid: null, errors: [err] });
      continue;
    }
    const entryErrors = [];
    for (const k of ['at', 'by', 'agent', 'principal']) {
      if (typeof e[k] !== 'string' || !e[k]) entryErrors.push(`${k} must be a non-empty string`);
    }
    if (e.principal !== 'client' && e.principal !== 'hero') {
      entryErrors.push('principal must be client or hero');
    }
    if (typeof e.at === 'string' && !Number.isFinite(Date.parse(e.at))) {
      entryErrors.push('at is not a valid timestamp');
    }
    for (const k of ['reason', 'authorityRecordRef', 'pub', 'sig']) {
      if (e[k] !== undefined && typeof e[k] !== 'string') entryErrors.push(`${k} must be a string`);
    }
    if (typeof e.reason === 'string' && e.reason.length > 2000) {
      entryErrors.push('reason must be a string of at most 2000 characters');
    }
    // v2.1 权限矩阵：by = 撤销发起者 ∈ {client, hero}；principal = 被撤销 agent 所代表的一方。
    // by=d.client, principal='hero' 是合法且主要的入口（owner 撤销受托方 agent）。
    if (clientWallet && heroWallet) {
      if (e.by !== clientWallet && e.by !== heroWallet) {
        entryErrors.push('by must be the client or hero wallet (the revoking authority)');
      }
      if (e.by === heroWallet && e.principal === 'client') {
        entryErrors.push('hero wallet cannot revoke client-side agent authority');
      }
    }
    if (e.agent && e.by && e.agent === e.by) entryErrors.push('agent cannot be the revoking wallet itself');

    const hasPub = rec ? rec.pub !== undefined : false;
    const hasSig = rec ? rec.sig !== undefined : false;
    let sigValid = null;
    if (hasPub || hasSig) {
      if (!hasPub || !hasSig || typeof rec.pub !== 'string' || typeof rec.sig !== 'string') {
        sigValid = false;
        entryErrors.push('authority revocation has only one of pub/sig');
      } else if (!verifyRevocationSig(receipt.dealId, rec)) {
        sigValid = false;
        entryErrors.push('authority revocation signature is invalid');
      } else {
        sigValid = true;
      }
    }
    for (const msg of entryErrors) errors.push(`authorityRevocations[${i}]: ${msg}`);
    entries.push({
      at: e.at ?? null,
      by: e.by ?? null,
      agent: e.agent ?? null,
      principal: e.principal ?? null,
      reason: e.reason ?? null,
      authorityRecordRef: e.authorityRecordRef ?? null,
      signed: hasPub && hasSig,
      pub: rec?.pub ?? null,
      sig: rec?.sig ?? null,
      sigValid,
      valid: entryErrors.length === 0,
      errors: entryErrors,
    });
  }
  const active = entries.filter((x) => x.valid);
  return {
    count: revs.length,
    validCount: active.length,
    signedCount: entries.filter((x) => x.signed && x.sigValid === true).length,
    digest: computedDigest,
    digestMatches,
    entries,
    principals: [...new Set(active.map((x) => x.principal))],
  };
}

function checkPublicKey(publicKey, expectedWalletId) {
  const pub = String(publicKey ?? '');
  if (!pub) throw new Error('missing public key');
  const key = publicKeyFromB64(pub);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('public key is not Ed25519');
  const fp = walletIdOfPublicKeyB64(pub);
  if (expectedWalletId && fp !== expectedWalletId) {
    throw new Error(`public key fingerprint ${fp} does not match walletId ${expectedWalletId}`);
  }
  return key;
}

// failed 单可导出「交易失败收据」的充要条件：已失败 + 已裁决/已退款。
// 新版本失败单会产出双签 record（outcome='refund'）；旧版本失败单没有 record，仍可重建。
export function isRefundEligible(deal) {
  if (!deal || deal.state !== 'failed') return false;
  return !!(deal.verdict && deal.verdict.outcome === 'refund') || !!deal.refund;
}

function refundConclusionOf(deal, record) {
  return {
    outcome: 'refund',
    at: record.date ?? deal.verdict?.at ?? deal.refund?.at ?? null,
    reason: record.reason ?? null,
    adjudicator: deal.verdict?.adjudicator ?? null,
    rail: deal.refund?.rail ?? deal.rail ?? null,
    ...(deal.refund?.ref != null ? { ref: deal.refund.ref } : {}),
    ...(deal.refund?.receipt ? { receipt: clone(deal.refund.receipt) } : {}),
  };
}

// 导出成交收据（release）或交易失败收据（failed，wire outcome 仍为 'refund'）。
// deal 双方公钥由调用方（API 从本机钱包/peers.json 或本机另一钱包）提供。
export function makeDealReceipt({ deal, clientPublicKey, heroPublicKey, issuedAt }) {
  if (!deal || typeof deal !== 'object' || !deal.id) throw new Error('deal object is required');
  if (!deal.client || !deal.hero) throw new Error('deal must have both a client and a hero');
  checkPublicKey(clientPublicKey, deal.client);
  checkPublicKey(heroPublicKey, deal.hero);
  const base = {
    schema: DEAL_RECEIPT_SCHEMA,
    core: VERSION,
    issuedAt: issuedAt || new Date().toISOString(),
    dealId: deal.id,
  };
  const parties = {
    client: { walletId: deal.client, publicKey: String(clientPublicKey) },
    hero: { walletId: deal.hero, publicKey: String(heroPublicKey) },
  };
  if (deal.record) {
    if (typeof deal.record !== 'object' || Array.isArray(deal.record)) {
      throw new Error('deal has no settled record yet (only release or failed transaction records produce a receipt)');
    }
    if (!deal.recordHash) throw new Error('deal has no recordHash yet');
    const revocations = revocationsOf(deal);
    const revFields = revocations.length
      ? {
        authorityRevocations: revocations,
        authorityRevocationsDigest: revocationsDigest(revocations),
      }
      : {};
    if (deal.record.outcome === 'refund') {
      // 交易失败收据：直接复用失败结算时锁定的 record/recordHash（保留双签确认字段），
      // 不重新 buildRecord、不重新签名、不改 recordHash。
      const record = clone(deal.record);
      const refund = refundConclusionOf(deal, record);
      return {
        ...base,
        outcome: 'refund',
        recordHash: deal.recordHash,
        amlPromptSha256: AML_SYSTEM_PROMPT_SHA256,
        amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
        record,
        refund,
        parties,
        ...revFields,
      };
    }
    return {
      ...base,
      recordHash: deal.recordHash,
      amlPromptSha256: AML_SYSTEM_PROMPT_SHA256,
      amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
      record: JSON.parse(JSON.stringify(deal.record)),
      parties,
      // 无撤销时不写这两个字段：旧收据逐字节与哈希完全不变。
      ...revFields,
    };
  }
  if (!isRefundEligible(deal)) {
    throw new Error('deal has no settled record yet (only release or failed transaction records produce a receipt)');
  }
  // 旧版本失败单没有 record：按原规则重建，并保持旧收据形状。
  const verdict = deal.verdict && deal.verdict.outcome === 'refund'
    ? deal.verdict
    : { outcome: 'refund', at: deal.refund?.at ?? new Date().toISOString(), reason: deal.refund?.reason ?? 'refunded' };
  const record = buildRecord({ ...deal, verdict });
  const revocations = revocationsOf({ record });
  const refund = {
    outcome: 'refund',
    at: record.date ?? verdict.at,
    reason: record.reason ?? null,
    adjudicator: verdict.adjudicator ?? null,
    rail: deal.refund?.rail ?? deal.rail ?? null,
    ...(deal.refund?.ref != null ? { ref: deal.refund.ref } : {}),
    ...(deal.refund?.receipt ? { receipt: clone(deal.refund.receipt) } : {}),
  };
  const revFields = revocations.length
    ? {
      authorityRevocations: revocations,
      authorityRevocationsDigest: revocationsDigest(revocations),
    }
    : {};
  return {
    ...base,
    outcome: 'refund',
    recordHash: sha256Hex(JSON.stringify({ record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 })),
    amlPromptSha256: AML_SYSTEM_PROMPT_SHA256,
    amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
    record,
    refund,
    parties,
    ...revFields,
  };
}

// 从 host 定位单子、校验当事方与已结算记录、解析双方公钥并生成收据（REST 与 MCP 共用）。
// 非当事方错误带 err.status = 403，未知单号由 host.locate() 抛 not found（404）。
export function exportDealReceipt({ host, callerWallet, dealId, peerHint = 'POST /peers' }) {
  if (!host || typeof host.locate !== 'function') throw new Error('wallet host is required');
  if (!callerWallet || !callerWallet.walletId) throw new Error('caller wallet is required');
  const callerId = callerWallet.walletId;
  const copies = host.locate(dealId);
  const loc = copies.find((c) => c.session.wallet.walletId === callerId)
    || copies.find((c) => c.isHome)
    || copies[0];
  const deal = loc.deal;
  if (callerId !== deal.client && callerId !== deal.hero) {
    const err = new Error('forbidden: only a deal party can export the receipt');
    err.status = 403;
    throw err;
  }
  if (!deal.record && !isRefundEligible(deal)) {
    throw new Error('deal has no settled record yet (only release settlements or failed transactions produce a receipt)');
  }
  const pubOf = (id) => {
    if (id === callerId) return publicKeyB64(callerWallet);
    const peer = readPeers(callerWallet)[id];
    if (peer?.publicKey) return peer.publicKey;
    try {
      const s = host.resolve(id);
      if (s?.wallet?.walletId === id) return publicKeyB64(s.wallet);
    } catch { /* peer not local and not in peers.json */ }
    throw new Error(`cannot export receipt: no public key for ${id} on this machine; exchange pair cards first (${peerHint})`);
  };
  return makeDealReceipt({
    deal,
    clientPublicKey: pubOf(deal.client),
    heroPublicKey: pubOf(deal.hero),
  });
}

// 去掉结算后追加的三个字段，剩下的就是签名时的记录快照（保持原始键顺序）。
function stripSettleFields(record) {
  const rec = JSON.parse(JSON.stringify(record));
  delete rec.settleConfirmedSig;
  delete rec.real;
  delete rec.realLabel;
  return rec;
}

// 单个确认签名：先按同机快照（JSON.stringify 载荷）验，再按跨机 bodyHash 载荷验。
function verifyConfirmSig(party, sig, snapshot) {
  if (typeof sig !== 'string' || !sig) return null;
  if (verifyWithKey(party.key, snapshot, sig)) return 'record';
  const bodySha256 = sha256Hex(canonicalize(snapshot));
  if (verifyCanonical(party.publicKey, { dealId: party.dealId, bodySha256 }, sig)) return 'body';
  return null;
}

// 离线复算退款结论与 rail 退款回执绑定（与 deal-proof.js 共用同一口径）。
export function checkRefundConclusion(receipt, record, bound, errors) {
  const before = errors.length;
  const refund = receipt.refund;
  const okShape = !!refund && typeof refund === 'object' && !Array.isArray(refund);
  if (!okShape) {
    errors.push('refund receipt has no refund conclusion');
    return { ok: false, outcome: null, at: null, reason: null, rail: null, receipt: null };
  }
  if (refund.outcome !== 'refund') errors.push('refund conclusion outcome is not refund');
  if (typeof refund.at !== 'string' || !Number.isFinite(Date.parse(refund.at))) {
    errors.push('refund.at is not a valid timestamp');
  }
  if (refund.at !== record.date) errors.push('refund.at does not match record.date');
  if (refund.reason !== (record.reason ?? null)) errors.push('refund.reason does not match record.reason');
  if (refund.adjudicator !== undefined && refund.adjudicator !== null && typeof refund.adjudicator !== 'string') {
    errors.push('refund.adjudicator must be a string');
  }
  if (refund.rail !== undefined && refund.rail !== null && typeof refund.rail !== 'string') {
    errors.push('refund.rail must be a string');
  }
  const railReceipt = refund.receipt ?? null;
  if (railReceipt != null) {
    if (typeof railReceipt !== 'object' || Array.isArray(railReceipt)) {
      errors.push('refund.receipt must be an object');
    } else {
      if (typeof railReceipt.kind !== 'string' || !/refund/i.test(railReceipt.kind)) {
        errors.push('refund rail receipt kind does not indicate refund');
      }
      if (railReceipt.refundedTo != null && railReceipt.refundedTo !== bound.client?.walletId) {
        errors.push('refund rail receipt refundedTo does not match client wallet');
      }
      if (railReceipt.sha256 != null && record.asset?.sha256 != null && railReceipt.sha256 !== record.asset.sha256) {
        errors.push('refund rail receipt sha256 does not match record.asset.sha256');
      }
      if (railReceipt.dealId != null && railReceipt.dealId !== receipt.dealId) {
        errors.push('refund rail receipt dealId does not match dealId');
      }
      if (railReceipt.recordHash != null && railReceipt.recordHash !== receipt.recordHash) {
        errors.push('refund rail receipt recordHash does not match receipt.recordHash');
      }
    }
  }
  const ok = errors.length === before && refund.outcome === 'refund';
  return {
    ok,
    outcome: refund.outcome ?? null,
    at: refund.at ?? null,
    reason: refund.reason ?? null,
    rail: refund.rail ?? null,
    receipt: railReceipt,
  };
}

// 离线校验收据；永不抛错（格式错也返回 result.ok=false + errors）。
export function verifyDealReceipt(input) {
  const errors = [];
  const result = {
    ok: false,
    schema: null,
    dealId: null,
    recordHash: null,
    recordHashMatches: false,
    partiesBound: false,
    signatures: { client: false, hero: false, mode: { client: null, hero: null } },
    real: false,
    claimedReal: null,
    authorityRevocations: null,
    refund: null,
    errors,
    summary: null,
  };
  let receipt;
  try {
    receipt = typeof input === 'string' ? JSON.parse(input) : input;
  } catch {
    errors.push('receipt is not valid JSON');
    return result;
  }
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    errors.push('receipt must be a JSON object');
    return result;
  }
  result.schema = receipt.schema ?? null;
  result.dealId = receipt.dealId ?? null;
  result.recordHash = receipt.recordHash ?? null;
  if (receipt.schema !== DEAL_RECEIPT_SCHEMA) {
    errors.push(`unsupported receipt schema: ${receipt.schema ?? '(missing)'} (expected ${DEAL_RECEIPT_SCHEMA})`);
  }
  if (typeof receipt.dealId !== 'string' || !receipt.dealId.trim()) {
    errors.push('receipt has no dealId');
  }
  const refundMode = receipt.outcome === 'refund';
  if (receipt.outcome !== undefined && !refundMode) {
    errors.push(`unsupported receipt outcome: ${receipt.outcome} (expected 'refund' for revocation/refund receipts)`);
  }
  const record = receipt.record;
  const parties = receipt.parties;
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    errors.push('receipt has no record object');
    return result;
  }
  if (!parties || typeof parties !== 'object' || !parties.client || !parties.hero) {
    errors.push('receipt has no parties public keys');
    return result;
  }
  result.claimedReal = record.real ?? null;
  if (receipt.amlPromptSha256 !== AML_SYSTEM_PROMPT_SHA256) {
    errors.push(`unsupported amlPromptSha256 (this verifier knows ${AML_SYSTEM_PROMPT_VERSION}; upgrade the verifier if the receipt is newer)`);
  }
  if (receipt.amlPromptVersion !== AML_SYSTEM_PROMPT_VERSION || record.amlPromptVersion !== AML_SYSTEM_PROMPT_VERSION) {
    errors.push(`unsupported AML prompt version (record=${record.amlPromptVersion ?? '(missing)'}, receipt=${receipt.amlPromptVersion ?? '(missing)'}, verifier=${AML_SYSTEM_PROMPT_VERSION})`);
  }

  // 1. 公钥指纹绑定 + record.parties 顺序 [client, hero]
  const bound = {};
  for (const role of ['client', 'hero']) {
    const p = parties[role];
    try {
      if (!p || typeof p !== 'object') throw new Error('missing party');
      if (typeof p.walletId !== 'string' || !p.walletId) throw new Error('missing walletId');
      const key = checkPublicKey(p.publicKey, p.walletId);
      bound[role] = { walletId: p.walletId, publicKey: p.publicKey, key, dealId: receipt.dealId };
    } catch (e) {
      errors.push(`${role} party key invalid: ${e.message}`);
    }
  }
  result.partiesBound = !!(bound.client && bound.hero);
  if (bound.client && bound.hero) {
    if (record.dealId !== receipt.dealId) errors.push('record.dealId does not match receipt.dealId');
    if (!Array.isArray(record.parties) || record.parties[0] !== bound.client.walletId || record.parties[1] !== bound.hero.walletId) {
      errors.push('record.parties does not match the receipt party walletIds');
    }
  }

  // 2. recordHash 逐字节复算
  if (typeof receipt.recordHash !== 'string' || !receipt.recordHash) {
    errors.push('receipt has no recordHash');
  } else {
    const expectedHash = sha256Hex(JSON.stringify({ record, amlPromptSha256: receipt.amlPromptSha256 }));
    result.recordHashMatches = expectedHash === receipt.recordHash;
    if (!result.recordHashMatches) {
      errors.push(`recordHash mismatch: claimed ${receipt.recordHash.slice(0, 16)}…, recomputed ${expectedHash.slice(0, 16)}…`);
    }
  }

  let refundResult = null;
  if (refundMode) {
    // 3a. 交易失败收据：不含 release 放行字段；新失败单带双签确认字段（settleConfirmedSig/real/realLabel），
    // 旧撤销/退款收据没有这些字段。存在时逐一验签，不存在时保持旧口径。
    if (record.release !== undefined) errors.push('refund receipt must not carry release field record.release');
    if (record.outcome !== 'refund') errors.push('refund receipt record.outcome is not refund');
    if (record.payAmount !== '0') errors.push('refund receipt record.payAmount must be "0"');
    for (const k of ['clientSig', 'heroSig']) {
      if (typeof record[k] !== 'string' || !record[k]) errors.push(`refund receipt record.${k} is missing`);
    }
    if (record.test) errors.push('this is a test deal (record.test=true): nothing real was settled');
    const snapshot = stripSettleFields(record);
    const conf = record.settleConfirmedSig;
    if (conf !== undefined) {
      if (!conf || typeof conf !== 'object' || Array.isArray(conf)) {
        errors.push('refund receipt record.settleConfirmedSig must be an object');
      } else {
        for (const role of ['client', 'hero']) {
          if (conf[role] === undefined) continue;
          const party = bound[role];
          if (!party) continue;
          const mode = verifyConfirmSig(party, conf[role], snapshot);
          result.signatures.mode[role] = mode;
          result.signatures[role] = !!mode;
          if (!mode) errors.push(`${role} settlement confirmation signature is missing or invalid`);
        }
      }
    }
    const signedBoth = !record.test && result.signatures.client && result.signatures.hero;
    if (record.real !== undefined) {
      const declaredReal = !!record.real;
      if (declaredReal !== signedBoth) {
        errors.push(`record.real is ${record.real} but signature verification says ${signedBoth}`);
      }
    }
    if (record.realLabel !== undefined && typeof record.realLabel !== 'string') {
      errors.push('record.realLabel must be a string');
    }
    refundResult = checkRefundConclusion(receipt, record, bound, errors);
    result.refund = refundResult;
  } else {
    // 3b. 成交收据：结算确认签名。
    const snapshot = stripSettleFields(record);
    const conf = record.settleConfirmedSig;
    if (!conf || typeof conf !== 'object') {
      errors.push('record has no settlement confirmations (settleConfirmedSig)');
    } else {
      for (const role of ['client', 'hero']) {
        const party = bound[role];
        if (!party) continue;
        const mode = verifyConfirmSig(party, conf[role], snapshot);
        result.signatures.mode[role] = mode;
        result.signatures[role] = !!mode;
        if (!mode) errors.push(`${role} settlement confirmation signature is missing or invalid`);
      }
    }
  }

  // 4. release 收据重算 real 并核对声明；refund 收据只在带双签确认字段时才能 real=true。
  const recomputedReal = !record.test && result.signatures.client && result.signatures.hero;
  result.real = refundMode ? (record.real === true && recomputedReal) : recomputedReal;
  if (!refundMode) {
    if (record.test) errors.push('this is a test deal (record.test=true): nothing real was settled');
    if (record.real !== recomputedReal) {
      errors.push(`record.real is ${record.real} but signature verification says ${recomputedReal}`);
    }
  }

  // 5. 授权撤销复算（无撤销时为空摘要，不影响旧收据）
  const revs = checkAuthorityRevocations(receipt, record, bound, errors);
  result.authorityRevocations = revs;
  // 交易失败收据不再强制要求存在授权撤销：失败结算可能源自超时、取消、普通裁决或撤权降级。
  const confirmation = record.autoConfirmed === true ? 'auto' : (record.autoConfirmed === false ? 'reviewed' : null);
  // 规格2/4：矛盾检测必须区分撤销发生在交付/裁决前还是后（事后撤权不翻盘已交付工作）。
  // 新单 record.deliveredAt 提供交付锚点；旧/无交付记录回退到 record.date（裁决时刻）。
  const parseMs = (v) => {
    if (typeof v !== 'string' || !v) return NaN;
    const t = Date.parse(v);
    return Number.isFinite(t) ? t : NaN;
  };
  const deliveredMs = parseMs(record.deliveredAt);
  const timingAnchorMs = Number.isFinite(deliveredMs) ? deliveredMs : parseMs(record.date);
  const validEntries = revs.entries.filter((e) => e.valid);
  const isPostDeliveryEntry = (e) => Number.isFinite(timingAnchorMs)
    && Number.isFinite(parseMs(e.at)) && parseMs(e.at) >= timingAnchorMs;
  const preDeliveryValidEntries = validEntries.filter((e) => !isPostDeliveryEntry(e));
  const preDeliveryValidCount = preDeliveryValidEntries.length;
  // 契约：交付/裁决前生效的有效撤销阻断 autoConfirmQuest；交付后的撤销按原条款放行。
  const confirmationConflict = confirmation === 'auto' && preDeliveryValidCount > 0;
  if (confirmationConflict) {
    errors.push('auto confirmation conflicts with active authority revocation(s) (any valid pre-delivery revocation must block autoConfirmQuest)');
  }
  // 契约：hero 侧交付/裁决前有效撤销 → release 强制降 refund；交付后 hero 侧撤权不翻盘 release。
  const releaseRevocationConflict = record.outcome === 'release'
    && preDeliveryValidEntries.some((e) => e.principal === 'hero');
  if (releaseRevocationConflict) {
    errors.push('release outcome conflicts with active hero-side authority revocation(s) (hero revocation must force refund)');
  }

  result.ok = errors.length === 0
    && (refundMode
      ? (result.recordHashMatches && result.partiesBound && !!refundResult?.ok)
      : (recomputedReal && record.real === true));

  result.summary = {
    dealId: record.dealId ?? null,
    date: record.date ?? null,
    title: record.title ?? null,
    outcome: record.outcome ?? null,
    // 区分「确认期届满自动放行」与「实际复核后的确认」；旧记录没有该字段 → null（不猜测）
    confirmation,
    authorityRevocations: {
      count: revs.count,
      validCount: revs.validCount,
      signedCount: revs.signedCount,
      principals: revs.principals,
      digest: revs.digest,
      timingAnchor: Number.isFinite(deliveredMs) ? 'deliveredAt' : 'record.date',
      preDeliveryValidCount,
      postDeliveryValidCount: validEntries.length - preDeliveryValidCount,
      confirmationConflict,
      releaseRevocationConflict,
    },
    ...(refundMode && refundResult
      ? {
        refund: {
          outcome: refundResult.outcome,
          at: refundResult.at,
          reason: refundResult.reason,
          rail: refundResult.rail,
        },
      }
      : {}),
    ratio: record.ratio ?? null,
    faceValue: record.faceValue ?? null,
    payAmount: record.payAmount ?? null,
    asset: record.asset ? { name: record.asset.name ?? null, sha256: record.asset.sha256 ?? null, size: record.asset.size ?? null } : null,
    parties: {
      client: bound.client?.walletId ?? null,
      hero: bound.hero?.walletId ?? null,
    },
  };
  return result;
}
