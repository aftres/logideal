// LogiDeal v0.2 — 裁决可审计（Verdict Audit v1）
//
// 按 Brennan Zambo 回信落地：裁决器运行之前先 commit 它的输入（条款、证据、模型身份/版本、
// 执行收据哈希）；裁决作为独立收据输出，链到输入 commit 与执行收据，并附 negativeRecord
// 明确列出未核查项。任何人都能离线复算整条链。
//
// 语义边界（诚实声明）：
//   - 证明「记录在案的那份裁决，确实就是当时实际渲染出来的那一份，未被改动」；
//   - 不证明裁决正确、不证明线下交付或资产面值真实、不证明执行收据内容属实。
//
// 纪律：零 npm 依赖、纯函数、确定性规范化哈希（键排序、不含运行时随机值）、
// 不修改 verdict 形状、不改状态机、不改提示词、不绑任何付费托管服务。
import { createHash } from 'node:crypto';
import { canonicalize } from './canonical.js';

export const VERDICT_INPUT_COMMIT_SCHEMA = 'logideal-verdict-input-commit@1';
export const VERDICT_RECEIPT_SCHEMA = 'logideal-verdict-receipt@1';
export const NEGATIVE_RECORD_SCHEMA = 'logideal-verdict-negative-record@1';
export const VERDICT_AUDIT_SEMANTICS = '证明记录在案的裁决确实是当时渲染的那一份、未被改动；不证明裁决正确。';

const HEX64 = /^[0-9a-f]{64}$/;
const sha256Hex = (s) => createHash('sha256').update(String(s)).digest('hex');
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const canon = (v) => canonicalize(v === undefined ? null : v);

// 只取公开且跨机稳定的资产字段；排除本机私有定位（ref/keyRef/peerRef）与密文/预览字节。
const PUBLIC_ASSET_KEYS = [
  'kind', 'name', 'sha256', 'size', 'mime', 'mimeFrom', 'claim',
  'crypto', 'keyCommit', 'ciphertextSha256',
];

function publicAssetOf(asset) {
  if (asset == null) return null;
  if (!isObject(asset)) return asset;
  const out = {};
  for (const k of PUBLIC_ASSET_KEYS) {
    if (asset[k] !== undefined && asset[k] !== null) out[k] = clone(asset[k]);
  }
  return out;
}

// 裁决前的 deal 子集：绝不含 verdict / record / log / 结算回执等裁决后才产生的字段。
export function dealVerdictInput(deal) {
  if (deal == null) return null;
  if (!isObject(deal)) throw new Error('deal must be a JSON object');
  return {
    id: deal.id ?? null,
    title: deal.title ?? null,
    client: deal.client ?? null,
    hero: deal.hero ?? null,
    terms: deal.terms ?? null,
    evidence: Array.isArray(deal.evidence) ? clone(deal.evidence) : [],
    asset: publicAssetOf(deal.asset),
    faceValue: deal.faceValue ?? null,
    value: deal.value ?? null,
    ...(deal.deadlines ? { deadlines: clone(deal.deadlines) } : {}),
    ...(deal.connector !== undefined ? { connector: clone(deal.connector) } : {}),
    ...(deal.test !== undefined ? { test: !!deal.test } : {}),
  };
}

// 模型身份白名单：确定性筛选身份/版本/提示词哈希，绝不把 apiKey/secret 写进收据或哈希。
const IDENTITY_KEYS = [
  'label', 'name', 'kind', 'type', 'model', 'baseUrl', 'version',
  'fingerprint', 'keyFingerprint', 'judgePromptVersion', 'judgePromptSha256',
  'amlPromptVersion', 'amlPromptSha256', 'promptSha256',
];

export function normalizeAdjudicatorIdentity(identity) {
  const src = typeof identity === 'string' ? { label: identity } : identity;
  if (!isObject(src)) return null;
  const out = {};
  for (const k of IDENTITY_KEYS) {
    if (src[k] !== undefined && src[k] !== null) out[k] = clone(src[k]);
  }
  return Object.keys(out).length ? out : null;
}

function normalizeExecutionReceipt(receipt) {
  if (receipt === undefined || receipt === null) return null;
  if (typeof receipt === 'string') {
    const s = receipt.trim();
    if (!s) throw new Error('executionReceipt must not be empty');
    return s;
  }
  if (!isObject(receipt)) throw new Error('executionReceipt must be a JSON object or string');
  return clone(receipt);
}

// 裁决前 commit：返回确定性哈希与可离线复算的规范化输入快照。
// committedAt 只是外部元数据，不参与任何哈希，保证同输入恒得同哈希。
export function commitVerdictInput({
  deal = null,
  verdictInput = null,
  executionReceipt = null,
  adjudicatorIdentity: identity,
  committedAt = null,
} = {}) {
  const base = deal ? dealVerdictInput(deal) : null;
  const explicit = verdictInput == null ? null : verdictInput;
  if (explicit !== null && !isObject(explicit)) throw new Error('verdictInput must be a JSON object');
  if (!base && !explicit) throw new Error('deal or verdictInput is required to commit verdict input');
  const identityNorm = normalizeAdjudicatorIdentity(identity);
  if (!identityNorm) {
    throw new Error('adjudicatorIdentity is required (model identity/version must be committed before verdict)');
  }
  const terms = base ? base.terms : (explicit.terms ?? null);
  const evidence = base ? base.evidence : (Array.isArray(explicit.evidence) ? clone(explicit.evidence) : []);
  if (explicit && base) {
    if (explicit.terms !== undefined && canon(explicit.terms) !== canon(base.terms)) {
      throw new Error('verdictInput.terms does not match deal.terms');
    }
    if (explicit.evidence !== undefined && canon(explicit.evidence) !== canon(base.evidence)) {
      throw new Error('verdictInput.evidence does not match deal.evidence');
    }
  }
  const receiptNorm = normalizeExecutionReceipt(executionReceipt);
  const executionReceiptCommit = receiptNorm === null ? null : sha256Hex(canon(receiptNorm));
  const adjudicatorCommit = sha256Hex(canon(identityNorm));
  const input = {
    schema: VERDICT_INPUT_COMMIT_SCHEMA,
    dealId: base?.id ?? explicit?.dealId ?? null,
    terms: clone(terms),
    evidence,
    asset: base ? base.asset : publicAssetOf(explicit.asset ?? null),
    adjudicator: identityNorm,
    executionReceiptCommit,
    ...(base ? { deal: base } : {}),
    ...(explicit ? { verdictInput: clone(explicit) } : {}),
  };
  return {
    schema: VERDICT_INPUT_COMMIT_SCHEMA,
    inputCommit: sha256Hex(canon(input)),
    executionReceiptCommit,
    adjudicatorCommit,
    committedAt: committedAt ?? new Date().toISOString(),
    dealId: input.dealId,
    input,
    adjudicator: identityNorm,
    executionReceipt: receiptNorm,
  };
}

// 负面记录默认项：裁决器只做文本/证据比对，不假装核查了它没核查的东西。
export const DEFAULT_NEGATIVE_ITEMS = [
  { item: 'external_execution_sandbox', reason: '未调用外部执行沙箱；未核查实际执行过程' },
  { item: 'terms_authenticity', reason: '未核查条款真实性与双方线下身份' },
  { item: 'asset_face_value', reason: '未验证资产面值或链上/线下资产真实性' },
];
const NO_EXECUTION_ITEM = {
  item: 'execution_receipt',
  reason: '未提供执行收据；未核查任何上游执行证据',
};

function normalizeNegativeItem(entry) {
  if (typeof entry === 'string') {
    const item = entry.trim();
    if (!item) throw new Error('negativeRecord unchecked entry must not be empty');
    return { item };
  }
  if (isObject(entry) && typeof entry.item === 'string' && entry.item.trim()) {
    const out = { item: entry.item.trim() };
    if (entry.reason !== undefined && entry.reason !== null) out.reason = String(entry.reason);
    return out;
  }
  throw new Error('negativeRecord unchecked entry must be a string or { item, reason? }');
}

function normalizeNegativeRecord(negativeRecord, { hasExecutionReceipt }) {
  const src = negativeRecord ?? {};
  const raw = Array.isArray(src) ? src : src.unchecked;
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('negativeRecord must list unchecked items (empty negative record is not allowed)');
  }
  const items = raw.map(normalizeNegativeItem);
  const defaults = hasExecutionReceipt ? DEFAULT_NEGATIVE_ITEMS : [...DEFAULT_NEGATIVE_ITEMS, NO_EXECUTION_ITEM];
  const seen = new Set(items.map((i) => i.item));
  const merged = [...items];
  for (const d of defaults) {
    if (!seen.has(d.item)) merged.push({ ...d });
  }
  const out = { unchecked: merged };
  if (!Array.isArray(src) && src.note !== undefined && src.note !== null) out.note = String(src.note);
  return out;
}

const UNSIGNED_LABELS = new Set(['', 'none', 'null', 'unsigned', 'no signer', '无签署者', '未签署']);

function signerIdentity(signer) {
  const out = {};
  for (const k of Object.keys(signer)) {
    if (k === 'role') continue;
    out[k] = clone(signer[k]);
  }
  return out;
}

function normalizeSigner(signer) {
  const norm = normalizeAdjudicatorIdentity(signer);
  if (!norm) return null;
  const label = norm.label ?? norm.name ?? norm.kind ?? norm.model ?? '';
  if (UNSIGNED_LABELS.has(String(label).trim().toLowerCase())) return null;
  return { ...norm, role: 'verdict-signer' };
}

function receiptBody(receipt) {
  const out = {};
  for (const k of Object.keys(receipt)) {
    if (k === 'receiptSha256' || k === 'computedAt') continue;
    out[k] = clone(receipt[k]);
  }
  return out;
}

// 独立裁决收据：chain 到输入 commit 与执行收据，标明签署者（AI 裁决器即 verdict signer），
// 附 negativeRecord；receiptSha256 覆盖除自身与 computedAt 外的全部字段，任何字节改动可检出。
export function buildVerdictReceipt({
  inputCommit,
  verdict,
  signer,
  executionReceipt = null,
  negativeRecord,
  computedAt = null,
} = {}) {
  const commitObj = isObject(inputCommit) ? inputCommit : null;
  const hash = typeof inputCommit === 'string' ? inputCommit : (commitObj?.inputCommit ?? null);
  if (!HEX64.test(String(hash || '').toLowerCase())) {
    throw new Error('inputCommit must be a 64-hex sha256 or a commitment object from commitVerdictInput');
  }
  if (!isObject(verdict)) throw new Error('verdict must be a JSON object');
  const signerNorm = normalizeSigner(signer);
  if (!signerNorm) throw new Error('signer is required: the adjudicator that rendered the verdict is its signer');
  const hasExecutionReceipt = commitObj
    ? commitObj.executionReceiptCommit !== null
    : (executionReceipt !== null && executionReceipt !== undefined);
  const executionReceiptCommit = commitObj
    ? (commitObj.executionReceiptCommit ?? null)
    : (executionReceipt == null ? null : sha256Hex(canon(normalizeExecutionReceipt(executionReceipt))));
  const adjudicatorCommit = commitObj?.adjudicatorCommit ?? null;
  const nr = normalizeNegativeRecord(negativeRecord, { hasExecutionReceipt });
  const body = {
    schema: VERDICT_RECEIPT_SCHEMA,
    inputCommit: String(hash).toLowerCase(),
    executionReceiptCommit,
    ...(adjudicatorCommit ? { adjudicatorCommit } : {}),
    signer: signerNorm,
    verdict: clone(verdict),
    verdictSha256: sha256Hex(canon(verdict)),
    negativeRecord: { schema: NEGATIVE_RECORD_SCHEMA, ...nr },
    ...(commitObj?.input ? { committedInput: clone(commitObj.input) } : {}),
    semantics: VERDICT_AUDIT_SEMANTICS,
  };
  return {
    ...body,
    computedAt: computedAt ?? new Date().toISOString(),
    receiptSha256: sha256Hex(canon(body)),
  };
}

function validateNegativeRecord(nr, { hasExecutionReceipt }) {
  const errs = [];
  const raw = Array.isArray(nr) ? nr : (isObject(nr) ? nr.unchecked : null);
  if (!Array.isArray(raw) || raw.length === 0) {
    errs.push('negativeRecord is missing or has no unchecked items');
    return errs;
  }
  let canonicalNoExecutionItem = false;
  for (const entry of raw) {
    if (typeof entry === 'string') {
      if (!entry.trim()) errs.push('negativeRecord contains an empty unchecked entry');
      if (entry.trim() === 'execution_receipt') canonicalNoExecutionItem = true;
    } else if (isObject(entry) && typeof entry.item === 'string' && entry.item.trim()) {
      if (entry.item.trim() === 'execution_receipt') {
        const reason = entry.reason == null ? '' : String(entry.reason);
        // 禁止「未核查执行收据」条目里写「已核查/verified」这类自相矛盾的谎称
        if (/(已核查|已验证|已校验|verified|checked|validated)/i.test(reason)) {
          errs.push('negativeRecord execution_receipt reason must not claim execution was checked');
        } else {
          canonicalNoExecutionItem = true;
        }
      }
    } else {
      errs.push('negativeRecord contains a malformed unchecked entry');
    }
  }
  if (!hasExecutionReceipt && !canonicalNoExecutionItem) {
    errs.push('negativeRecord must include the canonical unchecked item "execution_receipt" when no execution receipt was checked');
  }
  return errs;
}

function resolveCommitment(inputCommit, receipt) {
  if (isObject(inputCommit)) {
    return {
      hash: inputCommit.inputCommit ?? null,
      snapshot: inputCommit.input ?? receipt.committedInput ?? null,
      commitObj: inputCommit,
    };
  }
  return {
    hash: typeof inputCommit === 'string' ? inputCommit : null,
    snapshot: receipt.committedInput ?? null,
    commitObj: null,
  };
}

// 离线复算整条链；永不抛错。inputCommit 可传 commitVerdictInput 的返回对象或裸 sha256 字符串
// （裸字符串时依赖 verdictReceipt.committedInput 快照复算）。
export function verifyVerdictChain({ inputCommit, verdictReceipt, deal = null } = {}) {
  const errors = [];
  const checked = {
    inputCommit: false,
    dealBinding: false,
    executionReceiptCommit: false,
    signer: false,
    negativeRecord: false,
    verdictIntegrity: false,
    receiptIntegrity: false,
  };
  const result = { ok: false, errors, checked, semantics: VERDICT_AUDIT_SEMANTICS };
  try {
    const receipt = typeof verdictReceipt === 'string' ? JSON.parse(verdictReceipt) : verdictReceipt;
    if (!isObject(receipt)) {
      errors.push('verdictReceipt must be a JSON object');
      return result;
    }
    const { hash, snapshot, commitObj } = resolveCommitment(inputCommit, receipt);
    const hashLower = String(hash || '').toLowerCase();
    if (!HEX64.test(hashLower)) {
      errors.push('inputCommit is missing or not a 64-hex sha256');
    } else if (String(receipt.inputCommit || '').toLowerCase() !== hashLower) {
      errors.push('verdictReceipt.inputCommit does not match committed input hash');
    } else if (!isObject(snapshot)) {
      errors.push('cannot recompute input hash offline: no committed input snapshot');
    } else if (sha256Hex(canon(snapshot)) !== hashLower) {
      errors.push('input commitment hash does not match canonical input snapshot');
    } else {
      checked.inputCommit = true;
    }

    // 条款/证据/资产与 deal 的绑定（deal 中的裁决后字段不参与）。
    if (!isObject(snapshot)) {
      errors.push('cannot bind deal without a committed input snapshot');
    } else if (deal != null) {
      let rebuilt;
      try { rebuilt = dealVerdictInput(deal); } catch (e) { errors.push(`invalid deal: ${e.message}`); return result; }
      if (canon(snapshot.deal ?? null) !== canon(rebuilt)) {
        errors.push('deal pre-verdict fields do not match committed input (terms/evidence/asset changed)');
      } else if (canon(snapshot.terms) !== canon(rebuilt.terms) || canon(snapshot.evidence) !== canon(rebuilt.evidence)) {
        errors.push('committed terms/evidence do not match deal');
      } else {
        checked.dealBinding = true;
      }
    } else {
      checked.dealBinding = true; // 未给 deal 对照时，仅确认快照自身哈希（非与某份 deal 的逐字绑定）
    }

    // 手动/自动放行路径的裁决输入（outcome/reason/party/autoConfirmed）必须与渲染出的裁决一致。
    if (isObject(snapshot) && isObject(snapshot.verdictInput)) {
      if (isObject(receipt.verdict) && snapshot.verdictInput.outcome !== receipt.verdict.outcome) {
        errors.push('committed verdictInput.outcome does not match rendered verdict outcome');
      }
    }

    // 执行收据链：无执行收据时明确为 null，绝不伪造上游证据。
    const snapERC = isObject(snapshot) ? (snapshot.executionReceiptCommit ?? null) : null;
    const commitERC = commitObj ? (commitObj.executionReceiptCommit ?? null) : snapERC;
    if (commitERC !== snapERC) errors.push('executionReceiptCommit does not match committed input snapshot');
    if (String(receipt.executionReceiptCommit ?? null) !== String(commitERC ?? null)) {
      errors.push('verdictReceipt.executionReceiptCommit does not match committed execution receipt hash');
    } else {
      checked.executionReceiptCommit = true; // 已核验该字段：确认无上游执行收据（null），而非已核查执行
    }
    if (commitObj && commitObj.executionReceipt != null) {
      if (sha256Hex(canon(commitObj.executionReceipt)) !== snapERC) {
        errors.push('executionReceipt payload does not match executionReceiptCommit');
      }
    } else if (snapERC !== null && !commitObj) {
      errors.push('executionReceiptCommit present but executionReceipt payload is unavailable for offline check');
    }

    // 签署者：AI 裁决器就是 verdict 的 signer；必须与提交时的模型身份一致。
    const signerNorm = normalizeSigner(receipt.signer);
    if (!signerNorm) {
      errors.push('verdictReceipt.signer is missing or invalid (the adjudicator that rendered the verdict must be named as signer)');
    } else {
      checked.signer = true;
      const committedIdentity = isObject(snapshot) ? normalizeAdjudicatorIdentity(snapshot.adjudicator) : null;
      if (committedIdentity) {
        if (sha256Hex(canon(signerIdentity(signerNorm))) !== sha256Hex(canon(committedIdentity))) {
          errors.push('signer identity does not match committed adjudicator identity');
        }
      }
      if (commitObj?.adjudicatorCommit && sha256Hex(canon(signerIdentity(signerNorm))) !== commitObj.adjudicatorCommit) {
        errors.push('signer identity does not match adjudicatorCommit');
      }
    }

    // 负面记录：存在、格式正确、无执行收据时必须写明未核查执行。
    const nrErrors = validateNegativeRecord(receipt.negativeRecord, { hasExecutionReceipt: commitERC !== null });
    if (nrErrors.length) errors.push(...nrErrors);
    else checked.negativeRecord = true;

    // 裁决内容与收据整体完整性。
    if (!isObject(receipt.verdict)) {
      errors.push('verdictReceipt.verdict is missing or not an object');
    } else if (sha256Hex(canon(receipt.verdict)) !== String(receipt.verdictSha256 || '').toLowerCase()) {
      errors.push('verdictSha256 does not match verdict (verdict was modified)');
    } else {
      checked.verdictIntegrity = true;
    }
    if (sha256Hex(canon(receiptBody(receipt))) !== String(receipt.receiptSha256 || '').toLowerCase()) {
      errors.push('receiptSha256 does not match receipt body (receipt was modified)');
    } else {
      checked.receiptIntegrity = true;
    }

    result.ok = errors.length === 0 && Object.values(checked).every(Boolean);
    return result;
  } catch (e) {
    errors.push(`verdict chain verification failed: ${e.message || e}`);
    return result;
  }
}
