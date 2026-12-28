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
import {
  validateRevocationSnapshot, validateRevocationSnapshotAgainstDeal, revocationChainSnapshot,
  REVOCATION_POSITION_RULE_ID,
} from './revocation-rule.js';

export const VERDICT_INPUT_COMMIT_SCHEMA = 'logideal-verdict-input-commit@1';
export const VERDICT_RECEIPT_SCHEMA = 'logideal-verdict-receipt@1';
export const NEGATIVE_RECORD_SCHEMA = 'logideal-verdict-negative-record@1';
export const EXECUTION_ANCHOR_SCHEMA = 'logideal-execution-anchor@1';
export const EXECUTION_ANCHOR_TYPES = Object.freeze([
  'none', 'output_hash', 'receipt_reference', 'receipt_digest', 'verdict_digest',
]);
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

const HASH_REF_RE = /^(?:sha256:)?[0-9a-f]{64}$/i;

function receiptOutputRef(receipt) {
  if (!isObject(receipt)) return null;
  for (const k of ['outputCommitment', 'output_commitment', 'output_hash', 'outputHash', 'output_sha256']) {
    if (typeof receipt[k] === 'string' && receipt[k].trim()) return receipt[k].trim();
  }
  return null;
}

function receiptReference(receipt) {
  if (!isObject(receipt)) return null;
  for (const k of ['receiptId', 'receipt_id', 'id', 'reference']) {
    if (typeof receipt[k] === 'string' && receipt[k].trim()) return receipt[k].trim();
  }
  return null;
}

// Explicit execution-anchor declaration: which layer/hash/receipt reference the
// verdict receipt anchors to. It declares the anchor only; it never claims the
// execution layer verified it (verification is supplied separately offline).
export function normalizeExecutionAnchor(anchor, { executionReceipt = null, executionReceiptCommit = null } = {}) {
  if (anchor === undefined || anchor === null) return null;
  if (anchor === 'auto') return inferExecutionAnchor(executionReceipt, executionReceiptCommit);
  let src;
  if (typeof anchor === 'string') {
    const ref = anchor.trim();
    if (!ref) throw new Error('executionAnchor must not be empty');
    src = {
      layer: 'execution',
      anchorType: HASH_REF_RE.test(ref) ? 'output_hash' : 'receipt_reference',
      reference: ref,
    };
  } else if (isObject(anchor)) {
    src = anchor;
  } else {
    throw new Error('executionAnchor must be a JSON object or non-empty string');
  }
  const anchorType = typeof src.anchorType === 'string' ? src.anchorType.trim() : '';
  if (!EXECUTION_ANCHOR_TYPES.includes(anchorType)) {
    throw new Error(`executionAnchor.anchorType must be one of ${EXECUTION_ANCHOR_TYPES.join(', ')}`);
  }
  const layer = typeof src.layer === 'string' && src.layer.trim()
    ? src.layer.trim().slice(0, 80)
    : (anchorType === 'none' ? 'none' : 'execution');
  let reference = null;
  if (anchorType !== 'none') {
    if (typeof src.reference !== 'string' || !src.reference.trim()) {
      throw new Error('executionAnchor.reference is required for a non-"none" anchorType');
    }
    reference = src.reference.trim().slice(0, 500);
  } else if (src.reference != null) {
    throw new Error('executionAnchor.reference must be null/absent when anchorType is "none"');
  }
  if (anchorType === 'none' && layer !== 'none') {
    throw new Error('executionAnchor.layer must be "none" when anchorType is "none"');
  }
  if (anchorType !== 'none' && layer === 'none') {
    throw new Error('executionAnchor.layer cannot be "none" when anchorType is not "none"');
  }
  if (executionReceipt !== null && executionReceipt !== undefined) {
    const outRef = receiptOutputRef(executionReceipt);
    if (anchorType === 'output_hash' && outRef && outRef !== reference) {
      throw new Error('executionAnchor.reference does not match the execution receipt output hash/commitment');
    }
    if (anchorType === 'receipt_reference' && typeof executionReceipt === 'string'
      && executionReceipt.trim() !== reference) {
      throw new Error('executionAnchor.reference does not match the execution receipt string reference');
    }
  }
  const out = {
    schema: EXECUTION_ANCHOR_SCHEMA,
    layer,
    anchorType,
    reference,
  };
  if (typeof src.source === 'string' && src.source.trim()) out.source = src.source.trim().slice(0, 120);
  if (typeof src.note === 'string' && src.note.trim()) out.note = src.note.trim().slice(0, 500);
  const rc = src.receiptCommit ?? executionReceiptCommit;
  if (anchorType !== 'none' && typeof rc === 'string' && HEX64.test(rc.toLowerCase())) {
    out.receiptCommit = rc.toLowerCase();
  }
  return out;
}

// Build the explicit declaration a caller should pass for a receipt. When no
// execution receipt exists this declares layer/anchorType "none" (so the receipt
// is explicit rather than silent).
export function inferExecutionAnchor(executionReceipt = null, executionReceiptCommit = null) {
  if (executionReceipt === null || executionReceipt === undefined) {
    if (typeof executionReceiptCommit === 'string' && HEX64.test(executionReceiptCommit.toLowerCase())) {
      return normalizeExecutionAnchor({
        layer: 'execution',
        anchorType: 'receipt_digest',
        reference: executionReceiptCommit.toLowerCase(),
        source: 'executionReceiptCommit',
      }, { executionReceiptCommit });
    }
    return { schema: EXECUTION_ANCHOR_SCHEMA, layer: 'none', anchorType: 'none', reference: null };
  }
  if (typeof executionReceipt === 'string') {
    const ref = executionReceipt.trim();
    const isHash = HASH_REF_RE.test(ref);
    return normalizeExecutionAnchor({
      layer: 'execution',
      anchorType: isHash ? 'output_hash' : 'receipt_reference',
      reference: ref,
      source: 'executionReceipt-string',
    }, { executionReceipt, executionReceiptCommit });
  }
  const outRef = receiptOutputRef(executionReceipt);
  if (outRef) {
    return normalizeExecutionAnchor({
      layer: 'execution',
      anchorType: 'output_hash',
      reference: outRef,
      source: executionReceipt.source || 'executionReceipt-output',
    }, { executionReceipt, executionReceiptCommit });
  }
  const ref = receiptReference(executionReceipt);
  if (ref) {
    return normalizeExecutionAnchor({
      layer: 'execution',
      anchorType: 'receipt_reference',
      reference: ref,
      source: executionReceipt.source || 'executionReceipt-reference',
    }, { executionReceipt, executionReceiptCommit });
  }
  return normalizeExecutionAnchor({
    layer: 'execution',
    anchorType: 'receipt_digest',
    reference: executionReceiptCommit,
    source: executionReceipt.source || 'executionReceipt-payload',
  }, { executionReceipt, executionReceiptCommit });
}

function checkExecutionAnchorShape(anchor, { executionReceiptCommit = null, executionReceipt = null } = {}) {
  const errs = [];
  if (!isObject(anchor)) return { ok: false, errors: ['executionAnchor must be a JSON object'], anchor: null };
  if (anchor.schema !== undefined && anchor.schema !== EXECUTION_ANCHOR_SCHEMA) {
    errs.push(`unsupported executionAnchor schema: ${anchor.schema}`);
  }
  const layer = anchor.layer;
  const anchorType = anchor.anchorType;
  const reference = anchor.reference ?? null;
  if (typeof layer !== 'string' || !layer.trim()) errs.push('executionAnchor.layer is missing');
  if (!EXECUTION_ANCHOR_TYPES.includes(anchorType)) {
    errs.push(`executionAnchor.anchorType is invalid: ${String(anchorType)}`);
  }
  if (anchorType !== 'none' && (typeof reference !== 'string' || !reference.trim())) {
    errs.push('executionAnchor.reference is missing');
  }
  if (anchorType === 'none' && reference !== null) errs.push('executionAnchor.reference must be null for anchorType "none"');
  if (anchorType === 'none' && layer !== 'none') errs.push('executionAnchor.layer must be "none" for anchorType "none"');
  if (anchorType !== 'none' && layer === 'none') errs.push('executionAnchor.layer cannot be "none" for a non-"none" anchorType');
  if (anchor.receiptCommit !== undefined && anchor.receiptCommit !== executionReceiptCommit) {
    errs.push('executionAnchor.receiptCommit does not match committed executionReceiptCommit');
  }
  if (anchorType === 'none' && executionReceiptCommit !== null) {
    errs.push('executionAnchor declares anchorType "none" but an executionReceiptCommit is present');
  }
  if (anchorType !== 'none' && executionReceiptCommit === null) {
    errs.push(`executionAnchor declares ${anchorType} but no executionReceiptCommit is present`);
  }
  if (anchorType === 'output_hash' && executionReceipt != null) {
    const outRef = receiptOutputRef(executionReceipt);
    if (outRef && outRef !== reference) {
      errs.push('executionAnchor.reference does not match the execution receipt output hash/commitment');
    }
    if (typeof executionReceipt === 'string' && executionReceipt.trim() !== reference) {
      errs.push('executionAnchor.reference does not match the execution receipt string reference');
    }
  }
  return { ok: errs.length === 0, errors: errs, anchor: clone(anchor) };
}

const EXECUTION_DENIED_STATUSES = new Set(['denied', 'invalid', 'revoked', 'rejected', 'failed', 'blocked', 'mismatch']);

function normalizeExecutionVerification(input) {
  if (input === null || input === undefined) {
    return {
      provided: false, status: 'unverified', verified: false, denied: false,
      reason: 'no execution-side verification supplied; execution anchor content was not verified',
    };
  }
  const src = typeof input === 'string' ? { status: input } : (isObject(input) ? input : null);
  if (!src || typeof src.status !== 'string' || !src.status.trim()) {
    return {
      provided: true, status: 'unverified', verified: false, denied: false,
      reason: 'malformed execution-side verification input; treated as unverified',
    };
  }
  const rawStatus = src.status.trim().toLowerCase();
  const verified = rawStatus === 'verified'
    && (src.ok === undefined || src.ok === true)
    && (src.checked === undefined || src.checked === true);
  const denied = !verified
    && (EXECUTION_DENIED_STATUSES.has(rawStatus) || src.denied === true);
  const ref = src.reference ?? src.anchor ?? src.output_hash ?? src.outputHash ?? src.output_commitment ?? src.outputCommitment ?? null;
  return {
    provided: true,
    status: verified ? 'verified' : (denied ? 'denied' : 'unverified'),
    rawStatus,
    verified,
    denied,
    reference: typeof ref === 'string' && ref.trim() ? ref.trim().slice(0, 500) : null,
    reason: src.reason != null ? String(src.reason).slice(0, 500) : '',
    evidence: src.evidence ?? null,
  };
}

const CROSS_LAYER_ITEM_RE = /^(?:aer1_local_verification|execution_layer_verification|cross_layer_verification|execution_anchor_verification|execution_receipt)$/;
const CROSS_LAYER_DEFAULT_ITEM = {
  item: 'execution_layer_verification',
  reason: 'Execution-layer anchor content was not independently verified when constructing this verdict receipt; no claim that execution was verified',
};

function isCrossLayerUncheckedItem(entry) {
  const item = typeof entry === 'string' ? entry.trim() : (isObject(entry) ? String(entry.item ?? '').trim() : '');
  return CROSS_LAYER_ITEM_RE.test(item);
}

// Detect whether a negativeRecord (unchecked) reason affirmatively claims that
// execution was verified/checked, while allowing honest negations such as
// "not verified" / "未经本地校验器验证".
function claimsPositiveExecutionVerification(reason) {
  if (reason === undefined || reason === null) return false;
  let s = String(reason);
  // Keep honest negations from being mistaken for a positive verification claim.
  s = s.replace(/\bno\s+claim\s+(?:that\s+|of\s+)?[^.;,]*\b(?:verified|checked|validated|verification)\b/gi, ' ');
  s = s.replace(/\bnot\s+(?:claimed|asserted|represented|reported)\s+(?:as\s+|to\s+be\s+)?(?:verified|checked|validated)\b/gi, ' ');
  s = s.replace(/\b(?:not|no|never|without|un)\s*(?:yet\s+)?(?:been\s+)?(?:independently\s+|locally\s+|actually\s+)?(?:verified|checked|validated)\b/gi, ' ');
  s = s.replace(/(?:未|没有|尚未|未经|不|无)(?:经)?(?:本地)?(?:开源)?(?:独立)?(?:校验器)?(?:核查|验证|校验|检查)(?:过)?/g, ' ');
  if (/\b(?:verified|checked|validated)\b/i.test(s)) return true;
  if (/(?:已核查|已验证|已校验|已检查)/.test(s)) return true;
  return false;
}

// 裁决前 commit：返回确定性哈希与可离线复算的规范化输入快照。
// committedAt 只是外部元数据，不参与任何哈希，保证同输入恒得同哈希。
export function commitVerdictInput({
  deal = null,
  verdictInput = null,
  executionReceipt = null,
  executionAnchor = undefined,
  revocations = undefined,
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
  const anchorNorm = executionAnchor === undefined || executionAnchor === null
    ? null
    : normalizeExecutionAnchor(executionAnchor, { executionReceipt: receiptNorm, executionReceiptCommit });
  const revSource = Array.isArray(revocations)
    ? revocations
    : (deal && Array.isArray(deal.authorityRevocations) ? deal.authorityRevocations : []);
  const revSnapshot = revSource.length && deal ? revocationChainSnapshot(deal, revSource) : null;
  const adjudicatorCommit = sha256Hex(canon(identityNorm));
  const input = {
    schema: VERDICT_INPUT_COMMIT_SCHEMA,
    dealId: base?.id ?? explicit?.dealId ?? null,
    terms: clone(terms),
    evidence,
    asset: base ? base.asset : publicAssetOf(explicit.asset ?? null),
    adjudicator: identityNorm,
    executionReceiptCommit,
    ...(anchorNorm ? { executionAnchor: anchorNorm } : {}),
    ...(revSnapshot ? { revocations: revSnapshot } : {}),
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
    executionAnchor: anchorNorm,
    ...(revSnapshot ? { revocations: revSnapshot } : {}),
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
  if (hasExecutionReceipt && !merged.some(isCrossLayerUncheckedItem)) {
    merged.push({ ...CROSS_LAYER_DEFAULT_ITEM });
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
  executionAnchor = undefined,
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
  const committedAnchor = commitObj?.executionAnchor ?? commitObj?.input?.executionAnchor ?? null;
  let explicitAnchor = null;
  if (executionAnchor !== undefined && executionAnchor !== null) {
    explicitAnchor = normalizeExecutionAnchor(executionAnchor, {
      executionReceipt: executionReceipt ?? commitObj?.executionReceipt ?? null,
      executionReceiptCommit,
    });
    if (committedAnchor && canon(explicitAnchor) !== canon(committedAnchor)) {
      throw new Error('executionAnchor does not match the committed executionAnchor in inputCommit');
    }
    if (commitObj && !committedAnchor) {
      throw new Error('executionAnchor must be committed in inputCommit before rendering the verdict receipt');
    }
  }
  const receiptAnchor = committedAnchor ?? explicitAnchor;
  const nr = normalizeNegativeRecord(negativeRecord, { hasExecutionReceipt });
  const body = {
    schema: VERDICT_RECEIPT_SCHEMA,
    inputCommit: String(hash).toLowerCase(),
    executionReceiptCommit,
    ...(receiptAnchor ? { executionAnchor: clone(receiptAnchor) } : {}),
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

function validateNegativeRecord(nr, { hasExecutionReceipt, requiresCrossLayerUnverified = false }) {
  const errs = [];
  const raw = Array.isArray(nr) ? nr : (isObject(nr) ? nr.unchecked : null);
  const info = { crossLayerUnverifiedItem: false };
  if (!Array.isArray(raw) || raw.length === 0) {
    errs.push('negativeRecord is missing or has no unchecked items');
    return { errors: errs, ...info };
  }
  let canonicalNoExecutionItem = false;
  for (const entry of raw) {
    let item = '';
    let reason = '';
    if (typeof entry === 'string') {
      item = entry.trim();
      if (!item) errs.push('negativeRecord contains an empty unchecked entry');
    } else if (isObject(entry) && typeof entry.item === 'string' && entry.item.trim()) {
      item = entry.item.trim();
      reason = entry.reason == null ? '' : String(entry.reason);
    } else {
      errs.push('negativeRecord contains a malformed unchecked entry');
      continue;
    }
    if (item === 'execution_receipt' && !hasExecutionReceipt) {
      // 禁止「未核查执行收据」条目里写「已核查/verified」这类自相矛盾的谎称
      if (claimsPositiveExecutionVerification(reason)) {
        errs.push('negativeRecord execution_receipt reason must not claim execution was checked');
      } else {
        canonicalNoExecutionItem = true;
      }
    }
    if (CROSS_LAYER_ITEM_RE.test(item) || /(?:verified|checked|validated)$/i.test(item)) {
      if (claimsPositiveExecutionVerification(reason)) {
        errs.push(`negativeRecord unchecked item "${item}" must not claim execution was checked/verified`);
      } else if (CROSS_LAYER_ITEM_RE.test(item)) {
        if (item !== 'execution_receipt' || hasExecutionReceipt) info.crossLayerUnverifiedItem = true;
      }
    }
  }
  if (!hasExecutionReceipt && !canonicalNoExecutionItem) {
    errs.push('negativeRecord must include the canonical unchecked item "execution_receipt" when no execution receipt was checked');
  }
  if (hasExecutionReceipt && requiresCrossLayerUnverified && !info.crossLayerUnverifiedItem) {
    errs.push('negativeRecord must list an unverified cross-layer execution fact when the execution side did not verify the declared anchor');
  }
  return { errors: errs, ...info };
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
// executionVerification 是可选的外部执行层核验结果：未提供 → 明确标 unverified（绝不声称验证过执行）；
// 提供 denied/invalid/revoked 等 → 暴露执行层否认并使复算不通过。
export function verifyVerdictChain({
  inputCommit,
  verdictReceipt,
  deal = null,
  executionVerification = null,
  executionSideVerification = null,
} = {}) {
  const errors = [];
  const checked = {
    inputCommit: false,
    dealBinding: false,
    executionAnchor: false,
    executionReceiptCommit: false,
    revocationTiming: false,
    signer: false,
    negativeRecord: false,
    verdictIntegrity: false,
    receiptIntegrity: false,
  };
  const result = {
    ok: false,
    errors,
    checked,
    semantics: VERDICT_AUDIT_SEMANTICS,
    executionAnchor: {
      declared: false, source: 'none', layer: null, anchorType: null, reference: null,
      receiptCommit: null, status: 'none', executionVerified: false, executionDenied: false,
      verificationProvided: false, reason: '',
    },
    crossLayer: {
      status: 'not_applicable', executionVerified: false, executionDenied: false,
      negativeRecordListsUnverifiedCrossLayerFact: false,
    },
    revocationTiming: {
      ruleId: REVOCATION_POSITION_RULE_ID, snapshotPresent: false, ok: true, conflicts: [], entries: [],
    },
  };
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

    // 规格3：执行锚点显式声明。新收据必须在 commit 时声明 layer/anchorType/reference；
    // 旧版收据（无显式字段）按 executionReceiptCommit 推断并明确标记 declared=false，保持 v0.2.10 兼容。
    const receiptAnchor = receipt.executionAnchor ?? null;
    const committedAnchor = (isObject(snapshot) ? snapshot.executionAnchor : null)
      ?? commitObj?.executionAnchor ?? null;
    let anchorObj = null;
    let anchorDeclared = false;
    let anchorSource = 'implicit-none';
    if (receiptAnchor !== null && receiptAnchor !== undefined) {
      anchorObj = receiptAnchor;
      anchorDeclared = true;
      anchorSource = 'receipt';
      if (committedAnchor !== null && committedAnchor !== undefined
        && canon(receiptAnchor) !== canon(committedAnchor)) {
        errors.push('verdictReceipt.executionAnchor does not match the committed executionAnchor');
      } else if (isObject(snapshot) && (committedAnchor === null || committedAnchor === undefined)) {
        errors.push('verdictReceipt.executionAnchor was not committed in inputCommit before the verdict');
      }
    } else if (committedAnchor !== null && committedAnchor !== undefined) {
      anchorObj = committedAnchor;
      anchorDeclared = true;
      anchorSource = 'committed-input';
      errors.push('verdictReceipt.executionAnchor is missing while committed input declares one');
    } else if (commitERC !== null) {
      anchorObj = inferExecutionAnchor(commitObj?.executionReceipt ?? null, commitERC);
      anchorSource = 'inferred-from-legacy-executionReceipt';
    } else {
      anchorObj = inferExecutionAnchor(null, null);
      anchorSource = 'implicit-none';
    }
    const anchorShape = checkExecutionAnchorShape(anchorObj, {
      executionReceiptCommit: snapERC,
      executionReceipt: commitObj?.executionReceipt ?? null,
    });
    if (!anchorShape.ok) {
      errors.push(...anchorShape.errors);
      result.executionAnchor = {
        ...result.executionAnchor,
        declared: anchorDeclared, source: anchorSource,
        layer: anchorObj?.layer ?? null, anchorType: anchorObj?.anchorType ?? null,
        reference: anchorObj?.reference ?? null, receiptCommit: anchorObj?.receiptCommit ?? null,
        status: 'invalid',
      };
    } else {
      checked.executionAnchor = true;
    }

    // 外部执行层核验结果：只读取调用方提供的离线结果，绝不伪称已验证。
    const execVer = normalizeExecutionVerification(
      executionVerification !== null && executionVerification !== undefined
        ? executionVerification
        : executionSideVerification,
    );
    let execStatus;
    let execReason = execVer.reason || '';
    if (!anchorShape.ok) {
      execStatus = 'invalid';
    } else if (!anchorObj || anchorObj.anchorType === 'none') {
      execStatus = 'none';
      if (!execReason) execReason = 'verdict receipt declares no execution anchor';
    } else if (!execVer.provided) {
      execStatus = 'unverified';
      if (!execReason) {
        execReason = 'no execution-side verification supplied; execution anchor content was not verified';
      }
    } else if (execVer.reference && execVer.reference !== anchorObj.reference) {
      execStatus = 'denied';
      execReason = `execution-side verification references ${execVer.reference}, not the declared anchor ${anchorObj.reference}`;
    } else if (execVer.verified) {
      execStatus = 'verified';
    } else if (execVer.denied) {
      execStatus = 'denied';
    } else {
      execStatus = 'unverified';
    }
    if (execStatus === 'denied') {
      errors.push(
        `execution side denied the declared execution anchor (${anchorObj?.layer}:${anchorObj?.anchorType} `
        + `${anchorObj?.reference}): ${execReason || 'denied'}`,
      );
    }
    result.executionAnchor = {
      declared: anchorDeclared,
      source: anchorSource,
      layer: anchorObj?.layer ?? null,
      anchorType: anchorObj?.anchorType ?? null,
      reference: anchorObj?.reference ?? null,
      receiptCommit: anchorObj?.receiptCommit ?? null,
      status: execStatus,
      executionVerified: execStatus === 'verified',
      executionDenied: execStatus === 'denied',
      verificationProvided: execVer.provided,
      reason: execReason,
    };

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

    // 负面记录：存在、格式正确、无执行收据时必须写明未核查执行；
    // 有执行锚点但未获执行侧验证时，必须诚实列出未验证的跨层事实。
    const requiresCrossLayerUnverified = commitERC !== null && execStatus !== 'verified';
    const nrRes = validateNegativeRecord(receipt.negativeRecord, {
      hasExecutionReceipt: commitERC !== null,
      requiresCrossLayerUnverified,
    });
    if (nrRes.errors.length) errors.push(...nrRes.errors);
    else checked.negativeRecord = true;
    result.crossLayer = {
      status: execStatus === 'verified'
        ? 'verified'
        : (execStatus === 'denied' || execStatus === 'invalid'
          ? 'denied'
          : (execStatus === 'none' ? 'not_applicable' : 'unverified')),
      executionVerified: execStatus === 'verified',
      executionDenied: execStatus === 'denied' || execStatus === 'invalid',
      negativeRecordListsUnverifiedCrossLayerFact: !!nrRes.crossLayerUnverifiedItem,
    };
    if (requiresCrossLayerUnverified && !nrRes.crossLayerUnverifiedItem) {
      errors.push('negativeRecord must honestly list an unverified cross-layer execution fact');
    }

    // 规格4：撤销生效时间以 deal 链上的日志顺序为准；提交的撤销快照必须与链一致，
    // 回填/伪造的生效时间（claimed at 与链位置冲突）被拒绝，绝不静默翻盘。
    const snapRevocations = isObject(snapshot) ? (snapshot.revocations ?? null) : null;
    const commitRevocations = commitObj?.revocations ?? null;
    if (commitObj && commitRevocations !== null && commitRevocations !== undefined
      && (snapRevocations === null || canon(commitRevocations) !== canon(snapRevocations))) {
      errors.push('committed revocations snapshot does not match the committed input snapshot');
    }
    let revOk = true;
    let revConflicts = [];
    let revEntries = [];
    let revDistinct = null;
    if (snapRevocations !== null && snapRevocations !== undefined) {
      revDistinct = snapRevocations;
    }
    if (revDistinct !== null) {
      const vr = validateRevocationSnapshot(revDistinct);
      revOk = revOk && vr.ok;
      if (!vr.ok) errors.push(...vr.errors);
      revConflicts = [...vr.conflicts];
      revEntries = vr.entries;
      if (deal != null) {
        const cross = validateRevocationSnapshotAgainstDeal(revDistinct, deal);
        revOk = revOk && cross.ok;
        if (!cross.ok) {
          for (const e of cross.errors) if (!errors.includes(e)) errors.push(e);
        }
        revConflicts = [...revConflicts, ...cross.conflicts];
      }
      result.revocationTiming = {
        ruleId: REVOCATION_POSITION_RULE_ID,
        snapshotPresent: true,
        legacyUncommitted: false,
        ok: revOk,
        conflicts: revConflicts,
        entries: revEntries,
      };
    } else if (deal != null && Array.isArray(deal.authorityRevocations) && deal.authorityRevocations.length) {
      // 旧版链没有提交快照：仍按同一规则对当前 deal 链复算并暴露时间冲突。
      const legacySnap = revocationChainSnapshot(deal, deal.authorityRevocations);
      const lv = validateRevocationSnapshot(legacySnap);
      const cross = validateRevocationSnapshotAgainstDeal(legacySnap, deal);
      revOk = lv.ok && cross.ok;
      for (const e of [...lv.errors, ...cross.errors]) if (!errors.includes(e)) errors.push(e);
      revConflicts = [...lv.conflicts, ...cross.conflicts];
      revEntries = lv.entries;
      result.revocationTiming = {
        ruleId: REVOCATION_POSITION_RULE_ID,
        snapshotPresent: false,
        legacyUncommitted: true,
        ok: revOk,
        conflicts: revConflicts,
        entries: revEntries,
      };
    } else {
      result.revocationTiming = {
        ruleId: REVOCATION_POSITION_RULE_ID,
        snapshotPresent: false,
        legacyUncommitted: false,
        ok: true,
        conflicts: [],
        entries: [],
      };
    }
    checked.revocationTiming = revOk;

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
