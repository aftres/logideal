// LogiDeal v0.2 — 可选 AER-1 执行证据插件（不嵌深、不绑付费托管）
//
// AER-1（draft-zambo-aer1-26，IETF Informational 草案，非 RFC）是 Brennan Zambo 的开放
// agent 执行收据格式；其开源参考实现/一致性套件为 MIT，本地离线校验免费。
// 本插件只做两件事：
//   1) normalizeAer1Receipt(raw)：把 AER-1 风格收据的规范字段映射为 LogiDeal 执行证据摘要，
//      缺字段/非法一律 fail-closed，不重造 AER-1 标准；
//   2) verifyAer1Locally(raw, opts)：优先调用用户自装的本地开源校验器（可通过
//      LOGIDEAL_AER1_VERIFIER 指向本地脚本）；没有本地校验器时只返回 unverified + 原因，
//      绝不伪造「已验证」，绝不访问 zambo.dev 或任何付费托管服务。
//
// 对接方式：仅作为可选 executionReceipt 来源喂给 commitVerdictInput；
// 不改 verdict 形状、不改状态机、不要求安装、不装插件时裸奔运行不受影响。
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { extname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { canonicalize } from '../canonical.js';

export const AER1_EVIDENCE_SCHEMA = 'logideal-aer1-execution-evidence@1';
export const AER1_SPEC = 'draft-zambo-aer1-26';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SCHEMA_RE = /^(?:aer1[/-])?\d+\.\d+(?:\.\d+)?$/i;
const COMMIT_RE = /^(?:sha256:|fingerprint:)?([0-9a-f]{64})$/i;
const sha256Hex = (s) => createHash('sha256').update(String(s)).digest('hex');
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const pickFirst = (obj, keys) => {
  for (const k of keys) if (obj[k] !== undefined && obj[k] !== null && obj[k] !== '') return obj[k];
  return undefined;
};
const nonEmptyString = (v, field) => {
  if (typeof v !== 'string' || !v.trim()) throw new Error(`AER-1 receipt missing or invalid ${field}`);
  return v.trim();
};

function decodeStrictBase64(s, field) {
  const v = nonEmptyString(s, field);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(v) || v.length % 4 !== 0) {
    throw new Error(`AER-1 receipt ${field} is not valid strict base64`);
  }
  const buf = Buffer.from(v, 'base64');
  if (buf.toString('base64') !== v) throw new Error(`AER-1 receipt ${field} is not canonical base64`);
  return buf;
}

// 合法 AER-1 风格收据 → LogiDeal 执行证据摘要；字段缺失/非法 → 抛错 fail-closed。
// 注意：规范化 ≠ 验证；本函数不宣称收据已通过 AER-1 一致性校验。
export function normalizeAer1Receipt(raw) {
  const src = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (!isObject(src)) throw new Error('AER-1 receipt must be a JSON object');

  const receiptId = nonEmptyString(pickFirst(src, ['id', 'receipt_id', 'uuid']), 'id (UUID)');
  if (!UUID_RE.test(receiptId)) throw new Error('AER-1 receipt id must be a UUID');

  const aer1Schema = nonEmptyString(pickFirst(src, ['schema', 'schema_version', 'aer1_version', 'version']), 'schema version');
  if (!SCHEMA_RE.test(aer1Schema) && !/^draft-zambo-aer1-\d+$/i.test(aer1Schema)) {
    throw new Error('AER-1 receipt schema version is not recognized');
  }

  const createdAt = nonEmptyString(pickFirst(src, ['created_at', 'timestamp', 'issued_at']), 'created_at');
  if (Number.isNaN(Date.parse(createdAt))) throw new Error('AER-1 receipt created_at is not a valid timestamp');

  const tool = nonEmptyString(pickFirst(src, ['tool', 'tool_name']), 'tool');
  const sourceDetails = nonEmptyString(pickFirst(src, ['source_details', 'sourceDetails', 'provenance']), 'source_details');
  const commitRaw = nonEmptyString(pickFirst(src, ['output_commitment', 'check_value', 'output_sha256', 'commitment']), 'output_commitment');
  const m = COMMIT_RE.exec(commitRaw);
  if (!m) throw new Error('AER-1 receipt output_commitment must be a sha256:64-hex value');
  const outputCommitment = `sha256:${m[1].toLowerCase()}`;

  const bytesField = pickFirst(src, ['canonical_bytes', 'canonicalBytes', 'output_b64']);
  let canonicalBytesSha256 = null;
  if (bytesField !== undefined) {
    const bytes = decodeStrictBase64(bytesField, 'canonical_bytes');
    canonicalBytesSha256 = `sha256:${sha256Hex(bytes)}`;
    if (canonicalBytesSha256 !== outputCommitment) {
      throw new Error('AER-1 receipt canonical_bytes sha256 does not match output_commitment');
    }
  }

  const evidenceRefs = src.evidence_refs ?? src.evidenceRefs ?? [];
  if (!Array.isArray(evidenceRefs)) throw new Error('AER-1 receipt evidence_refs must be an array');
  for (const ref of evidenceRefs) {
    if (typeof ref !== 'string' && !isObject(ref)) throw new Error('AER-1 receipt evidence_refs contains an invalid entry');
  }
  const optionalStr = (v) => (v === undefined || v === null ? null : nonEmptyString(v, 'optional field'));
  return {
    schema: AER1_EVIDENCE_SCHEMA,
    source: 'aer1',
    spec: AER1_SPEC,
    receiptId,
    aer1Schema,
    createdAt,
    tool,
    toolVersion: optionalStr(pickFirst(src, ['tool_version', 'toolVersion'])),
    callerScope: optionalStr(pickFirst(src, ['caller_scope', 'callerScope'])),
    sourceDetails,
    status: optionalStr(src.status),
    outputCommitment,
    canonicalBytesSha256,
    resultPreview: optionalStr(pickFirst(src, ['result_preview', 'resultPreview'])),
    evidenceRefs,
    url: optionalStr(src.url),
    rawSha256: `sha256:${sha256Hex(canonicalize(src))}`,
  };
}

// 尝试本地开源校验器；无校验器时只返回 unverified，不伪造已验证。
// 约定：本地脚本从 stdin 读取收据 JSON，stdout 输出 JSON { ok: true } 且退出码 0 才算 verified。
export function verifyAer1Locally(raw, opts = {}) {
  const env = opts.env ?? process.env;
  const verifier = opts.verifierPath ?? env.LOGIDEAL_AER1_VERIFIER ?? null;
  let evidence;
  try {
    evidence = normalizeAer1Receipt(raw);
  } catch (e) {
    return {
      status: 'invalid', ok: false, checked: false,
      reason: `AER-1 receipt failed closed: ${e.message}`,
      evidence: null, verifier: verifier || null,
    };
  }
  const unverified = (reason) => ({
    status: 'unverified', ok: false, checked: false, reason, evidence, verifier: verifier || null,
  });
  if (!verifier || !String(verifier).trim()) {
    return unverified('未配置本地 AER-1 开源校验器；设置 LOGIDEAL_AER1_VERIFIER 指向用户自装的本地校验脚本后再验证（不访问任何托管服务）');
  }
  const verifierPath = String(verifier).trim();
  if (!existsSync(verifierPath)) {
    return unverified(`本地 AER-1 校验器不存在: ${verifierPath}`);
  }
  const ext = extname(verifierPath).toLowerCase();
  const isNodeScript = ['.js', '.mjs', '.cjs'].includes(ext);
  const cmd = isNodeScript ? process.execPath : verifierPath;
  const args = isNodeScript ? [verifierPath] : [];
  const payload = typeof raw === 'string' ? raw : JSON.stringify(raw);
  let run;
  try {
    run = spawnSync(cmd, args, {
      input: payload,
      encoding: 'utf8',
      timeout: opts.timeoutMs ?? 5000,
      shell: false,
      maxBuffer: 1 << 20,
    });
  } catch (e) {
    return unverified(`本地 AER-1 校验器启动失败: ${e.message || e}`);
  }
  if (run.error) return unverified(`本地 AER-1 校验器执行失败: ${run.error.message || run.error}`);
  if (run.status !== 0) {
    return unverified(`本地 AER-1 校验器返回非零状态 ${run.status}: ${String(run.stderr || '').trim().slice(0, 300) || '未通过校验'}`);
  }
  let verdict;
  try { verdict = JSON.parse(run.stdout || ''); } catch {
    return unverified('本地 AER-1 校验器输出不是 JSON；不能视为已验证');
  }
  const reportedOk = isObject(verdict) && (
    verdict.ok === true || verdict.verified === true || verdict.status === 'verified'
  );
  if (!reportedOk) {
    return unverified(`本地 AER-1 校验器未报告通过: ${String(verdict?.reason || verdict?.status || 'unknown').slice(0, 300)}`);
  }
  return {
    status: 'verified', ok: true, checked: true,
    reason: '本地开源 AER-1 校验器报告通过（仅表示收据记录本身通过校验，不证明裁决正确或线下履约）',
    evidence, verifier: verifierPath,
  };
}

// 供调用方并入 buildVerdictReceipt 的 negativeRecord，避免把 unverified 当成已验证。
export function aer1NegativeItems(verification) {
  if (verification?.status === 'verified') return [];
  return [{
    item: 'aer1_local_verification',
    reason: `AER-1 执行收据未经本地开源校验器验证：${verification?.reason || '未调用本地校验器'}`,
  }];
}
