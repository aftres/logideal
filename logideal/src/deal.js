// LogiDeal v0.1 — quest state machine + JSON store（D-20 语义 + D-23 双持副本/双签/测试标记）
// 委托方（村民 client 钱包）挂任务 + 存钱（加密资产入托管）→ 受托方（勇者 hero 钱包）接单执行并提交交易证据
// → 钱包 AI 判：成功 settled（建记录 + 钱解密给勇者）/ 失败或超时 failed（阅后即焚 + 钱解密退回委托方）
// D-23 账户层：client/hero = 钱包 walletId（认钱包不认人）；
//   挂任务存挂单方钱包 store（client 签发布）→ 接单时 deal 镜像进受托方钱包 store（hero 签接单）
//   → 此后证据/裁决状态更新同步写双方副本（先发起方、再对方；对方写失败标 sync-pending，不静默丢）
//   → 结算 record：clientSig + heroSig + settleConfirmedSig（结算双方确认），双签齐全 = real=true「已核实」
// 宪法四原则落地：结果确定(verdict 唯一)、流程确定(状态机)、责任确定(角色字段)、兜底确定(timeout 退还)
import { escrow } from './escrow.js';
import { createCapsule, capsuleCommit, fileKeyAad, keyCommit, x25519PublicFromB64 } from './filekey.js';
import { getAdjudicator, propositionGate, adjudicatorIdentityOf, AML_SYSTEM_PROMPT_VERSION, AML_SYSTEM_PROMPT_SHA256 } from './adjudicator.js';
import { commitVerdictInput, buildVerdictReceipt, DEFAULT_NEGATIVE_ITEMS } from './verdict-audit.js';
import {
  authorityAnchor, evaluateRevocationTiming, REVOCATION_POSITION_RULE_ID,
} from './revocation-rule.js';
import { ConnectorRegistry } from './connector.js';
import { getRail, railLock, railRelease, railRefund, railAfterAcceptSync, railFund, railVerifyExecution } from './rail.js';
import { checkAuthority, isAuthorityBlocked, describeAuthorityResult } from './authority.js';
import { normalizeValue, releaseAmount } from './value.js';
import { canonicalize } from './canonical.js';
import { VERSION, PROTO_VERSION, compareVersions } from './version.js';
import { identifyBuffer, normalizeClaim, inspectPreview } from './identify.js';
import { sign as walletSign, verifyWithKey } from './wallet.js';
import { listExecutorPlugins, getExecutorPlugin, activeExecutorPluginName } from './executors.js';
import { listDeliverablePlugins, getDeliverablePlugin, activeDeliverablePluginName, prepareDeliverable } from './deliverables.js';
import { localCrackingRisk, futureTopologyBoundaries } from './risk.js';
import { judgeFromEnv } from './tofu3-judge.js';
import { createHash, createPublicKey, randomBytes } from 'node:crypto';
import {
  readFileSync, writeFileSync, renameSync, mkdirSync, existsSync,
  openSync, writeSync, fsyncSync, closeSync, unlinkSync,
} from 'node:fs';
import { join, basename } from 'node:path';

export const STATES = ['posted', 'accepted', 'adjudicating', 'settled', 'failed'];

// ===== 期限（D-56）：每条期限都进签名快照，单方改不了 =====
// 设计取舍（2026-12-07 用户拍板）：
//   - 自动放行 = 委托方自己的软件到期签放行；委托方关机就顺延，受托方不能强制。
//   - 不允许延期；过期只能取消重挂。
//   - 受托方超交付截止 → 委托方手动取消，另给 24 小时缓冲（防交付卡在途误退）。
//   - 所有时间存 UTC ISO；界面显示本地时间。
export const DEADLINE_LIMITS = {
  acceptByMaxSec: 30 * 86400,      // 接单截止最远 30 天
  deliverByMaxSec: 30 * 86400,     // 交付截止最远 30 天
  reviewSecMin: 0,                 // 0 = 交付后立刻放行；自定义确认期最长 7 天
  reviewSecMax: 7 * 86400,         // 确认期最长 7 天
  objectionSecMin: 1,
  objectionSecMax: 3 * 86400,      // 异议回应最长 3 天
  deliveryGraceSec: 24 * 3600,     // 交付截止后的手动取消缓冲
};

function isoDate(v, name) {
  const t = Date.parse(String(v ?? ''));
  if (!Number.isFinite(t)) throw new Error(`${name} must be an ISO date/time`);
  return new Date(t).toISOString();
}

// 接受三种输入：null（老流程，不启用期限）、{acceptBy, deliverBy, reviewSec, ...}。
// acceptBy/deliverBy 是绝对时间；reviewSec/objectionSec 是“从交付/异议时刻起算”的秒数。
export function normalizeDeadlines(input, now = new Date(), { allowPast = false } = {}) {
  if (input == null) return null;
  if (typeof input !== 'object' || Array.isArray(input)) throw new Error('deadlines must be an object');
  const acceptBy = isoDate(input.acceptBy, 'deadlines.acceptBy');
  const deliverBy = isoDate(input.deliverBy, 'deadlines.deliverBy');
  const reviewSec = Number(input.reviewSec ?? 0); // v0.2.8：默认立即放行（0 秒确认期）
  const objectionSec = Number(input.objectionSec ?? 24 * 3600);
  const deliveryGraceSec = Number(input.deliveryGraceSec ?? DEADLINE_LIMITS.deliveryGraceSec);
  const autoConfirm = input.autoConfirm == null ? true : !!input.autoConfirm;
  const nowMs = now.getTime();
  const acceptMs = Date.parse(acceptBy);
  const deliverMs = Date.parse(deliverBy);
  const maxMs = nowMs + DEADLINE_LIMITS.acceptByMaxSec * 1000;
  if (!allowPast && acceptMs < nowMs) throw new Error('deadlines.acceptBy must be in the future');
  if (deliverMs <= acceptMs) throw new Error('deadlines.deliverBy must be after deadlines.acceptBy');
  if (acceptMs > maxMs) throw new Error('deadlines.acceptBy is too far in the future (max 30 days)');
  if (deliverMs > maxMs) throw new Error('deadlines.deliverBy is too far in the future (max 30 days)');
  if (!Number.isFinite(reviewSec) || reviewSec < DEADLINE_LIMITS.reviewSecMin || reviewSec > DEADLINE_LIMITS.reviewSecMax) {
    throw new Error(`deadlines.reviewSec must be between ${DEADLINE_LIMITS.reviewSecMin} and ${DEADLINE_LIMITS.reviewSecMax} seconds (7 days)`);
  }
  if (!Number.isFinite(objectionSec) || objectionSec < DEADLINE_LIMITS.objectionSecMin || objectionSec > DEADLINE_LIMITS.objectionSecMax) {
    throw new Error(`deadlines.objectionSec must be between ${DEADLINE_LIMITS.objectionSecMin} and ${DEADLINE_LIMITS.objectionSecMax} seconds (3 days)`);
  }
  if (!Number.isFinite(deliveryGraceSec) || deliveryGraceSec < 0 || deliveryGraceSec > DEADLINE_LIMITS.deliveryGraceSec) {
    throw new Error(`deadlines.deliveryGraceSec must be between 0 and ${DEADLINE_LIMITS.deliveryGraceSec} seconds (24 hours)`);
  }
  return {
    acceptBy,
    deliverBy,
    reviewSec: Math.floor(reviewSec),
    objectionSec: Math.floor(objectionSec),
    deliveryGraceSec: Math.floor(deliveryGraceSec),
    autoConfirm,
  };
}

// 到期检查：返回 { ok, deadline, kind }；不抛错，方便 UI/定时器统一判断。
export function deadlineStatus(d, now = Date.now()) {
  if (!d?.deadlines) return { ok: false, kind: null, deadline: null };
  if (d.state === 'posted') {
    const deadline = d.deadlines.acceptBy;
    return { ok: now >= Date.parse(deadline), kind: 'accept', deadline };
  }
  if (d.state === 'accepted' && !d.delivery) {
    const base = Date.parse(d.deadlines.deliverBy);
    const deadline = new Date(base + (d.deadlines.deliveryGraceSec ?? 0) * 1000).toISOString();
    return { ok: now >= Date.parse(deadline), kind: 'delivery', deadline, base: d.deadlines.deliverBy };
  }
  if (d.state === 'accepted' && d.delivery && d.review && !d.review.objection) {
    return { ok: now >= Date.parse(d.review.deadline), kind: 'review', deadline: d.review.deadline };
  }
  return { ok: false, kind: null, deadline: null };
}

// ===== fs 繁忙/占用类错误净化（QA-P3-1）：短重试 → 仍失败则一句话，绝无本机路径/堆栈 =====
const FS_BUSY = new Set(['EBUSY', 'EACCES', 'EPERM', 'EMFILE', 'ENFILE']);
function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
function friendlyFsError(e) {
  return e && FS_BUSY.has(e.code) ? new Error(`escrow 写入繁忙，请重试 (${e.code})`) : e;
}
function fsRetry(run, times = 5) {
  let last;
  for (let i = 0; i < times; i++) {
    try {
      return run();
    } catch (e) {
      if (!FS_BUSY.has(e.code)) throw e;
      last = e;
      sleepSync(20 * (i + 1));
    }
  }
  throw friendlyFsError(last);
}

export class DealStore {
  constructor(root = join(process.cwd(), 'data')) {
    this.root = root;
    this.file = join(root, 'store.json');
    mkdirSync(root, { recursive: true });
    this.deals = this.readDisk();
    // Automatic old-contract alignment happens for every deal loaded, not only
    // when get(id) is called, and the migration markers are durably persisted.
    let migrated = false;
    for (const d of Object.values(this.deals)) {
      if (this.migrateDeal(d)) migrated = true;
    }
    if (migrated) this.persist();
  }
  // 磁盘读取：损坏/被占用 → 视为空（以内存为准），不让 server 因此拒启
  readDisk() {
    try {
      return existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
    } catch {
      return {};
    }
  }
  // persist（QA-P1-2 + F-04）：先重读磁盘合并——磁盘有而内存没有的 deal 保留（他人进程已结算的单不被
  // 全量覆写删除），同 id 以内存版本为准；再 tmp 文件写满 → fsync → 原子 rename → fsync 目录。
  // 崩溃在 rename 之前：旧 store.json 完整、tmp 被忽略；崩溃在 rename 之后：新文件完整可见。
  persist() {
    const disk = this.readDisk();
    for (const [id, d] of Object.entries(disk)) {
      if (!(id in this.deals)) this.deals[id] = d;
    }
    const payload = JSON.stringify(this.deals, null, 2);
    const tmp = `${this.file}.${process.pid}.${Date.now().toString(36)}.${randomBytes(4).toString('hex')}.tmp`;
    try {
      const buf = Buffer.from(payload);
      fsRetry(() => {
        let fd = null;
        try {
          fd = openSync(tmp, 'w');
          let off = 0;
          while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
          fsyncSync(fd);
        } finally {
          if (fd != null) {
            try { closeSync(fd); } catch { /* ignore */ }
          }
        }
        renameSync(tmp, this.file);
        // fsync the directory so the rename itself is durable where the platform supports it.
        try {
          const dfd = openSync(this.root, 'r');
          try { fsyncSync(dfd); } finally { closeSync(dfd); }
        } catch { /* Windows/unsupported filesystems: best effort */ }
      });
    } finally {
      try { if (existsSync(tmp)) unlinkSync(tmp); } catch { /* ignore */ }
    }
  }
  // D-57 + latest-version alignment：新软件自动接手旧单。只记迁移日志/能力元数据；
  // 签名快照、clientSig/heroSig、record/recordHash 里的原版本号和内容保持不动，
  // 这样旧单的签名仍然有效，新旧两台机器算出的 recordHash 也一致。
  migrateDeal(d) {
    if (!d || typeof d !== 'object') return false;
    let dirty = false;
    // Missing appVersion is also a legacy contract (pre-version field): migrate it
    // too, without inventing an appVersion or touching any signed content.
    // Same-version deals persisted before the plugin-capabilities field existed
    // are legacy too: they lack pluginCapabilities and get aligned below.
    const versionCmp = d.appVersion ? compareVersions(d.appVersion, VERSION) : -1;
    const isCompatible = versionCmp <= 0;
    const isLegacy = !d.appVersion || versionCmp < 0 || !d.pluginCapabilities;
    if (isCompatible && isLegacy && d.migratedTo !== VERSION) {
      d.migratedTo = VERSION;
      d.migratedAt = new Date().toISOString();
      d.log = Array.isArray(d.log) ? d.log : [];
      d.log.push({ at: d.migratedAt, event: 'version-migrated', from: d.appVersion ?? null, to: VERSION });
      dirty = true;
    }
    if (isCompatible && !d.pluginCapabilities) {
      // 旧合约在加载时补上当前可用插件/风险声明元数据（存放在签名快照与 record 之外）。
      // 旧单因此也能选择新的执行器/拆分插件，但不会改写任何已签名内容或 recordHash。
      d.pluginCapabilities = {
        schema: 'logideal-plugin-capabilities@1',
        executorPlugins: listExecutorPlugins().map((p) => p.name),
        deliverablePlugins: listDeliverablePlugins().map((p) => p.name),
        localCrackingRisk: localCrackingRisk().schema,
        futureTopologyBoundaries: futureTopologyBoundaries().map((x) => x.id),
        migratedAt: new Date().toISOString(),
      };
      d.log = Array.isArray(d.log) ? d.log : [];
      d.log.push({
        at: d.pluginCapabilities.migratedAt,
        event: 'plugins-aligned',
        executorPlugins: [...d.pluginCapabilities.executorPlugins],
        deliverablePlugins: [...d.pluginCapabilities.deliverablePlugins],
      });
      dirty = true;
    }
    return dirty;
  }
  get(id) {
    // 内存 miss 时回查磁盘（QA-P1-2）：他人进程新写入的单立即可见
    const d = this.deals[id] ?? this.readDisk()[id];
    if (!d) throw new Error(`deal not found: ${id}`);
    // D-57：迁移标记立即落盘，不是只在内存里的一次性日志；下次启动/另一个进程也能看到
    // “这张单已被新版本接手”。原 appVersion、签名快照和记录形状都不改。
    if (this.migrateDeal(d)) {
      this.deals[id] = d;
      this.persist();
    }
    const out = (this.deals[id] = d);
    // Non-enumerable back-reference so helpers that recompose the record (makeVerdictCard) can
    // persist their mutation without callers having to remember to pass a store. Never serialized.
    try { Object.defineProperty(out, '__store', { value: this, enumerable: false, configurable: true, writable: false }); } catch { /* ignore */ }
    return out;
  }
  list() {
    return Object.values(this.deals);
  }
}

let seq = 0;
export function newId() {
  // QA-P1-3：毫秒+seq 跨进程同毫秒必撞 → 追加 crypto 随机后缀，跨进程也不撞
  return `deal_${Date.now().toString(36)}_${(seq++).toString(36)}_${randomBytes(4).toString('hex')}`;
}

// 参数单一卡口（QA-P2-3）：client/title/faceValue 非空字符串（trim）、timeoutSec 有限 number >0。
// 校验只放在 deal.js 一处，REST/MCP 两个外壳自动共享。
function reqNonEmptyString(v, name) {
  if (typeof v !== 'string' || v.trim() === '') throw new Error(`${name} must be a non-empty string`);
  return v.trim();
}

// D-45 / D-57：版本只决定“谁有资格开始新交易”，不决定“旧合约能不能履行”。
// 单子的本质是双方签过的合约文本；新软件自动接手旧单，旧单按它自己的条款和记录形状走完。
// 反过来不行：旧软件看不懂新单（协议/版本更新），必须拒绝，绝不能用旧规则去执行新规则下的单子。
function assertTradable(d) {
  const proto = d.proto ?? 0;
  if (proto > PROTO_VERSION) {
    throw new Error(
      `这单是用更新的协议（${proto}；本机 ${PROTO_VERSION}）创建的。`
      + ' 请先升级本机软件，否则不能继续交易。',
    );
  }
  const app = d.appVersion ?? null;
  if (app && compareVersions(app, VERSION) > 0) {
    throw new Error(
      `这单是用更新的版本（${app}；本机 ${VERSION}）创建的。`
      + ' 请先升级本机软件，否则不能继续交易。',
    );
  }
  // 同版本或更旧的单子：允许继续。旧单由新软件接手完成，原签名与记录形状不变。
}

// ===== 授权撤销门禁（与 agent authority records 互补）=====
// LogiDeal 只记录「双方签了什么」，不自建 agent 授权体系；authorityRecordRef 仅留外部引用，
// 本模块不校验其真伪。v2.1 根因重构：授权者 by 与委托方 principal 解耦——
//   by = 撤销发起者/授权者，必须是 d.client 或 d.hero；
//   principal = 被撤 agent 所代表的那一方（'client' / 'hero'）；
//   agent = 被撤销 agent 的钱包 ID 或外部 agent ID；agent !== by（禁止自撤/self-DoS）。
// 权限矩阵：
//   d.client × 'hero'   ✅ owner 撤销受托方 agent（Tymofii 原始场景；agent 可为 d.hero）
//   d.client × 'client' ✅ owner 撤销自己侧 agent（禁止 agent === d.client）
//   d.hero   × 'hero'   ✅ 受托方自撤自己侧 agent（禁止 agent === d.hero）
//   d.hero   × 'client' ❌ 403 受托方无权撤销委托方 agent
// 有签名的撤销：写入前校验 signerWalletId === by 且公钥指纹 === by；读回用 pub + verifyWithKey 复算，
// 验不过即剔出有效集（fail-closed）。无签名撤销仍有效，但不伪称已验证。
function revError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

// 权限矩阵（核心修正）：by（授权者）× principal（被撤 agent 所代表方）
export function authorityRevocationAllowed(d, by, principal) {
  if (by === d.client) return principal === 'client' || principal === 'hero';
  if (by === d.hero) return principal === 'hero';
  return false;
}

// 统一策略入口：revokeAgentAuthority 与 peer.js 撤销卡共用，返回 { ok:true } 或 { ok:false, status, message }
export function checkAuthorityRevocationPolicy(d, by, principal, agent) {
  const actor = typeof by === 'string' ? by.trim() : '';
  if (actor !== d.client && actor !== d.hero) {
    return { ok: false, status: 403, message: 'only a deal party (client or hero wallet) can revoke agent authority' };
  }
  if (principal !== 'client' && principal !== 'hero') {
    return { ok: false, status: 400, message: "principal must be 'client' or 'hero'" };
  }
  if (!authorityRevocationAllowed(d, actor, principal)) {
    return { ok: false, status: 403, message: `only the ${principal} wallet can revoke ${principal}-side agent authority` };
  }
  const a = typeof agent === 'string' ? agent.trim() : '';
  if (!a) return { ok: false, status: 400, message: 'agent is required (a wallet address or agent ID, not implicitly the hero)' };
  if (a === actor) {
    return { ok: false, status: 400, message: 'agent cannot be the revoking wallet (self-revocation is forbidden)' };
  }
  return { ok: true };
}

// 诚实标注门禁可达范围：只有 agent === 实际调用 actor 的当事钱包时，履约门禁才会触发；
// 非钱包 agent ID 仅影响 autoConfirm 与 hero 侧结算降级（REST/MCP actor 永远是当事钱包）。
export function authorityRevocationGateScope(d, agent, principal = 'hero') {
  const a = typeof agent === 'string' ? agent.trim() : '';
  const partyRole = a && a === d.client ? 'client' : (a && a === d.hero ? 'hero' : null);
  const gatedActions = partyRole === 'client'
    ? ['submit evidence', 'answer hearing', 'manual adjudication']
    : partyRole === 'hero'
      ? ['deliver', 'submit evidence', 'answer hearing', 'manual adjudication']
      : [];
  const downgraded = (principal ?? 'hero') === 'hero';
  return {
    agent: a,
    principal,
    agentIsPartyWallet: !!partyRole,
    partyRole,
    gatedActions,
    autoConfirmBlocked: true,
    settlementReleaseDowngraded: downgraded,
    timeScope: 'only revocations at or before delivery/verdict affect released work; post-delivery revocations govern subsequent agent actions without overturning delivered work',
    note: partyRole
      ? `agent equals the ${partyRole} party wallet: ${gatedActions.length} performance gates are reachable (${gatedActions.join(', ')}), autoConfirm is blocked${downgraded ? ', and release is downgraded to refund' : ''} before delivery/verdict.`
      : 'agent is not one of the deal party wallets: only autoConfirm is blocked and (for hero-side principal) release is downgraded to refund before delivery/verdict; the 4 performance gates check actor wallets and cannot fire for this agent ID.',
  };
}

// 严格 ISO 8601 时间（拒绝 Date.parse 会静默归整的非法日期如 2026-02-30）
const ISO_TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|[+-]\d{2}:\d{2})$/;
function strictIsoMs(v) {
  if (typeof v !== 'string') return NaN;
  const m = ISO_TIME_RE.exec(v);
  if (!m) return NaN;
  const [, y, mo, da, h, mi, s, frac, tz] = m;
  const ms = frac ? Number(frac.padEnd(3, '0')) : 0;
  const t = Date.parse(v);
  if (!Number.isFinite(t)) return NaN;
  const check = new Date(Date.UTC(+y, +mo - 1, +da, +h, +mi, +s, ms));
  if (check.getUTCFullYear() !== +y || check.getUTCMonth() + 1 !== +mo || check.getUTCDate() !== +da
    || check.getUTCHours() !== +h || check.getUTCMinutes() !== +mi || check.getUTCSeconds() !== +s) return NaN;
  if (tz !== 'Z') {
    const off = /^([+-])(\d{2}):(\d{2})$/.exec(tz);
    if (!off || +off[2] > 23 || +off[3] > 59) return NaN;
  }
  return t;
}

// 允许合理时钟偏差，但拒绝明显回填的旧时间（BUG-4）
export const REVOCATION_CLOCK_SKEW_MS = 60 * 60 * 1000; // 1 小时

// 签名载荷固定 7 键、顺序稳定，缺失的 reason/authorityRecordRef 以 '' 占位；写入与读回共用同一函数。
export function authorityRevocationPayload(id, r) {
  return {
    id: String(id),
    at: r.at,
    by: r.by,
    agent: r.agent,
    principal: r.principal ?? 'hero', // 向后兼容：旧条目缺 principal 视作 'hero'
    reason: r.reason ?? '',
    authorityRecordRef: r.authorityRecordRef ?? '',
  };
}

function pubB64(wallet) {
  return wallet.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
}

function pubWalletId(pub) {
  return createHash('sha256').update(Buffer.from(String(pub), 'base64')).digest('hex').slice(0, 16);
}

// 单条撤销条目验签（fail-closed）：pub 必须是 Ed25519 SPKI DER，指纹绑定 by，只用 verifyWithKey 复算。
export function verifyAuthorityRevocationSignature(d, r) {
  if (!r.pub || !r.sig) return false;
  if (typeof r.pub !== 'string' || typeof r.sig !== 'string') return false;
  try {
    const key = createPublicKey({ key: Buffer.from(r.pub, 'base64'), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519') return false;
    if (pubWalletId(r.pub) !== r.by) return false; // 签名必须绑定 by 钱包身份
    return verifyWithKey(key, authorityRevocationPayload(d.id, { ...r, principal: r.principal ?? 'hero' }), r.sig);
  } catch {
    return false;
  }
}

// 单条撤销条目完整校验（权限矩阵 + 理由/引用长度 + 严格 ISO 时间 + 签名验真）；
// 供 activeAuthorityRevocations 与 peer.js 撤销卡共用，保证读写口径完全一致。
// opts.enforceFreshness（默认 true）只用于写入/导入时拒绝回填旧时间；已落盘的有效撤销会永久生效，
// 读取时不得再按当前时间丢弃（否则撤销会在 1 小时后静默失效）。
export function checkAuthorityRevocationEntry(d, r, nowMs = Date.now(), opts = {}) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return { ok: false, message: 'revocation must be an object' };
  const principal = r.principal ?? 'hero'; // 向后兼容：旧条目缺 principal 视作 'hero'
  const agent = typeof r.agent === 'string' ? r.agent.trim() : '';
  const policy = checkAuthorityRevocationPolicy(d, r.by, principal, agent);
  if (!policy.ok) return policy;
  if (r.reason != null && (typeof r.reason !== 'string' || r.reason.length > 2000)) {
    return { ok: false, status: 400, message: 'reason must be a string of at most 2000 characters' };
  }
  if (r.authorityRecordRef != null && (typeof r.authorityRecordRef !== 'string' || r.authorityRecordRef.length > 500)) {
    return { ok: false, status: 400, message: 'authorityRecordRef must be a string of at most 500 characters' };
  }
  const atMs = strictIsoMs(r.at);
  if (!Number.isFinite(atMs)) return { ok: false, status: 400, message: 'revocation at must be a strict ISO date/time' };
  const acceptedAtMs = d?.acceptedAt ? strictIsoMs(d.acceptedAt) : NaN;
  if (Number.isFinite(acceptedAtMs) && atMs < acceptedAtMs) {
    return { ok: false, status: 400, message: 'revocation at cannot precede acceptedAt' };
  }
  if (opts.enforceFreshness !== false && atMs < nowMs - REVOCATION_CLOCK_SKEW_MS) {
    return { ok: false, status: 400, message: 'revocation at is too far in the past' };
  }
  if ((r.pub || r.sig) && !verifyAuthorityRevocationSignature(d, r)) {
    return { ok: false, status: 400, message: 'revocation signature verification failed' };
  }
  return { ok: true };
}

// 只读纯函数：返回有效撤销条目（逐条校验权限矩阵/理由/验签 + 同 (agent,principal) 去重；
// 不再按 nowMs 做过期判定——写入/导入时已校验新鲜度，已生效撤销必须持续有效；
// 无 pub/sig 的无签名撤销保留但不伪称已验证）
export function activeAuthorityRevocations(d, nowMs = Date.now()) {
  const revs = Array.isArray(d?.authorityRevocations) ? d.authorityRevocations : [];
  const seen = new Set();
  return revs.filter((r) => {
    if (!checkAuthorityRevocationEntry(d, r, nowMs, { enforceFreshness: false }).ok) return false;
    const key = `${String(r.agent).trim()}\0${r.principal ?? 'hero'}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// 规格1/4时间语义：撤回只管撤销之后 agent 还能做什么；已经交付/已裁决的活按原条款评估。
// 锚点取最早的交付/裁决/异议/结算时刻（有 deal.log 时按链上位置，legacy/manual 回退到时间戳）。
// 老证据流程（无 deadlines/delivery）没有锚点，撤销照常生效。
export function authorityEvaluationAnchorMs(d) {
  return authorityAnchor(d).atMs;
}

// 纯函数：撤销是否晚于（或等于）交付/裁决锚点。
// 规格4 REP-1：有日志链位置时以链位置为准，claimed at 只是元数据；回填/前移时间不得静默翻盘。
export function isPostDeliveryRevocation(d, rev) {
  return evaluateRevocationTiming(d, rev).effectiveRelation === 'post';
}

// 外部授权结果的撤销时刻：provider 明确给出 revokedAt 时优先（外部记录为真值），
// 否则回退到同侧/同引用的本地撤销条目 at；无时刻信息则返回 null（保持 fail-closed）。
function externalRevocationAt(d, result, side, agent) {
  if (typeof result?.revokedAt === 'string' && Number.isFinite(strictIsoMs(result.revokedAt))) {
    return result.revokedAt;
  }
  const revs = activeAuthorityRevocations(d);
  const byRef = result?.reference ? revs.find((r) => r.authorityRecordRef === result.reference) : null;
  const rev = byRef ?? revs.find((r) => (r.principal ?? 'hero') === side && agent && r.agent === agent);
  return rev?.at ?? null;
}

// 外部阻断是否属于「已交付/已裁决之后」的事后撤权，与本地 isPostDeliveryRevocation 同规则。
function isPostDeliveryExternalBlock(d, result, side, agent) {
  if (!isAuthorityBlocked(result)) return false;
  if (typeof result?.revokedAt === 'string' && Number.isFinite(strictIsoMs(result.revokedAt))) {
    const anchor = authorityEvaluationAnchorMs(d);
    if (!Number.isFinite(anchor)) return false;
    return strictIsoMs(result.revokedAt) >= anchor;
  }
  // 无 provider revokedAt 时回退到本地同引用/同侧撤销条目，并按日志链位置判时间。
  const revs = activeAuthorityRevocations(d);
  const byRef = result?.reference ? revs.find((r) => r.authorityRecordRef === result.reference) : null;
  const rev = byRef ?? revs.find((r) => (r.principal ?? 'hero') === side && agent && r.agent === agent);
  if (!rev) return false;
  return evaluateRevocationTiming(d, rev).effectiveRelation === 'post';
}

// Optional external authority check (Agent Passport / CAAR provider). No active
// provider => not_applicable, preserving v0.2.9 behavior and record shapes.
function checkExternalAuthority(d, side, action, agent = side === 'client' ? d.client : d.hero) {
  const rev = activeAuthorityRevocations(d)
    .find((r) => r.agent === agent && (r.principal ?? 'hero') === side);
  return checkAuthority({
    deal: d,
    side,
    principal: side,
    agent: agent ?? null,
    action,
    now: new Date().toISOString(),
    deliveredAt: d?.delivery?.at ?? null,
    ...(rev?.authorityRecordRef ? { reference: rev.authorityRecordRef } : {}),
  });
}

function assertExternalAuthorityActive(d, actor, principal, action, { ignorePostDelivery = false } = {}) {
  const res = checkExternalAuthority(d, principal, action, actor);
  if (!isAuthorityBlocked(res)) return;
  if (ignorePostDelivery && isPostDeliveryExternalBlock(d, res, principal, actor)) return;
  throw new Error(
    `external authority check blocked action "${action}" for ${actor} (${principal}): ${describeAuthorityResult(res)}.`
    + ' The owner must settle or refund this deal.',
  );
}

// 履约动作门禁只管「撤销之后 agent 还能做什么」，不受交付时间豁免；
// ignorePostDelivery 用于按原条款评估已交付工作的放行路径（autoConfirm / release 裁决）。
function assertAuthorityActive(d, actor, principal, action, { external = true, ignorePostDelivery = false } = {}) {
  const rev = activeAuthorityRevocations(d)
    .find((r) => r.agent === actor && (r.principal ?? 'hero') === principal);
  if (rev) {
    const ref = rev.authorityRecordRef ? `; authority record: ${rev.authorityRecordRef}` : '';
    throw new Error(
      `agent authority for ${rev.agent} (${principal}) was revoked at ${rev.at}; action "${action}" blocked${ref}`
      + '. The owner must settle or refund this deal.'
      + ` [gate scope: ${rev.agent} is the ${principal} party wallet, revoked by ${rev.by}; this wallet's performance actions are gated]`,
    );
  }
  if (external) assertExternalAuthorityActive(d, actor, principal, action, { ignorePostDelivery });
}

// 授权撤销：不重做外部授权标准，只让外部撤销信号在 LogiDeal 的履约侧生效。
// opts = { agent, principal?, reason?, authorityRecordRef?, signer?, signerWalletId?, mirrors? }
export function revokeAgentAuthority(store, id, by, opts = {}) {
  const { signer = null, mirrors = [] } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (!['accepted', 'adjudicating'].includes(d.state)) {
    throw revError(400, `deal ${id} is ${d.state}; authority revocation needs an active deal`);
  }
  const principal = opts.principal ?? (by === d.client ? 'client' : 'hero');
  const policy = checkAuthorityRevocationPolicy(d, by, principal, opts.agent);
  if (!policy.ok) throw revError(policy.status, policy.message);
  const actor = String(by).trim();
  const agent = String(opts.agent).trim();
  const active = activeAuthorityRevocations(d);
  if (active.some((r) => r.agent === agent && (r.principal ?? 'hero') === principal)) {
    throw revError(409, `agent authority for ${agent} (${principal}) was already revoked`);
  }
  let pub;
  let sig;
  if (signer) {
    const signerWalletId = opts.signerWalletId ?? signer.walletId;
    if (signerWalletId !== actor) {
      throw revError(403, 'signerWalletId must equal by');
    }
    pub = pubB64(signer);
    if (pubWalletId(pub) !== actor) {
      throw revError(403, 'signer public key does not match by walletId');
    }
  }
  const at = new Date().toISOString();
  const reason = String(opts.reason ?? '').trim().slice(0, 2000);
  const authorityRecordRef = opts.authorityRecordRef
    ? String(opts.authorityRecordRef).trim().slice(0, 500)
    : '';
  const entry = {
    at,
    by: actor,
    agent,
    principal,
    reason,
    ...(authorityRecordRef ? { authorityRecordRef } : {}),
  };
  if (signer) {
    entry.pub = pub;
    entry.sig = walletSign(signer, authorityRevocationPayload(d.id, entry));
  }
  if (!Array.isArray(d.authorityRevocations)) d.authorityRevocations = [];
  d.authorityRevocations.push(entry);
  d.log.push({
    at,
    event: 'authority revoked',
    by: actor,
    agent,
    principal,
    gateScope: authorityRevocationGateScope(d, agent, principal),
    ...(entry.authorityRecordRef ? { authorityRecordRef: entry.authorityRecordRef } : {}),
  });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// ===== 签名快照（D-23）：签名对象 = 双方都可复算的规范化 deal 子集 =====
// 只取不随流程变化的身份/内容字段（log/证据/verdict/record 均在签名后才产生或变化），
// 保证 clientSig（发布时）/ heroSig（接单时）/ 验签任意时刻都能逐字节重建同一 payload。
export function dealSnapshot(d) {
  return {
    id: d.id,
    title: d.title,
    client: d.client,
    hero: d.hero ?? null,
    designatedHero: d.designatedHero ?? null,
    asset: d.asset,
    faceValue: d.faceValue,
    value: d.value ?? normalizeValue(null), // D-44：结构化面值同样进签名快照，改不了
    terms: d.terms,
    timeoutSec: d.timeoutSec,
    // D-56/D-57：只有带期限的新单才把 deadlines 放进签名快照。旧单没有这个字段，
    // 这样旧单的 clientSig/heroSig（签名时也没有 deadlines）仍然能逐字复算通过。
    ...(d.deadlines ? { deadlines: d.deadlines } : {}),
    connector: d.connector ?? null,
    test: !!d.test,
    proto: d.proto ?? 0,            // D-45：签名时就把协议版本钉住
    appVersion: d.appVersion ?? null,
    state: d.state,
    createdAt: d.createdAt,
  };
}

// ===== 双持副本同步（D-23 真实性核心）：先写发起方（primaryStore），再写对方副本 =====
// 对方写失败 → 发起方保留并标 sync-pending（不静默丢，待人工/后续同步）
export function syncMirrors(primaryStore, deal, mirrors = []) {
  for (const m of mirrors) {
    if (!m || m === primaryStore) continue;
    try {
      const prevAsset = m.deals[deal.id]?.asset;
      const copy = JSON.parse(JSON.stringify(deal)); // 镜像复制（同一 deal id）
      // T16.0：ref / keyRef / peerRef 是各钱包本地私有文件定位；镜像同步不得用另一副本的 null/外机路径抹掉本机已有定位。
      // v0.2.7：peerRef 只在受托方本机有意义，绝不能从受托方副本反向写进委托方副本
      // （委托方发布签名快照含 asset，多了 peerRef 会导致 clientSig 复算失败）。
      if (copy.asset) {
        for (const k of ['ref', 'keyRef', 'peerRef']) {
          if (prevAsset && prevAsset[k] != null) copy.asset[k] = prevAsset[k];
          else if (k === 'peerRef') delete copy.asset[k];
        }
      }
      // 本机重发源路径只对委托方本机有意义，不要同步进对方钱包副本。
      delete copy.reissueSource;
      m.deals[deal.id] = copy;
      m.persist();
    } catch {
      deal.syncPending = true;
      deal.log.push({ at: new Date().toISOString(), event: 'mirror sync failed (sync-pending)', by: 'wallet' });
    }
  }
}

// ===== 交易失败收尾（仅失败自动焚毁；成功永不自动焚毁）=====
// 失败时自动删除本单密文 + 本单 K 包封；证据、哈希与双签记录/收据保留。
// 成功路径（settle release / download）绝不调用这里，也不删除密文或 K。
function dealAssets(d) {
  const out = [];
  if (d?.asset) out.push(d.asset);
  const split = d?.deliverable?.split;
  if (split) {
    if (Array.isArray(split.chunks)) for (const c of split.chunks) if (c?.asset) out.push(c.asset);
    if (Array.isArray(split.copies)) for (const c of split.copies) if (c?.asset) out.push(c.asset);
    if (split.primaryAsset) out.push(split.primaryAsset);
    if (split.asset) out.push(split.asset);
  }
  const seen = new Set();
  return out.filter((a) => {
    if (!a || typeof a !== 'object') return false;
    const key = `${a.ref ?? ''}|${a.keyRef ?? ''}|${a.peerRef ?? ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function burnDealSecrets(store, d) {
  let burnedCiphertexts = 0;
  let burnedKeys = 0;
  for (const asset of dealAssets(d)) {
    try {
      const hadCipher = !!escrow.hasCiphertext(store.root, asset);
      const hadKey = !!asset?.keyRef;
      const r = escrow.burn(store.root, asset);
      if (r?.burned || hadCipher) burnedCiphertexts += 1;
      if (hadKey) burnedKeys += 1;
    } catch { /* 已删/不存在不阻塞失败收尾 */ }
  }
  // threshold-shares stores raw K shares locally (never in public metadata); failure burns them too.
  const localSharesRef = d?.deliverable?.split?.localSharesRef;
  if (localSharesRef) {
    try {
      const p = join(store.root, localSharesRef);
      if (existsSync(p)) {
        unlinkSync(p);
        burnedKeys += 1;
      }
    } catch { /* best-effort burn, never blocks failure settle */ }
  }
  return { burnedCiphertexts, burnedKeys };
}

export function failurePrompt(deal) {
  if (!deal || deal.state !== 'failed') return null;
  const notice = deal.failure && typeof deal.failure === 'object' ? deal.failure : {};
  return {
    schema: 'logideal-failure-prompt@1',
    dealId: deal.id,
    transactionSucceeded: false,
    state: 'failed',
    verdictOutcome: deal.verdict?.outcome ?? notice.verdictOutcome ?? null,
    reason: deal.verdict?.reason ?? notice.reason ?? null,
    ciphertextBurned: notice.ciphertextBurned !== false,
    keyBurned: notice.keyBurned !== false,
    evidencePreserved: true,
    recordPreserved: !!deal.record,
    recordHash: deal.recordHash ?? null,
    reissueRequired: true,
    prompt: '交易失败：本单密文和文件密钥 K 已自动焚毁；证据、哈希和双签记录/收据仍保留。只有委托方钱包可以一键重新提交/重发密文以重试该合约。',
    action: {
      id: 'reissue-ciphertext',
      requiresClientAuthorization: true,
      endpoint: `/deals/${deal.id}/reissue`,
      method: 'POST',
      description: 'Client re-submits the original plaintext to re-encrypt and re-issue the ciphertext, then the failed contract can be retried.',
    },
  };
}

function applyFailureRecordAndNotice(store, d, by, signers = {}) {
  const at = new Date().toISOString();
  d.state = 'failed';
  d.failedAt = d.failedAt || at;
  // 证据/听审与哈希保留；只删除本机密文与 K 文件。
  const burn = burnDealSecrets(store, d);
  d.log.push({
    at,
    event: 'ciphertext burned (failed transaction)',
    by: 'wallet',
    burnedCiphertexts: burn.burnedCiphertexts,
    burnedKeys: burn.burnedKeys,
    evidencePreserved: true,
  });
  d.log.push({ at, event: 'failed', by });
  if (!d.record) finalizeRecord(d, signers);
  d.failure = {
    schema: 'logideal-failure-notice@1',
    transactionSucceeded: false,
    outcome: 'failed',
    at,
    verdictOutcome: d.verdict?.outcome ?? 'refund',
    reason: d.verdict?.reason ?? null,
    ciphertextBurned: true,
    keyBurned: true,
    evidencePreserved: true,
    recordPreserved: !!d.record,
    recordHash: d.recordHash ?? null,
    reissueRequired: true,
    prompt: '交易失败：本单密文和文件密钥 K 已自动焚毁；证据、哈希和双签记录/收据仍保留。只有委托方钱包可以一键重新提交/重发密文以重试该合约。',
  };
}

// 失败收尾：失败自动焚毁密文+K，保留证据/哈希，并产出双签失败记录（wire outcome 仍为 'refund'）。
function burnAndFail(store, d, by, mirrors = [], signers = {}) {
  applyFailureRecordAndNotice(store, d, by, signers);
  // 先让发起方磁盘落定最终失败记录，再同步副本：任一时刻崩溃，重试都能从记录收敛。
  store.persist();
  syncMirrors(store, d, mirrors); // 失败状态/记录同样同步双方副本
  store.persist();
}

// 失败的合约：委托方钱包授权后一键重新提交原始明文 → 重新加密密文 + 新 K → 回到 posted 重试。
// 原失败记录/哈希/证据存入 previousFailures 审计历史；须与原公开 sha256 一致。
export async function reissueFailedQuest(store, id, opts = {}) {
  const { caller = null, signer = null, mirrors = [], filePath = null, contentBuffer = null, filename = null } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (d.state !== 'failed') throw new Error(`deal ${id} is ${d.state}; only a failed transaction can be reissued`);
  if (!caller || caller !== d.client) {
    throw new Error('only the client wallet can authorize reissuing ciphertext for a failed transaction');
  }
  const original = d.asset || {};
  let bytes;
  let sourcePath = filePath;
  if (contentBuffer == null && !sourcePath && d.reissueSource?.filePath) {
    sourcePath = d.reissueSource.filePath;
  }
  if (contentBuffer != null) bytes = Buffer.from(contentBuffer);
  else if (sourcePath) bytes = readFileSync(sourcePath);
  else throw new Error('reissue needs filePath or contentBuffer with the original plaintext');
  const sha = createHash('sha256').update(bytes).digest('hex');
  if (original.sha256 && sha !== original.sha256) {
    throw new Error('reissued plaintext does not match the original signed asset sha256');
  }
  const name = filename || original.name || (filePath ? basename(filePath) : 'file');
  const finfo = identifyBuffer(bytes);
  let asset;
  let deliverable = d.deliverable ?? null;
  if (deliverable?.plugin && deliverable?.mode) {
    const { plugin, split } = await prepareDeliverable({
      root: store.root,
      bytes,
      filename: name,
      plugin: deliverable.plugin,
      recipients: deliverable.recipientSpecs ?? deliverable.recipients,
      threshold: deliverable.k ?? deliverable.threshold,
      options: deliverable.options ?? {},
    });
    const publicSplit = JSON.parse(JSON.stringify(split.asset));
    if (Array.isArray(publicSplit.chunks)) {
      publicSplit.chunks = publicSplit.chunks.map(({ ref, keyRef, ...rest }) => rest);
    }
    asset = {
      ...publicSplit,
      mime: finfo.mime,
      mimeFrom: finfo.mimeFrom,
      image: finfo.image,
      ...(original.claim ? { claim: original.claim } : {}),
      ...(original.preview ? { preview: original.preview } : {}),
    };
    deliverable = { ...deliverable, split, recipients: split.recipients };
  } else {
    asset = escrow.intakeBuffer(store.root, name, bytes);
    asset = {
      ...asset,
      mime: finfo.mime,
      mimeFrom: finfo.mimeFrom,
      image: finfo.image,
      ...(original.claim ? { claim: original.claim } : {}),
      ...(original.preview ? { preview: original.preview } : {}),
    };
  }
  const at = new Date().toISOString();
  // 保留失败历史（记录、哈希、证据、提示），再清理当前回合状态进入重试。
  const previous = Array.isArray(d.previousFailures) ? d.previousFailures : [];
  previous.push({
    at: d.failedAt ?? at,
    verdict: d.verdict ? JSON.parse(JSON.stringify(d.verdict)) : null,
    refund: d.refund ? JSON.parse(JSON.stringify(d.refund)) : null,
    record: d.record ? JSON.parse(JSON.stringify(d.record)) : null,
    recordHash: d.recordHash ?? null,
    failure: d.failure ? JSON.parse(JSON.stringify(d.failure)) : null,
    evidence: JSON.parse(JSON.stringify(d.evidence ?? [])),
    hearing: d.hearing ? JSON.parse(JSON.stringify(d.hearing)) : null,
  });
  d.previousFailures = previous;
  const prevRecordHash = d.recordHash ?? null;
  d.asset = asset;
  if (deliverable) d.deliverable = deliverable;
  d.evidence = [];
  d.hearing = null;
  delete d.verdict;
  delete d.refund;
  delete d.record;
  delete d.recordHash;
  delete d.verdictAudit;
  delete d.release;
  delete d.keyRelease;
  delete d.failure;
  delete d.failedAt;
  delete d.settleMarker;
  delete d.delivery;
  delete d.review;
  delete d.heroSig;
  delete d.heroFileKeyPub;
  delete d.fileKeyPub;
  delete d.executorWinner;
  if (Array.isArray(d.executorCandidates)) {
    d.executorCandidates = d.executorCandidates.map((c) => ({
      hero: c.hero, status: 'invited', acceptedAt: null,
    }));
  }
  if (Array.isArray(d.executorDeliveries)) d.executorDeliveries = [];
  d.hero = null;
  d.acceptedAt = null;
  d.state = 'posted';
  if (filePath) d.reissueSource = { filePath };
  d.reissuedAt = at;
  d.reissueCount = Number(d.reissueCount || 0) + 1;
  d.failurePromptResolved = { at, previousRecordHash: prevRecordHash, reissueCount: d.reissueCount };
  if (signer) d.clientSig = walletSign(signer, dealSnapshot(d));
  else delete d.clientSig;
  d.log = Array.isArray(d.log) ? d.log : [];
  d.log.push({
    at,
    event: 'reissued after failure',
    by: caller,
    previousRecordHash: prevRecordHash,
    reissueCount: d.reissueCount,
    ...(d.clientSig ? { sig: d.clientSig } : {}),
  });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

function ensurePluginCapabilitiesMeta(d) {
  if (d.pluginCapabilities) return;
  d.pluginCapabilities = {
    schema: 'logideal-plugin-capabilities@1',
    executorPlugins: listExecutorPlugins().map((p) => p.name),
    deliverablePlugins: listDeliverablePlugins().map((p) => p.name),
    localCrackingRisk: localCrackingRisk().schema,
    futureTopologyBoundaries: futureTopologyBoundaries().map((x) => x.id),
  };
}

// 旧单/已有单选择执行器插件：只写插件元数据（不进 dealSnapshot / record / recordHash），
// 原有 clientSig/heroSig 与 recordHash 保持逐字不变。
export function applyDealExecutorPlugin(store, id, pluginName, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (opts.caller != null && opts.caller !== d.client) {
    throw new Error('only the client can select an executor plugin for this deal');
  }
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) {
    throw new Error(`deal ${id} is ${d.state}; executor plugin can only be selected before delivery/settlement`);
  }
  if (d.delivery || d.executorWinner) {
    throw new Error('executor plugin cannot be replaced after a delivery has been selected');
  }
  const p = getExecutorPlugin(pluginName);
  const caps = p.capabilities();
  const cands = Array.isArray(d.executorCandidates) ? d.executorCandidates.slice() : [];
  for (const c of Array.isArray(opts.candidates) ? opts.candidates : []) {
    const heroId = String(c && typeof c === 'object' ? (c.hero ?? c.walletId ?? c.id ?? '') : c ?? '').trim();
    if (!heroId) continue;
    if (heroId === d.client) throw new Error('executorCandidates cannot include the client wallet');
    if (!cands.some((x) => x.hero === heroId)) cands.push({ hero: heroId, status: 'invited', acceptedAt: null });
  }
  if (d.hero && !cands.some((x) => x.hero === d.hero)) {
    cands.push({
      hero: d.hero,
      status: 'accepted',
      acceptedAt: d.acceptedAt ?? null,
      ...(d.heroSig ? { heroSig: d.heroSig } : {}),
      ...(d.fileKeyPub ? { fileKeyPub: d.fileKeyPub } : {}),
    });
  }
  d.executorPlugin = p.name;
  d.executorMode = caps.mode;
  d.executorCandidates = cands;
  d.executorDeliveries = Array.isArray(d.executorDeliveries) ? d.executorDeliveries : [];
  // No explicit candidate list on an existing deal keeps acceptance open to
  // other heroes (unless the deal is locked to a designatedHero).
  if (!Array.isArray(opts.candidates) && !d.designatedHero) d.executorOpen = true;
  ensurePluginCapabilitiesMeta(d);
  d.log = Array.isArray(d.log) ? d.log : [];
  d.log.push({ at: new Date().toISOString(), event: 'executor plugin selected', by: opts.caller ?? 'wallet', plugin: p.name });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return d;
}

// 旧单/已有单挂载拆分交付插件：原 asset/签名快照/record 不动，拆分产物只写入 d.deliverable。
export async function applyDealDeliverablePlugin(store, id, pluginName, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (opts.caller != null && opts.caller !== d.client) {
    throw new Error('only the client can select a deliverable plugin for this deal');
  }
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) {
    throw new Error(`deal ${id} is ${d.state}; deliverable plugin can only be selected before settlement`);
  }
  if (d.deliverable) throw new Error('deal already has a deliverable split; reissue the failed transaction to change it');
  const plugin = getDeliverablePlugin(pluginName);
  let bytes;
  if (opts.contentBuffer != null) bytes = Buffer.from(opts.contentBuffer);
  else if (opts.filePath) bytes = readFileSync(opts.filePath);
  else bytes = escrow.decryptToBuffer(store.root, d.asset);
  const recipients = opts.recipients ?? [];
  if (!Array.isArray(recipients) || !recipients.length) {
    throw new Error('split deliverable requires recipients');
  }
  const filename = opts.filename || d.asset?.name || 'file';
  const prep = await prepareDeliverable({
    root: store.root,
    bytes,
    filename,
    plugin: plugin.name,
    recipients,
    threshold: opts.threshold ?? opts.k ?? null,
    k: opts.k ?? opts.threshold ?? null,
    options: opts.options ?? {},
  });
  const split = prep.split;
  d.deliverable = {
    schema: 'logideal-deliverable-split@1',
    plugin: prep.plugin,
    mode: split.mode,
    recipients: split.recipients,
    recipientSpecs: recipients,
    ...(split.k != null ? { k: split.k } : {}),
    ...(split.threshold != null ? { threshold: split.threshold } : {}),
    options: opts.options ?? {},
    split,
  };
  ensurePluginCapabilitiesMeta(d);
  d.log = Array.isArray(d.log) ? d.log : [];
  d.log.push({ at: new Date().toISOString(), event: 'deliverable plugin selected', by: opts.caller ?? 'wallet', plugin: prep.plugin });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return d;
}

// client（委托方/村民钱包）挂任务：存钱即加密 intake，只公开 sha256；可选经第三方 connector 发起（三道闸校验）
// contentBuffer（base64 解码后的字节）与 filePath 二选一（互斥校验在 api.js 层），
// 内存字节走 escrow.intakeBuffer，与路径 intake 复用同一条 escrow 逻辑。
// D-23：client = 挂单钱包的 walletId；signer = 挂单钱包（有则 client 签发布，log 记 clientSig）；test = 测试任务标记
export async function postQuest(store, { client, title, terms = '', faceValue, value = null, timeoutSec = 86400, deadlines = null, filePath, contentBuffer = null, filename = null, connector = null, connectors = null, test = false, signer = null, designatedHero = null, rail = 'file', previewPath = null, previewBuffer = null, claim = null, executorPlugin = null, executorCandidates = null, deliverable = null, tofu = false, tofuOpts = null }) {
  client = reqNonEmptyString(client, 'client');
  title = reqNonEmptyString(title, 'title');
  faceValue = reqNonEmptyString(faceValue, 'faceValue'); // 面值 = 委托方自定义声明字符串（v0.1 不验证）
  value = normalizeValue(value); // D-44：机器算的结构化面值（老调用不传 → file/1，与"托管一份文件"的事实一致）
  // D-30：指定受托方（可选）。挂单时锁定，只有该钱包能承接；空 = 公开挂单。
  const reserved = designatedHero == null ? null : String(designatedHero).trim();
  if (reserved === '') throw new Error('designatedHero must be a wallet id or omitted (empty string is ambiguous)');
  if (reserved && reserved === client) throw new Error('designatedHero must be a different wallet than the client (a wallet cannot hire itself)');
  timeoutSec = timeoutSec == null ? 86400 : Number(timeoutSec);
  if (!Number.isFinite(timeoutSec) || timeoutSec <= 0) throw new Error('timeoutSec must be a finite number > 0 (Infinity/NaN/0 forbidden)');
  // D-56：期限是可选的新流程；不传 = 老流程（只有 timeoutSec 兜底退款，没有自动确认）。
  const createdAt = new Date().toISOString();
  const normalizedDeadlines = normalizeDeadlines(deadlines, new Date(createdAt));
  if (normalizedDeadlines) {
    // timeoutSec 继续保留给老代码/老客户端看；新逻辑只认 deadlines。
    timeoutSec = Math.max(1, Math.floor((Date.parse(normalizedDeadlines.deliverBy) - Date.parse(createdAt)) / 1000));
  }
  (connectors ?? new ConnectorRegistry(store.root)).assertAllowed(connector);
  // D-40：资产轨道。未注册的名字直接拒，绝不落单——否则放行那一刻才发现轨道不存在。
  const railName = String(rail || 'file');
  const railImpl = getRail(railName);
  const railCaps = railImpl.capabilities();
  // D-52：币类轨道不需要上传文件（钱在链上）；其余轨道仍然必须托管一份钱文件。
  const assetless = railCaps.requiresAsset === false;
  // Tofu v3 is opt-in on the plain file rail only. Any combination that would silently ignore the
  // tofu flag (another rail, split deliverables) is rejected explicitly — never downgraded.
  if (tofu) {
    if (railName !== 'file') throw new Error('tofu mode is only available on the file rail');
    if (deliverable != null) throw new Error('tofu mode does not support split deliverables');
  }
  let asset = null;
  const id = newId(); // TOFU experiment: id needed before sealing the verdict-anchor domain
  let deliverableRecord = null;
  if (assetless) {
    if (value.kind !== 'coin') throw new Error(`rail ${railName} needs value.kind="coin" (got ${value.kind})`);
    if (filePath != null || contentBuffer != null) {
      throw new Error(`rail ${railName} does not take a file; deposit the coin into the 2-of-2 address instead`);
    }
    if (previewPath != null || previewBuffer != null || claim != null) {
      throw new Error(`rail ${railName} does not take file previews or claims`);
    }
    if (deliverable != null) throw new Error(`rail ${railName} does not support split deliverables (no file asset)`);
  } else {
  try {
    // D-46：识别在加密之前，且只读一次文件（识别与 escrow 共用同一份字节）。
    const bytes = contentBuffer != null ? Buffer.from(contentBuffer) : readFileSync(filePath);
    if (tofu && (previewPath != null || previewBuffer != null)) {
      throw new Error('tofu mode does not take previews (they leak plaintext bytes)');
    }
    const info = identifyBuffer(bytes);
    const sourceSha = createHash('sha256').update(bytes).digest('hex');
    // 语义声明与预览也在这里校验：任何一条不合法 → 直接拒，绝不留半张单/孤儿密文。
    const declared = normalizeClaim(claim);
    if (previewPath != null && previewBuffer != null) {
      throw new Error('previewPath and previewBuffer are mutually exclusive');
    }
    const previewBytes = previewBuffer != null
      ? Buffer.from(previewBuffer)
      : (previewPath != null ? readFileSync(previewPath) : null);
    const preview = previewBytes ? inspectPreview(previewBytes, sourceSha) : null;
    if (preview && preview.sha256 === sourceSha) {
      throw new Error('preview cannot be the asset itself (the thumbnail must be a derived image, not the original)');
    }
    const name = contentBuffer != null ? (filename || 'file') : basename(filePath);
    const delivCfg = deliverable && typeof deliverable === 'object' ? deliverable : null;
    const delivName = delivCfg
      ? (delivCfg.plugin ?? delivCfg.mode ?? activeDeliverablePluginName())
      : (typeof deliverable === 'string' ? deliverable : null);
    if (delivName) {
      const recips = delivCfg?.recipients ?? [];
      if (!Array.isArray(recips) || !recips.length) {
        throw new Error('split deliverable requires recipients (array of wallet ids/labels or {id, publicKey})');
      }
      const prep = await prepareDeliverable({
        root: store.root,
        bytes,
        filename: name,
        plugin: delivName,
        recipients: recips,
        threshold: delivCfg?.threshold ?? delivCfg?.k ?? null,
        k: delivCfg?.k ?? delivCfg?.threshold ?? null,
        options: delivCfg?.options ?? {},
      });
      const split = prep.split;
      // Public asset metadata must not leak each local chunk's ref/keyRef locators;
      // the local-only copies remain inside deliverable.split.chunks.
      const publicSplitAsset = Array.isArray(split.asset?.chunks)
        ? {
          ...split.asset,
          chunks: split.asset.chunks.map(({ ref, keyRef, ...rest }) => rest),
        }
        : split.asset;
      const publicAsset = { ...publicSplitAsset, mime: info.mime, mimeFrom: info.mimeFrom, image: info.image };
      if (declared) publicAsset.claim = declared;
      if (preview) publicAsset.preview = { ...preview, dataB64: previewBytes.toString('base64') };
      asset = publicAsset;
      deliverableRecord = {
        schema: 'logideal-deliverable-split@1',
        plugin: prep.plugin,
        mode: split.mode,
        recipients: split.recipients,
        recipientSpecs: recips,
        ...(split.k != null ? { k: split.k } : {}),
        ...(split.threshold != null ? { threshold: split.threshold } : {}),
        options: delivCfg?.options ?? {},
        split,
      };
    } else {
      asset = tofu
        ? escrow.intakeTofu(store.root, id, bytes, { filename: name, ...(tofuOpts || {}) })
        : escrow.intakeBuffer(store.root, name, bytes);
      asset = { ...asset, mime: info.mime, mimeFrom: info.mimeFrom, image: info.image };
      if (declared) asset.claim = declared; // ⚠️ 声明，不是核实过的事实
      // 缩略图是公开摘要的一部分：随卡片走，所以内嵌 base64；原件仍然只在本机加密。
      if (preview) asset.preview = { ...preview, dataB64: previewBytes.toString('base64') };
    }
  } catch (e) {
    throw friendlyFsError(e);
  }
  }
  const deal = {
    id,
    title,
    client,            // 委托方钱包 walletId（D-23：认钱包不认人；名字看钱包 profile）
    hero: null,        // 受托方钱包 walletId，accept 时填
    designatedHero: reserved, // D-30：指定受托方（null = 公开挂单）；只有该钱包能承接
    asset,             // 钱文件 {kind:'file', name, sha256, size, ref}——进托管的只有钱，存入即加密；
                       // ref = 本笔任务自己的密文文件名（T9.9：同 sha256 可多次封印，独立开印，burn 不串号）
    faceValue,         // 委托方声明的面值（如 "100 图片币"），人看；v0.1 未验证
    value,             // D-44：结构化面值 {kind, amount, unit, minConf}——判决与轨道只认这个
    terms,             // 判定标准（自然语言或结构化文本）
    timeoutSec,
    deadlines: normalizedDeadlines, // D-56：接单/交付/确认期；null = 老流程
    acceptedAt: null,
    delivery: null,    // { at, by, note, marker?, cardSig? }：受托方点“已交付”后写入
    review: null,      // { startedAt, deadline, objection, autoReleasedAt }：确认期
    connector,         // 第三方对接方 id（NFT-SPEC §5 三道闸管控）
    rail: railName,    // D-40：资产轨道（file / manual / 插件）。放行时只认这一条轨道
    proto: PROTO_VERSION, // D-45：创建这单时的交易协议版本
    appVersion: VERSION,  // 具体构建版本；与本机不一致 → 只读，不许交易
    test: !!test,      // D-23 测试任务：record.real 恒 false，不计信誉
    state: 'posted',
    evidence: [],      // 双方提交的交易证据
    verdict: null,
    createdAt,
    log: [],
  };
  if (deliverableRecord) deal.deliverable = deliverableRecord;
  // 本机重发源：仅用于失败后一键重新加密重发，不进入 dealSnapshot/签名/recordHash。
  if (filePath) deal.reissueSource = { filePath };
  const effectiveExecutorPlugin = (executorPlugin != null && String(executorPlugin).trim() !== '')
    ? String(executorPlugin).trim()
    : activeExecutorPluginName();
  if (effectiveExecutorPlugin) {
    const ep = getExecutorPlugin(effectiveExecutorPlugin);
    const caps = ep.capabilities();
    const rawCandidates = Array.isArray(executorCandidates)
      ? executorCandidates
      : (reserved ? [reserved] : []);
    const candidates = [];
    for (const c of rawCandidates) {
      const heroId = String(c && typeof c === 'object' ? (c.hero ?? c.walletId ?? c.id ?? '') : c ?? '').trim();
      if (!heroId) continue;
      if (heroId === client) throw new Error('executorCandidates cannot include the client wallet (a wallet cannot hire itself)');
      if (!candidates.some((x) => x.hero === heroId)) {
        candidates.push({ hero: heroId, status: 'invited', acceptedAt: null });
      }
    }
    deal.executorPlugin = ep.name;
    deal.executorMode = caps.mode;
    deal.executorCandidates = candidates;
    deal.executorDeliveries = [];
    // With no explicit candidate list (and no designated hero), the
    // multi-executor quest is open: any non-client hero may accept until a
    // delivery/winner is selected.
    deal.executorOpen = candidates.length === 0 && !reserved;
  }
  deal.pluginCapabilities = {
    schema: 'logideal-plugin-capabilities@1',
    executorPlugins: listExecutorPlugins().map((p) => p.name),
    deliverablePlugins: listDeliverablePlugins().map((p) => p.name),
    localCrackingRisk: localCrackingRisk().schema,
    futureTopologyBoundaries: futureTopologyBoundaries().map((x) => x.id),
  };
  if (signer) deal.clientSig = walletSign(signer, dealSnapshot(deal)); // client 签发布（对快照）
  // D-40：挂单即锁。轨道若拒绝，整单不落盘（不留下"挂了但锁不上"的半成品）。
  deal.railLock = await railLock(railName, { deal, store });
  deal.log.push({ at: deal.createdAt, event: 'posted', by: client, ...(deal.clientSig ? { sig: deal.clientSig } : {}) });
  store.deals[id] = deal;
  store.persist();
  return deal;
}

// hero（勇者钱包）接单：责任确定——hero 字段写入即视为接受全部条款（QA-P1-4/P2-1/P2-2 三重校验，T3.5d 强度）
// D-23：接单时 deal 镜像复制进受托方钱包 store（mirrors=[hero 钱包 store]），hero 签接单（heroSig）；
// 同一钱包不能接自己挂的任务（hero walletId === client → 一句话拒绝，D-22 自卖自买在钱包层拦截）
export function acceptQuest(store, id, hero, opts = {}) {
  const { signer = null, mirrors = [], fileKeyPub = null } = opts;
  const d = store.get(id);
  assertTradable(d);
  const multi = !!d.executorPlugin;
  if (!multi && d.state !== 'posted') throw new Error(`deal ${id} not posted`);
  if (multi && d.state !== 'posted' && d.state !== 'accepted') throw new Error(`deal ${id} not posted`);
  if (!multi && d.hero != null) throw new Error(`deal ${id} already accepted by ${d.hero} (hero cannot be replaced)`); // 偷单：第三方不得顶替
  // D-56：接单截止/交付截止都是委托方签过的条款，过期不能再接。
  if (d.deadlines) {
    const now = Date.now();
    if (now > Date.parse(d.deadlines.acceptBy)) throw new Error('接单截止已过：这张委托已不能再接');
    if (now >= Date.parse(d.deadlines.deliverBy)) throw new Error('交付截止已过：这张委托已不能再接');
  }
  if (typeof hero !== 'string' || hero.trim() === '') throw new Error('hero must be a non-empty string');
  const h = hero.trim(); // trim 后非空、且 trim 后 ≠ client（同一 walletId 接自己的单 = 刷单，钱包层拦截）
  if (h === (typeof d.client === 'string' ? d.client.trim() : d.client)) {
    throw new Error('A wallet cannot accept its own quest. Create a second wallet (MCP logideal_wallet action=create, or REST POST /wallets) and accept with its wallet id or name.');
  }
  // D-30：指定受托方 = 锁单。其他人接单在钱包层直接拒绝，不写入任何状态。
  const reserved = typeof d.designatedHero === 'string' ? d.designatedHero.trim() : null;
  if (reserved && h !== reserved) {
    throw new Error('此委托已指定受托方，只有被指定的钱包可以承接（designatedHero）');
  }
  let candidate = null;
  if (multi) {
    const cands = Array.isArray(d.executorCandidates) ? d.executorCandidates : (d.executorCandidates = []);
    candidate = cands.find((c) => c.hero === h) ?? null;
    if (candidate?.status === 'rejected') {
      throw new Error(`hero ${h} was rejected for deal ${id}`);
    }
    // invited / withdrawn candidates may (re)accept; an already accepted or
    // winning candidate cannot accept twice.
    if (candidate && !['invited', 'withdrawn'].includes(candidate.status)) {
      throw new Error(`deal ${id} already accepted by ${h}`);
    }
    if (!candidate) {
      if (cands.length > 0 && !d.executorOpen) {
        throw new Error(`hero ${h} is not an invited executor candidate for deal ${id}`);
      }
      candidate = { hero: h, status: 'accepted', acceptedAt: null };
      cands.push(candidate);
    }
  }
  const prevAcceptedAt = d.acceptedAt ?? null;
  const wasFirst = d.hero == null;
  if (!multi || wasFirst) d.hero = h;
  d.state = 'accepted';
  d.acceptedAt = new Date().toISOString();
  if (candidate) {
    // Acceptance is recorded even when no signer wallet object is supplied;
    // signer is only needed for the optional heroSig.
    candidate.status = 'accepted';
    candidate.acceptedAt = d.acceptedAt;
  }
  // T16.0c：本单一次性 X25519 公钥。私钥只存在受托方本机 filekeys/，绝不进 deal/卡片。
  if (fileKeyPub != null) {
    const pub = String(fileKeyPub).trim();
    if (!pub) throw new Error('fileKeyPub must be a non-empty X25519 public key');
    if (candidate) candidate.fileKeyPub = pub;
    if (d.hero === h) {
      d.fileKeyPub = pub;
      // 同机镜像时委托方副本也要拿到这把公钥（跨机由 importAcceptCard 写入 heroFileKeyPub）。
      // 这是公开半把钥匙，不进 dealSnapshot / 卡片 / 记录哈希。
      d.heroFileKeyPub = pub;
    }
  }
  // D-52：给了接单钩子的轨道（例如币类 2-of-2）在这里生成受托方的每单密钥/地址。
  // 钩子失败 = 接单失败；把 hero/state 退回，绝不留下“接了单但没有地址”的半成品。
  if (!multi || wasFirst) {
    try {
      railAfterAcceptSync(d.rail || 'file', { deal: d, store });
    } catch (e) {
      d.hero = null;
      d.state = 'posted';
      d.acceptedAt = prevAcceptedAt; // 接单失败不得留下脏 acceptedAt
      delete d.fileKeyPub;
      delete d.heroFileKeyPub;
      throw e;
    }
  }
  let sig = null;
  if (signer) {
    if (multi) {
      const snapshot = { ...dealSnapshot(d), hero: h, state: 'accepted' };
      sig = walletSign(signer, snapshot);
      if (candidate) candidate.heroSig = sig;
      if (d.hero === h) d.heroSig = sig;
    } else {
      sig = walletSign(signer, dealSnapshot(d));
      d.heroSig = sig; // hero 签接单（对含 hero 字段的快照）
    }
  }
  d.log.push({ at: new Date().toISOString(), event: 'accepted', by: hero, ...(sig ? { sig } : {}) });
  syncMirrors(store, d, mirrors); // 镜像进受托方钱包（此后双方各持副本）
  store.persist();
  return d;
}

// D-52：币类轨道存入确认。只由委托方调用；轨道自己用只读观察者扫地址、冻结 UTXO、预签放行/退款。
// 核心不碰链：它只把 deal/store 交给轨道，并把轨道写回的 coin 摘要落盘。
export async function fundQuest(store, id, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; funding needs an accepted deal`);
  if (opts.caller != null && opts.caller !== d.client) throw new Error('only the client wallet can fund this deal');
  const railName = d.rail || 'file';
  const out = await railFund(railName, { deal: d, store, caller: opts.caller ?? null });
  d.log.push({ at: new Date().toISOString(), event: 'funded', by: d.client, rail: railName });
  store.persist();
  return { deal: d, funding: out };
}

// D-52：广播之后拿真实 txid 回来做只读核验。只改 d.execution，不改已哈希锁定的 record。
export async function verifyRailExecution(store, id, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  const railName = d.rail || 'file';
  if (opts.caller !== d.client && opts.caller !== d.hero) {
    throw new Error('only a deal party can verify an on-chain execution');
  }
  const out = await railVerifyExecution(railName, { deal: d, txid: opts.txid, phase: opts.phase ?? null, store });
  d.execution = { at: new Date().toISOString(), ...out };
  d.log.push({ at: d.execution.at, event: `execution ${out.phase} confirmed`, by: opts.caller, txid: opts.txid });
  store.persist();
  return d;
}

// T10.3 放弃任务：hero（勇者钱包）accepted → posted，hero 置空，别人可接；
// 签名留痕（log 记 relinquished by hero + sig），双方副本同步（同步失败标 sync-pending）。
// 接单签名（heroSig）随放弃失效，从字段移除——原始接单签名仍留在 log 里。
export function relinquishQuest(store, id, hero, opts = {}) {
  const { signer = null, mirrors = [] } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (d.state !== 'accepted') throw new Error(`deal ${id} not accepted (nothing to relinquish)`);
  if (typeof hero !== 'string' || hero.trim() === '') throw new Error('hero must be a non-empty string');
  const h = hero.trim();
  if (h !== d.hero) throw new Error(`only the current hero can relinquish (current hero: ${d.hero})`);
  // D-52：钱一旦进了 2-of-2 地址，受托方就不能单方面退出——否则这组 UTXO 只认旧公钥，
  // 新受托方接不了，委托方也拿不到退款签名。必须先结算或退款。
  if (d.coin?.fundedAt || (Array.isArray(d.coin?.deposit) && d.coin.deposit.length > 0)) {
    throw new Error('this deal already has coin funds frozen in the 2-of-2 address; settle or refund it first (the hero cannot walk away from locked funds)');
  }
  delete d.heroSig; // 接单签名随放弃失效（原始签名留在 log）
  delete d.fileKeyPub;     // T16.0c：放弃后作废本单一次性文件公钥，避免残留给下一位受托方
  delete d.heroFileKeyPub;
  d.hero = null;
  d.state = 'posted';
  // 重开时刻：此前签发的接单卡一律作废（peer.js 导入时据此拒绝旧卡重放）。
  // 这一行不是记录字段、不进签名快照、不进 recordHash——它只管本机的导入判断。
  d.reopenedAt = new Date().toISOString();
  const sig = signer ? walletSign(signer, dealSnapshot(d)) : null; // 放弃签名留痕
  d.log.push({ at: new Date().toISOString(), event: 'relinquished by hero', by: h, ...(sig ? { sig } : {}) });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// ===== D-56 期限动作：交付 → 确认期 → 自动放行 / 异议 =====

// 受托方点“已交付”：确认期从这一刻开始。交付截止之后不能再点（委托方可以走取消退款）。
export function deliverQuest(store, id, hero, opts = {}) {
  const { mirrors = [], note = '', marker = null } = opts;
  const markerKey = marker == null ? null : String(marker);
  const d = store.get(id);
  assertTradable(d);
  if (typeof hero !== 'string' || hero.trim() === '') throw new Error('hero must be a non-empty string');
  const h = hero.trim();
  const multi = !!d.executorPlugin;
  if (multi) {
    const cands = Array.isArray(d.executorCandidates) ? d.executorCandidates : (d.executorCandidates = []);
    const deliveries = Array.isArray(d.executorDeliveries) ? d.executorDeliveries : (d.executorDeliveries = []);
    // F-04：同 marker 重试交付是幂等 no-op（不新增 marker/证据，不改任何哈希）；仍同步副本以便收敛。
    if (markerKey != null && deliveries.some((x) => x.hero === h && x.marker === markerKey)) {
      syncMirrors(store, d, mirrors);
      store.persist();
      return d;
    }
    if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; delivery needs an accepted deal`);
    const cand = cands.find((c) => c.hero === h);
    if (!cand) throw new Error(`hero ${h} is not an accepted executor for deal ${id}`);
    if (cand.status === 'withdrawn' || cand.status === 'rejected') {
      throw new Error(`hero ${h} is no longer an active executor for deal ${id}`);
    }
    if (cand.status === 'invited') throw new Error(`hero ${h} has not accepted deal ${id}`);
    assertAuthorityActive(d, h, 'hero', 'deliver');
    if (deliveries.some((x) => x.hero === h)) throw new Error('this deal is already marked delivered');
    const now = Date.now();
    if (d.deadlines && now > Date.parse(d.deadlines.deliverBy)) {
      throw new Error('交付截止已过：不能再标记交付；委托方可以取消并退款');
    }
    const plugin = getExecutorPlugin(d.executorPlugin);
    const decision = plugin.onDeliver({ deal: d, hero: h, marker: markerKey, note }) || {};
    if (decision.rejected) throw new Error(String(decision.rejected));
    const at = new Date(now).toISOString();
    const text = String(note ?? '').trim().slice(0, 2000);
    const entry = { hero: h, at, note: text, marker: markerKey };
    deliveries.push(entry);
    if (decision.pending || !decision.winner) {
      cand.status = 'delivered';
      if (markerKey != null) cand.marker = markerKey;
      d.evidence.push({ by: h, at, content: text || '已交付（待委托方选定）', kind: 'delivery-candidate' });
      d.log.push({ at, event: 'executor delivered (pending selection)', by: h, ...(markerKey != null ? { marker: markerKey } : {}) });
      store.persist();
      syncMirrors(store, d, mirrors);
      store.persist();
      return d;
    }
    const winner = String(decision.winner || h);
    const winDel = deliveries.find((x) => x.hero === winner) || entry;
    const winCand = cands.find((c) => c.hero === winner) || cand;
    const prevHero = d.hero;
    d.hero = winner;
    if (winCand.heroSig) d.heroSig = winCand.heroSig;
    if (winCand.fileKeyPub) {
      d.fileKeyPub = winCand.fileKeyPub;
      d.heroFileKeyPub = winCand.fileKeyPub;
    } else if (prevHero && prevHero !== winner) {
      delete d.fileKeyPub;
      delete d.heroFileKeyPub;
    }
    winCand.status = 'winner';
    d.executorWinner = winner;
    const winAt = winDel.at;
    d.delivery = {
      at: winAt, by: winner, note: winDel.note,
      ...(winDel.marker != null ? { marker: winDel.marker } : {}),
    };
    d.review = d.deadlines ? {
      startedAt: winAt,
      deadline: new Date(Date.parse(winAt) + d.deadlines.reviewSec * 1000).toISOString(),
      objection: null,
      autoReleasedAt: null,
    } : null;
    d.evidence.push({
      by: winner, at: winAt, content: winDel.note || '已交付（未附说明）', kind: 'delivery',
    });
    d.log.push({ at: winAt, event: 'delivered', by: winner, ...(winDel.marker != null ? { marker: winDel.marker } : {}) });
    store.persist();
    syncMirrors(store, d, mirrors);
    store.persist();
    return d;
  }
  // F-04：同 marker 重试交付是幂等 no-op（不新增标记/证据，不改 recordHash）；仍同步副本以便收敛。
  if (d.delivery && markerKey != null && d.delivery.marker === markerKey) {
    if (d.delivery.by !== h) throw new Error(`only the hero that delivered this deal can replay marker ${markerKey}`);
    syncMirrors(store, d, mirrors);
    store.persist();
    return d;
  }
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; delivery needs an accepted deal`);
  if (h !== d.hero) throw new Error(`only the current hero can mark this deal delivered (current hero: ${d.hero})`);
  assertAuthorityActive(d, h, 'hero', 'deliver');
  if (!d.deadlines) throw new Error('this deal has no deadlines; use the old evidence flow');
  if (d.delivery) throw new Error('this deal is already marked delivered');
  const now = Date.now();
  if (now > Date.parse(d.deadlines.deliverBy)) {
    throw new Error('交付截止已过：不能再标记交付；委托方可以取消并退款');
  }
  const at = new Date(now).toISOString();
  const text = String(note ?? '').trim().slice(0, 2000);
  d.delivery = { at, by: h, note: text, ...(markerKey != null ? { marker: markerKey } : {}) };
  d.review = {
    startedAt: at,
    deadline: new Date(now + d.deadlines.reviewSec * 1000).toISOString(),
    objection: null,
    autoReleasedAt: null,
  };
  d.evidence.push({
    by: h, at, content: text || '已交付（未附说明）', kind: 'delivery',
  });
  d.log.push({ at, event: 'delivered', by: h, ...(markerKey != null ? { marker: markerKey } : {}) });
  store.persist();
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// 多受托方插件：委托方在 client-select 模式选定已交付的受托方。
export function selectExecutorQuest(store, id, client, hero, opts = {}) {
  const { mirrors = [] } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (!d.executorPlugin) throw new Error(`deal ${id} is not a multi-executor deal`);
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; executor selection needs an accepted deal`);
  const c = String(client ?? '').trim();
  if (c !== d.client) throw new Error('only the client can select an executor');
  const h = String(hero ?? '').trim();
  if (!h) throw new Error('hero must be a non-empty string');
  const cands = Array.isArray(d.executorCandidates) ? d.executorCandidates : [];
  const cand = cands.find((x) => x.hero === h);
  if (!cand || cand.status === 'rejected' || cand.status === 'withdrawn') {
    throw new Error(`hero ${h} is not an eligible executor for deal ${id}`);
  }
  const deliveries = Array.isArray(d.executorDeliveries) ? d.executorDeliveries : [];
  const del = deliveries.find((x) => x.hero === h);
  if (!del) throw new Error(`hero ${h} has not delivered yet`);
  if (d.delivery) throw new Error('this deal already has a selected delivery');
  const plugin = getExecutorPlugin(d.executorPlugin);
  const selected = plugin.select ? String(plugin.select({ deal: d, hero: h, by: c }) || h) : h;
  const winCand = cands.find((x) => x.hero === selected) || cand;
  const prevHero = d.hero;
  d.hero = selected;
  if (winCand.heroSig) d.heroSig = winCand.heroSig;
  if (winCand.fileKeyPub) {
    d.fileKeyPub = winCand.fileKeyPub;
    d.heroFileKeyPub = winCand.fileKeyPub;
  } else if (prevHero && prevHero !== selected) {
    delete d.fileKeyPub;
    delete d.heroFileKeyPub;
  }
  winCand.status = 'winner';
  d.executorWinner = selected;
  d.delivery = {
    at: del.at, by: h, note: del.note,
    ...(del.marker != null ? { marker: del.marker } : {}),
  };
  d.review = d.deadlines ? {
    startedAt: del.at,
    deadline: new Date(Date.parse(del.at) + d.deadlines.reviewSec * 1000).toISOString(),
    objection: null,
    autoReleasedAt: null,
  } : null;
  d.evidence.push({
    by: h, at: del.at, content: del.note || '已交付（未附说明）', kind: 'delivery',
  });
  d.log.push({ at: new Date().toISOString(), event: 'executor selected by client', by: c, hero: selected });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// 多受托方插件：委托方拒绝某位受托方的交付；插件决定候补/下一位。
export function rejectExecutorQuest(store, id, client, hero, opts = {}) {
  const { mirrors = [], reason = '' } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (!d.executorPlugin) throw new Error(`deal ${id} is not a multi-executor deal`);
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; executor rejection needs an accepted deal`);
  const c = String(client ?? '').trim();
  if (c !== d.client) throw new Error('only the client can reject an executor delivery');
  const h = String(hero ?? '').trim();
  const cands = Array.isArray(d.executorCandidates) ? d.executorCandidates : [];
  const cand = cands.find((x) => x.hero === h);
  if (!cand) throw new Error(`hero ${h} is not an executor for deal ${id}`);
  const plugin = getExecutorPlugin(d.executorPlugin);
  cand.status = 'rejected';
  cand.rejectedAt = new Date().toISOString();
  cand.rejectedReason = String(reason ?? '').slice(0, 500);
  let nextHero = plugin.onReject ? plugin.onReject({ deal: d, rejectedHero: h }) : null;
  if (!nextHero) {
    // Even without a plugin-specific substitute, any other already-accepted
    // candidate stays eligible instead of stranding the deal in posted state.
    const alt = cands.find((x) => x.hero !== h && ['accepted', 'delivered', 'winner'].includes(x.status));
    if (alt) nextHero = alt.hero;
  }
  const at = new Date().toISOString();
  if (d.hero === h || d.delivery?.by === h) {
    d.delivery = null;
    d.review = null;
    d.executorWinner = null;
  }
  if (nextHero) {
    const nextCand = cands.find((x) => x.hero === nextHero);
    const prevHero = d.hero;
    d.hero = nextHero;
    if (nextCand?.heroSig) d.heroSig = nextCand.heroSig;
    if (nextCand?.fileKeyPub) {
      d.fileKeyPub = nextCand.fileKeyPub;
      d.heroFileKeyPub = nextCand.fileKeyPub;
    } else if (prevHero && prevHero !== nextHero) {
      delete d.fileKeyPub;
      delete d.heroFileKeyPub;
    }
    const deliveries = Array.isArray(d.executorDeliveries) ? d.executorDeliveries : [];
    const nextDel = deliveries.find((x) => x.hero === nextHero);
    if (nextDel && !d.delivery) {
      d.executorWinner = nextHero;
      if (nextCand) nextCand.status = 'winner';
      d.delivery = {
        at: nextDel.at, by: nextHero, note: nextDel.note,
        ...(nextDel.marker != null ? { marker: nextDel.marker } : {}),
      };
      d.review = d.deadlines ? {
        startedAt: nextDel.at,
        deadline: new Date(Date.parse(nextDel.at) + d.deadlines.reviewSec * 1000).toISOString(),
        objection: null,
        autoReleasedAt: null,
      } : null;
      d.evidence.push({
        by: nextHero, at: nextDel.at, content: nextDel.note || '已交付（未附说明）', kind: 'delivery',
      });
    }
  } else if (d.hero === h) {
    d.hero = null;
    delete d.heroSig;
    delete d.fileKeyPub;
    delete d.heroFileKeyPub;
    d.state = 'posted';
  }
  d.log.push({
    at, event: 'executor delivery rejected', by: c, hero: h,
    ...(nextHero ? { replacement: nextHero } : {}),
    ...(reason ? { reason: String(reason).slice(0, 500) } : {}),
  });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// 委托方在确认期内提出异议：转入复核。确认期一过就不能再提；异议必须写理由。
export function objectQuest(store, id, client, reason, opts = {}) {
  const { mirrors = [] } = opts;
  const d = store.get(id);
  assertTradable(d);
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; an objection needs an accepted, delivered deal`);
  if (typeof client !== 'string' || client.trim() === '') throw new Error('client must be a non-empty string');
  const c = client.trim();
  if (c !== d.client) throw new Error('only the client can object to a delivery');
  if (!d.delivery || !d.review) throw new Error('this deal has not been delivered yet');
  if (d.review.objection) throw new Error('this deal already has an objection');
  if (!d.deadlines) throw new Error('this deal has no deadlines; use the old evidence flow');
  const now = Date.now();
  if (now >= Date.parse(d.review.deadline)) {
    throw new Error('确认期已过：不能再提出异议；到期规则已经生效');
  }
  const text = String(reason ?? '').trim();
  if (!text) throw new Error('异议理由不能为空');
  if (text.length > 2000) throw new Error('异议理由最多 2000 字');
  const at = new Date(now).toISOString();
  const respondBy = new Date(now + d.deadlines.objectionSec * 1000).toISOString();
  d.review.objection = { by: c, at, reason: text, respondBy };
  d.state = 'adjudicating';
  d.evidence.push({ by: c, at, content: `异议：${text}`, kind: 'objection' });
  d.log.push({ at, event: 'objection', by: c });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// 确认期届满且没有异议：委托方本机按约定自动放行。
// 注意：这是“委托方自己的软件签放行”，不是平台强制；委托方关机就顺延到下次启动。
export async function autoConfirmQuest(store, id, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (d.state !== 'accepted') throw new Error(`deal ${id} is ${d.state}; auto-confirm needs an accepted deal`);
  if (!d.delivery || !d.review) throw new Error('this deal has not been delivered yet');
  if (d.review.objection) throw new Error('this deal has an objection; use the review path');
  if (!d.deadlines?.autoConfirm) throw new Error('auto-confirm is disabled for this deal');
  if (Date.now() < Date.parse(d.review.deadline)) {
    throw new Error('the review window has not expired yet');
  }
  // 只有委托方自己的软件可以按约定放行；受托方不能替委托方确认。
  const caller = String(opts.caller ?? '').trim();
  if (caller !== d.client) throw new Error('only the client can auto-confirm this delivery');
  // 交付/裁决前生效的撤销阻断自动放行（自动化流程必须人工介入）；
  // 交付之后的撤权不翻盘已交付工作，按原条款自动放行。已交付单的退款走 manual settle，
  // 不能走 refundQuest（有交付时 refundQuest 明确拒绝，避免死路）。
  const revs = activeAuthorityRevocations(d).filter((r) => !isPostDeliveryRevocation(d, r));
  if (revs.length) {
    const scope = revs.map((r) => `${r.agent} (${r.principal ?? 'hero'}, by ${r.by})`).join(', ');
    throw new Error(
      'agent authority revoked; auto-confirm is blocked (manual intervention required). '
      + "Refund via settleQuest(store, id, 'manual', { outcome: 'refund', party: d.client, reason }) instead"
      + `. [gate scope: ${scope}; the 4 performance gates only fire when agent equals the acting party wallet]`,
    );
  }
  const externalBlocked = [
    { side: 'client', agent: d.client, res: checkExternalAuthority(d, 'client', 'auto-confirm', d.client) },
    ...(d.hero ? [{ side: 'hero', agent: d.hero, res: checkExternalAuthority(d, 'hero', 'auto-confirm', d.hero) }] : []),
  ].filter(({ side, agent, res }) =>
    isAuthorityBlocked(res) && !isPostDeliveryExternalBlock(d, res, side, agent));
  if (externalBlocked.length) {
    throw new Error(
      'external authority check blocked auto-confirm (manual intervention required). '
      + "Refund via settleQuest(store, id, 'manual', { outcome: 'refund', party: d.client, reason }) instead"
      + `. [${externalBlocked.map(({ res }) => describeAuthorityResult(res)).join('; ')}]`,
    );
  }
  const out = await settleQuest(store, id, 'manual', {
    outcome: 'release',
    reason: '确认期届满且无异议，委托方按约定自动放行',
    party: d.client,
    autoConfirmed: true,
    signers: opts.signers ?? {},
    mirrors: opts.mirrors ?? [],
    ...(opts.tofuJudge !== undefined ? { tofuJudge: opts.tofuJudge } : {}),
  });
  return out;
}


// 双方提交交易证据（文本/哈希/引用）；failed 时全部焚毁。
// D-23：同步写双方副本——先写发起方（store），再写对方（mirrors）
export function submitEvidence(store, id, party, content, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not in evidence phase`);
  if (party !== d.client && party !== d.hero) throw new Error('party not in deal');
  assertAuthorityActive(d, party, party === d.client ? 'client' : 'hero', 'submit evidence');
  d.evidence.push({ by: party, at: new Date().toISOString(), content: String(content) });
  d.log.push({ at: new Date().toISOString(), event: 'evidence', by: party });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return d;
}

// ===== D-32 AI 追问（听审）：有限轮次 + 每轮有限问题 + 限时答复 =====
// 用户定稿：AI 判决时可以追问委托方或受托方，综合判断（例如"委托方是否真的收到"），
// 但绝不能无限追加——最多 2 轮、每轮最多 2 问、每轮答复限时 10 分钟。
// 追问记录只存在于 deal 阶段（不进 record、不进 dealSnapshot），结算/退款时随证据一起清空。
export const HEARING_MAX_ROUNDS = 2;
export const HEARING_MAX_QUESTIONS = 2;
export const HEARING_ANSWER_MS = 10 * 60 * 1000; // 每轮答复限时 10 分钟
export const HEARING_MAX_ANSWER_CHARS = 1000;

function currentHearingRound(d) {
  const rounds = d.hearing && Array.isArray(d.hearing.rounds) ? d.hearing.rounds : [];
  const last = rounds[rounds.length - 1];
  return last && !last.closedAt ? last : null;
}

export function hearingRoundsUsed(d) {
  return d.hearing && Array.isArray(d.hearing.rounds) ? d.hearing.rounds.length : 0;
}

export function hearingOpenRound(d) {
  return currentHearingRound(d);
}

// AI 提出一轮问题（由 api.js 解析 AI 回复后调用）。同一时间只允许一轮未答复。
export function askHearing(store, id, questions, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  if (!['accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not in hearing phase`);
  if (!d.hero) throw new Error('deal has no hero yet');
  if (currentHearingRound(d)) throw new Error('还有问题没答复，不能开始新一轮追问');
  const rounds = (d.hearing && Array.isArray(d.hearing.rounds)) ? d.hearing.rounds : [];
  if (rounds.length >= HEARING_MAX_ROUNDS) {
    throw new Error(`最多追问 ${HEARING_MAX_ROUNDS} 轮，AI 必须直接裁定`);
  }
  const cleaned = (Array.isArray(questions) ? questions : [])
    .map((q, i) => ({
      id: `r${rounds.length + 1}q${i + 1}`,
      to: q && q.to === 'hero' ? 'hero' : 'client',
      text: String((q && q.text) || '').trim().slice(0, 200),
    }))
    .filter((q) => q.text)
    .slice(0, HEARING_MAX_QUESTIONS);
  if (!cleaned.length) throw new Error('at least one question is required');
  const askedAt = new Date();
  const round = {
    round: rounds.length + 1,
    askedAt: askedAt.toISOString(),
    deadline: new Date(askedAt.getTime() + HEARING_ANSWER_MS).toISOString(),
    questions: cleaned,
    answers: [], // {qid, by, text, at}
    closedAt: null,
    timedOut: false,
  };
  d.hearing = { rounds: [...rounds, round] };
  d.state = 'adjudicating';
  d.log.push({ at: round.askedAt, event: 'hearing asked', by: 'adjudicator:ai', round: round.round, count: cleaned.length });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return d;
}

// 当事方答复（只能答问自己的；一问一答；超时/空/过长一律拒绝且不写任何状态）
export function answerHearing(store, id, party, answers, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  const round = currentHearingRound(d);
  if (!round) throw new Error('现在没有等待答复的问题');
  if (Date.now() > Date.parse(round.deadline)) throw new Error('答复已超时，AI 将按现有材料裁定');
  if (party !== d.client && party !== d.hero) throw new Error('party not in deal');
  assertAuthorityActive(d, party, party === d.client ? 'client' : 'hero', 'answer hearing');
  const role = party === d.client ? 'client' : 'hero';
  const list = Array.isArray(answers) ? answers : [];
  if (!list.length) throw new Error('answers is required');
  for (const a of list) {
    const q = round.questions.find((x) => x.id === (a && a.qid));
    if (!q) throw new Error(`unknown question: ${a && a.qid}`);
    if (q.to !== role) throw new Error('只能答复问自己的问题');
    if (round.answers.some((x) => x.qid === q.id)) throw new Error('这个问题已经答复过了');
    const text = String((a && a.text) || '').trim();
    if (!text) throw new Error('答复不能为空');
    if (text.length > HEARING_MAX_ANSWER_CHARS) throw new Error(`答复最多 ${HEARING_MAX_ANSWER_CHARS} 字`);
    round.answers.push({ qid: q.id, by: party, text, at: new Date().toISOString() });
  }
  const allAnswered = round.questions.every((q) => round.answers.some((a) => a.qid === q.id));
  if (allAnswered) round.closedAt = new Date().toISOString();
  d.log.push({ at: new Date().toISOString(), event: allAnswered ? 'hearing answered (round closed)' : 'hearing answered', by: party, round: round.round });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return { deal: d, allAnswered };
}

// 答复超时 → 关闭本轮（按现有材料继续，AI 不再等待）。返回是否真的关闭了一轮。
export function expireHearing(store, id, opts = {}) {
  const d = store.get(id);
  assertTradable(d); // D-45：旧软件不得对更高版本单执行任何状态变更
  const round = currentHearingRound(d);
  if (!round) return false;
  if (Date.now() <= Date.parse(round.deadline)) return false;
  round.closedAt = new Date().toISOString();
  round.timedOut = true;
  d.log.push({ at: round.closedAt, event: 'hearing timed out (round closed)', by: 'wallet', round: round.round });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return true;
}

// ===== 记录生成（RECORD-SPEC.md L1/L3 + D-23 修订）：结案生成简短规范记录 + SHA-256 哈希锁定 =====

// 记录里只留公开摘要：缩略图字节（dataB64）不写进 record，只留哈希与尺寸。
// 两边各自 buildRecord() 时都会剥掉同一字段，所以 recordHash 仍能逐字相同。
function recordAsset(asset) {
  if (!asset || typeof asset !== 'object') return asset;
  const out = JSON.parse(JSON.stringify(asset));
  if (out.preview) delete out.preview.dataB64;
  // T16.0：keyRef / peerRef 是本机私有定位，不进记录；公开承诺 keyCommit / ciphertextSha256 保留。
  // 旧 asset 没有这两个字段，删除是空操作，旧记录形状不变。
  delete out.keyRef;
  delete out.peerRef;
  return out;
}

// 公开资产投影（卡片与记录正文共用同一筛选规则；唯一实现在此，peer.js 直接引用）。
export function cardAsset(asset) {
  if (!asset) return null;
  const out = { kind: asset.kind, name: asset.name, sha256: asset.sha256, size: asset.size };
  // D-46：客观识别摘要随卡走（公开、可复算；不含任何明文字节）
  for (const key of ['mime', 'mimeFrom', 'image', 'preview', 'claim']) {
    if (asset[key] != null) out[key] = JSON.parse(JSON.stringify(asset[key]));
  }
  // T16.0：新单才带公开承诺；旧单没有这些字段，卡片/记录形状保持 0.2.x 原样。
  if (asset.keyCommit) {
    out.crypto = asset.crypto;
    out.keyCommit = asset.keyCommit;
    if (asset.ciphertextSha256) out.ciphertextSha256 = asset.ciphertextSha256;
  }
  // TOFU experiment: propagate the tofu marker in cards (legacy deals have no such field).
  if (asset.tofu) out.tofu = JSON.parse(JSON.stringify(asset.tofu));
  return out;
}

// 记录正文（两机可独立复算同一份）：委托方本地 asset 的 ref/keyRef 不进正文。
export function recordBody(deal) {
  const rec = buildRecord(deal);
  rec.asset = rec.asset ? cardAsset(rec.asset) : null;
  return rec;
}

// 记录正文哈希（= peer.bodyHash）。确认签名（settleConfirmedSig）进来前后都稳定不变：
// 裁决放行的锚胶囊与轨道回执都绑定这个值，而不是会随确认签名变化的 recordHash。
export function recordBodyHash(deal) {
  return createHash('sha256').update(canonicalize(recordBody(deal))).digest('hex');
}

export function buildRecord(deal) {
  return {
    dealId: deal.id,
    date: deal.verdict.at,
    title: deal.title,
    parties: [deal.client, deal.hero], // [委托方钱包, 受托方钱包]（walletId）
    asset: recordAsset(deal.asset),    // 钱文件（托管的是钱，不是交易物）
    coin: deal.coinSummary ?? null,    // D-52：币类轨道的公开摘要（地址/公钥/冻结 UTXO）；非币类 = null
    faceValue: deal.faceValue,         // 委托方声明的面值（v0.1 未验证）
    value: normalizeValue(deal.value ?? null), // D-44：结构化面值（kind/amount/unit/minConf）
    // D-44：「合适数量」由裁决算出来，不由轨道猜。退款记 0；不可拆资产的中间比例在这里就会抛错。
    payAmount: deal.verdict?.outcome === 'release' ? releaseAmount(deal.value ?? null, deal.verdict.ratio) : '0',
    outcome: deal.verdict.outcome,
    ratio: deal.verdict.ratio ?? null,
    reason: deal.verdict.reason,
    rating: null,
    // D-56/D-57：只有带期限的新单才写这些字段。旧单保持 0.2.0 的记录形状，
    // 这样一新一旧两台机器算出的 recordHash 仍然逐字一致。
    ...(deal.deadlines
      ? {
        deadlines: deal.deadlines,
        deliveredAt: deal.delivery?.at ?? null,
        autoConfirmed: !!deal.verdict?.autoConfirmed,
        dispute: deal.review?.objection
          ? {
            by: deal.review.objection.by,
            at: deal.review.objection.at,
            reason: deal.review.objection.reason,
          }
          : null,
      }
      : { dispute: null }),
    ...(activeAuthorityRevocations(deal).length
      ? {
        // 只收有效撤销（sig 验不过的剔除），且保留 principal/pub/sig 全字段，
        // 让 recordHash 与双签覆盖签名证据；无有效撤销时不写该字段（旧记录形状不变）。
        authorityRevocations: activeAuthorityRevocations(deal).map((r) => ({
          at: r.at,
          by: r.by,
          agent: r.agent,
          ...(r.principal ? { principal: r.principal } : {}),
          reason: r.reason,
          ...(r.authorityRecordRef ? { authorityRecordRef: r.authorityRecordRef } : {}),
          ...(r.pub ? { pub: r.pub } : {}),
          ...(r.sig ? { sig: r.sig } : {}),
        })),
      }
      : {}),
    amlFlags: deal.verdict.amlFlags ?? [],
    amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
    // ===== D-23 修订增补（双签真实性）=====
    clientSig: deal.clientSig ?? null, // client 签发布
    heroSig: deal.heroSig ?? null,     // hero 签接单
    test: !!deal.test,                 // 测试任务：不计信誉，real 恒 false
    proto: deal.proto ?? 0,            // D-45：这张记录出自哪一代协议
    appVersion: deal.appVersion ?? null, // 具体构建版本（旧记录没有这个字段 = 旧版本）
  };
}

export function finalizeRecord(deal, signers = {}) {
  const rec = buildRecord(deal);
  const sigPayload = { ...rec }; // 双方确认签名的 payload：不含 settleConfirmedSig/real 的快照（签名与验签共用同一对象，防自我污染）
  const conf = {};
  if (signers.client) conf.client = walletSign(signers.client, sigPayload); // 结算时双方确认签名
  if (signers.hero) conf.hero = walletSign(signers.hero, sigPayload);
  rec.settleConfirmedSig = conf;
  rec.real = !!rec.test
    ? false // 测试任务 real 恒 false（D-23 ⑤）
    : !!(conf.client && conf.hero
      && verifyWithKey(signers.client.publicKey, sigPayload, conf.client)
      && verifyWithKey(signers.hero.publicKey, sigPayload, conf.hero)); // 双签齐全且验签通过 = 已核实
  rec.realLabel = rec.test ? '测试' : (rec.real ? '已核实' : '待对方核实'); // 缺任一签 = 待对方核实
  deal.record = rec;
  // 内容哈希锁定：含 AML 提示词版本+哈希 + 全部签名 → 改提示词/改记录/改签名 = 哈希不符 = 视为篡改
  const canonical = JSON.stringify({ record: deal.record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 });
  deal.recordHash = createHash('sha256').update(canonical).digest('hex');
}

// 裁决 + 结算：结果确定——verdict 唯一且落库；兜底确定——超时即退还
// release → settled（建记录 + 钱可解密给勇者）；refund → failed（阅后即焚 + 钱可解密退回委托方）
// D-21 manual 路径：opts = {outcome, reason, party}——调用者必须是当事方（client 或 hero），
// verdict.adjudicator 记 `manual:<当事方>`（责任确定：记录是谁自判的）；校验前置，绝不先写 'adjudicating'
// D-23：opts.signers = {client, hero}（双方钱包对象，结算时双方确认签名）；opts.mirrors = 对方副本 store 列表
export async function settleQuest(store, id, adjudicatorName = 'mock', opts = {}) {
  const { signers = {}, mirrors = [] } = opts;
  const d = store.get(id);
  assertTradable(d);
  // Tofu v3: a release settlement MUST be given the adjudicator signer up front. Without it the
  // anchor would never release and the deal would settle with no capsule for the hero. The
  // prototype shells may configure the signer once via LOGIDEAL_TOFU3_JUDGE_DIR; otherwise the
  // caller passes opts.tofuJudge explicitly.
  const isTofuV3 = d.asset?.tofu?.schema === 'logideal-tofu-key@3';
  let tofuJudge = opts.tofuJudge ?? null;
  if (!tofuJudge && isTofuV3) tofuJudge = judgeFromEnv();
  if (isTofuV3 && opts.outcome === 'release' && !tofuJudge) {
    throw new Error('tofu v3 release settlement requires opts.tofuJudge (the adjudicator signer; or set LOGIDEAL_TOFU3_JUDGE_DIR to the judge directory)');
  }
  // F-04：已经产出最终 record 的单（settled 或 failed）重放 settle 时幂等返回同一份 record/recordHash，
  // 不重复执行轨道、不重签、不生成第二份记录。
  if (d.state === 'settled' || d.state === 'failed') {
    if (d.record) {
      syncMirrors(store, d, mirrors);
      store.persist();
      return d;
    }
  }
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not settleable`);
  // QA-P1-1：裁决器校验（含注册存在性）前置——未注册/名字错时绝不写 'adjudicating'
  const adjudicator = getAdjudicator(adjudicatorName);
  let byLabel = adjudicatorName;
  if (adjudicatorName === 'manual') {
    const party = String(opts.party ?? '').trim();
    if (party !== d.client && party !== d.hero) throw new Error('only a deal party (client or hero) can adjudicate manually');
    // Refund safety: external authority verification may block a manual release,
    // but never a manual refund; post-delivery external revocations do not overturn
    // the already-delivered work evaluated under the original terms.
    assertAuthorityActive(d, party, party === d.client ? 'client' : 'hero', 'manual adjudication', {
      external: opts.outcome === 'release',
      ignorePostDelivery: true,
    });
    adjudicator.validate(opts); // outcome 缺失/非法 → 一句话错误，状态未动
    byLabel = `manual:${party}`;
  }
  // 规格3：裁决前先 commit 输入（条款/证据/模型身份/手动裁决结论输入/可选执行收据），不改动 verdict 形状。
  // manual / autoConfirm 的结论完全由 opts.outcome 决定，必须一并 commit，否则就是不可审计的 signer。
  const verdictIdentity = adjudicatorIdentityOf(adjudicator, byLabel);
  const verdictInputCommit = commitVerdictInput({
    deal: d,
    verdictInput: adjudicatorName === 'manual' ? {
      outcome: opts.outcome ?? null,
      reason: opts.reason ?? null,
      party: opts.party ?? null,
      autoConfirmed: !!opts.autoConfirmed,
    } : null,
    executionReceipt: opts.executionReceipt ?? null,
    // 规格3：系统新生成收据显式声明锚点层；无执行收据时明确声明 none，
    // 既不再静默，也保持直接调用 commitVerdictInput 的旧版 Z-1/Z-2 哈希兼容。
    executionAnchor: opts.executionAnchor !== undefined
      ? opts.executionAnchor
      : (opts.executionReceipt ? 'auto' : { layer: 'none', anchorType: 'none', reference: null }),
    adjudicatorIdentity: verdictIdentity,
  });
  const prev = d.state;
  d.state = 'adjudicating';
  store.persist();
  let verdict;
  try {
    verdict = await adjudicator.adjudicate(d, opts);
  } catch (e) {
    // QA-P1-1：裁决抛错（含 API 401/网络失败）→ 状态回滚 prev 并 persist，错误继续向上抛
    // → settle 失败的单立即可重新 settle，fulfilled 证据不丢
    d.state = prev;
    d.log.push({ at: new Date().toISOString(), event: 'settle-failed', by: `adjudicator:${adjudicatorName}` });
    syncMirrors(store, d, mirrors);
    store.persist();
    throw e;
  }
  // T14.1/T14.4（v0.1.1）：命题同一性 + 内容安全闸门——AI 判 release 但自检不过 → 强制 refund。
  // 只对 AI 生效（manual 由当事方自担责任，mock 是确定性测试裁决器）；带 checks 的自定义裁决器同样适用。
  // 方向只能是「更保守」：闸门只会把 release 降级为 refund，绝不把 refund 改成 release。
  if (verdict.outcome === 'release' && (adjudicatorName === 'ai' || verdict.checks)) {
    const gate = propositionGate(verdict);
    if (!gate.ok) {
      verdict = {
        ...verdict,
        outcome: 'refund',
        ratio: 0,
        reason: `proposition gate: ${gate.failures.join('; ')}${verdict.reason ? ` | AI: ${verdict.reason}` : ''}`,
        gate: { original: 'release', failures: gate.failures },
      };
    }
  }
  // 授权撤销闸门：交付/裁决前生效的 hero 侧撤销 → release 强制降 refund，
  // AI / mock / manual / autoConfirm 全部适用；交付/裁决之后的事后撤权不翻盘原条款评估。
  // client 侧撤销只阻断交付前的 autoConfirmQuest，client 本人 manual 裁决仍可处置自己的钱。
  // 方向只更保守（release → refund），与 propositionGate 同向。
  const revocationTimings = activeAuthorityRevocations(d).map((r) => ({
    rev: r,
    timing: evaluateRevocationTiming(d, r),
  }));
  const revokedHero = revocationTimings
    .find(({ rev, timing }) => (rev.principal ?? 'hero') === 'hero' && timing.effectiveRelation !== 'post');
  if (verdict.outcome === 'release' && revokedHero) {
    const { rev: rv, timing } = revokedHero;
    verdict = {
      ...verdict,
      outcome: 'refund',
      ratio: 0,
      reason: `agent authority revoked at ${timing.effectiveAt ?? rv.at}${rv.authorityRecordRef ? ` (${rv.authorityRecordRef})` : ''}${verdict.reason ? ` | prior verdict: ${verdict.reason}` : ''}`,
      gate: { ...(verdict.gate || {}), authorityRevoked: rv.at },
    };
  }
  // 规格4：明确标出 claimed at 与链位置冲突的撤销输入（绝不静默改变裁决结果）。
  const timingConflicts = revocationTimings
    .filter(({ timing }) => timing.timeConflict)
    .map(({ rev: rv, timing }) => ({
      agent: rv.agent,
      principal: rv.principal ?? 'hero',
      claimedAt: timing.claimedAt,
      claimedRelation: timing.claimedRelation,
      effectiveRelation: timing.effectiveRelation,
      conflictKind: timing.conflictKind,
      positionIndex: timing.position ? timing.position.index : null,
    }));
  if (timingConflicts.length) {
    verdict = {
      ...verdict,
      authorityRevocationTiming: {
        ruleId: REVOCATION_POSITION_RULE_ID,
        conflicts: timingConflicts,
      },
    };
  }
  // Optional external authority provider: fail closed on hero-side non-valid
  // results (revoked/invalid/indeterminate/unsupported/unavailable) by
  // downgrading release to refund, unless the external revocation happened after
  // delivery/verdict. Refund/timeout paths are never gated.
  if (verdict.outcome === 'release') {
    const external = checkExternalAuthority(d, 'hero', 'release', d.hero);
    if (isAuthorityBlocked(external) && !isPostDeliveryExternalBlock(d, external, 'hero', d.hero)) {
      verdict = {
        ...verdict,
        outcome: 'refund',
        ratio: 0,
        reason: `external authority check blocked release (${describeAuthorityResult(external)})${verdict.reason ? ` | prior verdict: ${verdict.reason}` : ''}`,
        gate: {
          ...(verdict.gate || {}),
          externalAuthority: {
            provider: external.provider,
            side: 'hero',
            status: external.status,
            ...(external.code ? { code: external.code } : {}),
          },
        },
      };
    }
  }
  const finalVerdict = { ...verdict, adjudicator: byLabel, at: new Date().toISOString() };
  // Tofu v3 fail-closed pre-flight: a RELEASE must come with the pinned adjudicator signer and the
  // anchor must know the handle; otherwise roll back to the previous state BEFORE any rail side
  // effect instead of committing a settled deal that can never produce the capsule. A REFUND with
  // a provided signer is checked the same way (a mismatched judge is rejected before it can count
  // an attempt on the anchor handle or burn anything).
  if (isTofuV3 && (finalVerdict.outcome === 'release' || tofuJudge)) {
    try {
      if (!tofuJudge) throw new Error('tofu v3 release settlement requires opts.tofuJudge (the adjudicator signer)');
      escrow.tofuCheckJudge(store.root, d.asset, tofuJudge);
      if (finalVerdict.outcome === 'release') {
        // A tofu v3 release must be able to hand the capsule to somebody: the hero binding and its
        // X25519 file key must exist BEFORE any state change, otherwise the deal would settle with
        // no capsule and the anchor slot would stay sealed forever (fail-closed, no retry).
        if (!d.hero || !d.heroFileKeyPub) {
          throw new Error('tofu v3 release requires a bound hero file key (hero must accept with fileKeyPub)');
        }
        try { x25519PublicFromB64(d.heroFileKeyPub); } catch { throw new Error('tofu v3 release: heroFileKeyPub is not a valid X25519 key'); }
      }
    } catch (e) {
      d.state = prev;
      d.log.push({ at: new Date().toISOString(), event: 'settle-rejected', by: `tofu:${String(e?.message || e).slice(0, 120)}` });
      syncMirrors(store, d, mirrors);
      store.persist();
      throw e;
    }
  }
  // D-56：自动放行要写进 record（两边从同一份裁决得到同一个 true/false）。
  if (opts.autoConfirmed) finalVerdict.autoConfirmed = true;
  // 规格3：裁决输出独立收据，链到输入 commit、标明 verdict signer、附未核查项。
  // 只挂在 deal.verdictAudit，不改 verdict / record / recordHash 形状；第三方可离线复算。
  const verdictReceipt = buildVerdictReceipt({
    inputCommit: verdictInputCommit,
    verdict: finalVerdict,
    signer: { ...verdictIdentity, label: byLabel },
    executionReceipt: verdictInputCommit.executionReceipt,
    negativeRecord: opts.negativeRecord ?? DEFAULT_NEGATIVE_ITEMS,
  });
  d.verdictAudit = { inputCommit: verdictInputCommit, verdictReceipt };
  // D-44：调轨道之前先算「合适数量」。不可拆资产出现 0.5 这类比例 → 当场拒，
  // 而不是让轨道去猜怎么切；此时状态还没变，单子可以重新裁决。
  let railAmount;
  try {
    railAmount = finalVerdict.outcome === 'release'
      ? releaseAmount(d.value ?? null, finalVerdict.ratio)
      : normalizeValue(d.value ?? null).amount; // 退款 = 全额退回委托方
  } catch (e) {
    d.state = prev;
    d.log.push({ at: new Date().toISOString(), event: 'settle-rejected', by: `value:${e.message}` });
    syncMirrors(store, d, mirrors);
    store.persist();
    throw e;
  }
  const railName = d.rail || 'file'; // 老数据没有 rail 字段 → 按 file 处理（向后兼容）
  if (finalVerdict.outcome === 'release') {
    // D-40：放行 = 把裁决交给轨道。轨道失败就回滚，绝不留下"记录已结算、钱没动"的状态。
    let out;
    try {
      out = await railRelease(railName, { deal: d, verdict: finalVerdict, amount: railAmount, store });
    } catch (e) {
      d.state = prev;
      d.log.push({ at: new Date().toISOString(), event: 'release-failed', by: `rail:${railName}` });
      syncMirrors(store, d, mirrors);
      store.persist();
      throw e;
    }
    // Tofu v3 红线：裁决插入是唯一合法切口且只切一次；插入被拒（盒被篡改→锚碎槽、id.key 轮换、
    // 未知句柄）时结算绝不能留在 settled（否则记录声称"已放行"而钥匙已毁）。这里先留快照，
    // 失败就把整单恢复到结算前并抛错，绝不吞错。
    const preSettleSnapshot = d.asset?.tofu?.schema === 'logideal-tofu-key@3' ? JSON.stringify(d) : null;
    d.verdict = finalVerdict;
    d.release = { rail: railName, ref: out?.ref ?? null, receipt: out?.receipt ?? null, public: out?.public ?? null, at: finalVerdict.at };
    d.state = 'settled'; // file 轨道：钱仍加密托管，勇者经 download 端点解密取走
    d.log.push({ at: finalVerdict.at, event: 'settled', by: byLabel, rail: railName });
    finalizeRecord(d, signers); // record 含双签 + 结算双方确认签名 + real/realLabel，recordHash 锁定全部
    // 规格2（local 托管补救）：裁决放行落地即把 K 胶囊固化进本单并随镜像同步给受托方。
    // 委托方此后删钱包/关机/拒发裁决卡都拦不住已裁决放行取件；不进 verdict/record/recordHash。
    if (!d.keyRelease && d.asset?.keyCommit && d.heroFileKeyPub && d.hero) {
      if (d.asset?.tofu?.schema === 'logideal-tofu-key@3') {
        // 锚胶囊绑定「记录正文哈希」(bodySha256)：它在委托方/受托方确认签名前后都不变，
        // 所以结算时锚一次性产出的胶囊，在裁决卡/确认卡流程之后仍能通过验真（recordHash 会变）。
        const recordBodySha256 = recordBodyHash(d);
        let out;
        try {
          out = escrow.tofuRelease(store.root, d.asset, {
            dealId: d.id, recordHash: recordBodySha256, payee: d.hero, recipientPub: d.heroFileKeyPub,
            verdict: finalVerdict, judge: tofuJudge,
          });
        } catch (e) {
          const snap = JSON.parse(preSettleSnapshot);
          for (const k of Object.keys(d)) if (!Object.prototype.hasOwnProperty.call(snap, k)) delete d[k];
          for (const k of Object.keys(snap)) d[k] = snap[k];
          d.state = prev;
          d.log.push({ at: new Date().toISOString(), event: 'settle-rejected', by: `tofu:${String(e?.message || e).slice(0, 120)}` });
          syncMirrors(store, d, mirrors);
          store.persist();
          throw e;
        }
        d.keyRelease = {
          capsule: out.capsule,
          capsuleCommit: out.capsuleCommit,
          keyCommit: out.keyCommit,
          ciphertextSha256: out.ciphertextSha256,
          recordHash: out.recordHash,
          payee: out.payee,
        };
      } else {
      try {
        const rawKey = escrow.exportKey(store.root, d.asset);
        if (rawKey && keyCommit(rawKey) === d.asset.keyCommit) {
          const capsule = createCapsule(
            x25519PublicFromB64(d.heroFileKeyPub),
            rawKey,
            fileKeyAad(d.id, d.recordHash, d.hero),
          );
          d.keyRelease = {
            capsule,
            capsuleCommit: capsuleCommit(capsule),
            keyCommit: keyCommit(rawKey),
            ciphertextSha256: d.asset.ciphertextSha256 ?? null,
            recordHash: d.recordHash,
            payee: d.hero,
          };
        }
      } catch {
        // 本机已无 K：不阻断已作出的裁决，由 makeVerdictCard 的既有路径照实报错
      }
      }
    }
    // 先持久化最终记录，再同步双方副本：任一窗口崩溃后重试 settle 都返回同一 record/recordHash。
    store.persist();
    syncMirrors(store, d, mirrors); // 结算结果同步双方副本
    store.persist();
  } else {
    let out;
    try {
      out = await railRefund(railName, { deal: d, verdict: finalVerdict, amount: railAmount, store });
    } catch (e) {
      d.state = prev;
      d.log.push({ at: new Date().toISOString(), event: 'refund-failed', by: `rail:${railName}` });
      syncMirrors(store, d, mirrors);
      store.persist();
      throw e;
    }
    d.verdict = finalVerdict;
    d.refund = { rail: railName, ref: out?.ref ?? null, receipt: out?.receipt ?? null, at: finalVerdict.at };
    d.log.push({ at: finalVerdict.at, event: 'verdict refund', by: byLabel, rail: railName });
    if (d.asset?.tofu && tofuJudge) {
      try { escrow.tofuRefund(store.root, d.asset, { dealId: d.id, verdict: finalVerdict, judge: tofuJudge }); } catch { /* burnAndFail shatters the slot anyway */ }
    }
    burnAndFail(store, d, byLabel, mirrors, signers);
  }
  return d;
}

// 兜底确定：任何人可对超时未裁决的任务执行退还（failed = 阅后即焚 + 钱退回委托方）。
// T10.3 取消语义：posted 且 caller = client 时无需等超时——立即退还（log 记 cancelled by client）；
// 其余情况（accepted/adjudicating、或非委托方触发）仍要求超时已过。
export async function refundQuest(store, id, opts = {}) {
  const d = store.get(id);
  assertTradable(d);
  // F-04：已失败/已结算且已有最终记录的单，重试返还幂等返回同一份记录（旧失败单无 record 也绝不重复执行）。
  if ((d.state === 'failed' && (d.record || d.verdict)) || (d.state === 'settled' && d.record)) {
    syncMirrors(store, d, opts.mirrors ?? []);
    store.persist();
    return d;
  }
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not refundable`);
  const caller = opts.caller ?? null;
  const now = Date.now();
  // 规格2：授权撤销不是取消，也不改变付款方合同结算权或退款时限。
  // 不再提供「有撤销即可立即退款」捷径；只按原期限/复核窗口/超时规则退款，
  // 交付/裁决前的撤销仍可由双方走 settleQuest（manual refund / 降级）处理。
  let isCancel = false;
  let cancelReason = '';
  if (d.deadlines) {
    // D-56：有期限的单子按期限规则退款；绝不自动退（除了 posted 到期无人接）。
    if (d.state === 'posted') {
      if (caller === d.client) {
        isCancel = true;
        cancelReason = 'cancelled by client — nobody took the quest';
      } else if (now < Date.parse(d.deadlines.acceptBy)) {
        throw new Error(`接单截止还没到（${d.deadlines.acceptBy}），不能退款`);
      }
    } else if (d.state === 'accepted') {
      // 已交付 = 进入确认/复核流程，不能再走退款；未交付且过了交付截止 + 24h 缓冲，委托方可手动取消。
      if (d.delivery) throw new Error('这张委托已经交付；请走确认收货或有异议流程');
      const graceMs = (d.deadlines.deliveryGraceSec ?? 0) * 1000;
      const base = Date.parse(d.deadlines.deliverBy) + graceMs;
      if (now < base) {
        throw new Error(`交付截止还没过（含 ${Math.round(graceMs / 3600000)} 小时缓冲，${new Date(base).toISOString()}），不能取消`);
      }
      if (caller !== d.client) throw new Error('交付截止已过，只有委托方可以手动取消并退款');
      isCancel = true;
      cancelReason = 'cancelled by client — hero missed the delivery deadline';
    } else {
      // adjudicating：等异议复核时限过后再兜底退款（撤销不能绕过 respondBy 复核窗口）。
      const respondBy = d.review?.objection?.respondBy ? Date.parse(d.review.objection.respondBy) : null;
      if (!respondBy || now < respondBy) throw new Error('异议复核还没结束，不能退款');
    }
  } else {
    isCancel = d.state === 'posted' && caller != null && caller === d.client;
    if (isCancel) cancelReason = 'cancelled by client — nobody took the quest';
    if (!isCancel) {
      const expiresAt = new Date(d.createdAt).getTime() + d.timeoutSec * 1000;
      if (now < expiresAt) throw new Error(`deal ${id} not timed out`);
    }
  }
  const at = new Date().toISOString();
  const finalVerdict = isCancel
    ? { outcome: 'refund', reason: cancelReason || 'cancelled by client', adjudicator: 'client:cancel', at }
    : { outcome: 'refund', reason: 'timeout — fallback refund', adjudicator: 'fallback', at };
  const railName = d.rail || 'file';
  // D-40：退款同样是"放行"的一种，必须经轨道。轨道失败 → 状态不动、错误上抛，可重试。
  let out;
  try {
    out = await railRefund(railName, { deal: d, verdict: finalVerdict, amount: normalizeValue(d.value ?? null).amount, store });
  } catch (e) {
    d.log.push({ at: new Date().toISOString(), event: 'refund-failed', by: `rail:${railName}` });
    store.persist();
    throw e;
  }
  d.verdict = finalVerdict;
  d.refund = { rail: railName, ref: out?.ref ?? null, receipt: out?.receipt ?? null, at };
  d.log.push({ at, event: isCancel ? 'cancelled by client' : 'verdict refund', by: isCancel ? d.client : 'fallback:timeout', rail: railName });
  burnAndFail(store, d, isCancel ? d.client : 'fallback:timeout', opts.mirrors ?? [], opts.signers ?? {});
  return d;
}
