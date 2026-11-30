// LogiDeal v0.1 — quest state machine + JSON store（D-20 语义 + D-23 双持副本/双签/测试标记）
// 委托方（村民 client 钱包）挂任务 + 存钱（加密资产入托管）→ 受托方（勇者 hero 钱包）接单执行并提交交易证据
// → 钱包 AI 判：成功 settled（建记录 + 钱解密给勇者）/ 失败或超时 failed（阅后即焚 + 钱解密退回委托方）
// D-23 账户层：client/hero = 钱包 walletId（认钱包不认人）；
//   挂任务存挂单方钱包 store（client 签发布）→ 接单时 deal 镜像进受托方钱包 store（hero 签接单）
//   → 此后证据/裁决状态更新同步写双方副本（先发起方、再对方；对方写失败标 sync-pending，不静默丢）
//   → 结算 record：clientSig + heroSig + settleConfirmedSig（结算双方确认），双签齐全 = real=true「已核实」
// 宪法四原则落地：结果确定(verdict 唯一)、流程确定(状态机)、责任确定(角色字段)、兜底确定(timeout 退还)
import { escrow } from './escrow.js';
import { getAdjudicator, propositionGate, AML_SYSTEM_PROMPT_VERSION, AML_SYSTEM_PROMPT_SHA256 } from './adjudicator.js';
import { ConnectorRegistry } from './connector.js';
import { sign as walletSign, verifyWithKey } from './wallet.js';
import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const STATES = ['posted', 'accepted', 'adjudicating', 'settled', 'failed'];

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
  }
  // 磁盘读取：损坏/被占用 → 视为空（以内存为准），不让 server 因此拒启
  readDisk() {
    try {
      return existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
    } catch {
      return {};
    }
  }
  // persist（QA-P1-2）：先重读磁盘合并——磁盘有而内存没有的 deal 保留（他人进程已结算的单不被
  // 全量覆写删除），同 id 以内存版本为准；再 tmp 文件 + rename 原子替换（防写一半损坏）
  persist() {
    const disk = this.readDisk();
    for (const [id, d] of Object.entries(disk)) {
      if (!(id in this.deals)) this.deals[id] = d;
    }
    const tmp = `${this.file}.${process.pid}.tmp`;
    fsRetry(() => writeFileSync(tmp, JSON.stringify(this.deals, null, 2)));
    fsRetry(() => renameSync(tmp, this.file));
  }
  get(id) {
    // 内存 miss 时回查磁盘（QA-P1-2）：他人进程新写入的单立即可见
    const d = this.deals[id] ?? this.readDisk()[id];
    if (!d) throw new Error(`deal not found: ${id}`);
    return (this.deals[id] = d);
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
    terms: d.terms,
    timeoutSec: d.timeoutSec,
    connector: d.connector ?? null,
    test: !!d.test,
    state: d.state,
    createdAt: d.createdAt,
  };
}

// ===== 双持副本同步（D-23 真实性核心）：先写发起方（primaryStore），再写对方副本 =====
// 对方写失败 → 发起方保留并标 sync-pending（不静默丢，待人工/后续同步）
function syncMirrors(primaryStore, deal, mirrors = []) {
  for (const m of mirrors) {
    if (!m || m === primaryStore) continue;
    try {
      m.deals[deal.id] = JSON.parse(JSON.stringify(deal)); // 镜像复制（同一 deal id）
      m.persist();
    } catch {
      deal.syncPending = true;
      deal.log.push({ at: new Date().toISOString(), event: 'mirror sync failed (sync-pending)', by: 'wallet' });
    }
  }
}

// ===== 阅后即焚（failed 收尾）：证据内容清空，log 不留任何内容 =====
// 密文删除时机：推迟到委托方经 download 端点取回退款之后（api.js 内执行）——
// 若在 failed 即删密文，钱将无法解密退回委托方（D-20 ④ 优先）；取回即焚 = 托管随之终结
function burnAndFail(store, d, by, mirrors = []) {
  d.evidence = []; // 阅后即焚：证据内容清空
  d.hearing = null; // D-32：追问记录同样是交易材料，失败时一并清空（不进 record）
  d.state = 'failed';
  d.log.push({ at: new Date().toISOString(), event: 'evidence burned', by: 'wallet' });
  d.log.push({ at: new Date().toISOString(), event: 'failed', by });
  syncMirrors(store, d, mirrors); // 失败状态/焚毁同样同步双方副本
  store.persist();
}

// client（委托方/村民钱包）挂任务：存钱即加密 intake，只公开 sha256；可选经第三方 connector 发起（三道闸校验）
// contentBuffer（base64 解码后的字节）与 filePath 二选一（互斥校验在 api.js 层），
// 内存字节走 escrow.intakeBuffer，与路径 intake 复用同一条 escrow 逻辑。
// D-23：client = 挂单钱包的 walletId；signer = 挂单钱包（有则 client 签发布，log 记 clientSig）；test = 测试任务标记
export async function postQuest(store, { client, title, terms = '', faceValue, timeoutSec = 86400, filePath, contentBuffer = null, filename = null, connector = null, connectors = null, test = false, signer = null, designatedHero = null }) {
  client = reqNonEmptyString(client, 'client');
  title = reqNonEmptyString(title, 'title');
  faceValue = reqNonEmptyString(faceValue, 'faceValue'); // 面值 = 委托方自定义声明字符串（v0.1 不验证）
  // D-30：指定受托方（可选）。挂单时锁定，只有该钱包能承接；空 = 公开挂单。
  const reserved = designatedHero == null ? null : String(designatedHero).trim();
  if (reserved === '') throw new Error('designatedHero must be a wallet id or omitted (empty string is ambiguous)');
  if (reserved && reserved === client) throw new Error('designatedHero must be a different wallet than the client (a wallet cannot hire itself)');
  timeoutSec = timeoutSec == null ? 86400 : Number(timeoutSec);
  if (!Number.isFinite(timeoutSec) || timeoutSec <= 0) throw new Error('timeoutSec must be a finite number > 0 (Infinity/NaN/0 forbidden)');
  (connectors ?? new ConnectorRegistry(store.root)).assertAllowed(connector);
  let asset;
  try {
    asset = contentBuffer != null
      ? escrow.intakeBuffer(store.root, filename || 'file', contentBuffer) // base64 模式
      : escrow.intake(store.root, filePath);
  } catch (e) {
    throw friendlyFsError(e);
  }
  const id = newId();
  const deal = {
    id,
    title,
    client,            // 委托方钱包 walletId（D-23：认钱包不认人；名字看钱包 profile）
    hero: null,        // 受托方钱包 walletId，accept 时填
    designatedHero: reserved, // D-30：指定受托方（null = 公开挂单）；只有该钱包能承接
    asset,             // 钱文件 {kind:'file', name, sha256, size, ref}——进托管的只有钱，存入即加密；
                       // ref = 本笔任务自己的密文文件名（T9.9：同 sha256 可多次封印，独立开印，burn 不串号）
    faceValue,         // 委托方声明的面值（如 "100 图片币"），v0.1 未验证
    terms,             // 判定标准（自然语言或结构化文本）
    timeoutSec,
    connector,         // 第三方对接方 id（NFT-SPEC §5 三道闸管控）
    test: !!test,      // D-23 测试任务：record.real 恒 false，不计信誉
    state: 'posted',
    evidence: [],      // 双方提交的交易证据
    verdict: null,
    createdAt: new Date().toISOString(),
    log: [],
  };
  if (signer) deal.clientSig = walletSign(signer, dealSnapshot(deal)); // client 签发布（对快照）
  deal.log.push({ at: deal.createdAt, event: 'posted', by: client, ...(deal.clientSig ? { sig: deal.clientSig } : {}) });
  store.deals[id] = deal;
  store.persist();
  return deal;
}

// hero（勇者钱包）接单：责任确定——hero 字段写入即视为接受全部条款（QA-P1-4/P2-1/P2-2 三重校验，T3.5d 强度）
// D-23：接单时 deal 镜像复制进受托方钱包 store（mirrors=[hero 钱包 store]），hero 签接单（heroSig）；
// 同一钱包不能接自己挂的任务（hero walletId === client → 一句话拒绝，D-22 自卖自买在钱包层拦截）
export function acceptQuest(store, id, hero, opts = {}) {
  const { signer = null, mirrors = [] } = opts;
  const d = store.get(id);
  if (d.state !== 'posted') throw new Error(`deal ${id} not posted`);
  if (d.hero != null) throw new Error(`deal ${id} already accepted by ${d.hero} (hero cannot be replaced)`); // 偷单：第三方不得顶替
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
  d.hero = h;
  d.state = 'accepted';
  if (signer) d.heroSig = walletSign(signer, dealSnapshot(d)); // hero 签接单（对含 hero 字段的快照）
  d.log.push({ at: new Date().toISOString(), event: 'accepted', by: hero, ...(d.heroSig ? { sig: d.heroSig } : {}) });
  syncMirrors(store, d, mirrors); // 镜像进受托方钱包（此后双方各持副本）
  store.persist();
  return d;
}

// T10.3 放弃任务：hero（勇者钱包）accepted → posted，hero 置空，别人可接；
// 签名留痕（log 记 relinquished by hero + sig），双方副本同步（同步失败标 sync-pending）。
// 接单签名（heroSig）随放弃失效，从字段移除——原始接单签名仍留在 log 里。
export function relinquishQuest(store, id, hero, opts = {}) {
  const { signer = null, mirrors = [] } = opts;
  const d = store.get(id);
  if (d.state !== 'accepted') throw new Error(`deal ${id} not accepted (nothing to relinquish)`);
  if (typeof hero !== 'string' || hero.trim() === '') throw new Error('hero must be a non-empty string');
  const h = hero.trim();
  if (h !== d.hero) throw new Error(`only the current hero can relinquish (current hero: ${d.hero})`);
  delete d.heroSig; // 接单签名随放弃失效（原始签名留在 log）
  d.hero = null;
  d.state = 'posted';
  const sig = signer ? walletSign(signer, dealSnapshot(d)) : null; // 放弃签名留痕
  d.log.push({ at: new Date().toISOString(), event: 'relinquished by hero', by: h, ...(sig ? { sig } : {}) });
  syncMirrors(store, d, mirrors);
  store.persist();
  return d;
}

// 双方提交交易证据（文本/哈希/引用）；failed 时全部焚毁。
// D-23：同步写双方副本——先写发起方（store），再写对方（mirrors）
export function submitEvidence(store, id, party, content, opts = {}) {
  const d = store.get(id);
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not in evidence phase`);
  if (party !== d.client && party !== d.hero) throw new Error('party not in deal');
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
  const round = currentHearingRound(d);
  if (!round) throw new Error('现在没有等待答复的问题');
  if (Date.now() > Date.parse(round.deadline)) throw new Error('答复已超时，AI 将按现有材料裁定');
  if (party !== d.client && party !== d.hero) throw new Error('party not in deal');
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
import { createHash, randomBytes } from 'node:crypto';

export function buildRecord(deal) {
  return {
    dealId: deal.id,
    date: deal.verdict.at,
    title: deal.title,
    parties: [deal.client, deal.hero], // [委托方钱包, 受托方钱包]（walletId）
    asset: deal.asset,                 // 钱文件（托管的是钱，不是交易物）
    faceValue: deal.faceValue,         // 委托方声明的面值（v0.1 未验证）
    outcome: deal.verdict.outcome,
    ratio: deal.verdict.ratio ?? null,
    reason: deal.verdict.reason,
    rating: null,
    dispute: null,
    amlFlags: deal.verdict.amlFlags ?? [],
    amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
    // ===== D-23 修订增补（双签真实性）=====
    clientSig: deal.clientSig ?? null, // client 签发布
    heroSig: deal.heroSig ?? null,     // hero 签接单
    test: !!deal.test,                 // 测试任务：不计信誉，real 恒 false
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
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not settleable`);
  // QA-P1-1：裁决器校验（含注册存在性）前置——未注册/名字错时绝不写 'adjudicating'
  const adjudicator = getAdjudicator(adjudicatorName);
  let byLabel = adjudicatorName;
  if (adjudicatorName === 'manual') {
    const party = String(opts.party ?? '').trim();
    if (party !== d.client && party !== d.hero) throw new Error('only a deal party (client or hero) can adjudicate manually');
    adjudicator.validate(opts); // outcome 缺失/非法 → 一句话错误，状态未动
    byLabel = `manual:${party}`;
  }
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
  d.verdict = { ...verdict, adjudicator: byLabel, at: new Date().toISOString() };
  if (verdict.outcome === 'release') {
    d.state = 'settled'; // 钱仍加密托管，勇者经 download 端点解密取走
    d.log.push({ at: d.verdict.at, event: 'settled', by: byLabel });
    finalizeRecord(d, signers); // record 含双签 + 结算双方确认签名 + real/realLabel，recordHash 锁定全部
    syncMirrors(store, d, mirrors); // 结算结果同步双方副本
    store.persist();
  } else {
    d.log.push({ at: d.verdict.at, event: 'verdict refund', by: byLabel });
    burnAndFail(store, d, byLabel, mirrors);
  }
  return d;
}

// 兜底确定：任何人可对超时未裁决的任务执行退还（failed = 阅后即焚 + 钱退回委托方）。
// T10.3 取消语义：posted 且 caller = client 时无需等超时——立即退还（log 记 cancelled by client）；
// 其余情况（accepted/adjudicating、或非委托方触发）仍要求超时已过。
export function refundQuest(store, id, opts = {}) {
  const d = store.get(id);
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) throw new Error(`deal ${id} not refundable`);
  const isCancel = d.state === 'posted' && opts.caller != null && opts.caller === d.client;
  if (!isCancel) {
    const expiresAt = new Date(d.createdAt).getTime() + d.timeoutSec * 1000;
    if (Date.now() < expiresAt) throw new Error(`deal ${id} not timed out`);
  }
  const at = new Date().toISOString();
  d.verdict = isCancel
    ? { outcome: 'refund', reason: 'cancelled by client — nobody took the quest', adjudicator: 'client:cancel', at }
    : { outcome: 'refund', reason: 'timeout — fallback refund', adjudicator: 'fallback', at };
  d.log.push({ at, event: isCancel ? 'cancelled by client' : 'verdict refund', by: isCancel ? d.client : 'fallback:timeout' });
  burnAndFail(store, d, isCancel ? d.client : 'fallback:timeout', opts.mirrors ?? []);
  return d;
}
