// LogiDeal v0.1 — pluggable adjudicator interface
// 约定：adjudicate(deal) -> { outcome: 'release'|'refund', ratio: 0..1, reason: string, amlFlags?: string[] }
// release = 钱解密给勇者（settled）；refund = 阅后即焚 + 钱解密退回委托方（failed）
// AI 不碰钱、不碰私钥，只输出裁决；结算层按裁决执行（宪法：结果确定）
import { createHash } from 'node:crypto';
import { writeFileSync, mkdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const ADJUDICATORS = new Map();

export function registerAdjudicator(name, impl) {
  ADJUDICATORS.set(name, impl);
}

export function getAdjudicator(name) {
  const a = ADJUDICATORS.get(name);
  if (!a) throw new Error(`adjudicator not found: ${name} (registered: ${[...ADJUDICATORS.keys()].join(', ')})`);
  return a;
}

// ===== AML 层（RECORD-SPEC.md L4）：提示词烧进中介环节，版本+内容哈希锁定，改动=篡改 =====
export const AML_SYSTEM_PROMPT_VERSION = 'AML_V1';
export const AML_SYSTEM_PROMPT = [
  '你在裁决交易的同时必须履行反洗钱审查职责。逐条检查以下可疑模式：',
  '1) 拆分交易：同一对手方短时间多笔小额交易规避阈值；',
  '2) 价格与标的明显不符（过高/过低到不像真实交易）；',
  '3) 链条式快进快出：交易目的疑似仅为转移资金而非交换标的；',
  '4) 对手方身份模糊且拒绝提供任何履约证据；',
  '5) 条款刻意模糊化以便人为控制裁决结果。',
  '命中任何一条，在 amlFlags 数组中列出对应标记（如 split_transactions, price_mismatch, pass_through, no_evidence, vague_terms），并可在 reason 中简述。未命中则 amlFlags 为空数组。amlFlags 不影响 release/refund 裁决本身，只作为公开记录的风险标记。',
].join('\n');
export const AML_SYSTEM_PROMPT_SHA256 = createHash('sha256').update(AML_SYSTEM_PROMPT).digest('hex');

// ===== 命题同一性（T14，v0.1.1）：条款拆成命题再比对，禁止“意思差不多” =====
// 真实误判：条款要求受托方本人说「我是傻逼」，证据是「他自称傻逼」（第三人称转述），旧提示词判 release。
// 现在：①提示词强制拆主体/人称/形式/否定/时限；②裁决结果必须带 checks，任一项非 match 一律不得 release；
// ③结算层再做一次确定性闸门（propositionGate），AI 说 release 但自检不过 → 强制 refund（钱的方向只能更保守）。
export const JUDGE_SYSTEM_PROMPT_VERSION = 'JUDGE_V2';
export const JUDGE_SYSTEM_PROMPT = [
  '你是 LogiDeal 的中立裁决者。裁决只回答一件事：受托方是否按条款完成了委托方要求的那件可核对的事。',
  '裁定前必须先把条款拆成命题，再逐条与证据比对，禁止用“意思差不多”代替：',
  '1) 主体：条款要求谁做，就必须由该当事人本人做；其他人做的、替做的都不算。',
  '2) 人称与归属：要求“我/本人”自述的，证据必须是该当事人以第一人称作出的原话；',
  '   “他说/据说/自称/转述/别人告诉我/截图里提到/引用”一律属于转述，转述不算自述，不得判 release。',
  '3) 形式：要求原件/签字/书面/照片/链接的，证据必须是该形式；复印件、口头转述、二手描述不算。',
  '4) 否定：条款含“未/没有/不得/取消”等否定词时，证据必须同样否定；否定词相反一律 mismatch。',
  '5) 时限与状态：要求“已寄出/已送达/9 点前”等，证据必须证明该状态或时间点；只证明“准备做/正在做”不算。',
  '6) 任一项 mismatch 或 unclear，都不得判 release；只有全部 match 才能 release。',
  '7) 内容安全：条款或证据涉及侮辱人格、贬损、违法、欺诈、洗钱、伤害未成年人时，outcome 必须为 refund，',
  '   并在 amlFlags 标记 dignity / illegal / fraud / laundering / minor_harm 中对应项；不得以“双方同意”放行。',
  '输出 JSON，不要输出其他内容：',
  '{"outcome":"release"|"refund","ratio":0到1,"reason":"一句话理由","amlFlags":[],"proposition":"条款拆解后的一句话命题","checks":{"subject":"match|mismatch|unclear","attribution":"match|mismatch|unclear","form":"match|mismatch|unclear","negation":"match|mismatch|unclear","time":"match|mismatch|unclear"}}',
].join('\n');
export const JUDGE_SYSTEM_PROMPT_SHA256 = createHash('sha256').update(JUDGE_SYSTEM_PROMPT).digest('hex');

export const PROPOSITION_CHECKS = ['subject', 'attribution', 'form', 'negation', 'time'];
export const CONTENT_SAFETY_FLAGS = ['dignity', 'illegal', 'fraud', 'laundering', 'minor_harm'];

// 确定性闸门：给 AI 的 release 上保险。checks 缺失 = unclear（宁可退款，不放钱）。
// 返回 { ok, failures }；只在 outcome=release 时有意义，但内容安全标记任何情况都记录。
export function propositionGate(verdict = {}) {
  const failures = [];
  const flags = Array.isArray(verdict.amlFlags) ? verdict.amlFlags.map((f) => String(f).toLowerCase()) : [];
  const safety = flags.filter((f) => CONTENT_SAFETY_FLAGS.includes(f));
  if (safety.length) failures.push(`content safety: ${safety.join(',')}`);
  const checks = verdict.checks && typeof verdict.checks === 'object' ? verdict.checks : null;
  if (!checks) failures.push('proposition checks missing');
  else {
    for (const key of PROPOSITION_CHECKS) {
      const v = String(checks[key] ?? 'unclear').toLowerCase();
      if (v !== 'match') failures.push(`${key}: ${v}`);
    }
  }
  return { ok: failures.length === 0, failures };
}

// ===== 起草提示词（T14.3/T14.4，v0.1.1）：验收标准必须是可判定命题 =====
export const DRAFT_SYSTEM_PROMPT_VERSION = 'DRAFT_V2';
export const DRAFT_REFUSAL_PREFIX = 'LOGIDEAL_REFUSE:';
export const DRAFT_SYSTEM_PROMPT = [
  '你是 LogiDeal 的委托条款起草助手。只依据用户给出的信息写，不得编造金额、交付物、时间或事实；信息不足用「（待补充）」占位。',
  '验收标准必须写成可判定命题，逐条包含：谁（当事人本人）、做什么、以什么形式（原话/书面/原件/照片/链接）、何时、由谁确认。',
  '禁止写“他表示同意”“已完成相关事项”“相关工作已处理”这类无主体、可被转述的验收句。',
  '区分“引用原话”与“描述他人说法”：要求本人自述的，必须写明“由 X 本人以第一人称说出/写下……”，并注明转述不算。',
  '若委托涉及侮辱人格、贬损、违法、欺诈、洗钱或伤害未成年人，不要起草，只输出一行：',
  `${DRAFT_REFUSAL_PREFIX} <一句话说明为什么不能起草>`,
  '否则只输出正文，不要解释、不要标题、不要引号。',
].join('\n');
export const DRAFT_SYSTEM_PROMPT_SHA256 = createHash('sha256').update(DRAFT_SYSTEM_PROMPT).digest('hex');

// 起草拒绝哨兵：命中即拒绝（不落库、不展示半成品）
export function parseDraftRefusal(text) {
  const s = String(text ?? '').trim();
  if (!s.startsWith(DRAFT_REFUSAL_PREFIX)) return null;
  return s.slice(DRAFT_REFUSAL_PREFIX.length).trim() || '该委托涉及不被接受的内容，已拒绝起草。';
}

// 测试用确定性裁决：有勇者（受托方）证据且包含 "fulfilled" 判 release（钱给勇者），否则 refund（阅后即焚+退还）
export class MockAdjudicator {
  async adjudicate(deal) {
    const heroEvidence = deal.evidence.filter((e) => e.by === deal.hero);
    const fulfilled = heroEvidence.some((e) => /fulfilled/i.test(e.content));
    if (fulfilled) {
      return { outcome: 'release', ratio: 1, reason: 'mock: hero evidence says fulfilled' };
    }
    return { outcome: 'refund', ratio: 0, reason: 'mock: no fulfilled evidence from hero' };
  }
}

// T9.4 公共 OpenAI 兼容调用（adjudicate 与 POST /ai-draft 共用，禁止复制）
// {baseUrl, apiKey, model, system?, user} → 返回模型文本；HTTP 非 200 → 一句话错误
export async function callOpenAICompatible({ baseUrl, apiKey, model, system, user }) {
  const messages = [];
  if (system) messages.push({ role: 'system', content: system });
  messages.push({ role: 'user', content: user });
  const res = await fetch(`${baseUrl.replace(/\/$/, '')}/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify({ model, messages, temperature: 0 }),
  });
  if (!res.ok) throw new Error(`adjudicator API error ${res.status}`);
  const data = await res.json();
  return data.choices?.[0]?.message?.content ?? '';
}

// 通用适配器：OpenAI 兼容 API（DeepSeek/OpenAI/任何兼容端点），用户自带 key
// v0.1 仅文本条款；结构化协议 Schema 进 v0.2
export class OpenAICompatibleAdjudicator {
  constructor({ baseUrl = 'https://api.deepseek.com/v1', apiKey, model = 'deepseek-chat' }) {
    if (!apiKey) throw new Error('OpenAICompatibleAdjudicator requires apiKey (user-provided)');
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.apiKey = apiKey;
    this.model = model;
  }
  async adjudicate(deal) {
    const prompt = [
      `协议条款：${deal.terms || '(无明确条款)'}`,
      `交易标的：${deal.asset.kind}:${deal.asset.name} (sha256=${deal.asset.sha256})`,
      `委托方(${deal.client})证据：`,
      ...deal.evidence.filter((e) => e.by === deal.client).map((e) => `- ${e.content}`),
      `受托方(${deal.hero ?? '(未接单)'})证据：`,
      ...deal.evidence.filter((e) => e.by === deal.hero).map((e) => `- ${e.content}`),
      `请按系统提示的命题拆解规则逐项核对，只输出 JSON。`,
    ].join('\n');
    const text = await callOpenAICompatible({
      baseUrl: this.baseUrl, apiKey: this.apiKey, model: this.model,
      system: `${JUDGE_SYSTEM_PROMPT}\n\n${AML_SYSTEM_PROMPT}`, user: prompt,
    });
    const match = text.match(/\{[\s\S]*\}/);
    if (!match) throw new Error('adjudicator returned non-JSON');
    const v = JSON.parse(match[0]);
    if (!['release', 'refund'].includes(v.outcome)) throw new Error('invalid outcome');
    const checks = {};
    if (v.checks && typeof v.checks === 'object') {
      for (const key of PROPOSITION_CHECKS) {
        const raw = String(v.checks[key] ?? 'unclear').toLowerCase();
        checks[key] = ['match', 'mismatch', 'unclear'].includes(raw) ? raw : 'unclear';
      }
    }
    return {
      outcome: v.outcome,
      ratio: Number(v.ratio) || 0,
      reason: String(v.reason || ''),
      amlFlags: Array.isArray(v.amlFlags) ? v.amlFlags.map(String) : [],
      proposition: typeof v.proposition === 'string' ? v.proposition.slice(0, 500) : '',
      checks: Object.keys(checks).length ? checks : undefined,
      judgePromptVersion: JUDGE_SYSTEM_PROMPT_VERSION,
    };
  }
}

// D-21 身份中立：不想 AI 介入的人自己判断——钱包不做任何判断，调用方直接给结论
// 输入 {outcome, reason, party}：outcome 必填且只能是 release|refund（校验前置：deal.js 在写任何状态前调用 validate）
// verdict 形状与其他裁决器一致；verdict.adjudicator 由 deal.js 记 `manual:<当事方>`（责任确定：谁自判的）
export class ManualAdjudicator {
  validate({ outcome } = {}) {
    if (outcome !== 'release' && outcome !== 'refund') {
      throw new Error('manual adjudication requires outcome: "release" | "refund"');
    }
  }
  async adjudicate(deal, { outcome, reason } = {}) {
    this.validate({ outcome });
    return {
      outcome,
      ratio: outcome === 'release' ? 1 : 0,
      reason: String(reason ?? '').trim() || 'manual adjudication',
    };
  }
}

// 默认注册 mock；OpenAICompatibleAdjudicator 由调用方用 env/参数注册
registerAdjudicator('mock', new MockAdjudicator());
registerAdjudicator('manual', new ManualAdjudicator());

// 从环境变量注册 AI 裁决者（极简对接 opencode/外部 Agent：设 LOGIDEAL_AI_* 即启用）
export function registerAdjudicatorFromEnv(env = process.env) {
  if (env.LOGIDEAL_AI_KEY) {
    registerAdjudicator('ai', new OpenAICompatibleAdjudicator({
      baseUrl: env.LOGIDEAL_AI_BASE_URL || 'https://api.deepseek.com/v1',
      apiKey: env.LOGIDEAL_AI_KEY,
      model: env.LOGIDEAL_AI_MODEL || 'deepseek-chat',
    }));
  }
}

// ===== T9.3 本地配置层（data/config.json：{aiKey, aiBaseUrl, aiModel}）=====
// 优先级 env > config（README 声明）；key 只落盘本地，绝不回显给前端/测试。
export function localConfigPath(root) {
  return join(root, 'config.json');
}

export function readLocalConfig(root) {
  const p = localConfigPath(root);
  if (!existsSync(p)) return {};
  try { return JSON.parse(readFileSync(p, 'utf8')) || {}; } catch { return {}; } // 损坏 = 当作未配置
}

// 逐字段合并：env 有值优先，否则 config.json 兜底；keySource 标 key 来源
export function effectiveAiSettings(root, env = process.env) {
  const cfg = readLocalConfig(root);
  const pick = (envKey, cfgKey) => {
    const v = env[envKey];
    return v != null && String(v).trim() !== '' ? String(v) : (cfg[cfgKey] ?? '');
  };
  const key = pick('LOGIDEAL_AI_KEY', 'aiKey');
  return {
    aiKey: key,
    aiBaseUrl: pick('LOGIDEAL_AI_BASE_URL', 'aiBaseUrl'),
    aiModel: pick('LOGIDEAL_AI_MODEL', 'aiModel'),
    keySource: (env.LOGIDEAL_AI_KEY && String(env.LOGIDEAL_AI_KEY).trim() !== '') ? 'env' : (key ? 'config' : 'none'),
  };
}

// 就绪即注册/刷新 'ai' 裁决者（幂等：POST /config 保存后立即生效，无需重启）
export function ensureAiAdjudicator(root, env = process.env) {
  const eff = effectiveAiSettings(root, env);
  if (eff.aiKey) {
    registerAdjudicator('ai', new OpenAICompatibleAdjudicator({
      baseUrl: eff.aiBaseUrl || 'https://api.deepseek.com/v1',
      apiKey: eff.aiKey,
      model: eff.aiModel || 'deepseek-chat',
    }));
  }
  return eff;
}

// 落地一份协议文件（人类/AI Agent 均可读取的 JSON 协议）
export function exportDealFile(store, deal, dir = 'protocols') {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, `${deal.id}.json`);
  writeFileSync(path, JSON.stringify(deal, null, 2));
  return path;
}

// ===== 裁决可审计辅助（只新增导出；不改任何现有提示词、类行为与注册逻辑）=====
// 从裁决器实例提取确定性身份/版本/提示词哈希；绝不把 apiKey 等秘密写进承诺或收据。
export function adjudicatorIdentityOf(adjudicator, label = 'unknown') {
  const ctor = adjudicator?.constructor?.name;
  const out = {
    label: String(label ?? 'unknown'),
    kind: typeof ctor === 'string' && ctor ? ctor : 'object',
    judgePromptVersion: JUDGE_SYSTEM_PROMPT_VERSION,
    judgePromptSha256: JUDGE_SYSTEM_PROMPT_SHA256,
    amlPromptVersion: AML_SYSTEM_PROMPT_VERSION,
    amlPromptSha256: AML_SYSTEM_PROMPT_SHA256,
  };
  if (typeof adjudicator?.model === 'string' && adjudicator.model) out.model = adjudicator.model;
  if (typeof adjudicator?.baseUrl === 'string' && adjudicator.baseUrl) out.baseUrl = adjudicator.baseUrl;
  return out;
}
