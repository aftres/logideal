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
      AML_SYSTEM_PROMPT,
      `你是 LogiDeal 交易的中立裁决者。只依据以下材料输出 JSON，不要输出其他内容。`,
      `协议条款：${deal.terms || '(无明确条款)'}`,
      `交易标的：${deal.asset.kind}:${deal.asset.name} (sha256=${deal.asset.sha256})`,
      `委托方(${deal.client})证据：`,
      ...deal.evidence.filter((e) => e.by === deal.client).map((e) => `- ${e.content}`),
      `受托方(${deal.hero ?? '(未接单)'})证据：`,
      ...deal.evidence.filter((e) => e.by === deal.hero).map((e) => `- ${e.content}`),
      `输出格式：{"outcome":"release"|"refund","ratio":0到1的数字,"reason":"一句话理由","amlFlags":["可疑模式标记数组，未命中为空"]}`,
    ].join('\n');
    const text = await callOpenAICompatible({
      baseUrl: this.baseUrl, apiKey: this.apiKey, model: this.model,
      system: AML_SYSTEM_PROMPT, user: prompt,
    });
    const match = text.match(/\{[\s\S]*\}/);
    if (!match) throw new Error('adjudicator returned non-JSON');
    const v = JSON.parse(match[0]);
    if (!['release', 'refund'].includes(v.outcome)) throw new Error('invalid outcome');
    return {
      outcome: v.outcome,
      ratio: Number(v.ratio) || 0,
      reason: String(v.reason || ''),
      amlFlags: Array.isArray(v.amlFlags) ? v.amlFlags.map(String) : [],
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
