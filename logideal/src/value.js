// 结构化面值（D-44）——判决要能算「合适数量」，轨道要能照着付。
//
// 形状（deal.value，随 deal-card / record 一起走）：
//   { kind: 'file' | 'coin' | 'token', amount: '<正整数>', unit: 'sat' | null, minConf: 1 | null }
//
// 三条硬规则（每条都要有测试）：
//   1. amount 永远是**整数字符串**，全链路不出现浮点。币的最小单位就是整数（聪、wei、分）。
//   2. file / token 是**不可拆**资产：amount 必须为 1，判决比例只能是 0 或 1。
//      "半幅画"、"半份文件" 不存在，核心当场拒，不让轨道去猜怎么切。
//   3. coin 是**可拆**资产：必须带 unit；部分放行时按比例向下取整（宁可少付，不可多付）。
//
// 兼容：没有 value 的老卡/老数据按 { kind:'file', amount:'1' } 处理——现有单子托管的
// 确实就是一份文件，这个默认值是事实，不是猜测。

const KINDS = ['file', 'coin', 'token'];
const INDIVISIBLE = new Set(['file', 'token']);

export function isDivisible(kind) {
  return kind === 'coin';
}

function normalizeAmount(raw) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw)) throw new Error('value.amount must be a positive integer (no decimals, no floats)');
    raw = String(raw);
  }
  if (typeof raw !== 'string') throw new Error('value.amount must be a positive integer string (e.g. "100000")');
  const s = raw.trim();
  if (!/^[0-9]+$/.test(s)) throw new Error(`value.amount must contain digits only (got ${JSON.stringify(raw)})`);
  const n = BigInt(s);
  if (n <= 0n) throw new Error('value.amount must be greater than 0');
  return n.toString();
}

// 入参可以是 undefined（老卡）或对象；返回规范化后的新对象，绝不改调用方。
export function normalizeValue(input) {
  if (input == null) return { kind: 'file', amount: '1', unit: null, minConf: null };
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('value must be an object like {kind:"coin", amount:"100000", unit:"sat"}');
  }
  const kind = String(input.kind ?? '').trim();
  if (!KINDS.includes(kind)) {
    throw new Error(`value.kind must be one of ${KINDS.join('/')} (got ${JSON.stringify(input.kind)})`);
  }
  const amount = normalizeAmount(input.amount);
  if (INDIVISIBLE.has(kind) && amount !== '1') {
    throw new Error(`value.kind=${kind} is indivisible: amount must be 1 (got ${amount}); use kind:"coin" for divisible money`);
  }
  let unit = input.unit ?? null;
  if (unit != null) {
    if (typeof unit !== 'string' || unit.trim() === '') throw new Error('value.unit must be a non-empty string or null');
    unit = unit.trim();
    if (unit.length > 16) throw new Error('value.unit is too long (max 16 chars)');
  }
  if (kind === 'coin' && !unit) throw new Error('value.kind=coin requires a unit (e.g. "sat", "USDT")');
  if (kind !== 'coin' && unit) throw new Error(`value.kind=${kind} must not carry a unit (only coin is divisible)`);

  let minConf = input.minConf ?? null;
  if (kind !== 'coin') {
    if (minConf != null) throw new Error('value.minConf only applies to kind=coin');
  } else if (minConf == null) {
    minConf = 1; // 0 确认可被 RBF 替换，默认不认
  } else {
    if (!Number.isInteger(minConf) || minConf < 0) throw new Error('value.minConf must be an integer >= 0');
  }
  return { kind, amount, unit, minConf };
}

// 判决比例 → 实际应放行的金额（整数字符串）。不可拆资产的比例只能是 0 或 1。
export function releaseAmount(value, ratio) {
  const v = normalizeValue(value);
  const r = ratio == null ? 1 : Number(ratio);
  if (!Number.isFinite(r) || r < 0 || r > 1) {
    throw new Error(`verdict.ratio must be a number between 0 and 1 (got ${JSON.stringify(ratio)})`);
  }
  if (!isDivisible(v.kind)) {
    if (r !== 0 && r !== 1) {
      throw new Error(`${v.kind} asset is indivisible: verdict.ratio must be 0 or 1 (got ${r})`);
    }
    return r === 1 ? v.amount : '0';
  }
  if (r === 0) return '0';
  if (r === 1) return v.amount;
  // 精确十进制定点，避免 0.1+0.2 那类浮点噪声；向下取整 = 绝不超付。
  let s = String(r);
  if (s.includes('e') || s.includes('E')) s = r.toFixed(18).replace(/0+$/, '').replace(/\.$/, '');
  const [intPart, fracPart = ''] = s.split('.');
  const den = 10n ** BigInt(fracPart.length);
  const num = BigInt(intPart + fracPart);
  const out = (BigInt(v.amount) * num) / den;
  if (out === 0n) throw new Error('verdict.ratio is too small: the payable amount rounds down to 0');
  return out.toString();
}

// 给人看的一行（回执、UI 用）。金额永远是原始最小单位，别在这里换汇。
export function describeValue(value) {
  const v = normalizeValue(value);
  if (v.kind === 'coin') return `${v.amount} ${v.unit}`;
  return v.amount === '1' ? `1 份（${v.kind}）` : `${v.amount} 份（${v.kind}）`;
}

export function sameValue(a, b) {
  const va = normalizeValue(a);
  const vb = normalizeValue(b);
  return va.kind === vb.kind && va.amount === vb.amount && va.unit === vb.unit && va.minConf === vb.minConf;
}
