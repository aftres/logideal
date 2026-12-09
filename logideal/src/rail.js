// 资产轨道插件（D-40）——核心只出裁决，钱由轨道负责。
//
// 契约（这一节是"接口"的全部含义，改它等于改产品边界）：
//   1. 核心只在「判决放行」那一刻调用 release / refund，并且**只**把裁决交出去。
//   2. 轨道不得反过来读核心内部状态来自行判断该不该放行——该不该放行是裁决的事。
//   3. 轨道失败 = 放行失败。核心必须回滚，绝不能出现"记录已结算、钱没动"的状态。
//   4. 轨道可以完全不懂密码学（manual），也可以完全在外（outsourced），核心不关心。
//
// 一条轨道的形状：
//   { label, capabilities(), lock(ctx), release(ctx), refund(ctx), status?(ctx), verify?(ctx, receipt) }
//   ctx = { deal, verdict?, amount?, store }
//   amount 是核核算好的「应放行金额」（整数字符串，最小单位）；轨道必须照它执行，
//   不得自己从 faceValue 猜。lock/release/refund 可同步可异步，返回值 { ref?, receipt?, public? } 全部可选。

import { stampReceipt } from './receipt.js';

const RAILS = new Map();

export function registerRail(name, impl) {
  if (typeof name !== 'string' || !name.trim()) throw new Error('rail name must be a non-empty string');
  for (const fn of ['lock', 'release', 'refund', 'capabilities']) {
    if (typeof impl?.[fn] !== 'function') throw new Error(`rail ${name} must implement ${fn}()`);
  }
  if (RAILS.has(name)) throw new Error(`rail already registered: ${name} (refusing to replace silently)`);
  RAILS.set(name, { name, label: impl.label || name, ...impl });
}

export function getRail(name = 'file') {
  const r = RAILS.get(name);
  if (!r) throw new Error(`rail not found: ${name} (registered: ${[...RAILS.keys()].join(', ') || 'none'})`);
  return r;
}

// 界面照实显示用：escrow 是否真托管、托管人是谁。这一栏不许美化。
export function listRails() {
  return [...RAILS.values()].map((r) => ({ name: r.name, label: r.label, capabilities: r.capabilities() }));
}

async function call(railName, method, ctx) {
  const rail = getRail(railName);
  try {
    const out = await rail[method](ctx);
    if (out && out.receipt) {
      const phase = method === 'lock' ? 'lock' : method;
      const amount = method === 'lock'
        ? (ctx?.deal?.value?.amount ?? '1')
        : (ctx?.amount ?? ctx?.deal?.value?.amount ?? '1');
      out.receipt = stampReceipt(out.receipt, {
        rail: rail.name,
        phase,
        dealId: ctx?.deal?.id,
        amount,
        unit: ctx?.deal?.value?.unit ?? null,
        at: ctx?.deal?.verdict?.at ?? null,
      });
    } else if (method === 'release' || method === 'refund') {
      // 收据闭环（D-51）：没有回执就没有「凭什么说」。放行/退款必须留下可核对的回执，
      // 否则宁可报错，也不让一张没有证据的结算流到对方机器。
      throw new Error(`rail ${rail.name}.${method} returned no ${method} receipt`);
    }
    return out;
  } catch (e) {
    const err = new Error(`rail ${rail.name}.${method} failed: ${e.message}`);
    err.rail = rail.name;
    err.railMethod = method;
    err.cause = e;
    throw err;
  }
}

export const railLock = (name, ctx) => call(name, 'lock', ctx);
export const railRelease = (name, ctx) => call(name, 'release', ctx);
export const railRefund = (name, ctx) => call(name, 'refund', ctx);

// ===== 可选钩子（D-52）=====
// 轨道是插件，核心不知道具体链；下面这些钩子只传通用上下文，具体做什么由插件决定。
// 没有实现这个钩子的轨道照旧工作（file/manual 都不需要）。
async function optional(railName, method, ctx, { required = false } = {}) {
  const rail = getRail(railName);
  if (typeof rail[method] !== 'function') {
    if (required) throw new Error(`rail ${rail.name} does not implement ${method}()`);
    return null;
  }
  try {
    return await rail[method](ctx);
  } catch (e) {
    const err = new Error(`rail ${rail.name}.${method} failed: ${e.message}`);
    err.rail = rail.name;
    err.railMethod = method;
    err.cause = e;
    throw err;
  }
}

export const railAfterAccept = (name, ctx) => optional(name, 'afterAccept', ctx);
export const railOnDealCard = (name, ctx) => optional(name, 'onDealCard', ctx);
export const railOnAcceptCard = (name, ctx) => optional(name, 'onAcceptCard', ctx);
export const railFund = (name, ctx) => optional(name, 'fund', ctx, { required: true });
export const railImportPresign = (name, ctx) => optional(name, 'importPresign', ctx, { required: true });
export const railSignRefund = (name, ctx) => optional(name, 'signRefund', ctx, { required: true });
export const railOnVerdict = (name, ctx) => optional(name, 'onVerdict', ctx);

// 链上核验回执必须带通用字段（v/rail/phase/amount/unit/proof），并只允许凭 txid 声明 executable。
export async function railVerifyExecution(name, ctx) {
  const out = await optional(name, 'verifyExecution', ctx, { required: true });
  if (out?.receipt) {
    out.receipt = stampReceipt(out.receipt, {
      rail: name,
      phase: out.phase,
      dealId: ctx?.deal?.id,
      amount: out.receipt.amount ?? ctx?.deal?.value?.amount ?? '0',
      unit: out.receipt.unit ?? ctx?.deal?.value?.unit ?? null,
    });
  }
  return out;
}

// 同步变体：接单、卡片导入、裁决卡导入都是同步路径（签名/派生全是本机同步运算）。
function optionalSync(railName, method, ctx, { required = false } = {}) {
  const rail = getRail(railName);
  if (typeof rail[method] !== 'function') {
    if (required) throw new Error(`rail ${rail.name} does not implement ${method}()`);
    return null;
  }
  try {
    return rail[method](ctx);
  } catch (e) {
    const err = new Error(`rail ${rail.name}.${method} failed: ${e.message}`);
    err.rail = rail.name;
    err.railMethod = method;
    err.cause = e;
    throw err;
  }
}

export const railAfterAcceptSync = (name, ctx) => optionalSync(name, 'afterAccept', ctx);
export const railOnDealCardSync = (name, ctx) => optionalSync(name, 'onDealCard', ctx);
export const railOnAcceptCardSync = (name, ctx) => optionalSync(name, 'onAcceptCard', ctx);
export const railImportPresignSync = (name, ctx) => optionalSync(name, 'importPresign', ctx, { required: true });
export const railSignRefundSync = (name, ctx) => optionalSync(name, 'signRefund', ctx, { required: true });
export const railOnVerdictSync = (name, ctx) => optionalSync(name, 'onVerdict', ctx);

// ===== 内置 1：file —— v0.1 的本地文件托管（现有行为，逐字节不变）=====
// 钱在本机加密存放，裁决放行后由 hero 经 download 端点解密取走；轨道本身不搬字节。
registerRail('file', {
  label: '本地文件托管',
  capabilities: () => ({
    escrow: true, atomic: false, custodian: 'self', requiresOnline: false,
    note: '资产加密存放在委托方电脑上，仅本机可取；跨机需配合传输插件',
  }),
  lock: ({ deal }) => ({
    ref: deal.asset?.ref ?? null,
    receipt: {
      kind: 'file-locked',
      sha256: deal.asset?.sha256 ?? null,
      size: deal.asset?.size ?? null,
      note: '密文已在本机封印；回执只证明托管了什么，不证明资产已经移动',
    },
  }),
  release: async ({ deal, amount }) => ({
    ref: deal.asset?.ref ?? null,
    receipt: {
      kind: 'file-custody',
      sha256: deal.asset?.sha256 ?? null,
      claimableBy: deal.hero,
      claim: 'hero 用 download 端点解密取走，取走即焚',
      executable: false,
      note: '这是放行授权与领取凭证；真正“钱动了”发生在 hero 解密取走时，回执不冒充链上事实',
      // D-44：文件类不可拆，应放行数量恒为 1；写进回执是让收款方能核对，不是让轨道重算
      amount: amount ?? deal.value?.amount ?? '1',
    },
  }),
  refund: async ({ deal }) => ({
    ref: deal.asset?.ref ?? null,
    receipt: { kind: 'file-refund', sha256: deal.asset?.sha256 ?? null, refundedTo: deal.client },
  }),
});

// ===== 内置 2：manual —— 线下人工结算 =====
// 资产从不进入本软件。裁决放行只产生"付款指引"，由人执行后双方各自声明。
// 诚实边界：这条轨道没有任何执行力，"已付"是声明，不是事实。
registerRail('manual', {
  label: '线下人工结算',
  capabilities: () => ({
    escrow: false, atomic: false, custodian: 'none', requiresOnline: false,
    note: '资产不经本软件保管，放行仅产生付款指引；是否已付以双方声明为准，软件无法核实',
  }),
  lock: () => ({
    ref: null,
    receipt: { kind: 'manual-no-escrow', executable: false, note: '资产从未进入本软件，没有可核对的托管摘要' },
  }),
  release: async ({ deal, verdict, amount }) => {
    const v = deal.value ?? { kind: 'file', amount: '1', unit: null };
    const human = v.kind === 'coin' ? `${amount ?? v.amount} ${v.unit}` : (deal.faceValue || amount || v.amount);
    return {
      ref: `manual:${verdict?.at ?? deal.id}`,
      receipt: {
        kind: 'manual-instruction',
        pay: human,          // 人看的金额：币类用核核算好的数量，其余沿用委托方声明
        payAmount: amount ?? v.amount,
        kindOfValue: v.kind,
        unit: v.unit ?? null,
        to: deal.hero,
        memo: deal.id,
        settledAt: verdict?.at ?? null,
        executable: false,
        note: '线下人工付款指令，不是付款事实；软件无法核实是否已付',
      },
      public: { instruction: `向 ${deal.hero} 支付 ${human}，备注 ${deal.id}` },
    };
  },
  refund: async ({ deal, verdict }) => ({
    ref: `manual:${verdict?.at ?? deal.id}`,
    receipt: {
      kind: 'manual-refund',
      party: deal.client,
      note: '资产本就未托管，无需退还',
      executable: false,
      settledAt: verdict?.at ?? null,
    },
  }),
});

// ===== 测试用轨道不放在这里 =====
// 生产代码只带「能真正交付资产」的轨道。记录轨道、必失败轨道写在 test/rail.js 里，
// 用上面同一个 registerRail() 注册——这本身也是对"插件接口够不够用"的检验。

