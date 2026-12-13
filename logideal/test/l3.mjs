// L3 实跑用的极薄客户端——只调本机已经暴露的 REST 端点，不碰核心、不读写数据目录。
// 存在理由：卡片是一大段带引号的 JSON，用 curl 在 Windows/Linux 两边转义必然出错。
// 用法（两台机器上完全一样，只是 BASE 不同）：
//   node test/l3.mjs init <名字>
//   node test/l3.mjs pair                        → 打印本机名片（复制给对方）
//   node test/l3.mjs import <文件>                → 导入对方给的一段卡片文本（文件内容或卡片字符串）
//   node test/l3.mjs post <标题> <面值> <文件绝对路径> [条款]
//   node test/l3.mjs accept <单号>
//   node test/l3.mjs evidence <单号> <证明文字>
//   node test/l3.mjs settle <单号> [release|refund]
//   node test/l3.mjs export <单号> <deal|file|accept|evidence|deliver|objection|verdict|confirm|coin-presign>
//   node test/l3.mjs show <单号>
//   node test/l3.mjs list
//   node test/l3.mjs rails
//   node test/l3.mjs version                     → 打印本机版本与协议号（两边必须完全一致）
// 环境变量：L3_BASE=http://127.0.0.1:8787  L3_WALLET=<钱包名或 walletId>（不设则用默认身份）

import { readFileSync, writeFileSync } from 'node:fs';

const BASE = String(process.env.L3_BASE || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const WALLET = process.env.L3_WALLET || null;

function fail(msg) {
  console.error(`\n[失败] ${msg}\n`);
  process.exit(1);
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(BASE + path, {
      method,
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    fail(`连不上 ${BASE}（服务没启动？）: ${e.message}`);
  }
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
  if (!res.ok) fail(`${method} ${path} → ${res.status}: ${data?.error || text.slice(0, 300)}`);
  return data;
}

const withWallet = (extra = {}) => (WALLET ? { ...extra, wallet: WALLET } : extra);

// 单号：允许用 8 位前缀（人念得出来），前缀不唯一即报错
async function resolveId(short) {
  const deals = await api('GET', '/deals');
  const list = Array.isArray(deals) ? deals : deals.deals || [];
  const hit = list.filter((d) => d.id === short || d.id.startsWith(short));
  if (hit.length === 1) return hit[0].id;
  if (hit.length === 0) fail(`没有单号以 ${short} 开头的单`);
  fail(`单号前缀 ${short} 不唯一：${hit.map((d) => d.id).join(', ')}`);
}

const [cmd, ...args] = process.argv.slice(2);
if (!cmd) {
  console.log('命令：init | pair | import | post | accept | evidence | settle | export | show | list | rails | version');
  process.exit(0);
}

try {
  if (cmd === 'init') {
    const name = args[0] || 'me';
    const existing = await api('GET', '/wallets');
    const list = Array.isArray(existing) ? existing : existing.wallets || [];
    const hit = list.find((w) => w.name === name);
    if (hit) {
      console.log(`钱包已存在：${hit.name}  ${hit.walletId}`);
    } else {
      const w = await api('POST', '/wallets', { name });
      console.log(`钱包已建：${w.name}  ${w.walletId}`);
    }
  } else if (cmd === 'pair') {
    const r = await api('GET', `/peers/card${WALLET ? `?wallet=${encodeURIComponent(WALLET)}` : ''}`);
    console.log(r.card);
  } else if (cmd === 'import') {
    const src = args[0];
    if (!src) fail('用法：import <文件路径>（文件里是一段卡片 JSON）');
    const raw = readFileSync(src, 'utf8').replace(/^\uFEFF/, '').trim();
    const r = await api('POST', '/deals/import', withWallet({ card: raw }));
    console.log(`导入成功：${r.type}${r.dealId ? ` 单号 ${r.dealId}` : ''}${r.skipped ? '（重复，已跳过）' : ''}`);
    if (r.recordHash) console.log(`recordHash: ${r.recordHash}`);
    if (r.real !== undefined) console.log(`real: ${r.real}`);
    if (r.needsConfirm) console.log('下一步：本机导出 confirm 卡交回对方');
  } else if (cmd === 'post') {
    const [title, faceValue, filePath, terms] = args;
    if (!title || !faceValue || !filePath) fail('用法：post <标题> <面值> <文件绝对路径> [条款]');
    const r = await api('POST', '/deals', withWallet({ title, faceValue, filePath, terms: terms || '送达即完成', test: process.env.L3_TEST === '1' }));
    console.log(`已挂单：${r.id}`);
    console.log(`状态：${r.state}  轨道：${r.rail}`);
    console.log('下一步：export 这张单的 deal 卡交给对方');
  } else if (cmd === 'accept') {
    const id = await resolveId(args[0] || '');
    const r = await api('POST', `/deals/${id}/accept`, withWallet({}));
    console.log(`已接单：${r.id}  状态：${r.state}`);
    console.log('下一步：export 这张单的 accept 卡交给对方');
  } else if (cmd === 'evidence') {
    const id = await resolveId(args[0] || '');
    const content = args.slice(1).join(' ');
    if (!content) fail('用法：evidence <单号> <证明文字>');
    const r = await api('POST', `/deals/${id}/evidence`, withWallet({ content }));
    console.log(`证明已提交：${r.id}  状态：${r.state}  证明条数：${r.evidence.length}`);
    console.log('下一步：export 这张单的 evidence 卡交给对方');
  } else if (cmd === 'settle') {
    const id = await resolveId(args[0] || '');
    const outcome = args[1] === 'refund' ? 'refund' : 'release';
    const r = await api('POST', `/deals/${id}/settle`, withWallet({
      adjudicator: 'manual', outcome, party: WALLET || undefined,
      reason: outcome === 'release' ? 'L3 实跑：人工放行' : 'L3 实跑：人工退款',
    }));
    console.log(`已裁决：${r.id}  状态：${r.state}`);
    console.log(`轨道：${r.release?.rail || r.refund?.rail}  回执类型：${r.release?.receipt?.kind || r.refund?.receipt?.kind}`);
    console.log('下一步：export 这张单的 verdict 卡交给对方');
  } else if (cmd === 'export') {
    const id = await resolveId(args[0] || '');
    const kind = args[1] || 'deal';
    const outFile = args[2];
    const r = await api('POST', `/deals/${id}/export`, withWallet({ kind }));
    if (outFile) {
      writeFileSync(outFile, r.card, 'utf8');
      console.log(`卡片已写入 ${outFile}`);
    }
    console.log(r.card);
    if (r.recordHash) console.error(`(recordHash ${r.recordHash})`);
  } else if (cmd === 'show') {
    const id = await resolveId(args[0] || '');
    const d = await api('GET', `/deals/${id}`);
    const deal = d.deal || d;
    const summary = {
      id: deal.id, state: deal.state, title: deal.title, faceValue: deal.faceValue, value: deal.value ?? null,
      client: deal.client, hero: deal.hero, rail: deal.rail, proto: deal.proto, appVersion: deal.appVersion,
      release: deal.release ?? null, refund: deal.refund ?? null,
      verdict: deal.verdict ? { outcome: deal.verdict.outcome, by: deal.verdict.adjudicator } : null,
      evidence: (deal.evidence || []).length,
      recordHash: deal.recordHash ?? null, real: deal.record?.real ?? null,
      reopenedAt: deal.reopenedAt ?? null,
      log: (deal.log || []).map((l) => l.event),
    };
    console.log(JSON.stringify(summary, null, 2));
  } else if (cmd === 'list') {
    const deals = await api('GET', '/deals');
    const list = Array.isArray(deals) ? deals : deals.deals || [];
    if (!list.length) console.log('(本机没有单)');
    for (const d of list) console.log(`${d.id}  ${String(d.state).padEnd(12)} ${d.title}`);
  } else if (cmd === 'rails') {
    const r = await api('GET', '/rails');
    console.log(JSON.stringify(r.rails, null, 2));
  } else if (cmd === 'version') {
    const h = await api('GET', '/health');
    console.log(`LogiDeal ${h.version}  协议 ${h.protocol}`);
    console.log('两边必须完全一致才能交易；不一致的卡片会被拒，并提示升级。');
  } else {
    fail(`未知命令：${cmd}`);
  }
} catch (e) {
  fail(e.message);
}
