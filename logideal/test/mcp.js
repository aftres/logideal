// LogiDeal v0.1 — MCP 端到端测试：spawn stdio server，JSON-RPC 驱动完整委托流程（零依赖）
// D-20 语义：挂任务存钱 → 勇者接单 → 证据 → 裁决（settled/failed）
// D-23 账户层：预置 alice/bob 双钱包 → wallet 参数切换身份 → 同钱包接自己任务被拒 → 双签 real=true
// 追加：QA-2026-11-13 4×P1 最小复现验证 + 协议收紧探针（T3.5）保持
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { createWallet, verifyVerdictChain } from '../src/index.js';
import { setCourierInbox } from '../src/courier.js';

const root = mkdtempSync(join(tmpdir(), 'logideal-mcp-'));
writeFileSync(join(root, 'coins.png'), 'money-bytes-mcp');

// D-23：预置两个钱包（MCP 9 工具冻结、无建号工具 → 测试经 wallet.js 预置，README 声明）
const alice = createWallet(root, 'alice');
const bob = createWallet(root, 'bob');
const inboxDir = join(root, 'inbox');
mkdirSync(inboxDir, { recursive: true });
setCourierInbox(root, { kind: 'folder', path: inboxDir });

// 带 LOGIDEAL_AI_KEY（假 key + 不可达端点）：'ai' 裁决器已注册但 adjudicate 必失败 → 可复现 P1-1 回滚路径
const child = spawn(process.execPath, [join('bin', 'logideal-mcp.js'), '--data', root], {
  cwd: process.cwd(),
  env: { ...process.env, LOGIDEAL_AI_KEY: 'sk-fake', LOGIDEAL_AI_BASE_URL: 'http://127.0.0.1:1/v1' },
});
let buf = '';
const pending = new Map(); // key: String(id) —— 服务端 id 一律 String() 化回显（QA-P3-3）
const nullWaiters = []; // id=null 的协议错误回包（如批量/非对象请求）按序匹配
let nextId = 1;
child.stdout.on('data', (c) => {
  buf += c;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    const msg = JSON.parse(line);
    if (msg.id === null && nullWaiters.length) { nullWaiters.shift()(msg); continue; }
    if (msg.id !== undefined && pending.has(String(msg.id))) pending.get(String(msg.id))(msg);
  }
});
child.stderr.on('data', (c) => process.stderr.write(c));

const send = (method, params = {}) =>
  new Promise((res) => {
    const id = nextId++;
    pending.set(String(id), res);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });

// notification：无 id 无回包，只写不 await
const notify = (method, params = {}) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');

// tools/call 返回统一包络 {ok, deal?/..., error?}
const call = async (name, args = {}) => {
  const r = await send('tools/call', { name, arguments: args });
  return JSON.parse(r.result.content[0].text);
};

// 原始行探针（协议层，QA-P3-3）：写一行非标准 JSON-RPC，等 id 匹配或 null 的回包
const rawSend = (id, line) =>
  new Promise((res) => {
    pending.set(String(id), res);
    child.stdin.write(line + '\n');
  });
const rawSendNull = (line) =>
  new Promise((res) => {
    nullWaiters.push(res);
    child.stdin.write(line + '\n');
  });

// 1. initialize
const init = await send('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'logideal-mcp-test' } });
assert.equal(init.result.protocolVersion, '2025-06-18');
notify('notifications/initialized');

// 2. ping + tools/list（29 个工具：交易/查询 + 期限交付/异议/自动确认 + 钱包管理 + 取钱 + 只读链上核验 + 地址归属证明 + 币类轨道 + 配对/传输 + 成交收据/证明 + 授权撤销 + 失败重发/插件与风险声明）
const ping = await send('ping');
assert.deepEqual(ping.result, {});
const list = await send('tools/list');
const names = list.result.tools.map((t) => t.name);
assert.deepEqual(
  [...names].sort(),
  ['logideal_accept_deal', 'logideal_add_peer', 'logideal_auto_confirm', 'logideal_coin', 'logideal_connectors', 'logideal_create_deal', 'logideal_deal_proof', 'logideal_deal_receipt', 'logideal_deliver_deal', 'logideal_download', 'logideal_get_deal', 'logideal_health', 'logideal_list_deals', 'logideal_object_deal', 'logideal_peer_card', 'logideal_plugins', 'logideal_pull_cards', 'logideal_refund', 'logideal_reissue_deal', 'logideal_revoke_agent', 'logideal_settle', 'logideal_submit_evidence', 'logideal_transport_status', 'logideal_verdict_audit', 'logideal_verify_address', 'logideal_verify_payment', 'logideal_verify_proof', 'logideal_verify_receipt', 'logideal_wallet'],
);
assert.equal(list.result.tools.length, 29);
// 描述已按 D-20/D-23 改写：wallet 可选（缺省默认钱包）、同一钱包不能接自己的任务
const createTool = list.result.tools.find((t) => t.name === 'logideal_create_deal');
assert.ok(createTool.description.includes('wallet'), 'create_deal description mentions wallet param');
assert.ok(!createTool.inputSchema.required.includes('price'), 'price removed from required');
assert.ok(createTool.inputSchema.required.includes('faceValue'), 'faceValue required');
assert.ok(!createTool.inputSchema.properties.price, 'no price property');
assert.ok(createTool.inputSchema.properties.wallet, 'optional wallet param exposed');
const acceptTool = list.result.tools.find((t) => t.name === 'logideal_accept_deal');
assert.ok(acceptTool.description.includes('CANNOT accept its own quest'), 'accept description warns self-dealing blocked');
// D-35：health 描述直接告诉 AI 下一步（一个钱包时先建第二个）
const healthTool = list.result.tools.find((t) => t.name === 'logideal_health');
assert.ok(healthTool.description.includes('logideal_wallet action=create'), 'health description names the first-run action');
assert.ok(list.result.tools.find((t) => t.name === 'logideal_wallet').description.includes('two wallets'), 'wallet tool explains why two wallets are needed');

// 3. Agent 冒烟路径（M2 唯一验收）：create -> accept -> evidence -> settle（双钱包双签）
const health = await call('logideal_health');
assert.equal(health.ok, true);
assert.equal(health.wallets.length, 2, 'health lists local wallets');
assert.equal(health.ready, true, 'D-35: two wallets → ready');
assert.equal(health.hint, null, 'D-35: no hint once ready');
assert.equal(health.defaultWallet, alice.walletId, 'D-35: first wallet is the explicit default');
const created = await call('logideal_create_deal', { wallet: 'alice', title: 'MCP护送任务', filePath: join(root, 'coins.png'), faceValue: '100 图片币', terms: 'hero says fulfilled' });
assert.equal(created.ok, true);
assert.equal(created.deal.state, 'posted');
assert.equal(created.deal.client, alice.walletId, 'client = 挂单钱包 walletId');
assert.ok(created.deal.clientSig, 'client 签发布');
const id = created.deal.id;
assert.ok((await call('logideal_get_deal', { id })).deal.asset.sha256.length === 64);

// D-22：同一钱包接自己的任务 → 一句话拒绝（钱包层拦截）
const selfAccept = await call('logideal_accept_deal', { id, wallet: 'alice' });
assert.equal(selfAccept.ok, false, 'same wallet cannot accept its own quest');
assert.ok(selfAccept.error.includes('Create a second wallet'), 'self-dealing error names the next action');

// bob 钱包接单（镜像进 bob 钱包 + heroSig）→ 证据 → settle 双签
const accepted = await call('logideal_accept_deal', { id, wallet: 'bob' });
assert.equal(accepted.deal.hero, bob.walletId);
assert.ok(accepted.deal.heroSig, 'hero 签接单');
assert.equal((await call('logideal_submit_evidence', { id, wallet: 'bob', content: 'received. fulfilled.' })).ok, true);
const settled = await call('logideal_settle', { id, wallet: 'bob' });
assert.equal(settled.deal.state, 'settled');
assert.equal(settled.deal.record.real, true, '双签齐全 → real=true 已核实');
assert.equal(settled.deal.record.realLabel, '已核实');
assert.ok(settled.deal.record.settleConfirmedSig.client && settled.deal.record.settleConfirmedSig.hero, 'settleConfirmedSig both sides');
assert.ok(String(settled.next).includes('logideal_download'), 'settle tells the agent how to claim the money');

// 3.5 D-21 manual：MCP 透传 outcome/reason（party 缺省 = 当前钱包；成功路径 + 非当事方被拒）
const dM = await call('logideal_create_deal', { wallet: 'alice', title: 'MCP手动任务', filePath: join(root, 'coins.png'), faceValue: '9 图片币' });
await call('logideal_accept_deal', { id: dM.deal.id, wallet: 'bob' });
const manualOk = await call('logideal_settle', { id: dM.deal.id, wallet: 'alice', adjudicator: 'manual', outcome: 'release', reason: 'looks good' });
assert.equal(manualOk.deal.state, 'settled', 'MCP manual release → settled');
assert.equal(manualOk.deal.verdict.adjudicator, `manual:${alice.walletId}`, 'MCP manual verdict names the party wallet');
assert.equal(manualOk.deal.record.real, true, 'manual release with both wallet signers verifies');
const dBad = await call('logideal_create_deal', { wallet: 'alice', title: 'MCP越权手动', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
const manualBad = await call('logideal_settle', { id: dBad.deal.id, wallet: 'alice', adjudicator: 'manual', outcome: 'release', party: 'evil' });
assert.equal(manualBad.ok, false, 'non-party manual rejected via MCP');
assert.ok(String(manualBad.error).includes('only a deal party'), 'one-line rejection');

// 3.5b D-56 期限：创建 → 交付 → 异议 → 复核；以及到期自动确认
{
  const nowMs = Date.now();
  const mk = () => ({
    acceptBy: new Date(nowMs + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMs + 2 * 3600 * 1000).toISOString(),
    reviewSec: 1, objectionSec: 3600, deliveryGraceSec: 86400, autoConfirm: true,
  });
  const dDl = await call('logideal_create_deal', {
    wallet: 'alice', title: 'MCP期限任务', filePath: join(root, 'coins.png'), faceValue: '3 图片币', deadlines: mk(),
  });
  assert.ok(dDl.deal.deadlines, 'D-56: deadlines accepted by MCP create');
  assert.equal(dDl.deal.deadline.kind, 'accept', 'D-56: posted deal watches acceptBy');
  await call('logideal_accept_deal', { id: dDl.deal.id, wallet: 'bob' });
  const delivered = await call('logideal_deliver_deal', { id: dDl.deal.id, wallet: 'bob', note: 'MCP 已交付' });
  assert.equal(delivered.deal.deadline.kind, 'review', 'D-56: delivery starts the review window');
  const obj = await call('logideal_object_deal', { id: dDl.deal.id, wallet: 'alice', reason: 'MCP 异议：内容不对' });
  assert.equal(obj.deal.state, 'adjudicating', 'D-56: objection moves to adjudicating');
  const reviewed = await call('logideal_settle', { id: dDl.deal.id, wallet: 'alice', adjudicator: 'manual', outcome: 'release', reason: '复核放行' });
  assert.equal(reviewed.deal.record.dispute.reason, 'MCP 异议：内容不对', 'D-56: record carries the dispute');

  const dAc = await call('logideal_create_deal', {
    wallet: 'alice', title: 'MCP自动确认', filePath: join(root, 'coins.png'), faceValue: '1 图片币', deadlines: mk(),
  });
  await call('logideal_accept_deal', { id: dAc.deal.id, wallet: 'bob' });
  await call('logideal_deliver_deal', { id: dAc.deal.id, wallet: 'bob' });
  const early = await call('logideal_auto_confirm', { id: dAc.deal.id, wallet: 'alice' });
  assert.equal(early.ok, false, 'D-56: auto-confirm before the review deadline is refused');
  assert.ok(String(early.error).includes('not expired'), 'D-56: one-line not-expired error');
  await new Promise((r) => setTimeout(r, 1100));
  const auto = await call('logideal_auto_confirm', { id: dAc.deal.id, wallet: 'alice' });
  assert.equal(auto.deal.state, 'settled', 'D-56: auto-confirm after the review deadline');
  assert.equal(auto.deal.record.autoConfirmed, true, 'D-56: record is marked autoConfirmed');

  // v0.2.8：省略 reviewSec = 默认 0，同机双钱包交付即由委托方软件放行。
  const nowMs2 = Date.now();
  const mkInstant = (extra = {}) => ({
    acceptBy: new Date(nowMs2 + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMs2 + 2 * 3600 * 1000).toISOString(),
    objectionSec: 3600, deliveryGraceSec: 86400, autoConfirm: true, ...extra,
  });
  const dInst = await call('logideal_create_deal', {
    wallet: 'alice', title: 'MCP立即放行', filePath: join(root, 'coins.png'), faceValue: '1 图片币', deadlines: mkInstant(),
  });
  assert.equal(dInst.deal.deadlines.reviewSec, 0, 'v0.2.8: MCP create defaults reviewSec to 0');
  await call('logideal_accept_deal', { id: dInst.deal.id, wallet: 'bob' });
  const instDelivered = await call('logideal_deliver_deal', { id: dInst.deal.id, wallet: 'bob', note: '立即交付' });
  assert.equal(instDelivered.ok, true, 'v0.2.8: MCP deliver succeeds');
  assert.equal(instDelivered.deal.state, 'settled', 'v0.2.8: MCP delivery releases immediately when the client wallet is local');
  assert.equal(instDelivered.deal.record.autoConfirmed, true, 'v0.2.8: MCP immediate release record is auto-confirmed');
  assert.ok(String(instDelivered.next).includes('logideal_download'), 'v0.2.8: immediate release tells the agent to download');

  const dNoAuto = await call('logideal_create_deal', {
    wallet: 'alice', title: 'MCP手动确认', filePath: join(root, 'coins.png'), faceValue: '1 图片币',
    deadlines: mkInstant({ autoConfirm: false }),
  });
  await call('logideal_accept_deal', { id: dNoAuto.deal.id, wallet: 'bob' });
  const noAutoDel = await call('logideal_deliver_deal', { id: dNoAuto.deal.id, wallet: 'bob' });
  assert.equal(noAutoDel.deal.state, 'accepted', 'v0.2.8: MCP deliver stays accepted when autoConfirm=false');
  const noAutoConfirm = await call('logideal_auto_confirm', { id: dNoAuto.deal.id, wallet: 'alice' });
  assert.equal(noAutoConfirm.ok, false, 'v0.2.8: MCP auto-confirm refuses when disabled');
  assert.ok(String(noAutoConfirm.error).includes('disabled'), 'v0.2.8: MCP auto-confirm explains disabled');
  const manualDone = await call('logideal_settle', { id: dNoAuto.deal.id, wallet: 'alice', adjudicator: 'manual', outcome: 'release', reason: '手动确认' });
  assert.equal(manualDone.deal.state, 'settled', 'v0.2.8: client can settle manually when autoConfirm=false');
}

// 3.6 D-23 测试任务：test:true → record.real 恒 false「测试」
const dT = await call('logideal_create_deal', { wallet: 'alice', title: 'MCP测试任务', filePath: join(root, 'coins.png'), faceValue: '5 图片币', test: true });
assert.equal(dT.deal.test, true);
await call('logideal_accept_deal', { id: dT.deal.id, wallet: 'bob' });
await call('logideal_submit_evidence', { id: dT.deal.id, wallet: 'bob', content: 'fulfilled' });
const testSettled = await call('logideal_settle', { id: dT.deal.id, wallet: 'bob' });
assert.equal(testSettled.deal.record.real, false, 'test quest real 恒 false');
assert.equal(testSettled.deal.record.realLabel, '测试');

// 3.7 缺省 wallet = 默认钱包（config.json 显式记住；第一个钱包 alice）
const defaultDeal = await call('logideal_create_deal', { title: 'MCP默认钱包任务', filePath: join(root, 'coins.png'), faceValue: '2 图片币' });
assert.equal(defaultDeal.ok, true, 'omitted wallet falls back to default wallet');
assert.equal(defaultDeal.deal.client, alice.walletId, 'default wallet = the explicitly remembered wallet (not lexicographic)');
// 4. get_deal 读回 recordHash（record 存在且哈希锁定；faceValue 代替 price）
const detail = await call('logideal_get_deal', { id });
assert.equal(detail.ok, true);
assert.equal(detail.deal.state, 'settled');
assert.ok(detail.deal.record, 'record generated');
assert.equal(detail.deal.record.faceValue, '100 图片币', 'faceValue in record');
assert.ok(!('price' in detail.deal.record) && !('currency' in detail.deal.record), 'no legacy fields in record');
assert.ok(detail.deal.recordHash, 'recordHash present');
assert.equal(detail.deal.walletName, 'alice', 'deal annotated with posting wallet name');

// 5. 错误路径：不存在的 id 返回错误包络（一句话，无堆栈）
const bad = await call('logideal_get_deal', { id: 'deal_none' });
assert.equal(bad.ok, false);
assert.ok(typeof bad.error === 'string' && bad.error.includes('not found') && !bad.error.includes('\n'));
// 5b. §10 第 3 步：只读核验在联网前就拒绝测试网地址；未知观察者也一句话拒绝
const badAddr = await call('logideal_verify_payment', { address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', txid: 'aa'.repeat(32), amount: '1' });
assert.equal(badAddr.ok, false);
assert.ok(badAddr.error.includes('not a Bitcoin mainnet address'), 'testnet address refused before any network call');
const noObserver = await call('logideal_verify_payment', { observer: 'nope', address: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', txid: 'aa'.repeat(32), amount: '1' });
assert.equal(noObserver.ok, false);
assert.ok(noObserver.error.includes('observer not found'), 'unknown observer is refused');
// 5c. 地址归属证明：挑战串带域分离；单钥之外的地址在验证前就拒绝
const chal = await call('logideal_verify_address', { action: 'challenge', dealId: 'deal_1', address: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', nonce: 'n-1' });
assert.equal(chal.ok, true);
assert.match(chal.challenge, /^logideal\/address-proof@1\|deal:deal_1\|address:1BoatSLRHtKNngkdXEeobR76b53LETtpyT\|nonce:n-1$/);
const scriptAddr = await call('logideal_verify_address', { action: 'verify', address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', pubkey: '02' + '11'.repeat(32), signature: '30'.repeat(8), challenge: 'logideal/address-proof@1|deal:d|address:3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy|nonce:n' });
assert.equal(scriptAddr.ok, false);
assert.ok(scriptAddr.error.includes('p2pkh/p2wpkh only'), 'script-level addresses need script-level proofs');

// 6. T2.1c filePath 校验：目录 / 不存在 / 相对路径 / 网络路径 全部拒绝
const dirCheck = await call('logideal_create_deal', { wallet: 'alice', title: 'x', filePath: root, faceValue: '1' });
assert.ok(!dirCheck.ok && dirCheck.error.includes('not a file'));
const missCheck = await call('logideal_create_deal', { wallet: 'alice', title: 'x', filePath: join(root, 'nope.jpg'), faceValue: '1' });
assert.ok(!missCheck.ok && missCheck.error.includes('not found'));
const relCheck = await call('logideal_create_deal', { wallet: 'alice', title: 'x', filePath: 'coins.png', faceValue: '1' });
assert.ok(!relCheck.ok && relCheck.error.includes('absolute'));
const uncCheck = await call('logideal_create_deal', { wallet: 'alice', title: 'x', filePath: '\\\\server\\share\\f.jpg', faceValue: '1' });
assert.ok(!uncCheck.ok && uncCheck.error.includes('network'));

// 7. connectors 工具：register -> list -> deny（per-wallet 注册表）
assert.equal((await call('logideal_connectors', { wallet: 'alice', action: 'register', id: 'c1', name: 'Connector One' })).ok, true);
assert.ok((await call('logideal_connectors', { wallet: 'alice', action: 'list' })).connectors.connectors.c1);
assert.equal((await call('logideal_connectors', { wallet: 'alice', action: 'deny', id: 'c1', reason: 'test' })).ok, true);

// ===== 8. QA-2026-11-13 四个 P1 最小复现验证 =====

// 8a. P1-1：settle 失败（裁决器已注册但 API 不可达）→ 状态回滚 accepted → 立即可重试
const dR = await call('logideal_create_deal', { wallet: 'alice', title: 'rollback-repro', filePath: join(root, 'coins.png'), faceValue: '2 图片币' });
assert.equal(dR.ok, true);
const rid = dR.deal.id;
await call('logideal_accept_deal', { id: rid, wallet: 'bob' });
await call('logideal_submit_evidence', { id: rid, wallet: 'bob', content: 'fulfilled' });
const fail1 = await call('logideal_settle', { id: rid, wallet: 'alice', adjudicator: 'ai' });
assert.equal(fail1.ok, false, 'settle via unreachable AI adjudicator must fail');
assert.ok(!String(fail1.error).includes('adjudicator not found'), 'AI failure is not misreported as "not found"');
assert.equal((await call('logideal_get_deal', { id: rid })).deal.state, 'accepted', 'failed settle rolled back to accepted (not stuck adjudicating)');
const retry = await call('logideal_settle', { id: rid, wallet: 'alice', adjudicator: 'mock' });
assert.equal(retry.ok, true, 'failed deal is immediately settleable again');
assert.equal(retry.deal.state, 'settled');
// 未注册裁决器：校验前置，'adjudicating' 永不落盘
const dU = await call('logideal_create_deal', { wallet: 'alice', title: 'unreg-repro', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
await call('logideal_accept_deal', { id: dU.deal.id, wallet: 'bob' });
const fail2 = await call('logideal_settle', { id: dU.deal.id, wallet: 'alice', adjudicator: 'nope' });
assert.equal(fail2.ok, false);
assert.ok(fail2.error.includes('adjudicator not found'), 'unregistered adjudicator named in error');
assert.equal((await call('logideal_get_deal', { id: dU.deal.id })).deal.state, 'accepted', 'adjudicator check happens before any state write');

// 8a-2. 失败裁决路径：无 fulfilled 证据 → failed（仅失败自动焚毁密文+K；证据/哈希/失败记录保留 + 客户端授权重发）
const dF = await call('logideal_create_deal', { wallet: 'alice', title: 'fail-path', filePath: join(root, 'coins.png'), faceValue: '3 图片币' });
await call('logideal_accept_deal', { id: dF.deal.id, wallet: 'bob' });
await call('logideal_submit_evidence', { id: dF.deal.id, wallet: 'alice', content: 'no luck' });
const failPath = await call('logideal_settle', { id: dF.deal.id, wallet: 'alice' });
assert.equal(failPath.deal.state, 'failed', 'refund verdict → failed');
assert.equal(failPath.deal.evidence.length, 1, 'evidence preserved on failed transaction');
assert.ok(failPath.deal.record && failPath.deal.record.outcome === 'refund', 'failed deal keeps final dual-signed record');
assert.ok(typeof failPath.deal.recordHash === 'string' && failPath.deal.recordHash.length === 64, 'failed recordHash preserved');
assert.ok((failPath.deal.log || []).some((l) => l.event === 'ciphertext burned (failed transaction)'), 'log records ciphertext/key burn on failure');
assert.equal(failPath.failurePrompt?.action?.requiresClientAuthorization, true, 'failed settle returns failurePrompt');
const failedDl = await call('logideal_download', { id: dF.deal.id, party: 'alice' });
assert.equal(failedDl.ok, false, 'failed deal download refuses burned ciphertext');
assert.equal(failedDl.failurePrompt?.recordHash, failPath.deal.recordHash, 'failed download points to preserved recordHash');
const wrongReissue = await call('logideal_reissue_deal', { id: dF.deal.id, wallet: 'bob' });
assert.equal(wrongReissue.ok, false, 'non-client cannot authorize reissue');
assert.ok(String(wrongReissue.error).includes('only the client'), 'non-client reissue error names authorization');
const reissued = await call('logideal_reissue_deal', { id: dF.deal.id, wallet: 'alice' });
assert.equal(reissued.ok, true, 'client can one-click reissue failed deal ciphertext');
assert.equal(reissued.deal.state, 'posted', 'reissue returns failed deal to posted');
assert.equal(reissued.deal.reissueCount, 1, 'reissue count recorded');
assert.equal(reissued.previousFailure?.recordHash, failPath.deal.recordHash, 'previous failure prompt archived');

// 8b. P1-2：第二进程对同一钱包数据目录写盘 → 已结算单不消失；get() 内存 miss 回查磁盘
const srcUrl = pathToFileURL(join(process.cwd(), 'src', 'index.js')).href;
const workerCode = `
import { DealStore, postQuest, acceptQuest, submitEvidence, settleQuest } from '${srcUrl}';
const store = new DealStore(${JSON.stringify(alice.dir)});
const d = await postQuest(store, { client: ${JSON.stringify(alice.walletId)}, title: 'second-process', filePath: ${JSON.stringify(join(root, 'coins.png'))}, faceValue: '7 图片币', terms: 'fulfilled' });
acceptQuest(store, d.id, ${JSON.stringify(bob.walletId)});
submitEvidence(store, d.id, ${JSON.stringify(bob.walletId)}, 'fulfilled');
await settleQuest(store, d.id, 'mock');
process.stdout.write(d.id);
`;
const runNode = (code) =>
  new Promise((res, rej) => {
    const p = spawn(process.execPath, ['--input-type=module', '-e', code], { cwd: process.cwd() });
    let out = '';
    p.stdout.on('data', (c) => (out += c));
    p.stderr.on('data', (c) => process.stderr.write(c));
    p.on('close', (x) => (x === 0 ? res(out) : rej(new Error('worker exited ' + x))));
    p.on('error', rej);
  });
const workerId = (await runNode(workerCode)).trim();
assert.ok(workerId.startsWith('deal_'), 'second process created its own quest');
const diskGet = await call('logideal_get_deal', { id: workerId });
assert.equal(diskGet.deal.state, 'settled', 'get() falls back to disk for quests written by another process');
// 父进程再触发一次 persist（全量写盘）：第二进程已结算的单不得被覆盖删除
const dAfter = await call('logideal_create_deal', { wallet: 'alice', title: 'after-worker', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
assert.equal(dAfter.ok, true);
assert.equal((await call('logideal_get_deal', { id })).deal.state, 'settled', 'first process settled quest survives');
assert.equal((await call('logideal_get_deal', { id: workerId })).deal.state, 'settled', 'second process settled quest survives a cross-process persist');

// 8c. P1-3：同毫秒 8 进程并发 newId → 全不撞（旧实现 10 连发撞 3 对）
const dealUrl = pathToFileURL(join(process.cwd(), 'src', 'deal.js')).href;
const ids = (await Promise.all(Array.from({ length: 8 }, () => runNode(`import { newId } from '${dealUrl}'; process.stdout.write(newId());`)))).map((s) => s.trim());
assert.equal(new Set(ids).size, 8, 'same-millisecond multi-process ids must all be unique');

// 8d. P1-4 / P2-1 / P2-2：accept 校验（缺失/空串/纯空格/数字/自接/顶替）
const dA = await call('logideal_create_deal', { wallet: 'alice', title: 'accept-guard', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
const aid = dA.deal.id;
// hero 是钱包身份证（D-23）：未知/空白 wallet 一律拒绝；缺省 wallet = 默认钱包；同一钱包（alice）接单被钱包层拦截
assert.ok(!(await call('logideal_accept_deal', { id: aid, wallet: 'nosuchwallet' })).ok, 'unknown wallet rejected');
assert.ok(!(await call('logideal_accept_deal', { id: aid, wallet: '   ' })).ok, 'whitespace wallet rejected (not found)');
assert.equal((await call('logideal_get_deal', { id: aid })).deal.hero, null, 'no rejected accept polluted the hero field');
// 缺省 wallet = 默认钱包（显式记住的 alice；恰好是挂单方 → 自接被拒，正好验证两层保护）
const byDefault = await call('logideal_accept_deal', { id: aid });
assert.equal(byDefault.ok, false, 'default wallet IS the client → self-dealing rejected (D-22)');
assert.ok(byDefault.error.includes('Create a second wallet'), 'self-dealing error names the next action');
await call('logideal_refund', { id: aid, wallet: 'alice' }); // 清场：转为 failed
const aid2 = (await call('logideal_create_deal', { wallet: 'alice', title: 'accept-guard-2', filePath: join(root, 'coins.png'), faceValue: '1 图片币' })).deal.id;
assert.ok(!(await call('logideal_accept_deal', { id: aid2, wallet: 'alice' })).ok, 'hero === client wallet rejected (D-22)');
assert.equal((await call('logideal_get_deal', { id: aid2 })).deal.hero, null, 'no rejected accept polluted the hero field');
assert.equal((await call('logideal_accept_deal', { id: aid2, wallet: 'bob' })).deal.hero, bob.walletId);
const steal = await call('logideal_accept_deal', { id: aid2, wallet: 'alice' });
assert.equal(steal.ok, false, 'third party cannot replace hero');
assert.ok(steal.error.includes('not posted') || steal.error.includes('already accepted'), 'rejection names the reason (state already past posted)');
assert.equal(typeof steal.error, 'string');
assert.equal((await call('logideal_get_deal', { id: aid2 })).deal.hero, bob.walletId);

// ===== 9. QA-P2/P3 收尾探针 =====

// 9a. P3-2：list_deals state 白名单（新状态机）
const badState = await call('logideal_list_deals', { state: 'nope' });
assert.equal(badState.ok, false, 'invalid state filter rejected');
assert.ok(badState.error.includes('invalid state filter'), 'one-line error for invalid state');
const postedOnly = await call('logideal_list_deals', { state: 'posted' });
assert.ok(postedOnly.ok && postedOnly.deals.every((d) => d.state === 'posted'));
const settledOnly = await call('logideal_list_deals', { state: 'settled' });
assert.ok(settledOnly.ok && settledOnly.deals.every((d) => d.state === 'settled'), 'aggregate board includes settled quests');

// 9b. P3-4：deny 未注册 connector 报错（幽灵拉黑消失）
const ghost = await call('logideal_connectors', { wallet: 'alice', action: 'deny', id: 'ghost-conn', reason: 'x' });
assert.equal(ghost.ok, false, 'deny unregistered connector rejected');
assert.ok(ghost.error.includes('not registered'));

// 9c. P3-3：协议收紧（缺/错 jsonrpc → -32600；批量数组 → -32600；id String 化回显）
const r1 = await rawSend(500, JSON.stringify({ id: 500, method: 'ping' }));
assert.equal(r1.error.code, -32600, 'missing jsonrpc -> -32600');
const r2 = await rawSend(501, JSON.stringify({ jsonrpc: '1.0', id: 501, method: 'ping' }));
assert.equal(r2.error.code, -32600, 'wrong jsonrpc -> -32600');
const r3 = await rawSendNull(JSON.stringify([{ jsonrpc: '2.0', id: 502, method: 'ping' }]));
assert.equal(r3.error.code, -32600, 'batch array -> -32600');
const r4 = await rawSend(String(JSON.parse('12345678901234567890')), '{"jsonrpc":"2.0","id":12345678901234567890,"method":"ping"}');
assert.equal(typeof r4.id, 'string', 'id echoed back as string (no precision round-trip as number)');
const r5 = await rawSendNull('42');
assert.equal(r5.error.code, -32600, 'non-object request -> -32600');

// ===== 10. D-35：钱包管理工具、base64 入金、结算后的取钱出口 =====
const createdWallet = await call('logideal_wallet', { action: 'create', name: 'carol' });
assert.equal(createdWallet.ok, true, 'logideal_wallet create works');
const carolId = createdWallet.wallet.walletId;
const wl = await call('logideal_wallet', { action: 'list' });
assert.equal(wl.wallets.length, 3, 'wallet list sees the new wallet');
assert.equal(wl.defaultWallet, alice.walletId, 'creating a wallet does not steal the default');
const renamedW = await call('logideal_wallet', { action: 'rename', wallet: 'carol', name: 'carol2' });
assert.equal(renamedW.wallet.name, 'carol2', 'rename changes only the label');
assert.equal(renamedW.wallet.walletId, carolId, 'wallet id never changes on rename');
const defSet = await call('logideal_wallet', { action: 'default', wallet: 'carol2' });
assert.equal(defSet.defaultWallet, carolId, 'default can be switched explicitly');
await call('logideal_wallet', { action: 'default', wallet: 'alice' });

// 安全模型：非当事方钱包不能触发结算（状态必须保持不变）
const dNP = await call('logideal_create_deal', { wallet: 'alice', title: '非当事方结算防护', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
await call('logideal_accept_deal', { id: dNP.deal.id, wallet: 'bob' });
const npSettle = await call('logideal_settle', { id: dNP.deal.id, wallet: 'carol2' });
assert.equal(npSettle.ok, false, 'a non-party wallet cannot settle');
assert.ok(String(npSettle.error).includes('deal party'), 'the refusal names the party rule');
assert.equal((await call('logideal_get_deal', { id: dNP.deal.id })).deal.state, 'accepted', 'rejected settle left state untouched');

const rawB64 = 'mcp-base64-money';
const b64 = Buffer.from(rawB64).toString('base64');
const b64deal = await call('logideal_create_deal', { wallet: 'alice', title: 'base64-mcp', filename: 'mem.txt', contentBase64: b64, faceValue: '1' });
assert.equal(b64deal.ok, true, 'create_deal accepts contentBase64 + filename');
assert.equal(b64deal.deal.asset.name, 'mem.txt');
assert.equal(b64deal.deal.asset.sha256, createHash('sha256').update(rawB64).digest('hex'), 'base64 sha256 matches the bytes');
const bothModes = await call('logideal_create_deal', { wallet: 'alice', title: 'x', filePath: join(root, 'coins.png'), contentBase64: b64, filename: 'x', faceValue: '1' });
assert.equal(bothModes.ok, false, 'filePath + contentBase64 rejected');

const claim = await call('logideal_download', { id, party: 'bob' });
assert.equal(claim.ok, true, 'logideal_download claims after settle (party by name)');
assert.equal(claim.filename, 'coins.png');
assert.ok(Buffer.from(claim.base64, 'base64').equals(readFileSync(join(root, 'coins.png'))), 'download bytes match the deposited money');
const claimAgain = await call('logideal_download', { id, party: 'bob' });
assert.equal(claimAgain.ok, true, 'success never auto-burns ciphertext/key: repeated claim works');
assert.ok(Buffer.from(claimAgain.base64, 'base64').equals(readFileSync(join(root, 'coins.png'))), 'repeat download bytes match');
const claimWrong = await call('logideal_download', { id, party: 'alice' });
assert.equal(claimWrong.ok, false, 'client cannot claim a settled reward');

// ===== 11. 配对 / 传输工具（21 工具：仅用文件夹通道、零联网） =====
const aliceCardRes = await call('logideal_peer_card', { wallet: 'alice' });
assert.equal(aliceCardRes.ok, true, 'logideal_peer_card returns ok:true');
assert.equal(typeof aliceCardRes.card, 'string', 'peer card is a JSON string');
const aliceCardParsed = JSON.parse(aliceCardRes.card);
assert.equal(aliceCardParsed.type, 'pair-card', 'card envelope type is pair-card');
assert.equal(aliceCardParsed.from, alice.walletId, 'card from equals alice walletId');
assert.equal(aliceCardRes.transport.kind, 'folder', 'folder transport used offline');
assert.match(aliceCardRes.invite, /^logideal-nostr:/, 'invite string present');

const addBob = await call('logideal_add_peer', { wallet: 'bob', card: aliceCardRes.card });
assert.equal(addBob.ok, true, 'bob adds alice pair card');
assert.equal(addBob.peer.walletId, alice.walletId, 'added peer matches alice');
assert.equal(addBob.peer.isNew, true, 'first pairing marks isNew=true');
assert.equal(addBob.returned?.ok, true, 'default returnCard=true pushes bob card back over folder inbox');

const statusBob = await call('logideal_transport_status', { wallet: 'bob' });
assert.equal(statusBob.ok, true);
assert.equal(statusBob.ready, true, 'transport identity is ready');
assert.ok(statusBob.peers.some((p) => p.walletId === alice.walletId), 'bob sees alice in paired peers');

const pulledAlice = await call('logideal_pull_cards', { wallet: 'alice' });
assert.equal(pulledAlice.ok, true);
assert.ok(pulledAlice.imported.some((x) => x.type === 'pair-card'), 'alice pulled bob returned pair-card');
assert.deepEqual(pulledAlice.errors, [], 'pull completes with empty errors[]');

const statusAlice = await call('logideal_transport_status', { wallet: 'alice' });
assert.ok(statusAlice.peers.some((p) => p.walletId === bob.walletId), 'mutual pairing established on alice too');

// 负面与边界断言：缺 card / 非 pair-card / 重复导入幂等 / returnCard:false 不回传
const missingCard = await call('logideal_add_peer', { wallet: 'alice' });
assert.equal(missingCard.ok, false, 'missing card fails');
assert.ok(typeof missingCard.error === 'string' && missingCard.error.length > 0 && !missingCard.error.includes('\n'));

const wrongType = await call('logideal_add_peer', { wallet: 'alice', card: { schema: 'logideal/envelope@1', type: 'deal-card' } });
assert.equal(wrongType.ok, false, 'non-pair-card envelope rejected');
assert.ok(wrongType.error.includes('not a pair-card') && !wrongType.error.includes('\n'), 'one-line rejection for wrong card type');

const dupAdd = await call('logideal_add_peer', { wallet: 'bob', card: aliceCardRes.card });
assert.equal(dupAdd.ok, true, 'duplicate pair-card import stays ok:true');
assert.equal(dupAdd.peer.isNew, false, 'duplicate pair-card import is idempotent (isNew=false)');

for (const f of readdirSync(inboxDir)) rmSync(join(inboxDir, f), { recursive: true, force: true });
const noReturn = await call('logideal_add_peer', { wallet: 'carol2', card: aliceCardRes.card, returnCard: false });
assert.equal(noReturn.ok, true, 'returnCard:false succeeds locally');
assert.equal(noReturn.peer.isNew, true);
assert.equal(noReturn.returned, null, 'returnCard:false does not push a card back');
const pullEmpty = await call('logideal_pull_cards', { wallet: 'alice' });
assert.equal(pullEmpty.ok, true);
assert.equal(pullEmpty.imported.length, 0, 'no extra card arrived when returnCard:false');
assert.deepEqual(pullEmpty.errors, []);

// 无通道身份时的只读 status 与空 pull
{
  const freshRoot = mkdtempSync(join(tmpdir(), 'logideal-mcp-fresh-'));
  const freshChild = spawn(process.execPath, [join('bin', 'logideal-mcp.js'), '--data', freshRoot], { cwd: process.cwd() });
  let fBuf = '';
  const fPending = new Map();
  let fId = 1;
  freshChild.stdout.on('data', (c) => {
    fBuf += c;
    let idx;
    while ((idx = fBuf.indexOf('\n')) >= 0) {
      const ln = fBuf.slice(0, idx);
      fBuf = fBuf.slice(idx + 1);
      if (!ln.trim()) continue;
      const m = JSON.parse(ln);
      if (m.id !== undefined && fPending.has(String(m.id))) fPending.get(String(m.id))(m);
    }
  });
  const fCall = (name, args = {}) => new Promise((res) => {
    const reqId = fId++;
    fPending.set(String(reqId), (r) => res(JSON.parse(r.result.content[0].text)));
    freshChild.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: reqId, method: 'tools/call', params: { name, arguments: args } }) + '\n');
  });
  const st1 = await fCall('logideal_transport_status');
  assert.equal(st1.ok, true);
  assert.equal(st1.ready, false, 'fresh server has no transport identity yet');
  assert.ok(String(st1.hint).includes('logideal_peer_card'), 'ready:false hints logideal_peer_card');
  const st2 = await fCall('logideal_transport_status');
  assert.equal(st2.ready, false, 'transport_status stays read-only');
  const pEmpty = await fCall('logideal_pull_cards');
  assert.equal(pEmpty.ok, true);
  assert.deepEqual(pEmpty.imported, []);
  assert.deepEqual(pEmpty.errors, []);
  freshChild.kill();
  await new Promise((r) => freshChild.once('close', r));
  rmSync(freshRoot, { recursive: true, force: true });
}

// ===== 12. 成交收据导出与离线校验工具（25 工具：只读/离线，不泄露私钥/明文/路径） =====
{
  const expAlice = await call('logideal_deal_receipt', { id, wallet: 'alice' });
  assert.equal(expAlice.ok, true, 'client can export deal receipt');
  assert.equal(expAlice.wallet, alice.walletId);
  const rc = expAlice.receipt;
  assert.equal(rc.schema, 'logideal-deal-receipt@1');
  assert.equal(rc.dealId, id);
  assert.ok(typeof rc.recordHash === 'string' && rc.recordHash.length === 64);
  assert.equal(expAlice.verification.ok, true);
  assert.equal(expAlice.verification.recordHashMatches, true);
  assert.equal(expAlice.verification.partiesBound, true);
  assert.equal(expAlice.verification.real, true);
  assert.equal(expAlice.verification.signatures.client, true);
  assert.equal(expAlice.verification.signatures.hero, true);
  assert.equal(rc.parties.client.walletId, alice.walletId);
  assert.equal(rc.parties.hero.walletId, bob.walletId);
  const rcText = JSON.stringify(rc);
  assert.equal(rcText.includes('privateKey'), false, 'receipt has no privateKey');
  assert.equal(rcText.includes('PRIVATE KEY'), false, 'receipt has no PEM private key');
  assert.equal(rcText.includes(root), false, 'receipt leaks no local machine path');

  const expBob = await call('logideal_deal_receipt', { id, wallet: 'bob' });
  assert.equal(expBob.ok, true, 'hero can export deal receipt');
  assert.equal(expBob.receipt.recordHash, rc.recordHash, 'both parties export the same recordHash');
  assert.equal(expBob.verification.ok, true);

  // 离线校验：对象 & JSON 字符串
  const vObj = await call('logideal_verify_receipt', { receipt: rc });
  assert.equal(vObj.ok, true);
  assert.equal(vObj.dealId, id);
  assert.equal(vObj.recordHashMatches, true);
  assert.equal(vObj.real, true);
  assert.equal(vObj.signatures.client, true);
  assert.equal(vObj.signatures.hero, true);
  assert.deepEqual(vObj.errors, []);
  assert.equal(vObj.summary.dealId, id);

  const vStr = await call('logideal_verify_receipt', { receipt: rcText });
  assert.equal(vStr.ok, true);
  assert.equal(vStr.real, true);

  // 篡改必须失败：改标题但保留旧 recordHash
  const tampered = JSON.parse(rcText);
  tampered.record.title = 'tampered';
  const vTamper = await call('logideal_verify_receipt', { receipt: tampered });
  assert.equal(vTamper.ok, false);
  assert.equal(vTamper.recordHashMatches, false);
  assert.ok(typeof vTamper.error === 'string' && !vTamper.error.includes('\n'));
  assert.ok(vTamper.errors.some((e) => e.includes('recordHash mismatch')), 'tamper reports recordHash mismatch');

  // 篡改必须失败：删 hero 结算确认签名并重算 recordHash，伪造 real=true
  const forged = JSON.parse(rcText);
  delete forged.record.settleConfirmedSig.hero;
  forged.recordHash = createHash('sha256')
    .update(JSON.stringify({ record: forged.record, amlPromptSha256: forged.amlPromptSha256 }))
    .digest('hex');
  const vForged = await call('logideal_verify_receipt', { receipt: forged });
  assert.equal(vForged.ok, false);
  assert.equal(vForged.signatures.hero, false);
  assert.equal(vForged.real, false);
  assert.ok(vForged.errors.some((e) => /signature|real/i.test(e)), 'forged real without hero sig rejected');

  // 负面与边界：缺 id / 非当事方 / 未结算 / 缺 receipt / 坏 JSON / 测试单
  const noId = await call('logideal_deal_receipt', { wallet: 'alice' });
  assert.equal(noId.ok, false);
  assert.ok(String(noId.error).includes('id'));

  const nonParty = await call('logideal_deal_receipt', { id, wallet: 'carol2' });
  assert.equal(nonParty.ok, false);
  assert.ok(String(nonParty.error).includes('only a deal party'));

  const unsettled = await call('logideal_deal_receipt', { id: dNP.deal.id, wallet: 'alice' });
  assert.equal(unsettled.ok, false);
  assert.ok(String(unsettled.error).includes('no settled record'));

  const noReceipt = await call('logideal_verify_receipt', {});
  assert.equal(noReceipt.ok, false);
  assert.ok(String(noReceipt.error).includes('receipt is required'));

  const badJson = await call('logideal_verify_receipt', { receipt: '{not json' });
  assert.equal(badJson.ok, false);
  assert.ok(Array.isArray(badJson.errors) && badJson.errors.some((e) => e.includes('not valid JSON')));
  assert.ok(typeof badJson.error === 'string' && !badJson.error.includes('\n'));

  const testExp = await call('logideal_deal_receipt', { id: dT.deal.id, wallet: 'alice' });
  assert.equal(testExp.ok, true, 'test deal receipt exports honestly');
  assert.equal(testExp.verification.ok, false);
  assert.equal(testExp.verification.real, false);
  const testVer = await call('logideal_verify_receipt', { receipt: testExp.receipt });
  assert.equal(testVer.ok, false);
  assert.equal(testVer.real, false);
}

// ===== 13. 全链路成交证明包导出与离线校验工具（仅 client 可导出）=====
{
  const proofExp = await call('logideal_deal_proof', { id, wallet: 'alice' });
  assert.equal(proofExp.ok, true, 'client can export the full deal proof');
  assert.equal(proofExp.wallet, alice.walletId);
  assert.equal(proofExp.proof.schema, 'logideal-deal-proof@1');
  assert.equal(proofExp.proof.dealId, id);
  assert.equal(proofExp.verification.ok, true, proofExp.verification.errors?.join('; '));
  assert.equal(proofExp.verification.receipt.ok, true);
  assert.equal(proofExp.verification.contract.ok, true);
  assert.equal(proofExp.verification.contract.clientSig, true);
  assert.equal(proofExp.verification.contract.heroSig, true);
  assert.equal(proofExp.verification.rail.ok, true);
  assert.equal(proofExp.verification.rail.bodyBound, null, 'same-machine rail receipt has no bodySha256');
  const proofText = JSON.stringify(proofExp.proof);
  assert.equal(proofText.includes('privateKey'), false, 'proof has no privateKey');
  assert.equal(proofText.includes('PRIVATE KEY'), false, 'proof has no PEM private key');
  assert.equal(proofText.includes(root), false, 'proof leaks no local machine path');

  // 离线校验：对象 & JSON 字符串
  const vpObj = await call('logideal_verify_proof', { proof: proofExp.proof });
  assert.equal(vpObj.ok, true);
  assert.equal(vpObj.schema, 'logideal-deal-proof@1');
  assert.equal(vpObj.dealId, id);
  assert.equal(vpObj.receipt.ok, true);
  assert.equal(vpObj.contract.ok, true);
  assert.equal(vpObj.rail.ok, true);
  assert.deepEqual(vpObj.errors, []);
  assert.equal(vpObj.summary.dealId, id);

  const vpStr = await call('logideal_verify_proof', { proof: proofText });
  assert.equal(vpStr.ok, true);
  assert.equal(vpStr.contract.clientSig, true);
  assert.equal(vpStr.contract.heroSig, true);

  // 篡改必须失败且不抛协议错误
  const badProof = JSON.parse(proofText);
  badProof.contract.posted.snapshot.terms = 'tampered terms';
  const vpTamper = await call('logideal_verify_proof', { proof: badProof });
  assert.equal(vpTamper.ok, false);
  assert.equal(vpTamper.contract.ok, false);
  assert.equal(vpTamper.contract.clientSig, false);
  assert.ok(typeof vpTamper.error === 'string' && !vpTamper.error.includes('\n'));
  assert.ok(Array.isArray(vpTamper.errors) && vpTamper.errors.length > 0);

  // 负面：缺 id / 非 client（hero、第三人）/ 未结算 / 缺 proof / 测试单
  const noIdProof = await call('logideal_deal_proof', { wallet: 'alice' });
  assert.equal(noIdProof.ok, false);
  assert.ok(String(noIdProof.error).includes('id'));

  const heroProof = await call('logideal_deal_proof', { id, wallet: 'bob' });
  assert.equal(heroProof.ok, false);
  assert.ok(String(heroProof.error).includes('only the client wallet'));

  const thirdProof = await call('logideal_deal_proof', { id, wallet: 'carol2' });
  assert.equal(thirdProof.ok, false);
  assert.ok(String(thirdProof.error).includes('only the client wallet'));

  const unsettledProof = await call('logideal_deal_proof', { id: dNP.deal.id, wallet: 'alice' });
  assert.equal(unsettledProof.ok, false);
  assert.ok(String(unsettledProof.error).includes('no settled'));

  const noProof = await call('logideal_verify_proof', {});
  assert.equal(noProof.ok, false);
  assert.ok(String(noProof.error).includes('proof is required'));

  const testProofExp = await call('logideal_deal_proof', { id: dT.deal.id, wallet: 'alice' });
  assert.equal(testProofExp.ok, true, 'test deal proof exports honestly');
  assert.equal(testProofExp.verification.ok, false);
  assert.equal(testProofExp.verification.receipt.real, false);
  const testProofVer = await call('logideal_verify_proof', { proof: testProofExp.proof });
  assert.equal(testProofVer.ok, false);
  assert.equal(testProofVer.receipt.ok, false);
}

// ===== 13b. 裁决可审计工具：输入承诺 + 独立收据 + negativeRecord + 离线复算 =====
{
  const audit = await call('logideal_verdict_audit', { id, wallet: 'alice' });
  assert.equal(audit.ok, true, 'settled deal exports verdict audit');
  assert.equal(audit.verification.ok, true, audit.verification.errors?.join('; '));
  assert.equal(audit.verdictAudit.verdictReceipt.schema, 'logideal-verdict-receipt@1');
  assert.ok(audit.verdictAudit.verdictReceipt.signer.role === 'verdict-signer');
  assert.ok(Array.isArray(audit.verdictAudit.verdictReceipt.negativeRecord.unchecked));
  assert.ok(!JSON.stringify(audit.verdictAudit).includes('apiKey'));

  const tampered = JSON.parse(JSON.stringify(audit.verdictAudit.verdictReceipt));
  tampered.verdict.outcome = tampered.verdict.outcome === 'release' ? 'refund' : 'release';
  const bad = verifyVerdictChain({ inputCommit: audit.verdictAudit.inputCommit, verdictReceipt: tampered });
  assert.equal(bad.ok, false, 'tampered verdict fails offline chain verification');
}

// ===== 14. v0.2.9 授权撤销工具：正常撤销 / 非授权方被拒 / 自撤被拒 / 缺 agent 被拒 =====
{
  const dR = await call('logideal_create_deal', {
    wallet: 'alice', title: 'MCP撤销测试', filePath: join(root, 'coins.png'), faceValue: '1 图片币',
  });
  assert.equal(dR.ok, true);
  const rid = dR.deal.id;
  await call('logideal_accept_deal', { id: rid, wallet: 'bob' });
  const agent = 'agent-client-mcp-01';

  const okRev = await call('logideal_revoke_agent', {
    id: rid, wallet: 'alice', agent, principal: 'client',
    reason: 'owner withdrew agent authority', authorityRecordRef: 'caar:verdict-mcp',
  });
  assert.equal(okRev.ok, true, 'client wallet revokes a client-side agent');
  assert.equal(okRev.deal.authorityRevocations.length, 1);
  const entry = okRev.deal.authorityRevocations[0];
  assert.equal(entry.by, alice.walletId);
  assert.equal(entry.agent, agent);
  assert.equal(entry.principal, 'client');
  assert.equal(entry.authorityRecordRef, 'caar:verdict-mcp');
  assert.ok(typeof entry.pub === 'string' && entry.pub.length > 0, 'signer pub recorded');
  assert.ok(typeof entry.sig === 'string' && entry.sig.length > 0, 'wallet signature recorded');
  assert.ok((okRev.deal.log || []).some((l) => l.event === 'authority revoked'), 'log records the revocation');
  assert.equal((await call('logideal_get_deal', { id: rid })).deal.authorityRevocations.length, 1, 'mirrored to both copies');
  // gateScope 诚实标注：非钱包 agent ID 不触发履约门禁
  assert.equal(okRev.gateScope.agentIsPartyWallet, false, 'gateScope: non-wallet agent is not the party wallet');
  assert.deepEqual(okRev.gateScope.gatedActions, [], 'gateScope: no fulfilment gates for a non-wallet agent ID');
  assert.equal(okRev.gateScope.autoConfirmBlocked, true, 'gateScope: auto-confirm blocked');
  assert.ok(/cannot fire|not the/i.test(String(okRev.gateScope.note)), 'gateScope note states the boundary honestly');

  const foreign = await call('logideal_revoke_agent', { id: rid, wallet: 'carol2', agent: 'agent-x' });
  assert.equal(foreign.ok, false, 'non-party wallet rejected');
  assert.ok(/only (a deal party|the)/.test(String(foreign.error)), 'one-line refusal for non-party');

  const badPrincipal = await call('logideal_revoke_agent', { id: rid, wallet: 'alice', agent: 'agent-x', principal: 'nobody' });
  assert.equal(badPrincipal.ok, false, 'invalid principal rejected');
  assert.ok(String(badPrincipal.error).includes('principal'), 'invalid principal → one-line error');

  const heroRevokesClient = await call('logideal_revoke_agent', { id: rid, wallet: 'bob', agent: 'agent-x', principal: 'client' });
  assert.equal(heroRevokesClient.ok, false, 'hero revoking client-side agent is forbidden by the permission matrix');
  assert.ok(/only the|forbidden/i.test(String(heroRevokesClient.error)), 'one-line refusal for out-of-matrix principal');

  const self = await call('logideal_revoke_agent', { id: rid, wallet: 'alice', agent: alice.walletId });
  assert.equal(self.ok, false, 'self-revocation rejected');
  assert.ok(String(self.error).includes('self-revocation'), 'one-line self-revocation error');

  const noAgent = await call('logideal_revoke_agent', { id: rid, wallet: 'alice' });
  assert.equal(noAgent.ok, false, 'missing agent rejected');
  assert.ok(String(noAgent.error).includes('agent is required'), 'one-line missing-agent error');

  const dup = await call('logideal_revoke_agent', { id: rid, wallet: 'alice', agent });
  assert.equal(dup.ok, false, 'duplicate revocation rejected');
  assert.ok(String(dup.error).includes('already revoked'), 'idempotency guard');

  const heroRev = await call('logideal_revoke_agent', { id: rid, wallet: 'bob', agent: 'agent-hero-mcp-01', principal: 'hero' });
  assert.equal(heroRev.ok, true, 'hero wallet revokes a hero-side agent');
  assert.equal(heroRev.deal.authorityRevocations[1].by, bob.walletId);
  assert.equal(heroRev.gateScope.settlementReleaseDowngraded, true, 'hero-side revocation downgrades release');

  // v2.1 根因入口：owner(client) 撤销 hero 侧 agent，agent 直接等于 hero 钱包（Tymofii 原始场景）
  const ownerRevokesHeroWallet = await call('logideal_revoke_agent', {
    id: rid, wallet: 'alice', principal: 'hero', agent: bob.walletId,
    reason: 'owner revoked the entrusted hero agent',
  });
  assert.equal(ownerRevokesHeroWallet.ok, true, 'owner can revoke a hero-side agent whose id equals the hero wallet');
  const heroEntry = ownerRevokesHeroWallet.deal.authorityRevocations.at(-1);
  assert.equal(heroEntry.by, alice.walletId, 'by = revoking client wallet (decoupled from principal)');
  assert.equal(heroEntry.agent, bob.walletId, 'agent = hero wallet id');
  assert.equal(heroEntry.principal, 'hero', 'principal explicitly passed and preserved');
  assert.ok(typeof heroEntry.pub === 'string' && typeof heroEntry.sig === 'string' && heroEntry.sig.length > 0, 'revoker signs the entry');
  assert.equal(ownerRevokesHeroWallet.gateScope.agentIsPartyWallet, true, 'gateScope: agent equals the principal party wallet');
  assert.equal(ownerRevokesHeroWallet.gateScope.partyRole, 'hero', 'gateScope: partyRole = hero');
  assert.deepEqual(
    ownerRevokesHeroWallet.gateScope.gatedActions,
    ['deliver', 'submit evidence', 'answer hearing', 'manual adjudication'],
    'gateScope: all 4 fulfilment gates are reachable for agent = hero wallet',
  );
  assert.equal(ownerRevokesHeroWallet.gateScope.autoConfirmBlocked, true, 'gateScope: auto-confirm blocked');
  assert.equal(ownerRevokesHeroWallet.gateScope.settlementReleaseDowngraded, true, 'gateScope: release downgraded to refund');
  assert.equal((await call('logideal_get_deal', { id: rid })).deal.authorityRevocations.length, 3, 'owner-initiated hero revocation synced to hero copy');
}

child.kill();
console.log('✅ MCP end-to-end passed (initialize/tools.list=26/trade flow/dual-sign real/test-flag/default-wallet/self-accept-blocked/recordHash/failed-burn/errors/path-guards/connectors/pairing+folder-pull/receipt+proof+verify/revoke-agent + 4xP1 repro + protocol probes)');
rmSync(root, { recursive: true, force: true });
process.exit(0);
