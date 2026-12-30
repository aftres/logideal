// LogiDeal v0.1 — API 端到端测试（D-20 语义 + D-23 账户层）：起服 → 多钱包 REST 完整流程 → 关服
// 追加：下载端点三态、base64 创建模式、静态托管、防穿越、账号端点（GET/POST/DELETE /wallets）、
//       自卖自买拦截、双签 real、测试任务不计信誉
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, mkdirSync, existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { startApi } from '../src/api.js';
import { makeRevocationCard } from '../src/peer.js';
import { openWalletHost } from '../src/wallet.js';
import { registerBtcReadonly } from '../src/plugins/btc-readonly.js';

// §10 第 3 步：REST 冒烟也显式加载只读观察者（生产入口 bin/logideal.js 同样加载）。
registerBtcReadonly();

const root = mkdtempSync(join(tmpdir(), 'logideal-api-'));
writeFileSync(join(root, 'coins.png'), 'fake-money-bytes-api');
const server = startApi({ port: 8799, root, opencodeProbe: async () => '1.18.11' }); // T11.8：注入版本探测，不真调 opencode CLI
await new Promise((r) => setTimeout(r, 300));

// T4.1：仅绑定 127.0.0.1 → 测试也走 127.0.0.1
const base = 'http://127.0.0.1:8799';
const post = (path, body) => fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }).then((r) => r.json());
const patch = (path, body) => fetch(base + path, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json());
const get = (path) => fetch(base + path).then((r) => r.json());

const health = await get('/health');
assert.equal(health.ok, true);
assert.equal(health.protocol, 1, 'D-45: /health exposes the trading protocol version so two machines can align');
assert.ok(health.wallets >= 1, 'default wallet bootstrapped');
// D-35：全新数据目录 → firstRun，且只有一个钱包时明确告诉调用方下一步
assert.equal(health.firstRun, true, 'D-35: fresh data dir is first run');
assert.equal(health.ready, false, 'D-35: one wallet is not enough for a deal');
assert.ok(String(health.hint).includes('second wallet'), 'D-35: health hint names the next action (create a second wallet)');

// D-35：第一次使用引导——给第一个钱包取名，并记住已引导
const onb = await post('/onboarding', { name: 'owner' });
assert.equal(onb.ok, true, 'D-35: onboarding endpoint works');
assert.equal(onb.wallet.name, 'owner', 'D-35: the first wallet is renamed by the user');
const metaAfterOnb = await get('/meta');
assert.equal(metaAfterOnb.firstRun, false, 'D-35: onboarding marks the install as no longer first-run');
assert.equal(metaAfterOnb.wallets[0].name, 'owner', 'D-35: the chosen name persists');

// ===== D-23 账号端点：新建两个钱包 =====
const emptyName = await post('/wallets', { name: '   ' });
assert.ok(String(emptyName.error).includes('non-empty'), 'blank wallet name rejected');
const alice = await post('/wallets', { name: 'alice' });
const bob = await post('/wallets', { name: 'bob' });
assert.match(alice.walletId, /^[0-9a-f]{16}$/);
assert.equal(alice.short, alice.walletId.slice(0, 8));
const wallets = await get('/wallets');
assert.equal(wallets.length, 3, 'default + alice + bob');
assert.equal(wallets.filter((w) => w.default).length, 1, 'exactly one default wallet');
const defWallet = wallets.find((w) => w.default);
assert.equal(defWallet.name, 'owner', 'D-35: new wallets never steal the default identity');
// 显式切换默认身份：POST /wallets/:id/default（可传名字），并切回
const switched = await post(`/wallets/${bob.walletId}/default`, {});
assert.equal(switched.walletId, bob.walletId, 'D-35: default can be switched explicitly');
const restored = await post(`/wallets/${defWallet.walletId}/default`, {});
assert.equal(restored.walletId, defWallet.walletId, 'D-35: default switched back');
const healthReady = await get('/health');
assert.equal(healthReady.ready, true, 'D-35: two wallets → ready');
assert.equal(healthReady.hint, null, 'D-35: no hint once ready');

// ===== 完整成功路径（alice 挂 → bob 接）：双签 → real=true 已核实 =====
const deal = await post('/deals', { wallet: alice.name, title: 'API护送任务', filePath: join(root, 'coins.png'), faceValue: '50 图片币', terms: 'hero says fulfilled' });
assert.ok(deal.id);
assert.equal(deal.state, 'posted');
assert.equal(deal.faceValue, '50 图片币');
assert.equal(deal.client, alice.walletId, 'client = 挂单钱包 walletId（钱包=身份证）');
assert.equal(deal.walletName, 'alice', '挂单钱包名标注');
assert.ok(deal.clientSig, 'client 签发布');
assert.ok(!('price' in deal) && !('currency' in deal), 'no legacy price/currency fields');
const wrongClient = await post('/deals', { wallet: alice.name, client: 'bob', title: 'x', filePath: join(root, 'coins.png'), faceValue: '1' });
assert.ok(String(wrongClient.error).includes('wallet identity'), 'legacy client field must match wallet identity');

// ① 同一钱包接自己的任务 → 一句话拒绝（D-22 钱包层拦截）
const selfAccept = await post(`/deals/${deal.id}/accept`, { wallet: alice.walletId });
assert.ok(String(selfAccept.error).includes('Create a second wallet'), 'same-wallet self-dealing rejected with an actionable next step');
assert.equal((await get(`/deals/${deal.id}`)).hero, null, 'rejected accept polluted nothing');

// bob 钱包接单 → deal 镜像进 bob 钱包 + heroSig
const accepted = await post(`/deals/${deal.id}/accept`, { wallet: bob.name });
assert.equal(accepted.hero, bob.walletId);
assert.equal(accepted.walletName, 'bob');
assert.ok(accepted.heroSig, 'hero 签接单');
await post(`/deals/${deal.id}/evidence`, { wallet: bob.name, content: 'done. fulfilled' });
const done = await post(`/deals/${deal.id}/settle`, { wallet: bob.name, adjudicator: 'mock' });
assert.equal(done.state, 'settled');
assert.ok(done.recordHash, 'recordHash generated');
assert.equal(done.record.real, true, '双签齐全 → real=true 已核实');
assert.equal(done.record.realLabel, '已核实');
assert.ok(done.record.settleConfirmedSig.client && done.record.settleConfirmedSig.hero, '结算双方确认签名');
assert.equal(done.record.heroSig, accepted.heroSig, 'record carries the heroSig');
const listed = await get('/deals');
assert.equal(listed.length, 1, 'aggregate board dedupes dual copies');
// D-31：每个身份一个独立看板——?wallet 只返回该身份相关单；别人的单靠合约码看
const bobBoard = await get('/deals?wallet=' + bob.walletId);
assert.equal(bobBoard.length, 1, 'D-31: hero sees the deal it took');
assert.ok(bobBoard.every((d) => d.client === bob.walletId || d.hero === bob.walletId), 'D-31: scoped board has no foreign deals');
const defW = (await get('/wallets')).find((w) => w.default);
const defBoard = await get('/deals?wallet=' + defW.walletId);
assert.equal(defBoard.length, 0, 'D-31: an uninvolved wallet sees an empty board');

// 下载端点：party 既认 walletId 也认钱包名（AI 常拿名字调用）
const dl = await fetch(`${base}/deals/${deal.id}/download?party=${encodeURIComponent(bob.name)}`);
assert.equal(dl.status, 200);
const heroBytes = Buffer.from(await dl.arrayBuffer());
assert.ok(Buffer.compare(heroBytes, await readFile(join(root, 'coins.png'))) === 0, 'hero download byte-identical to deposited money');
const dlAgain = await fetch(`${base}/deals/${deal.id}/download?party=${bob.walletId}`);
assert.equal(dlAgain.status, 200, 'success never auto-burns ciphertext/key: repeat download still works');
const dlAgainBytes = Buffer.from(await dlAgain.arrayBuffer());
assert.ok(dlAgainBytes.equals(heroBytes), 'repeat download is byte-identical');
const dlWrong = await fetch(`${base}/deals/${deal.id}/download?party=${alice.walletId}`);
assert.equal(dlWrong.status, 403, 'client wallet cannot take money on settled quest');

// ===== 失败路径：无 fulfilled 证据 → failed → 仅失败自动焚毁密文+K；证据/哈希/失败记录保留；失败单需委托方授权一键重发 =====
const deal2 = await post('/deals', { wallet: 'alice', title: 'API失败任务', filePath: join(root, 'coins.png'), faceValue: '10 图片币' });
await post(`/deals/${deal2.id}/accept`, { wallet: 'bob' });
await post(`/deals/${deal2.id}/evidence`, { wallet: 'alice', content: 'still waiting' });
const failed = await post(`/deals/${deal2.id}/settle`, { wallet: 'alice', adjudicator: 'mock' });
assert.equal(failed.state, 'failed');
assert.equal(failed.evidence.length, 1, 'evidence preserved via API failure');
assert.ok(failed.record && failed.record.outcome === 'refund', 'failed deal keeps final dual-signed record');
assert.ok(failed.recordHash, 'failed deal keeps recordHash');
assert.equal(failed.failurePrompt?.action?.requiresClientAuthorization, true, 'failurePrompt requires client authorization');
const refundDl = await fetch(`${base}/deals/${deal2.id}/download?party=${alice.walletId}`);
assert.equal(refundDl.status, 403, 'failed transaction burned ciphertext+K: client cannot retrieve ciphertext, must reissue');
const refundErr = await refundDl.json();
assert.equal(refundErr.failurePrompt?.action?.requiresClientAuthorization, true, '403 response carries failurePrompt');
assert.equal(refundErr.failurePrompt?.recordHash, failed.recordHash, 'failurePrompt names preserved recordHash');
const heroTry = await fetch(`${base}/deals/${deal2.id}/download?party=${bob.walletId}`);
assert.equal(heroTry.status, 403, 'hero wallet cannot take money on failed quest');
// 只有委托方钱包能授权一键重发；失败记录/哈希归档保留；回到 posted 可重新接单
const wrongReissue = await post(`/deals/${deal2.id}/reissue`, { wallet: 'bob' });
assert.ok(String(wrongReissue.error).includes('only the client'), 'non-client reissue rejected');
const reissued = await post(`/deals/${deal2.id}/reissue`, { wallet: 'alice' });
assert.equal(reissued.reissued, true, 'client one-click reissue accepted');
assert.equal(reissued.state, 'posted', 'reissued deal returns to posted for retry');
assert.equal(reissued.reissueCount, 1, 'reissue count incremented');
assert.ok(reissued.previousFailure?.recordHash === failed.recordHash, 'previous failure prompt/hash archived');
assert.ok(reissued.previousFailures?.[0]?.record?.outcome === 'refund', 'previous failed record archived');
assert.equal((await get(`/deals/${deal2.id}/verify`)).found, true, 'reissue produced fresh ciphertext');

// 超时兜底 → failed（双方副本同步）
const deal3 = await post('/deals', { wallet: 'alice', title: 'API超时任务', filePath: join(root, 'coins.png'), faceValue: '5 图片币', timeoutSec: 0.001 });
await post(`/deals/${deal3.id}/accept`, { wallet: 'bob' });
await new Promise((r) => setTimeout(r, 5));
const to = await post(`/deals/${deal3.id}/refund`, {});
assert.equal(to.state, 'failed');
assert.equal(to.verdict.adjudicator, 'fallback');
const heroTry2 = await fetch(`${base}/deals/${deal3.id}/download?party=${bob.walletId}`);
assert.equal(heroTry2.status, 403, 'hero forbidden on failed (ciphertext+K auto-burned on failure)');

// 下载缺 party 参数 → 403 一句话
const noParty = await fetch(`${base}/deals/${deal3.id}/download`);
assert.equal(noParty.status, 403);
assert.ok(String((await noParty.json()).error).includes('party'), 'one-line 403 for missing party');

// ===== ③ 缺 hero 签（模拟：posted 单无接单方，client 钱包手动自判 release）→ 待对方核实 =====
// hero 未接单 → 无 heroSig/无 hero 确认签 → real=false 待对方核实（单方判定的真实场景）
const noHero = await post('/deals', { wallet: 'alice', title: '单方直判', filePath: join(root, 'coins.png'), faceValue: '3 图片币' });
const partial = await post(`/deals/${noHero.id}/settle`, { wallet: 'alice', adjudicator: 'manual', outcome: 'release', reason: 'self-judged without hero' });
assert.equal(partial.state, 'settled');
assert.equal(partial.record.real, false, 'missing hero wallet sig → real=false');
assert.equal(partial.record.realLabel, '待对方核实', '缺任一签 = 待对方核实');
assert.equal(partial.record.heroSig ?? null, null, 'no heroSig');

// ===== ④ 测试任务：record.real 恒 false「测试」，信誉统计排除 =====
const testDeal = await post('/deals', { wallet: 'alice', title: 'API测试任务', filePath: join(root, 'coins.png'), faceValue: '7 图片币', test: true });
assert.equal(testDeal.test, true);
await post(`/deals/${testDeal.id}/accept`, { wallet: 'bob' });
await post(`/deals/${testDeal.id}/evidence`, { wallet: 'bob', content: 'fulfilled' });
const testSettled = await post(`/deals/${testDeal.id}/settle`, { wallet: 'bob', adjudicator: 'mock' });
assert.equal(testSettled.state, 'settled');
assert.equal(testSettled.record.real, false, 'test quest real 恒 false');
assert.equal(testSettled.record.realLabel, '测试');
const meta = await get('/meta');
assert.equal(meta.reputation.test, 1, 'test quest counted in test bucket');
assert.equal(meta.reputation.verified, 1, 'only the dual-signed deal counts as verified');
assert.equal(meta.reputation.pending, 1, 'partial-sig deal counted as pending, not verified');
assert.ok(meta.wallets.length === 3, 'meta lists all wallets');

// ===== T9.9 回归（P1 资金级）：两笔任务封同一内容文件（同 sha256）——独立封印/独立开印 =====
// 旧 bug：burn 按 sha256 扫描删"第一个匹配"→ 误删另一笔已 settled 的封印 → 勇者取钱 403
const dealS1 = await post('/deals', { wallet: 'alice', title: '同文件一', filePath: join(root, 'coins.png'), faceValue: '6 图片币' });
await post(`/deals/${dealS1.id}/accept`, { wallet: 'bob' });
await post(`/deals/${dealS1.id}/evidence`, { wallet: 'bob', content: 'done. fulfilled' });
const dup1 = await post(`/deals/${dealS1.id}/settle`, { wallet: 'alice', adjudicator: 'mock' });
assert.equal(dup1.state, 'settled', '1st deal settled (money still in escrow, unclaimed)');
const dealF2 = await post('/deals', { wallet: 'alice', title: '同文件二', filePath: join(root, 'coins.png'), faceValue: '4 图片币' });
assert.equal(dealS1.asset.sha256, dealF2.asset.sha256, 'same money file content = same sha256');
assert.notEqual(dealS1.asset.ref, dealF2.asset.ref, 'each intake gets its own ciphertext ref');
const dupFail = await post(`/deals/${dealF2.id}/settle`, { wallet: 'alice', adjudicator: 'manual', outcome: 'refund', reason: 'dup-sha regression' });
assert.equal(dupFail.state, 'failed');
// 第 2 笔失败自动焚毁只删自己的 ref（同 sha256 的第 1 笔封印不受影响）
assert.equal((await get(`/deals/${dealF2.id}/verify`)).found, false, '2nd deal failed ciphertext burned by ref (same sha256 as 1st)');
const dupRefund = await fetch(`${base}/deals/${dealF2.id}/download?party=${alice.walletId}`);
assert.equal(dupRefund.status, 403, 'failed deal download returns failurePrompt instead of burned ciphertext');
assert.equal((await dupRefund.json()).failurePrompt?.action?.requiresClientAuthorization, true, 'failed deal prompt points to client reissue');
// 第 1 笔（settled）封印未被误删：verify 通过 + 勇者可取（200，逐字节一致）
assert.equal((await get(`/deals/${dealS1.id}/verify`)).found, true, '1st deal ciphertext intact after 2nd failure burn (T9.9)');
const dupHero = await fetch(`${base}/deals/${dealS1.id}/download?party=${bob.walletId}`);
assert.equal(dupHero.status, 200, 'hero can still take money of 1st deal (no false "already retrieved")');
assert.ok(Buffer.compare(Buffer.from(await dupHero.arrayBuffer()), await readFile(join(root, 'coins.png'))) === 0, '1st deal money byte-identical after sibling burn');
// 成功路径不自动焚毁：第 1 笔再次下载仍 200 且逐字节一致
const dupHeroAgain = await fetch(`${base}/deals/${dealS1.id}/download?party=${bob.walletId}`);
assert.equal(dupHeroAgain.status, 200, '1st deal success download never auto-burns');
assert.equal((await fetch(`${base}/deals/${dealF2.id}/download?party=${alice.walletId}`)).status, 403, '2nd deal failure download stays 403 until client reissues');

// ===== T4.1 断言（D-23 更新）=====
// 静态托管：GET / 返回单文件 ui/index.html，/ui/ 下可达，穿越被拦
const page = await fetch(base + '/').then((r) => {
  assert.ok(String(r.headers.get('content-type')).includes('text/html; charset=utf-8'));
  return r.text();
});
assert.ok(page.includes('LOGIDEAL') && page.includes('MAGIDEAL'), 'GET / serves the T12 UI (two faces)');
assert.equal((await fetch(base + '/ui/index.html')).status, 200, 'single-file UI reachable under /ui/');
assert.equal((await fetch(base + '/ui/%2e%2e/%2e%2e/package.json')).status, 404, 'path traversal blocked');

// ===== D-35（AI 第一用户）：机读发现性 + 干净错误 =====
const apiIndex = await get('/api');
assert.equal(apiIndex.ok, true, 'GET /api returns a machine-readable index');
assert.ok(Array.isArray(apiIndex.quickstart) && apiIndex.quickstart.length >= 5, 'index lists the quickstart flow');
assert.ok(apiIndex.endpoints.includes('POST /onboarding'), 'index advertises onboarding');
assert.ok(apiIndex.endpoints.includes('POST /deals/:id/revoke-agent'), 'index advertises the authority revocation endpoint');
assert.ok(apiIndex.endpoints.some((e) => e.includes('revocation-card')), 'index advertises revocation-card import');
const spec = await get('/openapi.json');
assert.equal(spec.openapi, '3.0.3', 'GET /openapi.json serves an OpenAPI document');
assert.ok(spec.paths['/deals/{id}/download'], 'OpenAPI documents the download endpoint');
assert.ok(spec.paths['/deals/{id}/revoke-agent']?.post, 'OpenAPI documents POST /deals/{id}/revoke-agent');
assert.ok(String(spec.paths['/deals/{id}/revoke-agent'].post.responses[200].description).includes('gateScope'), 'OpenAPI documents gateScope');
assert.ok(spec.paths['/deals/import']?.post, 'OpenAPI documents POST /deals/import');
assert.ok(String(spec.paths['/deals/import'].post.summary).includes('revocation-card'), 'OpenAPI lists revocation-card');
assert.ok(spec.paths['/verify/payment'], 'OpenAPI documents the read-only payment verifier');
// §10 第 3 步：只读观察者清单与核验端点（不联网的失败路径先验）
const obs = await get('/observers');
assert.equal(obs.ok, true);
const btc = obs.observers.find((o) => o.name === 'btc-mainnet');
assert.ok(btc, 'btc-mainnet observer is loaded by the app entry');
assert.equal(btc.capabilities.readOnly, true);
assert.equal(btc.capabilities.movesFunds, false);
const badPay = await post('/verify/payment', { address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', txid: 'aa'.repeat(32), amount: '1' });
assert.ok(String(badPay.error).includes('not a Bitcoin mainnet address'), 'testnet address refused before any network call');
const noObs = await post('/verify/payment', { observer: 'nope', address: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', txid: 'aa'.repeat(32), amount: '1' });
assert.ok(String(noObs.error).includes('observer not found'), 'unknown observer is refused');
// 地址归属证明：挑战可生成；脚本级地址在验证前被拒（不联网）
const chal = await post('/verify/address/challenge', { dealId: 'deal_1', address: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', nonce: 'n-1' });
assert.equal(chal.ok, true);
assert.match(chal.challenge, /^logideal\/address-proof@1\|deal:deal_1\|address:1BoatSLRHtKNngkdXEeobR76b53LETtpyT\|nonce:n-1$/);
const scriptProof = await post('/verify/address', { address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', pubkey: '02' + '11'.repeat(32), signature: '30'.repeat(8), challenge: 'logideal/address-proof@1|deal:d|address:3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy|nonce:n' });
assert.ok(String(scriptProof.error).includes('p2pkh/p2wpkh only'), 'script-level addresses need script-level proofs');
const missing = await fetch(base + '/deals/does-not-exist');
assert.equal(missing.status, 404, 'unknown deal → 404, not 400');
assert.ok(String((await missing.json()).error).includes('deal not found'), 'unknown deal → one-line error');
const relPath = await post('/deals', { wallet: 'alice', title: 't', filePath: 'relative.txt', faceValue: '1' });
assert.ok(String(relPath.error).includes('absolute path'), 'relative filePath → human error, no raw ENOENT');
assert.ok(!String(relPath.error).includes('ENOENT'), 'no Node ENOENT leaked to the caller');

// base64 模式：字节哈希与 sha256 一致
const raw = 'hello-logideal-bytes';
const b64 = Buffer.from(raw).toString('base64');
const dealB = await post('/deals', { wallet: 'alice', title: 'base64模式', filename: 'hello.txt', contentBase64: b64, faceValue: '1 图片币' });
assert.ok(dealB.id, 'base64 create ok');
assert.equal(dealB.asset.name, 'hello.txt');
assert.equal(dealB.asset.sha256, createHash('sha256').update(raw).digest('hex'), 'base64 sha256 matches bytes');
assert.equal(dealB.asset.size, Buffer.byteLength(raw));

// 二选一：都不给 / 两个都给 / base64 缺 filename → 各自报错
const neither = await post('/deals', { wallet: 'alice', title: 't', faceValue: '1' });
assert.ok(String(neither.error).includes('filePath or contentBase64'), 'neither mode rejected');
const both = await post('/deals', { wallet: 'alice', title: 't', filePath: join(root, 'coins.png'), contentBase64: b64, faceValue: '1' });
assert.ok(String(both.error).includes('mutually exclusive'), 'filePath + contentBase64 rejected');
const noName = await post('/deals', { wallet: 'alice', title: 't', contentBase64: b64, faceValue: '1' });
assert.ok(String(noName.error).includes('filename'), 'base64 without filename rejected');

const listed2 = await get('/deals');
assert.equal(listed2.length, 8, 'all quests persisted (aggregate; incl. 2 dup-sha T9.9 deals)');

// ===== D-21 manual：REST 透传 outcome/reason/party（party = 钱包 walletId）=====
const dealM = await post('/deals', { wallet: 'alice', title: 'API手动任务', filePath: join(root, 'coins.png'), faceValue: '20 图片币' });
await post(`/deals/${dealM.id}/accept`, { wallet: 'bob' });
const manualOk = await post(`/deals/${dealM.id}/settle`, { wallet: 'alice', adjudicator: 'manual', outcome: 'release', reason: 'I checked it myself', party: 'alice' });
assert.equal(manualOk.state, 'settled', 'REST manual release → settled');
assert.equal(manualOk.verdict.adjudicator, `manual:${alice.walletId}`, 'REST manual verdict names the party wallet');
assert.equal(manualOk.record.real, true, 'manual release with both wallet signers verifies');
const badParty = await post('/deals', { wallet: 'alice', title: 'API越权手动', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
const aiUnset = await post(`/deals/${badParty.id}/settle`, { wallet: 'alice', adjudicator: 'ai' });
assert.ok(String(aiUnset.error).includes('not configured'), 'D-35: AI without a key says "not configured"');
assert.ok(String(aiUnset.error).includes('POST /config'), 'D-35: AI error gives the configuration step');
const manualBad = await post(`/deals/${badParty.id}/settle`, { wallet: 'alice', adjudicator: 'manual', outcome: 'release', party: 'evil' });
assert.ok(String(manualBad.error).includes('only a deal party'), 'non-party manual rejected via REST, one line');
assert.equal((await get(`/deals/${badParty.id}`)).state, 'posted', 'state untouched after REST manual rejection');

// ===== connector 注册/拉黑（复审修复语义保持；注册表 per-wallet）=====
const regd = await post('/connectors', { wallet: 'alice', id: 'c1', name: 'REST市场' });
assert.equal(regd.id, 'c1', 'REST register returns connector record');
assert.ok(regd.registeredAt, 'REST register record has registeredAt');
const denyGhost = await post('/connectors/ghost/deny', { wallet: 'alice', reason: 'x' });
assert.ok(String(denyGhost.error).includes('not registered'), 'REST deny unregistered id → 一句话错误');
const denied = await post('/connectors/c1/deny', { wallet: 'alice', reason: 'suspicious' });
assert.equal(denied.denied, 'c1', 'REST deny registered id ok');
const reReg = await post('/connectors', { wallet: 'alice', id: 'c1', name: 'x' });
assert.ok(String(reReg.error).includes('denylisted'), 'deny 后不可再注册');

// ===== T9.1 改名：PATCH /wallets/:id {name}——walletId 不变，名字只是标签 =====
const renamed = await patch(`/wallets/${bob.walletId}`, { name: 'bobby' });
assert.equal(renamed.name, 'bobby', 'PATCH /wallets/:id renames the wallet');
const afterRename = await get('/wallets');
assert.ok(afterRename.some((w) => w.walletId === bob.walletId && w.name === 'bobby'), 'rename reflected in GET /wallets');
const dealPostRename = await post('/deals', { wallet: bob.walletId, title: '改名后任务', filePath: join(root, 'coins.png'), faceValue: '2 图片币' });
assert.equal(dealPostRename.walletName, 'bobby', 'new deal annotated with new wallet name');
const blankRename = await patch(`/wallets/${bob.walletId}`, { name: '   ' });
assert.ok(String(blankRename.error).includes('non-empty'), 'blank rename rejected');
await patch(`/wallets/${bob.walletId}`, { name: 'bob' }); // 改回，删号确认词仍用 'bob'

// ===== T10.3 放弃/取消（REST）：放弃后他人可接（200）且原 hero 不再是当事方 =====
const dealR = await post('/deals', { wallet: 'alice', title: 'API放弃任务', filePath: join(root, 'coins.png'), faceValue: '15 图片币' });
const accR = await post(`/deals/${dealR.id}/accept`, { wallet: 'bob' });
assert.equal(accR.state, 'accepted', 'bob accepts first');
const relR = await post(`/deals/${dealR.id}/relinquish`, { wallet: 'bob' });
assert.equal(relR.state, 'posted', 'REST relinquish → posted (others can accept)');
assert.equal(relR.hero ?? null, null, 'hero cleared by REST relinquish');
assert.ok((relR.log || []).some((l) => l.event === 'relinquished by hero'), 'relinquish logged');
const carol = await post('/wallets', { name: 'carol' });
const accC = await post(`/deals/${dealR.id}/accept`, { wallet: carol.name });
assert.equal(accC.state, 'accepted', 'another wallet can accept after relinquish (200)');
assert.equal(accC.hero, carol.walletId, 'new hero = carol');
assert.ok(accC.client !== bob.walletId && accC.hero !== bob.walletId, 'original hero no longer a party');
const relWrong = await post(`/deals/${dealR.id}/relinquish`, { wallet: 'alice' });
assert.ok(String(relWrong.error).includes('only the current hero'), 'non-hero relinquish rejected (one line)');

// ===== T10.3 取消任务：client 对 posted 单触发退款失败路径 → failed + 密文+K 自动焚毁 + failurePrompt =====
const dealC = await post('/deals', { wallet: 'alice', title: 'API取消任务', filePath: join(root, 'coins.png'), faceValue: '16 图片币' });
const cancelR = await post(`/deals/${dealC.id}/refund`, { wallet: 'alice' });
assert.equal(cancelR.state, 'failed', 'client cancel on posted → failed immediately (no timeout wait)');
assert.ok(String(cancelR.verdict.reason).includes('cancelled by client'), 'cancel verdict reason');
assert.ok((cancelR.log || []).some((l) => l.event === 'cancelled by client'), 'log records "cancelled by client"');
assert.equal(cancelR.failurePrompt?.reissueRequired, true, 'cancel failure returns failurePrompt');
const cancelDl = await fetch(`${base}/deals/${dealC.id}/download?party=${alice.walletId}`);
assert.equal(cancelDl.status, 403, 'failed cancel download is 403: ciphertext+K auto-burned');
const cancelErr = await cancelDl.json();
assert.equal(cancelErr.failurePrompt?.action?.requiresClientAuthorization, true, 'cancel failure prompt requires client authorization to reissue');
const cancelAgain = await fetch(`${base}/deals/${dealC.id}/download?party=${alice.walletId}`);
assert.equal(cancelAgain.status, 403, 'failed deal stays blocked until client reissues');
assert.equal((await get(`/deals/${dealC.id}/verify`)).found, false, 'cancel failure ciphertext burned');

// ===== T10.2 setup-opencode：临时 HOME 下幂等 merge，注释与已有 server 保留 =====
// T11.8：注入版本探测（1.18.11 = V1 配置格式），自动化测试从不真调 opencode CLI
const ocHome = mkdtempSync(join(tmpdir(), 'logideal-oc-'));
const ocDir = join(ocHome, '.config', 'opencode');
mkdirSync(ocDir, { recursive: true });
const ocFile = join(ocDir, 'opencode.jsonc');
// 夹具故意用旧 V2 格式（mcp.servers）→ 一键对接应迁移成 V1（mcp 直挂），条目与注释都不丢
writeFileSync(ocFile, `{
  // keep me
  "mcp": {
    "servers": {
      // browse server
      "browse": { "type": "local", "command": ["node", "browse.js"] }
    }
  }
}
`);
const oc1 = await post('/setup-opencode', { home: ocHome });
assert.equal(oc1.ok, true, 'setup-opencode ok');
assert.equal(oc1.wrote, true, 'first call writes the config');
const ocText1 = await readFile(ocFile, 'utf8');
assert.ok(ocText1.includes('// keep me') && ocText1.includes('// browse server'), 'comments preserved through V2→V1 migration (JSONC-safe)');
assert.ok(ocText1.includes('"browse"'), 'existing server (browse) preserved through migration');
assert.ok(ocText1.includes('logideal-mcp.js'), 'logideal MCP entry written');
// T11.8：写前备份 = opencode.jsonc.bak-<yyyymmdd>，内容为迁移前原文（V2 结构）
const d0 = new Date();
const ymd = `${d0.getFullYear()}${String(d0.getMonth() + 1).padStart(2, '0')}${String(d0.getDate()).padStart(2, '0')}`;
const bakFile = `${ocFile}.bak-${ymd}`;
assert.ok(existsSync(bakFile), 'T11.8: backup opencode.jsonc.bak-<yyyymmdd> created before write');
const bakText = await readFile(bakFile, 'utf8');
assert.ok(bakText.includes('"servers"') && bakText.includes('"browse"'), 'T11.8: backup holds the pre-migration V2 original');
assert.ok(!bakText.includes('logideal-mcp.js'), 'T11.8: backup predates the logideal write');
const oc2 = await post('/setup-opencode', { home: ocHome });
assert.equal(oc2.wrote, false, 'second call is idempotent (no rewrite)');
assert.equal(await readFile(ocFile, 'utf8'), ocText1, 'file content stable across repeated calls');
// 注释剥离后必须仍是合法 JSON：V1 格式下 browse 与 logideal 直挂 mcp，无 servers 残留
const ocParsed = JSON.parse(ocText1.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, ''));
assert.ok(ocParsed.mcp.browse, 'T11.8: browse lifted to mcp level (V2→V1 migration, valid JSONC)');
assert.ok(ocParsed.mcp.logideal.command[1].endsWith('logideal-mcp.js'), 'T11.8: logideal sits at mcp level (V1 format)');
assert.ok(ocParsed.mcp.logideal.command.includes('--data'), 'logideal command carries --data');
assert.ok(!ocParsed.mcp.servers, 'T11.8: no mcp.servers wrapper left after migration');
// 无配置文件 → 创建 .json（V1 格式：mcp.logideal 直挂）；重复调用幂等
const ocHome2 = mkdtempSync(join(tmpdir(), 'logideal-oc2-'));
const oc3 = await post('/setup-opencode', { home: ocHome2 });
assert.equal(oc3.wrote, true, 'creates config when absent');
assert.ok(existsSync(join(ocHome2, '.config', 'opencode', 'opencode.json')), 'creates opencode.json (not .jsonc) when neither exists');
const oc3Parsed = JSON.parse(await readFile(join(ocHome2, '.config', 'opencode', 'opencode.json'), 'utf8'));
assert.ok(oc3Parsed.mcp.logideal, 'T11.8: fresh config written in V1 format (mcp.logideal direct)');
assert.ok(!oc3Parsed.mcp.servers, 'T11.8: fresh config has no mcp.servers (V1)');
assert.equal((await post('/setup-opencode', { home: ocHome2 })).wrote, false, 'created config is idempotent on repeat');

// ===== T9.4 AI 帮写：未配置 → 一句话 400（不崩） =====
const draftNoCfg = await post('/ai-draft', { idea: '勇者把信送到集市' });
assert.ok(String(draftNoCfg.error).includes('尚未配置 AI'), 'ai-draft without AI config → one-line error');
assert.ok(!('draft' in draftNoCfg), 'no draft field on unconfigured error');

// ===== T9.3 AI 配置：POST /config 只写 config.json；/meta aiEnv 反映 config 值；key 不回显 =====
// 假 OpenAI 兼容端点（离线测试：T9.4 真调用路径）
const aiFake = createServer((req, res) => {
  let buf = '';
  req.on('data', (c) => (buf += c));
  req.on('end', () => {
    // T14.4：请求里带 REFUSE_TEST 时返回拒绝哨兵，验证服务端不落半成品
    // T14.1：PROP_REPORTED 返回"AI 判 release 但归属是转述"，用于验证结算层闸门
    let content;
    if (/REFUSE_TEST/.test(buf)) {
      content = 'LOGIDEAL_REFUSE: 涉及侮辱人格，不能起草';
    } else if (/PROP_REPORTED/.test(buf)) {
      content = JSON.stringify({
        outcome: 'release', ratio: 1, reason: 'AI: the wording looks the same', amlFlags: [],
        proposition: 'hero said the required sentence',
        checks: { subject: 'match', attribution: 'mismatch', form: 'match', negation: 'match', time: 'match' },
      });
    } else {
      content = '判定标准：勇者提交送达证据即判定完成。';
    }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ choices: [{ message: { content } }] }));
  });
});
await new Promise((r) => aiFake.listen(8797, '127.0.0.1', r));
const cfg = await post('/config', { aiKey: 'sk-test', aiBaseUrl: 'http://127.0.0.1:8797/v1', aiModel: 'test-model' });
assert.equal(cfg.saved, true, 'POST /config saved');
assert.ok(!JSON.stringify(cfg).includes('sk-test'), 'POST /config never echoes the key');
const metaCfg = await get('/meta');
assert.equal(metaCfg.aiEnv.LOGIDEAL_AI_KEY, true, 'aiEnv reflects config key (T9.3)');
assert.equal(metaCfg.aiEnv.LOGIDEAL_AI_KEY_SOURCE, 'config', 'key source = config');
assert.equal(metaCfg.aiEnv.LOGIDEAL_AI_BASE_URL, 'http://127.0.0.1:8797/v1', 'aiBaseUrl from config');
assert.equal(metaCfg.aiEnv.LOGIDEAL_AI_MODEL, 'test-model', 'aiModel from config');
assert.ok(metaCfg.adjudicators.includes('ai'), 'ai adjudicator registered after config save');
assert.equal(metaCfg.aiPrompts.judge, 'JUDGE_V2', 'T14: judge prompt version exposed in /meta');
assert.equal(metaCfg.aiPrompts.propositionGate, true, 'T14: /meta advertises the deterministic proposition gate');

// ===== T9.4 假 AI 端点：/ai-draft 走真实 OpenAI 兼容调用（共享函数） =====
const draft = await post('/ai-draft', { idea: '勇者把信送到集市' });
assert.equal(draft.ok, true, 'ai-draft succeeds with configured fake endpoint');
assert.ok(String(draft.draft).includes('判定'), 'ai-draft returns the AI draft text');

// T14.4（v0.1.1）：AI 返回拒绝哨兵 → 一句话拒绝，不返回半成品草稿
const draftRefused = await post('/ai-draft', { idea: 'REFUSE_TEST 让对方当众自辱' });
assert.ok(String(draftRefused.error).includes('已拒绝起草'), 'T14.4: refusal sentinel becomes a one-line refusal');
assert.ok(!('draft' in draftRefused), 'T14.4: no draft is returned on refusal');

// ===== A2（P1 配置被抹）：POST /config 留空 = 保持已有值，只有非空才覆盖 =====
const cfgKeep = await post('/config', { aiKey: '', aiBaseUrl: '   ', aiModel: '' });
assert.equal(cfgKeep.saved, true, 'A2: POST /config with empty values still saves');
const metaKeep = await get('/meta');
assert.equal(metaKeep.aiEnv.LOGIDEAL_AI_BASE_URL, 'http://127.0.0.1:8797/v1', 'A2: empty aiBaseUrl keeps existing value');
assert.equal(metaKeep.aiEnv.LOGIDEAL_AI_MODEL, 'test-model', 'A2: empty aiModel keeps existing value');
const cfgNew = await post('/config', { aiBaseUrl: 'http://127.0.0.1:8797/v2', aiModel: 'new-model' });
assert.equal(cfgNew.saved, true, 'A2: non-empty update saves');
const metaNew = await get('/meta');
assert.equal(metaNew.aiEnv.LOGIDEAL_AI_BASE_URL, 'http://127.0.0.1:8797/v2', 'A2: non-empty aiBaseUrl overwrites');
assert.equal(metaNew.aiEnv.LOGIDEAL_AI_MODEL, 'new-model', 'A2: non-empty aiModel overwrites');
const cfgRestore = await post('/config', { aiBaseUrl: 'http://127.0.0.1:8797/v1', aiModel: 'test-model' });
assert.equal(cfgRestore.saved, true, 'A2: restore original values for later tests');

// ===== T13 Step 3：/meta 暴露加密算法清单与当前算法；/config 可切换（只列已注册） =====
assert.ok(Array.isArray(metaCfg.cryptos) && metaCfg.cryptos.some((c) => c.name === 'aes-256-gcm'), 'meta lists registered crypto algorithms');
assert.equal(metaCfg.activeCrypto, 'aes-256-gcm', 'meta reports the active crypto algorithm');
const cfgCrypto = await post('/config', { crypto: 'aes-256-gcm' });
assert.equal(cfgCrypto.crypto, 'aes-256-gcm', 'POST /config accepts a registered crypto selection');
const unknownCrypto = await post('/config', { crypto: 'no-such-algo' });
assert.ok(String(unknownCrypto.error).includes('未知的加密算法'), 'unknown crypto rejected with a human-readable message');

// ===== ⑤ 删号：确认词错 → 拒绝；对 → 数据目录整体删除、记录全丢 =====
const badDelete = await post(`/wallets/${bob.walletId}/delete`, { confirmName: 'not-bob' });
assert.ok(String(badDelete.error).includes('确认词不匹配'), 'wrong confirm name rejected');
const stillThere = await get('/wallets');
assert.ok(stillThere.some((w) => w.walletId === bob.walletId), 'wallet intact after wrong confirm');
const goodDelete = await post(`/wallets/${bob.walletId}/delete`, { confirmName: 'bob' });
assert.equal(goodDelete.deleted, true, 'correct confirm deletes the wallet (records all gone)');
const afterDelete = await get('/wallets');
assert.ok(!afterDelete.some((w) => w.walletId === bob.walletId), 'wallet gone from list');
const metaAfter = await get('/meta');
assert.equal(metaAfter.wallets.length, 3, 'meta wallet list updated after deletion (default + alice + carol from T10.3)');

// ===== 回归：无 root 参数也能启动（实测 start.bat 崩溃修复：缺省 root 必须有兜底）=====
// 真实复现用户场景：spawn bin/logideal.js（cwd=临时目录 → 缺省 root './data' 落在临时目录，不污染仓库）
const binCwd = mkdtempSync(join(tmpdir(), 'logideal-defaultroot-'));
const binChild = spawn(process.execPath, [join(process.cwd(), 'bin', 'logideal.js')], {
  cwd: binCwd,
  env: { ...process.env, PORT: '8798' },
  stdio: ['ignore', 'pipe', 'pipe'],
});
binChild.stderr.on('data', (c) => process.stderr.write(c));
try {
  let healthBin = null;
  for (let i = 0; i < 50 && !healthBin; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try { healthBin = await fetch('http://127.0.0.1:8798/health').then((r) => r.json()); } catch { /* 未起 */ }
  }
  assert.ok(healthBin?.ok, 'bin/logideal.js starts without root (default ./data)');
  assert.ok(healthBin.wallets >= 1, 'default wallet auto-created on default root');
  const pageBin = await fetch('http://127.0.0.1:8798/').then((r) => r.text());
  assert.ok(pageBin.includes('LOGIDEAL'), 'static UI served on default root too');
} finally {
  binChild.kill();
  await new Promise((r) => setTimeout(r, 200));
  rmSync(binCwd, { recursive: true, force: true });
}

// ===== A3/T10.6：bin/logideal.js 解析 --data <dir>（优先级 --data > LOGIDEAL_DATA > 'data'）=====
const binCwd2 = mkdtempSync(join(tmpdir(), 'logideal-dataroot-'));
const dataArg = join(binCwd2, 'custom-data');
const binChild2 = spawn(process.execPath, [join(process.cwd(), 'bin', 'logideal.js'), '--data', dataArg], {
  cwd: binCwd2,
  env: { ...process.env, PORT: '8796', LOGIDEAL_DATA: join(binCwd2, 'env-should-be-ignored') },
  stdio: ['ignore', 'pipe', 'pipe'],
});
binChild2.stderr.on('data', (c) => process.stderr.write(c));
try {
  let health2 = null;
  for (let i = 0; i < 50 && !health2; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try { health2 = await fetch('http://127.0.0.1:8796/health').then((r) => r.json()); } catch { /* 未起 */ }
  }
  assert.ok(health2?.ok, 'bin/logideal.js starts with --data (A3/T10.6)');
  assert.ok(existsSync(join(dataArg, 'wallets')), '--data dir creates wallets/ (A3/T10.6)');
  assert.ok(!existsSync(join(binCwd2, 'env-should-be-ignored')), 'LOGIDEAL_DATA ignored when --data given (priority)');
} finally {
  binChild2.kill();
  await new Promise((r) => setTimeout(r, 200));
  rmSync(binCwd2, { recursive: true, force: true });
}

// ===== T13 Step 2：--crypto 外接加密模块（注册表可插拔 / 选择持久化 / 拒绝静默降级）=====
const cryptoCwd = mkdtempSync(join(tmpdir(), 'logideal-crypto-'));
const cryptoData = join(cryptoCwd, 'data');
const cryptoMod = join(cryptoCwd, 'wrap-crypto.mjs');
// 外接模块：注册一个新名字，内部复用默认实现（证明"换算法不改 escrow 编排"）
writeFileSync(cryptoMod, [
  'export function register({ registerCrypto, getCrypto, DEFAULT_CRYPTO }) {',
  '  const base = getCrypto(DEFAULT_CRYPTO);',
  "  registerCrypto('test-wrapped', { label: 'Test Wrapped', keyLen: 32, encrypt: base.encrypt, decrypt: base.decrypt });",
  "  return 'test-wrapped';",
  '}',
].join('\n'), 'utf8');
const binChild3 = spawn(process.execPath, [
  join(process.cwd(), 'bin', 'logideal.js'), '--data', cryptoData, '--crypto', cryptoMod,
], { cwd: cryptoCwd, env: { ...process.env, PORT: '8795' }, stdio: ['ignore', 'pipe', 'pipe'] });
let bin3Log = '';
binChild3.stderr.on('data', (c) => { bin3Log += c; });
binChild3.stdout.on('data', (c) => { bin3Log += c; });
binChild3.on('spawn', () => { bin3Log += `[spawned pid=${binChild3.pid}]`; });
binChild3.on('error', (e) => { bin3Log += `[error ${e.message}]`; });
let bin3Exit = null;
binChild3.on('close', (code) => { bin3Exit = code; });
const waitHealth = async (port) => {
  for (let i = 0; i < 100; i++) {
    await new Promise((r) => setTimeout(r, 100));
    try { return await fetch(`http://127.0.0.1:${port}/health`).then((r) => r.json()); } catch { /* 未起或端口被占 */ }
  }
  return null;
};
const postTo = (url, path, body) => fetch(url + path, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
}).then((r) => r.json());
try {
  const health3 = await waitHealth(8795);
  assert.ok(health3?.ok, `T13.2: bin/logideal.js starts with --crypto module (exit=${bin3Exit}, log=${bin3Log.trim().slice(-300)})`);
  const cfg = JSON.parse(await readFile(join(cryptoData, 'config.json'), 'utf8'));
  assert.equal(cfg.crypto, 'test-wrapped', 'T13.2: --crypto selection persisted to config.json');

  // 全链路：挂单（外接算法封印）→ 承接 → 自判结算 → 勇者取钱逐字节一致
  const cbase = 'http://127.0.0.1:8795';
  const alpha = await postTo(cbase, '/wallets', { name: 'alpha' });
  const beta = await postTo(cbase, '/wallets', { name: 'beta' });
  const probeBytes = Buffer.from('external crypto module escrow probe', 'utf8');
  const dealX = await postTo(cbase, '/deals', {
    wallet: alpha.walletId, title: '外接算法托管', filename: 'probe.txt',
    contentBase64: probeBytes.toString('base64'), faceValue: '1 测试币', terms: '送达即完成', timeoutSec: 3600,
  });
  assert.equal(dealX.asset.crypto, 'test-wrapped', 'T13.2: deal asset records the external algorithm name');
  const verified = await fetch(`${cbase}/deals/${dealX.id}/verify`).then((r) => r.json());
  assert.equal(verified.found, true, 'T13.2: external-algorithm ciphertext verifies against public sha256');
  await postTo(cbase, `/deals/${dealX.id}/accept`, { wallet: beta.walletId });
  await postTo(cbase, `/deals/${dealX.id}/evidence`, { wallet: beta.walletId, content: '已送达' });
  const settledX = await postTo(cbase, `/deals/${dealX.id}/settle`, { wallet: alpha.walletId, adjudicator: 'manual', outcome: 'release', reason: '验收通过' });
  assert.equal(settledX.state, 'settled', 'T13.2: deal settles under external algorithm');
  const dlX = await fetch(`${cbase}/deals/${dealX.id}/download?party=${encodeURIComponent(beta.walletId)}`);
  assert.equal(dlX.status, 200, 'T13.2: hero download works under external algorithm');
  assert.ok(Buffer.from(await dlX.arrayBuffer()).equals(probeBytes), 'T13.2: downloaded bytes identical to original');
} finally {
  binChild3.kill();
  await new Promise((r) => setTimeout(r, 300));
}

// 非法模块路径 → 一句人话 + 非 0 退出（不静默降级）
{
  const badPath = join(cryptoCwd, 'missing-module.mjs');
  const bad = spawn(process.execPath, [
    join(process.cwd(), 'bin', 'logideal.js'), '--data', join(cryptoCwd, 'bad-data'), '--crypto', badPath,
  ], { cwd: cryptoCwd, env: { ...process.env, PORT: '8795' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let errText = '';
  bad.stderr.on('data', (c) => { errText += c; });
  const badCode = await new Promise((resolve) => {
    const t = setTimeout(() => { bad.kill(); resolve('timeout'); }, 15000);
    bad.on('close', (code) => { clearTimeout(t); resolve(code); });
  });
  assert.notEqual(badCode, 0, 'T13.2: bad --crypto path exits non-zero');
  assert.ok(errText.includes('加密模块加载失败'), 'T13.2: bad --crypto path reports a human-readable reason');
}

// 数据目录要求非默认算法但本次没给 --crypto → 拒绝启动（防静默降级解密失败）
{
  const lockData = join(cryptoCwd, 'locked-data');
  mkdirSync(lockData, { recursive: true });
  writeFileSync(join(lockData, 'config.json'), JSON.stringify({ crypto: 'test-wrapped' }, null, 2));
  const locked = spawn(process.execPath, [
    join(process.cwd(), 'bin', 'logideal.js'), '--data', lockData,
  ], { cwd: cryptoCwd, env: { ...process.env, PORT: '8795' }, stdio: ['ignore', 'pipe', 'pipe'] });
  let errText2 = '';
  locked.stderr.on('data', (c) => { errText2 += c; });
  const lockedCode = await new Promise((resolve) => {
    const t = setTimeout(() => { locked.kill(); resolve('timeout'); }, 15000);
    locked.on('close', (code) => { clearTimeout(t); resolve(code); });
  });
  assert.notEqual(lockedCode, 0, 'T13.2: data dir requiring non-default algorithm refuses to start without --crypto');
  assert.ok(errText2.includes('未提供 --crypto'), 'T13.2: refusal explains the missing --crypto flag');
}
rmSync(cryptoCwd, { recursive: true, force: true });

// ===== A1（P1 缓存地狱）：UI 静态文件永不缓存，用户永远拿到最新界面 =====
const homeRes = await fetch(base + '/');
assert.equal(homeRes.headers.get('cache-control'), 'no-store', 'GET / serves Cache-Control: no-store (A1)');
const htmlRes = await fetch(base + '/ui/index.html');
assert.equal(htmlRes.headers.get('cache-control'), 'no-store', 'GET /ui/index.html also no-store (A1)');

// ===== T11.7 opencode 一等裁判：注入假 runOpencode（不烧真实额度；不真调 opencode run）=====
const ocJudgeHome = mkdtempSync(join(tmpdir(), 'logideal-ocjudge-'));
let ocFakeOut = '';
let ocLastPrompt = '';
const ocServer = startApi({
  port: 8794,
  root,
  home: ocJudgeHome, // 测试注入：全局 opencode 配置定位（真实链路用 USERPROFILE）
  runOpencode: async (promptFile) => { ocLastPrompt = await readFile(promptFile, 'utf8'); return { stdout: ocFakeOut, stderr: '' }; }, // 假执行器（记录提示词）
  opencodeProbe: async () => '1.18.11', // T11.8：注入版本探测，不真调 opencode CLI
});
const ocBase = 'http://127.0.0.1:8794';
const ocGet = (path) => fetch(ocBase + path).then((r) => r.json());
const ocPost = (path, body) => fetch(ocBase + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }).then((r) => r.json());
await new Promise((r) => setTimeout(r, 300));

// 未对接：/meta ocHooked=false；opencode-judge → ok:false 引导设置页
const metaOc0 = await ocGet('/meta');
assert.equal(metaOc0.ocHooked, false, 'T11.7: fresh home → /meta ocHooked=false');
await ocPost('/wallets', { name: 'eve' });
await ocPost('/wallets', { name: 'frank' });
const eve = (await ocGet('/wallets')).find((w) => w.name === 'eve');
const frank = (await ocGet('/wallets')).find((w) => w.name === 'frank');
const dealOc = await ocPost('/deals', {
  wallet: eve.walletId, title: 'opencode 裁判测试', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-oc').toString('base64'),
  faceValue: '10 测试币', terms: '送达即完成', timeoutSec: 3600,
});
await ocPost(`/deals/${dealOc.id}/accept`, { wallet: frank.walletId });
const judgeNoHook = await ocPost(`/deals/${dealOc.id}/opencode-judge`, { wallet: eve.walletId });
assert.equal(judgeNoHook.ok, false, 'T11.7: 未对接 → ok:false');
assert.ok(String(judgeNoHook.message).includes('设置页'), 'T11.7: 未对接 → 一句话引导设置页');
const draftNoHook = await ocPost('/opencode-draft', { name: '起草测试' });
assert.ok(String(draftNoHook.error).includes('一键对接'), 'T13.5: /opencode-draft without hooks → one-line guidance');

// 对接后：/meta ocHooked=true；假 stdout 判 release → settled + 双签 real + reason 前缀
await ocPost('/setup-opencode', { home: ocJudgeHome });
const metaOc1 = await ocGet('/meta');
assert.equal(metaOc1.ocHooked, true, 'T11.7: setup-opencode 后 /meta ocHooked=true');

// ===== T13.5（D-30）opencode 起草：用用户已写内容做底稿，解析 LOGIDEAL_DRAFT =====
ocFakeOut = '前置...\nLOGIDEAL_DRAFT: 依据底稿润色后的正文\n第二行';
const draftOk = await ocPost('/opencode-draft', { field: '委托内容', name: '起草测试', content: '把信送到集市', idea: '送到即可' });
assert.equal(draftOk.ok, true, 'T13.5: opencode draft → ok:true');
assert.equal(draftOk.draft, '依据底稿润色后的正文\n第二行', 'T13.5: marker stripped, body returned');
assert.ok(ocLastPrompt.includes('把信送到集市') && ocLastPrompt.includes('这一栏用户已写：送到即可'), 'T13.5: prompt carries the user-written seed (no invention from thin air)');
ocFakeOut = '没有任何标记的回复';
const draftBad = await ocPost('/opencode-draft', { name: '起草测试' });
assert.ok(String(draftBad.error).includes('没给出草稿'), 'T13.5: marker-less output → one-line error');
ocFakeOut = '前置输出...\nLOGIDEAL_VERDICT: release\nLOGIDEAL_REASON: 测试理由\n';
const judgeOk = await ocPost(`/deals/${dealOc.id}/opencode-judge`, { wallet: eve.walletId });
assert.equal(judgeOk.ok, true, 'T11.7: fake verdict parsed → ok:true');
assert.equal(judgeOk.deal.state, 'settled', 'T11.7: opencode judge → settled');
assert.ok(String(judgeOk.deal.verdict.reason).startsWith('opencode 裁判：'), 'T11.7: verdict.reason prefixed "opencode 裁判："');
assert.equal(judgeOk.deal.record.real, true, 'T11.7: dual-sign record real=true');
assert.ok(existsSync(join(ocJudgeHome, '.config', 'opencode')), 'T11.7: judge precheck read the injected home (temp dir, no real files)');

// 垃圾 stdout → ok:false + 引导"我自己判定"
await ocPost('/wallets', { name: 'gina' });
const gina = (await ocGet('/wallets')).find((w) => w.name === 'gina');
const dealOc2 = await ocPost('/deals', {
  wallet: eve.walletId, title: '垃圾输出测试', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-oc2').toString('base64'),
  faceValue: '10 测试币', terms: '送达即完成', timeoutSec: 3600,
});
await ocPost(`/deals/${dealOc2.id}/accept`, { wallet: gina.walletId });
ocFakeOut = '完全看不出结论的输出';
const judgeBad = await ocPost(`/deals/${dealOc2.id}/opencode-judge`, { wallet: eve.walletId });
assert.equal(judgeBad.ok, false, 'T11.7: garbage stdout → ok:false');
assert.ok(String(judgeBad.message).includes('我自己判定'), 'T11.7: garbage stdout message guides manual fallback');

// ===== T13.5（D-30）指定受托方：锁单在钱包层，别人接不动 =====
const selfReserved = await ocPost('/deals', {
  wallet: eve.walletId, title: '自指测试', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-self').toString('base64'),
  faceValue: '5 测试币', terms: '送达即完成', timeoutSec: 3600,
  designatedHero: eve.walletId,
});
assert.ok(String(selfReserved.error).includes('cannot hire itself'), 'D-30: cannot reserve a quest for yourself');
const reservedDeal = await ocPost('/deals', {
  wallet: eve.walletId, title: '指定受托方测试', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-reserved').toString('base64'),
  faceValue: '5 测试币', terms: '送达即完成', timeoutSec: 3600,
  designatedHero: frank.walletId,
});
const wrongAccept = await ocPost(`/deals/${reservedDeal.id}/accept`, { wallet: gina.walletId });
assert.ok(String(wrongAccept.error).includes('指定受托方'), 'D-30: a non-designated wallet cannot accept');
const reservedDetail = await (await fetch(`${ocBase}/deals/${reservedDeal.id}`)).json();
assert.equal(reservedDetail.state, 'posted', 'D-30: failed accept leaves the deal posted');
assert.equal(reservedDetail.designatedHero, frank.walletId, 'D-30: designatedHero persists on the deal');
const rightAccept = await ocPost(`/deals/${reservedDeal.id}/accept`, { wallet: frank.walletId });
assert.equal(rightAccept.state, 'accepted', 'D-30: the designated wallet can accept');

// ===== T13.6（D-32）AI 追问：有限轮次 / 每问限一方 / 次数用尽必须裁定 =====
const hearDeal = await ocPost('/deals', {
  wallet: eve.walletId, title: '追问测试', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-hearing').toString('base64'),
  faceValue: '2 测试币', terms: '送达即完成', timeoutSec: 3600,
  designatedHero: gina.walletId,
});
await ocPost(`/deals/${hearDeal.id}/accept`, { wallet: gina.walletId });
await ocPost(`/deals/${hearDeal.id}/evidence`, { wallet: gina.walletId, content: '已把信送到集市' });

const heroTrigger = await ocPost(`/deals/${hearDeal.id}/hear`, { wallet: gina.walletId });
assert.ok(String(heroTrigger.error).includes('client'), 'D-32: only the client wallet may run the hearing');

ocFakeOut = 'LOGIDEAL_ASK: hero: 请说明送达时间与接收人\nLOGIDEAL_ASK: client: 你是否已收到信件';
const ask1 = await ocPost(`/deals/${hearDeal.id}/hear`, { wallet: eve.walletId });
assert.equal(ask1.ok, true, 'D-32: AI may ask instead of judging');
assert.equal(ask1.hearing.round, 1, 'D-32: first hearing round');
assert.equal(ask1.hearing.questions.length, 2, 'D-32: at most 2 questions per round');
assert.equal(ask1.deal.state, 'adjudicating', 'D-32: waiting for answers → adjudicating');
const qHero = ask1.hearing.questions.find((q) => q.to === 'hero');
const qClient = ask1.hearing.questions.find((q) => q.to === 'client');

const wrongParty = await ocPost(`/deals/${hearDeal.id}/hearing-answer`, { wallet: gina.walletId, answers: [{ qid: qClient.id, text: '越权回答' }] });
assert.ok(String(wrongParty.error).includes('只能答复问自己的问题'), 'D-32: a party cannot answer the other side question');

const ansHero = await ocPost(`/deals/${hearDeal.id}/hearing-answer`, { wallet: gina.walletId, answers: [{ qid: qHero.id, text: '今天上午十点，交给前台小王' }] });
assert.equal(ansHero.allAnswered, false, 'D-32: round stays open until every question is answered');
const ansClient = await ocPost(`/deals/${hearDeal.id}/hearing-answer`, { wallet: eve.walletId, answers: [{ qid: qClient.id, text: '收到了，完好' }] });
assert.equal(ansClient.allAnswered, true, 'D-32: all answered closes the round');

ocFakeOut = 'LOGIDEAL_ASK: hero: 运输途中是否开过箱';
const ask2 = await ocPost(`/deals/${hearDeal.id}/hear`, { wallet: eve.walletId });
assert.equal(ask2.hearing.round, 2, 'D-32: second and last round');
const qHero2 = ask2.hearing.questions[0];
await ocPost(`/deals/${hearDeal.id}/hearing-answer`, { wallet: gina.walletId, answers: [{ qid: qHero2.id, text: '没有开箱' }] });

ocFakeOut = 'LOGIDEAL_ASK: client: 还不死心再问一次';
const noMore = await ocPost(`/deals/${hearDeal.id}/hear`, { wallet: eve.walletId });
assert.equal(noMore.ok, false, 'D-32: a third round is refused');
assert.ok(String(noMore.message).includes('追问次数'), 'D-32: refusal explains the limit');

ocFakeOut = 'LOGIDEAL_VERDICT: release\nLOGIDEAL_REASON: 双方回答一致，按约完成';
const judged2 = await ocPost(`/deals/${hearDeal.id}/hear`, { wallet: eve.walletId });
assert.equal(judged2.verdict, 'release', 'D-32: AI rules after the last allowed round');
assert.equal(judged2.deal.state, 'settled');
assert.ok(String(judged2.deal.verdict.reason).includes('经 2 轮追问'), 'D-32: award reason records how many rounds it took');
ocServer.close();
await new Promise((r) => setTimeout(r, 100));
rmSync(ocJudgeHome, { recursive: true, force: true });

// 安全模型：只有 client/hero 能对单子动作——第三方钱包触发结算必须被拒
const guardDeal = await post('/deals', { wallet: alice.name, title: '非当事方结算防护', filePath: join(root, 'coins.png'), faceValue: '1 图片币' });
await post(`/deals/${guardDeal.id}/accept`, { wallet: carol.name });
const foreignSettle = await post(`/deals/${guardDeal.id}/settle`, { wallet: defWallet.walletId, adjudicator: 'mock' });
assert.ok(String(foreignSettle.error).includes('deal party'), 'a third wallet cannot settle a deal it is not party to');
assert.equal((await get(`/deals/${guardDeal.id}`)).state, 'accepted', 'rejected settle left the deal untouched');

// ===== T14.1（v0.1.1）：真实 AI 适配器 + 结算层命题闸门 =====
// 假端点返回"AI 判 release、attribution=mismatch"（转述冒充实述）→ 必须落 refund
const propDeal = await post('/deals', {
  wallet: alice.name, title: '同一律闸门', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-proposition').toString('base64'),
  faceValue: '1 图片币', terms: 'PROP_REPORTED 受托方本人说：我是傻逼', timeoutSec: 3600,
});
await post(`/deals/${propDeal.id}/accept`, { wallet: carol.name });
await post(`/deals/${propDeal.id}/evidence`, { wallet: carol.name, content: '他自称傻逼' });
const gatedAi = await post(`/deals/${propDeal.id}/settle`, { wallet: alice.name, adjudicator: 'ai' });
assert.equal(gatedAi.state, 'failed', 'T14.1: AI release is downgraded when attribution is reported speech');
assert.match(String(gatedAi.verdict.reason), /proposition gate/, 'T14.1: verdict reason explains the gate');
assert.equal(gatedAi.verdict.gate.original, 'release', 'T14.1: original AI outcome kept for audit');
assert.equal(gatedAi.verdict.adjudicator, 'ai', 'T14.1: adjudicator still recorded as ai');
assert.equal(gatedAi.evidence.length, 1, 'T14.1: evidence preserved on gated failure');
assert.ok(gatedAi.record && gatedAi.record.outcome === 'refund', 'T14.1: gated failure keeps final record');
assert.equal(gatedAi.failurePrompt?.evidencePreserved, true, 'T14.1: failure prompt declares evidence preserved');

// ===== R-v1（v0.2 期一）：名片互认 + 卡片导出/导入走 HTTP =====
const myCard = await get(`/peers/card?wallet=${alice.walletId}`);
assert.equal(myCard.ok, true, 'R-v1: GET /peers/card returns a card');
assert.ok(String(myCard.card).includes('"pair-card"'), 'R-v1: the card is a pair-card');
const paired = await post('/peers', { wallet: carol.walletId, card: myCard.card });
assert.equal(paired.walletId, alice.walletId, 'R-v1: carol recognised alice');
const peerList = await get(`/peers?wallet=${carol.walletId}`);
assert.equal(peerList.peers.length, 1, 'R-v1: GET /peers lists the paired wallet');
assert.ok(!JSON.stringify(peerList).includes('PRIVATE'), 'R-v1: peers never expose private keys');

const crossDeal = await post('/deals', {
  wallet: alice.walletId, title: '跨机卡片', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-peer-api').toString('base64'),
  faceValue: '1 图片币', terms: '送达即完成', timeoutSec: 3600,
});
const exported = await post(`/deals/${crossDeal.id}/export`, { wallet: alice.walletId, kind: 'deal' });
assert.equal(exported.ok, true, 'R-v1: POST /deals/:id/export returns a card');
assert.ok(String(exported.card).includes('"deal-card"'), 'R-v1: exported card is a deal-card');
assert.ok(!String(exported.card).includes('base64'), 'R-v1: exported card carries no file bytes');
const imported = await post('/deals/import', { wallet: carol.walletId, card: exported.card });
assert.equal(imported.dealId, crossDeal.id, 'R-v1: POST /deals/import creates the deal on the other machine');
assert.equal(imported.skipped, false, 'R-v1: first import is not a skip');
assert.equal((await post('/deals/import', { wallet: carol.walletId, card: exported.card })).skipped, true, 'R-v1: re-import is idempotent');
const badKind = await post(`/deals/${crossDeal.id}/export`, { wallet: alice.walletId, kind: 'nope' });
assert.ok(String(badKind.error).includes('unknown kind'), 'R-v1: unknown card kind is a one-line error');

// ===== L3 接缝：对方钱包不在本机时，放行仍然要能完成 =====
// 真跨机时，委托方机器上没有受托方的 wallet.key（也拿不到）。结算不能因此 404。
const dora = await post('/wallets', { name: 'dora' });
const erin = await post('/wallets', { name: 'erin' });
const remoteDeal = await post('/deals', { wallet: dora.name, title: '跨机放行', filePath: join(root, 'coins.png'), faceValue: '1', terms: '送达即完成' });
await post(`/deals/${remoteDeal.id}/accept`, { wallet: erin.name });
await post(`/deals/${remoteDeal.id}/evidence`, { wallet: erin.name, content: 'done. fulfilled' });
const removedPeer = await post(`/wallets/${erin.walletId}/delete`, { confirmName: 'erin' });
assert.equal(removedPeer.deleted, true, '英雄钱包已删（模拟：他在另一台机器上）');
const solo = await post(`/deals/${remoteDeal.id}/settle`, { wallet: dora.name, adjudicator: 'manual', outcome: 'release', party: dora.name });
assert.equal(solo.error, undefined, `对方钱包不在本机也必须能放行（得到：${solo.error}）`);
assert.equal(solo.state, 'settled', '单方放行后状态为 settled');
assert.equal(solo.record.real, false, '只有一方签名 → 暂时不算已核实（等回执卡补齐）');
assert.ok(solo.recordHash, '单方记录仍然产出 recordHash');

// ===== D-56：期限 / 交付 / 自动确认 / 异议 走 REST =====
const nowMs = Date.now();
const deadlineDeal = await post('/deals', {
  wallet: alice.walletId, title: '期限 API', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-deadline-api').toString('base64'),
  faceValue: '1 图片币', terms: '按时交付',
  deadlines: {
    acceptBy: new Date(nowMs + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMs + 2 * 3600 * 1000).toISOString(),
    reviewSec: 1,
    objectionSec: 1,
    deliveryGraceSec: 86400,
    autoConfirm: true,
  },
});
assert.ok(deadlineDeal.deadlines, 'D-56: POST /deals accepts signed deadlines');
assert.equal(deadlineDeal.deadline.kind, 'accept', 'D-56: posted deal reports the accept deadline');
const badDeadline = await post('/deals', {
  wallet: alice.walletId, title: '坏期限', filename: 'coins.png',
  contentBase64: Buffer.from('bad-deadline').toString('base64'), faceValue: '1',
  deadlines: { acceptBy: new Date(nowMs - 1000).toISOString(), deliverBy: new Date(nowMs + 1000).toISOString() },
});
assert.ok(String(badDeadline.error).includes('future'), 'D-56: acceptBy in the past is refused');
await post(`/deals/${deadlineDeal.id}/accept`, { wallet: carol.walletId });
const deliveredApi = await post(`/deals/${deadlineDeal.id}/deliver`, { wallet: carol.walletId, note: '已交付 API' });
assert.equal(deliveredApi.state, 'accepted', 'D-56: delivery starts the review window');
assert.equal(deliveredApi.deadline.kind, 'review', 'D-56: delivered deal reports the review deadline');
const earlyConfirm = await post(`/deals/${deadlineDeal.id}/auto-confirm`, { wallet: alice.walletId });
assert.ok(String(earlyConfirm.error).includes('not expired'), 'D-56: auto-confirm before the deadline is refused');
await new Promise((r) => setTimeout(r, 1200));
const heroConfirm = await post(`/deals/${deadlineDeal.id}/auto-confirm`, { wallet: carol.walletId });
assert.ok(String(heroConfirm.error).includes('only the client'), 'D-56: the hero cannot force auto-confirm');
const auto = await post(`/deals/${deadlineDeal.id}/auto-confirm`, { wallet: alice.walletId });
assert.equal(auto.state, 'settled', 'D-56: auto-confirm settles after the review window');
assert.equal(auto.record.autoConfirmed, true, 'D-56: record is marked auto-confirmed');
assert.ok(auto.record.deadlines, 'D-56: record carries the signed deadlines');

// v0.2.8：默认 reviewSec=0 = 交付即放行；同机委托方副本在本机时由委托方软件立即签放行。
const nowMsImm = Date.now();
const defaultDeadlineDeal = await post('/deals', {
  wallet: alice.walletId, title: '立即放行默认 API', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-immediate-default').toString('base64'),
  faceValue: '1 图片币', terms: '交付即放行',
  deadlines: {
    acceptBy: new Date(nowMsImm + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMsImm + 2 * 3600 * 1000).toISOString(),
  },
});
assert.equal(defaultDeadlineDeal.deadlines.reviewSec, 0, 'v0.2.8: omitted reviewSec defaults to 0');
await post(`/deals/${defaultDeadlineDeal.id}/accept`, { wallet: carol.walletId });
const instantDeliver = await post(`/deals/${defaultDeadlineDeal.id}/deliver`, { wallet: carol.walletId, note: '立即交付' });
assert.equal(instantDeliver.state, 'settled', 'v0.2.8: reviewSec=0 delivery releases immediately when the client copy is local');
assert.equal(instantDeliver.verdict.autoConfirmed, true, 'v0.2.8: immediate release is marked auto-confirmed');
assert.equal(instantDeliver.record.autoConfirmed, true, 'v0.2.8: immediate-release record carries autoConfirmed');
assert.equal(instantDeliver.record.real, true, 'v0.2.8: both local signers verify the immediate release');
const instantAgain = await post(`/deals/${defaultDeadlineDeal.id}/auto-confirm`, { wallet: alice.walletId });
assert.ok(instantAgain.error, 'v0.2.8: an already settled immediate deal cannot be auto-confirmed twice');

// autoConfirm=false：即使 reviewSec=0 也不自动放行，由委托方手动确认。
const noAutoDeal = await post('/deals', {
  wallet: alice.walletId, title: '立即放行关闭 API', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-immediate-off').toString('base64'),
  faceValue: '1 图片币', terms: '需要手动确认',
  deadlines: {
    acceptBy: new Date(nowMsImm + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMsImm + 2 * 3600 * 1000).toISOString(),
    reviewSec: 0, autoConfirm: false,
  },
});
await post(`/deals/${noAutoDeal.id}/accept`, { wallet: carol.walletId });
const noAutoDeliver = await post(`/deals/${noAutoDeal.id}/deliver`, { wallet: carol.walletId, note: '手动确认' });
assert.equal(noAutoDeliver.state, 'accepted', 'v0.2.8: autoConfirm=false keeps an immediate deal delivered');
assert.equal(noAutoDeliver.review.deadline, noAutoDeliver.delivery.at, 'v0.2.8: reviewSec=0 deadline equals delivery time');
const noAutoEarly = await post(`/deals/${noAutoDeal.id}/auto-confirm`, { wallet: alice.walletId });
assert.ok(String(noAutoEarly.error).includes('disabled'), 'v0.2.8: auto-confirm reports disabled when autoConfirm=false');
const noAutoObject = await post(`/deals/${noAutoDeal.id}/object`, { wallet: alice.walletId, reason: '太晚了' });
assert.ok(String(noAutoObject.error).includes('不能再提出异议'), 'v0.2.8: no objection window exists for reviewSec=0');
const noAutoManual = await post(`/deals/${noAutoDeal.id}/settle`, { wallet: alice.walletId, adjudicator: 'manual', outcome: 'release', reason: '手动确认放行' });
assert.equal(noAutoManual.state, 'settled', 'v0.2.8: client can still confirm receipt manually when autoConfirm=false');

const objectionDeal = await post('/deals', {
  wallet: alice.walletId, title: '异议 API', filename: 'coins.png',
  contentBase64: Buffer.from('fake-money-bytes-objection-api').toString('base64'),
  faceValue: '1 图片币', terms: '按时交付',
  deadlines: {
    acceptBy: new Date(nowMs + 3600 * 1000).toISOString(),
    deliverBy: new Date(nowMs + 2 * 3600 * 1000).toISOString(),
    reviewSec: 3600, objectionSec: 3600, deliveryGraceSec: 86400, autoConfirm: true,
  },
});
await post(`/deals/${objectionDeal.id}/accept`, { wallet: carol.walletId });
await post(`/deals/${objectionDeal.id}/deliver`, { wallet: carol.walletId, note: '交付但有争议' });
const objApi = await post(`/deals/${objectionDeal.id}/object`, { wallet: alice.walletId, reason: '文件内容不对' });
assert.equal(objApi.state, 'adjudicating', 'D-56: objection moves the deal to adjudicating');
assert.equal(objApi.review.objection.reason, '文件内容不对', 'D-56: objection reason is recorded');
const objCard = await post(`/deals/${objectionDeal.id}/export`, { wallet: alice.walletId, kind: 'objection' });
assert.ok(String(objCard.card).includes('"objection-card"'), 'D-56: objection card exports');
const reviewApi = await post(`/deals/${objectionDeal.id}/settle`, {
  wallet: alice.walletId, adjudicator: 'manual', outcome: 'release', reason: '复核后放行',
});
assert.equal(reviewApi.state, 'settled', 'D-56: review settles the deal');
assert.equal(reviewApi.record.dispute.reason, '文件内容不对', 'D-56: record carries the dispute');

// ===== v0.2.9 授权撤销入口：正常撤销（client/hero 两侧）/ 非授权方被拒 / 自撤被拒 / 缺 agent 被拒 =====
{
  const revDeal = await post('/deals', {
    wallet: alice.walletId, title: '撤销入口 API', filename: 'coins.png',
    contentBase64: Buffer.from('revocation-api-bytes').toString('base64'), faceValue: '1 图片币',
  });
  await post(`/deals/${revDeal.id}/accept`, { wallet: carol.name });
  const revAgent = 'agent-client-api-01';
  const revoked = await post(`/deals/${revDeal.id}/revoke-agent`, {
    wallet: alice.walletId, agent: revAgent, principal: 'client',
    reason: 'owner withdrew agent authority', authorityRecordRef: 'caar:verdict-api',
  });
  assert.equal(revoked.ok, true, 'client wallet revokes a client-side agent');
  assert.equal(revoked.deal.authorityRevocations.length, 1);
  const entry = revoked.deal.authorityRevocations[0];
  assert.equal(entry.by, alice.walletId, 'by = resolved wallet');
  assert.equal(entry.agent, revAgent);
  assert.equal(entry.principal, 'client');
  assert.equal(entry.reason, 'owner withdrew agent authority');
  assert.equal(entry.authorityRecordRef, 'caar:verdict-api');
  assert.ok(typeof entry.pub === 'string' && entry.pub.length > 0, 'revocation records signer pub');
  assert.ok(typeof entry.sig === 'string' && entry.sig.length > 0, 'revocation records wallet signature');
  assert.ok((revoked.deal.log || []).some((l) => l.event === 'authority revoked'), 'log records the revocation');
  assert.equal((await get(`/deals/${revDeal.id}`)).authorityRevocations.length, 1, 'revocation synced to the other local copy');
  // gateScope 诚实标注：非钱包 agent ID 不触发履约门禁，不伪称所有 agent 都被拦截
  assert.equal(revoked.gateScope.agentIsPartyWallet, false, 'gateScope: non-wallet agent is not the party wallet');
  assert.equal(revoked.gateScope.partyRole, null, 'gateScope: no party role for non-wallet agent');
  assert.deepEqual(revoked.gateScope.gatedActions, [], 'gateScope: no fulfilment gate for a non-wallet agent ID');
  assert.equal(revoked.gateScope.autoConfirmBlocked, true, 'gateScope: auto-confirm still blocked');
  assert.equal(revoked.gateScope.settlementReleaseDowngraded, false, 'gateScope: client-side revocation does not downgrade release');
  assert.ok(/cannot fire|not the/i.test(String(revoked.gateScope.note)), 'gateScope note states the boundary honestly');

  const revokedHero = await post(`/deals/${revDeal.id}/revoke-agent`, {
    wallet: carol.name, agent: 'agent-hero-api-01', principal: 'hero',
  });
  assert.equal(revokedHero.ok, true, 'hero wallet revokes a hero-side agent');
  assert.equal(revokedHero.deal.authorityRevocations.length, 2);
  assert.equal(revokedHero.deal.authorityRevocations[1].by, carol.walletId);
  assert.equal(revokedHero.gateScope.settlementReleaseDowngraded, true, 'hero-side revocation downgrades release');
  assert.deepEqual(revokedHero.gateScope.gatedActions, [], 'non-wallet hero-side agent has no fulfilment gates');

  // v2.1 根因入口：owner(client) 撤销 hero 侧 agent，agent 直接等于 hero 钱包（Tymofii 原始场景）
  const ownerRevokesHeroWallet = await post(`/deals/${revDeal.id}/revoke-agent`, {
    wallet: alice.walletId, principal: 'hero', agent: carol.walletId,
    reason: 'owner revoked the entrusted hero agent',
  });
  assert.equal(ownerRevokesHeroWallet.ok, true, 'owner can revoke a hero-side agent whose id equals the hero wallet');
  const heroEntry = ownerRevokesHeroWallet.deal.authorityRevocations.at(-1);
  assert.equal(heroEntry.by, alice.walletId, 'by = revoking client wallet (decoupled from principal)');
  assert.equal(heroEntry.agent, carol.walletId, 'agent = hero wallet id');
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
  assert.equal((await get(`/deals/${revDeal.id}`)).authorityRevocations.length, 3, 'owner-initiated hero revocation synced to hero copy');

  const rawPost = (p, b) => fetch(base + p, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b ?? {}),
  });
  const badPrincipal = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: alice.walletId, agent: 'agent-x', principal: 'nobody' });
  assert.equal(badPrincipal.status, 400, 'invalid principal maps to 400 (not 403)');
  assert.ok(String((await badPrincipal.json()).error).includes('principal'), 'invalid principal → one-line error');
  const heroRevokesClient = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: carol.name, principal: 'client', agent: 'agent-x' });
  assert.equal(heroRevokesClient.status, 403, 'hero revoking client-side agent is out of the permission matrix (403)');
  assert.ok(/only the|forbidden/i.test(String((await heroRevokesClient.json()).error)), 'permission matrix refusal is one line');
  const foreign = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: defWallet.walletId, agent: 'agent-x' });
  assert.equal(foreign.status, 403, 'uninvolved wallet is forbidden (403)');
  assert.ok(/only (a deal party|the)/.test(String((await foreign.json()).error)), 'one-line human error for non-party');
  const self = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: alice.walletId, agent: alice.walletId });
  assert.equal(self.status, 400, 'self-revocation rejected (400)');
  assert.ok(String((await self.json()).error).includes('self-revocation'), 'self-revocation named in error');
  const noAgent = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: alice.walletId });
  assert.equal(noAgent.status, 400, 'missing agent rejected (400)');
  assert.ok(String((await noAgent.json()).error).includes('agent is required'), 'missing agent → one-line error');
  const dup = await rawPost(`/deals/${revDeal.id}/revoke-agent`, { wallet: alice.walletId, agent: revAgent });
  assert.equal(dup.status, 409, 'duplicate (agent, principal) revocation → 409');
  assert.ok(String((await dup.json()).error).includes('already revoked'));
}

// ===== v0.2.9 跨机撤销卡：POST /deals/import 分发到 peer.js importRevocationCard =====
{
  const rootRevA = mkdtempSync(join(tmpdir(), 'logideal-rev-a-'));
  const rootRevB = mkdtempSync(join(tmpdir(), 'logideal-rev-b-'));
  const srvRevA = startApi({ port: 8790, root: rootRevA, opencodeProbe: async () => '1.18.11' });
  const srvRevB = startApi({ port: 8791, root: rootRevB, opencodeProbe: async () => '1.18.11' });
  await new Promise((r) => setTimeout(r, 300));
  const apiRevA = {
    get: (p) => fetch('http://127.0.0.1:8790' + p).then((r) => r.json()),
    post: (p, b) => fetch('http://127.0.0.1:8790' + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b ?? {}) }).then((r) => r.json()),
  };
  const apiRevB = {
    get: (p) => fetch('http://127.0.0.1:8791' + p).then((r) => r.json()),
    post: (p, b) => fetch('http://127.0.0.1:8791' + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b ?? {}) }).then((r) => r.json()),
  };
  try {
    const wA = await apiRevA.post('/wallets', { name: 'rev-owner' });
    const wB = await apiRevB.post('/wallets', { name: 'rev-hero' });
    const pairA = await apiRevA.get(`/peers/card?wallet=${wA.walletId}`);
    const pairB = await apiRevB.get(`/peers/card?wallet=${wB.walletId}`);
    await apiRevA.post('/peers', { wallet: wA.walletId, card: pairB.card });
    await apiRevB.post('/peers', { wallet: wB.walletId, card: pairA.card });

    const cardDeal = await apiRevA.post('/deals', {
      wallet: wA.walletId, title: '跨机撤销卡 API', filename: 'coins.png',
      contentBase64: Buffer.from('revocation-card-api-bytes').toString('base64'),
      faceValue: '1 图片币', designatedHero: wB.walletId,
    });
    const dealCard = await apiRevA.post(`/deals/${cardDeal.id}/export`, { wallet: wA.walletId, kind: 'deal', encrypt: false });
    assert.equal((await apiRevB.post('/deals/import', { wallet: wB.walletId, card: dealCard.card })).dealId, cardDeal.id);
    await apiRevB.post(`/deals/${cardDeal.id}/accept`, { wallet: wB.walletId });
    const acceptCard = await apiRevB.post(`/deals/${cardDeal.id}/export`, { wallet: wB.walletId, kind: 'accept', encrypt: false });
    assert.equal((await apiRevA.post('/deals/import', { wallet: wA.walletId, card: acceptCard.card })).dealId, cardDeal.id);

    const ownerCard = await apiRevA.post(`/deals/${cardDeal.id}/revoke-agent`, {
      wallet: wA.walletId, principal: 'hero', agent: wB.walletId,
      reason: 'owner revoked hero agent for cross-machine delivery',
    });
    assert.equal(ownerCard.ok, true, 'owner revokes hero wallet before exporting revocation-card');
    const revEntry = ownerCard.deal.authorityRevocations.at(-1);
    const walletA = openWalletHost(rootRevA).resolve(wA.walletId).wallet;
    const card = makeRevocationCard(walletA, ownerCard.deal, { revocation: revEntry, encrypt: false });
    assert.equal(card.type, 'revocation-card', 'makeRevocationCard emits a revocation-card envelope');
    const imported = await apiRevB.post('/deals/import', { wallet: wB.walletId, card: JSON.stringify(card) });
    assert.equal(imported.ok, true, 'POST /deals/import accepts revocation-card');
    assert.equal(imported.type, 'revocation-card', 'dispatch returns the revocation-card type');
    assert.equal(imported.dealId, cardDeal.id, 'dispatch returns the target dealId');
    assert.equal(imported.skipped, false, 'first revocation-card import applies the revocation');
    const onB = await apiRevB.get(`/deals/${cardDeal.id}`);
    assert.equal(onB.authorityRevocations.length, 1, 'revocation-card wrote the entry into the remote copy');
    assert.equal(onB.authorityRevocations[0].by, wA.walletId, 'revocation-card preserves by');
    assert.equal(onB.authorityRevocations[0].agent, wB.walletId, 'revocation-card preserves agent');
    const importedAgain = await apiRevB.post('/deals/import', { wallet: wB.walletId, card: JSON.stringify(card) });
    assert.equal(importedAgain.ok, true, 'duplicate revocation-card is idempotent (no state change)');
    assert.equal(importedAgain.skipped, true, 'duplicate revocation-card reports skipped=true');
    assert.equal((await apiRevB.get(`/deals/${cardDeal.id}`)).authorityRevocations.length, 1, 'revocation-card did not duplicate the entry');
  } finally {
    srvRevA.close();
    srvRevB.close();
    await new Promise((r) => setTimeout(r, 100));
    rmSync(rootRevA, { recursive: true, force: true });
    rmSync(rootRevB, { recursive: true, force: true });
  }
}

// ===== T16.0 / T16.0a / T16.0b / T16.0c：双机独立 HTTP 服务完整走通密文+胶囊交付 =====
const rootPeerA = mkdtempSync(join(tmpdir(), 'logideal-api-peer-a-'));
const rootPeerB = mkdtempSync(join(tmpdir(), 'logideal-api-peer-b-'));
const srvA = startApi({ port: 8792, root: rootPeerA, opencodeProbe: async () => '1.18.11' });
const srvB = startApi({ port: 8793, root: rootPeerB, opencodeProbe: async () => '1.18.11' });
await new Promise((r) => setTimeout(r, 300));
const apiA = {
  get: (p) => fetch('http://127.0.0.1:8792' + p).then((r) => r.json()),
  post: (p, b) => fetch('http://127.0.0.1:8792' + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b ?? {}) }).then((r) => r.json()),
};
const apiB = {
  get: (p) => fetch('http://127.0.0.1:8793' + p).then((r) => r.json()),
  post: (p, b) => fetch('http://127.0.0.1:8793' + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b ?? {}) }).then((r) => r.json()),
  raw: (p) => fetch('http://127.0.0.1:8793' + p),
};
try {
  const walletA = await apiA.post('/wallets', { name: 'peer-alice' });
  const walletB = await apiB.post('/wallets', { name: 'peer-bob' });
  const pairA = await apiA.get(`/peers/card?wallet=${walletA.walletId}`);
  const pairB = await apiB.get(`/peers/card?wallet=${walletB.walletId}`);
  await apiA.post('/peers', { wallet: walletA.walletId, card: pairB.card });
  await apiB.post('/peers', { wallet: walletB.walletId, card: pairA.card });

  const secretMoney = Buffer.from('cross-machine-http-filekey-payload-0123456789');
  const dPeer = await apiA.post('/deals', {
    wallet: walletA.walletId,
    title: 'HTTP 跨机密文交付',
    filename: 'reward.bin',
    contentBase64: secretMoney.toString('base64'),
    faceValue: '1 秘密文件',
    terms: '送达即放行',
    designatedHero: walletB.walletId,
  });
  const dealCardRes = await apiA.post(`/deals/${dPeer.id}/export`, { wallet: walletA.walletId, kind: 'deal' });
  assert.ok(JSON.parse(dealCardRes.card).payload.enc, 'T16.0a: designated deal card is encrypted by default');
  assert.equal((await apiB.post('/deals/import', { wallet: walletB.walletId, card: dealCardRes.card })).dealId, dPeer.id);

  await apiB.post(`/deals/${dPeer.id}/accept`, { wallet: walletB.walletId });
  const acceptCardRes = await apiB.post(`/deals/${dPeer.id}/export`, { wallet: walletB.walletId, kind: 'accept' });
  assert.ok(JSON.parse(acceptCardRes.card).payload.enc, 'T16.0a: accept card is encrypted by default');
  await apiA.post('/deals/import', { wallet: walletA.walletId, card: acceptCardRes.card });

  const fileCardRes = await apiA.post(`/deals/${dPeer.id}/export`, { wallet: walletA.walletId, kind: 'file' });
  assert.ok(JSON.parse(fileCardRes.card).payload.enc, 'T16.0a: file card is encrypted by default');
  const fileImpRes = await apiB.post('/deals/import', { wallet: walletB.walletId, card: fileCardRes.card });
  assert.equal(fileImpRes.type, 'file-card');
  const verifyBeforeKey = await apiB.get(`/deals/${dPeer.id}/verify?party=${walletB.walletId}`);
  assert.ok(verifyBeforeKey.error, 'T16.0: B cannot decrypt ciphertext before receiving the key capsule');

  await apiB.post(`/deals/${dPeer.id}/evidence`, { wallet: walletB.walletId, content: 'fulfilled' });
  const evCardRes = await apiB.post(`/deals/${dPeer.id}/export`, { wallet: walletB.walletId, kind: 'evidence', content: 'fulfilled' });
  await apiA.post('/deals/import', { wallet: walletA.walletId, card: evCardRes.card });

  await apiA.post(`/deals/${dPeer.id}/settle`, { wallet: walletA.walletId, adjudicator: 'manual', outcome: 'release', reason: '通过' });
  const verdictCardRes = await apiA.post(`/deals/${dPeer.id}/export`, { wallet: walletA.walletId, kind: 'verdict' });
  assert.ok(JSON.parse(verdictCardRes.card).payload.enc, 'T16.0a: verdict card is encrypted by default');
  const verdictImpRes = await apiB.post('/deals/import', { wallet: walletB.walletId, card: verdictCardRes.card });
  assert.equal(verdictImpRes.needsConfirm, true);

  const verifyAfterKey = await apiB.get(`/deals/${dPeer.id}/verify?party=${walletB.walletId}`);
  assert.equal(verifyAfterKey.found, true, 'T16.0b: B verifies decrypted file sha256 after importing capsule');

  const confirmCardRes = await apiB.post(`/deals/${dPeer.id}/export`, { wallet: walletB.walletId, kind: 'confirm' });
  const confirmImpRes = await apiA.post('/deals/import', { wallet: walletA.walletId, card: confirmCardRes.card });
  assert.equal(confirmImpRes.real, true, 'both sides confirmed real=true');

  const dl1 = await apiB.raw(`/deals/${dPeer.id}/download?party=${walletB.walletId}`);
  assert.equal(dl1.status, 200);
  const dlBuf = Buffer.from(await dl1.arrayBuffer());
  assert.deepEqual(dlBuf, secretMoney, 'T16.0: B downloads the exact plaintext bytes on its own machine');
  const dl2 = await apiB.raw(`/deals/${dPeer.id}/download?party=${walletB.walletId}`);
  assert.equal(dl2.status, 200, 'success never auto-burns: second download on B still works');
  assert.deepEqual(Buffer.from(await dl2.arrayBuffer()), secretMoney, 'repeated download byte-identical');
} finally {
  srvA.close();
  srvB.close();
  await new Promise((r) => setTimeout(r, 100));
  rmSync(rootPeerA, { recursive: true, force: true });
  rmSync(rootPeerB, { recursive: true, force: true });
}

server.close(() => {
  console.log('✅ API end-to-end passed (wallets/create+delete-confirm/aggregate/self-accept-blocked/dual-sign-real/missing-sig-pending/test-excluded/download-3ways/failed-refund/base64/static/connectors/manual/rename/config+ai-draft/dup-sha-independent-escrow/relinquish+reaccept/client-cancel/setup-opencode-idempotent-merge/no-store-cache/config-keep-empty/--data-cli/--crypto-external/opencode-judge/opencode-draft/designated-hero/hearing-limits/scoped-board/cross-machine-settle/deadline+deliver+auto-confirm+objection+review/cross-machine-filekey)');
  aiFake.close();
  rmSync(root, { recursive: true, force: true });
  rmSync(ocHome, { recursive: true, force: true });
  rmSync(ocHome2, { recursive: true, force: true });
});
