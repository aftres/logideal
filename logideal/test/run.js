// LogiDeal v0.1 — 冒烟测试（D-20 语义 + D-23 账户层）：双钱包全流程，零依赖直接 node 运行
// 加密点必测：intake 后 escrow 目录只有 .enc 无明文、per-wallet wallet.key 存在、release 输出与原文件逐字节一致
// D-23 新断言：①同钱包接自己任务被拒 ②两钱包全流程 record.real=true 双签验证通过 ③缺 hero 签 → 待对方核实
//              ④测试任务不计信誉 ⑤deleteWallet 确认词错拒绝/对则记录全丢
// T13 Step 2 新断言（加密模块拆分）：①旧 .enc（无 crypto 字段）向后兼容、逐字节可解 ②新旧混存互不串
//                                   ③算法注册表（清单/兜底/重复注册拒绝/缺接口拒绝）
import { strict as assert } from 'node:assert';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, postQuest, acceptQuest, relinquishQuest, submitEvidence, settleQuest, refundQuest, dealSnapshot, failurePrompt,
  createWallet, deleteWallet, renameWallet, listWallets, getWallet, verify, openWalletHost, escrow,
  DEFAULT_CRYPTO, registerCrypto, getCrypto, listCryptos, activeCryptoName,
  defaultWallet, ensureDefaultWallet,
  registerAdjudicator,
} from '../src/index.js';
import { AML_SYSTEM_PROMPT_SHA256, AML_SYSTEM_PROMPT_VERSION, JUDGE_SYSTEM_PROMPT, JUDGE_SYSTEM_PROMPT_VERSION, DRAFT_SYSTEM_PROMPT, parseDraftRefusal, propositionGate } from '../src/adjudicator.js';
import { createHash } from 'node:crypto';

const root = mkdtempSync(join(tmpdir(), 'logideal-test-'));
const moneyFile = join(root, 'coins.png');
writeFileSync(moneyFile, 'fake-money-bytes-0123456789'); // 委托方存入的钱文件

// ===== 0. 钱包 = 账号 = 身份证（D-23）：两个独立钱包 =====
const wa = createWallet(root, 'alice');
const wb = createWallet(root, 'bob');
assert.match(wa.walletId, /^[0-9a-f]{16}$/, 'walletId = 公钥 sha256 前 16 hex');
for (const w of [wa, wb]) {
  assert.ok(existsSync(join(w.dir, 'id.key')), 'id.key (Ed25519 PEM) per wallet');
  assert.ok(existsSync(join(w.dir, 'wallet.key')), 'per-wallet AES seal key');
  assert.ok(existsSync(join(w.dir, 'store.json')), 'store.json empty shell');
  assert.ok(existsSync(join(w.dir, 'escrow')), 'escrow dir per wallet');
  assert.equal(JSON.parse(readFileSync(join(w.dir, 'profile.json'), 'utf8')).name, w.name);
}
assert.deepEqual(listWallets(root).map((w) => w.name).sort(), ['alice', 'bob'], 'listWallets');

const host = openWalletHost(root);
const sa = host.resolve('alice');
const sb = host.resolve('bob');

// ===== 0b. 默认身份显式记住（D-35）：不再用「walletId 字典序第一」，新建钱包不会悄悄换掉默认 =====
assert.equal(defaultWallet(root).walletId, wa.walletId, 'D-35: the first wallet becomes the explicit default');
host.setDefault('bob');
assert.equal(defaultWallet(root).walletId, wb.walletId, 'D-35: default can be switched explicitly (by name)');
host.setDefault('alice');
assert.equal(defaultWallet(root).walletId, wa.walletId, 'D-35: default stays put after the switch');
{
  const freshRoot = mkdtempSync(join(tmpdir(), 'logideal-first-'));
  const first = ensureDefaultWallet(freshRoot);
  assert.equal(first.name, 'me', 'D-35: a fresh install creates one wallet named "me" (not "default")');
  assert.equal(defaultWallet(freshRoot).walletId, first.walletId, 'D-35: fresh install remembers that wallet as default');
  rmSync(freshRoot, { recursive: true, force: true });
}
const escDirA = join(wa.dir, 'escrow');

// ===== 1. alice 挂任务：钱文件即加密入托管，磁盘无明文；client 签发布 =====
const d1 = await postQuest(sa.store, { client: wa.walletId, title: '护送信件', filePath: moneyFile, faceValue: '100 图片币', terms: '勇者交含 fulfilled 的证据即 release', signer: wa });
assert.equal(d1.state, 'posted');
assert.equal(d1.faceValue, '100 图片币');
assert.equal(d1.client, wa.walletId, 'client = 钱包身份证 walletId');
assert.equal(d1.hero, null);
assert.ok(d1.asset.sha256.length === 64);
assert.ok(existsSync(join(wa.dir, 'wallet.key')), 'per-wallet wallet.key generated on first intake');
const encFiles = readdirSync(escDirA);
assert.ok(encFiles.length >= 1, 'escrow has ciphertext files');
assert.ok(encFiles.every((f) => f.endsWith('.enc')), 'escrow contains only .enc ciphertext');
for (const f of encFiles) {
  assert.ok(!readFileSync(join(escDirA, f)).includes('fake-money-bytes'), 'no plaintext money on disk');
}
assert.ok(escrow.verify(wa.dir, d1.asset).found, 'verify: ciphertext decrypts to published sha256');
assert.ok(d1.clientSig, 'client 签发布（clientSig）');
assert.ok(d1.asset.ref, 'T9.9: asset.ref = 本笔任务唯一密文文件名（同 sha256 可多次封印）');
assert.equal(verify(root, wa.walletId, dealSnapshot(d1), d1.clientSig), true, 'clientSig 验签通过（跨实例可复算，签名覆盖含 ref 的 asset）');
assert.ok((d1.log[0].sig ?? '') === d1.clientSig, 'log 记 clientSig');

// ===== ① D-22 自卖自买在钱包层拦截：同一钱包接自己挂的任务 → 一句话拒绝 =====
await assert.rejects(
  async () => acceptQuest(sa.store, d1.id, wa.walletId, { signer: wa, mirrors: [sa.store] }),
  /Create a second wallet/,
  'same wallet cannot accept its own quest',
);
assert.equal(sa.store.get(d1.id).hero, null, 'rejected accept polluted nothing');

// ===== 2. bob（另一钱包）接单：deal 镜像进 bob 钱包 store，bob 签接单 =====
acceptQuest(sa.store, d1.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
const mirror = sb.store.get(d1.id);
assert.equal(mirror.hero, wb.walletId);
assert.equal(mirror.state, 'accepted');
assert.deepEqual(mirror.asset, d1.asset, 'deal mirrored into hero wallet store');
assert.ok(mirror.heroSig, 'hero 签接单');
assert.equal(verify(root, wb.walletId, dealSnapshot(mirror), mirror.heroSig), true, 'heroSig 验签通过');

// ===== 3. 证据 + mock 裁决 → release（勇者证据含 fulfilled）；证据同步写双方副本 =====
submitEvidence(sa.store, d1.id, wb.walletId, 'I delivered the letter. fulfilled.', { mirrors: [sb.store] });
assert.equal(sb.store.get(d1.id).evidence.length, 1, 'evidence synced to hero wallet copy');
const settled = await settleQuest(sa.store, d1.id, 'mock', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(settled.state, 'settled');
assert.equal(settled.verdict.outcome, 'release');

// ===== ② 两钱包全流程 → record.real=true「已核实」且双签验证通过 =====
assert.ok(settled.record, 'record generated');
assert.equal(settled.record.dealId, d1.id);
assert.deepEqual(settled.record.parties, [wa.walletId, wb.walletId], 'parties = [client wallet, hero wallet]');
assert.equal(settled.record.faceValue, '100 图片币', 'faceValue replaces price');
assert.ok(!('price' in settled.record) && !('currency' in settled.record), 'no price/currency in record');
assert.equal(settled.record.amlPromptVersion, AML_SYSTEM_PROMPT_VERSION);
assert.ok(Array.isArray(settled.record.amlFlags));
assert.equal(settled.record.real, true, '双签齐全 → real=true「已核实」');
assert.equal(settled.record.realLabel, '已核实');
assert.equal(settled.record.test, false);
assert.ok(settled.record.clientSig && settled.record.heroSig, 'record carries clientSig + heroSig');
assert.ok(settled.record.settleConfirmedSig.client && settled.record.settleConfirmedSig.hero, 'settleConfirmedSig 双方确认签名');
// 双签验证：record 快照（去掉结算确认三字段）可复算验签
const recSnap = { ...settled.record };
delete recSnap.settleConfirmedSig;
delete recSnap.real;
delete recSnap.realLabel;
assert.equal(verify(root, wa.walletId, recSnap, settled.record.settleConfirmedSig.client), true, 'settle confirm sig (client) verifies');
assert.equal(verify(root, wb.walletId, recSnap, settled.record.settleConfirmedSig.hero), true, 'settle confirm sig (hero) verifies');
// recordHash 覆盖含全部签名的完整 record
const expectedHash = createHash('sha256')
  .update(JSON.stringify({ record: settled.record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 }))
  .digest('hex');
assert.equal(settled.recordHash, expectedHash, 'recordHash locks full record incl. all signatures');
// 双方副本一致且都 real=true
const mirrorSettled = sb.store.get(d1.id);
assert.equal(mirrorSettled.state, 'settled', 'settle synced to hero wallet copy');
assert.equal(mirrorSettled.record.real, true, 'hero copy record.real=true too');
assert.equal(mirrorSettled.recordHash, settled.recordHash, 'both copies lock the same recordHash');
// 信誉统计：只计已核实 → verified=1（按 dealId 去重，双副本只计一次）
assert.deepEqual(host.reputation(), { verified: 1, pending: 0, test: 0 }, 'verified reputation counts once');

// ===== 4. 加密交付：release 输出与原钱文件逐字节一致（settle 交付勇者）=====
const heroOut = join(root, 'hero-payout');
const rel = escrow.releaseTo(wa.dir, settled.asset, heroOut);
assert.equal(rel.sha256, settled.asset.sha256);
assert.ok(Buffer.compare(readFileSync(join(heroOut, 'coins.png')), readFileSync(moneyFile)) === 0, 'release output byte-identical to original');

// ===== 4b. T13 Step 2 加密模块拆分：旧密文兼容 + 新旧混存 + 算法注册表 =====
// ① 旧 .enc（拆分前落盘的记录，asset 无 crypto 字段）仍按默认算法逐字节解出
const legacyPlain = Buffer.from('legacy ciphertext written before T13 Step 2', 'utf8');
const sealedNow = escrow.intakeBuffer(wa.dir, 'legacy-seal.txt', legacyPlain);
assert.equal(sealedNow.crypto, DEFAULT_CRYPTO, 'T13.2: new seal records crypto=active algorithm');
const legacyAsset = { ...sealedNow };
delete legacyAsset.crypto; // 模拟拆分前的记录：无 crypto 字段
assert.equal('crypto' in legacyAsset, false, 'T13.2: legacy asset has no crypto field');
const legacyVerify = escrow.verify(wa.dir, legacyAsset);
assert.equal(legacyVerify.found, true, 'T13.2: legacy .enc (no crypto field) still verifies against public sha256');
const legacyOut = join(root, 'legacy-out');
const legacyRel = escrow.releaseTo(wa.dir, legacyAsset, legacyOut);
assert.equal(legacyRel.sha256, legacyAsset.sha256, 'T13.2: legacy release hash matches');
assert.ok(readFileSync(join(legacyOut, 'legacy-seal.txt')).equals(legacyPlain), 'T13.2: legacy ciphertext decrypts byte-identical');

// ② 新旧混存：同一钱包目录里旧记录（无 crypto）与新记录（有 crypto）并存，互不串号
const modernPlain = Buffer.from('modern seal with registered algorithm', 'utf8');
const modernAsset = escrow.intakeBuffer(wa.dir, 'modern-seal.txt', modernPlain);
assert.equal(modernAsset.crypto, DEFAULT_CRYPTO, 'T13.2: modern seal carries crypto field');
assert.notEqual(modernAsset.ref, legacyAsset.ref, 'T13.2: each seal owns its own ref');
assert.equal(escrow.verify(wa.dir, legacyAsset).found, true, 'T13.2: mixed store — legacy still verifies');
assert.equal(escrow.verify(wa.dir, modernAsset).found, true, 'T13.2: mixed store — modern verifies');
assert.ok(escrow.decryptToBuffer(wa.dir, legacyAsset).equals(legacyPlain), 'T13.2: mixed store — legacy bytes intact');
assert.ok(escrow.decryptToBuffer(wa.dir, modernAsset).equals(modernPlain), 'T13.2: mixed store — modern bytes intact');
const mixedOut = join(root, 'mixed-out');
assert.equal(escrow.releaseTo(wa.dir, modernAsset, mixedOut).sha256, modernAsset.sha256, 'T13.2: mixed store — modern release hash');
assert.ok(readFileSync(join(mixedOut, 'modern-seal.txt')).equals(modernPlain), 'T13.2: mixed store — modern release byte-identical');
escrow.burn(wa.dir, modernAsset);
assert.equal(escrow.verify(wa.dir, modernAsset).found, false, 'T13.2: burning one seal removes only that seal');
assert.equal(escrow.verify(wa.dir, legacyAsset).found, true, 'T13.2: burning one seal leaves the other intact');

// ③ 算法注册表：清单 / 兜底 / 拒重复 / 拒残缺实现（外接模块不得静默顶掉默认算法）
const cryptos = listCryptos();
assert.ok(cryptos.some((c) => c.name === DEFAULT_CRYPTO && c.keyLen === 32), 'T13.2: registry lists default aes-256-gcm (keyLen 32)');
const defaultImpl = getCrypto(DEFAULT_CRYPTO);
assert.equal(typeof defaultImpl.encrypt, 'function', 'T13.2: default impl exposes encrypt');
assert.equal(typeof defaultImpl.decrypt, 'function', 'T13.2: default impl exposes decrypt');
assert.equal(getCrypto(), defaultImpl, 'T13.2: getCrypto() falls back to default algorithm');
assert.throws(() => getCrypto('no-such-algorithm'), /未知的加密算法/, 'T13.2: unknown algorithm → human-readable error');
assert.throws(() => registerCrypto(DEFAULT_CRYPTO, defaultImpl), /已注册/, 'T13.2: re-registering a name is rejected');
assert.throws(() => registerCrypto('   ', defaultImpl), /名字不能为空/, 'T13.2: empty name is rejected');
assert.throws(() => registerCrypto('broken-impl', {}), /必须实现/, 'T13.2: impl without encrypt/decrypt is rejected');
assert.equal(activeCryptoName(), DEFAULT_CRYPTO, 'T13.2: active algorithm is the default unless swapped');

// ===== 5. 失败路径：无 fulfilled 证据 → settle → failed（仅失败自动焚毁密文+K；证据/哈希/双签记录保留，双方副本同步）=====
const d2 = await postQuest(sa.store, { client: wa.walletId, title: '护送包裹', filePath: moneyFile, faceValue: '50 图片币', signer: wa });
acceptQuest(sa.store, d2.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
submitEvidence(sa.store, d2.id, wa.walletId, 'hurry up', { mirrors: [sb.store] });
const failed = await settleQuest(sa.store, d2.id, 'mock', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(failed.state, 'failed');
assert.equal(failed.verdict.outcome, 'refund');
assert.equal(failed.evidence.length, 1, 'evidence preserved on failed transaction');
assert.equal(sb.store.get(d2.id).evidence.length, 1, 'evidence preserved in hero wallet copy');
assert.ok((failed.log || []).some((l) => l.event === 'ciphertext burned (failed transaction)'), 'log records ciphertext/key burn on failure');
assert.ok((failed.log || []).some((l) => l.event === 'failed'), 'log records failed');
for (const l of failed.log) assert.ok(!String(l.content ?? '').includes('hurry up'), 'no evidence content left in log');
assert.ok(failed.record, 'failed transaction keeps a final dual-signed record');
assert.equal(failed.record.outcome, 'refund', 'failed record keeps wire outcome refund (transaction failure semantics)');
assert.ok(failed.recordHash, 'failed recordHash preserved');
assert.ok(failed.record.clientSig && failed.record.heroSig, 'failed record keeps publish/accept signatures');
assert.equal(failed.failurePrompt, undefined, 'failure prompt is derived on demand from deal state');
assert.equal(failurePrompt(failed)?.action?.requiresClientAuthorization, true, 'failure prompt requires client authorization to reissue');
assert.equal(escrow.verify(wa.dir, failed.asset).found, false, 'failed transaction auto-burns ciphertext');
assert.equal(escrow.verify(sb.store.root, sb.store.get(d2.id).asset).found, false, 'failed transaction burns mirrored ciphertext too');

// ===== ③ 缺 hero 签（模拟：结算只给 client 签名者）→ real=false「待对方核实」=====
const d3 = await postQuest(sa.store, { client: wa.walletId, title: '缺签任务', filePath: moneyFile, faceValue: '40 图片币', signer: wa });
acceptQuest(sa.store, d3.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
submitEvidence(sa.store, d3.id, wb.walletId, 'fulfilled', { mirrors: [sb.store] });
const partial = await settleQuest(sa.store, d3.id, 'mock', { signers: { client: wa, hero: null }, mirrors: [sb.store] });
assert.equal(partial.state, 'settled');
assert.equal(partial.record.real, false, 'missing hero sig → real=false');
assert.equal(partial.record.realLabel, '待对方核实', '缺任一签 = 待对方核实');
assert.equal(partial.record.settleConfirmedSig.hero ?? null, null, 'hero settle confirmation absent');

// ===== ④ 测试任务：record.real 恒 false「测试」且不计信誉 =====
const dT = await postQuest(sa.store, { client: wa.walletId, title: '测试任务', filePath: moneyFile, faceValue: '9 图片币', signer: wa, test: true });
assert.equal(dT.test, true);
acceptQuest(sa.store, dT.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
submitEvidence(sa.store, dT.id, wb.walletId, 'fulfilled', { mirrors: [sb.store] });
const testSettled = await settleQuest(sa.store, dT.id, 'mock', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(testSettled.state, 'settled');
assert.equal(testSettled.record.real, false, 'test quest record.real 恒 false');
assert.equal(testSettled.record.realLabel, '测试', 'test label');
assert.equal(testSettled.record.test, true);
// 信誉统计排除：verified 仍 = 1（不含测试任务）；test 计入 test 桶
assert.deepEqual(host.reputation(), { verified: 1, pending: 1, test: 1 }, 'test quests excluded from reputation stats');

// ===== 6. 兜底确定：超时强制退还 → failed（双方副本同步）=====
const d5 = await postQuest(sa.store, { client: wa.walletId, title: '护送音频', filePath: moneyFile, faceValue: '30 图片币', timeoutSec: 0.001, signer: wa });
acceptQuest(sa.store, d5.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
await new Promise((r) => setTimeout(r, 5)); // timeoutSec>0 校验（QA-P2-3）：等 1ms 超时窗过
const timeoutRefund = await refundQuest(sa.store, d5.id, { mirrors: [sb.store] });
assert.equal(timeoutRefund.state, 'failed');
assert.equal(timeoutRefund.verdict.adjudicator, 'fallback');
assert.ok(timeoutRefund.record && timeoutRefund.record.outcome === 'refund', 'timeout failure keeps a final record');
assert.equal(escrow.verify(wa.dir, timeoutRefund.asset).found, false, 'timeout failure also auto-burns ciphertext+K');
assert.equal(sb.store.get(d5.id).state, 'failed', 'timeout refund synced to hero wallet copy');

// ===== 7. 存量字段清洁：新 deal JSON 无 price/currency/seller/buyer/MOCK 痕迹 =====
const dump = JSON.stringify(host.aggregate());
assert.ok(!dump.includes('"price"') && !dump.includes('"currency"') && !dump.includes('seller') && !dump.includes('buyer'), 'new model leaves no legacy fields');

// ===== 8. 副本写失败 → 保留发起方并标 sync-pending，不静默丢（D-23）=====
const d6 = await postQuest(sa.store, { client: wa.walletId, title: '同步失败任务', filePath: moneyFile, faceValue: '4 图片币', signer: wa });
const brokenMirror = { deals: {}, persist() { throw new Error('disk full'); } }; // 模拟对方副本写失败
acceptQuest(sa.store, d6.id, wb.walletId, { signer: wb, mirrors: [brokenMirror] });
assert.equal(sa.store.get(d6.id).syncPending, true, 'mirror write failure marks sync-pending');
assert.ok((sa.store.get(d6.id).log || []).some((l) => l.event.includes('sync-pending')), 'log records the sync failure');
assert.equal(sa.store.get(d6.id).hero, wb.walletId, 'initiator copy retained (not silently dropped)');

// ===== 9. D-21 manual 裁决器（钱包化后保持）=====

// 9a. client 钱包手动判 release → settled + recordHash + verdict.adjudicator = manual:<walletId>
const d7 = await postQuest(sa.store, { client: wa.walletId, title: '手动成功任务', filePath: moneyFile, faceValue: '8 图片币', signer: wa });
acceptQuest(sa.store, d7.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
const manualSettled = await settleQuest(sa.store, d7.id, 'manual', { outcome: 'release', reason: '我看过了，做得好', party: wa.walletId, signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(manualSettled.state, 'settled', 'manual release → settled');
assert.equal(manualSettled.verdict.adjudicator, `manual:${wa.walletId}`, 'verdict names who self-adjudicated');
assert.equal(manualSettled.record.real, true, 'manual release with both signers also verifies');
assert.ok(manualSettled.recordHash, 'recordHash generated on manual release');
const manualExpectedHash = createHash('sha256')
  .update(JSON.stringify({ record: manualSettled.record, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 }))
  .digest('hex');
assert.equal(manualSettled.recordHash, manualExpectedHash, 'manual record locked the same way');

// 9b. hero 手动判 refund → failed（仅失败焚毁密文+K；证据/记录保留）
const d8 = await postQuest(sa.store, { client: wa.walletId, title: '手动失败任务', filePath: moneyFile, faceValue: '6 图片币', signer: wa });
acceptQuest(sa.store, d8.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
submitEvidence(sa.store, d8.id, wb.walletId, 'partly done', { mirrors: [sb.store] });
const manualFailed = await settleQuest(sa.store, d8.id, 'manual', { outcome: 'refund', reason: '', party: wb.walletId, signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(manualFailed.state, 'failed', 'manual refund → failed');
assert.equal(manualFailed.verdict.adjudicator, `manual:${wb.walletId}`, 'verdict names the hero');
assert.equal(manualFailed.verdict.reason, 'manual adjudication', 'empty reason defaults');
assert.equal(manualFailed.evidence.length, 1, 'evidence preserved on manual failed transaction');
assert.ok(manualFailed.record && manualFailed.record.outcome === 'refund', 'manual failure keeps final record');
assert.equal(escrow.verify(wa.dir, manualFailed.asset).found, false, 'ciphertext auto-burned on manual failed transaction');

// 9c. 非当事方 manual → 一句话拒绝且状态不变；outcome 缺失/非法同理
const d9 = await postQuest(sa.store, { client: wa.walletId, title: '手动越权任务', filePath: moneyFile, faceValue: '2 图片币', signer: wa });
acceptQuest(sa.store, d9.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
await assert.rejects(
  () => settleQuest(sa.store, d9.id, 'manual', { outcome: 'release', party: 'evil' }),
  /only a deal party/,
  'non-party manual rejected',
);
assert.equal(sa.store.get(d9.id).state, 'accepted', 'state untouched after non-party rejection');
await assert.rejects(
  () => settleQuest(sa.store, d9.id, 'manual', { party: wa.walletId }),
  /outcome/,
  'missing outcome rejected',
);
await assert.rejects(
  () => settleQuest(sa.store, d9.id, 'manual', { outcome: 'maybe', party: wa.walletId }),
  /outcome/,
  'invalid outcome rejected',
);
assert.equal(sa.store.get(d9.id).state, 'accepted', 'state untouched after outcome rejection (preflight, no adjudicating write)');

// ===== T10.3 放弃任务 + posted 取消（2026-11-15 可用性批次）=====

// 10-setup: 第三个钱包 carol（放弃后由她接单）
const carol = createWallet(root, 'carol');
const sc = host.resolve('carol');

// 10a. bob 接单后放弃：accepted → posted、hero 置空、签名留痕、双副本同步、heroSig 失效移除
const dRel = await postQuest(sa.store, { client: wa.walletId, title: '放弃重接任务', filePath: moneyFile, faceValue: '11 图片币', signer: wa });
acceptQuest(sa.store, dRel.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
await assert.rejects(
  async () => relinquishQuest(sa.store, dRel.id, carol.walletId, { signer: carol }),
  /only the current hero/,
  'non-hero relinquish rejected',
);
const relQ = relinquishQuest(sa.store, dRel.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
assert.equal(relQ.state, 'posted', 'relinquish → posted (others can accept)');
assert.equal(relQ.hero, null, 'relinquish clears hero');
assert.ok(!('heroSig' in relQ), 'heroSig removed on relinquish (stale acceptance sig)');
const relLog = (relQ.log || []).find((l) => l.event === 'relinquished by hero');
assert.ok(relLog, 'log records "relinquished by hero"');
assert.ok(relLog.sig, 'relinquish is signed (签名留痕)');
assert.equal(sb.store.get(dRel.id).state, 'posted', 'relinquish synced to hero wallet copy');

// 10b. 放弃后另一钱包可接（200 语义）：carol 接单成功，原 hero 不再是当事方
const carolAccept = acceptQuest(sa.store, dRel.id, carol.walletId, { signer: carol, mirrors: [sc.store] });
assert.equal(carolAccept.state, 'accepted');
assert.equal(carolAccept.hero, carol.walletId, 'new hero = carol');
assert.ok(carolAccept.client !== wb.walletId && carolAccept.hero !== wb.walletId, 'original hero no longer a party');
await assert.rejects(
  async () => acceptQuest(sa.store, dRel.id, wb.walletId, { signer: wb, mirrors: [sb.store] }),
  /not posted/,
  'original hero cannot steal back after carol accepted',
);

// 10c. posted 取消：caller=client → 立即交易失败（不等超时），log 记 cancelled by client；非 client 仍需超时
const dCancel = await postQuest(sa.store, { client: wa.walletId, title: '取消任务', filePath: moneyFile, faceValue: '13 图片币', signer: wa });
await assert.rejects(
  async () => refundQuest(sa.store, dCancel.id, { caller: carol.walletId }),
  /not timed out/,
  'non-client posted refund still requires timeout',
);
const cancelled = await refundQuest(sa.store, dCancel.id, { caller: wa.walletId });
assert.equal(cancelled.state, 'failed', 'client cancel → failed');
assert.equal(cancelled.verdict.reason, 'cancelled by client — nobody took the quest', 'cancel verdict reason');
assert.ok((cancelled.log || []).some((l) => l.event === 'cancelled by client'), 'log records "cancelled by client"');
assert.ok(cancelled.record && cancelled.record.outcome === 'refund', 'cancel failure keeps final record');
assert.equal(failurePrompt(cancelled)?.action?.requiresClientAuthorization, true, 'cancel failure requires client-authorized reissue');
assert.equal(escrow.verify(wa.dir, cancelled.asset).found, false, 'ciphertext auto-burned on cancel failure');

// ===== T9.1 改名：profile.name 可改，walletId 与全部历史签名不受影响（认钱包不认人）=====
// 用一张保持 posted 状态的单验签（clientSig 签的是发布时快照；已结算单快照会随 state 变化）
const dRename = await postQuest(sa.store, { client: wa.walletId, title: '改名验证任务', filePath: moneyFile, faceValue: '1 图片币', signer: wa });
const renamed = renameWallet(root, wa.walletId, 'alice2');
assert.equal(renamed.renamed, true, 'rename returns {renamed:true}');
assert.equal(getWallet(root, wa.walletId).name, 'alice2', 'rename updates profile.json');
assert.equal(getWallet(root, 'alice2').walletId, wa.walletId, 'new name resolves to same identity');
assert.throws(() => getWallet(root, 'alice'), /not found/, 'old name no longer resolves (name is just a label)');
assert.throws(() => renameWallet(root, wa.walletId, '   '), /non-empty/, 'blank rename rejected');
assert.equal(verify(root, wa.walletId, dealSnapshot(dRename), dRename.clientSig), true, 'T9.1: old clientSig still verifies after rename (walletId unchanged)');
renameWallet(root, wa.walletId, 'alice'); // 改回，后续断言不受名字影响
renameWallet(root, wb.walletId, 'bob2'); // bob 改名后再走删号流程（确认词用新名）
assert.equal(getWallet(root, wb.walletId).name, 'bob2', 'rename wb for delete-confirm flow');

// ===== ⑤ 删号 = 数据目录整体删除、记录全丢；确认词错 → 拒绝 =====
const bobMirrorCountBefore = Object.keys(sb.store.readDisk()).length;
assert.ok(bobMirrorCountBefore >= 1, 'bob wallet holds mirror records before deletion');
assert.throws(
  () => deleteWallet(root, wb.walletId, 'wrong-name'),
  /确认词不匹配/,
  'wrong confirm name rejected (防误删)',
);
assert.ok(existsSync(join(root, 'wallets', wb.walletId)), 'wallet dir intact after wrong confirm');
const del = deleteWallet(root, wb.walletId, 'bob2');
assert.equal(del.deleted, true);
assert.ok(!existsSync(join(root, 'wallets', wb.walletId)), 'wallet dir fully removed (records all gone)');
assert.ok(!listWallets(root).some((w) => w.walletId === wb.walletId), 'listWallets no longer lists it');
assert.equal(verify(root, wb.walletId, recSnap, settled.record.settleConfirmedSig.hero), false, 'deleted wallet signature no longer verifiable (记录全丢)');

// ===== T13 Step 4：旧三件套退役，UI 断言全部指向单文件 ui/index.html =====
const uiSrc = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');

// ===== T9.7 mock 退场（UI 层）：裁决区无 mock 单选；手动裁决以按钮呈现 =====
assert.ok(!uiSrc.includes('value="mock"'), 'T9.7: no mock radio in the UI adjudication area');
assert.ok(!uiSrc.includes("adjudicator: 'mock'") && !uiSrc.includes('"adjudicator":"mock"'), 'T9.7: UI never sends mock adjudicator');
assert.ok(uiSrc.includes('data-act="verdict"'), 'T9.7: manual verdict buttons remain');

// ===== T11.3（B4）术语验收（新 UI 版）：四字典块键集合一致、无空值、无禁词 =====
{
  const a = uiSrc.indexOf('const STR=') + 'const STR='.length;
  const b = uiSrc.indexOf('const t=k=>');
  assert.ok(a > 10 && b > a, 'I18N dict STR block present');
  const STR = new Function(`return (${uiSrc.slice(a, b).trim().replace(/;\s*$/, '')})`)();
  const modes = ['logi', 'magi'];
  const langs = ['zh', 'en', 'ja']; // 三语：中文 / English（默认）/ 日本語
  const base = Object.keys(STR.logi.zh).sort();
  assert.ok(base.length >= 100, `I18N has a full key set (${base.length} keys)`);
  for (const mo of modes) for (const la of langs) {
    const d = STR[mo][la];
    assert.ok(d, `I18N ${mo}/${la} present`);
    assert.deepEqual(Object.keys(d).sort(), base, `I18N ${mo}/${la} has the same key set`);
    for (const k of base) assert.ok(String(d[k]).trim() !== '', `I18N ${mo}/${la}.${k} non-empty`);
  }
  // 日语字典必须真的是日语（防止直接复制英文/中文充数）
  for (const mo of modes) {
    const ja = JSON.stringify(STR[mo].ja);
    assert.ok(/[ぁ-んァ-ヶ]/.test(ja), `I18N ${mo}/ja is actually Japanese (kana present)`);
    assert.ok(!/[这那们个为说]/.test(ja), `I18N ${mo}/ja contains no simplified-Chinese filler`);
  }
  // 代码里用到的每个 t('key') 都必须在六块字典里存在（防漏词）
  const used = [...uiSrc.matchAll(/[^.A-Za-z]t\('([A-Za-z0-9_]+)'\)/g)].map((m) => m[1]);
  for (const k of new Set(used)) for (const mo of modes) for (const la of langs) {
    assert.ok(k in STR[mo][la], `I18N key ${k} present in ${mo}/${la}`);
  }
  // 禁词扫描（D-28：设置页加密下拉允许出现算法名 AES-256-GCM，故不再禁 AES）
  const dictText = JSON.stringify(STR);
  for (const w of ['镜像', '副本', '双签', '聚合', '公钥', '钱包指纹', '环境变量', 'LOGIDEAL_AI_']) {
    assert.ok(!dictText.includes(w), `T11.3: no jargon「${w}」in user-visible copy`);
  }
  assert.ok(!JSON.stringify(STR.magi).includes('加密'), 'T11.3: magi (human-facing) never says「加密」');

  // ===== T17.5：常见错误提示映射为三语短句 + 下一步（不再把英文后端原文直接甩给用户）=====
  {
    for (const mo of modes) for (const la of langs) {
      for (const k of ['errPeer', 'errChannel', 'errBig', 'errVersion', 'errOffline', 'errTimeout', 'errNotReady', 'trNote']) {
        assert.ok(String(STR[mo][la][k] || '').trim(), `T17.5: ${mo}/${la}.${k} present`);
      }
    }
    const start = uiSrc.indexOf('function errHint(');
    const end = uiSrc.indexOf('const walletName=', start);
    assert.ok(start > 0 && end > start, 'T17.5: error-hint mapper block present');
    const errHuman = new Function('t', `${uiSrc.slice(start, end)}; return errHuman;`)((k) => k);
    const cases = [
      ['sender abc is not a recognised peer on this wallet. Exchange pair cards first (POST /peers).', 'errPeer'],
      ['cannot send to abc: their pair card has no channel. Ask them to export a new pair card with the current build.', 'errChannel'],
      ['card is 52000 bytes; the Nostr channel moves at most 40000 bytes (file cards need relay/folder)', 'errBig'],
      ['这张卡来自更新的版本（协议 2，本机协议 1）。', 'errVersion'],
      ['Failed to fetch', 'errOffline'],
      ['timed out waiting for the peer', 'errTimeout'],
      ['403 forbidden: money is downloadable only after settle (hero) or fail (client)', 'errNotReady'],
    ];
    for (const [raw, expected] of cases) assert.equal(errHuman(new Error(raw)), expected, `T17.5 map: ${raw}`);
    assert.equal(errHuman(new Error('some other unexpected failure')), 'some other unexpected failure', 'T17.5: unknown errors fall back to the raw short message');
  }
}

// ===== v0.2.8：已发布委托回看任务码/二维码 + 默认立即放行 / 自定义确认时间 =====
{
  assert.ok(uiSrc.includes('data-act="showTaskCode"'), 'v0.2.8: an own posted deal offers task code / QR re-open');
  assert.ok(uiSrc.includes("S.lastCode=r.code") && uiSrc.includes("S.view='pubdone'"), 'v0.2.8: re-open reuses the QR page with the fresh code');
  assert.ok(uiSrc.includes('/task-code`'), 'v0.2.8: re-open requests a combined task code from the API');
  assert.ok(uiSrc.includes('id="fReviewMode"') && uiSrc.includes('value="instant" selected'), 'v0.2.8: create form defaults to immediate release');
  assert.ok(uiSrc.includes('let reviewSec=0') && uiSrc.includes('reviewSec,objectionSec'), 'v0.2.8: default create payload uses reviewSec 0');
  assert.ok(uiSrc.includes("t('dlReviewMode')") && uiSrc.includes("t('dlReviewCustom')") && uiSrc.includes("t('dlReviewTime')") && uiSrc.includes("t('dlReviewCustomNote')"), 'v0.2.8: custom confirmation window controls and explanation are rendered');
  assert.ok(uiSrc.includes("7*86400") && uiSrc.includes("t('dlCustomBad')"), 'v0.2.8: custom confirmation window is validated and capped at 7 days');
  assert.ok(uiSrc.includes("t('dlClientConfirming')") && uiSrc.includes("t('dlClientConfirmUntil')") && uiSrc.includes("t('dlClientConfirmNote')"), 'v0.2.8: hero is told the client is confirming the delivery with the deadline');
  assert.ok(uiSrc.includes("t('dlInstantDone')") && uiSrc.includes("t('dlWaitInstant')") && uiSrc.includes("t('dlDeliveredCustom')"), 'v0.2.8: immediate-release and custom-window delivery feedback is wired');
  assert.ok(uiSrc.includes('const d=r&&(r.deal||r)'), 'v0.2.8: deliver toast reads the flattened deliver response (live-test fix)');
}

// ===== T11.6 UI 洁癖（新 UI 版）：同功能单一入口；身份管理只在设置页 =====
{
  const fn = (name) => {
    const s = uiSrc.indexOf(`function ${name}(`);
    const e = uiSrc.indexOf('\nfunction ', s + 10);
    return s >= 0 ? uiSrc.slice(s, e) : '';
  };
  const board = fn('vBoard');
  const settings = fn('vSettings');
  const detail = fn('vDetail');
  assert.ok(board.includes('data-act="goCreate"') && board.includes('data-act="goAccept"'), 'T11.6①: board keeps post/accept entrances');
  assert.ok(!board.includes('idNew') && !board.includes('idRename') && !board.includes('idDelAsk'), 'T11.6②: no identity management on the board');
  assert.ok(!board.includes('data-act="reclaim"'), 'T11.6①: no reclaim entry on the board');
  assert.ok(settings.includes('idNew') && settings.includes('idRename') && settings.includes('idDelAsk'), 'T11.6②: settings owns identity management');
  assert.ok(detail.includes('data-act="reclaim"') && detail.includes('data-act="takeQuest"'), 'T11.6①: detail owns accept/reclaim');
  // 报错人话化：统一走 errHuman，不把 e.message 直接抛给用户
  assert.ok(uiSrc.includes('const errHuman='), 'T11.6③: errHuman present');
  assert.ok(!/catch\s*\(\w+\)\s*\{\s*toast\([^)]*\w+\.message/.test(uiSrc), 'T11.6③: errors go through errHuman (no raw message toast)');
}

// ===== T13.6（D-31/D-32）：身份独立看板 + AI 追问 + 追评 =====
{
  assert.ok(uiSrc.includes("API.get('/deals'+(S.meId?`?wallet="), 'D-31: board is scoped to the current identity (no shared pool)');
  assert.ok(!uiSrc.includes('/opencode-judge'), 'D-32: UI drives the bounded hearing endpoint, not the one-shot judge');
  assert.ok(uiSrc.includes('function hearingPanel(') && uiSrc.includes('data-act="hearingAns"'), 'D-32: hearing panel with answer button');
  assert.ok(uiSrc.includes('hearing-answer'), 'D-32: answers are submitted to the core');
  assert.ok(uiSrc.includes("t('hearingNote')"), 'D-32: the UI states the round/time limits');
  assert.ok(uiSrc.includes('data-act="rvFollow"') && uiSrc.includes('followUp'), 'D-32: follow-up review rendered and stored');
  assert.ok(uiSrc.includes("r.followUp),toast(t('rvFollowOnce'))") || uiSrc.includes("if(r.followUp){toast(t('rvFollowOnce'))"), 'D-32: only one follow-up per review');
  assert.ok(uiSrc.includes('7*24*3600*1000'), 'D-32: follow-up closes after 7 days');
}

// ===== D-34（发布版）：三语（英/中/日，英语默认）+ 两版说明书 =====
{
  assert.ok(uiSrc.includes("lang:'en'"), 'D-34: English is the default language');
  assert.ok(uiSrc.includes('<html lang="en"'), 'D-34: document defaults to lang="en"');
  assert.ok(uiSrc.includes('value="ja"'), 'D-34: Japanese is offered in the language selector');
  assert.ok(uiSrc.includes('const EDITIONS='), 'D-34: edition notes (manual) defined');
  const ea = uiSrc.indexOf('const EDITIONS=') + 'const EDITIONS='.length;
  const ED = new Function(`return (${uiSrc.slice(ea, uiSrc.indexOf('// 第一次使用引导')).trim().replace(/;\s*$/, '')})`)();
  for (const la of ['zh', 'en', 'ja']) for (const k of ['logi', 'magi']) {
    const e = ED[la] && ED[la][k];
    assert.ok(e && e.tag && e.desc && e.ai && e.btn, `D-34: edition note ${la}/${k} complete`);
    assert.ok(Array.isArray(e.flow) && e.flow.length >= 5, `D-34: edition note ${la}/${k} has a flow line (story = manual)`);
  }
  assert.ok(ED.en.logi.desc !== ED.en.magi.desc, 'D-34: the two editions explain the flow differently');
  assert.ok(uiSrc.includes("edCard('logi')") && uiSrc.includes("edCard('magi')"), 'D-34: both edition notes are rendered');
  assert.ok(uiSrc.includes('.edflow') && uiSrc.includes('.edai'), 'D-34: edition note styles present');
  assert.ok(uiSrc.includes('data-act="pickLang"'), 'D-34: language can be switched on the gate');
  assert.ok(uiSrc.includes("pickLang(el){S.lang=el.dataset.v"), 'D-34: gate language switch is wired');
}

// ===== D-35（发布版）：第一次使用引导（UI 第一用户）=====
{
  assert.ok(uiSrc.includes('const ONB='), 'D-35: onboarding copy defined');
  const oa = uiSrc.indexOf('const ONB=') + 'const ONB='.length;
  const OB = new Function(`return (${uiSrc.slice(oa, uiSrc.indexOf('function defSafety(')).trim().replace(/;\s*$/, '')})`)();
  const keys = Object.keys(OB.logi.en).sort();
  for (const mo of ['logi', 'magi']) for (const la of ['zh', 'en', 'ja']) {
    const d = OB[mo][la];
    assert.ok(d, `D-35: onboarding ${mo}/${la} present`);
    assert.deepEqual(Object.keys(d).sort(), keys, `D-35: onboarding ${mo}/${la} has the same key set`);
    assert.ok(Array.isArray(d.steps) && d.steps.length === 5, `D-35: onboarding ${mo}/${la} explains the five steps`);
    for (const k of keys) if (k !== 'steps') assert.ok(String(d[k]).trim() !== '', `D-35: onboarding ${mo}/${la}.${k} non-empty`);
    assert.ok(d.steps.every((s) => String(s).trim() !== ''), `D-35: onboarding ${mo}/${la} steps non-empty`);
  }
  assert.ok(/[ぁ-んァ-ヶ]/.test(JSON.stringify(OB.logi.ja)), 'D-35: onboarding ja is actually Japanese');
  assert.ok(OB.logi.en.title !== OB.logi.zh.title, 'D-35: onboarding is really translated');
  assert.ok(uiSrc.includes('function vOnboard('), 'D-35: onboarding view exists');
  assert.ok(uiSrc.includes('id="obName"'), 'D-35: first run asks the user to name the wallet');
  assert.ok(uiSrc.includes("API.post('/onboarding'"), 'D-35: onboarding is persisted server-side');
  assert.ok(uiSrc.includes('S.meta.firstRun'), 'D-35: first run is driven by the server, not localStorage');
  assert.ok(!uiSrc.includes("name:'default'"), 'D-35: the UI never suggests a wallet named default');
  assert.ok(uiSrc.includes('id="obSecond"'), 'D-35: onboarding offers a second wallet (a deal needs two sides)');
}

console.log('✅ smoke tests passed (wallets=create/list/delete-confirm/self-accept-blocked/dual-copy-mirror/dual-sign-verified-real/missing-sig-pending/test-excluded/sync-pending/manual/relinquish+reaccept/client-cancel/refund/timeout/rename/mock-ui-exit/enc-at-rest/failure-only-burn+failure-record/crypto-legacy+mixed+registry/i18n-3lang/jargon-scan/t11.6-single-entry/wallet-card/ai-gate/scoped-board/hearing/review-followup/edition-manual/proposition-gate)');
// ===== T14（v0.1.1）：命题同一性闸门 + 内容安全（真实误判的固定坏例）=====
// 提示词规则被写死：改动必须同步本组断言，提醒重新评估误判风险
assert.match(JUDGE_SYSTEM_PROMPT, /转述不算自述/, 'T14.1: judge prompt rejects reported speech');
assert.match(JUDGE_SYSTEM_PROMPT, /"checks"/, 'T14.1: judge prompt requires structured checks');
assert.match(JUDGE_SYSTEM_PROMPT, /attribution/, 'T14.1: attribution is a required check');
assert.match(DRAFT_SYSTEM_PROMPT, /可判定命题/, 'T14.3: draft prompt demands decidable propositions');
assert.match(DRAFT_SYSTEM_PROMPT, /LOGIDEAL_REFUSE/, 'T14.4: draft prompt has a refusal channel');
assert.equal(parseDraftRefusal('LOGIDEAL_REFUSE: 涉及侮辱人格'), '涉及侮辱人格', 'T14.4: refusal sentinel parsed');
assert.equal(parseDraftRefusal('正常草稿'), null, 'T14.4: normal draft is not a refusal');

const allMatch = { subject: 'match', attribution: 'match', form: 'match', negation: 'match', time: 'match' };
assert.equal(propositionGate({ outcome: 'release', checks: allMatch }).ok, true, 'gate: all match passes');
assert.equal(
  propositionGate({ outcome: 'release', checks: { ...allMatch, attribution: 'mismatch' } }).ok,
  false,
  'gate: reported speech fails',
);
assert.equal(propositionGate({ outcome: 'release' }).ok, false, 'gate: missing checks fails closed');
assert.equal(
  propositionGate({ outcome: 'release', checks: allMatch, amlFlags: ['dignity'] }).ok,
  false,
  'gate: content-safety flag fails even when checks match',
);

// 结算层：AI 说 release 但证据是转述 → 强制 refund（钱只往保守方向走）
registerAdjudicator('prop-reported', {
  async adjudicate() {
    return { outcome: 'release', ratio: 1, reason: 'AI: content looks the same', checks: { ...allMatch, attribution: 'mismatch' } };
  },
});
const dG = await postQuest(sa.store, { client: wa.walletId, title: '同一律坏例', filePath: moneyFile, faceValue: '1 图片币', signer: wa });
acceptQuest(sa.store, dG.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
const gated = await settleQuest(sa.store, dG.id, 'prop-reported', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(gated.state, 'failed', 'T14.5: reported speech forces refund');
assert.equal(gated.verdict.outcome, 'refund', 'verdict downgraded to refund');
assert.equal(gated.verdict.gate.original, 'release', 'original AI outcome kept for audit');
assert.match(gated.verdict.reason, /proposition gate/, 'reason explains the gate');
assert.equal(gated.failure?.evidencePreserved, true, 'gated failure preserves evidence');
assert.ok(gated.record && gated.record.outcome === 'refund', 'gated failure keeps final record');

// 内容安全标记：checks 全 match 也不放行
registerAdjudicator('prop-dignity', {
  async adjudicate() {
    return { outcome: 'release', ratio: 1, reason: 'both sides agreed', checks: allMatch, amlFlags: ['dignity'] };
  },
});
const dH = await postQuest(sa.store, { client: wa.walletId, title: '内容安全坏例', filePath: moneyFile, faceValue: '1 图片币', signer: wa });
acceptQuest(sa.store, dH.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
const gatedH = await settleQuest(sa.store, dH.id, 'prop-dignity', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(gatedH.state, 'failed', 'T14.4: dignity flag forces refund even with consent');
assert.match(gatedH.verdict.reason, /content safety: dignity/, 'reason names the safety category');

// 闸门不误杀：全部 match 的 release 正常结算
registerAdjudicator('prop-clean', {
  async adjudicate() {
    return { outcome: 'release', ratio: 1, reason: 'all checks pass', checks: allMatch };
  },
});
const dI = await postQuest(sa.store, { client: wa.walletId, title: '同一律正常例', filePath: moneyFile, faceValue: '1 图片币', signer: wa });
acceptQuest(sa.store, dI.id, wb.walletId, { signer: wb, mirrors: [sb.store] });
const clean = await settleQuest(sa.store, dI.id, 'prop-clean', { signers: { client: wa, hero: wb }, mirrors: [sb.store] });
assert.equal(clean.state, 'settled', 'gate does not block a clean release');
assert.equal(clean.verdict.outcome, 'release', 'clean release keeps outcome');
assert.equal(clean.verdict.gate, undefined, 'no gate record when nothing is downgraded');

rmSync(root, { recursive: true, force: true });

// ===== v0.2.7：界面缓存清理 + 自动密文 =====
{
  assert.ok(uiSrc.includes("const LS='logideal.v2'"), 'v0.2.7: UI cache key bumped past stale v1 records');
  assert.ok(uiSrc.includes("localStorage.removeItem('logideal.v1')"), 'v0.2.7: old cached records are discarded on load');
  const a = uiSrc.indexOf('function save(){');
  const b = uiSrc.indexOf('\nfunction load(){', a);
  const saver = uiSrc.slice(a, b);
  assert.ok(!/quests|ids|reviews|sample|seedSig/.test(saver), 'v0.2.7: quests/ids/reviews/sample are never persisted');
  assert.ok(uiSrc.includes('function enterSample()'), 'v0.2.7: sample mode rebuilds fresh demo data in the current language');
  assert.ok(uiSrc.includes('if(!S.online||S.sample||!S.meId){'), 'v0.2.7: offline/sample UI keeps retrying the local service');
  const apiSrc = readFileSync(new URL('../src/api.js', import.meta.url), 'utf8');
  assert.ok(apiSrc.includes('onCard: onCardImported'), 'v0.2.7: courier imports trigger auto file-card delivery');
  assert.ok(apiSrc.includes('async function autoSendFileForDeal'), 'v0.2.7: automatic file-card sender exists');
}
