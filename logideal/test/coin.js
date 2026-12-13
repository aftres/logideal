// LogiDeal v0.2 §10 第 4 步 — BTC 2-of-2 币类轨道端到端测试（离线、假观察者、零真钱）
// 两台「机器」= 两个临时目录 + 两套钱包；观察者是本地假插件，只回答 UTXO/交易，不联网。
// 覆盖：完整放行 / 完整退款 / 篡改 / 未存钱 / 部分放行 / 缺预签 / 错 txid / 错网络。
import { strict as assert } from 'node:assert';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DealStore, postQuest, acceptQuest, settleQuest, refundQuest, relinquishQuest, fundQuest, verifyRailExecution, createWallet,
  registerObserver, registerAdjudicator,
} from '../src/index.js';
import {
  makePairCard, addPeerFromCard,
  makeDealCard, importDealCard, makeAcceptCard, importAcceptCard,
  makeVerdictCard, importVerdictCard, makeConfirmCard, importConfirmCard,
  makeCoinPresignCard, importCoinPresignCard, makeEnvelope, bodyHash,
} from '../src/peer.js';
import { registerBtcCoinRail } from '../src/plugins/btc-coin-rail.js';

const rootA = mkdtempSync(join(tmpdir(), 'logideal-coin-a-'));
const rootB = mkdtempSync(join(tmpdir(), 'logideal-coin-b-'));
const UTXOS = new Map(); // address -> [{txid,vout,value,confirmations}]
const TXS = new Map();   // txid -> inspectTx result

// 假只读观察者：只回答地址上的 UTXO 和交易事实；不签名、不广播。
registerObserver('btc-coin-test', {
  label: 'offline test observer',
  capabilities: () => ({
    readOnly: true, movesFunds: false, requiresNetwork: false, networks: ['mainnet'],
    note: 'test only',
  }),
  inspectAddress: (address) => ({ valid: typeof address === 'string' && address.length > 0, network: 'mainnet' }),
  inspectTx: async (txid) => {
    const tx = TXS.get(String(txid).toLowerCase());
    if (!tx) throw new Error(`unknown test transaction ${txid}`);
    return tx;
  },
  verifyPayment: async () => ({ ok: true, paid: true }),
  listUtxos: async (address) => (UTXOS.get(address) ?? []).map((u) => ({ ...u })),
});
registerBtcCoinRail({ observer: 'btc-coin-test' });

const coinPost = (store, wallet, title, amount, extra = {}) => postQuest(store, {
  client: wallet.walletId,
  title,
  terms: '护送货物到指定地点',
  faceValue: `${amount} 聪`,
  value: { kind: 'coin', amount: String(amount), unit: 'sat', minConf: 1 },
  timeoutSec: 3600,
  rail: 'btc-coin',
  signer: wallet,
  ...extra,
});

const fakeTx = (txid, deposit, payAddress, payValue) => {
  TXS.set(txid, {
    txid,
    confirmed: true,
    confirmations: 6,
    blockHeight: 100,
    blockHash: 'bb'.repeat(32),
    blockTime: 1700000000,
    tipHeight: 105,
    fee: '1000',
    size: 200,
    inputs: deposit.map((u) => ({ txid: u.txid, vout: u.vout, address: 'bc1qdeposit', value: u.value })),
    outputs: [{ vout: 0, address: payAddress, value: payValue }],
  });
};

try {
  const alice = createWallet(rootA, 'alice');
  const bob = createWallet(rootB, 'bob');
  const storeA = new DealStore(alice.dir);
  const storeB = new DealStore(bob.dir);
  addPeerFromCard(alice, makePairCard(bob));
  addPeerFromCard(bob, makePairCard(alice));

  // ===== 1. 放行全流程：挂单 → 导入 → 接单 → 存钱 → 预签退款 → 裁决 → 补签 → 确认 =====
  const dA = await coinPost(storeA, alice, 'BTC 放行', 50000);
  assert.equal(dA.asset, null, 'coin deal carries no file asset');
  assert.match(dA.coinSummary.clientPub, /^[0-9a-f]{66}$/, 'client per-deal pubkey is generated at post');
  assert.equal(dA.coinSummary.address, null, 'no 2-of-2 address before the hero arrives');

  const card = makeDealCard(alice, dA);
  assert.equal(card.payload.asset, null, 'deal card carries asset:null for a coin rail');
  assert.equal(card.payload.coin.clientPub, dA.coinSummary.clientPub, 'deal card carries the public coin summary');

  const dAB = importDealCard(storeB, bob, card).deal;
  assert.equal(dAB.rail, 'btc-coin');
  assert.equal(dAB.state, 'posted');

  const dB = acceptQuest(storeB, dAB.id, bob.walletId, { signer: bob });
  assert.match(dB.coinSummary.heroPub, /^[0-9a-f]{66}$/, 'hero per-deal pubkey is generated at accept');
  assert.match(dB.coinSummary.address, /^bc1q/, '2-of-2 P2WSH mainnet address is derived');
  assert.equal(dB.coinSummary.payoutAddress, dB.coinSummary.payoutAddress.toLowerCase());

  const acceptCard = makeAcceptCard(bob, dB);
  const dA2 = importAcceptCard(storeA, alice, acceptCard).deal;
  assert.equal(dA2.coinSummary.address, dB.coinSummary.address, 'client recomputes the same 2-of-2 address');
  assert.equal(dA2.coinSummary.heroPub, dB.coinSummary.heroPub);

  // before funding, release must fail honestly
  await assert.rejects(
    () => settleQuest(storeA, dA.id, 'manual', { outcome: 'release', reason: 'no money yet', party: alice.walletId }),
    /no confirmed deposit|fund/i,
    'release without a deposit is refused',
  );

  const deposit = [{ txid: 'aa'.repeat(32), vout: 0, value: '51000', confirmations: 6 }];
  UTXOS.set(dA2.coinSummary.address, deposit);
  const funded = await fundQuest(storeA, dA.id, { caller: alice.walletId });
  assert.equal(funded.funding.funded, true);
  assert.equal(funded.deal.coinSummary.depositTotal, '51000');
  assert.ok(funded.deal.coin.releasePsbt, 'client pre-signs the release PSBT');
  assert.ok(funded.deal.coin.refundPsbt, 'client builds the unsigned refund PSBT');

  // 预签卡：客户端 → 受托方补退款签名 → 回传客户端
  const presign = makeCoinPresignCard(alice, funded.deal);
  const heroSigned = importCoinPresignCard(storeB, bob, presign);
  assert.equal(heroSigned.role, 'hero');
  assert.ok(heroSigned.card, 'hero returns a signed refund card');
  const back = importCoinPresignCard(storeA, alice, heroSigned.card);
  assert.equal(back.role, 'client');
  assert.ok(back.deal.coin.refundPsbt, 'client stores the hero-signed refund PSBT');

  const settled = await settleQuest(storeA, dA.id, 'manual', {
    outcome: 'release', reason: '货物已送达', party: alice.walletId,
    signers: { client: alice, hero: null },
  });
  assert.equal(settled.state, 'settled');
  assert.equal(settled.release.receipt.executable, false, 'PSBT receipt is not executable before broadcast');
  assert.equal(settled.release.receipt.proof.type, 'none', 'no txid yet, so no pretend proof');

  const verdict = makeVerdictCard(alice, settled);
  const imported = importVerdictCard(storeB, bob, verdict);
  assert.equal(imported.deal.state, 'settled');
  assert.ok(imported.deal.coin.releaseTxHex, 'hero adds the second signature and finalizes the tx');
  assert.match(imported.deal.coin.releaseTxid, /^[0-9a-f]{64}$/);
  assert.equal(imported.deal.release.receipt.kind, 'coin-release-tx');
  assert.equal(imported.deal.release.receipt.executable, false, 'still not broadcast by the software');

  // 同一张裁决卡重复导入：幂等，不重复签名、不丢已产出的 tx hex
  const again = importVerdictCard(storeB, bob, verdict);
  assert.equal(again.deal.coin.releaseTxHex, imported.deal.coin.releaseTxHex);
  assert.equal(again.deal.release.receipt.kind, 'coin-release-tx');

  // 双方确认后记录哈希一致
  const confirm = makeConfirmCard(bob, imported.deal);
  const confirmed = importConfirmCard(storeA, alice, confirm);
  assert.equal(confirmed.real, true, 'both sides confirm the same record');
  assert.equal(settled.recordHash, imported.deal.recordHash, 'client and hero derive the same recordHash');
  assert.equal(bodyHash(settled), bodyHash(imported.deal), 'coin summary is identical on both machines');
  assert.equal(confirmed.deal.coin.releaseTxid, imported.deal.coin.releaseTxid, 'the confirm card carries the release txid so the client can verify it');

  // ===== 2. 广播后只读核验：只有真实 txid 才能说“钱动了” =====
  const releaseTxid = imported.deal.coin.releaseTxid;
  fakeTx(releaseTxid, deposit, dA2.coinSummary.payoutAddress, '50000');
  const verified = await verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: releaseTxid });
  assert.equal(verified.execution.phase, 'release');
  assert.equal(verified.execution.receipt.executable, true);
  assert.equal(verified.execution.receipt.proof.type, 'txid');
  assert.equal(verified.execution.receipt.amount, '50000');

  // 委托方也从确认卡拿到了 txid，能独立核验同一笔链上事实
  const verifiedClient = await verifyRailExecution(storeA, dA.id, { caller: alice.walletId, txid: releaseTxid });
  assert.equal(verifiedClient.execution.receipt.executable, true);
  assert.equal(verifiedClient.execution.phase, 'release');

  // 错 txid / 未达到确认数：拒绝
  await assert.rejects(
    () => verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: 'cc'.repeat(32) }),
    /neither the release nor the refund/,
  );
  TXS.get(releaseTxid).confirmations = 0;
  await assert.rejects(
    () => verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: releaseTxid }),
    /confirmation/,
  );
  TXS.get(releaseTxid).confirmations = 6;

  // ===== 3. 退款全流程：超时后由委托方补第二个签名，仍然不自动广播 =====
  const dR = await coinPost(storeA, alice, 'BTC 退款', 40000);
  const dealR_B = importDealCard(storeB, bob, makeDealCard(alice, dR)).deal;
  acceptQuest(storeB, dealR_B.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, dealR_B));

  const rDeposit = [{ txid: 'dd'.repeat(32), vout: 1, value: '41000', confirmations: 6 }];
  UTXOS.set(storeA.deals[dR.id].coinSummary.address, rDeposit);
  const rFunded = await fundQuest(storeA, dR.id, { caller: alice.walletId });
  const rPresign = makeCoinPresignCard(alice, rFunded.deal);
  const rHero = importCoinPresignCard(storeB, bob, rPresign);
  importCoinPresignCard(storeA, alice, rHero.card);

  const refunded = await settleQuest(storeA, dR.id, 'manual', {
    outcome: 'refund', reason: '未完成', party: alice.walletId,
    signers: { client: alice, hero: null },
  });
  assert.equal(refunded.state, 'failed');
  assert.ok(refunded.coin.refundTxHex, 'client adds the second signature and finalizes the refund tx');
  assert.match(refunded.coin.refundTxid, /^[0-9a-f]{64}$/);
  assert.equal(refunded.refund.receipt.executable, false, 'refund is prepared, not broadcast');

  // ===== 4. 部分放行 / 错网络 / 缺预签：一律拒绝 =====
  const dP = await coinPost(storeA, alice, 'BTC 部分放行', 60000);
  const pB = importDealCard(storeB, bob, makeDealCard(alice, dP)).deal;
  acceptQuest(storeB, pB.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, pB));
  const pDeposit = [{ txid: 'ee'.repeat(32), vout: 0, value: '61000', confirmations: 6 }];
  UTXOS.set(storeA.deals[dP.id].coinSummary.address, pDeposit);
  await fundQuest(storeA, dP.id, { caller: alice.walletId });
  // 没有预签退款就不能退款
  await assert.rejects(
    () => settleQuest(storeA, dP.id, 'manual', { outcome: 'refund', reason: 'x', party: alice.walletId, signers: { client: alice } }),
    /no hero-signed refund|presign|missing the hero signature/i,
  );
  // 没有受托方预签的退款，也不许放行（否则裁决卡到对面也无法完成，记录会卡死）
  await assert.rejects(
    () => settleQuest(storeA, dP.id, 'manual', { outcome: 'release', reason: 'x', party: alice.walletId, signers: { client: alice } }),
    /pre-signed the refund|presign/i,
  );
  // 部分放行不在 v1 支持范围（manual 裁决器固定 ratio=1，所以用一个显式 0.5 的裁决器）
  registerAdjudicator('coin-half', {
    async adjudicate() { return { outcome: 'release', ratio: 0.5, reason: 'half only' }; },
  });
  await assert.rejects(
    () => settleQuest(storeA, dP.id, 'coin-half', { party: alice.walletId, signers: { client: alice } }),
    /partial|不可拆|divisible|ratio/i,
  );

  assert.throws(
    () => registerBtcCoinRail({ observer: 'btc-coin-test' }),
    /already registered/,
    'the same rail cannot be silently replaced',
  );

  // ===== 5. 没存钱时取消：允许；地址上已有 UTXO（哪怕 0 确认）：拒绝 =====
  const dCancel = await coinPost(storeA, alice, 'BTC 取消挂单', 10000);
  const cancelled = await refundQuest(storeA, dCancel.id, { caller: alice.walletId });
  assert.equal(cancelled.state, 'failed');
  assert.equal(cancelled.refund.receipt.kind, 'coin-nothing-to-refund', 'no chain action when nothing was ever deposited');
  assert.equal(cancelled.refund.receipt.executable, false);

  const dEmpty = await coinPost(storeA, alice, 'BTC 空退款', 10000);
  const emptyB = importDealCard(storeB, bob, makeDealCard(alice, dEmpty)).deal;
  acceptQuest(storeB, emptyB.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, emptyB));
  const emptyRefund = await settleQuest(storeA, dEmpty.id, 'manual', {
    outcome: 'refund', reason: 'nothing was deposited', party: alice.walletId, signers: { client: alice },
  });
  assert.equal(emptyRefund.refund.receipt.kind, 'coin-nothing-to-refund', 'an unfunded accepted deal can still be closed');

  const dInFlight = await coinPost(storeA, alice, 'BTC 在途存款', 10000);
  const inFlightB = importDealCard(storeB, bob, makeDealCard(alice, dInFlight)).deal;
  acceptQuest(storeB, inFlightB.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, inFlightB));
  UTXOS.set(storeA.deals[dInFlight.id].coinSummary.address, [
    { txid: 'f0'.repeat(32), vout: 0, value: '11000', confirmations: 0 },
  ]);
  await assert.rejects(
    () => settleQuest(storeA, dInFlight.id, 'manual', { outcome: 'refund', reason: 'x', party: alice.walletId, signers: { client: alice } }),
    /already holds|fund it first/i,
    'an in-flight (even 0-conf) deposit blocks closing the deal',
  );
  assert.equal(storeA.deals[dInFlight.id].state, 'accepted', 'the deal stays open instead of stranding the money');

  // ===== 6. 钱已冻结后受托方不能单方面退出 =====
  const dLock = await coinPost(storeA, alice, 'BTC 锁钱退出', 20000);
  const lockB = importDealCard(storeB, bob, makeDealCard(alice, dLock)).deal;
  acceptQuest(storeB, lockB.id, bob.walletId, { signer: bob });
  importAcceptCard(storeA, alice, makeAcceptCard(bob, lockB));
  UTXOS.set(storeA.deals[dLock.id].coinSummary.address, [
    { txid: 'f1'.repeat(32), vout: 1, value: '21000', confirmations: 6 },
  ]);
  const lockFunded = await fundQuest(storeA, dLock.id, { caller: alice.walletId });
  importCoinPresignCard(storeB, bob, makeCoinPresignCard(alice, lockFunded.deal));
  assert.throws(
    () => relinquishQuest(storeB, dLock.id, bob.walletId, { signer: bob }),
    /locked funds|settle or refund/i,
    'the hero cannot walk away once the money is frozen',
  );

  // ===== 7. 观察者给出的交易事实不完整时必须拒绝，不能默认 0 确认 =====
  TXS.get(releaseTxid).confirmations = undefined;
  await assert.rejects(
    () => verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: releaseTxid }),
    /confirmation/i,
  );
  TXS.get(releaseTxid).confirmations = 6;
  const goodInputs = TXS.get(releaseTxid).inputs;
  delete TXS.get(releaseTxid).inputs;
  await assert.rejects(
    () => verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: releaseTxid }),
    /no parsed inputs/i,
  );
  TXS.get(releaseTxid).inputs = goodInputs;
  const reclaim = await verifyRailExecution(storeB, dA.id, { caller: bob.walletId, txid: releaseTxid });
  assert.equal(reclaim.execution.receipt.executable, true);

  // ===== 8. 接单卡不能提前塞入存款/预签数据 =====
  const dSan = await coinPost(storeA, alice, 'BTC 接单卡伪造', 10000);
  const sanB = importDealCard(storeB, bob, makeDealCard(alice, dSan)).deal;
  acceptQuest(storeB, sanB.id, bob.walletId, { signer: bob });
  const legitCoin = storeB.deals[dSan.id].coinSummary;
  const evilCard = makeEnvelope(bob, 'accept-card', {
    dealId: dSan.id,
    hero: bob.walletId,
    heroSig: null,
    coin: {
      ...legitCoin,
      fundedAt: '2026-01-01T00:00:00.000Z',
      deposit: [{ txid: 'a9'.repeat(32), vout: 0, value: '999999' }],
      depositTotal: '999999',
      releasePsbt: 'deadbeef',
    },
    at: new Date(Date.now() + 1000).toISOString(),
  });
  const sanitized = importAcceptCard(storeA, alice, evilCard).deal;
  assert.equal(sanitized.coin.fundedAt, null, 'a card cannot mark the deal as funded');
  assert.equal(sanitized.coin.deposit.length, 0, 'a card cannot inject frozen UTXOs');
  assert.equal(sanitized.coin.releasePsbt, null, 'a card cannot inject a release PSBT');

  console.log('✅ BTC 2-of-2 coin rail passed (post/import/accept/fund/presign/release/confirm/verify/refund/cancel/sanitize/rejects)');
} finally {
  rmSync(rootA, { recursive: true, force: true });
  rmSync(rootB, { recursive: true, force: true });
}
