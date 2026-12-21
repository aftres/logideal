// BTC 2-of-2 币类轨道（D-52）——把 D-48 只读观察者、D-49 地址证明、D-50 PSBT 引擎、
// D-51 收据闭环串成一条真正能用的轨道。核心不 import 这个文件；它由启动入口按需注册。
//
// 产品决定（2026-12-05）：
//   1. 每单临时密钥（本机生成、加密存放，不派生、不导出）；
//   2. 只填 2-of-2 地址，软件用只读观察者自动扫 UTXO；
//   3. 预签放行 + 预签退款（不引入第三方托管钥）；
//   4. 收款地址由本单临时公钥派生，脚本地址只限本单。
//
// 诚实边界（写进 capabilities 与回执）：
//   - 不广播。放行/退款只产出 tx hex，上链必须由用户用外部钱包广播；广播前回执 proof=none、executable=false。
//   - 不托管。钱在链上的 2-of-2 地址里，只能按双方签名花；软件不承诺“钱在我们手里”。
//   - 只支持全额放行/全额退款；部分放行留到后续（ratio 不是 0/1 直接拒）。
//   - 预签退款签名由受托方在存入后交给委托方；委托方因此可在超时后自行退款，受托方无法赖账。
//     委托方的放行签名只在裁决卡里交给受托方；裁决前受托方拿不到它，因此不能提前取钱。
import { createHash } from 'node:crypto';
import { registerRail } from '../rail.js';
import { observeTx, observeUtxos } from '../observer.js';
import { normalizeValue } from '../value.js';
import { addressToScript, deriveBtcAddress } from './btc-codec.js';
import {
  addSignature, bip143Preimage, buildPsbt, createMultisig, finalizePsbt, parsePsbt,
  psbtToBase64, verifyPsbt,
} from './btc-psbt.js';
import { generateCoinKey, loadCoinKey, saveCoinKey, signPreimage } from './btc-keys.js';

export const COIN_RAIL_VERSION = 1;
const DUST = 330n;
const NETWORKS = new Set(['mainnet', 'testnet', 'regtest']);
const PUB_RE = /^[0-9a-f]{66}$|^[0-9a-f]{130}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

const nowIso = () => new Date().toISOString();
const sortDeposit = (rows) => [...rows]
  .map((u) => ({ txid: String(u.txid).toLowerCase(), vout: Number(u.vout), value: String(u.value) }))
  .sort((a, b) => (a.txid === b.txid ? a.vout - b.vout : a.txid < b.txid ? -1 : 1));

function coinConfig(deal, opts = {}) {
  const v = normalizeValue(deal.value ?? null);
  if (v.kind !== 'coin') throw new Error('btc-coin rail only accepts value.kind="coin"');
  if (String(v.unit).toLowerCase() !== 'sat') throw new Error('btc-coin rail only accepts unit="sat" (no exchange-rate guessing)');
  const network = String(deal.coin?.network ?? opts.network ?? 'mainnet');
  if (!NETWORKS.has(network)) throw new Error(`unsupported Bitcoin network "${network}"`);
  if (network !== 'mainnet') throw new Error('btc-coin rail v1 only supports Bitcoin mainnet (the read-only observer is mainnet)');
  const feeSats = String(deal.coin?.feeSats ?? opts.feeSats ?? '1000');
  if (!/^[0-9]+$/.test(feeSats) || BigInt(feeSats) <= 0n) throw new Error('coin.feeSats must be a positive integer string in satoshi');
  const target = BigInt(v.amount);
  const fee = BigInt(feeSats);
  const depositRequired = (target + fee).toString();
  const refundAfter = String(deal.coin?.refundAfter
    ?? new Date(Date.parse(deal.createdAt) + Number(deal.timeoutSec) * 1000).toISOString());
  const at = Date.parse(refundAfter);
  if (!Number.isFinite(at)) throw new Error('coin.refundAfter must be an ISO timestamp');
  return { network, feeSats, target: v.amount, depositRequired, refundAfter, minConf: v.minConf ?? 1 };
}

// 记录/卡片里的公开摘要：字段固定、顺序固定，双方 buildRecord() 才能逐字节一致。
export function coinSummary(coin) {
  if (!coin) return null;
  const deposit = sortDeposit(coin.deposit ?? coin.utxos ?? []);
  const total = deposit.reduce((s, u) => s + BigInt(u.value), 0n).toString();
  return {
    v: COIN_RAIL_VERSION,
    network: String(coin.network ?? 'mainnet'),
    address: coin.address ?? null,
    scriptHex: coin.scriptHex ?? null,
    clientPub: coin.clientPub ?? null,
    heroPub: coin.heroPub ?? null,
    target: String(coin.target ?? '0'),
    feeSats: String(coin.feeSats ?? '0'),
    depositRequired: String(coin.depositRequired ?? '0'),
    minConf: Number(coin.minConf ?? 1),
    refundAfter: coin.refundAfter ?? null,
    deposit,
    depositTotal: total,
    payoutAddress: coin.payoutAddress ?? null,
    refundAddress: coin.refundAddress ?? null,
  };
}

// 预签卡只能补充「冻结了哪些 UTXO」，绝不能改身份字段（公钥/地址/金额/费率/退款时间）。
// 否则一张卡就能把退款签名骗到别的地址上。
function mergePresign(dealCoin, cardCoin) {
  if (!dealCoin?.address) throw new Error('btc-coin rail: deal has no 2-of-2 address');
  const c = cardCoin ?? {};
  for (const key of ['network', 'address', 'scriptHex', 'clientPub', 'heroPub', 'target', 'feeSats', 'depositRequired', 'refundAfter', 'minConf']) {
    if (c[key] != null && String(c[key]).toLowerCase() !== String(dealCoin[key] ?? '').toLowerCase()) {
      throw new Error(`btc-coin presign card changes ${key}`);
    }
  }
  const deposit = sortDeposit(c.deposit ?? dealCoin.deposit ?? []);
  const total = deposit.reduce((s, u) => s + BigInt(u.value), 0n).toString();
  if (BigInt(total) < BigInt(dealCoin.depositRequired)) {
    throw new Error(`btc-coin presign card deposit ${total} sat is below the required ${dealCoin.depositRequired} sat`);
  }
  return { ...dealCoin, deposit, depositTotal: total };
}

function setCoin(deal, coin) {
  deal.coin = coin;
  deal.coinSummary = coinSummary(coin);
}

function requireFunded(deal) {
  const c = deal.coin;
  if (!c || !c.address || !c.heroPub) throw new Error('btc-coin rail: deal has no 2-of-2 address yet (accept first)');
  if (!Array.isArray(c.deposit) || c.deposit.length === 0) {
    throw new Error('btc-coin rail: no confirmed deposit yet (run fund/check first)');
  }
  if (BigInt(c.depositTotal ?? '0') < BigInt(c.depositRequired)) {
    throw new Error(`btc-coin rail: deposit ${c.depositTotal} sat is below the required ${c.depositRequired} sat (amount + fee)`);
  }
  return c;
}

function assertMultisig(coin) {
  if (!coin.address || !coin.scriptHex) throw new Error('btc-coin rail: missing 2-of-2 address/script');
  const ms = createMultisig({ pubkeys: [coin.clientPub, coin.heroPub], network: coin.network });
  if (ms.address !== coin.address) throw new Error('btc-coin rail: address does not match the two deal public keys');
  if (ms.witnessScript !== coin.scriptHex) throw new Error('btc-coin rail: witness script does not match the two deal public keys');
  if (ms.pubkeys[0] !== coin.clientPub && ms.pubkeys[0] !== coin.heroPub) throw new Error('btc-coin rail: unexpected script key order');
  return ms;
}

// 退款前先看地址上有没有钱。即使还没「确认存入」，只要链上已经看得见 UTXO，
// 就不能把单子判失败——否则钱会留在一个没有活人认领的 2-of-2 地址里。
async function assertNothingAtAddress(observer, coin) {
  if (!coin?.address) return;
  const rows = await observeUtxos(observer, coin.address);
  const nonEmpty = rows.filter((u) => BigInt(u.value) >= DUST);
  if (nonEmpty.length) {
    throw new Error(
      `the 2-of-2 address ${coin.address} already holds ${nonEmpty.length} UTXO(s): `
      + 'fund it first (or wait for confirmation), then refund with the pre-signed refund PSBT',
    );
  }
}

function signAll(psbt, privateKey, pub) {
  let out = psbt;
  for (let i = 0; i < out.inputs.length; i += 1) {
    const preimage = bip143Preimage(out, i);
    const der = signPreimage(privateKey, preimage);
    out = addSignature(out, i, pub, der);
  }
  return out;
}

function checkOutputs(psbt, coin, { phase }) {
  const reasons = [];
  const net = { network: coin.network };
  const payoutScript = addressToScript(coin.payoutAddress, net);
  const refundScript = addressToScript(coin.refundAddress, net);
  const target = BigInt(coin.target);
  const totalIn = psbt.inputs.reduce((s, i) => s + (i.witnessUtxo ? BigInt(i.witnessUtxo.value) : 0n), 0n);
  const totalOut = psbt.outputs.reduce((s, o) => s + BigInt(o.value), 0n);
  const fee = totalIn - totalOut;
  if (fee < 0n) reasons.push('outputs exceed inputs');
  if (phase === 'release') {
    const pay = psbt.outputs.filter((o) => o.script.equals(payoutScript));
    if (pay.length !== 1) reasons.push('release must pay the hero payout address exactly once');
    else if (BigInt(pay[0].value) !== target) reasons.push(`release pays ${pay[0].value} sat, expected ${coin.target} sat`);
    for (const o of psbt.outputs) {
      if (!o.script.equals(payoutScript) && !o.script.equals(refundScript)) {
        reasons.push('release has an output to an address that is not this deal\'s payout/refund address');
      }
    }
    if (fee < BigInt(coin.feeSats)) reasons.push(`release fee ${fee} sat is below the declared ${coin.feeSats} sat`);
  } else {
    if (psbt.outputs.length !== 1) reasons.push('refund must have exactly one output');
    else if (!psbt.outputs[0].script.equals(refundScript)) reasons.push('refund does not pay the client refund address');
    else if (BigInt(psbt.outputs[0].value) < target) reasons.push(`refund pays ${psbt.outputs[0].value} sat, below the agreed ${coin.target} sat`);
    if (fee !== BigInt(coin.feeSats)) {
      const dustAbsorbed = fee > BigInt(coin.feeSats) && fee <= BigInt(coin.feeSats) + DUST;
      if (!dustAbsorbed) reasons.push(`refund fee ${fee} sat does not match the declared ${coin.feeSats} sat`);
    }
  }
  return reasons;
}

function checkPsbtShape(psbt, coin, { phase }) {
  const reasons = [];
  const report = verifyPsbt(psbt, { requireSignatures: false });
  if (!report.ok) reasons.push(...report.reasons);
  const dep = sortDeposit(coin.deposit);
  if (psbt.inputs.length !== dep.length) {
    reasons.push(`PSBT has ${psbt.inputs.length} input(s), the frozen deposit has ${dep.length}`);
  }
  for (let i = 0; i < dep.length; i += 1) {
    const inp = psbt.inputs[i];
    if (!inp) continue;
    if (String(inp.txid ?? '').toLowerCase() !== dep[i].txid || Number(inp.vout) !== dep[i].vout) {
      reasons.push(`input ${i}: outpoint does not match the frozen deposit`);
    }
    if (!inp.witnessScript || inp.witnessScript.toString('hex') !== coin.scriptHex) {
      reasons.push(`input ${i}: witness script is not this deal's 2-of-2 script`);
    }
    if (!inp.witnessUtxo || BigInt(inp.witnessUtxo.value) !== BigInt(dep[i].value)) {
      reasons.push(`input ${i}: value does not match the frozen deposit`);
    }
  }
  const totalIn = psbt.inputs.reduce((s, i) => s + (i.witnessUtxo ? BigInt(i.witnessUtxo.value) : 0n), 0n);
  if (totalIn !== BigInt(coin.depositTotal)) reasons.push(`PSBT inputs total ${totalIn}, frozen deposit total ${coin.depositTotal}`);
  reasons.push(...checkOutputs(psbt, coin, { phase }));
  return reasons;
}

function buildFunding(deal, coin, utxos) {
  const deposit = sortDeposit(utxos);
  const total = deposit.reduce((s, u) => s + BigInt(u.value), 0n);
  const required = BigInt(coin.depositRequired);
  if (total < required) {
    throw new Error(`deposit ${total} sat is below the required ${required} sat (agreed ${coin.target} + fee ${coin.feeSats})`);
  }
  const inputs = deposit.map((u) => ({ txid: u.txid, vout: u.vout, value: u.value }));
  // 放行：收款方拿到的正好是约定的 target；手续费由委托方多存的那一份承担。
  const release = buildPsbt({
    pubkeys: [coin.clientPub, coin.heroPub],
    network: coin.network,
    inputs,
    outputs: [{ address: coin.payoutAddress, amount: coin.target }],
    feeSats: coin.feeSats,
    changeAddress: coin.refundAddress,
  });
  // 退款：超时后委托方把整笔（扣手续费）拿回；多存的部分也一并退回。
  const refundAmount = (total - BigInt(coin.feeSats)).toString();
  if (BigInt(refundAmount) < DUST) throw new Error('refund output would be dust; increase the deposit');
  const refund = buildPsbt({
    pubkeys: [coin.clientPub, coin.heroPub],
    network: coin.network,
    inputs,
    outputs: [{ address: coin.refundAddress, amount: refundAmount }],
    feeSats: coin.feeSats,
    locktime: Math.floor(Date.parse(coin.refundAfter) / 1000),
    sequence: 0xfffffffe,
  });
  return { deposit, total: total.toString(), release, refund };
}

export function registerBtcCoinRail({
  name = 'btc-coin',
  observer = 'btc-mainnet',
  network = 'mainnet',
  feeSats = '1000',
  label = 'BTC 2-of-2 多签（每单临时密钥）',
} = {}) {
  const opts = { observer, network, feeSats };

  const rail = {
    label,
    capabilities: () => ({
      escrow: true,
      atomic: false,
      custodian: 'script', // 2-of-2 脚本，不是平台
      requiresOnline: true,
      requiresAsset: false, // 不需要上传文件；钱在链上
      partial: false,       // v1 只做全额放行/全额退款
      networks: [network],
      note: '钱在链上的 2-of-2 地址，双方各持一把每单临时密钥；不托管、不广播、不碰汇率。放行/退款产出 tx hex，上链需外部钱包广播。',
    }),

    // 挂单：生成委托方的每单临时密钥；受托方还没接单，地址还组不出来。
    lock: ({ deal, store }) => {
      const cfg = coinConfig(deal, opts);
      if (deal.coin?.clientPub) throw new Error('btc-coin rail: this deal already has a coin key');
      const key = generateCoinKey();
      saveCoinKey(store.root, deal.id, key);
      const coin = {
        v: COIN_RAIL_VERSION,
        network: cfg.network,
        clientPub: key.pub,
        heroPub: null,
        address: null,
        scriptHex: null,
        target: cfg.target,
        feeSats: cfg.feeSats,
        depositRequired: cfg.depositRequired,
        minConf: cfg.minConf,
        refundAfter: cfg.refundAfter,
        deposit: [],
        depositTotal: '0',
        payoutAddress: null,
        refundAddress: null,
        releasePsbt: null,
        refundPsbt: null,
        fundedAt: null,
      };
      setCoin(deal, coin);
      return {
        ref: `coin:${deal.id}:prepared`,
        receipt: {
          kind: 'coin-awaiting-hero',
          clientPub: key.pub,
          target: cfg.target,
          feeSats: cfg.feeSats,
          depositRequired: cfg.depositRequired,
          executable: false,
          note: '委托方临时公钥已生成；等受托方接单后才能组成 2-of-2 地址。此时还没有任何钱进来。',
        },
      };
    },

    // 接单：受托方生成自己的每单临时密钥，双方公钥组成 2-of-2 地址。
    afterAccept: ({ deal, store }) => {
      const cfg = coinConfig(deal, opts);
      const clientPub = deal.coin?.clientPub;
      if (!clientPub) throw new Error('btc-coin rail: client coin key is missing from the deal');
      if (deal.coin?.fundedAt) {
        throw new Error('btc-coin rail: this deal already has a frozen deposit; settle or refund it before accepting again');
      }
      const key = generateCoinKey();
      saveCoinKey(store.root, deal.id, key);
      const ms = createMultisig({ pubkeys: [clientPub, key.pub], network: cfg.network });
      const coin = {
        ...deal.coin,
        ...cfg,
        network: cfg.network,
        heroPub: key.pub,
        address: ms.address,
        scriptHex: ms.witnessScript,
        payoutAddress: key.address,
        refundAddress: deriveBtcAddress(clientPub, 'p2wpkh'),
      };
      setCoin(deal, coin);
      return { coin: deal.coinSummary };
    },

    // 导入受托方的接单卡：只做本地可复算的检查，不信任卡片里的地址。
    onAcceptCard: ({ deal, coin }) => {
      if (!coin || typeof coin !== 'object') throw new Error('btc-coin accept card carries no coin data');
      const clientPub = deal.coin?.clientPub;
      if (!clientPub || String(coin.clientPub ?? '').toLowerCase() !== clientPub.toLowerCase()) {
        throw new Error('btc-coin accept card changes the client public key');
      }
      if (!PUB_RE.test(String(coin.heroPub ?? ''))) throw new Error('btc-coin accept card has an invalid hero public key');
      const cfg = coinConfig(deal, opts);
      if (String(coin.network ?? 'mainnet') !== cfg.network) throw new Error('btc-coin accept card changes the network');
      const ms = createMultisig({ pubkeys: [clientPub, coin.heroPub], network: cfg.network });
      if (coin.address !== ms.address) throw new Error('btc-coin accept card address does not derive from the two public keys');
      if (coin.scriptHex !== ms.witnessScript) throw new Error('btc-coin accept card script does not derive from the two public keys');
      const payout = deriveBtcAddress(coin.heroPub, 'p2wpkh');
      if (coin.payoutAddress !== payout) throw new Error('btc-coin accept card payout address does not derive from the hero key');
      const refund = deriveBtcAddress(clientPub, 'p2wpkh');
      if (coin.refundAddress !== refund) throw new Error('btc-coin accept card refund address does not derive from the client key');
      if (String(coin.target) !== cfg.target) throw new Error('btc-coin accept card changes the agreed amount');
      if (String(coin.feeSats) !== cfg.feeSats) throw new Error('btc-coin accept card changes the fee');
      if (coin.refundAfter !== cfg.refundAfter) throw new Error('btc-coin accept card changes the refund time');
      // 只接受公开摘要字段；存款与预签 PSBT 必须由后面的 fund/presign 流程产生，
      // 不能被一张卡提前塞进来（否则受托方可以靠一张接单卡把委托方的单子伪造成“已冻结”）。
      const pub = coinSummary(coin);
      setCoin(deal, {
        ...deal.coin,
        ...pub,
        deposit: [],
        depositTotal: '0',
        releasePsbt: null,
        refundPsbt: null,
        fundedAt: null,
      });
      return { coin: deal.coinSummary };
    },

    // 导入挂单卡片：委托方的公钥必须与卡片/轨道一致；不要求 hero 字段。
    onDealCard: ({ deal, coin }) => {
      if (!coin) throw new Error('btc-coin deal card carries no coin data');
      if (!PUB_RE.test(String(coin.clientPub ?? ''))) throw new Error('btc-coin deal card has an invalid client public key');
      const cfg = coinConfig(deal, opts);
      if (String(coin.network ?? 'mainnet') !== cfg.network) throw new Error('btc-coin deal card changes the network');
      if (String(coin.target ?? '') !== cfg.target) {
        throw new Error('btc-coin deal card amount does not match value.amount');
      }
      const pub = coinSummary(coin);
      setCoin(deal, {
        ...pub,
        address: null,
        scriptHex: null,
        heroPub: null,
        payoutAddress: null,
        refundAddress: null,
        deposit: [],
        depositTotal: '0',
        releasePsbt: null,
        refundPsbt: null,
        fundedAt: null,
      });
      return { coin: deal.coinSummary };
    },

    // 扫描地址上的 UTXO，确认存入；冻结 UTXO 并预签放行/退款。
    // 只由委托方调用：私钥在本机，放行预签也只留在本机，直到裁决卡才交给受托方。
    fund: async ({ deal, store }) => {
      const cfg = coinConfig(deal, opts);
      const coin = deal.coin;
      if (!coin?.address) throw new Error('btc-coin rail: accept the deal before funding');
      if (coin.fundedAt) throw new Error('btc-coin rail: this deal is already funded; refusing to silently replace the frozen UTXOs');
      const client = loadCoinKey(store.root, deal.id, coin.clientPub);
      assertMultisig(coin);
      const rows = await observeUtxos(opts.observer, coin.address);
      // 粉尘 UTXO 不参与冻结：它们只会让 PSBT 变大、手续费变高，还可能是别人故意撒的。
      const good = rows.filter((u) => u.confirmations >= cfg.minConf && BigInt(u.value) >= DUST);
      if (!good.length) {
        throw new Error(`no confirmed UTXO at ${coin.address} yet (need ${cfg.depositRequired} sat, minConf ${cfg.minConf})`);
      }
      const built = buildFunding(deal, { ...coin, ...cfg }, good);
      const signedRelease = signAll(built.release, client.privateKey, coin.clientPub);
      const releaseReasons = checkPsbtShape(signedRelease, { ...coin, ...cfg, deposit: built.deposit, depositTotal: built.total }, { phase: 'release' });
      if (releaseReasons.length) throw new Error(`release PSBT self-check failed: ${releaseReasons.join('; ')}`);
      const refundReasons = checkPsbtShape(built.refund, { ...coin, ...cfg, deposit: built.deposit, depositTotal: built.total }, { phase: 'refund' });
      if (refundReasons.length) throw new Error(`refund PSBT self-check failed: ${refundReasons.join('; ')}`);
      const next = {
        ...coin,
        ...cfg,
        deposit: built.deposit,
        depositTotal: built.total,
        releasePsbt: psbtToBase64(signedRelease),
        refundPsbt: psbtToBase64(built.refund),
        fundedAt: nowIso(),
      };
      setCoin(deal, next);
      const digest = createHash('sha256').update(JSON.stringify(built.deposit)).digest('hex');
      return {
        ref: `coin:${deal.id}:funded`,
        address: coin.address,
        amount: cfg.target,
        unit: 'sat',
        minConf: cfg.minConf,
        funded: true,
        utxos: built.deposit,
        depositTotal: built.total,
        depositRequired: cfg.depositRequired,
        coin: deal.coinSummary,
        presign: {
          refundPsbt: next.refundPsbt,
          note: '把这张卡交给受托方，让他对退款交易签名；他签完回传，你才能在超时后自行退款。',
        },
        receipt: {
          kind: 'coin-funded',
          address: coin.address,
          sha256: digest,
          deposit: built.deposit,
          depositTotal: built.total,
          depositRequired: cfg.depositRequired,
          executable: false,
          note: '只读观察者确认地址上已有足额 UTXO，并已冻结这组 UTXO；钱还没有移动。',
        },
      };
    },

    // 验证受托方回传的退款签名，并存下带双方签名的退款 PSBT（受托方签名 + 稍后委托方签名）。
    importPresign: ({ deal, store, coin, refundPsbt }) => {
      const cfg = coinConfig(deal, opts);
      const current = deal.coin;
      if (!current?.address) throw new Error('btc-coin rail: deal has no 2-of-2 address');
      if (!refundPsbt) throw new Error('btc-coin rail: presign card carries no refund PSBT');
      const merged = mergePresign(current, coin);
      const full = { ...merged, ...cfg };
      assertMultisig(full);
      const psbt = parsePsbt(refundPsbt);
      const reasons = checkPsbtShape(psbt, full, { phase: 'refund' });
      if (reasons.length) throw new Error(`refund PSBT is not valid: ${reasons.join('; ')}`);
      const heroSigned = psbt.inputs.every((i) => (i.partialSigs ?? []).some((s) => s.pubkey.toString('hex') === merged.heroPub));
      if (!heroSigned) throw new Error('refund PSBT does not carry the hero signature on every input');
      setCoin(deal, { ...full, refundPsbt: psbtToBase64(psbt) });
      return { coin: deal.coinSummary };
    },

    // 受托方对委托方送来的退款 PSBT 签名；他必须先自己复算，绝不盲签。
    signRefund: ({ deal, store, coin, refundPsbt }) => {
      const cfg = coinConfig(deal, opts);
      const merged = mergePresign(deal.coin, coin);
      const full = { ...merged, ...cfg };
      assertMultisig(full);
      if (!refundPsbt) throw new Error('btc-coin rail: no refund PSBT to sign');
      const psbt = parsePsbt(refundPsbt);
      const reasons = checkPsbtShape(psbt, full, { phase: 'refund' });
      if (reasons.length) throw new Error(`refund PSBT is not valid: ${reasons.join('; ')}`);
      const hero = loadCoinKey(store.root, deal.id, merged.heroPub);
      const signed = signAll(psbt, hero.privateKey, merged.heroPub);
      const check = checkPsbtShape(signed, full, { phase: 'refund' });
      if (check.length) throw new Error(`refund PSBT self-check failed: ${check.join('; ')}`);
      setCoin(deal, { ...full, refundPsbt: psbtToBase64(signed) });
      return { card: { coin: deal.coinSummary, refundPsbt: deal.coin.refundPsbt } };
    },

    // 裁决放行：把「委托方已签名的放行 PSBT」随裁决卡交给受托方；还没有 txid，不得说钱动了。
    release: async ({ deal, amount }) => {
      const cfg = coinConfig(deal, opts);
      const coin = requireFunded(deal);
      if (!coin.releasePsbt) throw new Error('btc-coin rail: release PSBT is missing (fund the deal first)');
      if (String(amount) !== String(cfg.target)) {
        throw new Error(`btc-coin rail only supports full release in this version (asked ${amount}, deal ${cfg.target}); partial release is not wired yet`);
      }
      if (!coin.refundPsbt) throw new Error('btc-coin rail: the hero has not pre-signed the refund yet; settle only after the presign card round-trip');
      const refundPsbt = parsePsbt(coin.refundPsbt);
      const heroSignedRefund = refundPsbt.inputs.every((i) => (i.partialSigs ?? []).some((s) => s.pubkey.toString('hex') === coin.heroPub));
      if (!heroSignedRefund) throw new Error('btc-coin rail: the hero has not pre-signed the refund yet; settle only after the presign card round-trip');
      assertMultisig(coin);
      const psbt = parsePsbt(coin.releasePsbt);
      const reasons = checkPsbtShape(psbt, { ...coin, ...cfg }, { phase: 'release' });
      if (reasons.length) throw new Error(`release PSBT is not valid: ${reasons.join('; ')}`);
      const clientSigned = psbt.inputs.every((i) => (i.partialSigs ?? []).some((s) => s.pubkey.toString('hex') === coin.clientPub));
      if (!clientSigned) throw new Error('release PSBT is missing the client signature');
      return {
        ref: `coin:${deal.id}:release`,
        receipt: {
          kind: 'coin-release-psbt',
          method: 'psbt',
          address: coin.address,
          payoutAddress: coin.payoutAddress,
          psbt: coin.releasePsbt,
          claimableBy: deal.hero,
          amount: cfg.target,
          feeSats: cfg.feeSats,
          executable: false,
          note: '委托方已签名的放行 PSBT；受托方补上第二个签名后自己广播。广播前没有 txid，回执不声称钱已移动。',
        },
        public: {
          instruction: `受托方：导入裁决卡后补签，得到 tx hex，用外部钱包广播。`,
        },
      };
    },

    // 受托方导入裁决卡：补自己的签名，产出可广播的 tx hex（仍然不广播）。
    onVerdict: ({ deal, store, release }) => {
      if (!release?.receipt?.psbt) throw new Error('btc-coin verdict card carries no release PSBT');
      const cfg = coinConfig(deal, opts);
      const coin = requireFunded(deal);
      assertMultisig(coin);
      const psbt = parsePsbt(release.receipt.psbt);
      const reasons = checkPsbtShape(psbt, { ...coin, ...cfg }, { phase: 'release' });
      if (reasons.length) throw new Error(`client release PSBT is not valid: ${reasons.join('; ')}`);
      const clientSigned = psbt.inputs.every((i) => (i.partialSigs ?? []).some((s) => s.pubkey.toString('hex') === coin.clientPub));
      if (!clientSigned) throw new Error('client release PSBT is missing the client signature');
      const hero = loadCoinKey(store.root, deal.id, coin.heroPub);
      const signed = signAll(psbt, hero.privateKey, coin.heroPub);
      const check = checkPsbtShape(signed, { ...coin, ...cfg }, { phase: 'release' });
      if (check.length) throw new Error(`release PSBT self-check failed: ${check.join('; ')}`);
      const fin = finalizePsbt(signed);
      setCoin(deal, { ...coin, releaseTxHex: fin.txHex, releaseTxid: fin.txid, releaseFinalizedAt: nowIso() });
      return {
        release: {
          ...release,
          receipt: {
            ...release.receipt,
            kind: 'coin-release-tx',
            psbt: null,
            txHex: fin.txHex,
            expectedTxid: fin.txid,
            size: fin.size,
            vsize: fin.vsize,
            executable: false,
            note: '双方签名已齐，tx hex 已产出；还没有广播。用外部钱包广播后，再用交易号做只读核验。',
          },
        },
      };
    },

    // 裁决退款：受托方已先签好退款 PSBT，委托方补自己的签名并产出退款 tx hex（仍然不广播）。
    // 还没存钱时退款是「没有链上动作」：只要地址上确实一个聪都没有，就允许把单子判失败；
    // 一旦看到任何 UTXO（哪怕 0 确认），就拒绝，避免把在途的钱锁进一个没人认领的地址。
    refund: async ({ deal, store, amount }) => {
      const cfg = coinConfig(deal, opts);
      if (String(amount) !== String(cfg.target)) {
        throw new Error(`btc-coin rail only supports full refund in this version (asked ${amount}, deal ${cfg.target})`);
      }
      const coin = deal.coin ?? null;
      if (!coin?.fundedAt) {
        await assertNothingAtAddress(opts.observer, coin);
        return {
          ref: `coin:${deal.id}:nothing-to-refund`,
          receipt: {
            kind: 'coin-nothing-to-refund',
            address: coin?.address ?? null,
            amount: cfg.target,
            executable: false,
            note: '地址上还没有可确认的存款，也没有预签的退款交易；本单失败时不发生链上动作。',
          },
        };
      }
      const funded = requireFunded(deal);
      assertMultisig(funded);
      if (!funded.refundPsbt) throw new Error('btc-coin rail: no hero-signed refund PSBT yet (did the presign card round-trip?)');
      const client = loadCoinKey(store.root, deal.id, funded.clientPub);
      const psbt = parsePsbt(funded.refundPsbt);
      const reasons = checkPsbtShape(psbt, { ...funded, ...cfg }, { phase: 'refund' });
      if (reasons.length) throw new Error(`refund PSBT is not valid: ${reasons.join('; ')}`);
      const heroSigned = psbt.inputs.every((i) => (i.partialSigs ?? []).some((s) => s.pubkey.toString('hex') === funded.heroPub));
      if (!heroSigned) throw new Error('refund PSBT is missing the hero signature; refusing to finalize');
      const signed = signAll(psbt, client.privateKey, funded.clientPub);
      const check = checkPsbtShape(signed, { ...funded, ...cfg }, { phase: 'refund' });
      if (check.length) throw new Error(`refund PSBT self-check failed: ${check.join('; ')}`);
      const fin = finalizePsbt(signed);
      setCoin(deal, { ...funded, refundTxHex: fin.txHex, refundTxid: fin.txid, refundFinalizedAt: nowIso() });
      return {
        ref: `coin:${deal.id}:refund`,
        receipt: {
          kind: 'coin-refund-tx',
          refundedTo: deal.client,
          address: funded.address,
          refundAddress: funded.refundAddress,
          txHex: fin.txHex,
          expectedTxid: fin.txid,
          amount: cfg.target,
          feeSats: cfg.feeSats,
          executable: false,
          note: '双方签名已齐，退款 tx hex 已产出；还没有广播。广播前回执不声称钱已退回。',
        },
      };
    },

    // 只读核验：用户用外部钱包广播后，拿真实 txid 回来核对。这一张才是 executable=true。
    // 通常只认本机准备好的 txid；如果本机没有那一边的 txid（例如委托方没参与补签放行），
    // 可以显式给 phase，让观察者按“花掉本单冻结 UTXO、付给本单收款/退款地址”核对。
    verifyExecution: async ({ deal, txid, store, phase: requestedPhase = null }) => {
      const cfg = coinConfig(deal, opts);
      const coin = requireFunded(deal);
      const id = String(txid ?? '').trim().toLowerCase();
      if (!HEX64_RE.test(id)) throw new Error('txid must be 64 hex chars');
      const expectedRelease = coin.releaseTxid ?? null;
      const expectedRefund = coin.refundTxid ?? null;
      let phase = id === expectedRelease ? 'release' : id === expectedRefund ? 'refund' : null;
      if (!phase) {
        const wanted = String(requestedPhase ?? '').trim();
        if (wanted !== 'release' && wanted !== 'refund') {
          throw new Error('this txid is neither the release nor the refund transaction this deal prepared (pass phase:"release" or "refund" to verify an externally finalized tx)');
        }
        phase = wanted;
      }
      const tx = await observeTx(opts.observer, id);
      const confirmations = Number(tx?.confirmations);
      if (!Number.isInteger(confirmations) || confirmations < cfg.minConf) {
        throw new Error(`transaction ${id} has ${tx?.confirmations ?? 'unknown'} confirmation(s), need ${cfg.minConf}`);
      }
      const txInputs = Array.isArray(tx?.inputs) ? tx.inputs : null;
      const txOutputs = Array.isArray(tx?.outputs) ? tx.outputs : null;
      if (!txInputs || !txOutputs) throw new Error(`transaction ${id} has no parsed inputs/outputs (the observer cannot prove what it spends)`);
      const dep = sortDeposit(coin.deposit);
      const spent = new Set(txInputs.map((i) => `${i.txid}:${i.vout}`));
      for (const u of dep) {
        if (!spent.has(`${u.txid}:${u.vout}`)) throw new Error(`transaction ${id} does not spend deposit ${u.txid}:${u.vout}`);
      }
      if (txInputs.length !== dep.length) throw new Error(`transaction ${id} spends ${txInputs.length} input(s), expected exactly the ${dep.length} frozen deposit UTXO(s)`);
      if (phase === 'release') {
        const got = txOutputs.filter((o) => o.address === coin.payoutAddress)
          .reduce((s, o) => s + BigInt(o.value), 0n);
        if (got !== BigInt(cfg.target)) throw new Error(`release pays ${got} sat to the payout address, expected ${cfg.target}`);
      } else {
        const got = txOutputs.filter((o) => o.address === coin.refundAddress)
          .reduce((s, o) => s + BigInt(o.value), 0n);
        if (got < BigInt(cfg.target)) throw new Error(`refund pays ${got} sat to the refund address, below the agreed ${cfg.target}`);
      }
      const receipt = {
        kind: `coin-${phase}-confirmed`,
        txid: id,
        confirmations,
        blockHeight: tx.blockHeight ?? null,
        blockHash: tx.blockHash ?? null,
        address: coin.address,
        amount: cfg.target,
        feeSats: cfg.feeSats,
        executable: true,
        recordHash: deal.recordHash ?? null,
        note: '只读观察者已看到这笔交易并达到最小确认数；这是链上事实，不是广播请求。',
      };
      store.persist();
      return { phase, receipt, tx };
    },
  };

  registerRail(name, rail);
  return { name, rail };
}
