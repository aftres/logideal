// BTC 主网只读观察者（§10 第 3 步）——可选插件，不是核心。
//
// 只做三件事：地址格式与网络判断、交易确认数、某地址是否收到足额。
// 不持有私钥、不签名、不广播、不改任何账本；所有数据来自外部只读源（默认 mempool.space）。
//
// D-40：核心只认 observer 通用接口；这个文件是具体链实现，删掉它不影响判决/托管/卡片。
// 安全边界：地址格式合法 ≠ 地址属于谁。归属证明需要签名挑战，见 verifyAddressProof()。
import { createPublicKey, verify as ecdsaVerify } from 'node:crypto';
import { registerObserver } from '../observer.js';
import { decodeAddress, deriveBtcAddress, pubkeyToPoint, pointToSpki } from './btc-codec.js';

export { deriveBtcAddress };

const MAINNET_GENESIS = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
const DEFAULT_API = 'https://mempool.space/api';

export function buildAddressChallenge({ dealId, address, nonce }) {
  const d = String(dealId ?? '').trim();
  const a = String(address ?? '').trim();
  const n = String(nonce ?? '').trim();
  if (!d || !a || !n) throw new Error('buildAddressChallenge requires dealId, address and a unique nonce');
  return `logideal/address-proof@1|deal:${d}|address:${a}|nonce:${n}`;
}

function inspectAddress(address) {
  const d = decodeAddress(address);
  if (!d.valid) return { valid: false, network: null, type: null, reason: d.reason };
  if (d.network !== 'mainnet') {
    return { valid: false, network: d.network, type: d.type, reason: `not a Bitcoin mainnet address (${d.network})` };
  }
  const out = { valid: true, network: 'mainnet', type: d.type };
  if (d.witnessVersion != null) out.witnessVersion = d.witnessVersion;
  return out;
}

function normalizeSats(raw) {
  let s = raw;
  if (typeof s === 'number') {
    if (!Number.isSafeInteger(s)) throw new Error('amount must be an integer number of satoshi (no decimals)');
    s = String(s);
  }
  if (typeof s !== 'string' || !/^[0-9]+$/.test(s.trim())) {
    throw new Error('amount must be a positive integer string in satoshi (e.g. "100000")');
  }
  const n = BigInt(s.trim());
  if (n <= 0n) throw new Error('amount must be greater than 0 satoshi');
  return n.toString();
}

export function createBtcReadonly({
  apiBase = process.env.LOGIDEAL_BTC_API || DEFAULT_API,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
  now = () => new Date(),
} = {}) {
  const base = String(apiBase).replace(/\/+$/, '');
  if (typeof fetchImpl !== 'function') throw new Error('BTC readonly plugin needs a fetch implementation');

  async function getText(path) {
    let res;
    try {
      res = await fetchImpl(base + path, { signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw new Error(`cannot reach ${base}${path}: ${e.name === 'TimeoutError' ? `timeout after ${timeoutMs}ms` : e.message}`);
    }
    const body = await res.text();
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${base}${path}`);
    return body;
  }

  async function getJson(path) {
    const text = await getText(path);
    try { return JSON.parse(text); } catch { throw new Error(`invalid JSON from ${base}${path}`); }
  }

  // 主网闸门：genesis 对不上就不是主网，直接拒绝——绝不拿测试网/山寨网冒充。
  let mainnetCheck = null;
  function assertMainnet() {
    if (!mainnetCheck) {
      mainnetCheck = getText('/block-height/0')
        .then((h) => {
          const got = String(h).trim().toLowerCase();
          if (got !== MAINNET_GENESIS) {
            throw new Error(`refusing: ${base} is not Bitcoin mainnet (genesis ${got || 'unknown'})`);
          }
          return true;
        })
        .catch((e) => { mainnetCheck = null; throw e; });
    }
    return mainnetCheck;
  }

  async function inspectTx(txid) {
    const id = String(txid ?? '').trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new Error('txid must be 64 hex chars');
    await assertMainnet();
    const tipHeight = Number(String(await getText('/blocks/tip/height')).trim());
    if (!Number.isFinite(tipHeight) || tipHeight <= 0) throw new Error('tip height is not a positive number');
    let tx;
    try {
      tx = await getJson(`/tx/${id}`);
    } catch (e) {
      if (/HTTP 404/.test(e.message)) throw new Error(`transaction ${id} not found on Bitcoin mainnet (yet)`);
      throw e;
    }
    const confirmed = tx?.status?.confirmed === true && Number.isInteger(tx.status.block_height);
    const blockHeight = confirmed ? tx.status.block_height : null;
    const confirmations = confirmed ? Math.max(0, tipHeight - blockHeight + 1) : 0;
    const outputs = Array.isArray(tx?.vout) ? tx.vout.map((o) => ({
      vout: o.n,
      address: o.scriptpubkey_address ?? null,
      value: BigInt(o.value).toString(), // 聪；Esplora 返回数字，这里统一成整数字符串
    })) : [];
    // D-52：出账核验需要知道这笔交易花了哪些 UTXO（只读，仍然不签名/不广播）。
    const inputs = Array.isArray(tx?.vin) ? tx.vin.map((i) => ({
      txid: i.txid ?? null,
      vout: Number.isInteger(i.vout) ? i.vout : null,
      address: i.prevout?.scriptpubkey_address ?? null,
      value: i.prevout?.value == null ? null : BigInt(i.prevout.value).toString(),
    })) : [];
    return {
      txid: id,
      confirmed,
      confirmations,
      blockHeight,
      blockHash: confirmed ? (tx.status.block_hash ?? null) : null,
      blockTime: confirmed ? (tx.status.block_time ?? null) : null,
      tipHeight,
      fee: tx?.fee == null ? null : BigInt(tx.fee).toString(),
      size: tx?.size ?? null,
      inputs,
      outputs,
    };
  }

  async function verifyPayment(req) {
    if (!req || typeof req !== 'object') throw new Error('verifyPayment requires {address, txid, amount}');
    const address = String(req.address ?? '').trim();
    const addr = inspectAddress(address);
    if (!addr.valid) throw new Error(`invalid Bitcoin mainnet address: ${addr.reason}`);
    const amount = normalizeSats(req.amount);
    const minConf = req.minConf == null ? 1 : req.minConf;
    if (!Number.isInteger(minConf) || minConf < 0) throw new Error('minConf must be an integer >= 0');
    let vout = req.vout;
    if (vout != null) {
      if (!Number.isInteger(vout) || vout < 0) throw new Error('vout must be a non-negative integer');
    }
    const tx = await inspectTx(req.txid);
    const matched = tx.outputs.filter((o) => o.address === address && (vout == null || o.vout === vout));
    const paid = matched.reduce((sum, o) => sum + BigInt(o.value), 0n);
    const reasons = [];
    if (!matched.length) {
      reasons.push(vout == null ? 'no output pays this address' : `output ${vout} does not pay this address`);
    } else if (paid < BigInt(amount)) {
      reasons.push(`underpaid: ${paid.toString()} < ${amount} sat`);
    }
    if (tx.confirmations < minConf) {
      reasons.push(`only ${tx.confirmations} confirmation(s), need ${minConf}`);
    }
    const ok = reasons.length === 0;
    return {
      ok,
      address,
      addressType: addr.type,
      txid: tx.txid,
      vout: vout ?? null,
      amount,
      minConf,
      paid: paid.toString(),
      confirmations: tx.confirmations,
      blockHeight: tx.blockHeight,
      blockHash: tx.blockHash,
      matched,
      tipHeight: tx.tipHeight,
      reason: ok ? 'confirmed payment to this address' : reasons.join('; '),
      observedAt: now().toISOString(),
      source: base,
    };
  }

  // D-52：按地址列 UTXO（只读）。用于「只填地址，软件自动扫」——不要求用户提供 txid。
  // 返回的确认数按当前 tip 现算；未确认 UTXO 也返回（confirmations=0），由调用方决定收不收。
  async function listUtxos(address) {
    const addr = inspectAddress(address);
    if (!addr.valid) throw new Error(`invalid Bitcoin mainnet address: ${addr.reason}`);
    await assertMainnet();
    const tipHeight = Number(String(await getText('/blocks/tip/height')).trim());
    if (!Number.isFinite(tipHeight) || tipHeight <= 0) throw new Error('tip height is not a positive number');
    const rows = await getJson(`/address/${encodeURIComponent(address)}/utxo`);
    if (!Array.isArray(rows)) throw new Error(`unexpected UTXO response for ${address}`);
    return rows.map((u) => {
      const confirmed = u?.status?.confirmed === true && Number.isInteger(u.status.block_height);
      const blockHeight = confirmed ? u.status.block_height : null;
      return {
        txid: String(u.txid ?? '').toLowerCase(),
        vout: Number.isInteger(u.vout) ? u.vout : Number(u.vout),
        value: BigInt(u.value).toString(),
        confirmed,
        confirmations: confirmed ? Math.max(0, tipHeight - blockHeight + 1) : 0,
        blockHeight,
      };
    });
  }

  // 地址归属证明：证明「这个公钥控制这个地址」，不证明「这个地址是谁」。
  // 只支持单钥地址（P2PKH / P2WPKH）；P2SH/P2WSH/P2TR 需要脚本级证明，本期明确不支持。
  // 挑战串必须由 buildAddressChallenge() 生成：带域名前缀、单号、地址、一次性 nonce，
  // 防止把别处签过的消息拿来冒充地址证明（域分离）。
  function verifyAddressProof(req) {
    if (!req || typeof req !== 'object') throw new Error('verifyAddressProof requires {address, pubkey, signature, challenge}');
    const address = String(req.address ?? '').trim();
    const addr = inspectAddress(address);
    if (!addr.valid) throw new Error(`invalid Bitcoin mainnet address: ${addr.reason}`);
    if (!['p2pkh', 'p2wpkh'].includes(addr.type)) {
      throw new Error(`address ownership proof supports p2pkh/p2wpkh only (got ${addr.type}); P2SH/P2WSH/P2TR need script-level proofs`);
    }
    const challenge = String(req.challenge ?? '').trim();
    if (!challenge) throw new Error('challenge is required (use buildAddressChallenge so the proof is domain-separated)');
    if (challenge.length > 1000) throw new Error('challenge is too long (max 1000 chars)');
    const m = challenge.match(/^logideal\/address-proof@1\|deal:([^|]+)\|address:([^|]+)\|nonce:(.+)$/);
    if (!m) throw new Error('challenge must come from buildAddressChallenge (logideal/address-proof@1)');
    if (m[2] !== address) throw new Error('challenge is bound to a different address');
    const pubHex = String(req.pubkey ?? '').trim();
    if (!/^[0-9a-fA-F]{66}$|^[0-9a-fA-F]{130}$/.test(pubHex)) {
      throw new Error('pubkey must be 33-byte compressed or 65-byte uncompressed secp256k1 hex');
    }
    const pubkey = Buffer.from(pubHex, 'hex');
    const point = pubkeyToPoint(pubkey); // 曲线外/坐标越界 → 直接拒
    const derived = deriveBtcAddress(pubkey, addr.type);
    if (derived !== address) {
      return {
        ok: false,
        address,
        addressType: addr.type,
        dealId: m[1],
        nonce: m[3],
        reason: `pubkey derives a different address (${derived})`,
        note: 'proof of possession failed; it would not prove legal identity even if it passed',
      };
    }
    const sigHex = String(req.signature ?? '').trim();
    if (!/^[0-9a-fA-F]+$/.test(sigHex) || sigHex.length < 16) {
      throw new Error('signature must be hex (DER-encoded ECDSA signature)');
    }
    let good = false;
    try {
      good = ecdsaVerify('sha256', Buffer.from(challenge, 'utf8'), createPublicKey({ key: pointToSpki(point), format: 'der', type: 'spki' }), Buffer.from(sigHex, 'hex'));
    } catch (e) {
      throw new Error(`signature verification failed: ${e.message}`);
    }
    if (!good) {
      return {
        ok: false,
        address,
        addressType: addr.type,
        dealId: m[1],
        nonce: m[3],
        reason: 'signature does not match the pubkey and challenge',
        note: 'proof of possession failed',
      };
    }
    return {
      ok: true,
      address,
      addressType: addr.type,
      dealId: m[1],
      nonce: m[3],
      challenge,
      verifiedAt: now().toISOString(),
      note: 'proof of possession only; it does not prove who the owner is, and it inherits secp256k1 assumptions',
    };
  }

  return {
    label: 'BTC 主网（只读）',
    capabilities: () => ({
      readOnly: true,
      movesFunds: false,
      requiresNetwork: true,
      networks: ['btc-mainnet'],
      addressFormats: ['p2pkh', 'p2sh', 'p2wpkh', 'p2wsh', 'p2tr'],
      addressProof: ['p2pkh', 'p2wpkh'],
      listUtxos: true,
      note: '只读：地址格式、交易确认数、某地址是否收到足额、按地址列 UTXO、单钥地址归属证明。不持私钥、不签名、不广播；归属证明只证明「公钥控制该地址」，不证明「地址属于谁」。',
    }),
    inspectAddress,
    inspectTx,
    verifyPayment,
    listUtxos,
    verifyAddressProof,
    deriveAddress: (pubkey, type = 'p2wpkh') => deriveBtcAddress(pubkey, type),
    buildAddressChallenge,
  };
}

export function registerBtcReadonly(opts) {
  const impl = createBtcReadonly(opts);
  registerObserver('btc-mainnet', impl);
  return impl;
}
