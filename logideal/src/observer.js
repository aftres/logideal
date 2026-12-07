// 只读观察者插件（D-40 / §10 第 3 步）——只回答「链上看得见什么」，绝不签名、绝不搬钱。
//
// 这一层是**通用接口**：核心不知道任何具体链、地址格式或 API。具体实现（例如 BTC 主网）
// 放在 src/plugins/ 下，按需 import 后 registerObserver()；不加载就等于没有这个能力。
//
// 契约：
//   { label, capabilities(), inspectAddress(address), inspectTx(txid), verifyPayment(req) }
//   - capabilities(): { readOnly:true, movesFunds:false, requiresNetwork, networks:[...], note }
//   - inspectAddress: 只做格式与网络判断；**不证明地址归属**，归属要靠签名挑战（后续阶段）
//   - inspectTx: 返回 confirmations / blockHeight / outputs，全部来自外部只读源
//   - verifyPayment: { address, txid, vout?, amount, minConf? } → { ok, paid, confirmations, ... }
//     金额一律用最小单位的整数字符串（聪/wei/分），绝不出现浮点。
//
// 铁律：观察者没有私钥、没有签名能力、没有广播能力。它给的是「证据」，不是「承诺」。

const OBSERVERS = new Map();

export function registerObserver(name, impl) {
  if (typeof name !== 'string' || !name.trim()) throw new Error('observer name must be a non-empty string');
  for (const fn of ['capabilities', 'inspectAddress', 'inspectTx', 'verifyPayment']) {
    if (typeof impl?.[fn] !== 'function') throw new Error(`observer ${name} must implement ${fn}()`);
  }
  if (OBSERVERS.has(name)) throw new Error(`observer already registered: ${name} (refusing to replace silently)`);
  const caps = impl.capabilities();
  if (!caps || caps.readOnly !== true || caps.movesFunds !== false) {
    throw new Error(`observer ${name} must be read-only (capabilities().readOnly === true, movesFunds === false)`);
  }
  OBSERVERS.set(name, { name, label: impl.label || name, ...impl });
}

export function getObserver(name = 'btc-mainnet') {
  const o = OBSERVERS.get(name);
  if (!o) throw new Error(`observer not found: ${name} (registered: ${[...OBSERVERS.keys()].join(', ') || 'none'})`);
  return o;
}

export function listObservers() {
  return [...OBSERVERS.values()].map((o) => ({ name: o.name, label: o.label, capabilities: o.capabilities() }));
}

async function call(name, method, arg) {
  const o = getObserver(name);
  try {
    return await o[method](arg);
  } catch (e) {
    const err = new Error(`observer ${o.name}.${method} failed: ${e.message}`);
    err.observer = o.name;
    err.observerMethod = method;
    err.cause = e;
    throw err;
  }
}

export const observeAddress = (name, address) => call(name, 'inspectAddress', address);
export const observeTx = (name, txid) => call(name, 'inspectTx', txid);
export const verifyPayment = (name, req) => call(name, 'verifyPayment', req);

// D-52：按地址列 UTXO 是只读能力；不是每个观察者都必须有（老插件没有就明确拒绝）。
export function observeUtxos(name, address) {
  const o = getObserver(name);
  if (typeof o.listUtxos !== 'function') {
    throw new Error(`observer ${name} does not support listing UTXOs by address`);
  }
  return call(name, 'listUtxos', address);
}

export function verifyAddressProof(name, req) {
  const o = getObserver(name);
  if (typeof o.verifyAddressProof !== 'function') {
    throw new Error(`observer ${name} does not support address ownership proofs`);
  }
  return call(name, 'verifyAddressProof', req);
}

export function buildAddressChallenge(name, req) {
  const o = getObserver(name);
  if (typeof o.buildAddressChallenge !== 'function') {
    throw new Error(`observer ${name} does not support address ownership challenges`);
  }
  return o.buildAddressChallenge(req);
}
