// BTC 主网只读观察者测试——不联网，全部用假 fetch。
// 覆盖：地址格式/网络、主网闸门、确认数、金额、vout、未确认、网络错误、只读契约。
import { strict as assert } from 'node:assert';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createBtcReadonly, registerBtcReadonly, buildAddressChallenge, deriveBtcAddress } from '../src/plugins/btc-readonly.js';
import { listObservers, getObserver, verifyPayment, observeAddress, observeUtxos, registerObserver, verifyAddressProof } from '../src/observer.js';

const GENESIS = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
const ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const OTHER = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT';
const TXID = 'ab'.repeat(32);

function fakeApi({ genesis = GENESIS, tip = 870000, tx = null, utxos = null } = {}) {
  const utxoRows = utxos ?? [
    { txid: TXID, vout: 0, value: 150000, status: { confirmed: true, block_height: 869990 } },
    { txid: 'cd'.repeat(32), vout: 1, value: 5000, status: { confirmed: false } },
  ];
  const body = tx ?? {
    txid: TXID,
    status: { confirmed: true, block_height: 869990, block_hash: 'ff'.repeat(32), block_time: 1700000000 },
    fee: 1200,
    size: 222,
    vout: [
      { n: 0, value: 150000, scriptpubkey_address: ADDR },
      { n: 1, value: 5000, scriptpubkey_address: OTHER },
    ],
  };
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    const text = (v, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => String(v) });
    if (url.endsWith('/block-height/0')) return text(genesis);
    if (url.endsWith('/blocks/tip/height')) return text(tip);
    if (url.includes('/address/') && url.endsWith('/utxo')) return text(JSON.stringify(utxoRows));
    if (url.endsWith(`/tx/${TXID}`)) return text(JSON.stringify(body));
    return text('not found', 404);
  };
  return { fetchImpl, calls, body };
}

async function check(label, fn) {
  try { await fn(); console.log(`ok - ${label}`); } catch (e) { console.error(`FAIL - ${label}`); throw e; }
}

// ===== 1. 注册表与只读契约 =====
await check('observer registry is read-only and refuses silent replacement', () => {
  const impl = createBtcReadonly(fakeApi());
  assert.equal(impl.capabilities().readOnly, true);
  assert.equal(impl.capabilities().movesFunds, false);
  assert.equal(impl.capabilities().listUtxos, true);
  assert.ok(!('sign' in impl), 'observer has no signing method');
  assert.ok(!('broadcast' in impl), 'observer has no broadcast method');
  registerBtcReadonly(fakeApi());
  assert.deepEqual(listObservers().map((o) => o.name), ['btc-mainnet']);
  assert.equal(getObserver().capabilities().movesFunds, false);
  assert.throws(() => registerBtcReadonly(fakeApi()), /already registered/, 'duplicate registration is refused');
  assert.throws(() => getObserver('nope'), /observer not found/);
  const junk = { capabilities: () => ({ readOnly: false, movesFunds: true }), inspectAddress() {}, inspectTx() {}, verifyPayment() {} };
  assert.throws(() => registerObserverForTest(junk), /read-only/);
});

// 局部辅助：不走生产 export，直接测注册校验
function registerObserverForTest(impl) { return registerObserver('unsafe-test', impl); }

// ===== 2. 地址格式（只判格式与网络，不判归属）=====
await check('mainnet address formats are recognized', () => {
  const o = createBtcReadonly(fakeApi());
  assert.deepEqual(o.inspectAddress('1BoatSLRHtKNngkdXEeobR76b53LETtpyT'), { valid: true, network: 'mainnet', type: 'p2pkh' });
  assert.deepEqual(o.inspectAddress('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'), { valid: true, network: 'mainnet', type: 'p2sh' });
  assert.equal(o.inspectAddress(ADDR).type, 'p2wpkh');
  assert.equal(o.inspectAddress('bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3').type, 'p2wsh');
  assert.equal(o.inspectAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0').type, 'p2tr');
});

await check('testnet, bad checksum and garbage are refused with a reason', async () => {
  const o = createBtcReadonly(fakeApi());
  assert.equal(o.inspectAddress('mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn').network, 'testnet');
  assert.match(o.inspectAddress('mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn').reason, /not a Bitcoin mainnet/);
  assert.match(o.inspectAddress('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx').reason, /not a Bitcoin mainnet/);
  assert.match(o.inspectAddress('1BoatSLRHtKNngkdXEeobR76b53LETtpyU').reason, /checksum/);
  assert.match(o.inspectAddress('bc1QW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').reason, /mix/i);
  assert.match(o.inspectAddress('not-an-address').reason, /base58|bech32/);
  assert.match(o.inspectAddress('').reason, /empty/);
  assert.equal((await observeAddress('btc-mainnet', ADDR)).valid, true);
});

// ===== 3. 交易与确认数 =====
await check('inspectTx reports confirmations and outputs in integer satoshi', async () => {
  const o = createBtcReadonly(fakeApi());
  const tx = await o.inspectTx(TXID);
  assert.equal(tx.confirmations, 11); // 870000 - 869990 + 1
  assert.equal(tx.confirmed, true);
  assert.equal(tx.blockHeight, 869990);
  assert.deepEqual(tx.outputs, [
    { vout: 0, address: ADDR, value: '150000' },
    { vout: 1, address: OTHER, value: '5000' },
  ]);
  await assert.rejects(() => o.inspectTx('xyz'), /64 hex/);
  await assert.rejects(() => o.inspectTx('cd'.repeat(32)), /not found on Bitcoin mainnet/);
});

// ===== 3b. 按地址列 UTXO（D-52 只读存入扫描）=====
await check('listUtxos maps UTXOs with integer sat strings and live confirmations', async () => {
  const o = createBtcReadonly(fakeApi());
  const rows = await o.listUtxos(ADDR);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].txid, TXID);
  assert.equal(rows[0].vout, 0);
  assert.equal(rows[0].value, '150000');
  assert.equal(rows[0].confirmations, 11); // 870000 - 869990 + 1
  assert.equal(rows[0].confirmed, true);
  assert.equal(rows[1].value, '5000');
  assert.equal(rows[1].confirmations, 0, 'unconfirmed UTXOs are visible but not counted as confirmed');
  assert.equal(rows[1].confirmed, false);
  // 通用入口也走同一个只读能力
  assert.equal((await observeUtxos('btc-mainnet', ADDR))[0].value, '150000');
  await assert.rejects(() => o.listUtxos('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'), /invalid Bitcoin mainnet address/);
  await assert.rejects(() => o.listUtxos('not-an-address'), /invalid Bitcoin mainnet address/);
  const fake = createBtcReadonly(fakeApi({ genesis: '00'.repeat(32) }));
  await assert.rejects(() => fake.listUtxos(ADDR), /not Bitcoin mainnet/);
});

// ===== 4. 付款核验 =====
await check('a confirmed payment of at least the required amount passes', async () => {
  const o = createBtcReadonly(fakeApi());
  const r = await o.verifyPayment({ address: ADDR, txid: TXID, amount: '100000', minConf: 2 });
  assert.equal(r.ok, true);
  assert.equal(r.paid, '150000');
  assert.equal(r.confirmations, 11);
  assert.equal(r.addressType, 'p2wpkh');
  assert.equal(r.matched.length, 1);
  assert.equal(r.reason, 'confirmed payment to this address');
  assert.match(r.observedAt, /^\d{4}-\d{2}-\d{2}T/);
});

await check('underpayment, too few confirmations and wrong vout all fail closed', async () => {
  const o = createBtcReadonly(fakeApi());
  const under = await o.verifyPayment({ address: ADDR, txid: TXID, amount: '150001', minConf: 2 });
  assert.equal(under.ok, false);
  assert.match(under.reason, /underpaid/);
  const young = await o.verifyPayment({ address: ADDR, txid: TXID, amount: '1', minConf: 12 });
  assert.equal(young.ok, false);
  assert.match(young.reason, /only 11 confirmation/);
  const wrongVout = await o.verifyPayment({ address: ADDR, txid: TXID, vout: 1, amount: '1' });
  assert.equal(wrongVout.ok, false);
  assert.match(wrongVout.reason, /output 1 does not pay/);
});

await check('an unconfirmed transaction is visible but never counts as paid by default', async () => {
  const api = fakeApi();
  api.body.status = { confirmed: false };
  const o = createBtcReadonly(api);
  const tx = await o.inspectTx(TXID);
  assert.equal(tx.confirmations, 0);
  const r = await o.verifyPayment({ address: ADDR, txid: TXID, amount: '1' });
  assert.equal(r.ok, false);
  assert.match(r.reason, /0 confirmation/);
  const zero = await o.verifyPayment({ address: ADDR, txid: TXID, amount: '1', minConf: 0 });
  assert.equal(zero.ok, true, 'minConf=0 is explicit and still requires the output');
});

await check('amount accepts integer numbers but never floats/decimals', async () => {
  const o = createBtcReadonly(fakeApi());
  const r = await o.verifyPayment({ address: ADDR, txid: TXID, amount: 100000 });
  assert.equal(r.ok, true);
  await assert.rejects(() => o.verifyPayment({ address: ADDR, txid: TXID, amount: '1.5' }), /integer string/);
  await assert.rejects(() => o.verifyPayment({ address: ADDR, txid: TXID, amount: 1.5 }), /integer number/);
  await assert.rejects(() => o.verifyPayment({ address: ADDR, txid: TXID, amount: '0' }), /greater than 0/);
});

// ===== 5. 主网闸门与网络错误 =====
await check('a non-mainnet endpoint is refused before any tx is trusted', async () => {
  const o = createBtcReadonly(fakeApi({ genesis: '00'.repeat(32) }));
  await assert.rejects(
    () => o.verifyPayment({ address: ADDR, txid: TXID, amount: '1' }),
    /not Bitcoin mainnet/,
  );
});

await check('network failures become one clear error, not a stack of noise', async () => {
  const o = createBtcReadonly({ fetchImpl: async () => { throw new Error('offline'); } });
  await assert.rejects(() => o.inspectTx(TXID), /cannot reach .*offline/);
  const r = await createBtcReadonly(fakeApi()).verifyPayment({ address: ADDR, txid: TXID, amount: '1' });
  assert.equal(r.source.startsWith('https://'), true);
});

// ===== 6. 通用入口 =====
await check('generic verifyPayment() routes to the registered observer', async () => {
  const r = await verifyPayment('btc-mainnet', { address: ADDR, txid: TXID, amount: '100000' });
  assert.equal(r.ok, true);
  await assert.rejects(() => verifyPayment('missing', {}), /observer not found/);
});

// ===== 7. 地址归属证明（单钥地址）=====
await check('known vector: compressed pubkey derives the BIP173 addresses', () => {
  const pub = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'; // 私钥 1 的压缩公钥
  assert.equal(deriveBtcAddress(pub, 'p2pkh'), '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH');
  assert.equal(deriveBtcAddress(pub, 'p2wpkh'), 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
});

await check('a valid signature over a deal-bound challenge proves possession', async () => {
  const o = createBtcReadonly(fakeApi());
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const b64url = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const x = b64url(jwk.x);
  const y = b64url(jwk.y);
  assert.equal(x.length, 32, 'x coordinate is 32 bytes');
  const pubkey = Buffer.concat([Buffer.from([(y[31] & 1) ? 0x03 : 0x02]), x]);
  const p2wpkh = o.deriveAddress(pubkey, 'p2wpkh');
  const p2pkh = o.deriveAddress(pubkey, 'p2pkh');
  const challenge = buildAddressChallenge({ dealId: 'deal_1', address: p2wpkh, nonce: 'n-001' });
  const signature = cryptoSign('sha256', Buffer.from(challenge, 'utf8'), privateKey).toString('hex');
  const r = o.verifyAddressProof({ address: p2wpkh, pubkey: pubkey.toString('hex'), signature, challenge });
  assert.equal(r.ok, true);
  assert.equal(r.addressType, 'p2wpkh');
  assert.equal(r.dealId, 'deal_1');
  assert.equal(r.nonce, 'n-001');
  assert.match(r.note, /proof of possession only/);
  // 同一个公钥也能证明 legacy 地址
  const c2 = buildAddressChallenge({ dealId: 'deal_1', address: p2pkh, nonce: 'n-002' });
  const s2 = cryptoSign('sha256', Buffer.from(c2, 'utf8'), privateKey).toString('hex');
  assert.equal(o.verifyAddressProof({ address: p2pkh, pubkey: pubkey.toString('hex'), signature: s2, challenge: c2 }).ok, true);
  // 通用入口
  assert.equal((await verifyAddressProof('btc-mainnet', { address: p2wpkh, pubkey: pubkey.toString('hex'), signature, challenge })).ok, true);
});

await check('wrong address, tampered signature and unrelated challenge all fail closed', () => {
  const o = createBtcReadonly(fakeApi());
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const b64url = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const x = b64url(jwk.x);
  const y = b64url(jwk.y);
  const pubkey = Buffer.concat([Buffer.from([(y[31] & 1) ? 0x03 : 0x02]), x]);
  const addr = o.deriveAddress(pubkey, 'p2wpkh');
  const challenge = buildAddressChallenge({ dealId: 'deal_1', address: addr, nonce: 'n-1' });
  const signature = cryptoSign('sha256', Buffer.from(challenge, 'utf8'), privateKey).toString('hex');

  // 公钥能签，但它不控制另一个地址
  const other = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT';
  const cOther = buildAddressChallenge({ dealId: 'deal_1', address: other, nonce: 'n-2' });
  const sOther = cryptoSign('sha256', Buffer.from(cOther, 'utf8'), privateKey).toString('hex');
  const wrongAddr = o.verifyAddressProof({ address: other, pubkey: pubkey.toString('hex'), signature: sOther, challenge: cOther });
  assert.equal(wrongAddr.ok, false);
  assert.match(wrongAddr.reason, /derives a different address/);

  // 篡改签名
  const badSig = signature.slice(0, -2) + (signature.endsWith('00') ? '01' : '00');
  const tampered = o.verifyAddressProof({ address: addr, pubkey: pubkey.toString('hex'), signature: badSig, challenge });
  assert.equal(tampered.ok, false);
  assert.match(tampered.reason, /signature does not match/);

  // 挑战串绑定了别的地址 → 直接拒
  assert.throws(
    () => o.verifyAddressProof({ address: addr, pubkey: pubkey.toString('hex'), signature, challenge: cOther }),
    /bound to a different address/,
  );
  // 非本协议的挑战串（域分离）
  assert.throws(
    () => o.verifyAddressProof({ address: addr, pubkey: pubkey.toString('hex'), signature, challenge: 'please sign me' }),
    /buildAddressChallenge/,
  );
  // 测试网地址、脚本级地址、坏公钥
  assert.throws(() => o.verifyAddressProof({ address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', pubkey: pubkey.toString('hex'), signature, challenge }), /not a Bitcoin mainnet/);
  assert.throws(() => o.verifyAddressProof({ address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', pubkey: pubkey.toString('hex'), signature: buildAddressChallenge({ dealId: 'd', address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', nonce: 'n' }) }), /p2pkh\/p2wpkh only/);
  assert.throws(() => o.verifyAddressProof({ address: addr, pubkey: '02' + '00'.repeat(32), signature, challenge }), /not on secp256k1/);
});

console.log('✅ btc readonly observer passed (address-format/mainnet-gate/confirmations/amount/vout/unconfirmed/list-utxos/network/registry/ownership-proof)');
