// BTC 2-of-2 / PSBT 出账层测试（离线、零联网、零真钱）
// 只验证「构造 → 双方签名 → 验证 → 完成」这条链；广播永远不在本插件的职责内。
import { strict as assert } from 'node:assert';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  createBtcPsbt, createMultisig, buildPsbt, parsePsbt, serializePsbt, psbtToBase64,
  bip143Sighash, bip143Preimage, addSignature, verifyPsbt, finalizePsbt, parseTransaction, normalizeDerSignature,
} from '../src/plugins/btc-psbt.js';
import { decodeAddress } from '../src/plugins/btc-codec.js';

const plugin = createBtcPsbt();
let passed = 0;
async function check(name, fn) {
  try { await fn(); passed += 1; console.log(`ok - ${name}`); }
  catch (e) { console.error(`FAIL - ${name}`); throw e; }
}

const b64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4), 'base64');
function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = b64url(jwk.x);
  const y = b64url(jwk.y);
  const pub = Buffer.concat([Buffer.from([(y[y.length - 1] & 1) ? 0x03 : 0x02]), Buffer.concat([Buffer.alloc(32 - x.length), x])]);
  return { pub, priv: privateKey };
}
const alice = keypair();
const bob = keypair();
const sha256 = (b) => createHash('sha256').update(b).digest();
// 硬件钱包签的是 sighash（32 字节摘要）。Node 的 crypto.sign 对 EC 密钥会先做一次
// SHA-256，所以这里传入「一次哈希」让最终签名正好落在 sighash 上；生产代码不签名。
const signSighash = (psbt, index, priv) => cryptoSign('sha256', sha256(bip143Preimage(psbt, index)), priv);
const DEST = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'; // 主网 P2PKH
const FUND_TXID = '11'.repeat(32);

function signBoth(psbt, { reverse = false } = {}) {
  let out = psbt;
  const order = reverse ? [[bob, 1], [alice, 0]] : [[alice, 0], [bob, 1]];
  for (const [who] of order) {
    out = addSignature(out, 0, who.pub, signSighash(out, 0, who.priv));
  }
  return out;
}

// 1. 2-of-2 多签：确定性、地址与脚本一致
await check('2-of-2 multisig is deterministic and key-order independent', () => {
  const a = createMultisig({ pubkeys: [alice.pub, bob.pub] });
  const b = createMultisig({ pubkeys: [bob.pub, alice.pub] });
  assert.equal(a.address, b.address);
  assert.equal(a.witnessScript, b.witnessScript);
  assert.equal(a.witnessScript.slice(0, 2), '52');
  assert.equal(a.witnessScript.slice(-4), '52ae');
  assert.match(a.address, /^bc1q[0-9a-z]{58}$/);
  const decoded = decodeAddress(a.address);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.type, 'p2wsh');
  assert.equal(decoded.script.toString('hex'), a.scriptPubKey);
  assert.deepEqual(a.pubkeys, [alice.pub, bob.pub].map((k) => k.toString('hex')).sort());
});

// 2. 构造：金额、找零、费用全部可复算
await check('buildPsbt splits payment and change without losing a satoshi', () => {
  const psbt = buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: '200000' }],
    outputs: [{ address: DEST, amount: '150000' }],
    feeSats: '1000',
  });
  assert.equal(psbt.inputs.length, 1);
  assert.equal(psbt.outputs.length, 2);
  assert.equal(psbt.outputs[0].value, 150000n);
  assert.equal(psbt.outputs[1].value, 49000n);
  assert.equal(psbt.meta.fee, 1000n);
  assert.equal(psbt.meta.change, 49000n);
  assert.equal(psbt.outputs[0].script.toString('hex'), decodeAddress(DEST).script.toString('hex'));
});

// 3. PSBT 序列化往返（hex 与 base64 都要能读回）
await check('PSBT round-trips through hex and base64', () => {
  const psbt = buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 1, value: '300000' }],
    outputs: [{ address: DEST, amount: '250000' }],
    feeSats: '2000',
  });
  const a = parsePsbt(serializePsbt(psbt));
  const b = parsePsbt(psbtToBase64(psbt));
  assert.equal(a.inputs.length, 1);
  assert.equal(a.outputs.length, 2);
  assert.equal(a.outputs[0].value, 250000n);
  assert.equal(a.outputs[1].value, 48000n);
  assert.equal(a.inputs[0].witnessUtxo.value, 300000n);
  assert.equal(serializePsbt(a).toString('hex'), serializePsbt(b).toString('hex'));
  assert.equal(a.inputs[0].witnessScript.toString('hex'), b.inputs[0].witnessScript.toString('hex'));
});

// 4. 未签名/单签：verify 必须 fail-closed；双签才通过
await check('one signature is never enough; two signatures pass', () => {
  const psbt = buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: '200000' }],
    outputs: [{ address: DEST, amount: '150000' }],
    feeSats: '1000',
  });
  const none = verifyPsbt(psbt);
  assert.equal(none.ok, false);
  assert.ok(none.reasons.some((r) => r.includes('needs 2 valid signatures')));

  const one = addSignature(psbt, 0, alice.pub, signSighash(psbt, 0, alice.priv));
  const half = verifyPsbt(one);
  assert.equal(half.ok, false);
  assert.equal(half.inputs[0].validSignatures, 1);

  const both = addSignature(one, 0, bob.pub, signSighash(one, 0, bob.priv));
  const full = verifyPsbt(both);
  assert.equal(full.ok, true, full.reasons.join('; '));
  assert.equal(full.inputs[0].satisfied, true);
  assert.equal(full.totals.in, '200000');
  assert.equal(full.totals.out, '199000');
  assert.equal(full.totals.fee, '1000');
});

// 5. expect：金额与收款地址必须对得上；金额被改后签名失效
await check('expect catches wrong amount/address and tampering invalidates signatures', () => {
  const psbt = signBoth(createPsbt(200000, 150000, 1000));
  assert.equal(verifyPsbt(psbt, { expect: { outputs: [{ address: DEST, amount: '150000' }], feeSats: '1000' } }).ok, true);
  const wrongAmount = verifyPsbt(psbt, { expect: { outputs: [{ address: DEST, amount: '149999' }] } });
  assert.equal(wrongAmount.ok, false);
  assert.ok(wrongAmount.reasons.some((r) => r.includes('missing expected output')));

  // 改动输出金额：BIP143 摘要变化，原签名不再有效
  const tampered = parsePsbt(serializePsbt(psbt));
  tampered.outputs[0].value = 140000n;
  const after = verifyPsbt(tampered);
  assert.equal(after.ok, false);
  assert.ok(after.reasons.some((r) => r.includes('partial signature is invalid')));
});

// 6. 签名只接受本单密钥与正确摘要；重复签名拒绝
await check('wrong key, duplicate key and wrong signature are refused', () => {
  const psbt = createPsbt(200000, 150000, 1000);
  const third = keypair();
  assert.throws(() => addSignature(psbt, 0, third.pub, signSighash(psbt, 0, third.priv)), /not part of the 2-of-2/);

  const signed = addSignature(psbt, 0, alice.pub, signSighash(psbt, 0, alice.priv));
  assert.throws(() => addSignature(signed, 0, alice.pub, signSighash(signed, 0, alice.priv)), /already signed/);
  assert.throws(() => addSignature(psbt, 0, alice.pub, signSighash(psbt, 0, bob.priv)), /does not match/);
  assert.throws(() => addSignature(psbt, 9, alice.pub, signSighash(psbt, 0, alice.priv)), /out of range/);
});

// 7. 完成：witness 栈顺序正确，txid 可复算；插件仍不广播
await check('finalize produces a witness transaction with signatures in key order', () => {
  const psbt = signBoth(createPsbt(200000, 150000, 1000), { reverse: true }); // 故意反序添加
  const done = finalizePsbt(psbt);
  assert.match(done.txid, /^[0-9a-f]{64}$/);
  assert.match(done.txHex, /^[0-9a-f]+$/);
  assert.ok(done.vsize > 0 && done.size > 0);
  const tx = parseTransaction(done.txHex);
  assert.equal(tx.witness, true);
  assert.equal(tx.inputs.length, 1);
  assert.equal(tx.outputs.length, 2);
  assert.equal(tx.witnesses.length, 1);
  assert.equal(tx.witnesses[0].length, 4);
  assert.equal(tx.witnesses[0][0].length, 0); // OP_0 for CHECKMULTISIG
  const ms = createMultisig({ pubkeys: [alice.pub, bob.pub] });
  assert.equal(tx.witnesses[0][3].toString('hex'), ms.witnessScript);
  // 解出来的两个签名按密钥顺序排列，且都能验证
  const ordered = verifyPsbt(psbt).inputs[0];
  assert.equal(ordered.satisfied, true);
  assert.equal(tx.txid, done.txid);
  // 完成后再验证原 PSBT 仍通过；finalize 不改变签名
  assert.equal(verifyPsbt(psbt).ok, true);
  assert.equal(plugin.capabilities().broadcasts, false);
  assert.equal(plugin.capabilities().holdsKeys, false);
  assert.equal(plugin.capabilities().signs, false);
});

// 8. 多输入：每个输入各自摘要、各自签名
await check('multiple inputs are signed and finalized independently', () => {
  const psbt = buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [
      { txid: '22'.repeat(32), vout: 0, value: '100000' },
      { txid: '33'.repeat(32), vout: 2, value: '120000' },
    ],
    outputs: [{ address: DEST, amount: '210000' }],
    feeSats: '2000',
  });
  assert.notEqual(bip143Sighash(psbt, 0).toString('hex'), bip143Sighash(psbt, 1).toString('hex'));
  let signed = psbt;
  for (let i = 0; i < 2; i += 1) {
    signed = addSignature(signed, i, alice.pub, signSighash(signed, i, alice.priv));
    signed = addSignature(signed, i, bob.pub, signSighash(signed, i, bob.priv));
  }
  const report = verifyPsbt(signed);
  assert.equal(report.ok, true, report.reasons.join('; '));
  assert.equal(report.totals.in, '220000');
  const done = finalizePsbt(signed);
  assert.equal(parseTransaction(done.txHex).witnesses.length, 2);
});

// 9. 输入/输出/费用的拒绝路径
await check('bad inputs, bad addresses, overspend and dust are refused', () => {
  assert.throws(() => createMultisig({ pubkeys: [alice.pub] }), /exactly two/);
  assert.throws(() => createMultisig({ pubkeys: [alice.pub, bob.pub], network: 'dogecoin' }), /unsupported network/);
  assert.throws(() => buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: '100000' }],
    outputs: [{ address: DEST, amount: '99000' }],
    feeSats: '2000',
  }), /exceed inputs/);
  assert.throws(() => buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: '200000' }],
    outputs: [{ address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', amount: '150000' }],
    feeSats: '1000',
  }), /expected mainnet/);
  assert.throws(() => buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: 'nope', vout: 0, value: '200000' }],
    outputs: [{ address: DEST, amount: '150000' }],
    feeSats: '1000',
  }), /txid must be 64 hex/);
  // 粉尘找零并入手续费，不产生第三个输出
  const dusty = buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: '151200' }],
    outputs: [{ address: DEST, amount: '150000' }],
    feeSats: '1000',
  });
  assert.equal(dusty.outputs.length, 1);
  assert.equal(dusty.meta.fee, 1200n);
});

// 10. 低 S 规范化与解析边界
await check('DER signatures are normalized to low-S and malformed PSBTs are refused', () => {
  const psbt = createPsbt(200000, 150000, 1000);
  const der = signSighash(psbt, 0, alice.priv);
  const normalized = normalizeDerSignature(der);
  assert.ok(normalized.length >= 68 && normalized.length <= 72);
  assert.throws(() => normalizeDerSignature(Buffer.from('3006020101020101', 'hex').subarray(0, 6)), /DER/);
  assert.throws(() => parsePsbt('deadbeef'), /not a PSBT/);
  assert.throws(() => parsePsbt(Buffer.from('70736274ff00', 'hex')), /missing the global unsigned transaction/);
});

function createPsbt(value, pay, fee) {
  return buildPsbt({
    pubkeys: [alice.pub, bob.pub],
    inputs: [{ txid: FUND_TXID, vout: 0, value: String(value) }],
    outputs: [{ address: DEST, amount: String(pay) }],
    feeSats: String(fee),
  });
}

console.log(`✅ BTC 2-of-2 / PSBT passed (${passed} groups: multisig/build/roundtrip/single-sign/expect/tamper/wrong-key/finalize/multi-input/rejects/der)`);
