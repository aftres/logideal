// BTC 2-of-2 / PSBT 出账（§10 第 4 步）——可选插件，不是核心。
//
// 这一层只做「把放行金额编成一张双方都要签的交易」：
//   - 不持私钥：签名由持有私钥的钱包/硬件完成，插件只接收 DER 签名并验证；
//   - 不广播：finalize 只产出 tx hex 与 txid，广播是外部钱包/节点的事；
//   - 不自己算该放行多少：金额由调用方（核心裁决）传入，插件只照做。
//
// D-42：币类先走 2-of-2 多签 / PSBT，不自持私钥；接口保留托管地址形态的空间。
// 规模：本期只支持 P2WSH 2-of-2、SIGHASH_ALL、单笔多输入多输出；不实现 RBF 策略、
// 不实现 PSBT 签名器硬件协议、不实现 taproot 多签。
import {
  addressToScript, decodeDerSignature, dsha256, encodeDerSignature, encodeP2wshAddress,
  normalizeDerSignature, pubkeyToPoint, sha256, verifyDigest,
} from './btc-codec.js';

export { normalizeDerSignature };

const SIGHASH_ALL = 1;
const SEQUENCE_RBF = 0xfffffffd;
const DUST_LIMIT = 330n; // P2WSH 输出的保守粉尘阈值（聪）

const OP_0 = 0x00;
const OP_2 = 0x52;
const OP_CHECKMULTISIG = 0xae;
const OP_1 = 0x51;
const OP_16 = 0x60;

// ===== 小工具 =====
function fail(message) { throw new Error(message); }

function need(cond, message) { if (!cond) fail(message); }

function sats(raw, field = 'amount') {
  let s = raw;
  if (typeof s === 'number') {
    need(Number.isSafeInteger(s), `${field} must be an integer number of satoshi (no decimals)`);
    s = String(s);
  }
  need(typeof s === 'string' && /^[0-9]+$/.test(s.trim()), `${field} must be a positive integer string in satoshi (e.g. "100000")`);
  const n = BigInt(s.trim());
  need(n > 0n, `${field} must be greater than 0 satoshi`);
  return n;
}

function u32le(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(Number(n) >>> 0, 0);
  return b;
}

function u64le(n) {
  const v = BigInt(n);
  need(v >= 0n && v <= 0xffffffffffffffffn, 'amount does not fit in 8 bytes');
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v, 0);
  return b;
}

function varint(n) {
  const v = Number(n);
  need(Number.isSafeInteger(v) && v >= 0, 'varint must be a non-negative safe integer');
  if (v < 0xfd) return Buffer.from([v]);
  if (v <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(v, 1); return b; }
  if (v <= 0xffffffff) { const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(v, 1); return b; }
  const b = Buffer.alloc(9); b[0] = 0xff; b.writeBigUInt64LE(BigInt(v), 1); return b;
}

class Reader {
  constructor(buf, label = 'data') { this.buf = buf; this.pos = 0; this.label = label; }
  need(n) { need(this.pos + n <= this.buf.length, `truncated ${this.label}: need ${n} more byte(s) at ${this.pos}`); }
  u8() { this.need(1); return this.buf[this.pos++]; }
  bytes(n) { this.need(n); const out = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return out; }
  u32() { this.need(4); const v = this.buf.readUInt32LE(this.pos); this.pos += 4; return v; }
  u64() { this.need(8); const v = this.buf.readBigUInt64LE(this.pos); this.pos += 8; return v; }
  varint() {
    const first = this.u8();
    if (first < 0xfd) return first;
    if (first === 0xfd) { this.need(2); const v = this.buf.readUInt16LE(this.pos); this.pos += 2; return v; }
    if (first === 0xfe) { this.need(4); const v = this.buf.readUInt32LE(this.pos); this.pos += 4; return v; }
    this.need(8);
    const v = Number(this.buf.readBigUInt64LE(this.pos));
    this.pos += 8;
    need(Number.isSafeInteger(v), 'varint is too large');
    return v;
  }
  get done() { return this.pos === this.buf.length; }
}

const reverse = (b) => Buffer.from(b).reverse();

// ===== 2-of-2 多签脚本 =====
export function parseMultisigScript(script) {
  const r = new Reader(script, 'multisig witness script');
  const first = r.u8();
  need(first >= OP_1 && first <= OP_16, 'witness script must start with OP_1..OP_16');
  const m = first - OP_1 + 1;
  const pubkeys = [];
  while (r.pos < script.length && script[r.pos] !== OP_CHECKMULTISIG && !(script[r.pos] >= OP_1 && script[r.pos] <= OP_16 && pubkeys.length)) {
    const len = r.u8();
    need(len === 33 || len === 65, `witness script pubkey push must be 33 or 65 bytes (got ${len})`);
    const pk = r.bytes(len);
    pubkeyToPoint(pk);
    pubkeys.push(Buffer.from(pk));
  }
  const nOp = r.u8();
  need(nOp >= OP_1 && nOp <= OP_16, 'witness script is missing the key-count opcode');
  const n = nOp - OP_1 + 1;
  need(n === pubkeys.length, `witness script says ${n} keys but carries ${pubkeys.length}`);
  need(r.u8() === OP_CHECKMULTISIG, 'witness script must end with OP_CHECKMULTISIG');
  need(r.done, 'witness script has trailing bytes');
  need(m >= 1 && m <= n, `invalid m-of-n: ${m}-of-${n}`);
  return { m, n, pubkeys };
}

export function createMultisig({ pubkeys, network = 'mainnet', sort = true } = {}) {
  need(Array.isArray(pubkeys) && pubkeys.length === 2, '2-of-2 multisig needs exactly two public keys (hex)');
  const keys = pubkeys.map((p) => {
    const b = Buffer.isBuffer(p) ? Buffer.from(p) : Buffer.from(String(p).trim(), 'hex');
    pubkeyToPoint(b);
    return b;
  });
  if (sort) keys.sort(Buffer.compare); // 确定性：同一对密钥永远得到同一个地址
  const pushes = keys.map((k) => Buffer.concat([Buffer.from([k.length]), k]));
  const witnessScript = Buffer.concat([Buffer.from([OP_2]), ...pushes, Buffer.from([OP_2, OP_CHECKMULTISIG])]);
  const scriptPubKey = Buffer.concat([Buffer.from([OP_0, 0x20]), sha256(witnessScript)]);
  const hrp = network === 'mainnet' ? 'bc' : network === 'testnet' ? 'tb' : network === 'regtest' ? 'bcrt' : null;
  need(hrp, `unsupported network "${network}" (mainnet/testnet/regtest)`);
  return {
    type: 'p2wsh-2of2',
    network,
    address: encodeP2wshAddress(witnessScript, hrp),
    witnessScript: witnessScript.toString('hex'),
    scriptPubKey: scriptPubKey.toString('hex'),
    pubkeys: keys.map((k) => k.toString('hex')),
    requiredSignatures: 2,
  };
}

// ===== 交易 / PSBT 序列化 =====
function serializeOutpoint({ txid, vout }) {
  need(/^[0-9a-fA-F]{64}$/.test(txid), `txid must be 64 hex chars (got "${txid}")`);
  need(Number.isInteger(vout) && vout >= 0, 'vout must be a non-negative integer');
  return Buffer.concat([reverse(Buffer.from(txid, 'hex')), u32le(vout)]);
}

function serializeTxOut({ value, script }) {
  return Buffer.concat([u64le(value), varint(script.length), script]);
}

// tx = { version, locktime, inputs:[{txid,vout,scriptSig,sequence}], outputs:[{value,script}], witnesses? }
function serializeTx(tx, { witness = false } = {}) {
  const parts = [u32le(tx.version)];
  if (witness) parts.push(Buffer.from([0x00, 0x01]));
  parts.push(varint(tx.inputs.length));
  for (const inp of tx.inputs) {
    parts.push(serializeOutpoint(inp));
    const ss = inp.scriptSig ?? Buffer.alloc(0);
    parts.push(varint(ss.length), ss, u32le(inp.sequence));
  }
  parts.push(varint(tx.outputs.length));
  for (const out of tx.outputs) parts.push(serializeTxOut(out));
  if (witness) {
    for (const stack of tx.witnesses ?? []) {
      parts.push(varint(stack.length));
      for (const item of stack) parts.push(varint(item.length), item);
    }
  }
  parts.push(u32le(tx.locktime));
  return Buffer.concat(parts);
}

export function parseTransaction(raw) {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw).trim(), 'hex');
  const r = new Reader(buf, 'transaction');
  const version = r.u32();
  let witness = false;
  if (buf[r.pos] === 0x00 && buf[r.pos + 1] === 0x01) { witness = true; r.pos += 2; }
  const nIn = r.varint();
  const inputs = [];
  for (let i = 0; i < nIn; i += 1) {
    const txid = reverse(r.bytes(32)).toString('hex');
    const vout = r.u32();
    const ss = r.bytes(r.varint());
    const sequence = r.u32();
    inputs.push({ txid, vout, scriptSig: Buffer.from(ss), sequence });
  }
  const nOut = r.varint();
  const outputs = [];
  for (let i = 0; i < nOut; i += 1) {
    const value = r.u64();
    const script = Buffer.from(r.bytes(r.varint()));
    outputs.push({ value, script });
  }
  const witnesses = [];
  if (witness) {
    for (let i = 0; i < nIn; i += 1) {
      const count = r.varint();
      const stack = [];
      for (let j = 0; j < count; j += 1) stack.push(Buffer.from(r.bytes(r.varint())));
      witnesses.push(stack);
    }
  }
  const locktime = r.u32();
  need(r.done, 'transaction has trailing bytes');
  const stripped = serializeTx({ version, locktime, inputs, outputs });
  const txid = reverse(dsha256(stripped)).toString('hex');
  return { version, locktime, inputs, outputs, witnesses, txid, raw: buf, witness, size: buf.length };
}

function serializeWitness(stack) {
  return Buffer.concat([varint(stack.length), ...stack.map((item) => Buffer.concat([varint(item.length), item]))]);
}

// ===== PSBT 读写（BIP-174 v0 子集；未知字段原样保留）=====
function readMap(r, label) {
  const entries = [];
  for (;;) {
    const keyLen = r.varint();
    if (keyLen === 0) return entries;
    const key = Buffer.from(r.bytes(keyLen));
    const value = Buffer.from(r.bytes(r.varint()));
    need(key.length >= 1, `${label}: empty key is the separator`);
    entries.push({ key, value });
  }
}

function writeMap(entries) {
  const parts = [];
  for (const { key, value } of entries) {
    need(key.length >= 1, 'PSBT key must not be empty');
    parts.push(varint(key.length), key, varint(value.length), value);
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}

function txParts(psbt) {
  return {
    version: psbt.version,
    locktime: psbt.locktime,
    inputs: psbt.inputs.map((i) => ({
      txid: i.txid, vout: i.vout, scriptSig: i.scriptSig ?? Buffer.alloc(0), sequence: i.sequence,
    })),
    outputs: psbt.outputs.map((o) => ({ value: o.value, script: o.script })),
  };
}

export function serializePsbt(psbt) {
  const unsigned = serializeTx(txParts(psbt), { witness: false });
  const global = [{ key: Buffer.from([0x00]), value: unsigned }, ...(psbt.unknown ?? [])];
  const parts = [Buffer.from('70736274ff', 'hex'), writeMap(global)];
  for (const inp of psbt.inputs) {
    const entries = [];
    if (inp.nonWitnessUtxo) entries.push({ key: Buffer.from([0x00]), value: inp.nonWitnessUtxo.raw });
    if (inp.witnessUtxo) {
      entries.push({ key: Buffer.from([0x01]), value: serializeTxOut(inp.witnessUtxo) });
    }
    for (const sig of inp.partialSigs ?? []) {
      entries.push({
        key: Buffer.concat([Buffer.from([0x02]), sig.pubkey]),
        value: sig.signature,
      });
    }
    entries.push({ key: Buffer.from([0x03]), value: u32le(inp.sighashType ?? SIGHASH_ALL) });
    if (inp.witnessScript) entries.push({ key: Buffer.from([0x05]), value: inp.witnessScript });
    entries.push(...(inp.unknown ?? []));
    parts.push(writeMap(entries));
  }
  for (const out of psbt.outputs) {
    const entries = [];
    if (out.witnessScript) entries.push({ key: Buffer.from([0x01]), value: out.witnessScript });
    entries.push(...(out.unknown ?? []));
    parts.push(writeMap(entries));
  }
  return Buffer.concat(parts);
}

export function psbtToHex(psbt) { return serializePsbt(psbt).toString('hex'); }
export function psbtToBase64(psbt) { return serializePsbt(psbt).toString('base64'); }

export function parsePsbt(input) {
  let buf;
  if (Buffer.isBuffer(input)) buf = input;
  else {
    const s = String(input ?? '').trim();
    need(s.length > 0, 'PSBT is empty');
    if (/^[0-9a-fA-F]+$/.test(s) && s.toLowerCase().startsWith('70736274ff')) {
      buf = Buffer.from(s, 'hex');
    } else {
      buf = Buffer.from(s, 'base64');
    }
  }
  need(buf.subarray(0, 5).toString('hex') === '70736274ff', 'not a PSBT (bad magic; expected psbt\\xff)');
  const r = new Reader(buf.subarray(5), 'PSBT');
  const global = readMap(r, 'global');
  let unsigned = null;
  const globalUnknown = [];
  for (const { key, value } of global) {
    if (key[0] === 0x00) {
      need(key.length === 1, 'global unsigned tx key must be 0x00');
      need(!unsigned, 'PSBT has more than one unsigned transaction');
      unsigned = value;
    } else if (key[0] === 0xfb) {
      need(value.length === 4 && value.readUInt32LE(0) === 0, 'only PSBT v0 is supported');
    } else {
      globalUnknown.push({ key, value });
    }
  }
  need(unsigned, 'PSBT is missing the global unsigned transaction');
  const tx = parseTransaction(unsigned);
  need(!tx.witness, 'PSBT v0 unsigned transaction must not be segwit-serialized');

  const inputs = [];
  for (let i = 0; i < tx.inputs.length; i += 1) {
    const entries = readMap(r, `input ${i}`);
    const inp = {
      txid: tx.inputs[i].txid, vout: tx.inputs[i].vout, sequence: tx.inputs[i].sequence,
      scriptSig: tx.inputs[i].scriptSig, sighashType: SIGHASH_ALL, partialSigs: [], unknown: [],
    };
    for (const { key, value } of entries) {
      const type = key[0];
      if (type === 0x00) {
        const prev = parseTransaction(value);
        need(prev.txid === inp.txid, `input ${i}: non_witness_utxo txid does not match`);
        need(prev.outputs[inp.vout], `input ${i}: non_witness_utxo has no output ${inp.vout}`);
        inp.nonWitnessUtxo = { raw: Buffer.from(value), txid: prev.txid };
        inp.witnessUtxo ??= { value: prev.outputs[inp.vout].value, script: prev.outputs[inp.vout].script };
      } else if (type === 0x01) {
        const rr = new Reader(value, `input ${i} witness_utxo`);
        const v = rr.u64();
        const script = Buffer.from(rr.bytes(rr.varint()));
        need(rr.done, `input ${i}: witness_utxo has trailing bytes`);
        inp.witnessUtxo = { value: v, script };
      } else if (type === 0x02) {
        need(key.length === 34 || key.length === 66, `input ${i}: partial signature key must be a 33/65-byte pubkey`);
        inp.partialSigs.push({ pubkey: Buffer.from(key.subarray(1)), signature: Buffer.from(value) });
      } else if (type === 0x03) {
        need(value.length === 4, `input ${i}: sighash type must be 4 bytes`);
        inp.sighashType = value.readUInt32LE(0);
      } else if (type === 0x05) {
        inp.witnessScript = Buffer.from(value);
      } else {
        inp.unknown.push({ key, value });
      }
    }
    inputs.push(inp);
  }
  const outputs = [];
  for (let i = 0; i < tx.outputs.length; i += 1) {
    const entries = readMap(r, `output ${i}`);
    const out = { value: tx.outputs[i].value, script: tx.outputs[i].script, unknown: [] };
    for (const { key, value } of entries) {
      if (key[0] === 0x01) out.witnessScript = Buffer.from(value);
      else out.unknown.push({ key, value });
    }
    outputs.push(out);
  }
  need(r.done, 'PSBT has trailing bytes');
  return {
    version: tx.version, locktime: tx.locktime, inputs, outputs, unknown: globalUnknown,
  };
}

// ===== BIP143：P2WSH 的 SIGHASH_ALL 摘要 =====
export function bip143Preimage(psbt, index) {
  const tx = txParts(psbt);
  need(Number.isInteger(index) && index >= 0 && index < tx.inputs.length, `input index ${index} is out of range`);
  const inp = tx.inputs[index];
  const ws = psbt.inputs[index].witnessScript;
  need(ws, `input ${index} has no witness script`);
  const utxo = psbt.inputs[index].witnessUtxo;
  need(utxo, `input ${index} has no witness utxo (amount is required for BIP143)`);
  const hashPrevouts = dsha256(Buffer.concat(tx.inputs.map(serializeOutpoint)));
  const hashSequence = dsha256(Buffer.concat(tx.inputs.map((i) => u32le(i.sequence))));
  const hashOutputs = dsha256(Buffer.concat(tx.outputs.map(serializeTxOut)));
  return Buffer.concat([
    u32le(tx.version), hashPrevouts, hashSequence,
    serializeOutpoint(inp),
    varint(ws.length), ws,
    u64le(utxo.value), u32le(inp.sequence),
    hashOutputs, u32le(tx.locktime), u32le(SIGHASH_ALL),
  ]);
}

export function bip143Sighash(psbt, index) {
  return dsha256(bip143Preimage(psbt, index));
}

// ===== 构造 =====
export function buildPsbt({
  pubkeys, network = 'mainnet', inputs, outputs, feeSats, changeAddress,
  locktime = 0, sequence = SEQUENCE_RBF,
} = {}) {
  const ms = createMultisig({ pubkeys, network });
  const ws = Buffer.from(ms.witnessScript, 'hex');
  const spk = Buffer.from(ms.scriptPubKey, 'hex');
  need(Array.isArray(inputs) && inputs.length > 0, 'buildPsbt needs at least one funding input');
  need(Array.isArray(outputs) && outputs.length > 0, 'buildPsbt needs at least one payment output');
  const fee = sats(feeSats, 'feeSats');

  const txInputs = inputs.map((inp, i) => {
    need(/^[0-9a-fA-F]{64}$/.test(String(inp.txid ?? '')), `input ${i}: txid must be 64 hex chars`);
    need(Number.isInteger(inp.vout) && inp.vout >= 0, `input ${i}: vout must be a non-negative integer`);
    sats(inp.value, `input ${i} value`);
    return {
      txid: String(inp.txid).toLowerCase(), vout: inp.vout, scriptSig: Buffer.alloc(0), sequence,
      witnessUtxo: { value: BigInt(sats(inp.value, `input ${i} value`)), script: spk },
      witnessScript: ws, sighashType: SIGHASH_ALL, partialSigs: [], unknown: [],
    };
  });

  const dest = outputs.map((out, i) => ({
    value: sats(out.amount, `output ${i} amount`),
    script: addressToScript(out.address, { network }),
    address: out.address,
  }));

  const totalIn = txInputs.reduce((s, i) => s + i.witnessUtxo.value, 0n);
  const totalOut = dest.reduce((s, o) => s + o.value, 0n);
  need(totalOut + fee <= totalIn, `outputs (${totalOut}) + fee (${fee}) exceed inputs (${totalIn})`);

  let change = totalIn - totalOut - fee;
  if (change > 0n && change < DUST_LIMIT) change = 0n; // 粉尘找零并入手续费，不制造花不掉的输出
  const actualFee = totalIn - totalOut - change;
  const txOutputs = dest.map((o) => ({ value: o.value, script: o.script }));
  const outputMaps = dest.map(() => ({ unknown: [] }));
  if (change > 0n) {
    const addr = changeAddress ?? ms.address;
    const script = addressToScript(addr, { network });
    txOutputs.push({ value: change, script });
    outputMaps.push({ witnessScript: script.equals(spk) ? ws : undefined, unknown: [] });
  }

  return {
    version: 2,
    locktime: Number(locktime),
    inputs: txInputs,
    outputs: txOutputs.map((o, i) => ({ ...o, ...outputMaps[i] })),
    meta: {
      network, address: ms.address, witnessScript: ws, scriptPubKey: spk,
      pubkeys: ms.pubkeys, fee: actualFee, change: change, totalIn, totalOut: totalOut + change,
    },
    unknown: [],
  };
}

function clonePsbt(psbt) {
  return {
    version: psbt.version,
    locktime: psbt.locktime,
    inputs: psbt.inputs.map((i) => ({
      ...i,
      scriptSig: i.scriptSig ? Buffer.from(i.scriptSig) : undefined,
      witnessUtxo: i.witnessUtxo ? { value: i.witnessUtxo.value, script: Buffer.from(i.witnessUtxo.script) } : undefined,
      witnessScript: i.witnessScript ? Buffer.from(i.witnessScript) : undefined,
      partialSigs: (i.partialSigs ?? []).map((s) => ({ pubkey: Buffer.from(s.pubkey), signature: Buffer.from(s.signature) })),
      nonWitnessUtxo: i.nonWitnessUtxo ? { raw: Buffer.from(i.nonWitnessUtxo.raw), txid: i.nonWitnessUtxo.txid } : undefined,
      unknown: (i.unknown ?? []).map((e) => ({ key: Buffer.from(e.key), value: Buffer.from(e.value) })),
    })),
    outputs: psbt.outputs.map((o) => ({
      ...o,
      script: Buffer.from(o.script),
      witnessScript: o.witnessScript ? Buffer.from(o.witnessScript) : undefined,
      unknown: (o.unknown ?? []).map((e) => ({ key: Buffer.from(e.key), value: Buffer.from(e.value) })),
    })),
    meta: psbt.meta,
    unknown: (psbt.unknown ?? []).map((e) => ({ key: Buffer.from(e.key), value: Buffer.from(e.value) })),
  };
}

export function addSignature(psbt, index, pubkey, derSignature) {
  need(Number.isInteger(index) && index >= 0 && index < psbt.inputs.length, `input index ${index} is out of range`);
  const inp = psbt.inputs[index];
  const pk = Buffer.isBuffer(pubkey) ? Buffer.from(pubkey) : Buffer.from(String(pubkey).trim(), 'hex');
  pubkeyToPoint(pk);
  const ms = parseMultisigScript(inp.witnessScript);
  need(ms.pubkeys.some((k) => k.equals(pk)), 'this public key is not part of the 2-of-2 witness script');
  need(!(inp.partialSigs ?? []).some((s) => s.pubkey.equals(pk)), 'this public key already signed this input');
  const der = Buffer.isBuffer(derSignature) ? Buffer.from(derSignature) : Buffer.from(String(derSignature).trim(), 'hex');
  const digest = bip143Sighash(psbt, index);
  let good = false;
  try { good = verifyDigest(pk, digest, der); } catch (e) { fail(`signature verification failed: ${e.message}`); }
  need(good, 'signature does not match this input, key and amount');
  const normalized = normalizeDerSignature(der);
  const next = clonePsbt(psbt);
  next.inputs[index].partialSigs.push({ pubkey: pk, signature: Buffer.concat([normalized, Buffer.from([SIGHASH_ALL])]) });
  return next;
}

// ===== 验证 =====
function checkInput(psbt, index, { requireSignatures = true } = {}) {
  const inp = psbt.inputs[index];
  const reasons = [];
  if (!inp.witnessUtxo) reasons.push('missing witness utxo (amount unknown)');
  if (!inp.witnessScript) reasons.push('missing witness script');
  if (inp.scriptSig && inp.scriptSig.length > 0) reasons.push('P2WSH input must have an empty scriptSig');
  let ms = null;
  if (inp.witnessScript) {
    try { ms = parseMultisigScript(inp.witnessScript); } catch (e) { reasons.push(e.message); }
  }
  if (ms && (ms.m !== 2 || ms.n !== 2)) reasons.push(`only 2-of-2 is supported (got ${ms.m}-of-${ms.n})`);
  if (ms && inp.witnessUtxo) {
    const want = Buffer.concat([Buffer.from([OP_0, 0x20]), sha256(inp.witnessScript)]);
    if (!inp.witnessUtxo.script.equals(want)) reasons.push('witness utxo script is not the P2WSH of this witness script');
  }
  const valid = new Set();
  let digest = null;
  if (ms && inp.witnessUtxo) {
    try { digest = bip143Sighash(psbt, index); } catch (e) { reasons.push(e.message); }
  }
  for (const sig of inp.partialSigs ?? []) {
    if (sig.signature.length < 2) { reasons.push('partial signature is empty'); continue; }
    const der = sig.signature.subarray(0, sig.signature.length - 1);
    const sighash = sig.signature[sig.signature.length - 1];
    if (sighash !== SIGHASH_ALL) { reasons.push(`unsupported sighash type ${sighash} (only SIGHASH_ALL)`); continue; }
    if (ms && !ms.pubkeys.some((k) => k.equals(sig.pubkey))) {
      reasons.push('a partial signature uses a key that is not in the witness script');
      continue;
    }
    if (!digest) continue;
    try {
      if (verifyDigest(sig.pubkey, digest, der)) valid.add(sig.pubkey.toString('hex'));
      else reasons.push('a partial signature is invalid for this transaction');
    } catch (e) {
      reasons.push(`signature verification failed: ${e.message}`);
    }
  }
  const required = 2;
  const satisfied = valid.size >= required;
  if (requireSignatures && !satisfied) reasons.push(`needs ${required} valid signatures, has ${valid.size}`);
  return { index, required, validSignatures: valid.size, satisfied, reasons };
}

export function verifyPsbt(psbt, { expect, requireSignatures = true } = {}) {
  const reasons = [];
  need(Array.isArray(psbt.inputs) && psbt.inputs.length > 0, 'PSBT has no inputs');
  need(Array.isArray(psbt.outputs) && psbt.outputs.length > 0, 'PSBT has no outputs');
  const inputs = psbt.inputs.map((_, i) => checkInput(psbt, i, { requireSignatures }));
  for (const r of inputs) reasons.push(...r.reasons.map((x) => `input ${r.index}: ${x}`));
  for (const out of psbt.outputs) {
    if (BigInt(out.value) < DUST_LIMIT) reasons.push(`output ${out.value} sat is below the ${DUST_LIMIT} sat dust limit`);
  }

  let totalIn = 0n;
  for (const inp of psbt.inputs) if (inp.witnessUtxo) totalIn += BigInt(inp.witnessUtxo.value);
  let totalOut = 0n;
  for (const out of psbt.outputs) totalOut += BigInt(out.value);
  const fee = totalIn - totalOut;
  if (fee < 0n) reasons.push(`outputs exceed inputs by ${(-fee).toString()} sat`);

  if (expect) {
    if (expect.feeSats != null && BigInt(expect.feeSats) !== fee) {
      reasons.push(`fee mismatch: expected ${expect.feeSats} sat, got ${fee.toString()} sat`);
    }
    if (Array.isArray(expect.outputs)) {
      for (const want of expect.outputs) {
        const value = BigInt(want.amount);
        let script;
        try { script = addressToScript(want.address, { network: expect.network ?? 'mainnet' }); }
        catch (e) { reasons.push(e.message); continue; }
        if (!psbt.outputs.some((o) => o.script.equals(script) && BigInt(o.value) === value)) {
          reasons.push(`missing expected output: ${want.amount} sat to ${want.address}`);
        }
      }
      if (expect.exactOutputs && psbt.outputs.length !== expect.outputs.length) {
        reasons.push(`expected exactly ${expect.outputs.length} output(s), got ${psbt.outputs.length}`);
      }
    }
  }

  return {
    ok: reasons.length === 0,
    reasons,
    inputs,
    totals: { in: totalIn.toString(), out: totalOut.toString(), fee: fee.toString() },
    unsignedTxid: reverse(dsha256(serializeTx(txParts(psbt)))).toString('hex'),
  };
}

// ===== 完成（产出可广播的 tx hex，但绝不广播）=====
export function finalizePsbt(psbt) {
  const report = verifyPsbt(psbt);
  if (!report.ok) throw new Error(`cannot finalize: ${report.reasons.join('; ')}`);
  const witnesses = psbt.inputs.map((inp, index) => {
    const ms = parseMultisigScript(inp.witnessScript);
    const byKey = new Map((inp.partialSigs ?? []).map((s) => [s.pubkey.toString('hex'), s.signature]));
    const ordered = ms.pubkeys.map((k) => byKey.get(k.toString('hex'))).filter(Boolean);
    if (ordered.length !== 2) throw new Error(`input ${index}: finalization needs both signatures in key order`);
    return [Buffer.alloc(0), ...ordered, inp.witnessScript];
  });
  const tx = { ...txParts(psbt), witnesses };
  const raw = serializeTx(tx, { witness: true });
  const stripped = serializeTx(txParts(psbt), { witness: false });
  const txid = reverse(dsha256(stripped)).toString('hex');
  const wtxid = reverse(dsha256(raw)).toString('hex');
  const weight = stripped.length * 3 + raw.length;
  return {
    txHex: raw.toString('hex'),
    txid,
    wtxid,
    size: raw.length,
    vsize: Math.ceil(weight / 4),
    weight,
    fee: report.totals.fee,
  };
}

// ===== 插件外观 =====
export function createBtcPsbt() {
  return {
    label: 'BTC 2-of-2 / PSBT（离线构造）',
    capabilities: () => ({
      readOnly: false,          // 它会构造交易，但不碰私钥、不广播
      holdsKeys: false,
      signs: false,
      broadcasts: false,
      movesFunds: false,        // 没有双方签名与外部广播，钱不会动
      requiresNetwork: false,
      networks: ['mainnet', 'testnet', 'regtest'],
      addressFormats: ['p2pkh', 'p2sh', 'p2wpkh', 'p2wsh', 'p2tr'],
      psbtVersion: 0,
      note: '只构造/验证/完成 PSBT；签名由持钥方完成，广播由外部钱包/节点完成。',
    }),
    createMultisig,
    buildPsbt,
    parsePsbt,
    serializePsbt,
    psbtToHex,
    psbtToBase64,
    bip143Preimage,
    bip143Sighash,
    addSignature,
    verifyPsbt,
    finalizePsbt,
    parseTransaction,
  };
}
