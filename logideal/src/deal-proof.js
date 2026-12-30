// LogiDeal v0.2 — 全链路成交证明包（Deal Proof v1）
//
// 在既有成交收据（logideal-deal-receipt@1）之外，额外携带发布（posted）与接单（accepted）
// 时被 clientSig / heroSig 签名的原始快照，以及放行轨道回执与正文绑定。任何第三方拿到证明包
// JSON 都可以离线复核：recordHash、公钥指纹、结算确认签名、clientSig、heroSig、快照一致性、
// rail release 回执与记录正文绑定。
//
// 不改卡片/信封/签名算法/recordHash/record 字段/钱包密钥格式/状态机；证明包只读、离线。
//
// 诚实边界：
//   - 证明包证明记录、签名、快照与回执之间的一致性和真实性；
//   - 不证明链上资产已经移动、不证明线下文件已交付、不替代对双方身份的信任；
//   - 快照里的 asset 可能包含本机随机文件基名（ref/keyRef），不含绝对路径、私钥、密钥内容或文件明文；
//   - 同机放行回执若没有 bodySha256（bodyBound=null），仍核对 rail/phase/dealId/amount/proof 结构。
import { createHash } from 'node:crypto';
import { VERSION } from './version.js';
import { dealSnapshot } from './deal.js';
import {
  DEAL_RECEIPT_SCHEMA, isRefundEligible, makeDealReceipt, verifyDealReceipt,
} from './deal-receipt.js';
import { checkReceipt } from './receipt.js';
import { publicKeyB64, publicKeyFromB64, readPeers } from './peer.js';
import { verifyWithKey } from './wallet.js';
import { canonicalize } from './canonical.js';
import { sameValue } from './value.js';
import { verifyVerdictChain } from './verdict-audit.js';

export const DEAL_PROOF_SCHEMA = 'logideal-deal-proof@1';

const sha256Hex = (s) => createHash('sha256').update(s).digest('hex');
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));

// 与 peer.js 的 cardAsset() 保持完全相同的字段顺序与筛选规则。
// 不改 peer.js；这里是离线重建「跨机接单快照」时用的纯函数镜像。
function cardAssetLikePeer(asset) {
  if (!asset) return null;
  const out = { kind: asset.kind, name: asset.name, sha256: asset.sha256, size: asset.size };
  for (const key of ['mime', 'mimeFrom', 'image', 'preview', 'claim']) {
    if (asset[key] != null) out[key] = clone(asset[key]);
  }
  if (asset.keyCommit) {
    out.crypto = asset.crypto;
    out.keyCommit = asset.keyCommit;
    if (asset.ciphertextSha256) out.ciphertextSha256 = asset.ciphertextSha256;
  }
  return out;
}

// 只比较公开资产字段，忽略本机私有定位与缩略图原始 base64 字节。
function publicAssetOf(asset) {
  if (!asset || typeof asset !== 'object' || Array.isArray(asset)) return asset;
  const out = {};
  for (const key of ['kind', 'name', 'sha256', 'size']) {
    if (asset[key] !== undefined) out[key] = asset[key];
  }
  for (const key of ['mime', 'mimeFrom', 'image', 'preview', 'claim']) {
    if (asset[key] != null) out[key] = clone(asset[key]);
  }
  // 公开承诺字段按“存在即比较”处理：任一侧缺失都算不一致，不能靠 keyCommit 的真假掩盖差异。
  for (const key of ['crypto', 'keyCommit', 'ciphertextSha256']) {
    if (asset[key] != null) out[key] = clone(asset[key]);
  }
  if (out.preview && typeof out.preview === 'object' && !Array.isArray(out.preview)) {
    delete out.preview.dataB64;
  }
  return out;
}

function samePublicAsset(a, b) {
  if (a == null && b == null) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return a === b;
  try {
    return canonicalize(publicAssetOf(a)) === canonicalize(publicAssetOf(b));
  } catch {
    return false;
  }
}

function stripSettleFields(record) {
  const rec = clone(record);
  delete rec.settleConfirmedSig;
  delete rec.real;
  delete rec.realLabel;
  return rec;
}

// 与 receipt.js 的 inferProof()/normalizeProof() 保持一致的只读推断：
// 新回执带 {type,value} 对象；旧回执可能只在顶层带 txid/sha256。这里只取类型，不重写校验。
function proofTypeOf(receipt) {
  const proof = receipt?.proof;
  if (proof == null) {
    if (typeof receipt?.txid === 'string' && /^[0-9a-f]{64}$/.test(receipt.txid.trim().toLowerCase())) return 'txid';
    if (typeof receipt?.sha256 === 'string' && /^[0-9a-f]{64}$/.test(receipt.sha256.trim().toLowerCase())) return 'sha256';
    return 'none';
  }
  if (typeof proof === 'string') {
    const v = proof.trim().toLowerCase();
    return /^[0-9a-f]{64}$/.test(v) ? 'sha256' : null;
  }
  if (typeof proof !== 'object' || Array.isArray(proof)) return null;
  const type = String(proof.type ?? '').trim().toLowerCase();
  if (type === 'none') return 'none';
  if (type !== 'sha256' && type !== 'txid') return null;
  const value = String(proof.value ?? '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(value) ? type : null;
}

function canon(v) {
  try {
    return canonicalize(v === undefined ? null : v);
  } catch {
    return null;
  }
}

function bindingErrors(snapshot, role, record, dealId) {
  const errs = [];
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    errs.push(`${role} snapshot is missing or not an object`);
    return errs;
  }
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    errs.push(`${role} snapshot cannot bind: receipt has no record object`);
    return errs;
  }
  const parties = Array.isArray(record.parties) ? record.parties : [];
  if (snapshot.id !== dealId) errs.push(`${role} snapshot deal id does not match the proof dealId`);
  if (snapshot.client !== parties[0]) errs.push(`${role} snapshot client does not match record.parties[0]`);
  if (role === 'posted') {
    if (snapshot.hero !== null) errs.push('posted snapshot hero must be null');
    if (snapshot.state !== 'posted') errs.push(`posted snapshot state is ${JSON.stringify(snapshot.state)}, expected "posted"`);
  } else {
    if (snapshot.hero !== parties[1]) errs.push(`${role} snapshot hero does not match record.parties[1]`);
    if (snapshot.state !== 'accepted') errs.push(`accepted snapshot state is ${JSON.stringify(snapshot.state)}, expected "accepted"`);
  }
  if (snapshot.title !== record.title) errs.push(`${role} snapshot title does not match record.title`);
  if (snapshot.faceValue !== record.faceValue) errs.push(`${role} snapshot faceValue does not match record.faceValue`);
  let valueOk = false;
  try {
    valueOk = sameValue(snapshot.value ?? null, record.value ?? null);
  } catch { /* invalid value */ }
  if (!valueOk) errs.push(`${role} snapshot value does not match record.value`);
  if (canon(snapshot.deadlines ?? null) !== canon(record.deadlines ?? null)) {
    errs.push(`${role} snapshot deadlines do not match record.deadlines`);
  }
  if (!!snapshot.test !== !!record.test) errs.push(`${role} snapshot test flag does not match record.test`);
  if ((snapshot.proto ?? 0) !== (record.proto ?? 0)) errs.push(`${role} snapshot proto does not match record.proto`);
  if ((snapshot.appVersion ?? null) !== (record.appVersion ?? null)) {
    errs.push(`${role} snapshot appVersion does not match record.appVersion`);
  }
  if (!samePublicAsset(snapshot.asset, record.asset)) {
    errs.push(`${role} snapshot asset does not match the public asset fields in record.asset`);
  }
  return errs;
}

function snapshotConsistencyErrors(posted, accepted) {
  const errs = [];
  if (!posted || typeof posted !== 'object' || !accepted || typeof accepted !== 'object') {
    errs.push('both contract snapshots must be objects to compare them');
    return errs;
  }
  const scalarFields = [
    'title', 'client', 'terms', 'timeoutSec', 'faceValue',
    'designatedHero', 'connector', 'test', 'proto', 'appVersion',
  ];
  const norm = (field, v) => {
    if (field === 'test') return !!v;
    if (field === 'proto') return v ?? 0;
    return v ?? null;
  };
  for (const field of scalarFields) {
    if (canon(norm(field, posted[field])) !== canon(norm(field, accepted[field]))) {
      errs.push(`contract snapshots disagree on ${field}`);
    }
  }
  if (canon(posted.deadlines ?? null) !== canon(accepted.deadlines ?? null)) {
    errs.push('contract snapshots disagree on deadlines');
  }
  let valuesAgree = false;
  try {
    valuesAgree = sameValue(posted.value ?? null, accepted.value ?? null);
  } catch { /* invalid value */ }
  if (!valuesAgree) errs.push('contract snapshots disagree on value');
  if (!samePublicAsset(posted.asset, accepted.asset)) {
    errs.push('contract snapshots disagree on public asset fields');
  }
  return errs;
}

// 构造证明包：先重建并验签发布/接单快照，只有验签通过的候选才写进 proof。
// release 分支保持既有形状与字节不变；交易失败（record.outcome='refund' 或旧版无 record 的失败单）
// 走 refund 证明包，不需要 release 回执。
export function makeDealProof({ deal, clientPublicKey, heroPublicKey, issuedAt }) {
  if (!deal || typeof deal !== 'object' || !deal.id) throw new Error('deal object is required');
  if (!deal.client || !deal.hero) throw new Error('deal must have both a client and a hero');
  if (deal.record) {
    if (typeof deal.record !== 'object' || Array.isArray(deal.record)) {
      throw new Error('deal has no settled record yet (only release or failed transaction settlements produce a full proof)');
    }
    if (!deal.recordHash) {
      throw new Error('deal has no settled recordHash yet (only release or failed transaction settlements produce a full proof)');
    }
    if (!deal.record.clientSig || !deal.record.heroSig) {
      throw new Error('deal record must carry both clientSig and heroSig for a full proof');
    }
    if (deal.record.outcome !== 'refund') {
      if (!deal.release || typeof deal.release !== 'object' || Array.isArray(deal.release)
        || !deal.release.receipt || typeof deal.release.receipt !== 'object' || Array.isArray(deal.release.receipt)) {
        throw new Error('deal has no settled release receipt to include in the full proof');
      }
      if (typeof deal.release.rail !== 'string' || !deal.release.rail.trim()) {
        throw new Error('deal release has no rail name to include in the full proof');
      }
    }
  }
  const receipt = makeDealReceipt({ deal, clientPublicKey, heroPublicKey, issuedAt });
  const refundMode = receipt.outcome === 'refund';
  const clientSig = refundMode ? receipt.record.clientSig : deal.record.clientSig;
  const heroSig = refundMode ? receipt.record.heroSig : deal.record.heroSig;
  if (!clientSig || !heroSig) {
    throw new Error('deal record must carry both clientSig and heroSig for a full proof');
  }

  // 1. 发布快照：clientSig 签的是发布时的完整 dealSnapshot（hero=null, state=posted）。
  const postedSnapshot = clone(dealSnapshot(deal));
  postedSnapshot.hero = null;
  postedSnapshot.state = 'posted';
  const clientKey = publicKeyFromB64(receipt.parties.client.publicKey);
  if (!verifyWithKey(clientKey, postedSnapshot, clientSig)) {
    throw new Error('cannot reconstruct the signed client posting snapshot (clientSig does not verify against this deal)');
  }

  // 2. 接单快照：同机流程签本机资产形状；跨机流程签 cardAsset 形状 + ref:null。
  const sameMachine = clone(dealSnapshot(deal));
  sameMachine.state = 'accepted';
  sameMachine.hero = deal.hero;
  const crossMachine = clone(sameMachine);
  crossMachine.asset = cardAssetLikePeer(deal.asset);
  if (crossMachine.asset) crossMachine.asset.ref = null;

  const heroKey = publicKeyFromB64(receipt.parties.hero.publicKey);
  let acceptedSnapshot;
  if (verifyWithKey(heroKey, sameMachine, heroSig)) {
    acceptedSnapshot = sameMachine;
  } else if (verifyWithKey(heroKey, crossMachine, heroSig)) {
    acceptedSnapshot = crossMachine;
  } else {
    throw new Error('cannot reconstruct the signed hero acceptance snapshot (heroSig does not verify against this deal)');
  }

  return {
    schema: DEAL_PROOF_SCHEMA,
    core: VERSION,
    issuedAt: receipt.issuedAt,
    dealId: deal.id,
    ...(refundMode ? { outcome: 'refund' } : {}),
    receipt,
    contract: {
      posted: {
        snapshot: postedSnapshot,
        sig: clientSig,
      },
      accepted: {
        snapshot: acceptedSnapshot,
        sig: heroSig,
      },
    },
    rail: refundMode
      ? {
        name: receipt.refund.rail ?? null,
        receipt: clone(receipt.refund.receipt ?? null),
      }
      : {
        name: deal.release.rail.trim(),
        receipt: clone(deal.release.receipt),
      },
  };
}

// 从 host 定位已结算放行单，仅 client 可导出完整证明包（跨机 hero 副本没有 client 发布时本机资产快照）。
export function exportDealProof({ host, callerWallet, dealId, peerHint = 'POST /peers' }) {
  if (!host || typeof host.locate !== 'function') throw new Error('wallet host is required');
  if (!callerWallet || !callerWallet.walletId) throw new Error('caller wallet is required');
  const callerId = callerWallet.walletId;
  const copies = host.locate(dealId);
  const loc = copies.find((c) => c.session.wallet.walletId === callerId)
    || copies.find((c) => c.isHome)
    || copies[0];
  const deal = loc.deal;
  if (callerId !== deal.client) {
    const err = new Error('forbidden: only the client wallet can export the full deal proof');
    err.status = 403;
    throw err;
  }
  if (!deal.record && !isRefundEligible(deal)) {
    throw new Error('deal has no settled record yet (only release settlements or failed transactions produce a full proof)');
  }
  const pubOf = (id) => {
    if (id === callerId) return publicKeyB64(callerWallet);
    const peer = readPeers(callerWallet)[id];
    if (peer?.publicKey) return peer.publicKey;
    try {
      const s = host.resolve(id);
      if (s?.wallet?.walletId === id) return publicKeyB64(s.wallet);
    } catch { /* peer not local and not in peers.json */ }
    throw new Error(`cannot export proof: no public key for ${id} on this machine; exchange pair cards first (${peerHint})`);
  };
  return makeDealProof({
    deal,
    clientPublicKey: pubOf(deal.client),
    heroPublicKey: pubOf(deal.hero),
  });
}

// 离线校验证明包；永不抛错（格式错也返回 result.ok=false + errors）。
export function verifyDealProof(input) {
  const errors = [];
  const result = {
    ok: false,
    schema: null,
    dealId: null,
    recordHash: null,
    receipt: null,
    authorityRevocations: null,
    refund: null,
    contract: {
      ok: false,
      clientSig: false,
      heroSig: false,
      bindings: { posted: false, accepted: false, consistent: false },
      errors: [],
    },
    rail: {
      ok: false,
      name: null,
      proofType: null,
      executable: false,
      bodySha256: null,
      bodyBound: null,
      errors: [],
    },
    errors,
    summary: null,
  };

  let proof;
  try {
    proof = typeof input === 'string' ? JSON.parse(input) : input;
  } catch {
    errors.push('deal proof is not valid JSON');
    result.receipt = verifyDealReceipt(null);
    return result;
  }
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    errors.push('deal proof must be a JSON object');
    result.receipt = verifyDealReceipt(proof);
    return result;
  }

  try {
  result.schema = proof.schema ?? null;
  result.dealId = proof.dealId ?? null;
  if (proof.schema !== DEAL_PROOF_SCHEMA) {
    errors.push(`unsupported deal proof schema: ${proof.schema ?? '(missing)'} (expected ${DEAL_PROOF_SCHEMA})`);
  }
  if (typeof proof.dealId !== 'string' || !proof.dealId.trim()) {
    errors.push('deal proof has no dealId');
  }
  const refundMode = proof.outcome === 'refund';
  if (proof.outcome !== undefined && !refundMode) {
    errors.push(`unsupported deal proof outcome: ${proof.outcome} (expected 'refund' for revocation/refund proofs)`);
  }
  const receiptInput = proof.receipt;
  const receiptResult = verifyDealReceipt(receiptInput);
  result.receipt = receiptResult;
  result.authorityRevocations = receiptResult.authorityRevocations ?? null;
  result.refund = receiptResult.refund ?? null;
  result.recordHash = receiptResult.recordHash ?? null;
  if (refundMode !== (receiptResult.refund != null)) {
    errors.push('proof outcome and receipt refund conclusion disagree');
  }
  if (receiptResult.dealId !== proof.dealId) {
    errors.push('proof dealId does not match receipt.dealId');
  }
  for (const e of receiptResult.errors) errors.push(`receipt: ${e}`);

  const receiptObj = receiptInput && typeof receiptInput === 'object' && !Array.isArray(receiptInput)
    ? receiptInput
    : null;
  const record = receiptObj && receiptObj.record && typeof receiptObj.record === 'object' && !Array.isArray(receiptObj.record)
    ? receiptObj.record
    : null;
  const parties = receiptObj && receiptObj.parties && typeof receiptObj.parties === 'object'
    ? receiptObj.parties
    : null;

  let clientKey = null;
  let heroKey = null;
  try { if (parties?.client?.publicKey) clientKey = publicKeyFromB64(parties.client.publicKey); } catch { /* invalid */ }
  try { if (parties?.hero?.publicKey) heroKey = publicKeyFromB64(parties.hero.publicKey); } catch { /* invalid */ }
  const contract = result.contract;
  if (!clientKey) contract.errors.push('missing or invalid client public key for clientSig verification');
  if (!heroKey) contract.errors.push('missing or invalid hero public key for heroSig verification');
  if (!record) contract.errors.push('receipt has no record object for snapshot binding');

  // ===== 发布快照 =====
  const postedPkg = proof.contract && typeof proof.contract === 'object' && !Array.isArray(proof.contract)
    ? proof.contract.posted
    : null;
  const posted = postedPkg && typeof postedPkg === 'object' && !Array.isArray(postedPkg) ? postedPkg : null;
  const postedSnapshot = posted?.snapshot;
  const postedSig = posted?.sig;
  if (!posted) {
    contract.errors.push('posted contract snapshot package is missing');
  } else {
    if (!postedSnapshot || typeof postedSnapshot !== 'object' || Array.isArray(postedSnapshot)) {
      contract.errors.push('posted snapshot is missing or not an object');
    }
    if (typeof postedSig !== 'string' || !postedSig) {
      contract.errors.push('posted signature is missing');
    } else if (record && postedSig !== record.clientSig) {
      contract.errors.push('posted signature does not match record.clientSig');
    }
    if (postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)
      && record && typeof record.clientSig === 'string' && typeof postedSig === 'string' && postedSig
      && clientKey) {
      if (postedSig === record.clientSig && verifyWithKey(clientKey, postedSnapshot, postedSig)) {
        contract.clientSig = true;
      } else if (postedSig === record.clientSig) {
        contract.errors.push('clientSig does not verify against the posted snapshot');
      }
    }
    if (record && postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)) {
      const bErrs = bindingErrors(postedSnapshot, 'posted', record, proof.dealId);
      for (const e of bErrs) contract.errors.push(e);
      if (contract.clientSig && bErrs.length === 0) contract.bindings.posted = true;
    }
  }

  // ===== 接单快照 =====
  const acceptedPkg = proof.contract && typeof proof.contract === 'object' && !Array.isArray(proof.contract)
    ? proof.contract.accepted
    : null;
  const accepted = acceptedPkg && typeof acceptedPkg === 'object' && !Array.isArray(acceptedPkg) ? acceptedPkg : null;
  const acceptedSnapshot = accepted?.snapshot;
  const acceptedSig = accepted?.sig;
  if (!accepted) {
    contract.errors.push('accepted contract snapshot package is missing');
  } else {
    if (!acceptedSnapshot || typeof acceptedSnapshot !== 'object' || Array.isArray(acceptedSnapshot)) {
      contract.errors.push('accepted snapshot is missing or not an object');
    }
    if (typeof acceptedSig !== 'string' || !acceptedSig) {
      contract.errors.push('accepted signature is missing');
    } else if (record && acceptedSig !== record.heroSig) {
      contract.errors.push('accepted signature does not match record.heroSig');
    }
    if (acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)
      && record && typeof record.heroSig === 'string' && typeof acceptedSig === 'string' && acceptedSig
      && heroKey) {
      if (acceptedSig === record.heroSig && verifyWithKey(heroKey, acceptedSnapshot, acceptedSig)) {
        contract.heroSig = true;
      } else if (acceptedSig === record.heroSig) {
        contract.errors.push('heroSig does not verify against the accepted snapshot');
      }
    }
    if (record && acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)) {
      const bErrs = bindingErrors(acceptedSnapshot, 'accepted', record, proof.dealId);
      for (const e of bErrs) contract.errors.push(e);
      if (contract.heroSig && bErrs.length === 0) contract.bindings.accepted = true;
    }
  }

  // ===== 两份已签快照的合同一致性 =====
  if (postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)
    && acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)) {
    const cErrs = snapshotConsistencyErrors(postedSnapshot, acceptedSnapshot);
    for (const e of cErrs) contract.errors.push(e);
    if (cErrs.length === 0) contract.bindings.consistent = true;
  }
  contract.ok = contract.errors.length === 0
    && contract.clientSig === true && contract.heroSig === true
    && contract.bindings.posted === true && contract.bindings.accepted === true
    && contract.bindings.consistent === true;

  // ===== 放行回执与正文绑定 =====
  const railPkg = proof.rail && typeof proof.rail === 'object' && !Array.isArray(proof.rail) ? proof.rail : null;
  const railName = railPkg && typeof railPkg.name === 'string' && railPkg.name.trim()
    ? railPkg.name
    : null;
  const railReceipt = railPkg && railPkg.receipt && typeof railPkg.receipt === 'object' && !Array.isArray(railPkg.receipt)
    ? railPkg.receipt
    : null;
  const rail = result.rail;
  rail.name = railName;
  rail.proofType = railReceipt ? proofTypeOf(railReceipt) : null;
  rail.executable = railReceipt?.executable === true;
  rail.bodySha256 = railReceipt?.bodySha256 ?? null;
  if (!railName) rail.errors.push('rail name is missing');
  if (!railReceipt) rail.errors.push('rail receipt is missing or not an object');

  if (railName && railReceipt) {
    if (refundMode) {
      // 撤销/退款证明包：核对 rail 退款回执与收据退款结论、记录正文的绑定（不走 release 的 checkReceipt）。
      if (receiptObj?.refund?.rail != null && railName !== receiptObj.refund.rail) {
        rail.errors.push('rail name does not match refund conclusion rail');
      }
      if (receiptObj?.refund?.receipt != null && canon(railReceipt) !== canon(receiptObj.refund.receipt)) {
        rail.errors.push('rail refund receipt does not match receipt.refund.receipt');
      }
      if (typeof railReceipt.kind !== 'string' || !/refund/i.test(railReceipt.kind)) {
        rail.errors.push('rail refund receipt kind does not indicate refund');
      }
      if (railReceipt.refundedTo != null && railReceipt.refundedTo !== receiptObj?.parties?.client?.walletId) {
        rail.errors.push('rail refund receipt refundedTo does not match client wallet');
      }
      if (railReceipt.sha256 != null && record?.asset?.sha256 != null && railReceipt.sha256 !== record.asset.sha256) {
        rail.errors.push('rail refund receipt sha256 does not match record.asset.sha256');
      }
      if (railReceipt.dealId != null && railReceipt.dealId !== proof.dealId) {
        rail.errors.push('rail refund receipt dealId does not match dealId');
      }
      if (railReceipt.recordHash != null && railReceipt.recordHash !== result.recordHash) {
        rail.errors.push('rail receipt recordHash does not match the deal recordHash');
      }
    } else {
      let expectedBodySha = null;
      if (record) {
        try {
          expectedBodySha = sha256Hex(canonicalize(stripSettleFields(record)));
        } catch { /* malformed record */ }
      }
      if (!record) {
        rail.errors.push('cannot verify rail receipt amount/body binding without a receipt record');
      }
      const receiptCheck = checkReceipt(railReceipt, {
        rail: railName,
        phase: 'release',
        dealId: typeof proof.dealId === 'string' && proof.dealId.trim() ? proof.dealId : '__missing_proof_dealId__',
        amount: record && record.payAmount != null ? String(record.payAmount) : '__missing_record_payAmount__',
      });
      for (const e of receiptCheck.errors) rail.errors.push(e);
      if (railReceipt.recordHash != null) {
        const expected = typeof result.recordHash === 'string' ? result.recordHash.trim().toLowerCase() : null;
        const claimed = String(railReceipt.recordHash).trim().toLowerCase();
        if (!expected || claimed !== expected) {
          rail.errors.push('rail receipt recordHash does not match the deal recordHash');
        }
      }
      if (railReceipt.bodySha256 != null) {
        const rawBody = String(railReceipt.bodySha256).trim().toLowerCase();
        if (/^[0-9a-f]{64}$/.test(rawBody) && expectedBodySha) {
          rail.bodyBound = rawBody === expectedBodySha;
          if (!rail.bodyBound) rail.errors.push('rail receipt is not bound to this record body (bodySha256 differs)');
        } else {
          rail.bodyBound = false;
          if (!expectedBodySha) rail.errors.push('cannot verify rail receipt body binding without a valid record');
          else rail.errors.push('rail receipt bodySha256 is not valid 64 hex chars');
        }
      } else {
        rail.bodyBound = null;
      }
    }
  }
  rail.ok = rail.errors.length === 0 && !!railName && !!railReceipt;

  for (const e of contract.errors) errors.push(`contract: ${e}`);
  for (const e of rail.errors) errors.push(`rail: ${e}`);

  result.ok = result.receipt.ok === true && contract.ok === true && rail.ok === true && errors.length === 0;
  if (result.receipt.summary) {
    result.summary = {
      ...result.receipt.summary,
      contract: { clientSig: contract.clientSig, heroSig: contract.heroSig },
      rail: {
        name: rail.name,
        proofType: rail.proofType,
        executable: rail.executable,
        bodyBound: rail.bodyBound,
      },
    };
  }
  return result;
  } catch (e) {
    errors.push(`deal proof verification failed: ${e.message || e}`);
    result.ok = false;
    return result;
  }
}

// ===== 裁决审计挂接（只新增导出；不改 DEAL_PROOF_SCHEMA / exportDealProof / verifyDealProof）=====
// 把裁决前输入 commit 与独立裁决收据作为附加字段挂到证明包旁，第三方可离线复算裁决链。
export function attachVerdictAudit(proof, { inputCommit, verdictReceipt }) {
  const base = typeof proof === 'string' ? JSON.parse(proof) : proof;
  if (!base || typeof base !== 'object' || Array.isArray(base)) throw new Error('proof must be a JSON object');
  return { ...base, verdictAudit: { inputCommit, verdictReceipt } };
}

// 接受挂接后的证明包或 verdictAudit 对象本身；语义同 verifyVerdictChain。
// opts 可继续透传执行侧校验结论 (executionVerification) 与撤销快照，供离线复算暴露执行侧否认。
export function verifyVerdictAudit(input, deal = null, opts = {}) {
  const audit = input?.verdictAudit ?? input;
  const args = {
    inputCommit: audit?.inputCommit,
    verdictReceipt: audit?.verdictReceipt,
    deal,
  };
  if (opts && opts.executionVerification !== undefined) args.executionVerification = opts.executionVerification;
  if (opts && opts.revocations !== undefined) args.revocations = opts.revocations;
  return verifyVerdictChain(args);
}
