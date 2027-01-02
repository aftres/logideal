// LogiDeal v0.2 期一 — 双机互证（文件兜底 / R-v1）
// 目标：两台电脑零服务器、零共享目录，用「导出文本 → 微信/U盘 → 导入文本」把一单跑完，
// 双方各自得到一份 recordHash 相同、双签齐全的记录（I-17 自演防线的第一步）。
//
// 三条铁律：
//   1. 只收 peers.json 里登记过的钱包发来的卡片；发送方钱包必须与信封 from 一致，且用它自己的公钥验签。
//   2. 导入永远不触发结算。结算只能由当事方在本机发起（settleQuest）。
//   3. 跨机一律用 canonicalize 后再签（本地 sign() 依赖键顺序，跨机文本往返会变序）。
//
// 卡片一律套 envelope：{ schema, type, from, at, payload, sig }，sig = signCanonical(发送方钱包, payload)。
import { createHash, createPublicKey, sign as ed25519Sign, verify as ed25519Verify } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildRecord, normalizeDeadlines, activeAuthorityRevocations, checkAuthorityRevocationEntry,
  authorityRevocationPayload, authorityRevocationGateScope, syncMirrors,
  cardAsset, recordBody, recordBodyHash,
} from './deal.js';
import { sign as walletSign } from './wallet.js';
import { normalizeValue, sameValue } from './value.js';
import { checkReceipt, bindReceiptToBody } from './receipt.js';
import {
  railOnDealCardSync, railOnAcceptCardSync, railImportPresignSync, railSignRefundSync, railOnVerdictSync,
} from './rail.js';
import { AML_SYSTEM_PROMPT_SHA256 } from './adjudicator.js';
import { canonicalize } from './canonical.js';
import { identifyBuffer } from './identify.js';
import { VERSION, PROTO_VERSION, ENVELOPE_SCHEMA, compareVersions } from './version.js';
import { escrow, MAX_FILE_CARD_BYTES } from './escrow.js';
import {
  capsuleCommit, createCapsule, decryptCardPayload, encryptCardPayload, fileKeyAad,
  keyCommit, openCapsule, sha256Hex, x25519PublicFromB64,
} from './filekey.js';
import { readDealFileKey } from './deal-filekey.js';
import { releaseKey, activeKeyCustodianName } from './keycustody.js';
import { mailboxIdOf, transportPublicFromB64 } from './transport.js';

export const ENVELOPE_VERSION = ENVELOPE_SCHEMA;
export const CARD_PROTO_VERSION = PROTO_VERSION;
export const CARD_TYPES = ['pair-card', 'deal-card', 'accept-card', 'evidence-card', 'deliver-card', 'objection-card', 'verdict-card', 'confirm-card', 'coin-presign-card', 'file-card', 'revocation-card'];

const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const nowIso = () => new Date().toISOString();
const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(String(s), 'base64');

// ===== 公钥 / walletId =====
export function publicKeyB64(wallet) {
  return b64(wallet.publicKey.export({ type: 'spki', format: 'der' }));
}

export function publicKeyFromB64(s) {
  return createPublicKey({ key: unb64(s), format: 'der', type: 'spki' });
}

// walletId 定义与 wallet.js 一致：sha256(SPKI DER) 前 16 个 hex 字符
export function walletIdOfPublicKeyB64(pubB64) {
  return sha256(unb64(pubB64)).slice(0, 16);
}

// ===== 规范签名（跨机专用；不改 wallet.js 的旧 sign/verify，历史签名继续有效） =====
export function signCanonical(wallet, payload) {
  const digest = createHash('sha256').update(canonicalize(payload)).digest();
  return b64(ed25519Sign(null, digest, wallet.privateKey));
}

export function verifyCanonical(pubB64OrKey, payload, sig) {
  try {
    const key = typeof pubB64OrKey === 'string' ? publicKeyFromB64(pubB64OrKey) : pubB64OrKey;
    const digest = createHash('sha256').update(canonicalize(payload)).digest();
    return ed25519Verify(null, digest, key, unb64(sig));
  } catch {
    return false;
  }
}

// ===== peers.json（每钱包一份，放钱包目录内） =====
const peersFile = (wallet) => join(wallet.dir, 'peers.json');

export function readPeers(wallet) {
  try {
    if (!existsSync(peersFile(wallet))) return {};
    const raw = JSON.parse(readFileSync(peersFile(wallet), 'utf8'));
    return raw && typeof raw === 'object' ? raw : {};
  } catch {
    return {};
  }
}

function writePeers(wallet, peers) {
  writeFileSync(peersFile(wallet), JSON.stringify(peers, null, 2));
}

export function listPeers(wallet) {
  return Object.entries(readPeers(wallet)).map(([walletId, p]) => ({
    walletId, name: p.name, addedAt: p.addedAt, publicKey: p.publicKey,
    proto: p.proto ?? 0, core: p.core ?? null, // D-45：对面是什么版本，界面照实显示
    transport: p.transport ?? null, // T16.5：名片自带的收件通道（没有 = 旧名片，只能手传）
  }));
}

// ===== 信封 =====
// D-57：卡片可以带“这张单自己的版本”。旧单由新软件接手时，卡片仍按旧单的 proto/core 发，
// 旧机器才认得；新机器则接受“同版本或更旧”的卡。新单仍按当前版本发，旧机器会拒绝。
function peerPublicKey(wallet, to, strict = false) {
  if (!to) return null;
  if (typeof to === 'object' && to.publicKey) return to.publicKey; // 已加载的钱包对象
  const id = String(to).trim();
  const peer = readPeers(wallet)[id];
  if (!peer) {
    // 自动推导的收件方（同一台机器多钱包、尚未互认）没有公钥可用 → 退回明文，保持旧流程可用。
    // 只有调用方明确点名收件方（strict）却找不到名片时才报错，避免“以为加密了其实没有”。
    if (strict) throw new Error(`cannot encrypt for ${id}: exchange pair cards first (the recipient is not a recognised peer)`);
    return null;
  }
  return publicKeyFromB64(peer.publicKey);
}

// opts.to = 收件方 walletId 或钱包对象。给了就加密 payload；不给保持明文（旧卡/公开挂单兼容）。
// 加密后 payload = {enc:{...}}，签名仍覆盖 payload；收件方先验签、再解密。
export function makeEnvelope(wallet, type, payload, version = null, opts = {}) {
  if (!CARD_TYPES.includes(type)) throw new Error(`unknown card type: ${type}`);
  const at = nowIso();
  const recipient = peerPublicKey(wallet, opts.to, opts.strict === true);
  const body = recipient
    ? { enc: encryptCardPayload(recipient, payload, { type, from: wallet.walletId, at }) }
    : payload;
  return {
    schema: ENVELOPE_VERSION,
    proto: version?.proto ?? PROTO_VERSION,
    core: version?.core ?? VERSION,
    type,
    from: wallet.walletId,
    at,
    payload: body,
    sig: signCanonical(wallet, body),
  };
}

// 一张单自己的版本：创建时的 proto/appVersion。没有记录就退回当前版本。
function dealCardVersion(deal) {
  return {
    proto: Number.isInteger(deal?.proto) ? deal.proto : PROTO_VERSION,
    core: typeof deal?.appVersion === 'string' && deal.appVersion ? deal.appVersion : VERSION,
  };
}

// 收件方解析：opts.to 显式点名 → 严格（找不到名片就报错）；否则按业务对象自动推导，找不到就明文。
function cardRecipient(opts, counterparty) {
  const to = opts.to ?? (opts.encrypt ? counterparty : null);
  return { to, strict: opts.to != null };
}

// D-45 / D-57：新软件按 D-57 放行旧单卡片（同版本或更旧，接手旧单），旧软件不能读新卡（看不懂新规则）。
// envelope@0（旧协议信封）与新卡仍严格同版本：请双方都升级到同一版本并重新交换名片、重新导出卡片。
function assertSameVersion(env) {
  const schemaProto = Number(String(env.schema ?? '').match(/@(\d+)$/)?.[1]);
  if (env.schema !== ENVELOPE_VERSION) {
    if (!Number.isInteger(schemaProto) || schemaProto < PROTO_VERSION) {
      throw new Error(
        `这张卡来自旧版本（协议 ${Number.isInteger(schemaProto) ? schemaProto : '未知'}，当前协议 ${PROTO_VERSION}）。`
        + ' 旧版本的卡片不能直接用于新交易；请双方都升级到同一版本并重新交换名片、重新导出卡片。',
      );
    }
    throw new Error(
      `这张卡来自更新的版本（协议 ${schemaProto}，本机协议 ${PROTO_VERSION}）。`
      + ' 为了不拿旧规则去执行新规则下的单子，本机拒绝受理；请把本机也升级到同一版本。',
    );
  }
  if (!Number.isInteger(env.proto) || env.proto > PROTO_VERSION) {
    throw new Error(
      `卡片的协议号 ${env.proto ?? '缺失'} 比本机 ${PROTO_VERSION} 新，拒绝交易；请先升级到同一版本。`,
    );
  }
  if (typeof env.core !== 'string' || env.core === '') {
    throw new Error('卡片没有版本号，拒绝交易。');
  }
  if (compareVersions(env.core, VERSION) > 0) {
    throw new Error(
      `这张卡来自更新的版本（LogiDeal ${env.core}，本机 ${VERSION}）。`
      + ' 请先升级到同一版本，否则不能处理这张卡。',
    );
  }
  // D-57：同版本或更旧的旧单卡片允许（旧单由新软件接手，原签名与记录形状不变）；
  // 新单/新卡仍必须同版本，版本不一致一律拒绝，不拿旧规则执行新规则。
}

function parseCard(card) {
  const env = typeof card === 'string'
    ? JSON.parse(card)
    : (card && typeof card === 'object' ? JSON.parse(JSON.stringify(card)) : card);
  if (!env || typeof env !== 'object') throw new Error('card must be a JSON object or a JSON string');
  assertSameVersion(env);
  if (!CARD_TYPES.includes(env.type)) throw new Error(`unknown card type: ${env.type}`);
  if (typeof env.from !== 'string') throw new Error('card has no sender');
  if (typeof env.sig !== 'string') throw new Error('card is not signed');
  if (!env.payload || typeof env.payload !== 'object') throw new Error('card has no payload');
  return env;
}

// 卡片必须来自已互认的钱包，且由该钱包的私钥签名
function requirePeer(wallet, env) {
  const peers = readPeers(wallet);
  const peer = peers[env.from];
  if (!peer) {
    throw new Error(`sender ${env.from} is not a recognised peer on this wallet. Exchange pair cards first (POST /peers).`);
  }
  if (!verifyCanonical(peer.publicKey, env.payload, env.sig)) {
    throw new Error(`card from ${env.from} failed signature verification (tampered, or the sender's key changed).`);
  }
  // T16.0a：加密卡的签名覆盖密文；验签通过后才解密。解密失败 = 不是发给本钱包/被改过。
  if (env.payload && env.payload.enc) {
    try {
      env.payload = decryptCardPayload(wallet, env.payload.enc, { type: env.type, from: env.from, at: env.at });
    } catch {
      throw new Error('this encrypted card cannot be opened by this wallet (wrong recipient, tampered, or wrong card metadata)');
    }
    env.encrypted = true;
  }
  return peer;
}

// ===== 1. 名片（pair-card） =====
// T16.5：名片可以顺路带上「我的收件通道」。对方导入名片后不用再抄邀请码；
// 旧名片没有 transport 字段，仍按原样接收（只是还要手传卡片）。
export function makePairCard(wallet, opts = {}) {
  const payload = {
    walletId: wallet.walletId,
    name: wallet.name,
    publicKey: publicKeyB64(wallet),
    createdAt: wallet.createdAt || nowIso(),
  };
  const transport = normalizeCardTransport(opts.transport);
  if (transport) payload.transport = transport;
  return makeEnvelope(wallet, 'pair-card', payload);
}

// 名片里的通道是公开信息（收件地址），不是私钥。只接受我们认识的通道形状，
// 并且要求 mailboxId 真的由 pub 派生——防止有人把盒子引到别的邮筒。
function normalizeCardTransport(t) {
  if (!t) return null;
  if (typeof t !== 'object' || t.v !== 1) throw new Error('pair-card transport has an unsupported version');
  const kind = String(t.kind ?? '');
  if (kind === 'nostr') {
    const pub = String(t.pub ?? '');
    const mailboxId = String(t.mailboxId ?? '');
    if (!pub || !mailboxId) throw new Error('pair-card nostr transport is missing pub/mailboxId');
    if (mailboxIdOf(transportPublicFromB64(pub)) !== mailboxId) {
      throw new Error('pair-card transport mailbox does not match its public key');
    }
    const relays = [...new Set((Array.isArray(t.relays) ? t.relays : []).map(String).filter(Boolean))];
    return { v: 1, kind: 'nostr', pub, mailboxId, relays };
  }
  if (kind === 'folder') {
    const path = String(t.path ?? '').trim();
    const pub = String(t.pub ?? '');
    const mailboxId = String(t.mailboxId ?? '');
    if (!path) throw new Error('pair-card folder transport is missing its path');
    if (!pub || !mailboxId) throw new Error('pair-card folder transport is missing pub/mailboxId');
    if (mailboxIdOf(transportPublicFromB64(pub)) !== mailboxId) {
      throw new Error('pair-card transport mailbox does not match its public key');
    }
    return { v: 1, kind: 'folder', path, pub, mailboxId };
  }
  throw new Error(`pair-card transport kind is not supported here: ${kind || '(missing)'}`);
}

// 名片是唯一不需要「已互认」就能收的卡片：先验自签，再验 walletId 是否真是公钥指纹
export function addPeerFromCard(wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'pair-card') throw new Error(`expected a pair-card, got ${env.type}`);
  const p = env.payload;
  if (typeof p.publicKey !== 'string' || !p.publicKey) throw new Error('pair-card has no public key');
  const derived = walletIdOfPublicKeyB64(p.publicKey);
  if (derived !== p.walletId) throw new Error(`pair-card wallet id does not match its public key (claimed ${p.walletId}, derived ${derived})`);
  if (env.from !== p.walletId) throw new Error('pair-card sender does not match the wallet id it claims');
  if (!verifyCanonical(p.publicKey, p, env.sig)) throw new Error('pair-card self-signature is invalid');
  const incomingTransport = normalizeCardTransport(p.transport);
  const peers = readPeers(wallet);
  const existing = peers[p.walletId];
  if (existing && existing.publicKey !== p.publicKey) {
    throw new Error(`peer ${p.walletId} already exists with a different key. Refusing to overwrite: re-pair manually if this is expected.`);
  }
  const isNew = !existing;
  peers[p.walletId] = {
    name: String(p.name ?? '').slice(0, 100) || p.walletId,
    publicKey: p.publicKey,
    addedAt: existing?.addedAt || nowIso(),
    proto: env.proto,  // D-45：名片是版本的第一次对齐；不同代的名片直接进不来
    core: env.core,
  };
  // 新名片带通道就更新；旧名片没带就保留原来已知的通道。
  const transport = incomingTransport ?? existing?.transport ?? null;
  if (transport) peers[p.walletId].transport = transport;
  writePeers(wallet, peers);
  return { walletId: p.walletId, name: peers[p.walletId].name, isNew, transport };
}

// ===== 2. 任务卡片（deal-card） =====
// 记录正文里只保留公开资产字段：受托方本机没有密文，若把 A 的 ref/crypto 带进记录，两边
// buildRecord() 就会不一致 → recordHash 永远对不上。记录只证明「托管的是什么」，取钱另走 download。
// cardAsset / recordBody / recordBodyHash 的唯一实现在 deal.js（结算层也要用同一个正文哈希）。
const bodyRecord = recordBody;

export function makeDealCard(wallet, deal, opts = {}) {
  const payload = {
    id: deal.id,
    title: deal.title,
    client: deal.client,
    designatedHero: deal.designatedHero ?? null,
    terms: deal.terms ?? '',
    faceValue: deal.faceValue,
    value: deal.value ?? normalizeValue(null), // D-44：结构化面值（老单也补默认 file/1）
    timeoutSec: deal.timeoutSec,
    deadlines: deal.deadlines ?? null, // D-56：接单/交付/确认期随单走（老单为 null）
    asset: cardAsset(deal.asset), // 只传哈希与名字：密文、ref、密钥永不出本机
    coin: deal.coinSummary ?? null, // D-52：币类轨道的公开摘要（没有私钥）
    test: !!deal.test,
    rail: deal.rail ?? 'file', // D-40：受托方必须知道这单走哪条轨道（托管人是谁也要照实显示）
    connector: deal.connector ?? null,
    createdAt: deal.createdAt,
    clientSig: deal.clientSig ?? null, // 原样带过去，保证两边记录里的 clientSig 一致
  };
  // 指定受托方的单可以默认加密；公开挂单没有收件方，保持明文（名片/公告性质）。
  const to = opts.to ?? (opts.encrypt && deal.designatedHero ? deal.designatedHero : null);
  return makeEnvelope(wallet, 'deal-card', payload, dealCardVersion(deal), { to, strict: opts.to != null });
}

const sameCard = (a, b) => canonicalize(cardAsset(a)) === canonicalize(cardAsset(b));

// D-46：卡片可以带缩略图字节（dataB64）。收到后必须当场复算：
//   预览哈希、大小、原件绑定（sourceSha256）、真实格式与宽高，任何一项对不上就整卡拒收。
// 只带元数据、不带图的老卡/轻卡仍然收——它只声明「有过这张预览」，不声称自己带了图。
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
function verifyPreview(asset) {
  const p = asset?.preview;
  if (!p) return asset;
  if (p.derived !== true) throw new Error('preview must be marked as derived (it is not the original)');
  if (p.sourceSha256 !== asset.sha256) throw new Error('preview is not bound to this asset (sourceSha256 mismatch)');
  if (p.dataB64 == null) return asset; // 元数据卡：没有图可验，但绑定关系必须成立
  if (typeof p.dataB64 !== 'string' || !B64_RE.test(p.dataB64)) {
    throw new Error('preview.dataB64 is not valid base64');
  }
  const bytes = Buffer.from(p.dataB64, 'base64');
  if (bytes.length !== p.size) throw new Error('preview bytes do not match the declared size');
  if (createHash('sha256').update(bytes).digest('hex') !== p.sha256) {
    throw new Error('preview bytes do not match preview.sha256 (tampered)');
  }
  const info = identifyBuffer(bytes);
  if (info.mime !== p.mime) throw new Error('preview mime does not match its bytes');
  if (!info.image || info.image.width !== p.width || info.image.height !== p.height) {
    throw new Error('preview dimensions do not match its bytes');
  }
  return asset;
}

export function importDealCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'deal-card') throw new Error(`expected a deal-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  if (p.client !== env.from) throw new Error('deal-card client must be the sender');
  const incoming = p.asset ? verifyPreview(cardAsset(p.asset)) : null; // D-46：带图就当场验，验不过整卡拒收
  const existing = store.deals[p.id];
  if (existing) {
    if (existing.title === p.title && existing.client === p.client && sameCard(existing.asset, incoming)
      && sameValue(existing.value ?? null, p.value ?? null)) {
      return { deal: existing, skipped: true };
    }
    throw new Error(`deal ${p.id} already exists here with different content. Refusing to overwrite (conflict).`);
  }
  const deal = {
    id: p.id,
    title: p.title,
    client: p.client,
    hero: null,
    designatedHero: p.designatedHero ?? null,
    // 受托方本机没有原件密文：ref 置空是事实，不是 bug。钱始终留在委托方本机（v0.1 语义）。
    // 缩略图字节（若卡片带了）随 asset 保留，导入时已复算过哈希与绑定。
    asset: incoming ? { ...incoming, ref: null } : null,
    coinSummary: p.coin ?? null,
    faceValue: p.faceValue,
    value: normalizeValue(p.value ?? null), // D-44：结构化面值随卡到达；非法直接拒收
    terms: p.terms ?? '',
    timeoutSec: p.timeoutSec,
    // D-56：期限随卡到达；老卡没有 deadlines = 老流程。导入时允许截止时间已过（只读查看），
    // 但接单时 deal.js 会再次检查，过期单接不了。
    deadlines: p.deadlines ? normalizeDeadlines(p.deadlines, new Date(p.createdAt), { allowPast: true }) : null,
    acceptedAt: null,
    delivery: null,
    review: null,
    rail: p.rail || 'file', // 老卡没有 rail → 按 file（与 deal.js 的向后兼容规则一致）
    connector: p.connector ?? null,
    test: !!p.test,
    state: 'posted',
    evidence: [],
    verdict: null,
    createdAt: p.createdAt,
    proto: env.proto,      // D-45：这单是在哪个协议下创建的，跟着单子走
    appVersion: env.core,  // 具体构建版本（与本机不一致时，导入/交易都会被拒）
    clientSig: p.clientSig ?? null,
    peerCardSig: env.sig,
    log: [{ at: nowIso(), event: 'imported', by: env.from, sig: env.sig }],
  };
  if (deal.rail !== 'file' && deal.rail !== 'manual') {
    railOnDealCardSync(deal.rail, { deal, coin: p.coin ?? null, store });
  }
  store.deals[deal.id] = deal;
  store.persist();
  return { deal, skipped: false };
}

// ===== 3. 接单卡片（accept-card） =====
export function makeAcceptCard(wallet, deal, opts = {}) {
  return makeEnvelope(wallet, 'accept-card', {
    dealId: deal.id,
    hero: wallet.walletId,
    heroSig: deal.heroSig ?? null,
    coin: deal.coinSummary ?? null, // D-52：受托方的临时公钥 + 2-of-2 地址
    fileKeyPub: deal.fileKeyPub ?? null, // T16.0c：本单一次性 X25519 公钥（私钥不出受托方本机）
    at: nowIso(),
  }, dealCardVersion(deal), cardRecipient(opts, deal.client));
}

export function importAcceptCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'accept-card') throw new Error(`expected an accept-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  if (p.hero !== env.from) throw new Error('accept-card hero must be the sender');
  if (p.fileKeyPub != null) {
    try { x25519PublicFromB64(p.fileKeyPub); } catch { throw new Error('accept card carries an invalid file-key public key'); }
  }
  const d = store.get(p.dealId);
  if (d.client !== wallet.walletId) throw new Error('only the client can import an accept card for this deal');
  if (d.hero != null) {
    if (d.hero === p.hero) return { deal: d, skipped: true };
    throw new Error(`deal already accepted by ${d.hero}; refusing to replace the hero`);
  }
  if (d.state !== 'posted') throw new Error(`deal is ${d.state}, cannot accept`);
  // 重放防线（D-41）：这单被重开过（有人放弃），则**重开之前**签发的接单卡一律作废。
  // 卡片的 at 在签名载荷里，改不动；诚实方重新接单会生成更晚的新卡，自然通过。
  // 时钟偏得离谱会误拒——宁可误拒（人再发一张），不可误收（旧卡把人绑回来）。
  if (d.reopenedAt && !(typeof p.at === 'string' && p.at > d.reopenedAt)) {
    throw new Error(`this accept card was issued before the deal was reopened (${d.reopenedAt}). Ask the hero to issue a new accept card.`);
  }
  const reserved = d.designatedHero ?? null;
  if (reserved && reserved !== p.hero) throw new Error('deal was reserved for a different wallet');
  d.hero = p.hero;
  d.state = 'accepted';
  // D-52：让轨道校验受托方的公钥/地址是否真由双方公钥派生；校验失败 = 整卡拒收。
  try {
    if (d.rail !== 'file' && d.rail !== 'manual') {
      railOnAcceptCardSync(d.rail, { deal: d, coin: p.coin ?? null, store });
    }
  } catch (e) {
    d.hero = null;
    d.state = 'posted';
    throw e;
  }
  d.heroSig = p.heroSig ?? null;
  d.heroCardSig = env.sig;
  if (p.fileKeyPub != null) d.heroFileKeyPub = String(p.fileKeyPub);
  d.log.push({ at: p.at || env.at, event: 'accepted', by: p.hero, sig: env.sig });
  store.persist();
  return { deal: d, skipped: false };
}

// ===== 3b. 币类预签卡片（coin-presign-card，D-52）=====
// 委托方把「冻结的 UTXO + 退款 PSBT」交给受托方；受托方复算后签退款，回传同一张卡。
// 放行 PSBT 不在这里走：它只在裁决卡里交给受托方，裁决前受托方拿不到，不能提前取钱。
export function makeCoinPresignCard(wallet, deal, opts = {}) {
  if (!deal.coin?.refundPsbt && !deal.coin?.deposit?.length) {
    throw new Error('this deal has no coin refund PSBT to presign');
  }
  const other = wallet.walletId === deal.client ? deal.hero : deal.client;
  return makeEnvelope(wallet, 'coin-presign-card', {
    dealId: deal.id,
    by: wallet.walletId,
    coin: deal.coinSummary,
    refundPsbt: deal.coin.refundPsbt ?? null,
    at: nowIso(),
  }, dealCardVersion(deal), cardRecipient(opts, other));
}

export function importCoinPresignCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'coin-presign-card') throw new Error(`expected a coin-presign-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  if (p.by !== env.from) throw new Error('coin-presign-card author must be the sender');
  const d = store.get(p.dealId);
  if (!d.coin?.address) throw new Error('this deal has no 2-of-2 coin address');
  const railName = d.rail || 'file';
  if (env.from === d.client) {
    if (d.hero !== wallet.walletId) throw new Error('only the hero can sign this refund PSBT');
    railSignRefundSync(railName, { deal: d, store, coin: p.coin ?? null, refundPsbt: p.refundPsbt });
    d.log.push({ at: env.at, event: 'coin refund presigned (hero)', by: env.from });
    store.persist();
    return { deal: d, role: 'hero', card: makeCoinPresignCard(wallet, d) };
  }
  if (env.from === d.hero) {
    if (d.client !== wallet.walletId) throw new Error('only the client can import the hero refund signature');
    railImportPresignSync(railName, { deal: d, store, coin: p.coin ?? null, refundPsbt: p.refundPsbt });
    d.log.push({ at: env.at, event: 'coin refund signature imported (client)', by: env.from });
    store.persist();
    return { deal: d, role: 'client', card: null };
  }
  throw new Error('coin-presign-card sender is neither the client nor the hero of this deal');
}

// ===== 4. 证明卡片（evidence-card） =====
export function makeEvidenceCard(wallet, deal, content, opts = {}) {
  const other = wallet.walletId === deal.client ? deal.hero : deal.client;
  return makeEnvelope(wallet, 'evidence-card', {
    dealId: deal.id,
    by: wallet.walletId,
    at: nowIso(),
    content: String(content ?? ''),
  }, dealCardVersion(deal), cardRecipient(opts, other));
}

export function importEvidenceCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'evidence-card') throw new Error(`expected an evidence-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  if (p.by !== env.from) throw new Error('evidence-card author must be the sender');
  const d = store.get(p.dealId);
  if (p.by !== d.client && p.by !== d.hero) throw new Error('only a deal party can submit evidence');
  // 证据只在举证阶段收（D-41）：结算/失败之后记录已哈希锁定，再塞一条就等于让记录对不上。
  if (!['posted', 'accepted', 'adjudicating'].includes(d.state)) {
    throw new Error(`deal is ${d.state}, evidence is closed (a settled or failed record cannot take new evidence)`);
  }
  const dup = (d.evidence || []).some((e) => e.by === p.by && e.content === p.content && e.at === p.at);
  if (dup) return { deal: d, skipped: true };
  d.evidence = d.evidence || [];
  d.evidence.push({ by: p.by, at: p.at, content: p.content, cardSig: env.sig });
  d.log.push({ at: p.at || env.at, event: 'evidence', by: p.by, sig: env.sig });
  store.persist();
  return { deal: d, skipped: false };
}

// ===== 4b. 交付卡片 / 异议卡片（D-56）=====
// 交付卡：受托方点“已交付”后发给委托方，确认期从交付时刻开始。
// 异议卡：委托方在确认期内提出异议后发给受托方，单子转入复核。
export function makeDeliverCard(wallet, deal, opts = {}) {
  if (!deal.delivery || !deal.review) throw new Error('deal has no delivery yet (mark delivered first)');
  if (wallet.walletId !== deal.hero) throw new Error('only the hero can export a deliver card');
  return makeEnvelope(wallet, 'deliver-card', {
    dealId: deal.id,
    delivery: {
      at: deal.delivery.at,
      by: deal.delivery.by,
      note: deal.delivery.note ?? '',
    },
    review: {
      startedAt: deal.review.startedAt,
      deadline: deal.review.deadline,
    },
  }, dealCardVersion(deal), cardRecipient(opts, deal.client));
}

export function importDeliverCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'deliver-card') throw new Error(`expected a deliver-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  const d = store.get(p.dealId);
  if (env.from !== d.hero) throw new Error('only the hero can issue a deliver card for this deal');
  if (wallet.walletId !== d.client) throw new Error('only the client can import a deliver card');
  if (!d.deadlines) throw new Error('this deal has no deadlines (old flow)');
  if (d.state !== 'accepted') throw new Error(`deal is ${d.state}, cannot take a delivery`);
  if (d.delivery) return { deal: d, skipped: true }; // 同一张卡重复导入 = 幂等
  const at = String(p.delivery?.at ?? '');
  if (!Number.isFinite(Date.parse(at))) throw new Error('deliver card has no valid delivery time');
  if (p.delivery?.by !== d.hero) throw new Error('deliver card author does not match the deal hero');
  if (Date.parse(at) > Date.parse(d.deadlines.deliverBy)) {
    throw new Error('deliver card claims a delivery after the delivery deadline');
  }
  const expectedDeadline = new Date(Date.parse(at) + d.deadlines.reviewSec * 1000).toISOString();
  if (p.review?.startedAt !== at || p.review?.deadline !== expectedDeadline) {
    throw new Error('deliver card review window does not match the signed deadlines');
  }
  const note = String(p.delivery.note ?? '').slice(0, 2000);
  d.delivery = { at, by: d.hero, note };
  d.review = { startedAt: at, deadline: expectedDeadline, objection: null, autoReleasedAt: null };
  d.evidence = d.evidence || [];
  if (!d.evidence.some((e) => e.kind === 'delivery' && e.at === at && e.by === d.hero)) {
    d.evidence.push({ by: d.hero, at, content: note || '已交付（未附说明）', kind: 'delivery', cardSig: env.sig });
  }
  d.log.push({ at: env.at, event: 'delivered (peer)', by: env.from, sig: env.sig });
  store.persist();
  return { deal: d, skipped: false };
}

export function makeObjectionCard(wallet, deal, opts = {}) {
  if (!deal.review?.objection) throw new Error('deal has no objection yet');
  if (wallet.walletId !== deal.client) throw new Error('only the client can export an objection card');
  return makeEnvelope(wallet, 'objection-card', {
    dealId: deal.id,
    objection: {
      by: deal.review.objection.by,
      at: deal.review.objection.at,
      reason: deal.review.objection.reason,
      respondBy: deal.review.objection.respondBy,
    },
  }, dealCardVersion(deal), cardRecipient(opts, deal.hero));
}

export function importObjectionCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'objection-card') throw new Error(`expected an objection-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  const d = store.get(p.dealId);
  if (env.from !== d.client) throw new Error('only the client can issue an objection card');
  if (wallet.walletId !== d.hero) throw new Error('only the hero can import an objection card');
  if (!d.deadlines || !d.review) throw new Error('this deal has no review window');
  if (d.state !== 'accepted') throw new Error(`deal is ${d.state}, cannot take an objection`);
  if (d.review.objection) return { deal: d, skipped: true };
  const o = p.objection;
  if (o?.by !== d.client) throw new Error('objection author does not match the deal client');
  const at = String(o.at ?? '');
  if (!Number.isFinite(Date.parse(at))) throw new Error('objection card has no valid time');
  if (Date.parse(at) >= Date.parse(d.review.deadline)) {
    throw new Error('objection card was issued after the review window closed');
  }
  const expectedRespondBy = new Date(Date.parse(at) + d.deadlines.objectionSec * 1000).toISOString();
  if (o.respondBy !== expectedRespondBy) {
    throw new Error('objection card respond-by does not match the signed deadlines');
  }
  const reason = String(o.reason ?? '').trim();
  if (!reason) throw new Error('objection card has no reason');
  d.review.objection = { by: d.client, at, reason, respondBy: expectedRespondBy };
  d.state = 'adjudicating';
  d.evidence = d.evidence || [];
  d.evidence.push({ by: d.client, at, content: `异议：${reason}`, kind: 'objection', cardSig: env.sig });
  d.log.push({ at: env.at, event: 'objection (peer)', by: env.from, sig: env.sig });
  store.persist();
  return { deal: d, skipped: false };
}

// ===== 4c. 文件密文卡片（file-card，T16.0）=====
// 委托方把「用本单 K 加密后的文件密文」交给受托方；此时还没有 K，受托方拿到也打不开。
// 钥匙 K 只在裁决卡里用胶囊交付，做到「先给密文、后给钥匙」。
export function makeFileCard(wallet, deal, opts = {}) {
  if (wallet.walletId !== deal.client) throw new Error('only the client can export the file card');
  if (!deal.hero) throw new Error('the deal has no hero yet; accept it before sending the file');
  if (!deal.asset) throw new Error('this deal has no file asset');
  if (!deal.heroFileKeyPub) {
    throw new Error('the hero did not provide a per-deal file-key public key when accepting; accept again with the current build');
  }
  const out = escrow.exportCiphertext(wallet.dir, deal.asset);
  const payload = {
    dealId: deal.id,
    by: wallet.walletId,
    at: nowIso(),
    ciphertextB64: out.b64,
    ciphertextSha256: out.ciphertextSha256,
    plaintextSha256: out.plaintextSha256,
    keyCommit: out.keyCommit,
    crypto: out.crypto,
    name: out.name,
  };
  return makeEnvelope(wallet, 'file-card', payload, dealCardVersion(deal), cardRecipient(opts, deal.hero));
}

export function importFileCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'file-card') throw new Error(`expected a file-card, got ${env.type}`);
  requirePeer(wallet, env);
  const p = env.payload;
  if (p.by !== env.from) throw new Error('file-card author must be the sender');
  const d = store.get(p.dealId);
  if (d.client !== env.from) throw new Error('only the client can send the file card');
  if (wallet.walletId !== d.hero) throw new Error('only the hero can import the file card');
  if (d.asset?.keyCommit && p.keyCommit !== d.asset.keyCommit) {
    throw new Error('file card key commitment does not match the signed deal');
  }
  if (d.asset?.ciphertextSha256 && p.ciphertextSha256 !== d.asset.ciphertextSha256) {
    throw new Error('file card ciphertext commitment does not match the signed deal');
  }
  if (d.asset?.sha256 && p.plaintextSha256 && p.plaintextSha256 !== d.asset.sha256) {
    throw new Error('file card plaintext hash does not match the signed deal');
  }
  if (typeof p.ciphertextB64 !== 'string' || !B64_RE.test(p.ciphertextB64)) {
    throw new Error('file card ciphertext is not valid base64');
  }
  const bytes = Buffer.from(p.ciphertextB64, 'base64');
  if (bytes.length > MAX_FILE_CARD_BYTES) {
    throw new Error(`file card is too large (${bytes.length} bytes; max ${MAX_FILE_CARD_BYTES})`);
  }
  const hash = sha256Hex(bytes);
  if (p.ciphertextSha256 !== hash) throw new Error('file card ciphertext bytes do not match their declared sha256');
  if (d.asset?.peerRef && d.asset.ciphertextSha256 === hash) {
    return { deal: d, skipped: true };
  }
  const saved = escrow.importCiphertext(wallet.dir, p.name || 'file', bytes, {
    ciphertextSha256: p.ciphertextSha256,
    keyCommit: p.keyCommit,
  });
  d.asset = {
    ...(d.asset || {}),
    peerRef: saved.peerRef,
    ciphertextSha256: saved.ciphertextSha256,
  };
  d.log.push({ at: env.at, event: 'file ciphertext imported', by: env.from, sig: env.sig });
  store.persist();
  return { deal: d, skipped: false, ciphertextSha256: saved.ciphertextSha256 };
}

// ===== 4d. 授权撤销卡（revocation-card，v2.1 BUG-2）=====
// 跨机同步撤销条目，让两台机器 d.authorityRevocations / recordHash 不再分叉。
// 载荷扁平含撤销条目全部字段 + dealId + proto + core；信封由 signCanonical 签整个 payload。
// 条目 pub/sig（若有）沿用 deal.js 的固定 7 键 walletSign 口径，activeAuthorityRevocations 可直接验真。
export function makeRevocationCard(wallet, deal, opts = {}) {
  const version = dealCardVersion(deal);
  const src = opts.revocation ?? null;
  const by = wallet.walletId;
  if (by !== deal.client && by !== deal.hero) {
    throw new Error('only a deal party (client or hero wallet) can issue a revocation card');
  }
  const principal = src ? (src.principal ?? 'hero') : opts.principal;
  const agent = src ? src.agent : opts.agent;
  const at = src ? src.at : (opts.at ?? nowIso());
  const reason = src ? (src.reason ?? '') : String(opts.reason ?? '').trim().slice(0, 2000);
  const authorityRecordRef = src
    ? src.authorityRecordRef
    : (opts.authorityRecordRef ? String(opts.authorityRecordRef).trim().slice(0, 500) : '');
  const entry = {
    at,
    by,
    agent,
    principal,
    reason,
    ...(authorityRecordRef ? { authorityRecordRef } : {}),
  };
  const policy = checkAuthorityRevocationEntry(deal, entry);
  if (!policy.ok) throw new Error(policy.message);
  // 传完整条目时原样携带其 pub/sig（不伪造签名）；从 opts 直接造卡时用本钱包签名。
  const pub = src ? src.pub : publicKeyB64(wallet);
  const sig = src ? src.sig : walletSign(wallet, authorityRevocationPayload(deal.id, entry));
  const withSig = { ...entry, ...(pub ? { pub } : {}), ...(sig ? { sig } : {}) };
  const checked = checkAuthorityRevocationEntry(deal, withSig);
  if (!checked.ok) throw new Error(checked.message);
  const payload = {
    dealId: deal.id,
    proto: version.proto,
    core: version.core,
    ...withSig,
  };
  const other = by === deal.client ? deal.hero : deal.client;
  return makeEnvelope(wallet, 'revocation-card', payload, version, cardRecipient(opts, other));
}

export function importRevocationCard(store, wallet, card, opts = {}) {
  const env = parseCard(card);
  if (env.type !== 'revocation-card') throw new Error(`expected a revocation-card, got ${env.type}`);
  requirePeer(wallet, env); // 只收 peers.json 登记的钱包，且信封公钥验签通过
  const p = env.payload;
  if (p.by !== env.from) throw new Error('revocation-card author must be the sender');
  const d = store.get(p.dealId);
  const version = dealCardVersion(d);
  if (p.proto !== version.proto || p.core !== version.core) {
    throw new Error('revocation-card version does not match this deal');
  }
  if (!['accepted', 'adjudicating'].includes(d.state)) {
    throw new Error(`deal ${d.id} is ${d.state}; authority revocation needs an active deal`);
  }
  const entry = {
    at: p.at,
    by: p.by,
    agent: p.agent,
    ...(p.principal != null ? { principal: p.principal } : {}),
    ...(p.reason != null ? { reason: p.reason } : {}),
    ...(p.authorityRecordRef != null ? { authorityRecordRef: p.authorityRecordRef } : {}),
    ...(p.pub != null ? { pub: p.pub } : {}),
    ...(p.sig != null ? { sig: p.sig } : {}),
  };
  // 权限矩阵 + 严格 ISO 时间 + 理由长度 + 条目 pub/sig fail-closed 验签，与 deal.js 同一口径
  const checked = checkAuthorityRevocationEntry(d, entry);
  if (!checked.ok) throw new Error(`revocation-card rejected: ${checked.message}`);
  const principal = entry.principal ?? 'hero';
  const agent = String(entry.agent).trim();
  const active = activeAuthorityRevocations(d);
  if (active.some((r) => r.agent === agent && (r.principal ?? 'hero') === principal)) {
    return { deal: d, skipped: true }; // 幂等：同一 (agent, principal) 已存在则跳过，不改任何状态
  }
  if (!Array.isArray(d.authorityRevocations)) d.authorityRevocations = [];
  d.authorityRevocations.push(entry);
  d.log.push({
    at: env.at,
    event: 'authority revoked (peer)',
    by: env.from,
    agent,
    principal,
    gateScope: authorityRevocationGateScope(d, agent, principal),
    sig: env.sig,
    ...(entry.authorityRecordRef ? { authorityRecordRef: entry.authorityRecordRef } : {}),
  });
  syncMirrors(store, d, opts.mirrors ?? []);
  store.persist();
  return { deal: d, skipped: false };
}

// ===== 5/6. 裁决卡片 + 回执卡片（verdict-card / confirm-card） =====
// 为什么分两步：真实记录要双方各签一次。裁决方签「记录正文哈希」，受托方收到后对同一个哈希签，
// 再把回执发回。两边用同一套输入算出完全相同的 record，recordHash 才会一致。
export const bodyHash = (deal) => sha256(canonicalize(bodyRecord(deal)));
const confPayload = (dealId, hash) => ({ dealId, bodySha256: hash });

// 用两份确认签名组装最终记录（两机都调用这同一个函数 → 字节级一致）
export function composeRecord(deal, conf = {}) {
  const rec = bodyRecord(deal);
  const sigs = {};
  if (conf.client) sigs.client = conf.client;
  if (conf.hero) sigs.hero = conf.hero;
  rec.settleConfirmedSig = sigs;
  rec.real = !rec.test && !!(conf.client && conf.hero);
  rec.realLabel = rec.test ? '测试' : (rec.real ? '已核实' : '待对方核实');
  deal.record = rec;
  deal.recordHash = sha256(JSON.stringify({ record: rec, amlPromptSha256: AML_SYSTEM_PROMPT_SHA256 }));
  return rec;
}

export function makeVerdictCard(wallet, deal, opts = {}) {
  if (!deal.verdict) throw new Error('deal has no verdict yet (settle first)');
  if (deal.state !== 'settled') {
    // 退款单没有记录可签：只通报结果 + 轨道退款回执（收据必须跟结果一起走）
    return makeEnvelope(wallet, 'verdict-card', {
      dealId: deal.id, verdict: deal.verdict, record: null, refund: deal.refund ?? null,
    }, dealCardVersion(deal), cardRecipient(opts, deal.hero));
  }
  const hash = bodyHash(deal);
  const clientConf = signCanonical(wallet, confPayload(deal.id, hash));
  const existingHeroConf = deal.record?.settleConfirmedSig?.hero ?? null;
  composeRecord(deal, { client: clientConf, ...(existingHeroConf ? { hero: existingHeroConf } : {}) }); // 保留双方已确认签名，避免双端 recordHash 分叉
  // D-51：放行回执绑到记录正文哈希（签名前后不变），随裁决卡一起交给受托方。
  if (deal.release?.receipt) {
    deal.release = { ...deal.release, receipt: bindReceiptToBody(deal.release.receipt, hash) };
  }
  // T16.0b：文件钥匙 K 装进胶囊，只在放行裁决卡里交给受托方。
  // AAD 绑定本单 dealId / 委托方确认后的中间 recordHash（双方此时可独立复算一致）/ 收款方，胶囊搬去别的单就解不开。
  let fileKey = null;
  if (deal.asset?.keyCommit && deal.heroFileKeyPub && deal.hero && deal.asset?.tofu?.schema === 'logideal-tofu-key@3') {
    // Tofu v3: the anchor minted the one capsule when the verdict token was inserted; this machine
    // never holds K. If settlement did not produce the capsule, fail closed WITHOUT touching
    // escrow.exportKey (which would trip the guard and shatter the deal).
    if (!deal.keyRelease?.capsule) throw new Error('tofu v3: this deal has no anchor capsule yet (settlement did not insert a valid verdict)');
    fileKey = deal.keyRelease;
  } else if (deal.asset?.keyCommit && deal.heroFileKeyPub && deal.hero) {
    const rawKey = escrow.exportKey(wallet.dir, deal.asset);
    if (!rawKey) throw new Error('this machine no longer has the file key for this deal');
    if (keyCommit(rawKey) !== deal.asset.keyCommit) {
      throw new Error('local file key does not match the signed key commitment');
    }
    const bundle = (key) => {
      const capsule = createCapsule(
        x25519PublicFromB64(deal.heroFileKeyPub),
        key,
        fileKeyAad(deal.id, deal.recordHash, deal.hero),
      );
      return {
        capsule,
        capsuleCommit: capsuleCommit(capsule),
        keyCommit: keyCommit(key),
        ciphertextSha256: deal.asset.ciphertextSha256 ?? null,
        recordHash: deal.recordHash,
        payee: deal.hero,
      };
    };
    fileKey = bundle(rawKey);
    // composeRecord 会重算 recordHash：同步刷新结算时固化的 keyRelease，
    // 使仅带 keyRelease 的裁决卡与 p.fileKey 绑到同一个最终 recordHash（跨机不分叉）。
    if (deal.keyRelease) deal.keyRelease = bundle(rawKey);
  }
  // The card re-signs the client confirmation and recomposes the record, which changes
  // deal.record/recordHash. Persist it (explicit opts.store, or the non-enumerable store
  // back-reference attached by DealStore.get): otherwise the card would carry a recordHash that
  // differs from the one on disk (recordHash divergence after a restart).
  { const st = opts?.store ?? deal?.__store ?? null; if (st?.persist) st.persist(); }
  return makeEnvelope(wallet, 'verdict-card', {
    dealId: deal.id,
    verdict: deal.verdict,
    record: deal.record,
    recordHash: deal.recordHash,
    bodySha256: hash,
    clientConf,
    // D-40 / L3：放行回执随裁决走。轨道只在持有资产的那台机器上执行一次，
    // 收款方拿到的就是这张签名回执——不让收款方自己再调一次轨道（将来接真钱会双付）。
    release: deal.release ?? null,
    fileKey,
    keyRelease: deal.keyRelease ?? null,
  }, dealCardVersion(deal), cardRecipient(opts, deal.hero));
}

export function importVerdictCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'verdict-card') throw new Error(`expected a verdict-card, got ${env.type}`);
  const peer = requirePeer(wallet, env);
  const p = env.payload;
  const d = store.get(p.dealId);
  if (d.client !== env.from) throw new Error('only the client can issue a verdict card for this deal');
  const dealRail = d.rail || 'file';
  if (!p.record) {
    // 退款：必须带回轨道退款回执；没有回执的旧卡直接拒（fail-closed）
    if (!p.refund) throw new Error('verdict card carries no rail refund receipt (made by an older core). Ask the client to export a new one.');
    if (p.refund.rail !== dealRail) throw new Error(`refund receipt is for rail ${p.refund.rail}, but this deal runs on ${dealRail}`);
    const refundCheck = checkReceipt(p.refund.receipt, {
      rail: dealRail,
      phase: 'refund',
      dealId: d.id,
      amount: normalizeValue(d.value ?? null).amount,
    });
    if (!refundCheck.ok) throw new Error(`refund receipt is not valid: ${refundCheck.errors.join('; ')}`);
    d.verdict = p.verdict;
    d.refund = p.refund;
    d.state = 'failed';
    d.log.push({ at: env.at, event: 'verdict refund (peer)', by: env.from, rail: dealRail });
    store.persist();
    return { deal: d, needsConfirm: false };
  }
  const expected = sha256(canonicalize(bodyRecord({ ...d, verdict: p.verdict })));
  if (p.bodySha256 !== expected) throw new Error('verdict card does not match this copy of the deal (body hash differs)');
  // 与 makeVerdictCard 同口径：严格以裁决卡携带的 hero 确认签名为准（A 端权威状态），
  // 绝不混入 B 本地副本的旧签名，否则 probe.recordHash 会与胶囊绑定值分叉。
  const probeHeroConf = p.record?.settleConfirmedSig?.hero ?? null;
  if (!verifyCanonical(peer.publicKey, confPayload(p.dealId, p.bodySha256), p.clientConf)) {
    throw new Error('client confirmation signature is invalid');
  }
  // 放行：回执必须随卡到达，且必须是本单轨道产生的、写的是本单受托方。
  if (!p.release) throw new Error('verdict card carries no rail release receipt (made by an older core). Ask the client to export a new one.');
  if (p.release.rail !== dealRail) throw new Error(`release receipt is for rail ${p.release.rail}, but this deal runs on ${dealRail}`);
  const claimable = p.release.receipt?.claimableBy;
  if (claimable && d.hero && claimable !== d.hero) throw new Error('release receipt names a different payee than this deal');
  // D-51：回执必须绑定本单记录正文（bodySha256）、金额与轨道；否则一张别处的回执也能冒充本单的放行凭证。
  const probe = { ...d, verdict: p.verdict };
  composeRecord(probe, { client: p.clientConf, ...(probeHeroConf ? { hero: probeHeroConf } : {}) });
  const releaseCheck = checkReceipt(p.release.receipt, {
    rail: dealRail,
    phase: 'release',
    dealId: d.id,
    amount: probe.record.payAmount,
    bodySha256: expected,
  });
  if (!releaseCheck.ok) throw new Error(`release receipt is not valid: ${releaseCheck.errors.join('; ')}`);
  // T16.0b：放行卡必须把文件钥匙胶囊带来。胶囊可来自 p.fileKey（makeVerdictCard）、
  // p.keyRelease（裁决卡内联）或 d.keyRelease（结算时固化并镜像/记录同步），三者同口径严格验真。
  // 委托方此后删钱包/关机/拒发新卡，都不影响已裁决放行的受托方取件。
  let importedFileKey = null;
  const keySource = p.fileKey ?? p.keyRelease ?? d.keyRelease ?? null;
  if (keySource) {
    const fk = keySource;
    if (!d.asset?.keyCommit) throw new Error('verdict card carries a file-key capsule, but this deal has no file-key commitment');
    if (fk.payee !== d.hero) throw new Error('file-key capsule names a different payee');
    if (fk.keyCommit !== d.asset.keyCommit) throw new Error('file-key capsule key commitment does not match the signed deal');
    if (fk.ciphertextSha256 && d.asset.ciphertextSha256 && fk.ciphertextSha256 !== d.asset.ciphertextSha256) {
      throw new Error('file-key capsule ciphertext commitment does not match the signed deal');
    }
    // Tofu v3：锚在结算时一次性产出的胶囊绑定的是「记录正文哈希」bodySha256（= expected，
    // 确认签名进来前后稳定不变）；recordHash 会随 settleConfirmedSig 组装而变，不能拿来绑。
    // legacy / 其他胶囊仍绑定 probe.recordHash。
    if (d.asset?.tofu?.schema === 'logideal-tofu-key@3') {
      if (fk.recordHash !== expected) throw new Error('file-key capsule is bound to a different record body hash');
    } else if (fk.recordHash !== probe.recordHash) throw new Error('file-key capsule is bound to a different record hash');
    if (capsuleCommit(fk.capsule) !== fk.capsuleCommit) throw new Error('file-key capsule hash does not match its commitment');
    const local = readDealFileKey(wallet, d.id);
    if (!local) throw new Error('this machine does not have the one-time file key for this deal; accept the deal again with the current build');
    const raw = openCapsule(local.privateKey, fk.capsule, fileKeyAad(d.id, fk.recordHash, d.hero));
    if (keyCommit(raw) !== d.asset.keyCommit) throw new Error('file-key capsule opened to a key that does not match the deal');
    importedFileKey = raw;
  } else if (d.asset?.keyCommit && d.asset?.peerRef) {
    throw new Error('verdict card carries no file-key capsule, but this machine already holds the file ciphertext. Ask the client to export a new verdict card.');
  }
  // D-52：受托方在收下裁决卡时补上自己那一半签名，得到可广播的 tx hex（仍然不广播）。
  // 这一步失败 = 整卡拒收，deal 保持原状态，绝不留下“记录已结算、交易却没完成”的半成品。
  // 重复导入同一张裁决卡（用户丢了结果再贴一次）是幂等的：已经完成过就保留原来的 tx hex，
  // 不重复签名，也不把已产出的回执降级回 PSBT。
  let release = p.release;
  const alreadyFinalized = !!(d.coin?.releaseTxid && d.release?.receipt?.txHex);
  if (dealRail !== 'file' && dealRail !== 'manual' && !alreadyFinalized) {
    const out = railOnVerdictSync(dealRail, { deal: d, store, release: p.release });
    if (out?.release) release = out.release;
  } else if (alreadyFinalized) {
    release = d.release;
  }
  const existingHeroConf = d.record?.settleConfirmedSig?.hero ?? null;
  d.verdict = p.verdict;
  d.release = release;
  d.state = 'settled';
  d.peerClientConf = p.clientConf;
  if (!existingHeroConf) d.log.push({ at: env.at, event: 'verdict release (peer)', by: env.from });
  // 重复导入同一张裁决卡时保留已有的受托方确认签名，不能把已经双签 real=true 的记录打回未确认。
  composeRecord(d, existingHeroConf ? { client: p.clientConf, hero: existingHeroConf } : { client: p.clientConf });
  // 本机已有可用的 K 包封就不再重复导入；镜像同步可能带来对端的 keyRef 文件名（本机没有该文件），
  // 那种情况下必须把胶囊解出的 K 真正落到本机 keys/，否则受托方永远打不开密文。
  if (importedFileKey && !escrow.hasLocalKey(wallet.dir, d.asset)) {
    const saved = escrow.importKey(wallet.dir, d.asset, importedFileKey);
    // keyRef 是本机私有定位；cardAsset() 不把它放进记录，所以 recordHash 不受影响。
    d.asset = { ...d.asset, keyRef: saved.keyRef };
    d.log.push({ at: env.at, event: 'file key received', by: env.from });
  }
  store.persist();
  return { deal: d, needsConfirm: !existingHeroConf, bodySha256: p.bodySha256 };
}

export function makeConfirmCard(wallet, deal, opts = {}) {
  const hash = bodyHash(deal);
  const heroConf = signCanonical(wallet, confPayload(deal.id, hash));
  composeRecord(deal, { client: deal.peerClientConf, hero: heroConf });
  return makeEnvelope(wallet, 'confirm-card', {
    dealId: deal.id, bodySha256: hash, heroConf, recordHash: deal.recordHash,
    // D-52：受托方补签后已经知道放行交易的 txid；随确认卡带回，委托方才能独立做只读核验。
    coin: deal.coin?.releaseTxid ? { releaseTxid: deal.coin.releaseTxid } : null,
  }, dealCardVersion(deal), cardRecipient(opts, deal.client));
}

export function importConfirmCard(store, wallet, card) {
  const env = parseCard(card);
  if (env.type !== 'confirm-card') throw new Error(`expected a confirm-card, got ${env.type}`);
  const peer = requirePeer(wallet, env);
  const p = env.payload;
  const d = store.get(p.dealId);
  if (p.heroConf == null) throw new Error('confirm card has no hero confirmation');
  if (d.client !== wallet.walletId) throw new Error('only the client can import a confirm card');
  const hash = bodyHash(d);
  if (p.bodySha256 !== hash) throw new Error('confirm card does not match this copy of the deal (body hash differs)');
  if (!verifyCanonical(peer.publicKey, confPayload(p.dealId, hash), p.heroConf)) {
    throw new Error('hero confirmation signature is invalid');
  }
  // D-52：受托方带回的放行 txid 只是“他声称广播/准备好的那笔”；真正是否上链仍由
  // verify-execution 用只读观察者核对。这里只把它记下来，方便委托方发起核验。
  if (p.coin?.releaseTxid != null) {
    const txid = String(p.coin.releaseTxid).trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error('confirm card carries an invalid release txid');
    if (d.coin) d.coin = { ...d.coin, releaseTxid: txid };
  }
  const prevClient = d.record?.settleConfirmedSig?.client
    ?? signCanonical(wallet, confPayload(d.id, hash)); // 本机裁决方补签，保证双方记录同构
  // Compose and compare on a probe copy FIRST: a mismatching confirm card must leave the local
  // deal untouched (no record/recordHash mutation before the check — fail-closed, no half state).
  const probe = { ...d };
  composeRecord(probe, { client: prevClient, hero: p.heroConf });
  if (probe.recordHash !== p.recordHash) throw new Error('record hash mismatch after combining confirmations (the two sides disagree)');
  d.record = probe.record;
  d.recordHash = probe.recordHash;
  d.state = 'settled';
  d.log.push({ at: env.at, event: 'confirmed by hero', by: env.from, sig: p.heroConf });
  store.persist();
  return { deal: d, recordHash: d.recordHash, real: d.record.real };
}

// ===== 通用入口（T16.5）=====
// 传输层只知道「这是一张卡片」；这里按信封类型把它交给对应的导入函数。
// 返回形状统一成 { type, dealId?, recordHash?, real?, skipped?, peer? }，方便 API/UI 直接显示。
export function importCard(store, wallet, card) {
  const env = parseCard(card);
  switch (env.type) {
    case 'pair-card': {
      const r = addPeerFromCard(wallet, env);
      return { type: env.type, peer: r, skipped: !r.isNew };
    }
    case 'deal-card': {
      const r = importDealCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'accept-card': {
      const r = importAcceptCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'evidence-card': {
      const r = importEvidenceCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'deliver-card': {
      const r = importDeliverCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'objection-card': {
      const r = importObjectionCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'file-card': {
      const r = importFileCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'revocation-card': {
      const r = importRevocationCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, skipped: r.skipped };
    }
    case 'verdict-card': {
      const r = importVerdictCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, needsConfirm: !!r.needsConfirm, recordHash: r.deal.recordHash ?? null };
    }
    case 'confirm-card': {
      const r = importConfirmCard(store, wallet, env);
      return { type: env.type, dealId: r.deal.id, recordHash: r.recordHash, real: r.real };
    }
    case 'coin-presign-card': {
      const r = importCoinPresignCard(store, wallet, env);
      return {
        type: env.type, dealId: r.deal.id, role: r.role,
        card: r.card ? JSON.stringify(r.card) : null,
      };
    }
    default:
      throw new Error(`unknown card type: ${env.type}`);
  }
}

// ===== 可插拔钥匙托管接线辅助（规格2：只新增，不改 makeVerdictCard / importVerdictCard 默认流程）=====
// 默认 local 托管下，releaseVerdictFileKey 产出的 fileKey 与 makeVerdictCard 内联胶囊逐字段一致；
// 切换到独立托管后，K 由独立托管域独立产出，委托人钱包也可以完全不存在。

function assertCustodialFileKey(fk, deal) {
  if (!fk || typeof fk !== 'object') throw new Error('missing file-key capsule from key custodian');
  if (!deal?.asset?.keyCommit) throw new Error('deal has no file-key commitment');
  if (fk.payee !== deal.hero) throw new Error('key custodian file-key capsule names a different payee');
  if (fk.keyCommit !== deal.asset.keyCommit) throw new Error('key custodian file-key capsule key commitment does not match the signed deal');
  if (fk.ciphertextSha256 && deal.asset.ciphertextSha256 && fk.ciphertextSha256 !== deal.asset.ciphertextSha256) {
    throw new Error('key custodian file-key capsule ciphertext commitment does not match the signed deal');
  }
  if (!/^[0-9a-f]{64}$/.test(String(fk.recordHash ?? ''))) throw new Error('key custodian file-key capsule has an invalid record hash');
  if (deal.recordHash && fk.recordHash !== deal.recordHash) throw new Error('key custodian file-key capsule is bound to a different record hash');
  if (capsuleCommit(fk.capsule) !== fk.capsuleCommit) throw new Error('key custodian file-key capsule hash does not match its commitment');
  return fk;
}

/** 由当前生效的托管方为已裁决放行的单产出 fileKey 载荷（可直接进裁决卡或独立交付）。 */
export async function releaseVerdictFileKey(deal, opts = {}) {
  const { custodian, wallet, ...rest } = opts;
  const fileKey = await releaseKey({
    ...rest,
    deal,
    verdict: rest.verdict ?? deal?.verdict,
    root: rest.root ?? wallet?.dir,
    recipientPub: rest.recipientPub ?? deal?.heroFileKeyPub,
    recordHash: rest.recordHash ?? deal?.recordHash,
    payee: rest.payee ?? deal?.hero,
  }, custodian ?? activeKeyCustodianName());
  return assertCustodialFileKey(fileKey, deal);
}

/** 用托管方产出的 fileKey 组裁决卡（与 makeVerdictCard 默认载荷同构，供接线使用）。 */
export function makeCustodialVerdictCard(wallet, deal, fileKey, opts = {}) {
  if (!deal.verdict) throw new Error('deal has no verdict yet (settle first)');
  const version = dealCardVersion(deal);
  if (deal.state !== 'settled') {
    return makeEnvelope(wallet, 'verdict-card', {
      dealId: deal.id, verdict: deal.verdict, record: null, refund: deal.refund ?? null,
    }, version, cardRecipient(opts, deal.hero));
  }
  const hash = bodyHash(deal);
  const clientConf = signCanonical(wallet, confPayload(deal.id, hash));
  composeRecord(deal, { client: clientConf });
  if (deal.release?.receipt) {
    deal.release = { ...deal.release, receipt: bindReceiptToBody(deal.release.receipt, hash) };
  }
  const validated = deal.asset?.keyCommit && deal.heroFileKeyPub && deal.hero
    ? assertCustodialFileKey(fileKey, deal)
    : null;
  return makeEnvelope(wallet, 'verdict-card', {
    dealId: deal.id,
    verdict: deal.verdict,
    record: deal.record,
    recordHash: deal.recordHash,
    bodySha256: hash,
    clientConf,
    release: deal.release ?? null,
    fileKey: validated,
  }, version, cardRecipient(opts, deal.hero));
}

/** 受托方导入独立托管方直接交付的 K 胶囊（无需委托人在线/存活），验承诺后存本地 keys/。 */
export function importExternalFileKey(store, wallet, fileKey, opts = {}) {
  const dealId = String(opts.dealId ?? fileKey?.dealId ?? '');
  const d = store.get(dealId);
  if (!d) throw new Error(`unknown deal ${dealId}`);
  assertCustodialFileKey(fileKey, d);
  const local = readDealFileKey(wallet, d.id);
  if (!local) throw new Error('this machine does not have the one-time file key for this deal; accept the deal again with the current build');
  const raw = openCapsule(local.privateKey, fileKey.capsule, fileKeyAad(d.id, fileKey.recordHash, d.hero));
  if (keyCommit(raw) !== d.asset.keyCommit) throw new Error('external file-key capsule opened to a key that does not match the deal');
  const saved = escrow.importKey(wallet.dir, d.asset, raw);
  d.asset = { ...d.asset, keyRef: saved.keyRef };
  d.log.push({ at: nowIso(), event: 'file key received from key custodian', by: opts.custodian ?? 'independent' });
  store.persist();
  return { deal: d, rawKey: raw, keyRef: saved.keyRef };
}

