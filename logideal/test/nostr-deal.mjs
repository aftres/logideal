// 跨机整单（Nostr）：两个进程、各自的钱包与传输身份，卡片只走加密盒子。
//
// 客户端（委托方）：
//   node test/nostr-deal.mjs --role client --data <dir> --to <hero-invite>
// 受托方：
//   node test/nostr-deal.mjs --role hero   --data <dir> --to <client-invite>
// 本机自测（同一进程跑两边，仍然走真实公共中继）：
//   node test/nostr-deal.mjs --selftest --data <dir>
//
// 卡片内容不加密（明文卡片），外层传输盒端到端加密；这与「聊天里发明文卡」不同，
// 中继只看到盒子。文件卡本身仍然是密文 + 裁决卡里的钥匙胶囊，裁决前受托方打不开。
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  DealStore, createWallet, getWallet, listWallets,
  postQuest, acceptQuest, submitEvidence, settleQuest, escrow,
  makePairCard, addPeerFromCard, makeDealCard, importDealCard,
  makeAcceptCard, importAcceptCard, makeFileCard, importFileCard,
  makeEvidenceCard, importEvidenceCard, makeVerdictCard, importVerdictCard,
  makeConfirmCard, importConfirmCard, createDealFileKey,
} from '../src/index.js';
import {
  createTransportIdentity, exportTransportIdentity, importTransportIdentity,
  sealBox, openBox, transportPublicFromB64,
} from '../src/transport.js';
import {
  NOSTR_MAX_BOX_BYTES, nostrChannel, receiveBoxes, sendBox,
} from '../src/transports.js';
import { nostrSecretFromTransport } from '../src/nostr/event.js';
import { DEFAULT_RELAYS } from '../src/nostr/relay.js';
import { probeRelays } from '../src/nostr/relay-probe.js';

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 ? argv[i + 1] : undefined;
};
const has = (name) => argv.includes(`--${name}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const role = flag('role');
const timeoutMs = Number(flag('timeout') ?? 180_000);

function parseInvite(text) {
  const raw = String(text ?? '').trim().replace(/^logideal-nostr:\s*/i, '');
  let obj;
  try { obj = JSON.parse(raw); } catch {
    try { obj = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')); } catch {
      throw new Error('邀请码既不是 JSON 也不是 base64url');
    }
  }
  if (obj?.v !== 1 || !obj.pub || !obj.mailboxId) throw new Error('邀请码缺少 v/pub/mailboxId');
  return {
    v: 1,
    pub: String(obj.pub),
    mailboxId: String(obj.mailboxId),
    relays: Array.isArray(obj.relays) && obj.relays.length ? obj.relays.map(String) : [...DEFAULT_RELAYS],
  };
}

function ensureWallet(root, name) {
  const found = listWallets(root).find((w) => w.name === name);
  return found ?? createWallet(root, name);
}

async function makeSide({ root, name, peer }) {
  root = resolve(root);
  const idPath = join(root, 'transport', 'identity.json');
  let saved = null;
  if (existsSync(idPath)) {
    try { saved = JSON.parse(readFileSync(idPath, 'utf8')); } catch { saved = null; }
  }
  const identity = saved?.privateKeyPem ? importTransportIdentity(saved) : createTransportIdentity();
  let relays = Array.isArray(saved?.relays) ? saved.relays.map(String).filter(Boolean) : [];
  if (!relays.length) {
    const p = await probeRelays(undefined, 3000);
    relays = p.working.length ? p.working : [...DEFAULT_RELAYS];
  }
  if (!saved) {
    mkdirSync(join(root, 'transport'), { recursive: true });
    writeFileSync(idPath, JSON.stringify({
      ...exportTransportIdentity(identity), createdAt: new Date().toISOString(), relays,
    }, null, 2), { mode: 0o600 });
  }
  const wallet = ensureWallet(root, name);
  return {
    root,
    name,
    wallet,
    store: new DealStore(wallet.dir),
    identity,
    peer,
    myInvite: { v: 1, pub: identity.pub, mailboxId: identity.mailboxId, relays },
    myChannel: nostrChannel(identity.mailboxId, relays),
    secret: nostrSecretFromTransport(identity).toString('hex'),
    seen: new Set(),
    pending: new Map(),
  };
}

function inviteLine(side) {
  return `logideal-nostr:${Buffer.from(JSON.stringify(side.myInvite)).toString('base64url')}`;
}

async function sendCard(side, card) {
  if (!side.peer) throw new Error('还没有对方的邀请码');
  const text = typeof card === 'string' ? card : JSON.stringify(card);
  const type = JSON.parse(text).type;
  const box = sealBox(transportPublicFromB64(side.peer.pub), Buffer.from(text), side.peer.mailboxId);
  if (box.length > NOSTR_MAX_BOX_BYTES) {
    throw new Error(`${type} 的盒子 ${box.length} 字节，超过 Nostr 的 ${NOSTR_MAX_BOX_BYTES}`);
  }
  const out = await sendBox({
    channel: nostrChannel(side.peer.mailboxId, side.peer.relays),
    secret: side.secret,
    box,
  });
  console.log(`  -> ${type}  ${box.length} B  event ${out.ref.slice(0, 12)}…`);
  return out.ref;
}

async function nextCard(side, type) {
  const queued = side.pending.get(type);
  if (queued?.length) return queued.shift();
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    let out;
    try {
      out = await receiveBoxes({ channel: side.myChannel, secret: side.secret });
    } catch (e) {
      lastError = e;
      await sleep(3000);
      continue;
    }
    for (const m of out.messages) {
      if (side.seen.has(m.ref)) continue;
      side.seen.add(m.ref);
      let text;
      try { text = openBox(side.identity, m.box, side.identity.mailboxId).toString('utf8'); } catch { continue; }
      let env;
      try { env = JSON.parse(text); } catch { continue; }
      if (!env?.type) continue;
      if (env.type === type) return { env, text, ref: m.ref };
      const list = side.pending.get(env.type) ?? [];
      list.push({ env, text, ref: m.ref });
      side.pending.set(env.type, list);
    }
    await sleep(3000);
  }
  throw new Error(`等待 ${type} 超时${lastError ? `（${lastError.message}）` : ''}`);
}

async function runClient(side) {
  const { wallet, store } = side;
  console.log(`[client] 钱包 ${wallet.name} ${wallet.walletId}`);
  console.log(`[client] 我的邀请码 ${inviteLine(side)}`);

  console.log('[client] 1/7 发名片');
  await sendCard(side, makePairCard(wallet));
  const pair = await nextCard(side, 'pair-card');
  addPeerFromCard(wallet, pair.text);
  console.log(`[client] 已互认：${pair.env.from}`);

  const assetPath = resolve(flag('file') ?? join(side.root, 'asset.txt'));
  if (!existsSync(assetPath)) {
    writeFileSync(assetPath, `LOGIDEAL-CROSS-MACHINE-${randomBytes(4).toString('hex').toUpperCase()}\n${new Date().toISOString()}\n`);
  }
  const secretText = readFileSync(assetPath, 'utf8').split(/\r?\n/)[0];
  const deal = await postQuest(store, {
    client: wallet.walletId,
    title: flag('title') ?? '跨机验收：一份小文件',
    terms: '文件送达并经裁决后，受托方可取件；取到的第一行就是验收口令。',
    faceValue: '1 图片币',
    filePath: assetPath,
    signer: wallet,
  });
  console.log(`[client] 2/7 已挂单 ${deal.id}（文件 ${readFileSync(assetPath).length} B）`);
  await sendCard(side, makeDealCard(wallet, deal));

  console.log('[client] 3/7 等接单卡');
  const accept = await nextCard(side, 'accept-card');
  importAcceptCard(store, wallet, accept.text);
  console.log('[client] 受托方已接单');

  console.log('[client] 4/7 发文件卡（密文，裁决前打不开）');
  await sendCard(side, makeFileCard(wallet, store.get(deal.id)));

  console.log('[client] 5/7 等证明卡');
  const evidence = await nextCard(side, 'evidence-card');
  importEvidenceCard(store, wallet, evidence.text);
  console.log('[client] 证明已入库');

  console.log('[client] 6/7 裁决放行');
  await settleQuest(store, deal.id, 'manual', {
    party: wallet.walletId,
    outcome: 'release',
    reason: '跨机验收：文件已按约定送达',
    signers: {},
  });
  const verdict = makeVerdictCard(wallet, store.get(deal.id));
  store.persist();
  await sendCard(side, verdict);

  console.log('[client] 7/7 等确认卡');
  const confirm = await nextCard(side, 'confirm-card');
  importConfirmCard(store, wallet, confirm.text);

  const final = store.get(deal.id);
  assert.equal(final.state, 'settled');
  assert.equal(final.record.real, true, '两端都确认后 real 必须为 true');
  console.log(`[client] DEAL ${deal.id}`);
  console.log(`[client] SECRET ${secretText}`);
  console.log(`[client] RECORD_HASH ${final.recordHash}`);
  console.log(`[client] REAL ${final.record.real}`);
  return deal.id;
}

async function runHero(side) {
  const { wallet, store } = side;
  console.log(`[hero] 钱包 ${wallet.name} ${wallet.walletId}`);
  console.log(`[hero] 我的邀请码 ${inviteLine(side)}`);

  console.log('[hero] 1/7 等名片');
  const pair = await nextCard(side, 'pair-card');
  addPeerFromCard(wallet, pair.text);
  await sendCard(side, makePairCard(wallet));
  console.log(`[hero] 已互认：${pair.env.from}`);

  console.log('[hero] 2/7 等委托卡');
  const dealCard = await nextCard(side, 'deal-card');
  importDealCard(store, wallet, dealCard.text);
  const id = dealCard.env.payload.id;
  console.log(`[hero] 接单 ${id}`);

  const fileKeyPub = createDealFileKey(wallet, id);
  acceptQuest(store, id, wallet.walletId, { signer: wallet, fileKeyPub });
  await sendCard(side, makeAcceptCard(wallet, store.get(id)));
  console.log('[hero] 3/7 已接单并发出接单卡');

  console.log('[hero] 4/7 等文件卡');
  const fileCard = await nextCard(side, 'file-card');
  importFileCard(store, wallet, fileCard.text);
  assert.throws(() => escrow.decryptToBuffer(wallet.dir, store.get(id).asset), '裁决前不应能解密');
  console.log('[hero] 密文已存，裁决前解密被正确拒绝');

  const evidenceText = '跨机验收：已收到密文，等待裁决后取件。';
  submitEvidence(store, id, wallet.walletId, evidenceText, { signer: wallet });
  await sendCard(side, makeEvidenceCard(wallet, store.get(id), evidenceText));
  console.log('[hero] 5/7 已交证明');

  console.log('[hero] 6/7 等裁决卡');
  const verdict = await nextCard(side, 'verdict-card');
  importVerdictCard(store, wallet, verdict.text);
  const deal = store.get(id);
  const plain = escrow.decryptToBuffer(wallet.dir, deal.asset);
  const sha = createHash('sha256').update(plain).digest('hex');
  assert.equal(sha, deal.asset.sha256, '解出的字节必须与卡片钉住的哈希一致');
  writeFileSync(join(side.root, 'received.txt'), plain);
  const secretText = plain.toString('utf8').split(/\r?\n/)[0];
  console.log(`[hero] 已解出文件：${secretText}`);

  const confirm = makeConfirmCard(wallet, deal);
  store.persist();
  await sendCard(side, confirm);
  console.log('[hero] 7/7 已发确认卡');

  const final = store.get(id);
  assert.equal(final.record.real, true, '两端都确认后 real 必须为 true');
  console.log(`[hero] DEAL ${id}`);
  console.log(`[hero] RECORD_HASH ${final.recordHash}`);
  console.log(`[hero] REAL ${final.record.real}`);
  console.log(`[hero] RECEIVED ${secretText}`);
  return id;
}

if (has('selftest')) {
  const base = resolve(flag('data') ?? '.demo/nostr-deal');
  const a = await makeSide({ root: join(base, 'alice'), name: 'alice', peer: null });
  const b = await makeSide({ root: join(base, 'bob'), name: 'bob', peer: null });
  a.peer = b.myInvite;
  b.peer = a.myInvite;
  console.log(`alice invite ${inviteLine(a)}`);
  console.log(`bob   invite ${inviteLine(b)}`);
  const [idA, idB] = await Promise.all([runClient(a), runHero(b)]);
  assert.equal(idA, idB, '两端处理的是同一单');
  const da = a.store.get(idA);
  const db = b.store.get(idB);
  assert.equal(da.recordHash, db.recordHash, '两端 recordHash 必须一致');
  console.log(`SELFTEST OK recordHash=${da.recordHash}`);
} else {
  if (role !== 'client' && role !== 'hero') {
    console.error('用法：--role client|hero --data <dir> --to <invite>，或 --selftest --data <dir>');
    process.exit(1);
  }
  const peer = parseInvite(flag('to'));
  const root = resolve(flag('data') ?? (role === 'client' ? '.demo/alice' : '.demo/bob'));
  const side = await makeSide({ root, name: flag('wallet') ?? (role === 'client' ? 'alice' : 'bob'), peer });
  if (role === 'client') await runClient(side);
  else await runHero(side);
}
