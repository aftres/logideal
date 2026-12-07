// LogiDeal v0.1 — 钱包 = 账号 = 身份证（D-23：认钱包不认人）
// 新建钱包 = 独立账号：Ed25519 签名密钥（id.key）+ 独立数据目录（store.json/escrow//wallet.key/profile.json）
//   + 自己的交易记录；无角色（同一钱包既可挂任务也可接任务）。
// 删号 = 数据目录整体删除、记录全丢（本地主权，需确认词防误删）。
// 真实交易 = 双方钱包各自持有副本并双签（D-22：双签齐全才算"已核实"，见 deal.js）。
// walletId = 签名公钥指纹（sha256 前 16 hex 字符）——唯一性来自密钥对，不来自名字。
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync,
  sign as ed25519Sign, verify as ed25519Verify,
} from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { loadOrCreateWalletKey } from './escrow.js';
import { DealStore, postQuest, acceptQuest, submitEvidence, settleQuest, refundQuest } from './deal.js';
import { ConnectorRegistry } from './connector.js';

const WALLET_SCHEME = 'wallet-v1';

function walletsDir(root) {
  return join(root, 'wallets');
}

function dirOf(root, walletId) {
  return join(walletsDir(root), String(walletId));
}

function readProfile(dir) {
  return JSON.parse(readFileSync(join(dir, 'profile.json'), 'utf8'));
}

// 根配置（data/config.json）：只放跨钱包的设置。defaultWallet 必须显式记住——
// 不能再用「walletId 字典序第一」当默认，否则新建一个 ID 更小的钱包会悄悄换掉 AI 的身份。
function readRootConfig(root) {
  try { return JSON.parse(readFileSync(join(root, 'config.json'), 'utf8')) || {}; } catch { return {}; }
}

function writeRootConfig(root, patch) {
  mkdirSync(root, { recursive: true });
  const next = { ...readRootConfig(root), ...patch };
  writeFileSync(join(root, 'config.json'), JSON.stringify(next, null, 2));
  return next;
}

// ===== 建号：id.key（PEM 私钥）+ wallet.key（AES 封印密钥，走原 loadOrCreateWalletKey 逻辑）
//       + store.json 空壳 + escrow/ + profile.json =====
export function createWallet(root, name) {
  if (typeof name !== 'string' || name.trim() === '') throw new Error('wallet name must be a non-empty string');
  name = name.trim();
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  const walletId = createHash('sha256').update(pubDer).digest('hex').slice(0, 16); // 公钥指纹前 16 hex
  const dir = dirOf(root, walletId);
  if (existsSync(dir)) throw new Error(`wallet ${walletId} already exists (key collision, retry)`);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'id.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  mkdirSync(join(dir, 'escrow'), { recursive: true });
  writeFileSync(join(dir, 'store.json'), '{}\n');
  loadOrCreateWalletKey(dir); // 每钱包独立 AES-256 封印密钥
  const profile = { walletId, name, createdAt: new Date().toISOString(), defaultAdjudicator: 'mock', scheme: WALLET_SCHEME };
  writeFileSync(join(dir, 'profile.json'), JSON.stringify(profile, null, 2));
  // 第一个钱包自动成为默认；之后新建钱包绝不抢占默认身份（显式 POST /wallets/:id/default 才换）
  if (!readRootConfig(root).defaultWallet) writeRootConfig(root, { defaultWallet: walletId });
  return { root, dir, ...profile, privateKey, publicKey };
}

function loadWalletAt(root, dir) {
  try {
    const profile = readProfile(dir);
    const privateKey = createPrivateKey(readFileSync(join(dir, 'id.key'), 'utf8'));
    return { root, dir, ...profile, privateKey, publicKey: createPublicKey(privateKey) };
  } catch {
    return null; // 半成品/损坏目录跳过，不让 server 拒启
  }
}

// 列出本机全部钱包（按 walletId 字典序；默认身份由 config.json 的 defaultWallet 决定）
export function listWallets(root) {
  const base = walletsDir(root);
  if (!existsSync(base)) return [];
  return readdirSync(base)
    .map((id) => loadWalletAt(root, join(base, id)))
    .filter(Boolean)
    .sort((a, b) => (a.walletId < b.walletId ? -1 : 1));
}

// 解析钱包：walletId 精确匹配优先，其次按名字（无角色：名字只是标签）
export function getWallet(root, idOrName) {
  const all = listWallets(root);
  const w = all.find((x) => x.walletId === idOrName) || all.find((x) => x.name === idOrName);
  if (!w) throw new Error(`wallet not found: ${idOrName}`);
  return w;
}

export function defaultWallet(root) {
  const all = listWallets(root);
  if (!all.length) throw new Error('no wallet on this machine (create one first)');
  const saved = readRootConfig(root).defaultWallet;
  const hit = saved && all.find((w) => w.walletId === saved);
  if (hit) return hit;
  // 老数据没有 defaultWallet：只补一次（取当前第一个），之后不再随字典序漂移
  writeRootConfig(root, { defaultWallet: all[0].walletId });
  return all[0];
}

// 显式切换默认身份（AI/MCP 不传 wallet 时就用它）。返回切换后的钱包。
export function setDefaultWallet(root, idOrName) {
  const w = getWallet(root, idOrName);
  writeRootConfig(root, { defaultWallet: w.walletId });
  return w;
}

// 空机引导：一个钱包都没有时自动建第一个（默认名 "me"，不再是 "default"）。
// 名字只是标签，第一次进 UI 会引导用户改成自己的名字；walletId 终身不变。
export function ensureDefaultWallet(root) {
  const all = listWallets(root);
  if (!all.length) {
    const name = String(process.env.LOGIDEAL_FIRST_WALLET_NAME || '').trim() || 'me';
    return createWallet(root, name);
  }
  return defaultWallet(root);
}

// 删号：confirmName 必须 === 钱包名才删（防误删）；整体 rmSync = 记录全丢（D-23 本地主权）
export function deleteWallet(root, walletId, confirmName) {
  const dir = dirOf(root, walletId);
  if (!existsSync(dir)) throw new Error(`wallet not found: ${walletId}`);
  const profile = readProfile(dir);
  if (String(confirmName ?? '') !== profile.name) {
    throw new Error(`确认词不匹配：必须输入钱包名 "${profile.name}" 才能删除（防误删，记录全丢不可恢复）`);
  }
  rmSync(dir, { recursive: true, force: true });
  // 删掉的是默认身份 → 自动把默认切到剩下的第一个；全删光则清掉 defaultWallet
  const cfg = readRootConfig(root);
  if (cfg.defaultWallet === walletId) {
    const rest = listWallets(root);
    writeRootConfig(root, { defaultWallet: rest.length ? rest[0].walletId : '' });
  }
  return { deleted: true, walletId, name: profile.name };
}

// T9.1 改名：名字只是标签（D-23 认钱包不认人）——改名只写 profile.json，
// walletId / id.key / 全部历史签名不受影响（改名后旧签名仍验签通过）
export function renameWallet(root, walletId, newName) {
  if (typeof newName !== 'string' || newName.trim() === '') throw new Error('wallet name must be a non-empty string');
  const dir = dirOf(root, walletId);
  if (!existsSync(dir)) throw new Error(`wallet not found: ${walletId}`);
  const profile = readProfile(dir);
  profile.name = newName.trim();
  writeFileSync(join(dir, 'profile.json'), JSON.stringify(profile, null, 2));
  return { renamed: true, walletId, name: profile.name };
}

// ===== 签名/验签：payload 一律 JSON.stringify → sha256 → Ed25519 签名（规范化，跨实例可复算）=====
export function sign(wallet, payload) {
  const digest = createHash('sha256').update(JSON.stringify(payload)).digest();
  return ed25519Sign(null, digest, wallet.privateKey).toString('base64');
}

// 验签（跨实例）：按 walletId 找到本机该钱包目录，导出公钥复算；钱包已删 = 无法核实 = false
export function verify(root, walletId, payload, sig) {
  const dir = dirOf(root, walletId);
  if (!existsSync(dir)) return false;
  try {
    const pub = createPublicKey(createPrivateKey(readFileSync(join(dir, 'id.key'), 'utf8')));
    return verifyWithKey(pub, payload, sig);
  } catch {
    return false;
  }
}

// 手上已有 wallet 对象时直接用公钥验（结算层用，不再读盘）
export function verifyWithKey(publicKey, payload, sig) {
  try {
    const digest = createHash('sha256').update(JSON.stringify(payload)).digest();
    return ed25519Verify(null, digest, publicKey, Buffer.from(String(sig), 'base64'));
  } catch {
    return false;
  }
}

// walletId 短码（UI 展示用）
export function walletIdShort(walletId) {
  return String(walletId ?? '').slice(0, 8);
}

// 旧单钱包结构检测（T8.2：不迁移）——data 直挂 store.json 的旧布局仍在时给一句提示
export function legacyStructureNotice(root) {
  return existsSync(join(root, 'store.json')) && !existsSync(walletsDir(root))
    ? '检测到旧单钱包结构（data 直挂 store.json）：v0.1 不迁移，删除 data/ 目录即全新实例'
    : null;
}

// ===== 多钱包主机（REST/MCP 两个外壳共用，不复制逻辑）=====
// 所有 per-wallet 数据（store/escrow/connector 注册）按钱包实例化；
// 任务聚合 = 本机全部钱包任务（同一单在双方钱包各有副本，聚合按挂单方副本去重）。
export function openWalletHost(root) {
  const sessions = new Map(); // walletId -> { wallet, store, registry }

  function open(wallet) {
    let s = sessions.get(wallet.walletId);
    if (!s) {
      s = {
        wallet,
        store: new DealStore(wallet.dir),          // store.json 在钱包目录内
        registry: new ConnectorRegistry(wallet.dir), // connectors.json 同样 per-wallet
      };
      sessions.set(wallet.walletId, s);
    }
    s.wallet = wallet;
    return s;
  }

  function resolve(idOrName) {
    return open(idOrName ? getWallet(root, idOrName) : defaultWallet(root));
  }

  // 找到持有某单的全部钱包副本（home = 挂单方副本排前）
  function copies(id) {
    const out = [];
    for (const w of listWallets(root)) {
      const s = open(w);
      try {
        const deal = s.store.get(id);
        out.push({ session: s, deal, isHome: deal.client === w.walletId });
      } catch { /* 该钱包没有此单 */ }
    }
    return out.sort((a, b) => (b.isHome ? 1 : 0) - (a.isHome ? 1 : 0));
  }

  function locate(id) {
    const cs = copies(id);
    if (!cs.length) throw new Error(`deal not found: ${id}`);
    return cs;
  }

  // 任务版聚合：同一 deal 双方各持副本 → 只取挂单方（home）副本；挂单方已删号时回退镜像副本
  function aggregate() {
    const byId = new Map();
    for (const w of listWallets(root)) {
      for (const d of open(w).store.list()) {
        const prev = byId.get(d.id);
        const isHome = d.client === w.walletId;
        if (!prev || (isHome && !prev.isHome)) byId.set(d.id, { deal: d, wallet: w, isHome });
      }
    }
    return [...byId.values()].map(({ deal, wallet }) => ({ ...deal, wallet: wallet.walletId, walletName: wallet.name }));
  }

  // 信誉统计（D-22/D-23）：只统计已核实（real=true）且非测试的记录；待核实/测试一律不计入。
  // 同一 deal 双方各持一份副本 → 按 dealId 去重，一笔交易只计一次
  function reputation() {
    const rep = { verified: 0, pending: 0, test: 0 };
    const seen = new Set();
    for (const w of listWallets(root)) {
      for (const d of open(w).store.list()) {
        if (d.state !== 'settled' || !d.record || seen.has(d.id)) continue;
        seen.add(d.id);
        if (d.test || d.record.test) rep.test += 1;
        else if (d.record.real) rep.verified += 1;
        else rep.pending += 1;
      }
    }
    return rep;
  }

  return {
    root,
    list: () => listWallets(root),
    resolve,
    default: () => defaultWallet(root),
    setDefault: (idOrName) => setDefaultWallet(root, idOrName),
    ensureDefault: () => open(ensureDefaultWallet(root)),
    copies,
    locate,
    aggregate,
    reputation,
    create: (name) => open(createWallet(root, name)),
    remove: (walletId, confirmName) => deleteWallet(root, walletId, confirmName),
    // T9.1 改名：返回后 session 钱包对象在下次 resolve 时刷新（名字只是标签）
    rename: (walletId, newName) => {
      const r = renameWallet(root, walletId, newName);
      return open(getWallet(root, r.walletId));
    },
  };
}
