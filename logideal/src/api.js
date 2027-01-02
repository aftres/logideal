// LogiDeal v0.1 — minimal HTTP API（极简 API，零依赖，node:http）
// 面向 opencode/外部 AI Agent 的机读接口：全部 JSON，无需界面即可完成一笔委托
// D-23 账户层：钱包 = 账号 = 身份证。startApi({root}) 下管理多钱包（data/wallets/<walletId>/）；
// 请求可选参数 wallet（walletId 或名字）选择"以哪个钱包操作"，缺省 = config.json 里显式记住的默认钱包。
// 任务版 = 本机全部钱包任务聚合；真实交易双方钱包各持副本并双签（deal.js 落地）。
import { createServer } from 'node:http';
import { postQuest, acceptQuest, relinquishQuest, revokeAgentAuthority, authorityRevocationGateScope, submitEvidence, settleQuest, refundQuest, fundQuest, verifyRailExecution, askHearing, answerHearing, expireHearing, hearingOpenRound, hearingRoundsUsed, HEARING_MAX_ROUNDS, HEARING_MAX_QUESTIONS, HEARING_ANSWER_MS, deliverQuest, objectQuest, autoConfirmQuest, deadlineStatus, reissueFailedQuest, failurePrompt, selectExecutorQuest, rejectExecutorQuest, applyDealExecutorPlugin, applyDealDeliverablePlugin } from './deal.js';
import {
  listExecutorPlugins, activeExecutorPluginName, setActiveExecutorPlugin,
  registerExecutorPlugin, getExecutorPlugin, removeExecutorPlugin,
  disableExecutorPlugin, enableExecutorPlugin, loadExecutorPlugin,
} from './executors.js';
import {
  listDeliverablePlugins, activeDeliverablePluginName, setActiveDeliverablePlugin,
  removeDeliverablePlugin, disableDeliverablePlugin, enableDeliverablePlugin,
  loadDeliverablePlugin, getDeliverablePlugin,
} from './deliverables.js';
import { localCrackingRisk, futureTopologyBoundaries } from './risk.js';
import {
  ensureAiAdjudicator, effectiveAiSettings, callOpenAICompatible, readLocalConfig,
  DRAFT_SYSTEM_PROMPT, parseDraftRefusal,
  JUDGE_SYSTEM_PROMPT_VERSION, DRAFT_SYSTEM_PROMPT_VERSION, AML_SYSTEM_PROMPT_VERSION,
} from './adjudicator.js';
import { escrow } from './escrow.js';
import { tofuUnwrapEnvelopeForDelivery } from './tofu.js';
import { judgeFromEnv } from './tofu3-judge.js';
import {
  listKeyCustodians, activeKeyCustodianName, setActiveKeyCustodian,
  registerKeyCustodian, getKeyCustodian,
} from './keycustody.js';
import {
  listAuthorityProviders, activeAuthorityProviderName, setActiveAuthorityProvider,
  registerAuthorityProvider, loadAuthorityPlugin,
} from './authority.js';
import { verifyVerdictChain } from './verdict-audit.js';
import { listCryptos, activeCryptoName, setActiveCrypto } from './crypto.js';
import { listRails, getRail } from './rail.js';
import { listTransports, effectiveTransportSettings, probeRelay } from './transports.js';
import { listObservers, verifyPayment as verifyChainPayment, verifyAddressProof as verifyChainAddressProof, buildAddressChallenge as buildChainChallenge } from './observer.js';
import { openWalletHost, walletIdShort, legacyStructureNotice, renameWallet } from './wallet.js';
import {
  makePairCard, addPeerFromCard, listPeers, readPeers,
  makeDealCard, importDealCard, makeAcceptCard, importAcceptCard,
  makeEvidenceCard, importEvidenceCard, makeVerdictCard, importVerdictCard,
  makeDeliverCard, importDeliverCard, makeObjectionCard, importObjectionCard,
  makeConfirmCard, importConfirmCard, makeCoinPresignCard, importCoinPresignCard,
  makeFileCard, importFileCard,
  importRevocationCard,
} from './peer.js';
import { exportDealReceipt, verifyDealReceipt } from './deal-receipt.js';
import { exportDealProof, verifyDealProof } from './deal-proof.js';
import { createDealFileKey } from './deal-filekey.js';
import {
  courierInvite, courierStatus, ensureCourier, inviteLine, loadCourier, setCourierRelays,
  pullAllInboxes, pullCards, pushCardToPeer, watchInboxes,
} from './courier.js';
import { encodePairToken, decodePairInput, isPairToken, encodeTaskToken, decodeTaskInput, isTaskToken } from './paircode.js';
import { armDeal, dispatchArmedForPeer } from './tasks.js';
import { DEFAULT_RELAYS } from './nostr/relay.js';
import { probeRelays } from './nostr/relay-probe.js';
import { VERSION, PROTO_VERSION } from './version.js';
import { readFile, writeFile, unlink } from 'node:fs/promises';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join, dirname, relative, isAbsolute, extname, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';

// T4.1：静态托管 ui/（仅 GET、仅本机；路径严格限定在 ui/ 目录内，防穿越）
const UI_DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'ui');
const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

export function startApi({ port = 8787, root, home, runOpencode, opencodeProbe } = {}) {
  root ||= 'data'; // 缺省 root 兜底（相对当前工作目录）——不传 root 也能启动（双保险，防其他调用方）
  const ocHome = String(home || process.env.USERPROFILE || process.env.HOME || '').trim(); // T11.7：全局 opencode 配置定位（opts.home 仅测试注入）
  const runOpencodeFn = runOpencode || defaultRunOpencode; // T11.7：可注入执行器（测试假实现，不烧真实额度）
  const probeFn = opencodeProbe; // T11.8：可注入版本探测（测试不真调 opencode CLI）；缺省 = 真实探测
  const host = openWalletHost(root);
  host.ensureDefault(); // 空机自动建第一个钱包（默认名 "me"；第一次进 UI 会引导改名）
  ensureAiAdjudicator(root); // T9.3：env > config.json 合并后注册 'ai'（有 key 才注册）
  // T16.9：常驻收件监听（文件夹 fs.watch / Nostr 持久订阅）。通道身份未建立或
  // 传输不支持 watch 时保持未启动，30 秒轮询兜底仍在。
  let courierWatcher = null;
  // v0.2.6：任何钱包收到新名片（或重发的名片）后，让已备好任务码的钱包把对应
  // 任务卡自动推给这个新对端；解析失败不影响收件本身。
  const onPeerImported = async ({ card, peerId }) => {
    const id = String(peerId ?? '').trim();
    if (!id) return [];
    let peerCard = card;
    if (typeof peerCard === 'string') {
      try { peerCard = JSON.parse(peerCard); } catch { return []; }
    }
    if (!peerCard || typeof peerCard !== 'object') return [];
    try {
      return await dispatchArmedForPeer({ root, host, peerId: id, peerCard });
    } catch {
      return [];
    }
  };
  // v0.2.7：委托方收到接单卡后自动把加密文件卡推给受托方（先密文、后裁决钥匙胶囊）。
  // 不改卡片格式/签名；失败不记已发送，下一次拉取/定时扫描会重试。
  // v0.2.8：委托方收到交付卡后，若该单是立即放行（reviewSec=0），马上由委托方软件
  // 自动确认并推送裁决/钥匙胶囊；自定义确认期则交给定时器到期处理。
  const onCardImported = async ({ result }) => {
    if (!result || !result.dealId) return null;
    if (result.type === 'accept-card') {
      try { return await autoSendFileForDeal(result.dealId); } catch { return null; }
    }
    if (result.type === 'deliver-card') {
      try { return await enforceDeadlines({ dealId: result.dealId }); } catch { return null; }
    }
    return null;
  };
  const ensureWatch = () => {
    if (courierWatcher) return courierWatcher;
    if (!loadCourier(root)) return null;
    try {
      courierWatcher = watchInboxes({ root, host, onPeer: onPeerImported, onCard: onCardImported });
    } catch {
      courierWatcher = null;
    }
    return courierWatcher;
  };
  const watchStatus = () => (courierWatcher ? courierWatcher.status() : { active: false, startedAt: null, channels: [] });
  const isFirstRun = () => host.list().length === 0 || (!readLocalConfig(root).onboarded && host.list().length <= 1);

  // 发起方优先定位：caller 的副本优先（先写发起方、再写对方），否则退回挂单方副本
  function locateForCaller(id, callerWalletId) {
    const copies = host.locate(id);
    const primary = copies.find((c) => c.session.wallet.walletId === callerWalletId)
      || copies.find((c) => c.isHome)
      || copies[0];
    const mirrors = copies.filter((c) => c !== primary).map((c) => c.session.store);
    return { primary, mirrors, deal: primary.deal };
  }

  // 双方钱包会话（结算双签需要双方密钥）。**跨机时必须容忍对方不在本机**：
  // 委托方在自己机器上放行时，本机没有受托方钱包；受托方在自己机器上退款时，本机没有委托方钱包。
  // 缺哪一方，就把哪一方的签名留空，由之后的裁决卡/回执卡补齐（record.real 此时为 false）。
  function partySessions(d) {
    const find = (id) => { try { return id ? host.resolve(id) : null; } catch { return null; } };
    return { client: find(d.client), hero: find(d.hero) };
  }

  // Tofu v3: the experimental REST shell has no external adjudicator service; when the deployment
  // points LOGIDEAL_TOFU3_JUDGE_DIR at the judge directory, settle/auto-confirm pass that signer
  // to the core (missing/invalid signer stays fail-closed — it never settles without a capsule).
  function tofuJudgeFor(deal) {
    if (deal?.asset?.tofu?.schema !== 'logideal-tofu-key@3') return null;
    return judgeFromEnv();
  }

  // T16.5：卡片默认推给对面。没有对面/对面名片没带通道 = 只返回卡片文本，
  // 不拦导出（旧流程“复制文本再手传”仍然可用）。
  function counterpartyOf(deal, kind, walletId, to) {
    if (to) return String(to);
    if (kind === 'deal') return deal.designatedHero || null;
    if (walletId === deal.client) return deal.hero || null;
    if (walletId === deal.hero) return deal.client || null;
    return null;
  }

  // 自动推送时把卡片加密给真正的收件方。只有已经互认（拿到对方名片）才加密；
  // 否则保持旧行为（明文卡片随外层密封盒走），绝不因为缺名片而拦下本机动作。
  function pushCardOpts(wallet, deal, kind, walletId, to) {
    const target = counterpartyOf(deal, kind, walletId, to);
    if (!target) return {};
    return readPeers(wallet)[target] ? { to: target } : {};
  }

  async function tryPushCard(wallet, deal, kind, card, to) {    const target = counterpartyOf(deal, kind, wallet.walletId, to);
    if (!target) return { ok: false, skipped: true, reason: 'no recipient (open deal or no counterparty yet)' };
    // 同一台机器上的对方副本已经由 mirrors 同步；再走公网通道只会慢且重复。
    try {
      if (host.resolve(target)) {
        return { ok: false, skipped: true, to: target, reason: 'recipient is on this machine (already synced)' };
      }
    } catch { /* not local → push over the channel */ }
    try {
      return await pushCardToPeer({ root, wallet, to: target, card });
    } catch (e) {
      return { ok: false, to: target, error: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
    }
  }

  // v0.2.7：自动发送密文文件卡。只读本机委托方副本，用既有 makeFileCard /
  // importFileCard 规则（加密、哈希承诺、签名都不变），并记录本地已发送凭据以免重复推送。
  const fileCardSentPath = (wallet) => join(wallet.dir, 'filecards-sent.json');
  function readFileCardSent(wallet) {
    try {
      if (!existsSync(fileCardSentPath(wallet))) return {};
      const raw = JSON.parse(readFileSync(fileCardSentPath(wallet), 'utf8'));
      return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    } catch {
      return {};
    }
  }
  function writeFileCardSent(wallet, data) {
    try {
      mkdirSync(wallet.dir, { recursive: true });
      writeFileSync(fileCardSentPath(wallet), JSON.stringify(data, null, 2));
    } catch { /* best effort */ }
  }
  function markFileCardSent(wallet, dealId, rec) {
    const data = readFileCardSent(wallet);
    data[dealId] = rec;
    writeFileCardSent(wallet, data);
  }
  function heroFileKeyOf(deal) {
    return deal?.heroFileKeyPub || deal?.fileKeyPub || null;
  }
  async function autoSendFileForDeal(dealId, opts = {}) {
    const id = String(dealId ?? '').trim();
    if (!id) return null;
    let copies = [];
    try { copies = host.locate(id); } catch { return null; }
    const clientCopy = copies.find((c) => c.session.wallet.walletId === c.deal?.client);
    if (!clientCopy) return null;
    const w = clientCopy.session.wallet;
    let d;
    try { d = clientCopy.session.store.get(id); } catch { return null; }
    if (!d || d.client !== w.walletId) return null;
    if (!d.hero || !d.asset || d.state === 'posted' || d.state === 'failed') return null;
    const heroKeyPub = heroFileKeyOf(d);
    if (!heroKeyPub) return null;
    const prev = readFileCardSent(w)[id];
    if (!opts.force && prev && prev.to === d.hero && prev.heroFileKeyPub === heroKeyPub) {
      return { ok: true, skipped: true, dealId: id, to: d.hero };
    }
    // 同机双钱包：直接导入对方钱包副本，不走公网通道。
    let heroSession = null;
    try { heroSession = host.resolve(d.hero); } catch { heroSession = null; }
    if (heroSession && heroSession.wallet.walletId !== w.walletId) {
      try {
        const transport = courierInvite(root);
        if (!readPeers(heroSession.wallet)[w.walletId]) {
          addPeerFromCard(heroSession.wallet, makePairCard(w, { transport }));
        }
        if (!readPeers(w)[heroSession.wallet.walletId]) {
          addPeerFromCard(w, makePairCard(heroSession.wallet, { transport }));
        }
        const card = makeFileCard(w, d, { to: heroSession.wallet.walletId });
        importFileCard(heroSession.store, heroSession.wallet, JSON.stringify(card));
        markFileCardSent(w, id, {
          to: heroSession.wallet.walletId, heroFileKeyPub: heroKeyPub,
          at: new Date().toISOString(), local: true,
        });
        return { ok: true, dealId: id, to: heroSession.wallet.walletId, local: true };
      } catch (e) {
        return { ok: false, dealId: id, to: heroSession.wallet.walletId, error: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
      }
    }
    try {
      const card = makeFileCard(w, d, pushCardOpts(w, d, 'file', w.walletId));
      const pushed = await tryPushCard(w, d, 'file', card);
      if (!pushed || !pushed.ok) return { ok: false, dealId: id, to: d.hero, push: pushed ?? null };
      markFileCardSent(w, id, {
        to: d.hero, heroFileKeyPub: heroKeyPub, at: new Date().toISOString(),
        ref: pushed.ref ?? null, transport: pushed.transport ?? null,
      });
      return { ok: true, dealId: id, to: d.hero, push: pushed };
    } catch (e) {
      return { ok: false, dealId: id, to: d.hero, error: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
    }
  }
  // 定时兜底：通道当时未就绪/推送失败的单，之后自动补发。
  async function autoSendPendingFileCards() {
    let deals = [];
    try { deals = host.aggregate(); } catch { return []; }
    const out = [];
    const seen = new Set();
    for (const d of deals) {
      if (!d || !d.id || seen.has(d.id)) continue;
      seen.add(d.id);
      if (!d.hero || !d.asset || d.state === 'posted' || d.state === 'failed') continue;
      if (!heroFileKeyOf(d)) continue;
      const r = await autoSendFileForDeal(d.id);
      if (r && !r.skipped) out.push(r);
    }
    return out;
  }

  // v0.2.6：一条任务码 = 对方名片 + dealId。自动选对钱包（本机已有该单副本 /
  // 任务码指定受托钱包 / 默认钱包）、导入名片、自动回推自己的名片，并等待
  // 对方把任务卡推来；对方收到回推名片后由 tasks.js 自动发卡。
  async function importTaskCode(body = {}) {
    const token = decodeTaskInput(body.code);
    const requestedRaw = body.wallet != null ? String(body.wallet).trim() : '';
    const clientId = token.card?.payload?.walletId ?? null;
    const hasCopyAsHero = (s) => {
      try {
        const d = s.store.get(token.dealId);
        return !!d && d.client !== s.wallet.walletId;
      } catch { return false; }
    };
    let target = null;
    if (requestedRaw) target = host.resolve(requestedRaw);
    if (!target && token.hero) {
      // 指定了受托钱包的任务码，只能由那个钱包承接。
      try { target = host.resolve(token.hero); } catch { target = null; }
    }
    if (!target) {
      // 重复粘贴：这台机器上已经作为受托方持有该单副本的钱包优先。
      for (const w of host.list()) {
        try {
          const s = host.resolve(w.walletId);
          if (hasCopyAsHero(s)) { target = s; break; }
        } catch { /* wallet has no copy of this deal */ }
      }
    }
    if (!target) {
      // 默认钱包就是挂单方（同一台机器有两个钱包）时，换用另一个本地钱包承接。
      let def = null;
      try { def = host.resolve(); } catch { def = null; }
      if (def && def.wallet.walletId !== clientId) target = def;
      else {
        for (const w of host.list()) {
          if (w.walletId === clientId) continue;
          try { target = host.resolve(w.walletId); break; } catch { /* skip */ }
        }
      }
      if (!target && def) target = def;
    }
    if (!target) target = host.resolve();
    if (token.hero && target.wallet.walletId !== token.hero) {
      throw new Error(`this task code is reserved for hero wallet ${token.hero}; import it with that wallet`);
    }
    if (clientId && target.wallet.walletId === clientId) {
      throw new Error('this task code belongs to the client wallet; paste it in the hero wallet on the other machine');
    }
    const pair = addPeerFromCard(target.wallet, token.card);
    ensureWatch(); // 先确保传输身份存在并开始监听，再回推自己的名片
    let returned = null;
    let ownCard = null;
    // 同一台机器上挂单钱包也在本机时，直接本地投递（和镜像同步一样不绕公网/中继）。
    let localPoster = null;
    if (clientId && clientId !== target.wallet.walletId) {
      try { localPoster = host.resolve(clientId); } catch { localPoster = null; }
    }
    try {
      const transport = courierInvite(root);
      ownCard = makePairCard(target.wallet, { transport });
      if (localPoster) {
        returned = { ok: true, local: true, skipped: true };
      } else {
        const pushed = await pushCardToPeer({ root, wallet: target.wallet, to: pair.walletId, card: JSON.stringify(ownCard) });
        returned = { ok: true, transport: pushed.transport, bytes: pushed.bytes, ref: pushed.ref };
      }
    } catch (e) {
      returned = { ok: false, error: String(e?.message ?? e).replace(/\s+/g, ' ').slice(0, 300) };
    }
    try {
      if (ownCard && localPoster) {
        await dispatchArmedForPeer({ root, host, peerId: target.wallet.walletId, peerCard: ownCard });
      }
    } catch { /* remote poster gets the card through transport */ }
    const waitSec = Math.max(0, Math.min(60, Number(body.waitSec ?? 20) || 0));
    const deadline = Date.now() + waitSec * 1000;
    const watch = ensureWatch();
    const live = !!(watch && watch.status().active);
    let lastPull = 0;
    let deal = null;
    try { await pullCards({ root, wallet: target.wallet, store: target.store, onPeer: onPeerImported, onCard: onCardImported }); } catch { /* best effort */ }
    for (;;) {
      try { deal = target.store.get(token.dealId); } catch { deal = null; }
      if (deal) break;
      if (Date.now() >= deadline) break;
      if (!live && Date.now() - lastPull > 1200) {
        lastPull = Date.now();
        try {
          await pullCards({ root, wallet: target.wallet, store: target.store, onPeer: onPeerImported, onCard: onCardImported });
        } catch { /* polling fallback is best effort */ }
      }
      await new Promise((r) => setTimeout(r, 120));
    }
    return {
      ok: true,
      dealId: token.dealId,
      wallet: target.wallet.walletId,
      walletName: target.wallet.name,
      peer: pair,
      returned,
      delivered: !!deal,
      waitedSec: waitSec,
      deal: deal ? { ...deal, wallet: target.wallet.walletId, walletName: target.wallet.name } : null,
    };
  }

  // D-56/v0.2.8：确认期届满且无异议 → 委托方自己的软件签放行。
  // reviewSec=0 的单在交付时刻即到期，因此委托方软件一收到交付就立即放行。
  // 只处理“委托方钱包在这台机器上”的单；委托方关机就顺延到下次启动。
  // 受托方不能替委托方确认，所以这里绝不使用 hero-only 的副本。
  const deadlineReleasing = new Set();
  async function enforceDeadlines({ dealId = null } = {}) {
    const onlyId = dealId ? String(dealId) : null;
    let deals;
    try { deals = host.aggregate(); } catch { return; }
    for (const d of deals) {
      if (onlyId && d.id !== onlyId) continue;
      if (!d.deadlines?.autoConfirm) continue;
      if (d.state !== 'accepted' || !d.delivery || !d.review || d.review.objection) continue;
      if (Date.now() < Date.parse(d.review.deadline)) continue;
      if (deadlineReleasing.has(d.id)) continue;
      let copies;
      try { copies = host.locate(d.id); } catch { continue; }
      const clientCopy = copies.find((c) => c.deal.client === c.session.wallet.walletId);
      if (!clientCopy) continue; // 委托方钱包不在本机 → 不是它该自动放行的单
      deadlineReleasing.add(d.id);
      try {
        const parties = partySessions(clientCopy.deal);
        const autoJudge = tofuJudgeFor(clientCopy.deal);
        const settled = await autoConfirmQuest(clientCopy.session.store, d.id, {
          caller: clientCopy.session.wallet.walletId,
          signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
          mirrors: copies.filter((c) => c !== clientCopy).map((c) => c.session.store),
          ...(autoJudge ? { tofuJudge: autoJudge } : {}),
        });
        // 跨机自动放行时，裁决卡（含文件钥匙胶囊）也要自动送达受托方。
        if (settled?.verdict && settled.record?.real !== true) {
          try {
            await tryPushCard(
              clientCopy.session.wallet, settled, 'verdict',
              makeVerdictCard(
                clientCopy.session.wallet, settled,
                { ...pushCardOpts(clientCopy.session.wallet, settled, 'verdict', clientCopy.session.wallet.walletId), store: clientCopy.session.store },
              ),
            );
          } catch { /* best effort; manual settle/pull can retry */ }
        }
      } catch {
        // 轨道失败/文件被占用 → 下一轮再试；状态不由这里强行改
      } finally {
        deadlineReleasing.delete(d.id);
      }
    }
  }

  // ===== D-32 AI 追问：卷宗 + 追问记录 → 给 AI 的同一份事实（opencode 与模型端点共用） =====
  function hearingCaseText(d) {
    const rounds = d.hearing && Array.isArray(d.hearing.rounds) ? d.hearing.rounds : [];
    const ev = (d.evidence || []).filter((e) => e && e.content);
    const lines = [
      `任务：${d.title}`,
      `委托方：${d.client}`,
      `受托方：${d.hero || '(未承接)'}`,
      `面值：${d.faceValue}`,
      `条款：${d.terms || '(无)'}`,
      '双方提交的证明：',
      ...(ev.length
        ? ev.map((e) => `- ${e.by === d.client ? '委托方' : '受托方'}（${e.by}）：${String(e.content).slice(0, 1500)}`)
        : ['- 暂无']),
      '追问记录：',
    ];
    if (!rounds.length) lines.push('无');
    for (const r of rounds) {
      lines.push(`第 ${r.round} 轮（${r.timedOut ? '答复超时' : r.closedAt ? '已答复' : '等待答复'}）`);
      for (const q of r.questions) {
        const a = r.answers.find((x) => x.qid === q.id);
        lines.push(`  问${q.to === 'client' ? '委托方' : '受托方'}：${q.text}`);
        lines.push(`  答：${a ? a.text : '（未答复）'}`);
      }
    }
    return lines.join('\n');
  }

  function hearingPromptHeader(d) {
    const used = hearingRoundsUsed(d);
    return [
      `已追问 ${used}/${HEARING_MAX_ROUNDS} 轮；每轮最多 ${HEARING_MAX_QUESTIONS} 问，每问只能问一方。`,
      used >= HEARING_MAX_ROUNDS
        ? '追问次数已用完：必须直接裁定，禁止再输出 LOGIDEAL_ASK。'
        : '只有在关键事实确实缺失、且问了才能判断时才追问；能判断就直接裁定。',
    ].join('\n');
  }

  function parseHearingOutput(stdout) {
    const text = String(stdout).replace(/\u001b\[[0-9;]*m/g, '');
    const verdicts = [...text.matchAll(/LOGIDEAL_VERDICT:\s*(release|refund)/g)];
    const reasons = [...text.matchAll(/LOGIDEAL_REASON:\s*(.+)/g)];
    const asks = [...text.matchAll(/LOGIDEAL_ASK:\s*(client|hero)\s*[:：]\s*(.+)/g)]
      .map((m) => ({ to: m[1], text: m[2].trim().slice(0, 200) }))
      .slice(0, HEARING_MAX_QUESTIONS);
    return {
      verdict: verdicts.length ? verdicts[verdicts.length - 1][1] : null,
      reason: reasons.length ? reasons[reasons.length - 1][1].trim().slice(0, 200) : '',
      asks,
    };
  }

  const HEARING_FORMAT = [
    '如果信息足够，最后严格输出两行：',
    'LOGIDEAL_VERDICT: release 或 LOGIDEAL_VERDICT: refund',
    'LOGIDEAL_REASON: <不超过200字的理由>',
    '如果确实必须补充关键事实，只输出 1~2 行（不要同时输出判定）：',
    'LOGIDEAL_ASK: client: <问委托方的问题>',
    'LOGIDEAL_ASK: hero: <问受托方的问题>',
  ].join('\n');

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    const parts = url.pathname.split('/').filter(Boolean); // ['deals', id?, action?]
    res.setHeader('Content-Type', 'application/json; charset=utf-8'); // T4.1：统一 utf-8（中文页面）
    try {
      // T4.1 静态托管：GET / → ui/index.html；GET /ui/* → ui 目录静态文件
      if (req.method === 'GET' && (url.pathname === '/' || parts[0] === 'ui')) {
        return await serveStatic(res, url.pathname === '/' ? 'index.html' : parts.slice(1).join('/'));
      }
      // ===== D-40 资产轨道清单：界面照实显示"是不是真托管、托管人是谁" =====
      if (req.method === 'GET' && url.pathname === '/rails') {
        return ok(res, { ok: true, rails: listRails() });
      }
      // ===== §10 第 3 步：只读观察者（链上看得见什么；不签名、不搬钱）=====
      if (req.method === 'GET' && url.pathname === '/observers') {
        return ok(res, { ok: true, observers: listObservers() });
      }
      if (req.method === 'POST' && url.pathname === '/verify/payment') {
        const body = await readBody(req);
        const observer = String(body.observer || 'btc-mainnet').trim();
        const result = await verifyChainPayment(observer, {
          address: body.address,
          txid: body.txid,
          vout: body.vout,
          amount: body.amount,
          minConf: body.minConf,
        });
        return ok(res, { observer, ...result });
      }
      // 地址归属证明（只读）：证明「公钥控制该地址」，不证明「地址属于谁」
      if (req.method === 'POST' && url.pathname === '/verify/address/challenge') {
        const body = await readBody(req);
        const observer = String(body.observer || 'btc-mainnet').trim();
        const challenge = buildChainChallenge(observer, {
          dealId: body.dealId,
          address: body.address,
          nonce: body.nonce,
        });
        return ok(res, { ok: true, observer, challenge });
      }
      if (req.method === 'POST' && url.pathname === '/verify/address') {
        const body = await readBody(req);
        const observer = String(body.observer || 'btc-mainnet').trim();
        const result = await verifyChainAddressProof(observer, {
          address: body.address,
          pubkey: body.pubkey,
          signature: body.signature,
          challenge: body.challenge,
        });
        return ok(res, { observer, ...result });
      }
      // ===== D-23 账号端点（新增；既有 9 端点路径不变）=====
      if (req.method === 'GET' && url.pathname === '/wallets') {
        const def = host.default();
        return ok(res, host.list().map((w) => ({
          walletId: w.walletId,
          short: walletIdShort(w.walletId),
          name: w.name,
          createdAt: w.createdAt,
          default: w.walletId === def.walletId,
        })));
      }
      if (req.method === 'POST' && parts[0] === 'wallets' && !parts[1]) {
        const body = await readBody(req);
        return ok(res, profileOf(host.create(body.name)));
      }
      if (req.method === 'POST' && parts[0] === 'wallets' && parts[1] && parts[2] === 'delete') {
        const body = await readBody(req);
        return ok(res, host.remove(parts[1], body.confirmName)); // 确认词 = 钱包名，错则拒绝（防误删）
      }
      // 显式切换默认身份（AI/MCP 不传 wallet 时就用它）；不会因新建钱包而漂移
      if (req.method === 'POST' && parts[0] === 'wallets' && parts[1] && parts[2] === 'default') {
        const w = host.setDefault(parts[1]);
        return ok(res, profileOf(host.resolve(w.walletId)));
      }
      // T9.1 改名：PATCH /wallets/:id {name}——名字只是标签，walletId 与全部签名不受影响
      if (req.method === 'PATCH' && parts[0] === 'wallets' && parts[1] && !parts[2]) {
        const body = await readBody(req);
        return ok(res, profileOf(host.rename(parts[1], body.name)));
      }
      // 首次使用引导：给第一个钱包起名（可选），并标记已引导（此后不再弹）。
      // 零钱包（用户删光后）时这里负责创建第一个，避免 UI 卡在“无身份”死路。
      if (req.method === 'POST' && url.pathname === '/onboarding') {
        const body = await readBody(req);
        const name = String(body.name ?? '').trim();
        let w;
        if (!host.list().length) {
          if (!name) throw new Error('name is required when no wallet exists');
          w = host.create(name).wallet;
        } else {
          const def = host.default();
          if (name && name !== def.name) host.rename(def.walletId, name);
          w = host.resolve(def.walletId).wallet;
        }
        const cfg = readLocalConfig(root);
        await writeFile(join(root, 'config.json'), JSON.stringify({ ...cfg, onboarded: true }, null, 2));
        return ok(res, { ok: true, wallet: { walletId: w.walletId, name: w.name }, firstRun: false });
      }
      if (req.method === 'GET' && parts[0] === 'deals' && !parts[1]) {
        // 任务版 = 本机全部钱包任务聚合（每单标注挂单钱包）
        // D-31：?wallet=<walletId> = 只返回该身份相关（委托方或受托方）的单——每个身份一个独立看板；
        // 别人的单不靠聚合泄露，必须凭合约码（GET /deals/:id）才看得到。
        const scopedRaw = String(url.searchParams.get('wallet') || '').trim();
        let scoped = scopedRaw;
        if (scopedRaw) { try { scoped = host.resolve(scopedRaw).wallet.walletId; } catch { /* keep raw → empty result */ } }
        const all = host.aggregate().map((d) => ({
          ...d,
          deadline: deadlineStatus(d),
          ...(d.state === 'failed' ? { failurePrompt: failurePrompt(d) } : {}),
        }));
        // 指定受托方在接单前也要能看到这单（否则卡片收到了、看板上却空白）。
        return ok(res, scoped
          ? all.filter((d) => d.client === scoped || d.hero === scoped
            || (d.state === 'posted' && d.designatedHero === scoped))
          : all);
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && !parts[2]) {
        return ok(res, annotateCopy(host.locate(parts[1])[0])); // 挂单方（home）副本优先
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && parts[2] === 'verify') {
        // T4.1 只读辅助端点：任何一方可验证托管密文解密后与公示哈希一致（escrow 在挂单方钱包目录；
        // T9.9 定位 = asset.ref 本笔密文优先，旧数据回退 sha256 扫描——同 sha256 多封印不串号）
        // T16.0：?party=<wallet> 可让跨机受托方在自己机器上验证刚收到的密文 + 胶囊钥匙。
        const rawParty = String(url.searchParams.get('party') ?? '').trim();
        if (rawParty) {
          const ps = host.resolve(rawParty);
          const d = ps.store.get(parts[1]);
          if (!d) throw new Error(`deal not found: ${parts[1]}`);
          return ok(res, escrow.verify(ps.wallet.dir, d.asset));
        }
        const first = host.locate(parts[1])[0];
        if (!first) throw new Error(`deal not found: ${parts[1]}`);
        return ok(res, escrow.verify(homeWalletDir(host, parts[1]), first.deal.asset));
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && parts[2] === 'receipt') {
        // 独立可验证的成交收据：现有 record 原样 + 双方公钥 + recordHash；不含私钥、明文、本机路径。
        // 任何拿到收据的人可用 `logideal-verify <receipt.json>` 离线复算（不改卡片/签名/recordHash）。
        const caller = host.resolve(url.searchParams.get('wallet') || undefined);
        try {
          const receipt = exportDealReceipt({
            host,
            callerWallet: caller.wallet,
            dealId: parts[1],
            peerHint: 'POST /peers',
          });
          return ok(res, { ok: true, receipt, verification: verifyDealReceipt(receipt) });
        } catch (e) {
          if (e?.status === 403) {
            res.statusCode = 403;
            return res.end(JSON.stringify({ error: e.message }));
          }
          throw e;
        }
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && parts[2] === 'proof') {
        // 全链路成交证明包（Deal Proof v1）：仅 client 钱包可导出；含发布/接单签名快照 + 成交收据 + 放行回执。
        // 离线校验复位 clientSig/heroSig/recordHash/结算确认/rail 绑定；不写 store、不联网。
        const caller = host.resolve(url.searchParams.get('wallet') || undefined);
        try {
          const proof = exportDealProof({
            host,
            callerWallet: caller.wallet,
            dealId: parts[1],
            peerHint: 'POST /peers',
          });
          const auditDeal = host.locate(parts[1]).find((c) => c.session.wallet.walletId === caller.wallet.walletId)?.deal;
          if (proof && auditDeal?.verdictAudit?.inputCommit && auditDeal?.verdictAudit?.verdictReceipt) {
            proof.verdictAudit = { inputCommit: auditDeal.verdictAudit.inputCommit, verdictReceipt: auditDeal.verdictAudit.verdictReceipt };
          }
          return ok(res, { ok: true, proof, verification: verifyDealProof(proof) });
        } catch (e) {
          if (e?.status === 403) {
            res.statusCode = 403;
            return res.end(JSON.stringify({ error: e.message }));
          }
          throw e;
        }
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && parts[2] === 'verdict-audit') {
        // 规格3：导出裁决前输入承诺 + 独立裁决收据（含 negativeRecord），第三方可离线复算整条链。
        const copies = host.locate(parts[1]);
        const auditDeal = copies.find((c) => c.session.wallet.walletId === (url.searchParams.get('wallet') || undefined))?.deal
          ?? copies.find((c) => c.isHome)?.deal ?? copies[0]?.deal;
        if (!auditDeal) { res.statusCode = 404; return res.end(JSON.stringify({ error: 'deal not found' })); }
        if (!auditDeal.verdictAudit) {
          return ok(res, { ok: true, verdictAudit: null, verification: { ok: false, errors: ['deal has no verdict audit (settled before this build)'] } });
        }
        const { inputCommit, verdictReceipt } = auditDeal.verdictAudit;
        return ok(res, {
          ok: true,
          verdictAudit: { inputCommit, verdictReceipt },
          verification: verifyVerdictChain({ inputCommit, verdictReceipt, deal: auditDeal }),
        });
      }
      if (req.method === 'GET' && parts[0] === 'deals' && parts[1] && parts[2] === 'download') {
        // D-20 取钱端点（D-23：party = 钱包 walletId）：settled 且下载者为 hero 钱包 → 解密的钱文件。
        // 成功交易永不自动焚毁密文/K；失败交易已在失败时自动焚毁密文/K（只保留证据/哈希/双签记录），
        // 失败单必须由委托方重新提交/重发密文后才能重试。
        let party = String(url.searchParams.get('party') ?? '').trim();
        if (!party) {
          res.statusCode = 403;
          return res.end(JSON.stringify({ error: 'forbidden: party query param required (?party=<wallet id or name>)' }));
        }
        // party 也接受钱包名（AI 常拿名字调用；与 wallet 参数一致）
        let partySession = null;
        try {
          partySession = host.resolve(party);
          party = partySession.wallet.walletId;
        } catch { /* 保留原值 → 下面按 403 处理 */ }
        // T16.0：优先用领取方自己的副本/钱包目录（跨机时受托方本机存着密文与胶囊解出的 K）。
        // 同机旧流程没有受托方副本密文时，再回退到挂单方目录（钱始终在委托方本机）。
        let d;
        if (partySession) d = partySession.store.get(parts[1]);
        else {
          const first = host.locate(parts[1])[0];
          if (!first) throw new Error(`deal not found: ${parts[1]}`);
          d = first.deal;
        }
        if (d.state === 'failed') {
          res.statusCode = 403;
          return res.end(JSON.stringify({
            error: 'forbidden: transaction failed; ciphertext and key K were auto-burned. Only the client wallet can reissue the ciphertext via POST /deals/:id/reissue.',
            failurePrompt: failurePrompt(d),
          }));
        }
        const deliverableSplit = d.deliverable?.split ?? null;
        let claimable = false;
        if (deliverableSplit) {
          const recipients = Array.isArray(deliverableSplit.recipients) ? deliverableSplit.recipients : [];
          claimable = d.state === 'settled' && recipients.includes(party);
        } else {
          claimable = d.state === 'settled' && party === d.hero;
        }
        if (!claimable) {
          res.statusCode = 403;
          return res.end(JSON.stringify({
            error: d.state === 'settled'
              ? 'forbidden: only the entitled recipient wallet may download the money after settled'
              : 'forbidden: money is downloadable only after settle',
          }));
        }
        let assetToDecrypt = d.asset;
        if (deliverableSplit) {
          if (deliverableSplit.mode === 'threshold-shares') {
            res.statusCode = 403;
            return res.end(JSON.stringify({
              error: 'forbidden: threshold-shares split needs k trustee shares to reconstruct K; a single recipient cannot download the whole asset',
              deliverable: { mode: deliverableSplit.mode, k: deliverableSplit.k, n: deliverableSplit.n, recipients: deliverableSplit.recipients },
            }));
          }
          if (deliverableSplit.mode === 'full-copy-capsules') {
            const copy = (deliverableSplit.copies || []).find((c) => c.recipient === party);
            if (!copy?.asset) {
              res.statusCode = 403;
              return res.end(JSON.stringify({ error: 'forbidden: this wallet has no full-copy capsule for this deal' }));
            }
            assetToDecrypt = copy.asset;
          } else if (deliverableSplit.mode === 'plaintext-chunks') {
            const chunk = (deliverableSplit.chunks || []).find((c) => c.recipient === party);
            if (!chunk?.asset) {
              res.statusCode = 403;
              return res.end(JSON.stringify({ error: 'forbidden: this wallet has no plaintext chunk for this deal' }));
            }
            assetToDecrypt = chunk.asset;
          }
        }
        let buf;
        let sourceDir = partySession?.wallet.dir ?? null;
        try {
          if (!sourceDir) throw new Error('no party wallet');
          buf = escrow.decryptToBuffer(sourceDir, assetToDecrypt);
        } catch {
          try {
            sourceDir = homeWalletDir(host, parts[1]);
            buf = escrow.decryptToBuffer(sourceDir, assetToDecrypt);
          } catch {
            res.statusCode = 403;
            return res.end(JSON.stringify({ error: 'forbidden: this machine does not hold the file ciphertext/key (a failed transaction burns ciphertext+K; success never burns on its own)' }));
          }
        }
        // 成功交易永不自动焚毁：不再在下载后删除密文/K。
        // Tofu v3: the escrow ciphertext holds salt(32) || plaintext; the download returns the exact
        // original bytes with the envelope salt stripped (legacy assets are passed through).
        buf = tofuUnwrapEnvelopeForDelivery(assetToDecrypt, buf);
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(assetToDecrypt.name || d.asset.name)}"`);
        res.statusCode = 200;
        return res.end(buf);
      }
      if (req.method === 'POST' && parts[0] === 'connectors' && !parts[1]) {
        const body = await readBody(req); // 复审修复：原引用未定义的 body → ReferenceError 必 400
        return ok(res, host.resolve(body.wallet).registry.register(body));
      }
      if (req.method === 'POST' && parts[0] === 'connectors' && parts[1] && parts[2] === 'deny') {
        const body = await readBody(req); // 复审修复：同上
        host.resolve(body.wallet).registry.deny(parts[1], body.reason);
        return ok(res, { denied: parts[1] });
      }
      if (req.method === 'POST' && parts[0] === 'connectors' && parts[1] && parts[2] === 'quarantine-scan') {
        const s = host.resolve(url.searchParams.get('wallet'));
        return ok(res, { newlyQuarantined: s.registry.autoQuarantine(s.store) });
      }
      // ===== R-v1 双机互证（文件兜底，v0.2 期一）：名片 → 任务卡 → 接单卡 → 证明卡 → 裁决卡 → 回执卡 =====
      // 全部是文本 JSON：用微信/U 盘把字符串搬过去即可，服务端不联网、不知道对方存在。
      if (req.method === 'GET' && parts[0] === 'peers' && parts[1] === 'card') {
        const w = host.resolve(url.searchParams.get('wallet') || undefined);
        // T16.5：名片自带收件通道。第一次导出会创建本机的传输身份（独立于钱包私钥）。
        const transport = courierInvite(root);
        ensureWatch(); // 名片导出可能刚创建通道身份：立即启动常驻监听
        const card = JSON.stringify(makePairCard(w.wallet, { transport }));
        return ok(res, {
          ok: true, wallet: w.wallet.walletId,
          card,
          pair: encodePairToken(card),
          invite: inviteLine(transport),
          transport: {
            kind: transport.kind, mailboxId: transport.mailboxId,
            relays: transport.relays ?? null, path: transport.path ?? null,
          },
        });
      }
      // 传输状态：本机邮筒 + 每个已互认钱包的通道（不含任何私钥）。
      if (req.method === 'GET' && parts[0] === 'transport' && parts[1] === 'status') {
        const w = host.resolve(url.searchParams.get('wallet') || undefined);
        ensureWatch();
        return ok(res, {
          ok: true, wallet: w.wallet.walletId, ...courierStatus(root, w.wallet),
          watch: watchStatus(),
        });
      }
      // 首次配置通道：可选探测可达中继并保存；只有显式调用才联网。
      if (req.method === 'POST' && parts[0] === 'transport' && parts[1] === 'configure') {
        const body = await readBody(req);
        const w = host.resolve(body.wallet);
        ensureCourier(root);
        const cur = loadCourier(root);
        const inbox = courierStatus(root).inbox;
        const explicit = Array.isArray(body.relays)
          ? body.relays.map((x) => String(x).trim()).filter(Boolean)
          : [];
        let probe = null;
        if (explicit.length) {
          setCourierRelays(root, explicit);
        } else if (inbox?.kind === 'nostr' && body.probe !== false) {
          const candidates = [...new Set([...(cur?.relays ?? []), ...DEFAULT_RELAYS])];
          const p = await probeRelays(candidates, 3000);
          probe = { working: p.working, results: p.results };
          if (p.working.length) setCourierRelays(root, p.working);
        }
        ensureWatch();
        return ok(res, {
          ok: true, wallet: w.wallet.walletId, ...courierStatus(root, w.wallet),
          ...(probe ? { probe } : {}),
        });
      }
      // 自己的邀请码（只有公钥/邮筒号/中继，没有私钥）。
      if (req.method === 'GET' && parts[0] === 'transport' && parts[1] === 'invite') {
        const invite = courierInvite(root);
        ensureWatch();
        return ok(res, {
          ok: true, invite: inviteLine(invite), kind: invite.kind,
          mailboxId: invite.mailboxId, pub: invite.pub,
          relays: invite.relays ?? null, path: invite.path ?? null,
        });
      }
      // 主动收一次：把本机邮筒里的卡片拉下来并导入（导入失败的原样留在邮筒里，下次再试）。
      if (req.method === 'POST' && parts[0] === 'transport' && parts[1] === 'pull') {
        const body = await readBody(req);
        const w = host.resolve(body.wallet);
        const r = await pullCards({ root, wallet: w.wallet, store: w.store, after: Number(body.after) || 0, onPeer: onPeerImported, onCard: onCardImported });
        return ok(res, { ok: true, wallet: w.wallet.walletId, ...r });
      }
      // 把一张已经生成好的卡片推给已互认的对端（手工补发/测试用）。
      if (req.method === 'POST' && parts[0] === 'transport' && parts[1] === 'send') {
        const body = await readBody(req);
        const w = host.resolve(body.wallet);
        const card = typeof body.card === 'string' ? body.card : JSON.stringify(body.card);
        const pushed = await pushCardToPeer({ root, wallet: w.wallet, to: body.to, card });
        return ok(res, { ok: true, wallet: w.wallet.walletId, ...pushed });
      }
      if (req.method === 'GET' && parts[0] === 'peers' && !parts[1]) {
        const w = host.resolve(url.searchParams.get('wallet') || undefined);
        return ok(res, { ok: true, wallet: w.wallet.walletId, peers: listPeers(w.wallet) });
      }
      if (req.method === 'POST' && parts[0] === 'peers') {
        const body = await readBody(req);
        const w = host.resolve(body.wallet);
        const input = isPairToken(body.card) ? decodePairInput(body.card).card : body.card;
        const r = addPeerFromCard(w.wallet, input);
        let dispatched = [];
        try {
          dispatched = await dispatchArmedForPeer({ root, host, peerId: r.walletId, peerCard: input });
        } catch { /* auto delivery failure never fails pairing */ }
        return ok(res, { ok: true, ...r, ...(dispatched.length ? { dispatched } : {}) });
      }
      // v0.2.6：粘贴/扫码「任务码」（logideal-task:v1:）＝自动对接对方邀请串 +
      // 自动对齐钱包 + 自动等对方推来任务卡。waitSec 可调等待秒数（0 = 不等待）。
      if (req.method === 'POST' && parts[0] === 'tasks' && parts[1] === 'import') {
        const body = await readBody(req);
        return ok(res, await importTaskCode(body));
      }
      if (req.method === 'POST' && parts[0] === 'deals' && parts[1] === 'import') {
        const body = await readBody(req);
        if (isTaskToken(body.card)) {
          return ok(res, await importTaskCode({ code: body.card, wallet: body.wallet, waitSec: body.waitSec }));
        }
        const w = host.resolve(body.wallet);
        const input = isPairToken(body.card) ? decodePairInput(body.card).card : body.card;
        const env = typeof input === 'string' ? JSON.parse(input) : input;
        switch (env && env.type) {
          case 'pair-card': {
            const r = addPeerFromCard(w.wallet, env);
            let dispatched = [];
            try {
              dispatched = await dispatchArmedForPeer({ root, host, peerId: r.walletId, peerCard: env });
            } catch { /* auto delivery failure never fails pairing */ }
            return ok(res, { ok: true, type: 'pair-card', ...r, ...(dispatched.length ? { dispatched } : {}) });
          }
          case 'deal-card': {
            const r = importDealCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'deal-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'accept-card': {
            const r = importAcceptCard(w.store, w.wallet, env);
            // v0.2.7：手动粘贴接单卡后也自动把密文文件卡发给受托方（已发送则幂等跳过）。
            if (r.deal?.client === w.wallet.walletId) {
              try { await autoSendFileForDeal(r.deal.id); } catch { /* push failure keeps local import successful */ }
            }
            return ok(res, { ok: true, type: 'accept-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'evidence-card': {
            const r = importEvidenceCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'evidence-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'deliver-card': {
            const r = importDeliverCard(w.store, w.wallet, env);
            if (r.deal?.deadlines?.autoConfirm && Number(r.deal.deadlines.reviewSec) === 0) {
              try { await enforceDeadlines({ dealId: r.deal.id }); } catch { /* auto release failure never fails import */ }
            }
            return ok(res, { ok: true, type: 'deliver-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'objection-card': {
            const r = importObjectionCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'objection-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'file-card': {
            const r = importFileCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'file-card', dealId: r.deal.id, skipped: r.skipped });
          }
          case 'verdict-card': {
            const r = importVerdictCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'verdict-card', dealId: r.deal.id, needsConfirm: !!r.needsConfirm });
          }
          case 'confirm-card': {
            const r = importConfirmCard(w.store, w.wallet, env);
            return ok(res, { ok: true, type: 'confirm-card', dealId: r.deal.id, recordHash: r.recordHash, real: r.real });
          }
          case 'coin-presign-card': {
            const r = importCoinPresignCard(w.store, w.wallet, env);
            return ok(res, {
              ok: true, type: 'coin-presign-card', dealId: r.deal.id, role: r.role,
              card: r.card ? JSON.stringify(r.card) : null,
            });
          }
          case 'revocation-card': {
            const r = importRevocationCard(w.store, w.wallet, env);
            return ok(res, {
              ok: true, type: 'revocation-card', dealId: r?.deal?.id ?? r?.id ?? null,
              skipped: r?.skipped ?? false,
              ...(r?.gateScope ? { gateScope: r.gateScope } : {}),
            });
          }
          default:
            throw new Error(`unknown card type: ${env && env.type}`);
        }
      }
      if (req.method === 'POST' && parts[0] === 'deals' && parts[1] && parts[2] === 'export') {
        const body = await readBody(req);
        const caller = host.resolve(body.wallet);
        const loc = locateForCaller(parts[1], caller.wallet.walletId);
        const deal = loc.deal;
        const w = caller.wallet;
        const kind = String(body.kind || 'deal');
        // T16.0a：默认把有明确收件方的卡片加密；body.encrypt=false 可导出明文（兼容/调试）。
        // body.to 可指定收件钱包（公开挂单的 deal-card 必须指定 to 才会加密）。
        const to = body.to != null ? String(body.to) : null;
        const encrypt = body.encrypt !== false;
        const cardOpts = { to, encrypt };
        const save = () => loc.primary.session.store.persist();
        // T16.5：导出即推送（body.push=false 可只拿文本）。推送失败不影响导出本身。
        const respond = async (card, extra = {}) => {
          const payload = { ok: true, kind, dealId: deal.id, card: JSON.stringify(card), ...extra };
          if (body.push !== false) payload.push = await tryPushCard(w, deal, kind, card, to);
          ok(res, payload);
          return payload;
        };
        if (kind === 'deal') {
          if (deal.client !== w.walletId) throw new Error('only the client can export the deal card');
          return respond(makeDealCard(w, deal, cardOpts));
        }
        if (kind === 'file') {
          if (deal.client !== w.walletId) throw new Error('only the client can export the file card');
          const payload = await respond(makeFileCard(w, deal, cardOpts));
          if (payload.push && payload.push.ok) {
            const keyPub = heroFileKeyOf(deal);
            if (keyPub) markFileCardSent(w, deal.id, {
              to: deal.hero, heroFileKeyPub: keyPub, at: new Date().toISOString(),
              ref: payload.push.ref ?? null, transport: payload.push.transport ?? null,
            });
          }
          return;
        }
        if (kind === 'accept') {
          if (deal.hero !== w.walletId) throw new Error('only the hero can export an accept card');
          return respond(makeAcceptCard(w, deal, cardOpts));
        }
        if (kind === 'evidence') {
          if (deal.client !== w.walletId && deal.hero !== w.walletId) throw new Error('only a deal party can export evidence');
          return respond(makeEvidenceCard(w, deal, body.content, cardOpts));
        }
        if (kind === 'deliver') {
          if (deal.hero !== w.walletId) throw new Error('only the hero can export a deliver card');
          return respond(makeDeliverCard(w, deal, cardOpts));
        }
        if (kind === 'objection') {
          if (deal.client !== w.walletId) throw new Error('only the client can export an objection card');
          return respond(makeObjectionCard(w, deal, cardOpts));
        }
        if (kind === 'verdict') {
          if (deal.client !== w.walletId) throw new Error('only the client can export the verdict card');
          const card = makeVerdictCard(w, deal, cardOpts);
          save();
          return respond(card, { recordHash: deal.recordHash ?? null });
        }
        if (kind === 'confirm') {
          if (deal.hero !== w.walletId) throw new Error('only the hero can export a confirm card');
          const card = makeConfirmCard(w, deal, cardOpts);
          save();
          return respond(card, { recordHash: deal.recordHash ?? null });
        }
        if (kind === 'coin-presign') {
          if (deal.client !== w.walletId && deal.hero !== w.walletId) throw new Error('only a deal party can export a coin presign card');
          const card = makeCoinPresignCard(w, deal, cardOpts);
          save();
          return respond(card);
        }
        throw new Error(`unknown kind: ${kind} (use deal|file|accept|evidence|deliver|objection|verdict|confirm|coin-presign)`);
      }
      if (req.method === 'POST' && parts[0] === 'deals') {
        const body = await readBody(req);
        // POST /deals                                → 挂任务（当前钱包 = client，存钱）
        if (!parts[1]) {
          const s = host.resolve(body.wallet);
          if (body.client != null && String(body.client).trim() !== s.wallet.walletId) {
            throw new Error('client is the wallet identity itself (D-23): pass "wallet" instead of "client"');
          }
          // T4.1 base64 模式：{filename, contentBase64} 与 filePath 模式二选一，内部走 escrow.intakeBuffer
          // D-52：币类轨道不需要文件（requiresAsset:false）；其余轨道仍然必须托管一份钱文件。
          const postRail = String(body.rail || 'file');
          const needsAsset = getRail(postRail).capabilities().requiresAsset !== false;
          if (body.contentBase64 != null) {
            if (body.filePath != null) throw new Error('filePath and contentBase64 are mutually exclusive');
            if (typeof body.filename !== 'string' || !body.filename.trim()) throw new Error('contentBase64 mode requires filename');
            body.contentBuffer = Buffer.from(String(body.contentBase64), 'base64');
            body.filename = body.filename.trim();
            delete body.contentBase64;
          } else if (body.filePath) {
            if (!isAbsolute(String(body.filePath))) {
              // 相对路径在服务端会按进程 cwd 解析，AI 看到的是 Node 的 ENOENT 原文；这里先给一句人话
              throw new Error(`filePath must be an absolute path (got "${body.filePath}")`);
            }
          } else if (needsAsset) {
            throw new Error('filePath or contentBase64 required');
          }
          // D-46 预览（缩略图）：路径模式与 base64 模式二选一；它是派生品，不是原件。
          if (body.previewFilePath != null && body.previewBase64 != null) {
            throw new Error('previewFilePath and previewBase64 are mutually exclusive');
          }
          if (body.previewFilePath != null && !isAbsolute(String(body.previewFilePath))) {
            throw new Error(`previewFilePath must be an absolute path (got "${body.previewFilePath}")`);
          }
          if (body.previewBase64 != null) body.previewBuffer = Buffer.from(String(body.previewBase64), 'base64');
          // Tofu v3 (opt-in): wire the REST create path to the tofu layer. NEVER silently downgrade:
          // `tofu: true` without an anchor + pinned adjudicator identity is an explicit 400 error.
          let tofuOn = false;
          let tofuOpts = null;
          if (body.tofu !== undefined && body.tofu !== null && body.tofu !== false) {
            const t = body.tofu;
            if (t !== true && (typeof t !== 'object' || Array.isArray(t))) {
              throw new Error('tofu must be true or an options object {anchorDir, judgeId, judgePub, maxAttempts}');
            }
            const to = t === true ? {} : t;
            const anchorDir = to.anchorDir ?? process.env.LOGIDEAL_TOFU3_ANCHOR_DIR ?? null;
            const judgeId = to.judgeId ?? process.env.LOGIDEAL_TOFU3_JUDGE_ID ?? null;
            const judgePub = to.judgePub ?? process.env.LOGIDEAL_TOFU3_JUDGE_PUB ?? null;
            if (!anchorDir || !judgeId || !judgePub) {
              throw new Error('tofu mode requires the anchor directory and the pinned adjudicator identity: pass tofu:{anchorDir, judgeId, judgePub, maxAttempts?} (or set LOGIDEAL_TOFU3_ANCHOR_DIR / LOGIDEAL_TOFU3_JUDGE_ID / LOGIDEAL_TOFU3_JUDGE_PUB)');
            }
            tofuOn = true;
            tofuOpts = { anchorDir: String(anchorDir), judgeId: String(judgeId), judgePub: String(judgePub) };
            if (to.maxAttempts !== undefined && to.maxAttempts !== null) tofuOpts.maxAttempts = to.maxAttempts;
          }
          const created = await postQuest(s.store, {
            client: s.wallet.walletId, // 委托方 = 钱包身份证（walletId）
            title: body.title,
            faceValue: body.faceValue,
            value: body.value ?? null, // D-44：结构化面值（可选；不传 = file/1）
            terms: body.terms || '',
            timeoutSec: body.timeoutSec ?? 86400,
            deadlines: body.deadlines ?? null, // D-56：接单/交付/确认期（不传 = 老流程）
            connector: body.connector || null,
            connectors: s.registry,
            test: !!body.test,        // D-23 测试任务标记
            designatedHero: body.designatedHero ?? null, // D-30 指定受托方（null = 公开挂单）
            rail: body.rail || 'file', // D-40 资产轨道（默认 file，行为不变）
            signer: s.wallet,         // client 签发（含 designatedHero）
            filePath: body.filePath,
            contentBuffer: body.contentBuffer ?? null,
            filename: body.filename ?? null,
            previewPath: body.previewFilePath ?? null, // D-46 缩略图（派生预览，不是原件）
            previewBuffer: body.previewBuffer ?? null,
            claim: body.claim ?? null,                 // D-46 委托方声明（不是事实）
            executorPlugin: body.executorPlugin ?? body.executor ?? null,
            executorCandidates: body.executorCandidates ?? body.heroes ?? null,
            deliverable: body.deliverable ?? null,
            tofu: tofuOn,
            tofuOpts,
          });
          // T16.5：新单默认把委托卡推给指定受托方（或 body.pushTo 指定的已互认钱包）。
          // 推给某一方时必须加密到那一方，否则同机别的钱包会先拆开、又无法转交。
          const pushTo = body.pushTo != null ? String(body.pushTo) : null;
          const dealCard = makeDealCard(s.wallet, created, pushCardOpts(s.wallet, created, 'deal', s.wallet.walletId, pushTo));
          const push = body.push === false ? null
            : await tryPushCard(s.wallet, created, 'deal', dealCard, pushTo);
          return ok(res, { ...annotate({ deal: created, wallet: s.wallet }), push });
        }
        const id = parts[1];
        if (parts[2] === 'task-code') {
          // v0.2.6：只给挂单方生成；生成即备好该单，对方名片一到就自动推任务卡。
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (loc.deal.client !== caller.wallet.walletId) throw new Error('only the client can create a task code for this deal');
          if (loc.deal.state !== 'posted') throw new Error(`deal is ${loc.deal.state}, no task code needed`);
          const transport = courierInvite(root);
          ensureWatch();
          const pairCard = makePairCard(caller.wallet, { transport });
          const pairToken = encodePairToken(JSON.stringify(pairCard));
          const code = encodeTaskToken({
            dealId: loc.deal.id,
            pair: pairCard,
            hero: loc.deal.designatedHero ?? null,
          });
          const armed = armDeal(caller.wallet, loc.deal.id);
          return ok(res, {
            ok: true, dealId: loc.deal.id, wallet: caller.wallet.walletId, walletName: caller.wallet.name,
            title: loc.deal.title, hero: loc.deal.designatedHero ?? null,
            pair: pairToken, code, armedAt: armed.armedAt,
          });
        }
        if (parts[2] === 'accept') {
          // D-22：hero = 接单钱包身份证；同一钱包接自己的单在 deal.js 钱包层拦截
          const hero = host.resolve(body.wallet);
          const loc = locateForCaller(id, hero.wallet.walletId);
          if (body.hero != null && String(body.hero).trim() !== hero.wallet.walletId) {
            throw new Error('hero is the wallet identity itself (D-23): pass "wallet" instead of "hero"');
          }
          // T16.0c：接单时生成这张单专属的一次性 X25519 公钥；私钥只留本机 filekeys/。
          const fileKeyPub = loc.deal.asset ? createDealFileKey(hero.wallet, id) : null;
          const accepted = acceptQuest(loc.primary.session.store, id, hero.wallet.walletId, {
            signer: hero.wallet,        // hero 签接单
            // 同机可能同时存在委托方与受托方副本：一份都不能落下（同机任务码流程里
            // 受托方先收到过任务卡，loc.primary 可能是受托方副本，必须把委托方副本也同步）。
            mirrors: [...new Set([...loc.mirrors, hero.store])],
            fileKeyPub,
          });
          // T16.5：接单卡直接推给委托方；推失败不影响本机接单。
          const push = body.push === false ? null
            : await tryPushCard(hero.wallet, accepted, 'accept', makeAcceptCard(hero.wallet, accepted, pushCardOpts(hero.wallet, accepted, 'accept', hero.wallet.walletId)));
          // v0.2.7：同机双钱包接单时立即自动把密文文件卡送入受托方副本；
          // 跨机由委托方收到接单卡后自动推送（onCardImported → autoSendFileForDeal）。
          if (fileKeyPub) { try { await autoSendFileForDeal(id); } catch { /* best effort */ } }
          return ok(res, { ...annotate({ deal: accepted, wallet: hero.wallet }), push });
        }
        if (parts[2] === 'relinquish') {
          // T10.3 放弃任务：当前钱包 = 当前勇者，accepted → posted（别人可接），签名留痕
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          return ok(res, annotate({ deal: relinquishQuest(loc.primary.session.store, id, caller.wallet.walletId, {
            signer: caller.wallet,
            mirrors: loc.mirrors,
          }), wallet: caller.wallet }));
        }
        if (parts[2] === 'revoke-agent') {
          // v0.2.9：把外部授权撤销信号送进履约侧。by/signer/signerWalletId 一律取当前 wallet，
          // principal 可显式传（不强制与 by 绑定，由核心权限矩阵裁决）；
          // 不采信请求体里的 pub/sig（本地签名才写证据，绝不伪称外部签名已验证）。
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const by = caller.wallet.walletId;
          try {
            const agent = typeof body.agent === 'string' ? body.agent.trim() : '';
            if (!agent) throw new Error('agent is required (wallet address or agent id)');
            if (agent === by) throw new Error('agent cannot be the revoking wallet (self-revocation is forbidden)');
            if (body.principal != null && body.principal !== 'client' && body.principal !== 'hero') {
              throw new Error('principal must be "client" or "hero"');
            }
            const loc = locateForCaller(id, by);
            const deal = revokeAgentAuthority(loc.primary.session.store, id, by, {
              agent,
              ...(body.principal != null ? { principal: body.principal } : {}),
              ...(body.reason != null ? { reason: body.reason } : {}),
              ...(body.authorityRecordRef != null ? { authorityRecordRef: body.authorityRecordRef } : {}),
              signer: caller.wallet,
              signerWalletId: by,
              mirrors: loc.mirrors,
            });
            const last = Array.isArray(deal.authorityRevocations) ? deal.authorityRevocations.at(-1) : null;
            const gateScope = authorityRevocationGateScope(
              deal, last?.agent ?? agent,
              last?.principal ?? (by === deal.client ? 'client' : 'hero'),
            );
            return ok(res, { ok: true, gateScope, deal: annotate({ deal, wallet: caller.wallet }) });
          } catch (e) {
            res.statusCode = revokeErrorStatus(e);
            return res.end(JSON.stringify({ error: oneLineApi(e) }));
          }
        }
        if (parts[2] === 'evidence') {
          // 证据同步写双方副本：先写发起方（caller 副本），再写对方
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (body.party != null && String(body.party).trim() !== caller.wallet.walletId) {
            throw new Error('party is the wallet identity itself (D-23): pass "wallet" instead of "party"');
          }
          const withEvidence = submitEvidence(loc.primary.session.store, id, caller.wallet.walletId, body.content, {
            mirrors: loc.mirrors,
          });
          const push = body.push === false ? null
            : await tryPushCard(caller.wallet, withEvidence, 'evidence', makeEvidenceCard(caller.wallet, withEvidence, body.content, pushCardOpts(caller.wallet, withEvidence, 'evidence', caller.wallet.walletId)));
          return ok(res, { ...annotate({ deal: withEvidence, wallet: caller.wallet }), push });
        }
        if (parts[2] === 'deliver') {
          // D-56：受托方点“已交付”，确认期从这一刻开始（双方副本同步）
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          const delivered = deliverQuest(loc.primary.session.store, id, caller.wallet.walletId, {
            note: body.note ?? '',
            marker: body.marker ?? body.idempotencyKey ?? null,
            mirrors: loc.mirrors,
          });
          const push = body.push === false ? null
            : await tryPushCard(caller.wallet, delivered, 'deliver', makeDeliverCard(caller.wallet, delivered, pushCardOpts(caller.wallet, delivered, 'deliver', caller.wallet.walletId)));
          // v0.2.8：reviewSec=0 的立即放行单。委托方副本也在本机时，交付即由委托方软件放行；
          // 跨机时由委托方收到 deliver-card 后立即放行（onCardImported / enforceDeadlines）。
          const immediate = Number(delivered.deadlines?.reviewSec) === 0;
          if (immediate && delivered.deadlines?.autoConfirm) {
            try { await enforceDeadlines({ dealId: id }); } catch { /* timer will retry */ }
          }
          let outDeal = delivered;
          if (immediate) {
            try {
              const copies = host.locate(id);
              const mine = copies.find((c) => c.session.wallet.walletId === caller.wallet.walletId);
              if (mine?.deal) outDeal = mine.deal;
            } catch { /* keep the delivered copy */ }
          }
          return ok(res, { ...annotate({ deal: outDeal, wallet: caller.wallet }), push });
        }
        if (parts[2] === 'select-executor') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const selected = selectExecutorQuest(loc.primary.session.store, id, caller.wallet.walletId, body.hero ?? body.worker ?? body.candidate, { mirrors: loc.mirrors });
          return ok(res, annotate({ deal: selected, wallet: caller.wallet }));
        }
        if (parts[2] === 'reject-executor') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const rejected = rejectExecutorQuest(loc.primary.session.store, id, caller.wallet.walletId, body.hero ?? body.worker ?? body.candidate, {
            reason: body.reason ?? '', mirrors: loc.mirrors,
          });
          return ok(res, annotate({ deal: rejected, wallet: caller.wallet }));
        }
        if (parts[2] === 'executor-plugin') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const updated = applyDealExecutorPlugin(loc.primary.session.store, id, body.plugin ?? body.name, {
            candidates: body.candidates ?? body.executorCandidates ?? null,
            caller: caller.wallet.walletId,
            mirrors: loc.mirrors,
          });
          return ok(res, annotate({ deal: updated, wallet: caller.wallet }));
        }
        if (parts[2] === 'deliverable-plugin') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          let contentBuffer = null;
          if (body.contentBase64 != null) {
            if (!body.filename) throw new Error('contentBase64 mode requires filename');
            contentBuffer = Buffer.from(String(body.contentBase64), 'base64');
          }
          if (body.filePath != null && !isAbsolute(String(body.filePath))) {
            throw new Error(`filePath must be an absolute path (got "${body.filePath}")`);
          }
          const updated = await applyDealDeliverablePlugin(loc.primary.session.store, id, body.plugin ?? body.mode ?? body.name, {
            recipients: body.recipients ?? [],
            threshold: body.threshold ?? body.k ?? null,
            k: body.k ?? body.threshold ?? null,
            options: body.options ?? {},
            filePath: body.filePath ?? null,
            contentBuffer,
            filename: body.filename ?? null,
            caller: caller.wallet.walletId,
            mirrors: loc.mirrors,
          });
          return ok(res, annotate({ deal: updated, wallet: caller.wallet }));
        }
        if (parts[2] === 'reissue') {
          // 只有委托方钱包可授权一键重新提交/重发失败单密文；原失败记录/哈希/证据归档保留。
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          let contentBuffer = null;
          if (body.contentBase64 != null) {
            if (body.filePath != null) throw new Error('filePath and contentBase64 are mutually exclusive');
            if (body.filename != null && typeof body.filename !== 'string') throw new Error('filename must be a string');
            contentBuffer = Buffer.from(String(body.contentBase64), 'base64');
          }
          if (body.filePath != null && !isAbsolute(String(body.filePath))) {
            throw new Error(`filePath must be an absolute path (got "${body.filePath}")`);
          }
          const beforePrompt = failurePrompt(loc.deal);
          const reissued = await reissueFailedQuest(loc.primary.session.store, id, {
            caller: caller.wallet.walletId,
            signer: caller.wallet,
            mirrors: loc.mirrors,
            filePath: body.filePath ?? null,
            contentBuffer,
            filename: body.filename ?? null,
          });
          const push = body.push === false ? null
            : await tryPushCard(caller.wallet, reissued, 'deal', makeDealCard(caller.wallet, reissued, pushCardOpts(caller.wallet, reissued, 'deal', caller.wallet.walletId)));
          return ok(res, {
            ...annotate({ deal: reissued, wallet: caller.wallet }),
            reissued: true,
            previousFailure: beforePrompt,
            push,
          });
        }
        if (parts[2] === 'object') {
          // D-56：委托方在确认期内提出异议 → 复核
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          const objected = objectQuest(loc.primary.session.store, id, caller.wallet.walletId, body.reason, {
            mirrors: loc.mirrors,
          });
          const push = body.push === false ? null
            : await tryPushCard(caller.wallet, objected, 'objection', makeObjectionCard(caller.wallet, objected, pushCardOpts(caller.wallet, objected, 'objection', caller.wallet.walletId)));
          return ok(res, { ...annotate({ deal: objected, wallet: caller.wallet }), push });
        }
        if (parts[2] === 'auto-confirm') {
          // D-56：确认期届满且无异议，委托方本机按约定放行（受托方不能触发）
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          const parties = partySessions(loc.deal);
          const autoJudge = tofuJudgeFor(loc.deal);
          const auto = await autoConfirmQuest(loc.primary.session.store, id, {
            caller: caller.wallet.walletId,
            signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
            mirrors: loc.mirrors,
            ...(autoJudge ? { tofuJudge: autoJudge } : {}),
          });
          const push = body.push === false || !auto.verdict || auto.record?.real === true ? null
            : await tryPushCard(caller.wallet, auto, 'verdict', makeVerdictCard(caller.wallet, auto, { ...pushCardOpts(caller.wallet, auto, 'verdict', caller.wallet.walletId), store: loc.primary.session.store }));
          return ok(res, { ...annotate({ deal: auto, wallet: caller.wallet }), push });
        }
        if (parts[2] === 'confirm') {
          // T16.5：受托方收到裁决卡、确认能取件后补上自己那一半签名，并把确认卡推回委托方。
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (loc.deal.hero !== caller.wallet.walletId) throw new Error('only the hero can confirm this deal');
          if (loc.deal.state !== 'settled') throw new Error(`deal is ${loc.deal.state}, cannot confirm yet`);
          const card = makeConfirmCard(caller.wallet, loc.deal, pushCardOpts(caller.wallet, loc.deal, 'confirm', caller.wallet.walletId));
          loc.primary.session.store.persist();
          const push = body.push === false ? null
            : await tryPushCard(caller.wallet, loc.deal, 'confirm', card);
          return ok(res, {
            ok: true, wallet: caller.wallet.walletId, dealId: id,
            recordHash: loc.deal.recordHash ?? null, real: loc.deal.record?.real ?? false, push,
          });
        }
        if (parts[2] === 'settle') {
          // 结算双签：只有当事方（client/hero）可触发；双方钱包各出确认签名（v0.1 同机持有全部密钥；自演风险见 README）
          const adjName = body.adjudicator || 'mock';
          if (adjName === 'ai') {
            ensureAiAdjudicator(root); // config.json 最新值兜底刷新
            const eff = effectiveAiSettings(root);
            if (!eff.aiKey) {
              throw new Error('AI adjudicator is not configured. Set an API key via POST /config {aiKey, aiBaseUrl, aiModel}, or use adjudicator=mock|manual.');
            }
          }
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (caller.wallet.walletId !== loc.deal.client && caller.wallet.walletId !== loc.deal.hero) {
            throw new Error('only a deal party (client or hero) can settle this deal');
          }
          const parties = partySessions(loc.deal);
          // manual 自判方：名字和 walletId 都接受（与 wallet 参数同一套解析），避免「party 只认 id」的坑
          let partyId = body.party ?? caller.wallet.walletId;
          if (body.party != null) {
            try { partyId = host.resolve(body.party).wallet.walletId; } catch { /* 保留原值，交给核心给出当事方校验错误 */ }
          }
          const tofuJudge = tofuJudgeFor(loc.deal);
          const settled = await settleQuest(loc.primary.session.store, id, adjName, {
            outcome: body.outcome, reason: body.reason,
            party: partyId,
            signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
            mirrors: loc.mirrors,
            ...(tofuJudge ? { tofuJudge } : {}),
          });
          // T16.5：裁决卡直接推给受托方（含放行回执/钥匙胶囊）；退款也一样。
          // 同机双签已经 real=true 时不需要再生成裁决卡（makeVerdictCard 会暂时把本机记录降为待确认）。
          // 裁决卡必须由委托方签发（它才持有本单文件钥匙 K）；同机由受托方触发结算时用本机委托方钱包。
          const verdictWallet = parties.client?.wallet
            ?? (caller.wallet.walletId === settled.client ? caller.wallet : null);
          const push = body.push === false || !settled.verdict || settled.record?.real === true || !verdictWallet ? null
            : await tryPushCard(verdictWallet, settled, 'verdict', makeVerdictCard(verdictWallet, settled, { ...pushCardOpts(verdictWallet, settled, 'verdict', verdictWallet.walletId), store: loc.primary.session.store }));
          return ok(res, {
            ...annotate({ deal: settled, wallet: caller.wallet }),
            ...(settled.state === 'failed' ? { failurePrompt: failurePrompt(settled) } : {}),
            push,
          });
        }
        if (parts[2] === 'refund') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const parties = partySessions(loc.deal);
          // T10.3：caller=client 且 posted → 取消任务（立即退还，不等超时）；其余仍按超时兜底
          const refunded = await refundQuest(loc.primary.session.store, id, {
            mirrors: loc.mirrors,
            caller: caller.wallet.walletId,
            signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
          });
          const push = body.push === false || !refunded.verdict || refunded.record?.real === true ? null
            : await tryPushCard(caller.wallet, refunded, 'verdict', makeVerdictCard(caller.wallet, refunded, { ...pushCardOpts(caller.wallet, refunded, 'verdict', caller.wallet.walletId), store: loc.primary.session.store }));
          return ok(res, { ...annotate({ deal: refunded, wallet: caller.wallet }), failurePrompt: failurePrompt(refunded), push });
        }
        // D-52：币类轨道存入确认。只有委托方能触发（每单临时私钥在委托方本机）。
        if (parts[2] === 'fund') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const out = await fundQuest(loc.primary.session.store, id, { caller: caller.wallet.walletId });
          return ok(res, { ok: true, wallet: caller.wallet.walletId, deal: annotate({ deal: out.deal, wallet: caller.wallet }), funding: out.funding });
        }
        // D-52：外部钱包广播之后，拿真实 txid 回来做只读核验。没有 txid 就没有“钱动了”的链上事实。
        if (parts[2] === 'verify-execution') {
          const caller = host.resolve(body.wallet ?? url.searchParams.get('wallet'));
          const loc = locateForCaller(id, caller.wallet.walletId);
          const deal = await verifyRailExecution(loc.primary.session.store, id, {
            caller: caller.wallet.walletId,
            txid: body.txid,
            phase: body.phase ?? null,
          });
          return ok(res, { ok: true, wallet: caller.wallet.walletId, deal: annotate({ deal, wallet: caller.wallet }) });
        }
        // T11.7 opencode 一等裁判（X-v0 新增端点）：生成判词临时文件（中文走文件，绕开 cmd 引号）
        // → 本机 opencode CLI 非交互执行（读 logideal_get_deal 卷宗）→ 解析 LOGIDEAL_VERDICT/REASON
        // → 走既有 manual 结算双签流程。MCP 工具面见 mcp.js；runOpencode 可注入（测试不烧真实额度）。
        if (parts[2] === 'opencode-judge') {
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (loc.deal.client !== caller.wallet.walletId) throw new Error('only the client wallet may trigger opencode-judge');
          if (!opencodeConfigHasLogideal(ocHome)) {
            return ok(res, { ok: false, message: '先到设置页一键对接本机 opencode' });
          }
          const promptFile = join(tmpdir(), `logideal-judge-${id}-${Date.now()}.txt`);
          await writeFile(promptFile, [
            '你是 LogiDeal 的裁判。用 logideal_get_deal 工具读取任务 ' + id + '；',
            '依据其中的条款与双方证明判断受托方是否履约；不要调用 logideal_settle；',
            '最后两行严格按格式输出：',
            '第一行 LOGIDEAL_VERDICT: release 或 LOGIDEAL_VERDICT: refund',
            '第二行 LOGIDEAL_REASON: <不超过200字的中文理由>',
          ].join('\n'), 'utf8');
          try {
            const { stdout } = await runOpencodeFn(promptFile);
            const verdicts = [...String(stdout).matchAll(/LOGIDEAL_VERDICT:\s*(release|refund)/g)];
            const reasons = [...String(stdout).matchAll(/LOGIDEAL_REASON:\s*(.+)/g)];
            const verdict = verdicts.length ? verdicts[verdicts.length - 1][1] : null;
            const reason = reasons.length ? reasons[reasons.length - 1][1].trim().slice(0, 200) : '';
            if (!verdict) {
              return ok(res, { ok: false, message: 'opencode 裁判没跑起来：回复里没有判定结果，你可以用"我自己判定"' });
            }
            const parties = partySessions(loc.deal);
            const settled = await settleQuest(loc.primary.session.store, id, 'manual', {
              outcome: verdict,
              reason: 'opencode 裁判：' + (reason || 'opencode 未给出理由'),
              party: caller.wallet.walletId,
              signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
              mirrors: loc.mirrors,
            });
            return ok(res, { ok: true, verdict, deal: annotate({ deal: settled, wallet: caller.wallet }) });
          } catch (e) {
            return ok(res, { ok: false, message: 'opencode 裁判没跑起来：' + String(e?.message || e).slice(0, 120) + '，你可以用"我自己判定"' });
          } finally {
            await unlink(promptFile).catch(() => {}); // 临时判词文件用完即删
          }
        }
        // ===== D-32 AI 追问（听审）=====
        // 一次调用 = AI 的一轮：读卷宗 + 已有问答 → 要么直接裁定（settle），
        // 要么提出 1~2 个问题（最多 2 轮，每轮答复限时 10 分钟）。次数用完后 AI 不得再问。
        if (parts[2] === 'hear') {
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          if (loc.deal.client !== caller.wallet.walletId) throw new Error('only the client wallet may run the hearing');
          if (!loc.deal.hero) throw new Error('还没有受托方承接，不能追问');
          const open = hearingOpenRound(loc.deal);
          if (open && Date.now() <= Date.parse(open.deadline)) {
            return ok(res, { ok: true, waiting: true, hearing: open });
          }
          if (open) expireHearing(loc.primary.session.store, id, { mirrors: loc.mirrors });

          const oc = opencodeConfigHasLogideal(ocHome);
          const eff = ensureAiAdjudicator(root);
          if (!oc && !eff.aiKey) {
            return ok(res, { ok: false, message: '先到设置页一键对接本机 opencode，或填写模型端点' });
          }
          const caseText = hearingCaseText(loc.deal);
          const header = hearingPromptHeader(loc.deal);
          let outText = '';
          if (oc) {
            const promptFile = join(tmpdir(), `logideal-hear-${id}-${Date.now()}.txt`);
            await writeFile(promptFile, [
              '你是 LogiDeal 的裁判。可以用 logideal_get_deal 工具读取任务 ' + id + ' 的完整卷宗与双签，',
              '但下面已经给你全部事实，直接判断即可；不要调用 logideal_settle。',
              '',
              header,
              '',
              caseText,
              '',
              HEARING_FORMAT,
            ].join('\n'), 'utf8');
            try {
              const { stdout } = await runOpencodeFn(promptFile);
              outText = stdout;
            } catch (e) {
              return ok(res, { ok: false, message: 'AI 裁判没跑起来：' + String(e?.message || e).slice(0, 120) + '，你可以用"我自己判定"' });
            } finally {
              await unlink(promptFile).catch(() => {});
            }
          } else {
            try {
              outText = await callOpenAICompatible({
                baseUrl: eff.aiBaseUrl || 'https://api.deepseek.com/v1',
                apiKey: eff.aiKey,
                model: eff.aiModel || 'deepseek-chat',
                system: '你是交易仲裁者。只依据给定的事实判断，不得编造；按格式只输出判定或追问。',
                user: [header, '', caseText, '', HEARING_FORMAT].join('\n'),
              });
            } catch (e) {
              return ok(res, { ok: false, message: 'AI 裁判没跑起来：' + String(e?.message || e).slice(0, 120) + '，你可以用"我自己判定"' });
            }
          }

          const parsed = parseHearingOutput(outText);
          const roundsUsed = hearingRoundsUsed(loc.deal);
          if (!parsed.verdict && parsed.asks.length) {
            if (roundsUsed >= HEARING_MAX_ROUNDS) {
              return ok(res, { ok: false, message: 'AI 的追问次数已用完却没给结论，请用"我自己判定"' });
            }
            const asked = askHearing(loc.primary.session.store, id, parsed.asks, { mirrors: loc.mirrors });
            return ok(res, {
              ok: true,
              hearing: hearingOpenRound(asked),
              deal: annotate({ deal: asked, wallet: caller.wallet }),
            });
          }
          if (!parsed.verdict) {
            return ok(res, { ok: false, message: 'AI 没给出结论，你可以用"我自己判定"' });
          }
          const parties = partySessions(loc.deal);
          const via = roundsUsed ? `AI 裁判（经 ${roundsUsed} 轮追问）` : 'AI 裁判';
          const settled = await settleQuest(loc.primary.session.store, id, 'manual', {
            outcome: parsed.verdict,
            reason: `${via}：${parsed.reason || 'AI 未给出理由'}`,
            party: caller.wallet.walletId,
            signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
            mirrors: loc.mirrors,
          });
          return ok(res, { ok: true, verdict: parsed.verdict, deal: annotate({ deal: settled, wallet: caller.wallet }) });
        }
        // 当事方答复：只写自己的问答，不触发 AI（UI 收齐后再调 /hear，避免一个请求里跑两次模型）
        if (parts[2] === 'hearing-answer') {
          const caller = host.resolve(body.wallet);
          const loc = locateForCaller(id, caller.wallet.walletId);
          const r = answerHearing(loc.primary.session.store, id, caller.wallet.walletId, body.answers, { mirrors: loc.mirrors });
          return ok(res, {
            ok: true,
            allAnswered: r.allAnswered,
            hearing: hearingOpenRound(r.deal) || null,
            deal: annotate({ deal: r.deal, wallet: caller.wallet }),
          });
        }
      }
      // 传输通道（T16.x）：列出已注册的通道 + 本机配置的中继地址，顺手探活。
      // 跟 AI 配置一样：地址由用户自己填，我们不托管任何中继。
      if (req.method === 'GET' && url.pathname === '/transports') {
        const eff = effectiveTransportSettings(root);
        const relay = eff.relayUrl ? await probeRelay(eff.relayUrl, 2000) : { ok: false, error: 'not configured' };
        return ok(res, {
          transports: listTransports(),
          configured: { relayUrl: eff.relayUrl, transportPlugin: eff.transportPlugin },
          relay,
        });
      }
      // T9.3 AI 配置：保存到 data/config.json（只写此文件；key 不回显）
      // A2（P1 配置被抹）：留空语义统一——aiKey/aiBaseUrl/aiModel 空字符串或 undefined = 保持已有值，只有非空才覆盖
      if (req.method === 'POST' && url.pathname === '/config') {
        const body = await readBody(req);
        const cur = readLocalConfig(root);
        const next = { ...cur };
        const keepIfEmpty = (k) => {
          const v = String(body[k] ?? '').trim();
          if (v !== '') next[k] = v; // 空 = 不改（防设置页保存空字段抹掉已有值）
        };
        keepIfEmpty('aiKey');
        keepIfEmpty('aiBaseUrl');
        keepIfEmpty('aiModel');
        // 传输通道（T16.x）：relayUrl = 你自己开的中继地址；transportPlugin = 自定义通道插件文件。
        // 空 = 不改；显式 null = 清空（关掉这个通道）。
        const relayUrl = String(body.relayUrl ?? '').trim();
        if (relayUrl && !/^https?:\/\//i.test(relayUrl)) throw new Error('relayUrl must start with http:// or https://');
        for (const k of ['relayUrl', 'transportPlugin']) {
          if (Object.prototype.hasOwnProperty.call(body, k) && body[k] === null) delete next[k];
          else keepIfEmpty(k);
        }
        // T13 Step 3：加密方式下拉（只列已注册算法）。切换只影响“新封印”，旧 asset 按自身 crypto 解。
        const cryptoName = String(body.crypto ?? '').trim();
        if (cryptoName) { setActiveCrypto(cryptoName); next.crypto = cryptoName; }
        await writeFile(join(root, 'config.json'), JSON.stringify(next, null, 2));
        ensureAiAdjudicator(root); // 保存即生效，无需重启
        const eff = effectiveAiSettings(root);
        const tr = effectiveTransportSettings(root);
        return ok(res, { saved: true, aiKeySet: !!next.aiKey || !!eff.aiKey, aiBaseUrl: next.aiBaseUrl || '', aiModel: next.aiModel || '', crypto: activeCryptoName(), relayUrl: tr.relayUrl });
      }
      // T10.2 一键对接本机 opencode：把 logideal MCP 写入 ~/.config/opencode/opencode.jsonc（或 .json）
      // 注释安全 merge：有注释做文本级插入（保留注释），无注释走 JSON.parse；
      // 幂等：已有相同 command 的 logideal 条目则跳过写入；body.home 仅测试用（默认 = 当前用户主目录）
      if (req.method === 'POST' && url.pathname === '/setup-opencode') {
        const body = await readBody(req);
        const home = String(body.home || process.env.USERPROFILE || process.env.HOME || '').trim();
        if (!home) throw new Error('cannot locate the user home directory (USERPROFILE/HOME)');
        return ok(res, await setupOpencodeMcp({ home, coreDir: dirname(UI_DIR), dataDir: resolvePath(root), probeVersion: probeFn }));
      }
      // T9.4 AI 帮写条款：用已配置的 AI 起草判定标准草稿（复用 adjudicator.js 的公共调用函数）
      if (req.method === 'POST' && url.pathname === '/ai-draft') {
        const body = await readBody(req);
        const field = String(body.field ?? '判定标准').trim().slice(0, 40);
        const idea = String(body.idea ?? '').trim();
        const name = String(body.name ?? '').trim().slice(0, 200);
        const content = String(body.content ?? '').trim().slice(0, 2000);
        const reward = String(body.reward ?? '').trim().slice(0, 200);
        if (!idea && !name && !content) throw new Error('idea is required（一句话描述你想委托的任务）');
        const eff = ensureAiAdjudicator(root);
        if (!eff.aiKey) {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: '尚未配置 AI：请到设置页填写 AI Key（或设 LOGIDEAL_AI_KEY 环境变量）后再用 AI 帮写判定标准。' }));
        }
        const draft = await callOpenAICompatible({
          baseUrl: eff.aiBaseUrl || 'https://api.deepseek.com/v1',
          apiKey: eff.aiKey,
          model: eff.aiModel || 'deepseek-chat',
          system: DRAFT_SYSTEM_PROMPT,
          user: [
            `字段：${field}`,
            name ? `委托名称：${name}` : '',
            content ? `已有内容：${content}` : '',
            reward ? `报酬说明：${reward}` : '',
            idea ? `这一栏用户已写：${idea}` : '',
          ].filter(Boolean).join('\n'),
        });
        const refused = parseDraftRefusal(draft);
        if (refused) throw new Error(`已拒绝起草：${refused}`);
        return ok(res, { ok: true, draft: String(draft).trim() });
      }
      // T13 Step 5（D-30）：opencode 起草——没填模型 Key 但已对接本机 opencode 时，
      // 用用户已写的内容做底稿让 AI 改写（不是凭空生成）。与原 /ai-draft 并存，语义不变。
      if (req.method === 'POST' && url.pathname === '/opencode-draft') {
        const body = await readBody(req);
        const field = String(body.field ?? '委托内容').trim().slice(0, 40);
        const name = String(body.name ?? '').trim().slice(0, 200);
        const content = String(body.content ?? '').trim().slice(0, 2000);
        const reward = String(body.reward ?? '').trim().slice(0, 200);
        const idea = String(body.idea ?? '').trim().slice(0, 2000);
        if (!name && !content && !idea) throw new Error('先写一句委托内容，AI 才有东西可改');
        if (!opencodeConfigHasLogideal(ocHome)) {
          res.statusCode = 400;
          return res.end(JSON.stringify({ error: '还没接 AI：到设置页一键对接 opencode，或填写模型端点' }));
        }
        const promptFile = join(tmpdir(), `logideal-draft-${Date.now()}.txt`);
        await writeFile(promptFile, [
          DRAFT_SYSTEM_PROMPT,
          '',
          `要起草的字段：${field}`,
          name ? `委托名称：${name}` : '',
          content ? `委托内容：${content}` : '',
          reward ? `报酬说明：${reward}` : '',
          idea ? `这一栏用户已写：${idea}` : '',
          '',
          '输出格式：第一行写 LOGIDEAL_DRAFT:，从第二行开始是正文；若要拒绝，只写 LOGIDEAL_REFUSE: 加一句原因。',
        ].filter(Boolean).join('\n'), 'utf8');
        try {
          const { stdout } = await runOpencodeFn(promptFile);
          const text = String(stdout).replace(/\u001b\[[0-9;]*m/g, '');
          const m = text.match(/LOGIDEAL_DRAFT:\s*([\s\S]+)/);
          const draft = (m ? m[1] : '').trim().slice(0, 4000);
          if (!draft) {
            res.statusCode = 502;
            return res.end(JSON.stringify({ error: 'AI 没给出草稿，请稍后再试或自己填写' }));
          }
          const refused = parseDraftRefusal(draft);
          if (refused) {
            res.statusCode = 400;
            return res.end(JSON.stringify({ error: `已拒绝起草：${refused}` }));
          }
          return ok(res, { ok: true, draft, via: 'opencode' });
        } catch (e) {
          res.statusCode = 502;
          return res.end(JSON.stringify({ error: 'AI 起草没跑起来：' + String(e?.message || e).slice(0, 100) + '，你可以自己填写' }));
        } finally {
          await unlink(promptFile).catch(() => {});
        }
      }
      // 机读发现：AI 探到 base URL 时不再只拿到人类 HTML
      if (req.method === 'GET' && url.pathname === '/api') {
        return ok(res, apiIndex());
      }
      if (req.method === 'GET' && url.pathname === '/plugins') {
        return ok(res, {
          ok: true,
          keyCustodians: listKeyCustodians(),
          activeKeyCustodian: activeKeyCustodianName(),
          authorityProviders: listAuthorityProviders(),
          activeAuthorityProvider: activeAuthorityProviderName(),
          executorPlugins: listExecutorPlugins(),
          activeExecutorPlugin: activeExecutorPluginName(),
          deliverablePlugins: listDeliverablePlugins(),
          activeDeliverablePlugin: activeDeliverablePluginName(),
          localCrackingRisk: localCrackingRisk(),
          futureTopologyBoundaries: futureTopologyBoundaries(),
        });
      }
      if (req.method === 'POST' && url.pathname === '/plugins') {
        // 全可插拔：显式加载/切换托管、授权、执行器或拆分交付插件；不传插件文件时仅切换/移除已注册实现。
        const body = await readBody(req);
        if (body.plugin) await loadAuthorityPlugin(body.plugin);
        if (body.executorPlugin) {
          const loaded = await loadExecutorPlugin(body.executorPlugin, { replace: !!body.replace });
          return ok(res, { ok: true, loadedExecutorPlugin: loaded, executorPlugins: listExecutorPlugins() });
        }
        if (body.deliverablePlugin) {
          const loaded = await loadDeliverablePlugin(body.deliverablePlugin, { replace: !!body.replace });
          return ok(res, { ok: true, loadedDeliverablePlugin: loaded, deliverablePlugins: listDeliverablePlugins() });
        }
        if (body.executorAction || body.activeExecutor != null) {
          const action = String(body.executorAction || 'activate');
          const name = body.name ?? body.executorName ?? body.activeExecutor;
          if (action === 'remove') removeExecutorPlugin(name);
          else if (action === 'disable') disableExecutorPlugin(name);
          else if (action === 'enable') enableExecutorPlugin(name);
          else setActiveExecutorPlugin(name);
          return ok(res, {
            ok: true,
            activeExecutorPlugin: activeExecutorPluginName(),
            executorPlugins: listExecutorPlugins({ includeDisabled: true }),
          });
        }
        if (body.deliverableAction || body.activeDeliverable != null) {
          const action = String(body.deliverableAction || 'activate');
          const name = body.name ?? body.deliverableName ?? body.activeDeliverable;
          if (action === 'remove') removeDeliverablePlugin(name);
          else if (action === 'disable') disableDeliverablePlugin(name);
          else if (action === 'enable') enableDeliverablePlugin(name);
          else setActiveDeliverablePlugin(name);
          return ok(res, {
            ok: true,
            activeDeliverablePlugin: activeDeliverablePluginName(),
            deliverablePlugins: listDeliverablePlugins({ includeDisabled: true }),
          });
        }
        if (body.name) {
          setActiveAuthorityProvider(body.name);
          return ok(res, { ok: true, activeAuthorityProvider: activeAuthorityProviderName() });
        }
        if (body.keyCustodian) {
          setActiveKeyCustodian(body.keyCustodian);
          return ok(res, { ok: true, activeKeyCustodian: activeKeyCustodianName() });
        }
        return ok(res, {
          ok: true,
          keyCustodians: listKeyCustodians(),
          authorityProviders: listAuthorityProviders(),
          executorPlugins: listExecutorPlugins(),
          activeExecutorPlugin: activeExecutorPluginName(),
          deliverablePlugins: listDeliverablePlugins(),
          activeDeliverablePlugin: activeDeliverablePluginName(),
          localCrackingRisk: localCrackingRisk(),
          futureTopologyBoundaries: futureTopologyBoundaries(),
        });
      }
      if (req.method === 'GET' && url.pathname === '/openapi.json') {
        return ok(res, openapiSpec());
      }
      if (req.method === 'GET' && url.pathname === '/meta') {
        // T4.1 只读辅助端点：UI 设置页所需元信息（key 只报是否就位，不泄露内容）
        const env = process.env;
        const eff = effectiveAiSettings(root, env); // T9.3：env 优先、config.json 兜底
        const ws = host.list();
        const def = ws.length ? host.default() : null;
        const s0 = def ? host.resolve(def.walletId) : null;
        const firstRun = isFirstRun();
        return ok(res, {
          ok: true,
          dataDir: host.root,
          wallets: ws.map((w) => ({ walletId: w.walletId, name: w.name, createdAt: w.createdAt })),
          defaultWallet: def ? def.walletId : null,
          firstRun,
          onboarding: firstRun ? {
            walletId: def ? def.walletId : null,
            name: def ? def.name : null,
            needsName: !def || def.name === 'me' || def.name === 'default',
            hint: 'Name your wallet (a label only; the wallet id never changes), then post a quest and let another wallet accept it.',
          } : null,
          reputation: host.reputation(), // 信誉统计：只计已核实（双签）且非测试记录
          adjudicators: ['mock', 'manual', ...(eff.aiKey ? ['ai'] : [])],
          keyCustodians: listKeyCustodians(),
          activeKeyCustodian: activeKeyCustodianName(),
          authorityProviders: listAuthorityProviders(),
          activeAuthorityProvider: activeAuthorityProviderName(),
          executorPlugins: listExecutorPlugins(),
          activeExecutorPlugin: activeExecutorPluginName(),
          deliverablePlugins: listDeliverablePlugins(),
          activeDeliverablePlugin: activeDeliverablePluginName(),
          localCrackingRisk: localCrackingRisk(),
          futureTopologyBoundaries: futureTopologyBoundaries(),
          cryptos: listCryptos(), // T13 Step 3：设置页“加密方式”下拉只列已注册算法
          activeCrypto: activeCryptoName(),
          ocHooked: opencodeConfigHasLogideal(ocHome), // T11.7：全局 opencode 配置已含 logideal 条目（只读探测）
          aiEnv: {
            LOGIDEAL_AI_KEY: !!eff.aiKey,
            LOGIDEAL_AI_KEY_SOURCE: eff.keySource, // 'env' | 'config' | 'none'
            LOGIDEAL_AI_BASE_URL: eff.aiBaseUrl || '',
            LOGIDEAL_AI_MODEL: eff.aiModel || '',
          },
          aiPrompts: {
            judge: JUDGE_SYSTEM_PROMPT_VERSION,
            draft: DRAFT_SYSTEM_PROMPT_VERSION,
            aml: AML_SYSTEM_PROMPT_VERSION,
            propositionGate: true, // T14：AI 判 release 时再跑确定性闸门
          },
          connectors: s0 ? {
            allowlistMode: s0.registry.state.allowlistMode,
            list: Object.values(s0.registry.state.connectors),
            denylist: s0.registry.state.denylist,
            quarantined: s0.registry.state.quarantined,
          } : { allowlistMode: null, list: [], denylist: [], quarantined: [] },
        });
      }
      if (req.method === 'GET' && url.pathname === '/health') {
        const ws = host.list();
        const firstRun = isFirstRun();
        const def = ws.length ? host.default() : null;
        return ok(res, {
          ok: true,
          name: 'logideal',
          version: VERSION,
          protocol: PROTO_VERSION, // D-45：强制升级/对齐版本——两边必须一致才允许交易
          wallets: ws.length,
          defaultWallet: def ? def.walletId : null,
          firstRun,
          ready: ws.length >= 2,
          hint: ws.length >= 2 ? null
            : ws.length === 1
              ? 'Only one wallet. A deal needs two identities: create a second wallet (POST /wallets {name}) before accept.'
              : 'No wallet yet. Create one (POST /wallets {name}, or POST /onboarding {name}).',
          next: ws.length >= 2 ? 'POST /deals' : 'POST /wallets {name}',
          localCrackingRisk: localCrackingRisk(),
          futureTopologyBoundaries: futureTopologyBoundaries(),
          executorPlugins: listExecutorPlugins(),
          deliverablePlugins: listDeliverablePlugins(),
        });
      }
      res.statusCode = 404;
      return res.end(JSON.stringify({ error: 'not found' }));
    } catch (e) {
      const msg = oneLineApi(e);
      res.statusCode = /not found/i.test(msg) ? 404 : 400;
      return res.end(JSON.stringify({ error: msg }));
    }
  });

  // T4.1：仅绑定 127.0.0.1（UI 只限本机使用，不对局域网暴露）
  server.listen(port, '127.0.0.1', () => {
    console.log(`[logideal] API listening on http://127.0.0.1:${port}`);
    console.log(`[logideal] UI: http://127.0.0.1:${port}/`);
    const legacy = legacyStructureNotice(root);
    if (legacy) console.log(`[logideal] ${legacy}`);
    const ws = host.list();
    console.log(`[logideal] 本机钱包（${ws.length} 个，默认身份见 *）：`);
    for (const w of ws) {
      console.log(`[logideal]   ${w.walletId === host.default().walletId ? '*' : ' '} ${w.name} (${walletIdShort(w.walletId)})  ${w.dir}`);
    }
    console.log(`[logideal] v${VERSION} 协议 ${PROTO_VERSION}：新单要求同一版本；新软件可以接手完成旧单。`);
    console.log('[logideal] 本机信任模型：wallet.key 与数据同机，本机文件可读即可取钱；结构化面值随单走，语义声明仍由人负责。');
    // D-56：启动即检查一次确认期，之后每分钟检查；定时器不阻止进程退出。
    enforceDeadlines().catch(() => {});
    // T16.5：启动即拉取（每个钱包一遍）；之后每 30 秒再收一次，对方的卡片自动入库。
    pullAllInboxes({ root, host, onPeer: onPeerImported, onCard: onCardImported })
      .then(() => autoSendPendingFileCards()).catch(() => {});
    // T16.9：再挂常驻监听（文件夹 fs.watch / Nostr 持久订阅），新卡片到达即导入。
    ensureWatch();
  });
  const deadlineTimer = setInterval(() => { enforceDeadlines().catch(() => {}); }, 60 * 1000);
  if (typeof deadlineTimer.unref === 'function') deadlineTimer.unref();
  const courierTimer = setInterval(() => {
    ensureWatch(); // 通道身份可能是后来才创建的：兜底补启动监听
    pullAllInboxes({ root, host, onPeer: onPeerImported, onCard: onCardImported })
      .then(() => autoSendPendingFileCards()).catch(() => {});
  }, 30 * 1000);
  if (typeof courierTimer.unref === 'function') courierTimer.unref();
  server.on('close', () => {
    clearInterval(deadlineTimer);
    clearInterval(courierTimer);
    try { courierWatcher?.stop(); } catch { /* ignore */ }
    courierWatcher = null;
  });
  return server;
}

// ===== 机读索引 / OpenAPI（AI 第一用户的发现性）=====
function apiIndex() {
  return {
    ok: true,
    name: 'logideal',
    version: VERSION,
    summary: 'Local quest wallet: post a contract with funds escrowed, another wallet accepts, evidence is judged, money is released or refunded.',
    quickstart: [
      'GET /health (check ready)',
      'POST /wallets {name} x2 (client + hero; MCP: logideal_wallet action=create)',
      'POST /deals {wallet,title,filePath|contentBase64+filename,faceValue,terms}',
      'POST /deals/:id/accept {wallet}',
      'POST /deals/:id/evidence {wallet,content}',
      'POST /deals/:id/deliver {wallet,note} (D-56: hero marks delivered; reviewSec=0 releases immediately)',
      'POST /deals/:id/object {wallet,reason} (D-56: client objects in a custom review window)',
      'POST /deals/:id/auto-confirm {wallet} (D-56/v0.2.8: client-side release after review window; immediate when reviewSec=0)',
      'POST /deals/:id/settle {wallet,adjudicator?}',
      'GET /deals/:id/download?party=<wallet> (settled entitled recipient; success never auto-burns)',
      'Failure only: ciphertext+K auto-burn, evidence/hash/dual-signed record kept; client wallet reissues via POST /deals/:id/reissue {wallet}',
      'Optional plugins: POST /deals {executorPlugin, executorCandidates, deliverable}; POST /deals/:id/select-executor|reject-executor|executor-plugin|deliverable-plugin',
    ],
    endpoints: [
      'GET /health', 'GET /meta', 'GET /openapi.json', 'GET /rails', 'GET /plugins', 'POST /plugins',
      'GET /wallets', 'POST /wallets', 'PATCH /wallets/:id', 'POST /wallets/:id/delete', 'POST /wallets/:id/default', 'POST /onboarding',
      'GET /deals', 'GET /deals/:id', 'POST /deals', 'POST /deals/:id/accept', 'POST /deals/:id/evidence', 'POST /deals/:id/deliver', 'POST /deals/:id/object', 'POST /deals/:id/auto-confirm', 'POST /deals/:id/settle', 'POST /deals/:id/refund', 'POST /deals/:id/reissue', 'POST /deals/:id/select-executor', 'POST /deals/:id/reject-executor', 'POST /deals/:id/executor-plugin', 'POST /deals/:id/deliverable-plugin', 'POST /deals/:id/revoke-agent', 'POST /deals/:id/fund', 'POST /deals/:id/verify-execution', 'GET /deals/:id/verify', 'GET /deals/:id/receipt', 'GET /deals/:id/proof', 'GET /deals/:id/verdict-audit', 'GET /deals/:id/download',
      'POST /deals/:id/export {wallet,kind}', 'POST /deals/import {wallet,card} (supports revocation-card for cross-machine authority revocation)',
      'POST /deals/:id/task-code {wallet} (v0.2.6: arm deal + return one combined task code)',
      'POST /tasks/import {code,wallet?,waitSec?} (v0.2.6: pair + auto-align wallet + wait for deal)',
      'GET /peers', 'GET /peers/card', 'POST /peers {wallet,card}',
      'POST /connectors', 'POST /connectors/:id/deny', 'POST /connectors/quarantine-scan',
      'POST /config', 'GET /transports', 'POST /ai-draft', 'POST /setup-opencode',
      'GET /observers', 'POST /verify/payment', 'POST /verify/address', 'POST /verify/address/challenge',
    ],
    mcp: 'stdio: node bin/logideal-mcp.js --data <dir>',
  };
}

function openapiSpec() {
  const body = { type: 'object' };
  const res = { description: 'JSON result' };
  return {
    openapi: '3.0.3',
    info: { title: 'LogiDeal local API', version: VERSION, description: 'Local-only quest wallet API. All writes are wallet-scoped; wallet = account = identity.' },
    servers: [{ url: 'http://127.0.0.1:8787' }],
    paths: {
      '/health': { get: { summary: 'Health + readiness (ready = two wallets exist)', responses: { 200: res } } },
      '/meta': { get: { summary: 'Wallets, default wallet, firstRun, reputation, AI/crypto/connector state', responses: { 200: res } } },
      '/wallets': {
        get: { summary: 'List wallets', responses: { 200: res } },
        post: { summary: 'Create wallet', requestBody: { content: { 'application/json': { schema: { ...body, required: ['name'], properties: { name: { type: 'string' } } } } } }, responses: { 200: res } },
      },
      '/wallets/{id}': { patch: { summary: 'Rename wallet (label only)', responses: { 200: res } } },
      '/wallets/{id}/default': { post: { summary: 'Set the default wallet used when wallet is omitted', responses: { 200: res } } },
      '/wallets/{id}/delete': { post: { summary: 'Delete wallet (confirmName required; records are lost)', responses: { 200: res } } },
      '/onboarding': { post: { summary: 'First-run: optionally name the first wallet, mark onboarding done', responses: { 200: res } } },
      '/deals': {
        get: { summary: 'List deals (optional ?wallet= scopes to one identity)', responses: { 200: res } },
        post: { summary: 'Post a quest and escrow one asset (filePath, or contentBase64+filename)', responses: { 200: res } },
      },
      '/deals/{id}': { get: { summary: 'Deal detail (404 if unknown)', responses: { 200: res, 404: res } } },
      '/deals/{id}/accept': { post: { summary: 'Accept as hero wallet (must differ from client)', responses: { 200: res } } },
      '/deals/{id}/evidence': { post: { summary: 'Submit evidence', responses: { 200: res } } },
      '/deals/{id}/deliver': { post: { summary: 'D-56/v0.2.8: hero marks the deal delivered; starts the client review window (reviewSec=0 releases immediately when the client copy is local)', responses: { 200: res } } },
      '/deals/{id}/object': { post: { summary: 'D-56: client objects within a custom review window; moves the deal to adjudicating', responses: { 200: res } } },
      '/deals/{id}/auto-confirm': { post: { summary: 'D-56/v0.2.8: client-side release after the review window expires with no objection; immediate-release deals have reviewSec=0', responses: { 200: res } } },
      '/deals/{id}/task-code': { post: { summary: 'v0.2.6: arm a posted deal and return one combined task code (logideal-task:v1:..., carries the signed pair card + deal id) so the hero pairs and receives the deal in one paste/scan', responses: { 200: res, 400: res } } },
      '/tasks/import': { post: { summary: 'v0.2.6: paste a combined task code; auto-selects the matching local wallet, pairs the peer, auto-returns your pair card, and waits briefly for the deal card (body: {code, wallet?, waitSec?})', responses: { 200: res, 400: res } } },
      '/deals/{id}/settle': { post: { summary: 'Adjudicate and settle (adjudicator=mock|ai|manual); idempotent once a final record exists', responses: { 200: res } } },
      '/deals/{id}/refund': { post: { summary: 'Transaction failure fallback: timeout or client cancel; burns ciphertext+K, preserves evidence/hash/dual-signed failure record', responses: { 200: res } } },
      '/deals/{id}/reissue': { post: { summary: 'Client-authorized one-click reissue of ciphertext after a failed transaction (validates original plaintext sha256; archives previous failure record/hash)', responses: { 200: res, 400: res, 403: res } } },
      '/deals/{id}/select-executor': { post: { summary: 'Multi-executor client-select plugin: client selects one delivered executor', responses: { 200: res, 400: res, 403: res } } },
      '/deals/{id}/reject-executor': { post: { summary: 'Multi-executor plugin: client rejects an executor delivery; plugin may promote a fallback/substitute', responses: { 200: res, 400: res, 403: res } } },
      '/deals/{id}/executor-plugin': { post: { summary: 'Select/switch executor plugin metadata on an existing or old-migrated deal without changing signed snapshots/recordHash', responses: { 200: res, 400: res, 403: res } } },
      '/deals/{id}/deliverable-plugin': { post: { summary: 'Select split-deliverable plugin metadata on an existing or old-migrated deal without changing signed snapshots/recordHash', responses: { 200: res, 400: res, 403: res } } },
      '/deals/{id}/revoke-agent': {
        post: {
          summary: 'Revoke an agent authority for an active deal (by/signer resolved from the current wallet; principal is not bound to by and is decided by the core permission matrix; pub/sig in the body are ignored and produced by that wallet; response carries gateScope)',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['agent'],
                  properties: {
                    wallet: { type: 'string', description: 'Current revoking wallet (walletId or name); omitted = default wallet' },
                    agent: { type: 'string', description: 'Agent identifier to revoke; must differ from the current wallet' },
                    principal: { enum: ['client', 'hero'], description: 'Authorization principal whose agent is revoked; not bound to the revoking wallet (client wallet may revoke hero or client-side agents; hero wallet only hero-side agents). Omitted = inferred from the revoking wallet role' },
                    reason: { type: 'string', maxLength: 2000 },
                    authorityRecordRef: { type: 'string', description: 'External authority record reference (stored verbatim, not verified)' },
                    pub: { type: 'string', description: 'Ignored: signer public key is derived from the resolved wallet' },
                    sig: { type: 'string', description: 'Ignored: signature is produced by the resolved wallet' },
                  },
                },
              },
            },
          },
          responses: { 200: { description: 'JSON result with deal and gateScope (whether agent equals a deal party wallet and which actions are gated; non-wallet agent IDs only block auto-confirm and, for hero-side revocation, downgrade release to refund)' }, 400: res, 403: res, 404: res, 409: res },
        },
      },
      '/deals/import': {
        post: {
          summary: 'Import a signed card (pair-card, deal-card, accept-card, evidence-card, deliver-card, objection-card, file-card, verdict-card, confirm-card, coin-presign-card, revocation-card)',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  ...body,
                  required: ['card'],
                  properties: {
                    wallet: { type: 'string', description: 'Importing wallet (walletId or name); omitted = default wallet' },
                    card: { type: ['string', 'object'], description: 'Card envelope JSON; revocation-card carries authority revocation fields + dealId + proto + core' },
                  },
                },
              },
            },
          },
          responses: { 200: res, 400: res },
        },
      },
      '/deals/{id}/fund': { post: { summary: 'D-52: confirm a coin deposit, freeze UTXOs, pre-sign release PSBT (no broadcast)', responses: { 200: res, 400: res } } },
      '/deals/{id}/verify-execution': { post: { summary: 'D-52: after YOU broadcast, verify the real txid with the read-only observer (optional phase:"release"|"refund"; only txid receipts are executable)', responses: { 200: res, 400: res } } },
      '/deals/{id}/download': { get: { summary: 'Claim money (party = wallet id or name); success never auto-burns ciphertext/key; failed transactions return failurePrompt and require client reissue', responses: { 200: { description: 'Decrypted asset bytes' }, 403: res } } },
      '/plugins': {
        get: { summary: 'List key custody/authority/executor/deliverable plugins plus honest local-cracking risk declaration and future topology boundaries', responses: { 200: res } },
        post: { summary: 'Load/select/enable/disable/remove optional plugins (authority, executor, deliverable)', responses: { 200: res, 400: res } },
      },
      '/deals/{id}/receipt': { get: { summary: 'Export an independently verifiable settlement receipt (record + party public keys + recordHash; no keys or file contents); verify offline with logideal-verify', responses: { 200: res, 403: res } } },
      '/deals/{id}/proof': { get: { summary: 'Export the full-chain Deal Proof v1 (schema logideal-deal-proof@1): signed posting/accepting snapshots + receipt + rail release receipt; client wallet only; verify offline with logideal-verify', responses: { 200: res, 403: res } } },
      '/observers': { get: { summary: 'List read-only chain observers (readOnly=true, movesFunds=false)', responses: { 200: res } } },
      '/verify/payment': { post: { summary: 'Read-only verification of a payment (address, txid, amount, minConf); no keys, no broadcast', responses: { 200: res, 400: res } } },
      '/verify/address': { post: { summary: 'Read-only proof that a pubkey controls a P2PKH/P2WPKH address (domain-separated challenge)', responses: { 200: res, 400: res } } },
      '/verify/address/challenge': { post: { summary: 'Build a domain-separated address-ownership challenge (dealId + address + unique nonce)', responses: { 200: res, 400: res } } },
    },
  };
}

function profileOf(session) {
  const w = session.wallet;
  return { walletId: w.walletId, short: walletIdShort(w.walletId), name: w.name, createdAt: w.createdAt, dir: w.dir };
}

function annotate({ deal, wallet }) {
  return {
    ...deal,
    ...(Array.isArray(deal.evidence) ? { evidenceCount: deal.evidence.length } : {}),
    deadline: deadlineStatus(deal),
    ...(deal.state === 'failed' ? { failurePrompt: failurePrompt(deal) } : {}),
    wallet: wallet.walletId,
    walletName: wallet.name,
  };
}

// 挂单方副本标注（聚合之外的详情视角：home 优先）
function annotateCopy(c) {
  return {
    ...c.deal,
    ...(c.deal.state === 'failed' ? { failurePrompt: failurePrompt(c.deal) } : {}),
    wallet: c.session.wallet.walletId,
    walletName: c.session.wallet.name,
  };
}

// escrow 所在目录 = 挂单方（client）钱包目录（钱加密在 client 的 wallet.key 下）
function homeWalletDir(host, id) {
  const c = host.locate(id).find((x) => x.isHome);
  if (!c) throw new Error('client wallet not found (money escrow lives in the client wallet dir)');
  return c.session.wallet.dir;
}

// T4.1 静态文件：路径限定在 ui/ 内（relative 判穿越），未知类型/不存在 → 404
async function serveStatic(res, relName) {
  const file = join(UI_DIR, relName);
  const rel = relative(UI_DIR, file);
  const data = rel && !rel.startsWith('..') && !isAbsolute(rel)
    ? await readFile(file).catch(() => null)
    : null;
  const type = data ? STATIC_MIME[extname(file).toLowerCase()] : null;
  if (!data || !type) {
    res.statusCode = 404;
    return res.end(JSON.stringify({ error: 'not found' }));
  }
  res.setHeader('Content-Type', type);
  res.setHeader('Cache-Control', 'no-store'); // A1（P1 缓存地狱）：UI 永不缓存，用户永远拿到最新界面
  res.statusCode = 200;
  res.end(data);
}

function ok(res, data) {
  res.statusCode = 200;
  res.end(JSON.stringify(data, null, 2));
}

// 错误一律一句话：不把 Node 异常换行/堆栈透给机读调用方
function oneLineApi(e) {
  return String(e?.message || e).replace(/\s+/g, ' ').trim() || 'unknown error';
}

// 授权撤销的状态码语义：优先用核心附带的 .status，缺省按消息映射到 400/404/409/403
function revokeErrorStatus(e) {
  const s = Number(e?.status);
  if ([400, 403, 404, 409].includes(s)) return s;
  const msg = oneLineApi(e);
  if (/not found/i.test(msg)) return 404;
  if (/already revoked/i.test(msg)) return 409;
  if (/principal must be|agent is required|self-revocation|cannot be the revoking wallet/i.test(msg)) return 400;
  if (/only the|only a deal party|signer|not authorized/i.test(msg)) return 403;
  return 400;
}

const MAX_BODY_BYTES = 8 * 1024 * 1024; // file-card 最多带 4 MB 密文（base64 后约 5.3 MB），留余量防打满内存

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        req.destroy();
        reject(new Error(`request body too large (max ${MAX_BODY_BYTES} bytes)`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      const buf = Buffer.concat(chunks).toString('utf8');
      if (!buf) return resolve({});
      try {
        const parsed = JSON.parse(buf);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new Error('invalid JSON body: expected an object'));
        }
        resolve(parsed);
      } catch { reject(new Error('invalid JSON body')); }
    });
    req.on('error', (e) => {
      if (!settled) { settled = true; reject(e); }
    });
  });
}

// ===== T10.2 一键对接本机 opencode（JSONC 注释安全 merge，文本级插入保留注释）=====
// 定位顺序：<home>/.config/opencode/opencode.jsonc → opencode.json（无则创建 .json）；
// 写入 mcp.servers.logideal = {type:'local', command:['node', <logideal>\bin\logideal-mcp.js, '--data', <data 绝对路径>]}；
// 幂等：已存在同 command 的 logideal 条目 → 跳过写入（文件内容稳定）。
const OC_MSG_WROTE = '已写入配置，重启 opencode 后生效；重启后任意 opencode Agent 都能用 logideal 工具当裁判';
const OC_MSG_ALREADY = '已对接：opencode 配置里已有相同的 logideal 裁判入口，无需重复写入';

// JSONC 状态机扫描：跳过字符串/行注释/块注释；onChar 返回数字 = 命中下标立即返回，返回 null 继续
function jsoncScan(text, onChar, start = 0) {
  let inStr = false, esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; continue; }
    if (c === '/' && text[i + 1] === '/') { const nl = text.indexOf('\n', i); i = nl < 0 ? text.length : nl; continue; }
    if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); if (e < 0) return -1; i = e + 1; continue; }
    const r = onChar(c, i);
    if (typeof r === 'number') return r;
  }
  return -1;
}

function jsoncHasComments(text) {
  let inStr = false, esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; continue; }
    if (c === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) return true; // 注释（字符串外）
  }
  return false;
}

// 从开括号下标找配对闭括号（字符串/注释感知）
function jsoncMatchingBrace(text, openIdx) {
  let depth = 0;
  return jsoncScan(text, (c, i) => {
    if (c === '{' || c === '[') { depth++; return null; }
    if (c === '}' || c === ']') { depth--; return depth === 0 ? i : null; }
    return null;
  }, openIdx);
}

// 在 [from..to] 内找 "key": { … } 的对象 span（{ 与 } 下标）
function jsoncKeySpan(text, key, from, to) {
  const m = new RegExp(`"${key}"\\s*:`).exec(text.slice(from, to + 1));
  if (!m) return null;
  let i = from + m.index + m[0].length;
  while (i <= to && /\s/.test(text[i])) i++;
  if (text[i] !== '{') return null;
  const close = jsoncMatchingBrace(text, i);
  return close < 0 ? null : { start: i, end: close };
}

// 在对象内插入一个键值（保留原注释/缩进；空对象不加逗号，尾逗号自动处理）
function jsoncInsertInto(text, span, entryText) {
  const inner = text.slice(span.start + 1, span.end).replace(/[,\s]*$/, '');
  const comma = inner.trim() ? ',' : '';
  return text.slice(0, span.start + 1) + inner + comma + entryText + '\n' + text.slice(span.end);
}

// 在 servers 对象内找已有 "logideal": {…} 条目（返回 span + 文本），无则 null
function jsoncFindEntry(text, span, key) {
  const seg = text.slice(span.start + 1, span.end);
  const m = new RegExp(`"${key}"\\s*:`).exec(seg);
  if (!m) return null;
  let i = span.start + 1 + m.index + m[0].length;
  while (/\s/.test(text[i])) i++;
  if (text[i] !== '{') return null;
  const close = jsoncMatchingBrace(text, i);
  if (close < 0) return null;
  return { start: i, end: close, text: text.slice(i, close + 1) };
}

// T11.8：opencode 配置格式版本——V1（CLI <2，如 1.18.11）服务器条目直挂 mcp；V2（CLI ≥2）在 mcp.servers 下。
// 写前探测 `opencode --version`（probeVersion 可注入，测试不真调 CLI）；拿不到版本号默认按 V1（当前现实）。
export async function setupOpencodeMcp({ home, coreDir, dataDir, probeVersion }) {
  const dir = join(home, '.config', 'opencode');
  const jsoncPath = join(dir, 'opencode.jsonc');
  const jsonPath = join(dir, 'opencode.json');
  const path = existsSync(jsoncPath) ? jsoncPath : jsonPath; // .jsonc 优先；都不存在 → 创建 .json
  const entry = { type: 'local', command: ['node', join(coreDir, 'bin', 'logideal-mcp.js'), '--data', dataDir] };
  const wrote = { ok: true, wrote: true, path, message: OC_MSG_WROTE };
  const already = { ok: true, wrote: false, path, message: OC_MSG_ALREADY };
  mkdirSync(dir, { recursive: true });
  const major = await opencodeMajorVersion(probeVersion);
  const useV2 = (major ?? 1) >= 2;
  const text0 = existsSync(path) ? readFileSync(path, 'utf8') : null;
  // 写前备份（同日覆盖）：只在实际写入时执行；新文件创建不做备份
  const save = (finalText) => {
    if (text0 != null) backupOpencodeConfig(path, text0);
    writeFileSync(path, finalText);
    return wrote;
  };
  if (text0 == null) {
    const init = useV2 ? { mcp: { servers: { logideal: entry } } } : { mcp: { logideal: entry } };
    writeFileSync(path, JSON.stringify(init, null, 2) + '\n');
    return wrote;
  }
  // 无注释 → 直接 JSON.parse 合并（标准路径，幂等；顺带把旧格式迁移成目标格式）
  if (!jsoncHasComments(text0)) {
    let obj;
    try { obj = JSON.parse(text0) || {}; } catch { throw new Error('opencode 配置文件不是合法 JSON，请先修复语法错误再一键对接'); }
    const mcp = obj.mcp && typeof obj.mcp === 'object' ? obj.mcp : {};
    const nextMcp = normalizeMcp(mcp, useV2); // V2↔V1 迁移：条目统一上提/下沉，不丢任何服务器
    if (useV2) nextMcp.servers = { ...nextMcp.servers, logideal: entry };
    else nextMcp.logideal = entry;
    const finalText = JSON.stringify({ ...obj, mcp: nextMcp }, null, 2) + '\n';
    if (finalText === JSON.stringify(obj, null, 2) + '\n') return already; // 内容与格式都已到位 → 幂等不写
    return save(finalText);
  }
  // 有注释 → 文本级操作，注释原样保留
  const rootOpen = jsoncScan(text0, (c, i) => (c === '{' ? i : null));
  if (rootOpen < 0) throw new Error('opencode 配置文件里没找到顶层 { }，无法自动对接');
  const rootClose = jsoncMatchingBrace(text0, rootOpen);
  if (rootClose < 0) throw new Error('opencode 配置文件大括号不配对，无法自动对接');
  const mcpSpan = jsoncKeySpan(text0, 'mcp', rootOpen + 1, rootClose);
  if (!mcpSpan) {
    const mcpVal = useV2 ? { servers: { logideal: entry } } : { logideal: entry };
    return save(jsoncInsertInto(text0, { start: rootOpen, end: rootClose }, `\n  "mcp": ${JSON.stringify(mcpVal)}`));
  }
  const serversSpan = jsoncKeySpan(text0, 'servers', mcpSpan.start + 1, mcpSpan.end);
  const curEntry = serversSpan ? jsoncFindEntry(text0, serversSpan, 'logideal') : jsoncFindEntry(text0, mcpSpan, 'logideal');
  const cmdMatch = (() => {
    if (!curEntry) return false;
    let o = null;
    try { o = JSON.parse(curEntry.text.replace(/[\s,]*$/, '')); } catch { return false; }
    return JSON.stringify(o?.command ?? []) === JSON.stringify(entry.command);
  })();
  // V2 → V1 迁移（文本手术）：去掉 "servers": 包裹，servers 内的条目（含各自注释）上提到 mcp 直下；
  // 旧 logideal（command 不同）随迁移原位更新；迁移后无 logideal 则再插入。
  if (!useV2 && serversSpan) {
    const keyStart = text0.lastIndexOf('"servers"', serversSpan.start);
    const rel = serversSpan.start + 1;
    let inner = text0.slice(rel, serversSpan.end).replace(/[,\s]*$/, '');
    if (curEntry) inner = inner.slice(0, curEntry.start - rel) + JSON.stringify(entry) + inner.slice(curEntry.end - rel);
    const text1 = text0.slice(0, keyStart) + inner + text0.slice(serversSpan.end + 1);
    if (curEntry) return save(text1); // 旧条目已随迁移更新到位
    const mcpSpan1 = jsoncKeySpan(text1, 'mcp', rootOpen + 1, rootClose);
    return save(jsoncInsertInto(text1, mcpSpan1, `\n    "logideal": ${JSON.stringify(entry)}`));
  }
  // 目标 V1 且已直挂：command 一致 → 幂等；不一致 → 原地更新
  if (!useV2 && !serversSpan && curEntry) {
    if (cmdMatch) return already;
    return save(text0.slice(0, curEntry.start) + JSON.stringify(entry) + text0.slice(curEntry.end + 1));
  }
  // 目标 V2：条目放 servers（已有条目原地更新/插入；无 servers 先造）
  if (useV2) {
    if (serversSpan && curEntry) {
      if (cmdMatch) return already;
      return save(text0.slice(0, curEntry.start) + JSON.stringify(entry) + text0.slice(curEntry.end + 1));
    }
    if (serversSpan) return save(jsoncInsertInto(text0, serversSpan, `\n      "logideal": ${JSON.stringify(entry)}`));
    return save(jsoncInsertInto(text0, mcpSpan, `\n    "servers": ${JSON.stringify({ logideal: entry })}`));
  }
  // 目标 V1、无 servers、mcp 内无条目 → 直插 mcp
  return save(jsoncInsertInto(text0, mcpSpan, `\n    "logideal": ${JSON.stringify(entry)}`));
}

// T11.8：把 mcp 结构统一成目标格式（direct 与 servers 条目合并；同名时 servers 更新者胜）
function normalizeMcp(mcp, useV2) {
  const direct = {};
  const servers = {};
  for (const [k, v] of Object.entries(mcp || {})) {
    if (k === 'servers') Object.assign(servers, v && typeof v === 'object' ? v : {});
    else direct[k] = v;
  }
  const merged = { ...direct, ...servers };
  return useV2 ? { servers: merged } : merged;
}

// T11.8：写前备份 opencode.jsonc.bak-<yyyymmdd>（同日覆盖，简单策略）
function backupOpencodeConfig(path, originalText) {
  const d = new Date();
  const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
  writeFileSync(`${path}.bak-${ymd}`, originalText);
}

// T11.8：版本探测。probeVersion 注入时直接用其返回值（测试）；否则真实跑一次 `opencode --version`（1 秒兜底）。
async function opencodeMajorVersion(probe) {
  const raw = probe ? await probe() : await probeOpencodeVersion();
  const m = /(\d+)\./.exec(String(raw ?? ''));
  const n = m ? Number(m[1]) : NaN;
  return Number.isFinite(n) ? n : null; // null = 拿不到版本号 → 调用方按 V1 处理
}

function probeOpencodeVersion() {
  return new Promise((resolveP) => {
    let out = '';
    let done = false;
    const finish = () => { if (!done) { done = true; resolveP(out); } };
    const args = process.platform === 'win32'
      ? ['cmd.exe', ['/d', '/s', '/c', 'opencode --version']]
      : ['opencode', ['--version']];
    const child = spawn(args[0], args[1], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout?.on('data', (c) => { out += c; });
    child.on('error', finish);
    child.on('close', finish);
    setTimeout(() => { try { child.kill(); } catch { /* dead */ } finish(); }, 1000);
  });
}

// T11.7：只读探测全局 opencode 配置是否已含 logideal 条目（/meta ocHooked 与 opencode-judge 前置共用；只读不写）
// T11.8：V1（mcp.logideal）与 V2（mcp.servers.logideal）两种格式都认，任一存在即 true
function opencodeConfigHasLogideal(home) {
  if (!home) return false;
  const dir = join(home, '.config', 'opencode');
  const path = existsSync(join(dir, 'opencode.jsonc')) ? join(dir, 'opencode.jsonc')
    : existsSync(join(dir, 'opencode.json')) ? join(dir, 'opencode.json') : null;
  if (!path) return false;
  let text;
  try { text = readFileSync(path, 'utf8'); } catch { return false; }
  if (!jsoncHasComments(text)) {
    let obj;
    try { obj = JSON.parse(text); } catch { return false; }
    return !!(obj?.mcp?.logideal || obj?.mcp?.servers?.logideal);
  }
  return /"logideal"\s*:\s*\{/.test(text); // 有注释 → 文本级探测（不动注释；两种位置都命中）
}

// T11.9：解析真正的 opencode 可执行文件，绕开 npm 的 .cmd 垫片
// 根因（多轮对照实验）：npm 全局命令 opencode.cmd 只是垫片，内容为
// `"%dp0%\node_modules\opencode-ai\bin\opencode.exe" %*`；经 cmd.exe /c + .cmd 垫片传参时参数被污染，
// `opencode run "msg" --auto -f "文件"` 无论文件是否存在、在不在工作区一律报 File not found
// （连项目里现成的 README.md 都报找不到）；直接 spawn 真 exe + args 数组则一切正常。
// 做法：读垫片文本 → 正则提取 "…\opencode.exe" → %dp0% 还原为垫片所在目录 → existsSync 校验。
// 兜底：%APPDATA%\npm\node_modules\opencode-ai\bin\opencode.exe；都找不到返回 null（调用方退回 cmd.exe 垫片）。
// 非 Windows 直接返回 'opencode'。结果缓存（一次进程只解析一次）。
let opencodeExeCache; // undefined=未解析 / null=Windows 下未找到 / string=可执行文件
function whereOpencodeShims() {
  return new Promise((r) => {
    const paths = [];
    let done = false;
    let timer = null;
    const finish = () => { if (done) return; done = true; if (timer) clearTimeout(timer); r(paths); };
    let child;
    try {
      child = spawn('cmd.exe', ['/d', '/s', '/c', 'where opencode.cmd'], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch { finish(); return; }
    let buf = '';
    child.stdout?.on('data', (c) => { buf += c; });
    child.on('error', finish);
    child.on('close', () => {
      for (const line of String(buf).split(/\r?\n/)) {
        const p = line.trim();
        if (p) paths.push(p);
      }
      finish();
    });
    timer = setTimeout(() => { try { child.kill(); } catch { /* dead */ } finish(); }, 1500);
  });
}
async function resolveOpencodeExe() {
  if (opencodeExeCache !== undefined) return opencodeExeCache;
  if (process.platform !== 'win32') { opencodeExeCache = 'opencode'; return opencodeExeCache; }
  const appData = String(process.env.APPDATA || '').trim();
  const shims = [];
  if (appData) shims.push(join(appData, 'npm', 'opencode.cmd'));
  for (const p of await whereOpencodeShims()) if (!shims.includes(p)) shims.push(p); // where 兜底（自定义 npm 前缀）
  let exe = null;
  for (const shim of shims) {
    let text;
    try { if (!existsSync(shim)) continue; text = readFileSync(shim, 'utf8'); } catch { continue; }
    const m = text.match(/"([^"]*\.exe)"/i);
    if (!m) continue;
    const base = dirname(shim);
    // %dp0% / %~dp0 都还原成垫片所在目录（%~dp0 自带结尾反斜杠，统一补一个）
    const raw = m[1].replace(/%~?dp0%?/gi, base.endsWith('\\') ? base : base + '\\');
    const abs = resolvePath(raw);
    if (existsSync(abs)) { exe = abs; break; }
  }
  if (!exe && appData) {
    const fb = join(appData, 'npm', 'node_modules', 'opencode-ai', 'bin', 'opencode.exe');
    if (existsSync(fb)) exe = fb;
  }
  opencodeExeCache = exe;
  return opencodeExeCache;
}

// T11.7 默认执行器：优先 spawn 解析出的真 exe（T11.9，不经 cmd.exe 垫片，参数不被污染）；
// 解析失败才退回原 cmd.exe /d /s /c 路径。消息保持 ASCII，中文判词全走临时文件，绕开 cmd 引号地狱。
// 超时 480 秒 kill（真实模型可能很慢，UI 已有「裁判进行中…」等待态）；失败/超时 throw（端点层转成一句话 ok:false）。
const OPENCODE_TIMEOUT_MS = 480000;
const OPENCODE_RUN_MSG = 'Follow the instructions in the attached file exactly.';
async function spawnOpencodeRun(promptFile) {
  const exe = await resolveOpencodeExe();
  // --auto 必须带上：放行未被显式拒绝的权限（MCP 工具调用等），但 --auto 并不覆盖 external_directory
  // ——真正让临时判词文件免权限的是下面的 cwd（工作区内），见函数内注释
  // exe 路径：直接 spawn(exe, args 数组)，argv 原样传递（垫片污染的根因就在这条链路上）
  // 兜底路径（exe === null）：沿用 cmd.exe /d /s /c 调 opencode 垫片
  const args = exe
    ? [exe, ['run', OPENCODE_RUN_MSG, '--auto', '-f', promptFile]]
    : process.platform === 'win32'
      ? ['cmd.exe', ['/d', '/s', '/c', `opencode run "${OPENCODE_RUN_MSG}" --auto -f "${promptFile}"`]]
      : ['opencode', ['run', OPENCODE_RUN_MSG, '--auto', '-f', promptFile]];
  return new Promise((resolveP, rejectP) => {
    // 两级免权限原理：①cwd = 判词文件所在目录 → opencode 工作区 = 进程 cwd，临时判词文件落在工作区内，
    // 根本不触发 external_directory 权限（实测 --auto 不吃这个权限）；②--auto 放行未被显式拒绝的其余权限
    // （MCP 工具调用如 logideal_get_deal 免审批）。二者缺一不可。
    // stdio[0]='ignore' 必须：opencode run 在非 TTY 下会等 stdin EOF，stdin 留着管道就 480 秒挂起无输出。
    const child = spawn(args[0], args[1], { windowsHide: true, cwd: dirname(promptFile), stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      try { child.kill(); } catch { /* already dead */ }
      rejectP(new Error('超时（480 秒）'));
    }, OPENCODE_TIMEOUT_MS);
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', (e) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      rejectP(e);
    });
    child.on('close', (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (code !== 0) rejectP(new Error(`退出码 ${code}${stderr ? '：' + String(stderr).trim().split('\n')[0].slice(0, 120) : ''}`));
      else resolveP({ stdout, stderr });
    });
  });
}

async function defaultRunOpencode(promptFile) {
  if (process.platform === 'win32') {
    const found = await new Promise((r) => {
      const c = spawn('cmd.exe', ['/d', '/s', '/c', 'where opencode'], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
      c.on('close', (code) => r(code === 0));
      c.on('error', () => r(false));
    });
    if (!found) throw new Error('没找到 opencode 命令——先安装 opencode，再到设置页一键对接');
  }
  return spawnOpencodeRun(promptFile);
}
