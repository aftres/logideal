// LogiDeal v0.1 — MCP server（stdio JSON-RPC 2.0，零依赖，协议版本 2025-06-18）
// 与 REST 同一核心的两个外壳（docs/MCP-SPEC.md §1）：全部复用 deal.js/wallet.js，不复制逻辑。
// 统一返回包络 {ok, deal?, error?}：error 是给 Agent 读的一句话，无堆栈。
// D-20 语义：委托方挂任务存钱（加密资产入托管）→ 勇者接单交证据 → 裁决：settled 建记录钱给勇者 / failed 阅后即焚钱退还
// D-23 账户层：钱包 = 账号 = 身份证；所有工具加可选 wallet 参数（缺省 = config.json 里显式记住的默认钱包）；
// client/hero = 钱包 walletId；同一钱包不能接自己挂的任务；双签齐全的记录才 real=true「已核实」。
// 26 工具：9 个交易/查询 + 期限交付/异议/自动确认（D-56）+ logideal_wallet（AI 自助建号/改名/切换）+ logideal_download（AI 取回奖励）
// + logideal_verify_payment / logideal_verify_address（只读链上核验与地址归属证明，2026-12-04 §10 第 3 步）
// + logideal_coin（D-52：2-of-2 存入/预签/产出 tx/广播后核验）
// + logideal_peer_card / logideal_add_peer / logideal_transport_status / logideal_pull_cards（配对与收件通道工具，17 → 21）
// + logideal_deal_receipt / logideal_verify_receipt（成交收据导出与离线校验，21 → 23）。
// + logideal_deal_proof / logideal_verify_proof（全链路成交证明包导出与离线校验，23 → 25）。
// + logideal_revoke_agent（v0.2.9：外部授权撤销信号送进履约侧，25 → 26）。
// + logideal_verdict_audit（裁决前输入承诺 + 独立裁决收据 + negativeRecord 离线复算，26 → 27）。
// + logideal_reissue_deal / logideal_plugins（失败单客户端一键重发密文 + 可插拔执行器/拆分插件，27 → 29）。
import { createInterface } from 'node:readline';
import { statSync, accessSync, constants as fsConstants, mkdirSync, writeFileSync } from 'node:fs';
import { isAbsolute, resolve, join } from 'node:path';
import { STATES, postQuest, acceptQuest, revokeAgentAuthority, authorityRevocationGateScope, submitEvidence, settleQuest, refundQuest, fundQuest, verifyRailExecution, deliverQuest, selectExecutorQuest, rejectExecutorQuest, objectQuest, autoConfirmQuest, deadlineStatus, reissueFailedQuest, failurePrompt, applyDealExecutorPlugin, applyDealDeliverablePlugin } from './deal.js';
import { listExecutorPlugins, activeExecutorPluginName, setActiveExecutorPlugin, registerExecutorPlugin, removeExecutorPlugin, disableExecutorPlugin, enableExecutorPlugin, loadExecutorPlugin } from './executors.js';
import { listDeliverablePlugins, activeDeliverablePluginName, setActiveDeliverablePlugin, registerDeliverablePlugin, removeDeliverablePlugin, disableDeliverablePlugin, enableDeliverablePlugin, loadDeliverablePlugin } from './deliverables.js';
import { localCrackingRisk, futureTopologyBoundaries } from './risk.js';
import { ensureAiAdjudicator, effectiveAiSettings, readLocalConfig } from './adjudicator.js';
import { escrow } from './escrow.js';
import { openWalletHost, walletIdShort, legacyStructureNotice } from './wallet.js';
import { verifyPayment as verifyChainPayment, verifyAddressProof as verifyChainAddressProof, buildAddressChallenge as buildChainChallenge } from './observer.js';
import { getRail } from './rail.js';
import { importCoinPresignCard, makeCoinPresignCard, makePairCard, addPeerFromCard } from './peer.js';
import { courierInvite, inviteLine, courierStatus, pullCards, pushCardToPeer } from './courier.js';
import { exportDealReceipt, verifyDealReceipt } from './deal-receipt.js';
import { exportDealProof, verifyDealProof } from './deal-proof.js';
import { verifyVerdictChain } from './verdict-audit.js';
import { createDealFileKey } from './deal-filekey.js';
import { tofuUnwrapEnvelopeForDelivery } from './tofu.js';
import { judgeFromEnv } from './tofu3-judge.js';
import { VERSION, PROTO_VERSION } from './version.js';

export const PROTOCOL_VERSION = '2025-06-18';

const WALLET_PARAM = {
  name: 'wallet',
  type: 'string',
  description: 'Optional wallet (walletId or name): which local wallet acts. Omitted = the default wallet saved in config.json (set it with logideal_wallet action=default; it never drifts when new wallets are created). Wallet = account = identity (D-23): a wallet can both post and accept quests.',
};

// ===== 工具清单（26 个，命名 logideal_*，接口面冻结 X-v0）=====
const TOOLS = [
  {
    name: 'logideal_health',
    description: 'Check LogiDeal health and readiness. Returns {ok, wallets, defaultWallet, firstRun, ready, hint, next}. ready=true means at least two wallets exist, which is what a real quest needs (a wallet cannot accept its own quest). If ready=false, call logideal_wallet action=create {name:"hero"} first. firstRun=true means this is a fresh install and the wallet still has the placeholder name.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'logideal_list_deals',
    description: 'List all LogiDeal quests across ALL local wallets (aggregated board, each deal annotated with its posting wallet). Optional "state" filters by quest state: posted|accepted|adjudicating|settled|failed.',
    inputSchema: { type: 'object', properties: { state: { type: 'string', description: 'Filter by quest state (posted/accepted/adjudicating/settled/failed)' } } },
  },
  {
    name: 'logideal_get_deal',
    description: 'Get full details of one LogiDeal quest by id: client/hero wallet ids, the deposited money file (asset name/sha256/size), faceValue, evidence, verdict, record (with clientSig/heroSig/settleConfirmedSig and real "verified" flag) and recordHash. External AI judges (e.g. an opencode agent) use this to read the case file: terms, evidence, dual signatures.',
    inputSchema: { type: 'object', properties: { id: { type: 'string', description: 'Quest id, e.g. deal_xxx' } }, required: ['id'] },
  },
  {
    name: 'logideal_create_deal',
    description: 'Step 1: a client wallet posts a quest and deposits ONE asset — this deposited asset IS the money (a generic asset, e.g. picture coins). It is encrypted at rest with AES-256-GCM (per-wallet wallet.key); no plaintext ever touches disk. Before encryption the file is identified locally by magic bytes (never by its extension): only a public summary (plaintext sha256, size, true MIME, image width/height, optional thumbnail hash) travels with the card. A name/category you assert is stored as a SIGNED CLAIM, not a verified fact. The client is the wallet identity itself (wallet = account = identity). faceValue is a free-form declared string (e.g. "100 picture coins") — v0.1 does NOT verify it. Optional test:true marks a test quest (its record is never counted as real). Provide the asset as EITHER filePath (absolute local path to an existing readable file) OR contentBase64 + filename (for content you hold in memory). Local trust model: ANY file readable on this machine can be deposited — never point filePath at keys, credentials or private files. Flow: create_deal -> accept_deal -> submit_evidence -> settle -> download. The posting wallet signs the deal (clientSig).',
    inputSchema: {
      type: 'object',
      properties: {
        wallet: WALLET_PARAM,
        client: { type: 'string', description: 'Deprecated: the client is the wallet itself — pass "wallet" instead. Only accepted if it equals the resolved wallet id.' },
        title: { type: 'string', description: 'Short quest title' },
        filePath: { type: 'string', description: 'Absolute local path of the money file to deposit (must exist and be readable). Mutually exclusive with contentBase64.' },
        contentBase64: { type: 'string', description: 'Base64 bytes of the money asset, for content held in memory. Requires filename. Mutually exclusive with filePath.' },
        filename: { type: 'string', description: 'Filename to record when using contentBase64' },
        claim: {
          type: 'object',
          description: 'D-46: what YOU say this asset is (e.g. {name:"《星空》", category:"artwork"}). Stored as a signed declaration, never as a verified fact.',
          properties: {
            name: { type: 'string', maxLength: 200 },
            category: { type: 'string', maxLength: 40 },
          },
          additionalProperties: false,
        },
        previewFilePath: { type: 'string', description: 'D-46 optional thumbnail as an absolute image path. It is a DERIVED preview, not the original. Mutually exclusive with previewBase64.' },
        previewBase64: { type: 'string', description: 'D-46 optional thumbnail bytes (must be a real image). Mutually exclusive with previewFilePath.' },
        faceValue: { type: 'string', description: 'Human label for the face value, e.g. "100 picture coins" (declared, not verified)' },
        value: {
          type: 'object',
          description: 'D-44 structured value the machine can actually pay: {kind:"file"|"coin"|"token", amount:"<positive integer>", unit?:"sat", minConf?:1}. file/token are indivisible (amount must be "1"). Omit for the current default {kind:"file", amount:"1"}.',
          properties: {
            kind: { enum: ['file', 'coin', 'token'] },
            amount: { type: 'string', pattern: '^[0-9]+$' },
            unit: { type: 'string' },
            minConf: { type: 'integer', minimum: 0 },
          },
          required: ['kind', 'amount'],
        },
        terms: { type: 'string', description: 'Judging criteria as text, e.g. "hero submits evidence containing fulfilled -> release"' },
        deadlines: {
          type: 'object',
          description: 'D-56/v0.2.8 optional signed deadlines: {acceptBy:"<ISO>", deliverBy:"<ISO>", reviewSec?:0..604800 (default 0 = immediate release on delivery; use >0 for a custom confirmation window, max 7 days), objectionSec?:1..259200 (default 86400), deliveryGraceSec?:0..86400, autoConfirm?:true}. All times are UTC ISO strings and are signed into the deal snapshot. Omit for the legacy flow.',
          properties: {
            acceptBy: { type: 'string' },
            deliverBy: { type: 'string' },
            reviewSec: { type: 'number' },
            objectionSec: { type: 'number' },
            deliveryGraceSec: { type: 'number' },
            autoConfirm: { type: 'boolean' },
          },
          required: ['acceptBy', 'deliverBy'],
        },
        timeoutSec: { type: 'number', description: 'Timeout in seconds after which anyone can force a refund (default 86400)' },
        connector: { type: 'string', description: 'Optional third-party connector id (gated by allowlist/denylist)' },
        rail: { type: 'string', description: 'D-40 asset rail: "file" (default, escrow a file) or "btc-coin" (BTC 2-of-2, no file; requires value.kind="coin", unit="sat")' },
        executorPlugin: { type: 'string', description: 'Optional multi-executor plugin: race | client-select | fallback (or a loaded custom plugin). Default single-hero flow when omitted.' },
        executorCandidates: { type: 'array', items: { type: 'string' }, description: 'Optional candidate hero wallet ids when executorPlugin is set. Candidates accept concurrently; winner is decided by the plugin.' },
        deliverable: {
          type: 'object',
          description: 'Optional split-deliverable plugin: {plugin|mode:"threshold-shares"|"plaintext-chunks"|"full-copy-capsules", recipients:[walletId|{id,publicKey}], threshold|k?}. Default single-file flow when omitted.',
          properties: {
            plugin: { type: 'string' },
            mode: { type: 'string' },
            recipients: { type: 'array' },
            threshold: { type: 'number' },
            k: { type: 'number' },
          },
        },
        test: { type: 'boolean', description: 'Optional: mark as test quest — its record.real is always false and it is excluded from reputation stats' },
        tofu: {
          type: ['boolean', 'object'],
          description: 'Tofu v3 whole-key mode (experimental): true, or {anchorDir, judgeId, judgePub, maxAttempts?}. Needs the local noise anchor directory and the pinned adjudicator identity (or env LOGIDEAL_TOFU3_ANCHOR_DIR / LOGIDEAL_TOFU3_JUDGE_ID / LOGIDEAL_TOFU3_JUDGE_PUB). When tofu is asked for, a missing anchor/judge is an explicit error — it NEVER silently creates a legacy deal. Mutually exclusive with split deliverables, previews and non-file rails.',
          properties: {
            anchorDir: { type: 'string' },
            judgeId: { type: 'string' },
            judgePub: { type: 'string' },
            maxAttempts: { type: 'integer', minimum: 1, maximum: 10 },
          },
        },
      },
      required: ['title', 'faceValue'],
    },
  },
  {
    name: 'logideal_accept_deal',
    description: 'Step 2: a hero wallet accepts a posted LogiDeal quest and becomes its executor. Accepting means the hero wallet agrees to all terms of the quest. The hero is the wallet identity itself (D-23): pass "wallet". A wallet CANNOT accept its own quest (self-dealing is blocked at the wallet layer, D-22). On accept the deal is mirrored into the hero wallet store and the hero signs it (heroSig); afterwards evidence/verdict updates are written to both copies.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Quest id' }, wallet: WALLET_PARAM },
      required: ['id'],
    },
  },
  {
    name: 'logideal_deliver_deal',
    description: 'D-56/v0.2.8 Step 3a: the hero wallet marks a deadline deal delivered. Starts the client confirmation window (delivery.at + deadlines.reviewSec). With the default reviewSec=0 the client software releases immediately on delivery; with a custom reviewSec>0 the hero UI shows that the client is confirming the delivery until review.deadline. Only the current hero can call it, and only before deadlines.deliverBy. The delivery note becomes evidence. After a custom delivery the client can confirm receipt, object, or let the review window expire and auto-release.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        note: { type: 'string', description: 'Optional delivery note (becomes evidence, max 2000 chars)' },
        marker: { type: 'string', description: 'Optional idempotency marker: retrying deliver with the same marker is a no-op (no second marker, recordHash unchanged).' },
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_object_deal',
    description: 'D-56 Step 3b: the client wallet objects to a delivered deadline deal during the review window. The reason is required (max 2000 chars); the deal moves to adjudicating and the objection is recorded in the final record as dispute. After the review deadline no objection is accepted — the auto-release rule has already taken effect.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        reason: { type: 'string', description: 'Why the delivery is not acceptable (required, max 2000 chars)' },
      },
      required: ['id', 'reason'],
    },
  },
  {
    name: 'logideal_auto_confirm',
    description: 'D-56/v0.2.8: the client software releases a delivered deadline deal after the review window expired with no objection. For reviewSec=0 deals the window is already expired at delivery, so this is the immediate-release call. Only the client wallet may call this, and only after review.deadline; the hero cannot force it. The record is marked autoConfirmed:true. If the client machine was offline, it runs on the next start.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Quest id' }, wallet: WALLET_PARAM },
      required: ['id'],
    },
  },
  {
    name: 'logideal_submit_evidence',
    description: 'Step 3: one quest party wallet (client or hero) submits execution evidence text, e.g. "task done. fulfilled." Mock adjudication: hero evidence containing "fulfilled" releases the money to the hero. The submitting party is the wallet identity itself (D-23): pass "wallet". Evidence is written to BOTH wallet copies. Transaction failure preserves evidence, hashes and the dual-signed failure record; only ciphertext + key K are auto-burned on failure.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        party: { type: 'string', description: 'Deprecated (D-23): the party is the wallet itself — pass "wallet" instead. Only accepted if it equals the resolved wallet id.' },
        content: { type: 'string', description: 'Evidence text (for mock adjudication: hero saying "fulfilled" releases the money)' },
      },
      required: ['id', 'content'],
    },
  },
  {
    name: 'logideal_settle',
    description: 'Step 4: trigger adjudication of a LogiDeal quest. adjudicator="mock" (default, deterministic: hero evidence containing "fulfilled" -> release) or "ai" (requires LOGIDEAL_AI_KEY env or config). adjudicator="manual": no AI involved — any deal party wallet self-adjudicates by passing outcome ("release"|"refund", REQUIRED) + reason + wallet (who decides); verdict is recorded as manual:<walletId>. External AI adjudication: an AI agent (e.g. opencode) reads the case via logideal_get_deal, decides, then settles with adjudicator:\'manual\' + party (the commissioning deal party) + outcome + reason. The verdict records manual:<party> with the agent\'s reason. Release -> state settled: a locked record is built containing clientSig (posting) + heroSig (accepting) + settleConfirmedSig (both wallets confirm at settlement) — when BOTH signatures are present and verify, record.real=true "已核实" (verified real transaction); if any signature is missing, real=false "待对方核实" (pending counterparty verification). recordHash covers the full record including all signatures. Refund/failure -> state failed: ONLY on failed transactions ciphertext + key K are auto-burned, while evidence, hashes and the dual-signed failure record/receipt are preserved; the client wallet can reissue ciphertext via logideal_reissue_deal. Success never auto-burns. Only a deal party (client or hero) may trigger settlement. AI releases are re-checked by a deterministic proposition gate (subject, attribution, form, negation, time): reported speech, a different actor, wrong form, an inverted negation, or a content-safety flag (dignity/illegal/fraud/laundering/minor_harm) downgrades release to refund. Test quests always get real=false.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        adjudicator: { type: 'string', description: '"mock" (default) | "ai" | "manual" (self-adjudication by a deal party, no AI; outcome is REQUIRED)' },
        outcome: { type: 'string', description: 'manual only: "release" or "refund" (required when adjudicator=manual)' },
        reason: { type: 'string', description: 'manual only: one-line reason (optional, defaults to "manual adjudication")' },
        party: { type: 'string', description: 'manual only: which deal party wallet self-adjudicates (defaults to the resolved wallet)' },
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_refund',
    description: 'Fallback: transaction-failure refund path for a LogiDeal quest whose timeoutSec has passed without settlement (or client cancel while posted). Anyone may call this (no party parameter) so money is never locked while old deals still have a fallback. Result: state failed — wire outcome remains "refund", but product semantics are transaction failure: ciphertext + key K are auto-burned, while evidence, hashes and the dual-signed failure record/receipt are preserved. Only the client wallet can one-click reissue ciphertext via logideal_reissue_deal. Result is synced to both wallet copies.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Quest id' }, wallet: WALLET_PARAM },
      required: ['id'],
    },
  },
  {
    name: 'logideal_coin',
    description: 'BTC 2-of-2 coin rail (D-52). action="fund": the client wallet scans its deal address with the read-only observer, freezes the deposit UTXOs and pre-signs the release PSBT (no broadcast, no money moves). action="presign-export": export the coin-presign-card for the hero to sign the refund PSBT (so the client can refund after the timeout even if the hero disappears). action="presign-import": import the opposite party\'s coin-presign-card ({card}); the hero signs and returns a card, the client stores the hero signature. action="tx": return the finalized release/refund tx hex for an external wallet to broadcast ({phase:"release"|"refund"}); the software never broadcasts. action="verify-execution": after YOU broadcast, pass the real txid ({txid}); if your copy does not know that side\'s txid, also pass phase:"release"|"refund". The read-only observer verifies the on-chain facts; only this receipt is executable=true. It refuses to pretend money moved: before a broadcast there is no txid.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        action: { type: 'string', description: 'One of: fund | presign-export | presign-import | tx | verify-execution' },
        card: { type: 'string', description: 'coin-presign-card JSON (presign-import)' },
        phase: { type: 'string', description: 'release | refund (tx)' },
        txid: { type: 'string', description: 'Real 64-hex transaction id after YOU broadcast (verify-execution)' },
      },
      required: ['action'],
    },
  },
  {
    name: 'logideal_connectors',
    description: 'Manage third-party connectors (three gates: allowlist / denylist / auto quarantine). action="register" adds one ({id, name}), "deny" blocks one ({id, reason}), "scan" runs AML auto-quarantine scan, "list" shows the registry state. The registry is per-wallet; pass "wallet" to select it (optional, default wallet).',
    inputSchema: {
      type: 'object',
      properties: {
        wallet: WALLET_PARAM,
        action: { type: 'string', description: 'One of: register | deny | scan | list' },
        id: { type: 'string', description: 'Connector id (required for register/deny)' },
        name: { type: 'string', description: 'Connector display name (register)' },
        reason: { type: 'string', description: 'Deny reason (deny)' },
      },
      required: ['action'],
    },
  },
  {
    name: 'logideal_wallet',
    description: 'Wallet = account = identity. Use this for first-run setup and identity changes. action="list" shows wallets and which is default; "create" adds a wallet ({name}); "rename" changes a label only ({wallet|id, name}; the wallet id and all signatures never change); "default" makes a wallet the default used when "wallet" is omitted ({wallet|id}); "delete" removes a wallet and ALL its records ({wallet|id, confirmName} — confirmName must equal the wallet name). A real quest needs two wallets: create a second one before accept_deal.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', description: 'One of: list | create | rename | default | delete' },
        wallet: { type: 'string', description: 'Target wallet (walletId or name) for rename/default/delete' },
        id: { type: 'string', description: 'Alias of wallet for rename/default/delete' },
        name: { type: 'string', description: 'Wallet name (required for create/rename)' },
        confirmName: { type: 'string', description: 'For delete: must exactly equal the wallet name (prevents accidental deletion)' },
      },
      required: ['action'],
    },
  },
  {
    name: 'logideal_verify_payment',
    description: 'Read-only chain verification (no private keys, no signing, no broadcast). Checks that a transaction pays at least "amount" satoshi to "address" with at least "minConf" confirmations. Use it to check a counterparty deposit or to close the loop after a coin settlement. observer defaults to btc-mainnet (GET /observers lists loaded plugins). The observer refuses any endpoint whose genesis block is not Bitcoin mainnet. Returns {ok, paid, confirmations, matched outputs, reason, observedAt, source}; it is evidence, not a promise: confirmations can still be reorganised and address format does NOT prove who owns it.',
    inputSchema: {
      type: 'object',
      properties: {
        observer: { type: 'string', description: 'Observer plugin name (default btc-mainnet)' },
        address: { type: 'string', description: 'Bitcoin mainnet address expected to receive the payment' },
        txid: { type: 'string', description: '64-hex transaction id' },
        vout: { type: 'integer', minimum: 0, description: 'Optional output index; omit to sum every output paying the address' },
        amount: { type: 'string', description: 'Required amount in satoshi, positive integer string (e.g. "100000")' },
        minConf: { type: 'integer', minimum: 0, description: 'Required confirmations (default 1; 0 = accept unconfirmed/mempool)' },
      },
      required: ['address', 'txid', 'amount'],
    },
  },
  {
    name: 'logideal_verify_address',
    description: 'Read-only address ownership proof (no private keys, no signing, no broadcast). It proves that a secp256k1 PUBLIC KEY controls a P2PKH or P2WPKH address; it does NOT prove who the owner is. Two steps: action="challenge" builds a domain-separated challenge string bound to a deal id, the address and a unique nonce; action="verify" checks {address, pubkey, signature, challenge}. The signature is a DER-encoded ECDSA signature over sha256(challenge), produced by the wallet that holds the key. P2SH/P2WSH/P2TR are refused because they need script-level proofs. Use it to tie a deposit address to the counterparty before releasing money; a pass means possession, not legal identity, and it inherits secp256k1 assumptions.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', description: 'One of: challenge | verify' },
        observer: { type: 'string', description: 'Observer plugin name (default btc-mainnet)' },
        dealId: { type: 'string', description: 'For challenge: quest id the proof is bound to (prevents replay in another deal)' },
        nonce: { type: 'string', description: 'For challenge: a unique one-time value chosen by the verifier' },
        address: { type: 'string', description: 'Bitcoin mainnet P2PKH/P2WPKH address being claimed' },
        pubkey: { type: 'string', description: 'For verify: 33-byte compressed or 65-byte uncompressed secp256k1 public key (hex)' },
        signature: { type: 'string', description: 'For verify: DER-encoded ECDSA signature (hex) over sha256(challenge)' },
        challenge: { type: 'string', description: 'For verify: the challenge string returned by action="challenge"' },
      },
      required: ['action', 'address'],
    },
  },
  {
    name: 'logideal_download',
    description: 'Claim the money after a successful settlement. Call after settle: if the quest settled (release), the entitled HERO wallet (or split-deliverable recipient) claims; success NEVER auto-burns ciphertext/key so repeat downloads still work. A failed transaction has already auto-burned ciphertext + key K; calling download for a failed deal returns a failure prompt instead, and only the CLIENT wallet can reissue ciphertext via logideal_reissue_deal (requires client authorization). party accepts a wallet id or name. Returns {ok, filename, sha256, size, base64} for assets up to 2 MB; larger assets are written to data/exports/ and returned as {ok, path, ...}.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        party: { type: 'string', description: 'Claiming wallet (walletId or name): entitled hero/recipient after settled; failed deals require client reissue instead' },
      },
      required: ['id', 'party'],
    },
  },
  {
    name: 'logideal_peer_card',
    description: 'Get this wallet\'s pairing card (pair-card JSON) and transport invite to share with a counterparty. Creates the machine transport identity on first call (public mailbox and relays only, never wallet private keys). Send "card" to the peer so they can import it with logideal_add_peer (which automatically pushes their card back by default); "invite" is a short logideal-nostr: invite string for display.',
    inputSchema: {
      type: 'object',
      properties: { wallet: WALLET_PARAM },
    },
  },
  {
    name: 'logideal_add_peer',
    description: 'Import a counterparty\'s pair-card (JSON string or parsed object) to recognize their wallet and transport channel, and by default (returnCard=true) automatically push your own pair-card back to their mailbox so only one side needs to send first. Verifies signatures and protocol version via core peer rules; if pushing back fails, pairing still succeeds with ok=true and returned.ok=false. Next: call logideal_pull_cards on the counterparty or logideal_transport_status to check paired peers.',
    inputSchema: {
      type: 'object',
      properties: {
        wallet: WALLET_PARAM,
        card: { type: ['string', 'object'], description: 'Counterparty pair-card (JSON string or parsed object, required)' },
        returnCard: { type: 'boolean', description: 'Automatically push your own pair-card back to the peer mailbox after pairing (default true)' },
      },
      required: ['card'],
    },
  },
  {
    name: 'logideal_transport_status',
    description: 'Inspect this machine\'s transport identity, relays, inbox channel, and this wallet\'s paired peers (read-only; never creates a transport identity). If ready=false, call logideal_peer_card first to initialize the transport identity; otherwise call logideal_pull_cards to fetch incoming cards.',
    inputSchema: {
      type: 'object',
      properties: { wallet: WALLET_PARAM },
    },
  },
  {
    name: 'logideal_pull_cards',
    description: 'Pull and import incoming signed cards from this machine\'s mailbox now (folder or configured relays). Uses the wallet\'s seen-set and idempotent card verification; per-channel errors are returned in errors[] without failing the call. If no transport identity exists yet, returns an empty result with ok=true. Next: call logideal_list_deals or logideal_transport_status to inspect imported deals or peers.',
    inputSchema: {
      type: 'object',
      properties: {
        wallet: WALLET_PARAM,
        after: { type: 'number', description: 'Optional timestamp cursor (default 0) to pull boxes created after this time' },
      },
    },
  },
  {
    name: 'logideal_deal_receipt',
    description: 'Export a verifiable deal receipt (schema logideal-deal-receipt@1) for a settled (release) quest. Only a deal party (client or hero) may export it. Read-only: packages the locked record, recordHash, AML prompt version/hash, and both parties\' Ed25519 public keys without private keys, plaintext files, or local paths. Test deals also export with verification.ok=false and real=false. Next: share the receipt JSON for offline verification via logideal_verify_receipt or logideal-verify.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Settled quest id (e.g. deal_xxx)' },
        wallet: WALLET_PARAM,
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_verify_receipt',
    description: 'Offline-verify a deal receipt (JSON string or parsed object, schema logideal-deal-receipt@1) with zero network calls and no wallet or private keys needed. Recomputes recordHash byte-for-byte, checks both Ed25519 public key fingerprints against record.parties, verifies both settleConfirmedSig settlement confirmations (same-machine snapshot and cross-machine bodyHash), and recomputes record.real. Tampered, unsigned, or test receipts return ok=false with errors[] and summary. Note: clientSig and heroSig sign the full posting snapshot (not carried in receipts), so they are protected by recordHash rather than independently re-verified from the receipt alone. Next: inspect ok, real, and errors.',
    inputSchema: {
      type: 'object',
      properties: {
        receipt: { type: ['string', 'object'], description: 'Deal receipt (JSON string or parsed object, required)' },
      },
      required: ['receipt'],
    },
  },
  {
    name: 'logideal_deal_proof',
    description: 'Export the full-chain Deal Proof v1 (schema logideal-deal-proof@1) for a settled release quest. Only the client wallet may export it: the proof carries the signed posting snapshot (clientSig), the signed accepting snapshot (heroSig), the existing receipt, and the rail release receipt with its record-body binding. Read-only: no private keys, file plaintext, or local paths. Test deals export with verification.ok=false. Offline verification proves consistency and authenticity among record, signatures, snapshots, and rail receipt; it does not prove on-chain movement, off-line delivery, or real-world identity. Next: share the proof JSON for offline verification via logideal_verify_proof or logideal-verify.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Settled quest id (e.g. deal_xxx)' },
        wallet: WALLET_PARAM,
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_verify_proof',
    description: 'Offline-verify a full Deal Proof v1 (JSON string or parsed object, schema logideal-deal-proof@1) with zero network calls and no wallet or private keys. Recomputes recordHash and both settlement confirmations; verifies clientSig against the posting snapshot and heroSig against the accepting snapshot (same-machine or cross-machine shape); checks snapshot bindings/consistency with the record; and checks the rail release receipt rail/phase/dealId/amount/recordHash and bodySha256 binding, plus proofType and executable rules. Tampered, unsigned, or test proofs return ok=false with errors[] and full diagnostic fields. Next: inspect ok, recordHash, contract, rail, and errors.',
    inputSchema: {
      type: 'object',
      properties: {
        proof: { type: ['string', 'object'], description: 'Deal proof (JSON string or parsed object, required)' },
      },
      required: ['proof'],
    },
  },
  {
    name: 'logideal_verdict_audit',
    description: 'Export the verdict audit chain for a settled quest: pre-adjudication input commitment (terms, evidence, model identity, optional execution receipt hash) plus an independent verdict receipt naming the verdict signer and a negativeRecord of what was not checked. Offline verification proves the recorded verdict is exactly what was rendered and unmodified; it does NOT prove the verdict is correct. No private keys or file plaintext.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_revoke_agent',
    description: 'v0.2.9: revoke an agent authority on an active (accepted|adjudicating) deal so the external revocation signal takes effect in fulfilment. "wallet" resolves the revoking wallet (by/signer); "principal" ("client"|"hero", optional, not bound to by) is the side whose agent is revoked, decided by the core permission matrix: client wallet may revoke principal="hero" (including agent=hero wallet: owner revokes the entrusted agent) or principal="client" (agent must differ from the client wallet); hero wallet may revoke principal="hero" (agent must differ from the hero wallet), but principal="client" is forbidden. "agent" is the revoked agent id/wallet and must differ from by (self-revocation forbidden). Optional reason (<=2000 chars) and authorityRecordRef (external reference stored verbatim, never verified). The revocation entry is signed by the resolved wallet (pub/sig arguments are ignored; no fake external-signature claim), mirrored to all local copies, and returns gateScope: fulfilment gates only trigger when agent equals a deal party wallet (for principal="hero" and agent=hero wallet, all 4 performance gates are reachable); other agent IDs only block auto-confirm and (for hero-side revocation) downgrade release to refund. Idempotent per (agent, principal).',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Quest id' },
        wallet: WALLET_PARAM,
        agent: { type: 'string', description: 'Agent identifier (wallet address or agent id) to revoke; required, must differ from the resolved wallet' },
        principal: { enum: ['client', 'hero'], description: 'Authorization principal whose agent is revoked; not bound to the revoking wallet — core permission matrix decides. Omitted = inferred from the revoking wallet role' },
        reason: { type: 'string', maxLength: 2000, description: 'Optional revocation reason' },
        authorityRecordRef: { type: 'string', description: 'Optional external authority record reference (stored verbatim, not verified)' },
        pub: { type: 'string', description: 'Ignored (REST parity): signer public key is produced by the resolved wallet' },
        sig: { type: 'string', description: 'Ignored (REST parity): signature is produced by the resolved wallet' },
      },
      required: ['id', 'agent'],
    },
  },
  {
    name: 'logideal_reissue_deal',
    description: 'Client-authorized one-click reissue after a FAILED transaction. Only the client wallet may call this. Re-submits the original plaintext (filePath or contentBase64+filename, or the remembered local source path), validates its sha256 against the originally signed asset, re-encrypts with a fresh per-deal key K (or re-prepares the split deliverable), archives the previous failure record/hash/evidence into previousFailures, moves the contract back to posted for retry, and records the client signature. Success transactions never need or allow reissue.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Failed quest id' },
        wallet: WALLET_PARAM,
        filePath: { type: 'string', description: 'Optional absolute path to the original plaintext (must sha256-match the signed asset)' },
        contentBase64: { type: 'string', description: 'Optional base64 bytes of the original plaintext (mutually exclusive with filePath)' },
        filename: { type: 'string', description: 'Optional filename when using contentBase64' },
      },
      required: ['id'],
    },
  },
  {
    name: 'logideal_plugins',
    description: 'Inspect and manage optional plugins plus honest local-cracking risk declaration and future topology boundaries. action="list" returns executor plugins (race/client-select/fallback), deliverable plugins (threshold-shares/plaintext-chunks/full-copy-capsules), active selections, risk declaration (per-deal random 32-byte K, no brute-force promise, low-entropy plaintext sha256 enumeration, preview-byte leakage, local wallet-reader risk, extraRounds=0) and future one-to-many/many-to-one/many-to-many boundaries. kind="executor"|"deliverable" with action="activate"|"disable"|"enable"|"remove" switches/removes a plugin; action="load" loads a plugin module from an absolute path with optional replace=true. Multi-executor deals can be driven with action="select-executor"|"reject-executor" {id,wallet,hero,reason?}; existing deals can opt into plugins with action="apply-executor"|"apply-deliverable" {id,wallet,name,candidates?/recipients?,threshold?,filePath?}.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', description: 'list | activate | disable | enable | remove | load | select-executor | reject-executor | apply-executor | apply-deliverable' },
        kind: { type: 'string', description: 'executor | deliverable' },
        name: { type: 'string', description: 'Plugin name (activate/disable/enable/remove/apply-*)' },
        plugin: { type: 'string', description: 'Absolute plugin module path (load)' },
        replace: { type: 'boolean', description: 'Allow load to replace an existing plugin name' },
        id: { type: 'string', description: 'Deal id (select-executor/reject-executor/apply-*)' },
        wallet: WALLET_PARAM,
        hero: { type: 'string', description: 'Executor wallet id (select-executor/reject-executor)' },
        reason: { type: 'string', description: 'Rejection reason (reject-executor)' },
        candidates: { type: 'array', items: { type: 'string' }, description: 'Executor candidate wallet ids (apply-executor)' },
        recipients: { type: 'array', description: 'Split deliverable recipients (apply-deliverable)' },
        threshold: { type: 'number', description: 'Threshold k for threshold-shares' },
        filePath: { type: 'string', description: 'Optional absolute plaintext path (apply-deliverable)' },
        contentBase64: { type: 'string', description: 'Optional base64 plaintext (apply-deliverable, requires filename)' },
        filename: { type: 'string', description: 'Optional filename with contentBase64' },
        options: { type: 'object', description: 'Optional plugin options' },
      },
      required: ['action'],
    },
  },
];

// ===== stdio server：readline 逐行收 JSON-RPC，stdout 逐行回 =====
export function startMcp({ root, x402Endpoint } = {}) {
  root ||= 'data'; // 缺省 root 兜底（相对当前工作目录）——不带 --data 也能启动（双保险，防其他调用方）
  const host = openWalletHost(root);
  host.ensureDefault(); // 空机自动建第一个钱包（默认名 "me"；可用 logideal_wallet 改名/建第二个）
  ensureAiAdjudicator(root); // T9.3：env > config.json 合并后注册 'ai'（有 key 才注册）
  const rl = createInterface({ input: process.stdin });
  const write = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');

  rl.on('line', async (line) => {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch {
      return write(rpcError(null, -32700, 'Parse error: request line is not valid JSON'));
    }
    // QA-P3-3 协议收紧：非对象 / 批量数组 → -32600
    if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
      return write(rpcError(null, -32600, 'Invalid Request: expected a single JSON-RPC object (batch arrays are not supported)'));
    }
    if (msg.jsonrpc !== '2.0') {
      return write(rpcError(msg.id ?? null, -32600, 'Invalid Request: jsonrpc field must be exactly "2.0"'));
    }
    if (msg.id === undefined || msg.id === null) return; // notification：不回包
    try {
      const result = await dispatch(msg, { host, x402Endpoint });
      if (result !== undefined) write(rpcResult(msg.id, result));
    } catch (e) {
      write(rpcError(msg.id, e.code || -32603, oneLine(e)));
    }
  });
  rl.on('close', () => process.exit(0));

  const ws = host.list();
  const legacy = legacyStructureNotice(root);
  if (legacy) process.stderr.write(`[logideal-mcp] ${legacy}\n`);
  process.stderr.write(`[logideal-mcp] stdio server ready (protocol ${PROTOCOL_VERSION}), data dir: ${host.root}\n`);
  process.stderr.write(`[logideal-mcp] 本机钱包（${ws.length} 个，默认身份见 *）：\n`);
  for (const w of ws) process.stderr.write(`[logideal-mcp]   ${w.walletId === host.default().walletId ? '*' : ' '} ${w.name} (${walletIdShort(w.walletId)})\n`);
  process.stderr.write('[logideal-mcp] D-23 自演警示：同机多钱包可自签自演（I-17 剩余风险），跨机互证 = v0.2。\n');
  if (x402Endpoint) process.stderr.write(`[logideal-mcp] x402 endpoint reserved (not implemented in v0.1): ${x402Endpoint}\n`);
  return rl;
}

// QA-P3-3：id 一律 String() 化回显（>2^53 的大整数不再以 number 回显丢精度）
function rpcResult(id, result) {
  return { jsonrpc: '2.0', id: id == null ? null : String(id), result };
}
function rpcError(id, code, message) {
  return { jsonrpc: '2.0', id: id == null ? null : String(id), error: { code, message: oneLine({ message }) } };
}
// 错误一律一句话：String 化 message，截断换行，绝无堆栈
function oneLine(e) {
  return String(e.message || e).replace(/\s+/g, ' ').trim() || 'unknown error';
}

// ===== JSON-RPC 方法分发：initialize / tools/list / tools/call / ping =====
async function dispatch(msg, ctx) {
  const { method } = msg;
  const params = msg.params && typeof msg.params === 'object' && !Array.isArray(msg.params) ? msg.params : {};
  switch (method) {
    case 'initialize':
      return {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: 'logideal-mcp', version: VERSION, protocol: PROTO_VERSION },
      };
    case 'notifications/initialized':
      return undefined; // 客户端通知，无需回包
    case 'ping':
      return {};
    case 'tools/list':
      return { tools: TOOLS };
    case 'tools/call': {
      const name = params.name;
      const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? params.arguments : {};
      const tool = TOOLS.find((t) => t.name === name);
      if (!tool) return { content: [{ type: 'text', text: JSON.stringify({ ok: false, error: `unknown tool: ${name}` }) }], isError: true };
      const env = await callTool(name, args, ctx);
      return { content: [{ type: 'text', text: JSON.stringify(env) }], isError: !env.ok };
    }
    default:
      throw withCode(-32601, `method not found: ${method}`);
  }
}

// 发起方优先定位（先写发起方、再写对方，与 REST 同一语义）
function locateForCaller(host, id, callerWalletId) {
  const copies = host.locate(id);
  const primary = copies.find((c) => c.session.wallet.walletId === callerWalletId)
    || copies.find((c) => c.isHome)
    || copies[0];
  const mirrors = copies.filter((c) => c !== primary).map((c) => c.session.store);
  return { primary, mirrors, deal: primary.deal };
}

// 跨机时对方钱包不在本机：resolve 失败不得让本机结算/自动确认崩掉（与 REST partySessions 同义）
function resolveParty(host, id) {
  if (!id) return null;
  try { return host.resolve(id); } catch { return null; }
}

function annotate(c) {
  return {
    ...c.deal,
    ...(c.deal.state === 'failed' ? { failurePrompt: failurePrompt(c.deal) } : {}),
    wallet: c.session.wallet.walletId,
    walletName: c.session.wallet.name,
  };
}

function annotateDeal(deal, wallet) {
  return {
    ...deal,
    ...(deal.state === 'failed' ? { failurePrompt: failurePrompt(deal) } : {}),
    wallet: wallet.walletId,
    walletName: wallet.name,
    deadline: deadlineStatus(deal),
  };
}

// ===== 工具执行：全部委托核心函数，统一 {ok, deal?/...} 包络 =====
async function callTool(name, args, { host }) {
  try {
    switch (name) {
      case 'logideal_health': {
        const ws = host.list();
        const def = ws.length ? host.default() : null;
        const firstRun = ws.length === 0 || (!readLocalConfig(host.root).onboarded && ws.length <= 1);
        return {
          ok: true, name: 'logideal', version: VERSION, protocol: PROTO_VERSION, dataDir: host.root,
          wallets: ws.map((w) => ({ walletId: w.walletId, name: w.name, default: w.walletId === def.walletId })),
          defaultWallet: def ? def.walletId : null,
          firstRun,
          ready: ws.length >= 2,
          hint: ws.length >= 2 ? null
            : ws.length === 1
              ? 'Only one wallet. A deal needs two identities: call logideal_wallet action=create {name:"hero"} first.'
              : 'No wallet yet. Call logideal_wallet action=create {name:"me"}.',
          next: ws.length >= 2 ? 'logideal_create_deal {title, filePath|contentBase64+filename, faceValue}' : 'logideal_wallet action=create {name:"hero"}',
          localCrackingRisk: localCrackingRisk(),
          futureTopologyBoundaries: futureTopologyBoundaries(),
          executorPlugins: listExecutorPlugins(),
          activeExecutorPlugin: activeExecutorPluginName(),
          deliverablePlugins: listDeliverablePlugins(),
          activeDeliverablePlugin: activeDeliverablePluginName(),
        };
      }
      case 'logideal_list_deals': {
        // QA-P3-2：state 白名单（5 个合法状态值），非法值一句话报错，不再静默全量返回
        if (args.state != null && !STATES.includes(args.state)) {
          throw new Error(`invalid state filter: ${args.state} (valid: ${STATES.join('|')})`);
        }
        const deals = host.aggregate()
          .filter((d) => !args.state || d.state === args.state)
          .map((d) => ({ ...d, ...(d.state === 'failed' ? { failurePrompt: failurePrompt(d) } : {}) }));
        return { ok: true, count: deals.length, deals };
      }
      case 'logideal_get_deal':
        if (!args.id) throw new Error('id is required');
        return { ok: true, deal: annotate(host.locate(args.id)[0]) };
      case 'logideal_create_deal': {
        const s = host.resolve(args.wallet);
        if (args.client != null && String(args.client).trim() !== s.wallet.walletId) {
          throw new Error('client is the wallet identity itself: pass "wallet" instead of "client"');
        }
        let filePath = null, contentBuffer = null, filename = null;
        let previewPath = null, previewBuffer = null;
        const railName = String(args.rail || 'file');
        const needsAsset = getRail(railName).capabilities().requiresAsset !== false;
        if (args.contentBase64 != null) {
          if (!needsAsset) throw new Error(`rail ${railName} does not take a file; deposit the coin into the 2-of-2 address instead`);
          if (args.filePath != null) throw new Error('filePath and contentBase64 are mutually exclusive');
          if (typeof args.filename !== 'string' || !args.filename.trim()) throw new Error('contentBase64 mode requires filename');
          contentBuffer = Buffer.from(String(args.contentBase64), 'base64');
          filename = args.filename.trim();
        } else if (args.filePath != null) {
          if (!needsAsset) throw new Error(`rail ${railName} does not take a file; deposit the coin into the 2-of-2 address instead`);
          filePath = checkFilePath(args.filePath);
        } else if (needsAsset) {
          throw new Error('filePath or contentBase64 required');
        }
        // D-46 缩略图：派生预览，不是原件；路径与 base64 二选一。
        if (args.previewFilePath != null && args.previewBase64 != null) {
          throw new Error('previewFilePath and previewBase64 are mutually exclusive');
        }
        if (args.previewFilePath != null) previewPath = checkFilePath(args.previewFilePath);
        if (args.previewBase64 != null) previewBuffer = Buffer.from(String(args.previewBase64), 'base64');
        // Tofu v3 (opt-in): wire the MCP create path to the tofu layer. NEVER silently downgrade:
        // `tofu` without an anchor + pinned adjudicator identity is an explicit error, and an
        // incompatible option (deliverable / non-file rail / preview) is rejected by postQuest.
        let tofuOn = false;
        let tofuOpts = null;
        if (args.tofu !== undefined && args.tofu !== null && args.tofu !== false) {
          const t = args.tofu;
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
        const deal = await postQuest(s.store, {
          client: s.wallet.walletId, title: args.title, filePath,
          faceValue: args.faceValue, value: args.value ?? null, terms: args.terms || '', timeoutSec: args.timeoutSec ?? 86400,
          deadlines: args.deadlines ?? null,
          connector: args.connector || null, connectors: s.registry,
          rail: railName,
          test: !!args.test, signer: s.wallet,
          contentBuffer, filename,
          previewPath, previewBuffer,
          claim: args.claim ?? null, // D-46 语义声明：签名留痕，但永远只作声明
          executorPlugin: args.executorPlugin ?? null,
          executorCandidates: args.executorCandidates ?? null,
          deliverable: args.deliverable ?? null,
          tofu: tofuOn,
          tofuOpts,
        });
        return {
          ok: true,
          deal: annotateDeal(deal, s.wallet),
          ...(deal.state === 'failed' ? { failurePrompt: failurePrompt(deal) } : {}),
          next: deal.executorPlugin
            ? `logideal_accept_deal {id:"${deal.id}", wallet:"<each candidate wallet>"} (multi-executor plugin: ${deal.executorPlugin})`
            : `logideal_accept_deal {id:"${deal.id}", wallet:"<another wallet>"}`,
        };
      }
      case 'logideal_accept_deal': {
        const hero = host.resolve(args.wallet);
        if (args.hero != null && String(args.hero).trim() !== hero.wallet.walletId) {
          throw new Error('hero is the wallet identity itself: pass "wallet" instead of "hero"');
        }
        const loc = locateForCaller(host, requireId(args.id), hero.wallet.walletId);
        const fileKeyPub = loc.deal.asset ? createDealFileKey(hero.wallet, args.id) : null;
        return { ok: true, deal: annotateDeal(acceptQuest(loc.primary.session.store, args.id, hero.wallet.walletId, {
          signer: hero.wallet, mirrors: [...new Set([...loc.mirrors, hero.store])], fileKeyPub,
        }), hero.wallet) };
      }
      case 'logideal_deliver_deal': {
        const hero = host.resolve(args.wallet);
        const loc = locateForCaller(host, requireId(args.id), hero.wallet.walletId);
        const deal = deliverQuest(loc.primary.session.store, args.id, hero.wallet.walletId, {
          note: args.note ?? '', marker: args.marker ?? null, mirrors: loc.mirrors,
        });
        // v0.2.8：reviewSec=0 且委托方钱包也在本机时，交付即由委托方软件放行。
        if (deal.deadlines?.autoConfirm && Number(deal.deadlines.reviewSec) === 0) {
          try {
            const copies = host.locate(deal.id);
            const clientCopy = copies.find((c) => c.deal.client === c.session.wallet.walletId);
            if (clientCopy) {
              const parties = {
                client: resolveParty(host, deal.client),
                hero: resolveParty(host, deal.hero),
              };
              const settled = await autoConfirmQuest(clientCopy.session.store, deal.id, {
                caller: clientCopy.session.wallet.walletId,
                signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
                mirrors: copies.filter((c) => c !== clientCopy).map((c) => c.session.store),
                ...(deal.asset?.tofu?.schema === 'logideal-tofu-key@3' ? { tofuJudge: judgeFromEnv() } : {}),
              });
              return { ok: true, deal: annotateDeal(settled, hero.wallet), next: `logideal_download {id:"${settled.id}", party:"${settled.hero}"}` };
            }
          } catch { /* leave delivered; logideal_auto_confirm can retry */ }
        }
        return { ok: true, deal: annotateDeal(deal, hero.wallet), next: `logideal_get_deal {id:"${deal.id}"} (client confirms, objects, or waits for auto-release)` };
      }
      case 'logideal_object_deal': {
        const client = host.resolve(args.wallet);
        const loc = locateForCaller(host, requireId(args.id), client.wallet.walletId);
        const deal = objectQuest(loc.primary.session.store, args.id, client.wallet.walletId, args.reason, { mirrors: loc.mirrors });
        return { ok: true, deal: annotateDeal(deal, client.wallet), next: 'logideal_settle {id, adjudicator:"ai"|"manual", ...} (review)' };
      }
      case 'logideal_auto_confirm': {
        const client = host.resolve(args.wallet);
        const loc = locateForCaller(host, requireId(args.id), client.wallet.walletId);
        if (client.wallet.walletId !== loc.deal.client) throw new Error('only the client can auto-confirm this delivery');
        const hero = resolveParty(host, loc.deal.hero);
        const deal = await autoConfirmQuest(loc.primary.session.store, args.id, {
          caller: client.wallet.walletId,
          signers: { client: client.wallet, hero: hero?.wallet ?? null },
          mirrors: loc.mirrors,
          ...(loc.deal.asset?.tofu?.schema === 'logideal-tofu-key@3' ? { tofuJudge: judgeFromEnv() } : {}),
        });
        return { ok: true, deal: annotateDeal(deal, client.wallet), next: `logideal_download {id:"${deal.id}", party:"${deal.hero}"}` };
      }
      case 'logideal_submit_evidence': {
        const caller = host.resolve(args.wallet);
        if (args.party != null && String(args.party).trim() !== caller.wallet.walletId) {
          throw new Error('party is the wallet identity itself: pass "wallet" instead of "party"');
        }
        const loc = locateForCaller(host, requireId(args.id), caller.wallet.walletId);
        const deal = submitEvidence(loc.primary.session.store, args.id, caller.wallet.walletId, args.content ?? '', { mirrors: loc.mirrors });
        return {
          ok: true,
          deal: annotateDeal(deal, caller.wallet),
          evidenceCount: (deal.evidence || []).length,
          next: 'logideal_settle {id, adjudicator?} (mock is the deterministic default)',
        };
      }
      case 'logideal_settle': {
        const caller = host.resolve(args.wallet);
        const adj = args.adjudicator || 'mock';
        if (adj === 'ai') {
          ensureAiAdjudicator(host.root);
          const eff = effectiveAiSettings(host.root);
          if (!eff.aiKey) throw new Error('AI adjudicator is not configured. Set an API key via REST POST /config {aiKey, aiBaseUrl, aiModel}, or use adjudicator=mock|manual.');
        }
        const loc = locateForCaller(host, requireId(args.id), caller.wallet.walletId);
        if (caller.wallet.walletId !== loc.deal.client && caller.wallet.walletId !== loc.deal.hero) {
          throw new Error('only a deal party (client or hero) can settle this deal');
        }
        const client = resolveParty(host, loc.deal.client);
        const hero = resolveParty(host, loc.deal.hero);
        let partyId = args.party ?? caller.wallet.walletId;
        if (args.party != null) {
          try { partyId = host.resolve(args.party).wallet.walletId; } catch { /* core validates the party */ }
        }
        const deal = await settleQuest(loc.primary.session.store, args.id, adj, {
          outcome: args.outcome, reason: args.reason,
          party: partyId,
          signers: { client: client?.wallet ?? null, hero: hero?.wallet ?? null },
          mirrors: loc.mirrors,
          // Tofu v3: the prototype shell passes the adjudicator signer configured by the
          // deployment (LOGIDEAL_TOFU3_JUDGE_DIR). Absent/invalid -> settleQuest fails closed.
          ...(loc.deal.asset?.tofu?.schema === 'logideal-tofu-key@3' ? { tofuJudge: judgeFromEnv() } : {}),
        });
        const claimer = deal.state === 'settled' ? deal.hero : deal.client;
        const next = deal.state === 'settled'
          ? `logideal_download {id:"${deal.id}", party:"${claimer}"}`
          : deal.state === 'failed'
            ? `transaction failed: ciphertext + key K auto-burned; evidence/hash/record preserved; only client can reissue via logideal_reissue_deal {id:"${deal.id}", wallet:"${deal.client}"}`
            : null;
        return {
          ok: true,
          deal: annotateDeal(deal, caller.wallet),
          ...(deal.state === 'failed' ? { failurePrompt: failurePrompt(deal) } : {}),
          next,
        };
      }
      case 'logideal_refund': {
        const caller = host.resolve(args.wallet);
        const loc = locateForCaller(host, requireId(args.id), caller.wallet.walletId);
        const parties = {
          client: resolveParty(host, loc.deal.client),
          hero: resolveParty(host, loc.deal.hero),
        };
        const refunded = await refundQuest(loc.primary.session.store, args.id, {
          mirrors: loc.mirrors,
          caller: caller.wallet.walletId,
          signers: { client: parties.client?.wallet ?? null, hero: parties.hero?.wallet ?? null },
        });
        return {
          ok: true,
          deal: annotateDeal(refunded, caller.wallet),
          ...(refunded.state === 'failed' ? { failurePrompt: failurePrompt(refunded) } : {}),
          next: refunded.state === 'failed'
            ? `transaction failed: ciphertext + key K auto-burned; evidence/hash/record preserved; only client can reissue via logideal_reissue_deal {id:"${refunded.id}", wallet:"${refunded.client}"}`
            : null,
        };
      }
      case 'logideal_coin': {
        const caller = host.resolve(args.wallet);
        const action = String(args.action || '').trim();
        if (action === 'presign-import') {
          if (!args.card) throw new Error('card is required for presign-import');
          const env = typeof args.card === 'string' ? JSON.parse(args.card) : args.card;
          const r = importCoinPresignCard(caller.store, caller.wallet, env);
          return {
            ok: true, action, deal: annotateDeal(r.deal, caller.wallet), role: r.role,
            card: r.card ? JSON.stringify(r.card) : null,
          };
        }
        const loc = locateForCaller(host, requireId(args.id), caller.wallet.walletId);
        const deal = loc.deal;
        if (action === 'fund') {
          const out = await fundQuest(loc.primary.session.store, args.id, { caller: caller.wallet.walletId });
          return { ok: true, action, deal: annotateDeal(out.deal, caller.wallet), funding: out.funding };
        }
        if (action === 'presign-export') {
          const card = makeCoinPresignCard(caller.wallet, deal);
          loc.primary.session.store.persist();
          return { ok: true, action, dealId: deal.id, card: JSON.stringify(card) };
        }
        if (action === 'tx') {
          const phase = String(args.phase || '').trim();
          if (phase !== 'release' && phase !== 'refund') throw new Error('phase must be "release" or "refund"');
          const hex = phase === 'release' ? deal.coin?.releaseTxHex : deal.coin?.refundTxHex;
          if (!hex) {
            throw new Error(`no finalized ${phase} transaction yet. For release, the hero must import the verdict card first; for refund, the client must settle/refund first.`);
          }
          return {
            ok: true, action, phase, txHex: hex,
            txid: phase === 'release' ? deal.coin.releaseTxid : deal.coin.refundTxid,
            note: 'NOT broadcast. Broadcast it with an external wallet, then call verify-execution with the real txid.',
          };
        }
        if (action === 'verify-execution') {
          if (!args.txid) throw new Error('txid is required for verify-execution');
          const verified = await verifyRailExecution(loc.primary.session.store, args.id, {
            caller: caller.wallet.walletId, txid: args.txid, phase: args.phase ?? null,
          });
          return { ok: true, action, deal: annotateDeal(verified, caller.wallet), execution: verified.execution };
        }
        throw new Error(`unknown coin action: ${action} (use fund|presign-export|presign-import|tx|verify-execution)`);
      }
      case 'logideal_connectors': {
        const s = host.resolve(args.wallet);
        return { ok: true, ...connectorAction(args, s.registry, s.store) };
      }
      case 'logideal_wallet': {
        const target = args.wallet ?? args.id;
        switch (args.action) {
          case 'list': {
            const def = host.default();
            return { ok: true, wallets: host.list().map((w) => ({ walletId: w.walletId, name: w.name, default: w.walletId === def.walletId })), defaultWallet: def.walletId };
          }
          case 'create': {
            if (typeof args.name !== 'string' || !args.name.trim()) throw new Error('name is required for wallet create');
            const w = host.create(args.name);
            return { ok: true, wallet: { walletId: w.wallet.walletId, name: w.wallet.name }, next: 'Pass this wallet (id or name) to accept_deal, or post a quest with it.' };
          }
          case 'rename': {
            if (!target) throw new Error('wallet (id or name) is required for rename');
            if (typeof args.name !== 'string' || !args.name.trim()) throw new Error('name is required for rename');
            const w = host.rename(host.resolve(target).wallet.walletId, args.name);
            return { ok: true, wallet: { walletId: w.wallet.walletId, name: w.wallet.name } };
          }
          case 'default': {
            if (!target) throw new Error('wallet (id or name) is required for default');
            const w = host.setDefault(target);
            return { ok: true, defaultWallet: w.walletId, name: w.name };
          }
          case 'delete': {
            if (!target) throw new Error('wallet (id or name) is required for delete');
            const w = host.resolve(target).wallet;
            const r = host.remove(w.walletId, args.confirmName);
            return { ok: true, deleted: r, defaultWallet: host.list().length ? host.default().walletId : null };
          }
          default:
            throw new Error(`unknown wallet action: ${args.action} (use list|create|rename|default|delete)`);
        }
      }
      case 'logideal_verify_payment': {
        const observer = String(args.observer || 'btc-mainnet').trim();
        const result = await verifyChainPayment(observer, {
          address: args.address,
          txid: args.txid,
          vout: args.vout,
          amount: args.amount,
          minConf: args.minConf,
        });
        return { ok: true, observer, ...result };
      }
      case 'logideal_verify_address': {
        const observer = String(args.observer || 'btc-mainnet').trim();
        if (args.action === 'challenge') {
          const challenge = buildChainChallenge(observer, {
            dealId: args.dealId,
            address: args.address,
            nonce: args.nonce,
          });
          return { ok: true, observer, challenge };
        }
        if (args.action !== 'verify') throw new Error('action must be "challenge" or "verify"');
        const result = await verifyChainAddressProof(observer, {
          address: args.address,
          pubkey: args.pubkey,
          signature: args.signature,
          challenge: args.challenge,
        });
        return { ok: true, observer, ...result };
      }
      case 'logideal_download': {
        const id = requireId(args.id);
        if (!args.party) throw new Error('party is required (hero after settled, client after failed)');
        const copies = host.locate(id);
        let party = String(args.party).trim();
        let partySession = null;
        try { partySession = host.resolve(party); party = partySession.wallet.walletId; } catch { /* keep raw → claim check below */ }
        let d;
        if (partySession) d = partySession.store.get(id);
        else {
          if (!copies[0]) throw new Error(`deal not found: ${id}`);
          d = copies[0].deal;
        }
        if (d.state === 'failed') {
          return {
            ok: false,
            error: 'transaction failed; ciphertext and key K were auto-burned. Only the client wallet can reissue ciphertext via logideal_reissue_deal.',
            failurePrompt: failurePrompt(d),
          };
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
          throw new Error(d.state === 'settled'
            ? 'only an entitled recipient wallet may claim after settled'
            : 'money is claimable only after settle');
        }
        let assetToDecrypt = d.asset;
        if (deliverableSplit) {
          if (deliverableSplit.mode === 'threshold-shares') {
            return {
              ok: false,
              error: 'threshold-shares split needs k trustee shares to reconstruct K; a single recipient cannot download the whole asset',
              deliverable: { mode: deliverableSplit.mode, k: deliverableSplit.k, n: deliverableSplit.n, recipients: deliverableSplit.recipients },
            };
          }
          if (deliverableSplit.mode === 'full-copy-capsules') {
            const copy = (deliverableSplit.copies || []).find((c) => c.recipient === party);
            if (!copy?.asset) return { ok: false, error: 'forbidden: this wallet has no full-copy capsule for this deal' };
            assetToDecrypt = copy.asset;
          } else if (deliverableSplit.mode === 'plaintext-chunks') {
            const chunk = (deliverableSplit.chunks || []).find((c) => c.recipient === party);
            if (!chunk?.asset) return { ok: false, error: 'forbidden: this wallet has no plaintext chunk for this deal' };
            assetToDecrypt = chunk.asset;
          }
        }
        // T16.0：优先用领取方自己的钱包目录（跨机时受托方本机存着密文和胶囊解出的 K）。
        // 同机旧流程没有受托方副本时，回退到挂单方（home）目录。
        const home = copies.find((c) => c.isHome);
        let sourceDir = partySession?.wallet.dir ?? null;
        let buf;
        try {
          if (!sourceDir) throw new Error('no party wallet');
          buf = escrow.decryptToBuffer(sourceDir, assetToDecrypt);
        } catch {
          if (!home) throw new Error('this machine does not hold the file ciphertext/key, and the client wallet is not here');
          sourceDir = home.session.wallet.dir;
          try { buf = escrow.decryptToBuffer(sourceDir, assetToDecrypt); }
          catch { throw new Error('this machine does not hold the file ciphertext/key (failure burns ciphertext+K; success never burns on its own)'); }
        }
        // Tofu v3: the escrow ciphertext holds salt(32) || plaintext; the download returns the exact
        // original bytes with the envelope salt stripped (legacy assets are passed through).
        buf = tofuUnwrapEnvelopeForDelivery(assetToDecrypt, buf);
        // Success never auto-burns ciphertext/key: repeated claims keep working.
        const base = { ok: true, filename: assetToDecrypt.name || d.asset.name, sha256: assetToDecrypt.sha256, size: buf.length };
        if (buf.length <= 2 * 1024 * 1024) return { ...base, base64: buf.toString('base64') };
        const dir = join(host.root, 'exports');
        mkdirSync(dir, { recursive: true });
        const path = join(dir, `${id}_${String(assetToDecrypt.name || d.asset.name).replace(/[^\w.\-]+/g, '_')}`);
        writeFileSync(path, buf);
        return { ...base, path, note: 'Asset exceeds 2 MB; decrypted to a local file. Plaintext is now on disk.' };
      }
      case 'logideal_peer_card': {
        const s = host.resolve(args.wallet);
        const transport = courierInvite(host.root);
        return {
          ok: true,
          wallet: s.wallet.walletId,
          card: JSON.stringify(makePairCard(s.wallet, { transport })),
          invite: inviteLine(transport),
          transport: {
            kind: transport.kind,
            mailboxId: transport.mailboxId,
            relays: transport.relays ?? null,
            path: transport.path ?? null,
          },
        };
      }
      case 'logideal_add_peer': {
        const s = host.resolve(args.wallet);
        if (args.card == null || args.card === '') throw new Error('card is required');
        let env;
        if (typeof args.card === 'string') {
          const raw = args.card.trim();
          if (!raw) throw new Error('card is required');
          try { env = JSON.parse(raw); } catch { throw new Error('card is not valid JSON'); }
        } else if (typeof args.card === 'object' && !Array.isArray(args.card)) {
          env = args.card;
        } else {
          throw new Error('card must be a JSON string or an object');
        }
        if (env?.type !== 'pair-card') throw new Error(`not a pair-card: ${env?.type ?? '(missing)'}`);
        const result = addPeerFromCard(s.wallet, env);
        let returned = null;
        if (args.returnCard !== false) {
          const transport = courierInvite(host.root);
          const own = JSON.stringify(makePairCard(s.wallet, { transport }));
          try {
            const pushed = await pushCardToPeer({ root: host.root, wallet: s.wallet, to: result.walletId, card: own });
            if (pushed && pushed.ok === false) {
              returned = { ok: false, error: oneLine({ message: pushed.error || pushed.reason || 'failed to push return card' }) };
            } else {
              returned = { ok: true, transport: pushed?.transport ?? null, ref: pushed?.ref ?? null };
            }
          } catch (e) {
            returned = { ok: false, error: oneLine(e) };
          }
        }
        return { ok: true, wallet: s.wallet.walletId, peer: result, returned };
      }
      case 'logideal_transport_status': {
        const s = host.resolve(args.wallet);
        const status = courierStatus(host.root, s.wallet);
        return {
          ok: true,
          wallet: s.wallet.walletId,
          ...status,
          ...(status.ready === false ? { hint: 'call logideal_peer_card to create the transport identity' } : {}),
        };
      }
      case 'logideal_pull_cards': {
        const s = host.resolve(args.wallet);
        const r = await pullCards({ root: host.root, wallet: s.wallet, store: s.store, after: Number(args.after) || 0 });
        return { ok: true, wallet: s.wallet.walletId, ...r };
      }
      case 'logideal_deal_receipt': {
        const id = requireId(args.id);
        const s = host.resolve(args.wallet);
        const receipt = exportDealReceipt({
          host,
          callerWallet: s.wallet,
          dealId: id,
          peerHint: 'logideal_add_peer or POST /peers',
        });
        return {
          ok: true,
          wallet: s.wallet.walletId,
          receipt,
          verification: verifyDealReceipt(receipt),
        };
      }
      case 'logideal_verify_receipt': {
        if (args.receipt === undefined || args.receipt === null || args.receipt === '') {
          throw new Error('receipt is required');
        }
        const result = verifyDealReceipt(args.receipt);
        return {
          ...result,
          ok: result.ok,
          ...(result.ok ? {} : { error: oneLine({ message: result.errors.join('; ') || 'invalid receipt' }) }),
        };
      }
      case 'logideal_deal_proof': {
        const id = requireId(args.id);
        const s = host.resolve(args.wallet);
        const proof = exportDealProof({
          host,
          callerWallet: s.wallet,
          dealId: id,
          peerHint: 'logideal_add_peer or POST /peers',
        });
        return {
          ok: true,
          wallet: s.wallet.walletId,
          proof,
          verification: verifyDealProof(proof),
        };
      }
      case 'logideal_verify_proof': {
        if (args.proof === undefined || args.proof === null || args.proof === '') {
          throw new Error('proof is required');
        }
        const result = verifyDealProof(args.proof);
        return {
          ...result,
          ok: result.ok,
          ...(result.ok ? {} : { error: oneLine({ message: result.errors.join('; ') || 'invalid proof' }) }),
        };
      }
      case 'logideal_verdict_audit': {
        const id = requireId(args.id);
        const copies = host.locate(id);
        const d = copies.find((c) => c.session.wallet.walletId === (args.wallet || undefined))?.deal
          ?? copies.find((c) => c.isHome)?.deal ?? copies[0]?.deal;
        if (!d) throw new Error(`deal ${id} not found`);
        if (!d.verdictAudit) return { ok: false, error: 'deal has no verdict audit (settled before this build)' };
        const { inputCommit, verdictReceipt } = d.verdictAudit;
        return {
          ok: true,
          verdictAudit: { inputCommit, verdictReceipt },
          verification: verifyVerdictChain({ inputCommit, verdictReceipt, deal: d }),
        };
      }
      case 'logideal_reissue_deal': {
        const id = requireId(args.id);
        const caller = host.resolve(args.wallet);
        const loc = locateForCaller(host, id, caller.wallet.walletId);
        if (caller.wallet.walletId !== loc.deal.client) {
          throw new Error('only the client wallet can authorize reissuing ciphertext for a failed transaction');
        }
        let filePath = null;
        let contentBuffer = null;
        let filename = null;
        if (args.contentBase64 != null && args.filePath != null) {
          throw new Error('filePath and contentBase64 are mutually exclusive');
        }
        if (args.contentBase64 != null) {
          contentBuffer = Buffer.from(String(args.contentBase64), 'base64');
          if (args.filename != null) filename = String(args.filename);
        } else if (args.filePath != null) {
          filePath = checkFilePath(args.filePath);
        }
        const beforePrompt = failurePrompt(loc.deal);
        const reissued = await reissueFailedQuest(loc.primary.session.store, id, {
          caller: caller.wallet.walletId,
          signer: caller.wallet,
          mirrors: loc.mirrors,
          filePath,
          contentBuffer,
          filename,
        });
        return {
          ok: true,
          deal: annotateDeal(reissued, caller.wallet),
          reissued: true,
          previousFailure: beforePrompt,
          next: `logideal_accept_deal {id:"${reissued.id}", wallet:"<another wallet>"}`,
        };
      }
      case 'logideal_plugins': {
        const action = String(args.action || 'list');
        const kind = String(args.kind || '').trim();
        if (action === 'list') {
          return {
            ok: true,
            executorPlugins: listExecutorPlugins({ includeDisabled: true }),
            activeExecutorPlugin: activeExecutorPluginName(),
            deliverablePlugins: listDeliverablePlugins({ includeDisabled: true }),
            activeDeliverablePlugin: activeDeliverablePluginName(),
            localCrackingRisk: localCrackingRisk(),
            futureTopologyBoundaries: futureTopologyBoundaries(),
          };
        }
        if (action === 'load') {
          if (!args.plugin) throw new Error('plugin path is required for load');
          if (kind === 'executor') {
            const loaded = await loadExecutorPlugin(args.plugin, { replace: !!args.replace });
            return { ok: true, loadedExecutorPlugin: loaded, executorPlugins: listExecutorPlugins({ includeDisabled: true }) };
          }
          if (kind === 'deliverable') {
            const loaded = await loadDeliverablePlugin(args.plugin, { replace: !!args.replace });
            return { ok: true, loadedDeliverablePlugin: loaded, deliverablePlugins: listDeliverablePlugins({ includeDisabled: true }) };
          }
          throw new Error('kind must be "executor" or "deliverable" for load');
        }
        if (action === 'select-executor' || action === 'reject-executor') {
          const id = requireId(args.id);
          const caller = host.resolve(args.wallet);
          const loc = locateForCaller(host, id, caller.wallet.walletId);
          const hero = typeof args.hero === 'string' ? args.hero.trim() : '';
          if (!hero) throw new Error('hero is required');
          const deal = action === 'select-executor'
            ? selectExecutorQuest(loc.primary.session.store, id, caller.wallet.walletId, hero, { mirrors: loc.mirrors })
            : rejectExecutorQuest(loc.primary.session.store, id, caller.wallet.walletId, hero, {
              reason: args.reason ?? '', mirrors: loc.mirrors,
            });
          return { ok: true, deal: annotateDeal(deal, caller.wallet) };
        }
        if (action === 'apply-executor' || action === 'apply-deliverable') {
          const id = requireId(args.id);
          const caller = host.resolve(args.wallet);
          const loc = locateForCaller(host, id, caller.wallet.walletId);
          const pluginName = (typeof args.name === 'string' && args.name.trim())
            || (typeof args.plugin === 'string' && args.plugin.trim()) || '';
          if (!pluginName) throw new Error('name is required');
          let deal;
          if (action === 'apply-executor') {
            deal = applyDealExecutorPlugin(loc.primary.session.store, id, pluginName, {
              candidates: args.candidates ?? null,
              caller: caller.wallet.walletId,
              mirrors: loc.mirrors,
            });
          } else {
            let contentBuffer = null;
            if (args.contentBase64 != null) {
              if (!args.filename) throw new Error('contentBase64 requires filename');
              contentBuffer = Buffer.from(String(args.contentBase64), 'base64');
            }
            if (args.filePath != null && !isAbsolute(String(args.filePath))) {
              throw new Error('filePath must be absolute');
            }
            deal = await applyDealDeliverablePlugin(loc.primary.session.store, id, pluginName, {
              recipients: args.recipients ?? [],
              threshold: args.threshold ?? null,
              k: args.threshold ?? null,
              options: args.options ?? {},
              filePath: args.filePath ?? null,
              contentBuffer,
              filename: args.filename ?? null,
              caller: caller.wallet.walletId,
              mirrors: loc.mirrors,
            });
          }
          return { ok: true, deal: annotateDeal(deal, caller.wallet) };
        }
        if (kind !== 'executor' && kind !== 'deliverable') {
          throw new Error('kind must be "executor" or "deliverable"');
        }
        const name = typeof args.name === 'string' ? args.name.trim() : '';
        if (!name) throw new Error('name is required');
        if (kind === 'executor') {
          if (action === 'activate') setActiveExecutorPlugin(name);
          else if (action === 'disable') disableExecutorPlugin(name);
          else if (action === 'enable') enableExecutorPlugin(name);
          else if (action === 'remove') removeExecutorPlugin(name);
          else throw new Error(`unknown plugin action: ${action} (use list|load|activate|disable|enable|remove)`);
          return {
            ok: true,
            activeExecutorPlugin: activeExecutorPluginName(),
            executorPlugins: listExecutorPlugins({ includeDisabled: true }),
          };
        }
        if (action === 'activate') setActiveDeliverablePlugin(name);
        else if (action === 'disable') disableDeliverablePlugin(name);
        else if (action === 'enable') enableDeliverablePlugin(name);
        else if (action === 'remove') removeDeliverablePlugin(name);
        else throw new Error(`unknown plugin action: ${action} (use list|load|activate|disable|enable|remove)`);
        return {
          ok: true,
          activeDeliverablePlugin: activeDeliverablePluginName(),
          deliverablePlugins: listDeliverablePlugins({ includeDisabled: true }),
        };
      }
      case 'logideal_revoke_agent': {
        const id = requireId(args.id);
        const agent = typeof args.agent === 'string' ? args.agent.trim() : '';
        if (!agent) throw new Error('agent is required (wallet address or agent id)');
        if (args.principal != null && args.principal !== 'client' && args.principal !== 'hero') {
          throw new Error('principal must be "client" or "hero"');
        }
        const caller = host.resolve(args.wallet);
        const by = caller.wallet.walletId;
        if (agent === by) throw new Error('agent cannot be the revoking wallet (self-revocation is forbidden)');
        const loc = locateForCaller(host, id, by);
        const deal = revokeAgentAuthority(loc.primary.session.store, id, by, {
          agent,
          ...(args.principal != null ? { principal: args.principal } : {}),
          ...(args.reason != null ? { reason: args.reason } : {}),
          ...(args.authorityRecordRef != null ? { authorityRecordRef: args.authorityRecordRef } : {}),
          signer: caller.wallet,
          signerWalletId: by,
          mirrors: loc.mirrors,
        });
        const last = Array.isArray(deal.authorityRevocations) ? deal.authorityRevocations.at(-1) : null;
        const gateScope = authorityRevocationGateScope(
          deal, last?.agent ?? agent,
          last?.principal ?? (by === deal.client ? 'client' : 'hero'),
        );
        return { ok: true, gateScope, deal: annotateDeal(deal, caller.wallet) };
      }
      default:
        return { ok: false, error: `unknown tool: ${name}` };
    }
  } catch (e) {
    // 兜底确定（含参数错误）：一句话包络，Agent 可读可自我纠正
    return { ok: false, error: oneLine(e) };
  }
}

function requireId(id) {
  if (!id) throw new Error('id is required');
  return id;
}

function connectorAction(args, registry, store) {
  switch (args.action) {
    case 'register': {
      if (!args.id) throw new Error('connector id is required');
      const c = registry.register({ id: args.id, name: args.name || args.id });
      return { action: 'register', connector: c };
    }
    case 'deny': {
      if (!args.id) throw new Error('connector id is required');
      registry.deny(args.id, args.reason || '');
      return { action: 'deny', denied: args.id };
    }
    case 'scan': {
      const newlyQuarantined = registry.autoQuarantine(store);
      return { action: 'scan', newlyQuarantined };
    }
    case 'list':
      return { action: 'list', connectors: registry.state };
    default:
      throw new Error(`unknown connector action: ${args.action} (use register|deny|scan|list)`);
  }
}

// ===== T2.1c filePath 安全校验：绝对路径、无网络路径、存在、是文件、可读 =====
// QA-P2-4：resolve() 之后路径已规范化，旧版"再查 .."是永不触发的死代码，已删除。
// 本机信任模型如实声明：任何本机可读文件均可入托管（见工具描述与 README）——勿指向密钥/私密文件。
function checkFilePath(p) {
  if (!p || typeof p !== 'string') throw new Error('filePath is required (absolute path to an existing readable file)');
  // 网络路径检查必须在 isAbsolute 之前：POSIX 上 UNC 不以 "/" 开头，isAbsolute 会先拒绝，
  // 导致 UNC 防御在 Linux/macOS 上形同虚设（Trae 2026-12-07 审计发现）。
  if (/^\\\\[^\\]/.test(p) || /^[A-Za-z]:\\\\/.test(p)) throw new Error('network paths (UNC) are not allowed'); // 禁网络路径
  if (!isAbsolute(p)) throw new Error(`filePath must be an absolute local path, got: ${p}`);
  const norm = resolve(p);
  let st;
  try { st = statSync(norm); } catch { throw new Error(`file not found: ${norm}`); }
  if (!st.isFile()) throw new Error(`not a file (directories are not allowed): ${norm}`);
  try { accessSync(norm, fsConstants.R_OK); } catch { throw new Error(`file is not readable: ${norm}`); }
  return norm;
}

// 给错误带上 JSON-RPC 错误码（方法级错误用，工具级错误走包络）
function withCode(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}
