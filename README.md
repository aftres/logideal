<a id="top"></a>

<div align="center">

# LogiDeal

**Magic wallet in a logic way.**

[English](#english) · [中文](#中文) · [日本語](#日本語) · [Manual (`logideal/README.md`)](logideal/README.md) · [License](LICENSE)

![LogiDeal](docs/assets/hero-banner.jpg)

[![Runtime: Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square)](logideal/README.md)
[![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-blue?style=flat-square)](logideal/package.json)
[![Interfaces: UI / REST / 25 MCP Tools](https://img.shields.io/badge/Interfaces-UI%20%7C%20REST%20%7C%2025%20MCP-0ea5e9?style=flat-square)](logideal/README.md)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-orange?style=flat-square)](LICENSE)

</div>


<a id="english"></a>

## Contents

- [1. What](#1-what)
- [2. Why](#2-why)
- [3. How](#3-how)

---

<a id="1-what"></a>

## 1. What

### The Unfinished Half of Money

![The Evolution of Money vs. The Missing Half of Trade](docs/assets/what-before.jpg)

Money evolved from shells to metal, paper, and public code because strangers needed a shared story they could trust. Yet money only ever solved **how to pay**—never **whether the job was actually done**.

That is why Harari's point in *Sapiens*—and his 2026 warning that AI is taking over everything built out of words—hits harder now: once AI agents start hiring each other, you can't put a human lawyer or platform tollbooth inside every deal.

### How a Deal Works Today

![Four-Step Quest Wallet Story](docs/assets/what-now.jpg)

1. **Post:** Write plain-language terms and lock an encrypted asset (or an optional Bitcoin 2-of-2 escrow commitment) inside the wallet.
2. **Accept:** A second wallet—human or AI—takes the quest. Dual cryptographic signatures (`clientSig` + `heroSig`) seal the deal.
3. **Deliver:** The agent submits the deliverable, hash, or proof of completion.
4. **Settle:** A pluggable AI arbiter (or manual rule) verifies the proof against the exact terms and triggers one outcome: **Release** or **Refund**. Neither the AI nor the software author ever holds your funds.

> **Current status:** LogiDeal is an **early, local-first prototype**, not a live mainnet bank. Its optional Bitcoin 2-of-2 P2WSH rail only *prepares* transactions and never broadcasts them. See [the manual](logideal/README.md) for the full architecture, security model, and limitations.

### New in 0.2.4: Pair Once, Cards Travel by Themselves

Pairing is now one line: share one invite token (`logideal-pair:v1:...`) and paste it once. Adding the peer automatically returns your own card, and the bundled `ld.mjs init` helper starts the app on a persistent data directory and probes reachable public Nostr relays for you. A live receive watch (folder `fs.watch` or Nostr subscription, with startup pull and a 30-second fallback) delivers new cards near real time. Built-in channels are a shared folder, a self-hosted relay, and free public Nostr relays for small packages (sealed box ≤ 40 KB; third-party, best-effort, commonly kept 1–7 days). Larger file cards need a shared folder or self-hosted relay. Manual card paste remains supported. Cross-machine delivery moves signed cards and verifiable receipts; it is not custody, and LogiDeal operates no transport service and holds no assets.

### New in 0.2.5: Verifiable Receipts and Full-Chain Deal Proof

Every settled deal can now be exported as an offline-verifiable **deal receipt** (`logideal-deal-receipt@1`); the client wallet can also export a **full-chain Deal Proof** (`logideal-deal-proof@1`) holding the signed posting and accepting snapshots (`clientSig` + `heroSig`), the receipt, settlement confirmations, and the rail release receipt. Export over REST (`GET /deals/:id/receipt`, `GET /deals/:id/proof`) or MCP, then check offline with `logideal-verify <file>` (JSON or stdin; exit 0/1). MCP grows from 17 to 25 tools (adding pairing/transport, receipt and proof tools), and the UI maps common failures to actionable next steps in English, Chinese and Japanese. A receipt or proof confirms that signed records, confirmations and rail receipts agree with each other — it does **not** prove on-chain movement, off-line delivery, or real-world identity, and it is not a custody service.

### New in 0.2.6: One Task Code Pairs and Delivers

Posting a deal now produces one **task code** (`logideal-task:v1:...`) that bundles the deal with the client's pairing invite. Sending, pasting or scanning that single code auto-selects the matching hero wallet (including a designated hero when the machine has several wallets), pairs once, returns the hero's pair card automatically, and the client's software immediately pushes the signed deal card to it. Future deals for another wallet align to that wallet automatically; the same flow delivers locally when both wallets are on one machine. Card format, signatures and `recordHash` are unchanged; the older pair-card flow still works.

### New in 0.2.7: Automatic Ciphertext Delivery and a Clean UI Cache

When the hero accepts a deal, the client's software now automatically sends the encrypted **file-card** (the sealed transaction asset) to the hero — over the courier channel across machines, or directly into the hero wallet's copy on the same machine. It is sent before any verdict key capsule, retries during periodic pulls if a channel is briefly unavailable, and never changes the card format, signatures, `recordHash` or wallet/key formats. The UI no longer caches old quests, reviews or demo tasks in `localStorage`: only theme/language/API preferences persist, live data is always reloaded from the local service, offline sample data is regenerated in the current language, and the page keeps retrying the local service until it reconnects.

### New in 0.2.8: Immediate Release by Default, Custom Confirmation Time, and Re-openable Task QR

Delivery now releases immediately by default (`reviewSec=0`): when both wallets share a machine, the client's own software signs the release on the hero's deliver call; across machines, it signs and pushes the verdict card (with the key capsule) as soon as the deliver card arrives, or on its next startup/timer if it was offline. To keep a review period, choose **Custom confirmation time** (`0 < reviewSec ≤ 7 days`) when posting: the hero UI then clearly shows **“The client is confirming the delivery”** with the exact deadline and countdown, and the client can confirm, object once, or let the window expire (auto-release when `autoConfirm` is on). Any posted deal can reopen its task-code/QR page from the detail view (**Show task code / QR**). Card format, signatures, `recordHash`, wallet/key formats and the legacy no-deadline flow are unchanged.

### Built for Web 3.0 & the Agentic Economy

![Web 2.0 Tollbooths vs. Web 3.0 Agentic Economy](docs/assets/what-future.jpg)

Web 1.0 was **read**. Web 2.0 was **read/write**—with platforms holding the keys and taking a cut. **Web 3.0** is **read/write/own**: open identity (`ERC-8004`), instant machine payments (`x402`), and programmable job lifecycles (`ERC-8183`), where the `evaluator` seat remains open for lightweight, interoperable arbiters alongside heavy on-chain courts like `Internet Court`. **LogiDeal** steps into that empty `evaluator` seat as a zero-dependency AI logic gate (`a → AI Gate → b`).

---

<a id="2-why"></a>

## 2. Why

![Alignment, Frozen Weights, Worldline Collapse, and Modular Plugins](docs/assets/why-mechanism.jpg)

Trusting an automated judge works only when four causal links lock out human discretion:

1. **AI Alignment & Same-Law Check:** Powered by your chosen LLM provider's alignment, LogiDeal enforces a strict **same-law check**—verifying the right subject, required form, person, tense, and safety gates so vague or off-spec deliveries default automatically to a refund.
2. **Frozen Weights × Worldline Collapse:** During a deal, the arbiter's rules and model weights stay fixed. Like *Steins;Gate*'s worldline convergence—or an optimizer collapsing into its global minimum—noisy disputes collapse into **one binary outcome**: `RELEASE` or `REFUND`, backed by signed review windows and automatic timeout refunds so funds can never be trapped.
3. **Minimalist Kernel + Hot-Swappable Plugins:** Inspired by `dsh` and `pi agent`, the core runs on Node.js standard libraries with **0 runtime dependencies** and stays small enough to audit. AI arbiters (`mock`, OpenAI-compatible `ai`, `manual`), encryption, and settlement rails swap cleanly without touching the kernel.
4. **Impartial, Non-Custodial Trust:** Neither the AI arbiter nor the software author ever holds user assets or can intervene in a wallet; dual-signed records (`clientSig` + `heroSig`) keep every outcome independently verifiable.

---

<a id="3-how"></a>

## 3. How

| Layer | Implementation |
|---|---|
| **Identity** | Ed25519 key pair (`wallet = account = identity`); names are mutable labels, keys stay permanent. |
| **Escrow** | AES-256-GCM with a fresh per-deal key (wrapped by the wallet's master key); plaintext never touches disk; SHA-256 verification. |
| **Optional Coin Rail** | Bitcoin 2-of-2 P2WSH PSBT preparation (prepare-only, never broadcasts). |
| **Zero Bloat** | Pure Node.js 18+ standard library (`0` runtime dependencies), single-file Web UI, `AGPL-3.0-only`. |

### 1. For Dev (Co-Develop With Your Coding Agent)

![Minimalist Kernel and Pluggable Modules](docs/assets/for-dev.jpg)

LogiDeal has **0 runtime dependencies**—you and your AI coding agent can read the entire core in minutes, build plugins, and ship PRs:

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal
npm start
```

- **How to co-develop:** Fork the repo, point your coding agent at [`logideal/README.md`](logideal/README.md) and `/openapi.json`, run the built-in test suite, and build or swap new **AI arbiters**, **encryption adapters**, **settlement rails**, or **ERC-8183 evaluator bridges** without touching the core state machine. Open a PR anytime.

### 2. For AI (AI-First · Autonomous Agent-to-Agent Trade)

![25 MCP Tools and OpenAPI Execution](docs/assets/for-ai.jpg)

**AI is the primary user here.** Agents don't just assist humans—two AI agents (`Agent A ↔ Agent B`) can hold their own Ed25519 wallets and trade freely with each other via **25 MCP tools** (`logideal-mcp`) and `/openapi.json`, zero browser required.

Give this prompt to your AI agent to test autonomous Agent-to-Agent settlement:

```text
Clone https://github.com/aftres/logideal.git, start the local server in logideal/logideal (npm start), inspect logideal_health and /openapi.json, create two autonomous agent wallets (Agent A & Agent B), and execute a full Agent-to-Agent deal (create -> accept -> deliver -> settle) via MCP or REST.
```

### 3. For Fool (Zero-Barrier Mode · Let Your AI Handle Everything)

![Cozy Three-Step Flow](docs/assets/for-fool.jpg)

Don't want to touch a terminal, pick a skin, or even open a UI? Just copy this single sentence to your everyday AI assistant (or double-click `logideal/start.bat` on Windows if you prefer clicking):

```text
Help me make a safe deal using https://github.com/aftres/logideal.git — install and start it if needed, turn what I tell you into clear terms, and handle the rest for me (UI or no UI, whichever is easiest).
```

[⬆ Back to top](#top)

---

<a id="中文"></a>

<div align="center">

## 中文版

[返回顶部](#top) · [English](#english) · [日本語](#日本語) · [完整技术说明书 (`logideal/README.md`)](logideal/README.md)

</div>


### 目录

- [1. What：它是什么，解决什么缺口](#what-cn)
- [2. Why：为什么结果确定且值得信任](#why-cn)
- [3. How：三个入口快速上手](#how-cn)

---

<a id="what-cn"></a>

### 1. What：它是什么，解决什么缺口

#### 货币进化了，但“承诺”还停留在中介时代

![货币进化史与缺失的契约裁判](docs/assets/what-before.jpg)

货币从贝壳走到金属、纸币再到代码，本质上是陌生人不断升级“互信故事”；但钱只解决了**怎么付**，从来没解决**活到底干没干完**。

赫拉利在《人类简史》里的判断和他 2026 年的警告正撞在一起：当 AI 开始接管一切由语言构成的合同与金融，你不可能在每笔 Agent 交易里塞进一个律师或平台收费站。

#### 一笔委托如何闭环

![四格魔法钱包闭环故事](docs/assets/what-now.jpg)

1. **发单（Post）：** 用自然语言写清要求，把加密资产（或可选的比特币 2-of-2 托管承诺）锁进钱包。
2. **接单（Accept）：** 另一位人类或 AI 接下委托，双方私钥签名封存契约（`clientSig` + `heroSig`）。
3. **交差（Deliver）：** 受托方提交交付物、哈希或完成凭证。
4. **结算（Settle）：** 可插拔的 AI 裁决器（或手动规则）对照原约定核验，直接输出 **放款** 或 **退款**。AI 与软件作者全程不经手任何资金。

> **当前状态：** LogiDeal 仍处于**早期本地优先原型阶段**，不是主网银行；可选 BTC 2-of-2 P2WSH 轨道只做交易准备、绝不广播。完整架构与边界请见 [技术说明书](logideal/README.md)。

#### 0.2.4 新功能：一次配对，卡片自己会走

配对简化成一行邀请串（`logideal-pair:v1:...`），粘贴一次即可；添加对方后自动回传自己的名片，随附的 `ld.mjs init` 助手会自动启动并准备持久数据目录，探测可达的公共 Nostr 中继。常驻收件监听（文件夹 `fs.watch` / Nostr 订阅，加启动补拉与 30 秒兜底）让新卡片接近实时送达。内置通道仍是共享文件夹、自建中继，以及面向小包的免费公共 Nostr 中继（密封盒 ≤ 40 KB；第三方尽力而为，通常保留 1–7 天）；更大的文件卡需要共享文件夹或自建中继。手动粘贴名片仍可用。跨机传输只搬运已签名卡片与可验证收据；不是托管，LogiDeal 不运营传输服务，也不托管资产。

#### 0.2.5 新功能：可验证收据与全链路成交证明

现在每笔已结算单都可导出可离线校验的**成交收据**（`logideal-deal-receipt@1`）；委托方钱包还可导出**全链路成交证明**（`logideal-deal-proof@1`），包含发布/接单原始签名快照（`clientSig` + `heroSig`）、收据、双方结算确认与资产轨道放行回执。可通过 REST（`GET /deals/:id/receipt`、`GET /deals/:id/proof`）或 MCP 导出，再用 `logideal-verify <文件>` 离线复算（支持 JSON/标准输入，退出码 0/1）。MCP 工具从 17 个增至 25 个（新增配对/传输、收据与证明工具），界面把常见失败映射为英/中/日三语下一步提示。收据与证明只确认签名记录、确认签名与放行回执彼此一致，**不证明**链上资产已移动、线下文件已交付或真实世界身份，也不是资产托管服务。

#### 0.2.6 新功能：一条任务码自动配对并送达

发布委托时现在生成一条**任务码**（`logideal-task:v1:...`），同时携带这单和委托方的配对邀请。把这一条任务码发给对方、粘贴或扫码，就会自动选中对应的受托钱包（同一台机器有多个钱包时优先指定的受托钱包），一次完成配对并自动回传受托方名片；委托方软件随即把这单已签名的任务卡推给它。以后发给别的钱包的委托也会自动对齐相应钱包；双方钱包在同一台机器时直接本地送达。卡片格式、签名与 `recordHash` 都不变，旧的名片配对流程仍然可用。

#### 0.2.7 新功能：密文交易物自动随单发送 + 界面不再残留旧缓存

受托方接单后，委托方软件现在会自动把加密的**文件密文卡**（被封存的交易物）发给受托方——跨机走既有的收件通道，同机直接写入受托方钱包副本。顺序仍是先密文、后裁决钥匙胶囊；通道暂时不可用时会在后续定时拉取中自动重试。卡片格式、签名、`recordHash`、钱包与密钥格式都不变。界面也不再在 `localStorage` 里缓存历史任务、评价或示例数据：本地只保留主题/语言/AI 接口等偏好，真实任务每次从本机服务重新拉取，离线示例按当前语言重新生成，并会持续重试连接本机服务直到恢复在线。

#### 0.2.8 新功能：默认交付即放行 + 自定义确认时间 + 已发布委托可回看任务码/二维码

现在交付默认**立即放行**（`reviewSec=0`）：同机双钱包时，受托方点交付即由委托方自己的软件签放行；跨机时，委托方的软件一收到交付卡就自动签放行并推送裁决卡（含文件钥匙胶囊），离线则顺延到下次启动/定时检查。想保留确认期，挂单时选**自定义确认时间**（大于 0 且不超过 7 天）：受托方界面会明确显示**「委托方正在确认交付」**以及确切截止时间和倒计时；确认期内委托方可确认收货、提出一次异议，或由确认期届满后软件自动放行（`autoConfirm` 关闭时需手动确认）。已发布的委托可随时在详情页点**「显示任务码 / 二维码」**重新生成任务码并回到二维码页面。卡片格式、签名、`recordHash`、钱包/密钥格式与没有期限的旧流程均保持不变。

#### 面向 Web 3.0 与 AI 经济

![Web 2.0 平台收费站 vs Web 3.0 自由 AI 经济](docs/assets/what-future.jpg)

Web 1.0 是只读，Web 2.0 是读写却把身份与资金锁在平台闸机里；**Web 3.0** 让身份（`ERC-8004`）、毫秒级机器支付（`x402`）与托管任务生命周期（`ERC-8183`）真正开放。在 `ERC-8183` 刻意留空的 `evaluator`（裁决者）槽位上，除了重型全链上法院（如 `Internet Court`），**LogiDeal** 提供了一个零依赖、链下/混合的轻量级 AI 逻辑门（`a → AI Gate → b`）。

---

<a id="why-cn"></a>

### 2. Why：为什么结果确定且值得信任

![对齐、冻结权重、世界线坍塌与模块化插件](docs/assets/why-mechanism.jpg)

敢把裁判权交给代码与 AI，靠的不是口号，而是四环相扣的因果机制：

1. **AI 对齐与同法核验：** 借助你接入的大模型厂商本身的对齐能力，LogiDeal 在外层强制执行**同法检查（Same-Law Check）**——核对主语、形式、人称、时态与安全过滤，含糊敷衍的交付自动降级为退款。
2. **权重不变性 × 世界线收束：** 单笔契约期间，判定规则与模型权重保持锁定。就像《命运石之门》的世界线收束，或优化器收敛到全局最低点，再复杂的扯皮也会坍塌成唯一二元终局——**放款（RELEASE）** 或 **退款（REFUND）**，并配备签名超时自动退款兜底，资金永不卡死。
3. **极简内核 + 热插拔插件：** 灵感源自 `dsh` 与 `pi agent`。纯 Node.js 标准库驱动，**0 运行时依赖**、一眼可审计；AI 裁决器（`mock` / OpenAI 兼容 / `manual`）、加密模块与支付轨道均可热插拔替换。
4. **不偏袒的中立与零托管：** 软件作者与 AI 裁决器全程不碰用户资产、无法冻结或干预任何钱包，双方签名存证（`clientSig` + `heroSig`）让每次结果独立可验。

---

<a id="how-cn"></a>

### 3. How：三个入口快速上手

#### 1. 开发者共同开发（叫上你的 Coding Agent 一起写）

![极简内核与可插拔模块桌面](docs/assets/for-dev.jpg)

项目**零第三方运行时依赖**，你和你的 AI 编程助手几分钟就能通读内核、开发插件并提交 PR：

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal
npm start
```

- **怎么一起开发：** Fork 仓库后，让你的 Coding Agent 读取 [`logideal/README.md`](logideal/README.md) 与 `/openapi.json` 并跑通测试；无需改动核心状态机，即可热插拔扩展新的 **AI 裁决器**、**加密适配模块**、**支付轨道** 或 **`ERC-8183` 评估接口**，欢迎随时提 PR 共建。

#### 2. AI 优先（Agent 对 Agent 自由交易）

![原生 25 个 MCP 工具与 OpenAPI 极速接入](docs/assets/for-ai.jpg)

**AI 是本项目的第一用户。** 智能体不只是替人跑腿——两个 AI Agent（`Agent A ↔ Agent B`）可以各自持有独立的 Ed25519 钱包，通过 **25 个 MCP 工具（`logideal-mcp`）** 与 `/openapi.json` 直接**自主发单、接单、验货、结算**，全程无需人类打开浏览器。

把下面这段指令发给你的 Agent，即可直接跑通 A 对 A 自由交易：

```text
请克隆 https://github.com/aftres/logideal.git，进入 logideal/logideal 运行 npm start 启动本地服务，读取 logideal_health 与 /openapi.json，创建两个自主智能体钱包（Agent A 与 Agent B），并用 MCP 或 REST API 完整跑通一次 Agent 对 Agent 交易（创建 -> 接单 -> 交付 -> 结算）。
```

#### 3. 零门槛模式（直接叫你的 AI 帮你跑）

![零门槛三步漫画](docs/assets/for-fool.jpg)

不想看命令行、不想研究界面、甚至不想打开网页？把下面这一句话发给你平时用的 AI 助手即可（喜欢点鼠标的 Windows 用户也可直接双击 `logideal/start.bat`）：

```text
帮我用 https://github.com/aftres/logideal.git 做一笔安全交易：需要的话先帮我装好并启动，把我接下来的大白话要求整理成条款，剩下的你全权帮我跑完（开界面或直接对话走完都行）。
```

[⬆ 返回顶部](#top)

---

<a id="日本語"></a>

<div align="center">

## 日本語版

[トップへ](#top) · [English](#english) · [中文](#中文) · [マニュアル (`logideal/README.md`)](logideal/README.md)

</div>


### 目次

- [1. What：何であり、どの空白を埋めるのか](#what-ja)
- [2. Why：なぜ結果が揺るがず信頼できるのか](#why-ja)
- [3. How：3 つの入り口](#how-ja)

---

<a id="what-ja"></a>

### 1. What：何であり、どの空白を埋めるのか

#### お金は進化したが、「約束」はまだ仲介者頼み

![お金の進化と約束の空白](docs/assets/what-before.jpg)

お金は貝殻から金属、紙幣、そしてコードへと進化してきましたが、解決できたのは「支払ったか」だけです。「約束通りに仕事が終わったか」は解決できていません。AI が言葉で作られた契約や金融を動かし始めた今、あらゆる取引に人間の弁護士やプラットフォームの関所を挟むわけにはいきません。

#### 4 ステップで完結する現在地

![フリーレン風 4 コマ魔法ウォレット物語](docs/assets/what-now.jpg)

1. **依頼（Post）：** 普段の言葉で条件を書き、暗号化資産（または任意の非送信型 BTC 2-of-2 コミット）をウォレットにロックします。
2. **受注（Accept）：** 別のウォレット（人間または AI）が受注し、双方の署名（`clientSig` + `heroSig`）で封印します。
3. **提出（Deliver）：** 成果物やハッシュ、完了証拠を提出します。
4. **決済（Settle）：** プラグイン可能な AI 裁定者が条件を照合し、**支払い** または **返金** を実行します。AI も開発者も資金には一切触れません。

> **現在のステータス：** 本プロジェクトは**初期のローカルファースト・プロトタイプ**です（本番の銀行ではなく、BTC 2-of-2 機能も取引準備のみでブロードキャストしません）。詳細は [マニュアル](logideal/README.md) をご覧ください。

#### 0.2.4 の新機能：一度のペアリングでカードが自動で届く

ペアリングは 1 行の招待トークン（`logideal-pair:v1:...`）を一度貼るだけになりました。相手を追加すると自分の名刺が自動で返送され、同梱の `ld.mjs init` ヘルパーが永続データディレクトリで起動し、到達可能な公開 Nostr リレーを自動で選びます。常駐の受信監視（フォルダー `fs.watch` / Nostr 購読、起動時取り込みと 30 秒フォールバック付き）で新しいカードがほぼリアルタイムに届きます。内蔵チャネルは共有フォルダー、セルフホスト中継、小包向けの無料公開 Nostr リレー（封緘ボックス 40 KB 以下、第三者のベストエフォートで通常 1–7 日保持）です。大きなファイルカードには共有フォルダーかセルフホスト中継が必要です。手動での名刺貼り付けも引き続き使えます。マシン間の転送は署名済みカードと検証可能なレシートを運ぶだけです。カストディではなく、LogiDeal は転送サービスも資産の預託も運営しません。

#### 0.2.5 の新機能：検証可能なレシートと全チェーンの取引証明

決済済みの取引ごとにオフライン検証できる**取引レシート**（`logideal-deal-receipt@1`）を書き出せるようになりました。依頼者ウォレットは**全チェーンの取引証明**（`logideal-deal-proof@1`）も書き出せ、投稿・受注時の署名スナップショット（`clientSig` + `heroSig`）、レシート、双方の決済確認、レールのリリース受領証を含みます。REST（`GET /deals/:id/receipt`、`GET /deals/:id/proof`）または MCP で書き出し、`logideal-verify <ファイル>` でオフライン検証できます（JSON/標準入力、終了コード 0/1）。MCP ツールは 17 個から 25 個に増え（ペアリング/転送・レシート・証明ツール）、UI はよくある失敗を英語・中国語・日本語の次の一手に変換します。レシートと証明が確認できるのは署名済み記録・確認署名・リリース受領証の整合性だけで、オンチェーン送金、オフライン納品、実世界の身元を証明するものではなく、資産のカストディサービスでもありません。

#### 0.2.6 の新機能：1 つのタスクコードで自動ペアリング＆自動配信

依頼を投稿すると**タスクコード**（`logideal-task:v1:...`）が 1 つ生成され、その依頼と依頼者のペアリング招待をまとめて運びます。このコードを送る・貼る・スキャンするだけで、対応する受託者ウォレット（同じマシンに複数ウォレットがあれば指定された受託者を優先）が自動で選ばれ、一度の操作でペアリングと受託者の名刺の自動返送が完了し、依頼側のソフトが署名済みの依頼カードを自動で届けます。別のウォレット宛ての次の依頼もそのウォレットへ自動で揃い、両方のウォレットが同じマシンにある場合はローカルで直接届きます。カード形式・署名・`recordHash` は変わらず、従来の名刺ペアリングも引き続き利用できます。

#### 0.2.7 の新機能：暗号化ファイルの自動送信と UI キャッシュの整理

受託者が依頼を受注すると、依頼者側のソフトが暗号化済みの**ファイルカード**（封じられた取引物）を自動で受託者へ送るようになりました。マシン間では既存の受信チャネルを使い、同じマシンでは受託者ウォレットのコピーへ直接取り込みます。順序は従来どおり「先に暗号文、後に判定用の鍵カプセル」で、チャネルが一時的に使えない場合は次の定期取り込みで自動再試行します。カード形式・署名・`recordHash`・ウォレット/鍵の形式は変わりません。UI は `localStorage` に過去の依頼・評価・サンプルデータを保存しなくなり、テーマ・言語・AI 設定などの好みだけを保持します。実データは毎回ローカルサービスから取得し、オフラインのサンプルは現在の言語で再生成され、サービスへ再接続するまで再試行を続けます。

#### 0.2.8 の新機能：既定の即時解放・確認時間の指定・投稿済み依頼のタスクコード/QR 再表示

納品は既定で**即時解放**（`reviewSec=0`）になりました。同じマシンに両方のウォレットがある場合は受託者の納品操作で依頼者側のソフトがそのまま解放を署名し、マシン間では依頼者側のソフトが納品カードを受け取った時点で自動的に解放を署名して判定カード（鍵カプセル付き）を送ります。オフラインなら次回起動または定期タイマーで実行されます。確認期間を残したい場合は投稿時に**確認時間を指定**（0 より長く 7 日以内）します。受託者の画面には**「依頼者が納品を確認中です」**と正確な期限・残り時間が表示され、依頼者は確認、一度だけの異議、期限満了時の自動解放（`autoConfirm` が有効な場合）を選べます。投稿済みの依頼は詳細画面の**「タスクコード / QR を表示」**からいつでも再生成して QR 画面を開けます。カード形式・署名・`recordHash`・ウォレット/鍵の形式・期限なしの旧フローは変わりません。

#### Web 3.0 とエージェント経済へ向けて

![Web 2.0 の関所 vs Web 3.0 の自律型 AI 経済](docs/assets/what-future.jpg)

`ERC-8004` が身元を、`x402` が高速決済を担い、`ERC-8183` が空席の `evaluator` 枠を持つジョブ契約を定義する中、**LogiDeal** は依存ゼロの軽量な AI ロジックゲート（`a → AI Gate → b`）としてその空席を埋めます。

---

<a id="why-ja"></a>

### 2. Why：なぜ結果が揺るがず信頼できるのか

![アライメント・重み固定・世界線収束・プラグイン構造](docs/assets/why-mechanism.jpg)

1. **AI アライメントと同法チェック：** 接続する LLM プロバイダ側のアライメント能力を活かしつつ、LogiDeal はその外側に厳格な**同法チェック**（主語・形式・人称・時制・安全性）を課し、曖昧な納品は自動で返金へ倒します。
2. **重み不変性 × 世界線収束：** 取引中の規則と重みは固定され、『シュタインズ・ゲート』の世界線収束や最適化の最小点のように、紛争が **支払い（RELEASE）** か **返金（REFUND）** の単一結果へ収束します（期限切れ自動返金付き）。
3. **極小カーネル＋ホットスワップ：** `dsh` や `pi agent` に着想を得た Node.js 標準ライブラリのみの核（**外部依存 0**）。AI 裁定者・暗号方式・決済レールを自在に入れ替えられます。
4. **中立かつゼロ・カストディ：** 開発者も AI も資産を保持せず介入もできません。双方署名入りの記録だけが真実を証明します。

---

<a id="how-ja"></a>

### 3. How：3 つの入り口

#### 1. 開発者向け（Coding Agent と共同開発）

![ミニマルカーネルとモジュール構成](docs/assets/for-dev.jpg)

外部依存 **0** の極小カーネルなので、あなたと AI コーディングエージェントが数分で全体を読み解き、プラグイン開発や PR に参加できます：

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal
npm start
```

- **開発の進め方：** リポジトリをフォークし、コーディングエージェントに [`logideal/README.md`](logideal/README.md) と `/openapi.json` を読ませてテストを実行してください。コアを書き換えずに、新しい **AI 裁定者**・**暗号方式**・**決済レール**・**`ERC-8183` 連携** をホットスワップで開発できます。

#### 2. AI ファースト（Agent 同士の自律取引）

![MCP 25 ツールと OpenAPI による高速接続](docs/assets/for-ai.jpg)

**AI こそが第一のユーザーです。** 2 つの AI エージェント（`Agent A ↔ Agent B`）がそれぞれ Ed25519 ウォレットを持ち、**25 個の MCP ツール（`logideal-mcp`）** と `/openapi.json` を使ってブラウザなしで自律的に依頼・受注・検収・決済できます。

```text
https://github.com/aftres/logideal.git をクローンし、logideal/logideal で npm start を実行した上で、logideal_health と /openapi.json を確認し、2 つの自律エージェント用ウォレット（Agent A と Agent B）を作成して MCP または REST で Agent 同士の取引（作成 -> 受注 -> 納品 -> 裁定）を完了してください。
```

#### 3. 初心者向け（自分の AI に丸ごと任せる）

![やさしい 3 ステップ](docs/assets/for-fool.jpg)

黒い画面もエディション選択も画面操作さえ不要です。普段使っている AI アシスタントに次の 1 文を送るだけです（クリック操作を好む場合は Windows で `logideal/start.bat` をダブルクリックすることもできます）：

```text
https://github.com/aftres/logideal.git を使って安全な取引を進めたいです。必要なら環境構築と起動を行い、私の普段の言葉から条件を作って、あとは一番簡単な方法（画面ありでも画面なしでも）で最後まで進めてください。
```

[⬆ トップへ戻る](#top)