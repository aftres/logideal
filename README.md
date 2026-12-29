<a id="top"></a>

<div align="center">

# LogiDeal

**Magic wallet in a logic way.**

[English](#english) · [中文](#中文) · [日本語](#日本語) · [Manual (`logideal/README.md`)](logideal/README.md) · [License](LICENSE)

![Runtime: Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square)
![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-blue?style=flat-square)
![Interfaces: UI / REST / 27 MCP Tools](https://img.shields.io/badge/Interfaces-UI%20%7C%20REST%20%7C%2027%20MCP-0ea5e9?style=flat-square)
![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-orange?style=flat-square)

</div>

<a id="english"></a>

## Contents

- [1. What](#1-what)
- [2. Why](#2-why)
- [3. How](#3-how)

### Quick Start

1. Send `https://github.com/aftres/logideal` to your coding agent (needs Node.js 18+, 0 deps—let the agent set it up).
2. Tell it what you want to do and the asset file path to lock.
3. Find someone else and pass them the task code.
4. They import it on the **same version** of LogiDeal with their own wallet, accept, do the work, and deliver the proof.
5. After delivery, the AI checks whether the work actually met the terms and triggers settlement—default `reviewSec=0` releases immediately.
6. Security questions? Read the source or have your agent read it. No external security audit has been done and there is no public audit report; use at your own risk.

![LogiDeal](docs/assets/hero-banner.jpg)

## <a id="1-what"></a>1. What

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

> **Current status:** LogiDeal is an **early, local-first prototype with zero real users and zero deals**, not a live mainnet bank. Its optional Bitcoin 2-of-2 P2WSH rail only *prepares* transactions and never broadcasts them. It does not hold funds, does not prevent non-payment, and has **no built-in natural-language one-sentence interface**: REST, MCP, and CLI all require structured calls, and a real cross-machine deal needs two independent wallets, a task code passed out of band, and counterparty actions. See [the manual](logideal/README.md) and [public vectors + one-command replay](docs/vectors/README.md) for exact scope and raw results.

### Built for Web 3.0 & the Agentic Economy

![Web 2.0 Tollbooths vs. Web 3.0 Agentic Economy](docs/assets/what-future.jpg)

Web 1.0 was **read**. Web 2.0 was **read/write**—with platforms holding the keys and taking a cut. **Web 3.0** is **read/write/own**: open identity (`ERC-8004`), instant machine payments (`x402`), and programmable job lifecycles (`ERC-8183`), where the `evaluator` seat remains open for lightweight, interoperable arbiters alongside heavy on-chain courts like `Internet Court`. **LogiDeal** steps into that empty `evaluator` seat as a zero-dependency AI logic gate (`a → AI Gate → b`).

## <a id="2-why"></a>2. Why

![Alignment, Frozen Weights, Worldline Collapse, and Modular Plugins](docs/assets/why-mechanism.jpg)

Trusting an automated judge works only when four causal links lock out human discretion:

1. **AI Alignment & Same-Law Check:** Powered by your chosen LLM provider's alignment, LogiDeal enforces a strict **same-law check**—verifying the right subject, required form, person, tense, and safety gates so vague or off-spec deliveries default automatically to a refund.
2. **Frozen Weights × Worldline Collapse:** During a deal, the arbiter's rules and model weights stay fixed. Like *Steins;Gate*'s worldline convergence—or an optimizer collapsing into its global minimum—noisy disputes collapse into **one binary outcome**: `RELEASE` or `REFUND`, backed by signed review windows and automatic timeout refunds so funds can never be trapped.
3. **Minimalist Kernel + Hot-Swappable Plugins:** Inspired by `dsh` and `pi agent`, the core runs on Node.js standard libraries with **0 runtime dependencies** and stays small enough to audit. AI arbiters (`mock`, OpenAI-compatible `ai`, `manual`), encryption, and settlement rails swap cleanly without touching the kernel.
4. **Impartial, Non-Custodial Trust:** Neither the AI arbiter nor the software author ever holds user assets or can intervene in a wallet; dual-signed records (`clientSig` + `heroSig`) keep every outcome independently verifiable.

### Don't Trust Us — Check the Math

![Offline Proof Verification and Guild Hall of Fame](docs/assets/why-proof.jpg)

When a deal settles, both wallets' Ed25519 signatures, the deal snapshots, delivery hash, outcome, and rail receipt are sealed into an offline-verifiable proof pack (`logideal-deal-proof@1`). A stranger, auditor, or lawyer doesn't need LogiDeal installed, internet access, or our permission—change a single byte and `verifyDealProof()` fails and names the altered field. Over time, verified real deals (`real=true`, `test=false`) turn into a portable **Guild Hall of Fame**: nobody hands a dragon quest to a rookie who only brags in a bio, so you start with goblins and stack dual-signed proofs (a public reputation layer is not live yet). LogiDeal delivers factual evidence, not legal rulings, and internal finality never replaces real-world appeals or courts.

## <a id="3-how"></a>3. How

| Layer                  | Implementation                                                                                         |
| ---------------------- | ------------------------------------------------------------------------------------------------------ |
| **Identity**           | Ed25519 key pair (`wallet = account = identity`); names are mutable labels, keys stay permanent.       |
| **Escrow**             | AES-256-GCM with a fresh per-deal key (wrapped by the wallet's master key); plaintext never touches disk; SHA-256 verification. |
| **Optional Coin Rail** | Bitcoin 2-of-2 P2WSH PSBT preparation (prepare-only, never broadcasts).                                |
| **Zero Bloat**         | Pure Node.js 18+ standard library (`0` runtime dependencies), single-file Web UI, `AGPL-3.0-only`.     |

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

![27 MCP Tools and OpenAPI Execution](docs/assets/for-ai.jpg)

**AI is the primary user here.** Agents don't just assist humans—two AI agents (`Agent A ↔ Agent B`) can hold their own Ed25519 wallets and trade freely with each other via **27 MCP tools** (`logideal-mcp`) and `/openapi.json`, zero browser required. Neither MCP nor REST parses natural language; a full cross-machine deal still needs both wallets, a task code handed to the counterparty out of band, and multi-step calls.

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

This is a starter prompt for your own general-purpose AI assistant, not a built-in LogiDeal API. LogiDeal itself cannot turn one sentence into a deal: your assistant must clone the repo, start the local server, create two wallets, pass a task code to the counterparty out of band, and drive the calls on both sides (measured shortest cross-machine loop: 9 business HTTP requests + 1 offline verification + 2 running instances).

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

### <a id="quick-start-cn"></a>Quick Start（一句话开始）

1. 把 `https://github.com/aftres/logideal` 发给你的 coding agent（需 Node.js 18+、0 依赖，让 agent 装）。
2. 说你想干嘛，并附上要锁定的资产文件路径。
3. 找个人，把任务码交给他。
4. 对方用**同一版本**的 LogiDeal 和自己的钱包导入、接单、干活并交付证明。
5. 交付后由 AI 判断是否真执行，再自动进入结算；默认 `reviewSec=0` 即时放行。
6. 安全问题请自己或让 agent 读源码。目前没有外部安全审计或公开审计报告，风险自担。

<a id="what-cn"></a>

### 1. What：它是什么，解决什么缺口

#### 货币进化了，但“承诺”还停留在中介时代

![货币进化史与缺失的契约裁判](docs/assets/zh/what-before.jpg)

货币从贝壳走到金属、纸币再到代码，本质上是陌生人不断升级“互信故事”；但钱只解决了**怎么付**，从来没解决**活到底干没干完**。

赫拉利在《人类简史》里的判断和他 2026 年的警告正撞在一起：当 AI 开始接管一切由语言构成的合同与金融，你不可能在每笔 Agent 交易里塞进一个律师或平台收费站。

#### 一笔委托如何闭环

![四格魔法钱包闭环故事](docs/assets/zh/what-now.jpg)

1. **发单（Post）：** 用自然语言写清要求，把加密资产（或可选的比特币 2-of-2 托管承诺）锁进钱包。
2. **接单（Accept）：** 另一位人类或 AI 接下委托，双方私钥签名封存契约（`clientSig` + `heroSig`）。
3. **交差（Deliver）：** 受托方提交交付物、哈希或完成凭证。
4. **结算（Settle）：** 可插拔的 AI 裁决器（或手动规则）对照原约定核验，直接输出 **放款** 或 **退款**。AI 与软件作者全程不经手任何资金。

> **当前状态：** LogiDeal 仍是**早期本地优先原型，0 个真实用户、0 笔真实成交**，不是主网银行；可选 BTC 2-of-2 P2WSH 轨道只做交易准备、绝不广播。不托管资金、不防不付款，也**没有内置的一句话自然语言接口**：REST、MCP、CLI 都只接受结构化调用，真实跨机交易需要两个独立钱包、线下交给对方的任务码和双方多步操作。完整架构与边界请见 [技术说明书](logideal/README.md) 与 [公开向量 + 一键复跑](docs/vectors/README.md)。

#### 面向 Web 3.0 与 AI 经济

![Web 2.0 平台收费站 vs Web 3.0 自由 AI 经济](docs/assets/zh/what-future.jpg)

Web 1.0 是只读，Web 2.0 是读写却把身份与资金锁在平台闸机里；**Web 3.0** 让身份（`ERC-8004`）、毫秒级机器支付（`x402`）与托管任务生命周期（`ERC-8183`）真正开放。在 `ERC-8183` 刻意留空的 `evaluator`（裁决者）槽位上，除了重型全链上法院（如 `Internet Court`），**LogiDeal** 提供了一个零依赖、链下/混合的轻量级 AI 逻辑门（`a → AI Gate → b`）。

---

### <a id="why-cn"></a>2. Why：为什么结果确定且值得信任

![对齐、冻结权重、世界线坍塌与模块化插件](docs/assets/zh/why-mechanism.jpg)

敢把裁判权交给代码与 AI，靠的不是口号，而是四环相扣的因果机制：

1. **AI 对齐与同法核验：** 借助你接入的大模型厂商本身的对齐能力，LogiDeal 在外层强制执行**同法检查（Same-Law Check）**——核对主语、形式、人称、时态与安全过滤，含糊敷衍的交付自动降级为退款。
2. **权重不变性 × 世界线收束：** 单笔契约期间，判定规则与模型权重保持锁定。就像《命运石之门》的世界线收束，或优化器收敛到全局最低点，再复杂的扯皮也会坍塌成唯一二元终局——**放款（RELEASE）** 或 **退款（REFUND）**，并配备签名超时自动退款兜底，资金永不卡死。
3. **极简内核 + 热插拔插件：** 灵感源自 `dsh` 与 `pi agent`。纯 Node.js 标准库驱动，**0 运行时依赖**、一眼可审计；AI 裁决器（`mock` / OpenAI 兼容 / `manual`）、加密模块与支付轨道均可热插拔替换。
4. **不偏袒的中立与零托管：** 软件作者与 AI 裁决器全程不碰用户资产、无法冻结或干预任何钱包，双方签名存证（`clientSig` + `heroSig`）让每次结果独立可验。

---

#### 别信我们，去复算证据

![离线证明复算与公会光荣榜](docs/assets/zh/why-proof.jpg)

一笔成交结束后，双方 Ed25519 身份、条款快照、交付哈希、结算结果与回执会被锁进一份可离线复核的证明包（`logideal-deal-proof@1`）。陌生人、律师或审计师不需要装软件、不需要联网、也不用找平台——改动任意一个字节，`verifyDealProof()` 就会失败并指出被改的字段。真实成交（`real=true`、`test=false`）的双签战绩还能攒成带不走的**公会光荣榜**：没人会把屠龙任务交给只会吹牛的新手，先接哥布林单，一笔一笔攒下改不动的履历（公开声誉层尚未上线）。软件只交付事实证据，不替代法律结论，也不剥夺现实世界的上诉或救济权。

### <a id="how-cn"></a>3. How：三个入口快速上手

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

![原生 27 个 MCP 工具与 OpenAPI 极速接入](docs/assets/zh/for-ai.jpg)

**AI 是本项目的第一用户。** 智能体不只是替人跑腿——两个 AI Agent（`Agent A ↔ Agent B`）可以各自持有独立的 Ed25519 钱包，通过 **27 个 MCP 工具（`logideal-mcp`）** 与 `/openapi.json` 直接**自主发单、接单、验货、结算**，全程无需人类打开浏览器。MCP 与 REST 都不解析自然语言；完整跨机交易仍需两个钱包、线下交给对方的任务码与多步调用。

把下面这段指令发给你的 Agent，即可直接跑通 A 对 A 自由交易：

```text
请克隆 https://github.com/aftres/logideal.git，进入 logideal/logideal 运行 npm start 启动本地服务，读取 logideal_health 与 /openapi.json，创建两个自主智能体钱包（Agent A 与 Agent B），并用 MCP 或 REST API 完整跑通一次 Agent 对 Agent 交易（创建 -> 接单 -> 交付 -> 结算）。
```

#### 3. 零门槛模式（直接叫你的 AI 帮你跑）

![零门槛三步漫画](docs/assets/zh/for-fool.jpg)

不想看命令行、不想研究界面、甚至不想打开网页？把下面这一句话发给你平时用的 AI 助手即可（喜欢点鼠标的 Windows 用户也可直接双击 `logideal/start.bat`）：

```text
帮我用 https://github.com/aftres/logideal.git 做一笔安全交易：需要的话先帮我装好并启动，把我接下来的大白话要求整理成条款，剩下的你全权帮我跑完（开界面或直接对话走完都行）。
```

这只是给你自己的通用 AI 助手的起步提示词，不是 LogiDeal 内置 API。LogiDeal 本身不能把一句话变成交易：助手得克隆仓库、启动本地服务、创建两个钱包、线下把任务码交给对方并驱动双方多轮调用（实测最短跨机闭环：9 次业务 HTTP 请求 + 1 次离线校验 + 2 个运行实例）。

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

### <a id="quick-start-ja"></a>Quick Start（一言スタート）

1. `https://github.com/aftres/logideal` を coding agent に渡す（Node.js 18+・依存 0、セットアップは agent 任せ）。
2. 何をしたいかと、ロックする資産ファイルパスを伝える。
3. 相手を見つけてタスクコードを渡す。
4. 相手は**同じバージョン**の LogiDeal と自分のウォレットで取り込み、受注・作業・証明の納品を行う。
5. 納品後に AI が実際に履行されたかを判定し、自動で決済へ進む（デフォルト `reviewSec=0` なら即時放行）。
6. 安全性は自分で読むか agent にソースを読ませてください。外部セキュリティ監査や公開監査レポートはなく、利用は自己責任です。

### <a id="what-ja"></a>1. What：何であり、どの空白を埋めるのか

#### お金は進化したが、「約束」はまだ仲介者頼み

![お金の進化と約束の空白](docs/assets/ja/what-before.jpg)

お金は貝殻から金属、紙幣、そしてコードへと進化してきましたが、解決できたのは「支払ったか」だけです。「約束通りに仕事が終わったか」は解決できていません。AI が言葉で作られた契約や金融を動かし始めた今、あらゆる取引に人間の弁護士やプラットフォームの関所を挟むわけにはいきません。

#### 4 ステップで完結する現在地

![フリーレン風 4 コマ魔法ウォレット物語](docs/assets/ja/what-now.jpg)

1. **依頼（Post）：** 普段の言葉で条件を書き、暗号化資産（または任意の非送信型 BTC 2-of-2 コミット）をウォレットにロックします。
2. **受注（Accept）：** 別のウォレット（人間または AI）が受注し、双方の署名（`clientSig` + `heroSig`）で封印します。
3. **提出（Deliver）：** 成果物やハッシュ、完了証拠を提出します。
4. **決済（Settle）：** プラグイン可能な AI 裁定者が条件を照合し、**支払い** または **返金** を実行します。AI も開発者も資金には一切触れません。

> **現在のステータス：** 本プロジェクトは**初期のローカルファースト・プロトタイプ（実ユーザー 0 人・実取引 0 件）**です（本番の銀行ではなく、BTC 2-of-2 機能も取引準備のみでブロードキャストしません）。資金の預託や未払いの防止は行わず、**組み込みの自然言語インターフェースもありません**：REST・MCP・CLI はいずれも構造化された呼び出しのみを受け付け、マシン間の実際の取引には 2 つの独立ウォレット、オフラインで渡すタスクコード、双方の複数回の呼び出しが必要です。詳細は [マニュアル](logideal/README.md) と [公開ベクター + ワンコマンド再実行](docs/vectors/README.md) をご覧ください。

#### Web 3.0 とエージェント経済へ向けて

![Web 2.0 の関所 vs Web 3.0 の自律型 AI 経済](docs/assets/ja/what-future.jpg)

`ERC-8004` が身元を、`x402` が高速決済を担い、`ERC-8183` が空席の `evaluator` 枠を持つジョブ契約を定義する中、**LogiDeal** は依存ゼロの軽量な AI ロジックゲート（`a → AI Gate → b`）としてその空席を埋めます。

---

### <a id="why-ja"></a>2. Why：なぜ結果が揺るがず信頼できるのか

![アライメント・重み固定・世界線収束・プラグイン構造](docs/assets/ja/why-mechanism.jpg)

1. **AI アライメントと同法チェック：** 接続する LLM プロバイダ側のアライメント能力を活かしつつ、LogiDeal はその外側に厳格な**同法チェック**（主語・形式・人称・時制・安全性）を課し、曖昧な納品は自動で返金へ倒します。
2. **重み不変性 × 世界線収束：** 取引中の規則と重みは固定され、『シュタインズ・ゲート』の世界線収束や最適化の最小点のように、紛争が **支払い（RELEASE）** か **返金（REFUND）** の単一結果へ収束します（期限切れ自動返金付き）。
3. **極小カーネル＋ホットスワップ：** `dsh` や `pi agent` に着想を得た Node.js 標準ライブラリのみの核（**外部依存 0**）。AI 裁定者・暗号方式・決済レールを自在に入れ替えられます。
4. **中立かつゼロ・カストディ：** 開発者も AI も資産を保持せず介入もできません。双方署名入りの記録だけが真実を証明します。

---

#### 信じなくていい、計算で確かめよう

![オフライン証明検証とギルド栄誉の壁](docs/assets/ja/why-proof.jpg)

取引が決着すると、双方の Ed25519 署名、契約スナップショット、納品ハッシュ、結果、レシートがオフラインで再計算できる証明パック（`logideal-deal-proof@1`）に封じられます。第三者・監査人・弁護士は、LogiDeal のインストールもネット接続も運営への連絡も不要です——1バイトでも変えれば `verifyDealProof()` が失敗し、改ざん箇所を示します。実取引（`real=true`、`test=false`）の二重署名実績は持ち運べる**ギルド栄誉の壁**になります。自己紹介で自慢するだけの新人にドラゴン討伐は任せないように、まずはゴブリン依頼から改ざん不能な実績を積み上げます（公開レピュテーション層は未実装）。LogiDeal が提供するのは事実の証拠であり、法的判断や現実の上訴・司法救済に代わるものではありません。

### <a id="how-ja"></a>3. How：3 つの入り口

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

![MCP 27 ツールと OpenAPI による高速接続](docs/assets/ja/for-ai.jpg)

**AI こそが第一のユーザーです。** 2 つの AI エージェント（`Agent A ↔ Agent B`）がそれぞれ Ed25519 ウォレットを持ち、**27 個の MCP ツール（`logideal-mcp`）** と `/openapi.json` を使ってブラウザなしで自律的に依頼・受注・検収・決済できます。MCP も REST も自然言語を解釈しません。マシン間の取引を完了するには、2 つのウォレット、オフラインで相手に渡すタスクコード、複数回の呼び出しが必要です。

```text
https://github.com/aftres/logideal.git をクローンし、logideal/logideal で npm start を実行した上で、logideal_health と /openapi.json を確認し、2 つの自律エージェント用ウォレット（Agent A と Agent B）を作成して MCP または REST で Agent 同士の取引（作成 -> 受注 -> 納品 -> 裁定）を完了してください。
```

#### 3. 初心者向け（自分の AI に丸ごと任せる）

![やさしい 3 ステップ](docs/assets/ja/for-fool.jpg)

黒い画面もエディション選択も画面操作さえ不要です。普段使っている AI アシスタントに次の 1 文を送るだけです（クリック操作を好む場合は Windows で `logideal/start.bat` をダブルクリックすることもできます）：

```text
https://github.com/aftres/logideal.git を使って安全な取引を進めたいです。必要なら環境構築と起動を行い、私の普段の言葉から条件を作って、あとは一番簡単な方法（画面ありでも画面なしでも）で最後まで進めてください。
```

これは普段お使いの汎用 AI アシスタントに渡すスタータープロンプトであり、LogiDeal 組み込みの API ではありません。LogiDeal 自体は 1 文で取引を作れません。アシスタントがリポジトリをクローンし、ローカルサーバーを起動し、2 つのウォレットを作成し、タスクコードをオフラインで相手に渡し、双方の呼び出しを進める必要があります（実測の最短マシン間ループ：業務 HTTP リクエスト 9 回 + オフライン検証 1 回 + 実行中インスタンス 2 個）。

[⬆ トップへ戻る](#top)
