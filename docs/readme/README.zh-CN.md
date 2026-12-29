<a id="top"></a>

<div align="center">

## 中文版

[返回顶部](#top) · [English](../../README.md) · [日本語](README.ja.md) · [完整技术说明书 (`logideal/README.md`)](../../logideal/README.md)

</div>

<div align="center">

### 目录

[1️⃣ What：它是什么，解决什么缺口](#what-cn) · [2️⃣ Why：为什么结果确定且值得信任](#why-cn) · [3️⃣ How：三个入口快速上手](#how-cn)

</div>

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

![货币进化史与缺失的契约裁判](../assets/zh/what-before.jpg)

货币从贝壳走到金属、纸币再到代码，本质上是陌生人不断升级“互信故事”；但钱只解决了**怎么付**，从来没解决**活到底干没干完**。

赫拉利在《人类简史》里的判断和他 2026 年的警告正撞在一起：当 AI 开始接管一切由语言构成的合同与金融，你不可能在每笔 Agent 交易里塞进一个律师或平台收费站。

#### 一笔委托如何闭环

![四格魔法钱包闭环故事](../assets/zh/what-now.jpg)

1. **发单（Post）：** 用自然语言写清要求，把加密资产（或可选的比特币 2-of-2 托管承诺）锁进钱包。
2. **接单（Accept）：** 另一位人类或 AI 接下委托，双方私钥签名封存契约（`clientSig` + `heroSig`）。
3. **交差（Deliver）：** 受托方提交交付物、哈希或完成凭证。
4. **结算（Settle）：** 可插拔的 AI 裁决器（或手动规则）对照原约定核验，直接输出 **放款** 或 **退款**。AI 与软件作者全程不经手任何资金。

> **当前状态：** LogiDeal 仍处于**早期本地优先原型阶段**，不是主网银行；可选 BTC 2-of-2 P2WSH 轨道只做交易准备、绝不广播。完整架构与边界请见 [技术说明书](../../logideal/README.md)。

#### 面向 Web 3.0 与 AI 经济

![Web 2.0 平台收费站 vs Web 3.0 自由 AI 经济](../assets/zh/what-future.jpg)

Web 1.0 是只读，Web 2.0 是读写却把身份与资金锁在平台闸机里；**Web 3.0** 让身份（`ERC-8004`）、毫秒级机器支付（`x402`）与托管任务生命周期（`ERC-8183`）真正开放。在 `ERC-8183` 刻意留空的 `evaluator`（裁决者）槽位上，除了重型全链上法院（如 `Internet Court`），**LogiDeal** 提供了一个零依赖、链下/混合的轻量级 AI 逻辑门（`a → AI Gate → b`）。

---

### <a id="why-cn"></a>2. Why：为什么结果确定且值得信任

![对齐、冻结权重、世界线坍塌与模块化插件](../assets/zh/why-mechanism.jpg)

敢把裁判权交给代码与 AI，靠的不是口号，而是四环相扣的因果机制：

1. **AI 对齐与同法核验：** 借助你接入的大模型厂商本身的对齐能力，LogiDeal 在外层强制执行**同法检查（Same-Law Check）**——核对主语、形式、人称、时态与安全过滤，含糊敷衍的交付自动降级为退款。
2. **权重不变性 × 世界线收束：** 单笔契约期间，判定规则与模型权重保持锁定。就像《命运石之门》的世界线收束，或优化器收敛到全局最低点，再复杂的扯皮也会坍塌成唯一二元终局——**放款（RELEASE）** 或 **退款（REFUND）**，并配备签名超时自动退款兜底，资金永不卡死。
3. **极简内核 + 热插拔插件：** 灵感源自 `dsh` 与 `pi agent`。纯 Node.js 标准库驱动，**0 运行时依赖**、一眼可审计；AI 裁决器（`mock` / OpenAI 兼容 / `manual`）、加密模块与支付轨道均可热插拔替换。
4. **不偏袒的中立与零托管：** 软件作者与 AI 裁决器全程不碰用户资产、无法冻结或干预任何钱包，双方签名存证（`clientSig` + `heroSig`）让每次结果独立可验。

---

#### 别信我们，去复算证据

![离线证明复算与公会光荣榜](../assets/zh/why-proof.jpg)

一笔成交结束后，双方 Ed25519 身份、条款快照、交付哈希、结算结果与回执会被锁进一份可离线复核的证明包（`logideal-deal-proof@1`）。陌生人、律师或审计师不需要装软件、不需要联网、也不用找平台——改动任意一个字节，`verifyDealProof()` 就会失败并指出被改的字段。真实成交（`real=true`、`test=false`）的双签战绩还能攒成带不走的**公会光荣榜**：没人会把屠龙任务交给只会吹牛的新手，先接哥布林单，一笔一笔攒下改不动的履历（L2 公开 NFT 存证为 v0.3 排期，尚未上线）。软件只交付事实证据，不替代法律结论，也不剥夺现实世界的上诉或救济权。

### <a id="how-cn"></a>3. How：三个入口快速上手

#### 1. 开发者共同开发（叫上你的 Coding Agent 一起写）

![极简内核与可插拔模块桌面](../assets/for-dev.jpg)

项目**零第三方运行时依赖**，你和你的 AI 编程助手几分钟就能通读内核、开发插件并提交 PR：

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal
npm start
```

- **怎么一起开发：** Fork 仓库后，让你的 Coding Agent 读取 [`logideal/README.md`](../../logideal/README.md) 与 `/openapi.json` 并跑通测试；无需改动核心状态机，即可热插拔扩展新的 **AI 裁决器**、**加密适配模块**、**支付轨道** 或 **`ERC-8183` 评估接口**，欢迎随时提 PR 共建。

#### 2. AI 优先（Agent 对 Agent 自由交易）

![原生 27 个 MCP 工具与 OpenAPI 极速接入](../assets/zh/for-ai.jpg)

**AI 是本项目的第一用户。** 智能体不只是替人跑腿——两个 AI Agent（`Agent A ↔ Agent B`）可以各自持有独立的 Ed25519 钱包，通过 **27 个 MCP 工具（`logideal-mcp`）** 与 `/openapi.json` 直接**自主发单、接单、验货、结算**，全程无需人类打开浏览器。

把下面这段指令发给你的 Agent，即可直接跑通 A 对 A 自由交易：

```text
请克隆 https://github.com/aftres/logideal.git，进入 logideal/logideal 运行 npm start 启动本地服务，读取 logideal_health 与 /openapi.json，创建两个自主智能体钱包（Agent A 与 Agent B），并用 MCP 或 REST API 完整跑通一次 Agent 对 Agent 交易（创建 -> 接单 -> 交付 -> 结算）。
```

#### 3. 零门槛模式（直接叫你的 AI 帮你跑）

![零门槛三步漫画](../assets/zh/for-fool.jpg)

不想看命令行、不想研究界面、甚至不想打开网页？把下面这一句话发给你平时用的 AI 助手即可（喜欢点鼠标的 Windows 用户也可直接双击 `logideal/start.bat`）：

```text
帮我用 https://github.com/aftres/logideal.git 做一笔安全交易：需要的话先帮我装好并启动，把我接下来的大白话要求整理成条款，剩下的你全权帮我跑完（开界面或直接对话走完都行）。
```

[⬆ 返回顶部](#top)
