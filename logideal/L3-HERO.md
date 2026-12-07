# L3 实跑说明书（云机 = 受托方）

> 这是 **v0.2 期二测试版**，不是发布版。只测一件事：**卡片能不能靠人手搬运走完一单，以及裁判放行时裁决有没有被正确交给资产轨道。**
> 不测 AI 判决准不准，也不接真钱。

---

## 0. 这一版里有什么（先看清楚，别自己加功能）

- 六种卡片：`pair` / `deal` / `accept` / `evidence` / `verdict` / `confirm`，全是自签名 JSON 文本。
- 资产轨道：`file`（本机加密托管）和 `manual`（线下结算），可用 `GET /rails` 查看能力。
- **结构化面值**：`value = {kind, amount, unit}`，判决按比例算出确定金额；`file`/`token` 不可拆，比例只能是 0 或 1。
- **强制版本对齐**：卡片里带协议号和构建版本，**两边必须完全一致才允许交易**；旧版本的卡片/旧版本创建的单子一律拒绝（只读，不能动钱）。
- 重放防线：被放弃过的单，旧接单卡一律拒绝；结算之后不再收证据。
- **卡片只签名、不加密**（D-39 的已知前置）。所以本测试只用假数据，不要放任何真实敏感内容。

**严禁**：修改卡片里的任何字符、跳过步骤、额外实现功能、接真钱、联网访问外部服务。测的就是「原样搬运能不能跑通」。

---

## 1. 环境

- Node.js ≥ 18（`node -v` 确认；20/22 更好）。
- 不需要 `npm install`，没有依赖，没有网络请求。
- 只需要一个目录（本压缩包解压后的目录）和约 10 MB 磁盘。

解压后进入目录，启动服务（**数据目录用新的，别复用**）：

```bash
cd logideal-test-v0.2
export LOGIDEAL_DATA="$PWD/data-test"   # Windows: set LOGIDEAL_DATA=%CD%\data-test
export PORT=8787
node bin/logideal.js
```

看到 `API listening on http://127.0.0.1:8787` 即成功。**这个终端保持不动**，另开一个终端做后面的步骤。

### 1.1 第一件事：对齐版本（两边必须一模一样）

```bash
node test/l3.mjs version
```

把输出（例如 `LogiDeal 0.2.0  协议 1`）贴给对方，**两边必须完全相同**。

- 不同 → 不要继续，先统一到同一个压缩包 / 同一个发行版。
- 旧版本生成的卡片会被直接拒绝（这是故意的）：旧版本的行为无法从卡片上看出来，兼容旧卡等于把旧 bug 带进新单子。
- 旧的数据目录也不能复用：用新包就配新目录（`data-test` 删掉重建）。

下面这行也一并回填：`本机版本 = ______  协议 = ______`

下面的命令都在同一个目录下执行。先把身份固定住（否则每次都要传参数）：

```bash
export L3_WALLET=bob        # 云机是受托方
```

---

## 2. 角色

| 角色 | 机器 | 钱包名 |
|---|---|---|
| 委托方（client） | 我方电脑 | `alice` |
| 受托方（hero） | **云机（你）** | `bob` |

搬运方式：把生成的 `.card` 文件内容原样交给对方（微信文本、U 盘、聊天窗口都行）。**中间不要编辑。**

---

## 3. 步骤（逐条执行，逐条回填）

> 单号形如 `deal_mx5pu5l2_1_53814272`；下面用 `<单号>` 代替，实际用你上一步得到的那个。

### 第 1 步 · 云机：建身份，导出名片

```bash
node test/l3.mjs init bob
node test/l3.mjs pair > bob.pair
cat bob.pair
```

把 `bob.pair` 的内容交给委托方。回填：`bob.walletId = ______`

### 第 2 步 · 云机：导入委托方的名片 `alice.pair`

```bash
node test/l3.mjs import alice.pair
```

期望：`导入成功：pair-card`。回填：`导入成功 / 失败：______`

### 第 3 步 · 云机：导入任务卡 `deal.card`

```bash
node test/l3.mjs import deal.card
```

期望：`导入成功：deal-card 单号 <单号>`。回填：`单号 = ______`

### 第 4 步 · 云机：接单，导出接单卡

```bash
node test/l3.mjs accept <单号>
node test/l3.mjs export <单号> accept accept.card
```

把 `accept.card` 交给委托方。回填：`状态 = accepted ? ______`

### 第 5 步 · 云机：提交履约证明，导出证明卡

```bash
node test/l3.mjs evidence <单号> "fulfilled: 文件已按约定送达"
node test/l3.mjs export <单号> evidence evidence.card
```

把 `evidence.card` 交给委托方。回填：`证明条数 = ______`

### 第 6 步 · 云机：等委托方放行，导入裁决卡 `verdict.card`

```bash
node test/l3.mjs import verdict.card
node test/l3.mjs show <单号>
```

期望（**这一条是本期重点**）：
- `state` = `settled`
- `rail` = `file`（任务卡里就带着这单走哪条轨道）
- `release.rail` = `file`
- `release.receipt.kind` = `file-custody`
- `release.receipt.claimableBy` = 本机 `bob` 的 walletId
- `real` = **false**（对方还没回执）

> 注意：**回执是随裁决卡过来的，不是云机自己执行轨道。** 轨道只在持有资产的那台机器上执行一次；
> 让收款方再执行一次，接上真钱就是两笔转账。所以这里看到的是委托方签过名的放行回执。

回填：`state=______ rail=______ release.rail=______ receipt=______ real=______`

### 第 7 步 · 云机：导出回执卡

```bash
node test/l3.mjs export <单号> confirm confirm.card
```

把 `confirm.card` 交回委托方。回填：`已导出 / 失败：______`

### 第 8 步 · 云机：对方导入回执后，核对记录

```bash
node test/l3.mjs show <单号>
```

期望：`state = settled`，`real = true`，`recordHash` 与委托方贴给你的一致。
回填：`recordHash = ______  real = ______`

### 第 9 步 · 云机：反向用例（必须拒绝）

委托方会给你一张被改过一个字的 `verdict.bad.json`：

```bash
node test/l3.mjs import verdict.bad.json
echo "exit=$?"
```

期望：**非 0 退出** + 一句话错误（签名验证失败 / 与本地副本不一致）。
回填：`拒绝 ? ______  错误原文 = ______`

---

## 4. 通过标准（7 条，缺一不算过）

1. `deal` 卡导入成功
2. `accept` 卡导入成功
3. `evidence` 卡导入后，委托方那边**仍是 accepted**（导入不结算）
4. `verdict` 卡导入后，云机拿到**放行回执**（回执随卡到达：`release.rail=file`、`receipt.kind=file-custody`、`receipt.claimableBy` 是自己）
5. 两边 `recordHash` **相同**，且两边 `real=true`
6. 全程**没有一次网络直连**（卡片只靠人手搬）
7. 改一个字节的 `verdict` 卡被**拒绝**
8. 两边 `version` 输出**完全相同**（版本 + 协议号）

---

## 5. 报告格式（直接复制这段回填）

```
0 版本对齐：云机=________ / 协议=________  委托方=________ / 协议=________  [一致/不一致]
1 名片互认：bob=________  alice=________          [通过/失败]
2 deal 卡导入：________                            [通过/失败]
3 accept 卡导入：________                          [通过/失败]
4 evidence 卡导入后委托方状态：________             [通过/失败]
5 云机放行回执：rail=________ receipt=________      [通过/失败]
6 两边 recordHash：云机=________ 委托方=________    [相同/不同]
7 两边 real：云机=________ 委托方=________          [都是 true / 不是]
8 无网络直连：________                              [是/否]
9 篡改卡被拒：________ 错误=________                [通过/失败]
附加：服务日志里有没有异常？________
```

---

## 6. 已知限制（别当成 bug 报）

- 卡片不加密，只签名。
- **旧版本的卡片、旧版本创建的单子一律不能交易**（D-45）：这是强制对齐，不是 bug。看到「旧版本」四个字就是提示你去统一版本。
- 跨机「放弃任务」还没有对应的卡片，所以**不要测放弃后再接单**这条路径（本机测试已覆盖）。
- 双方时钟差得离谱时，重开后的新接单卡可能被误拒（宁误拒不误收）。
- 这条链**不证明公平**：裁决方不判，钱就不动；它只保证「判了之后，裁决一定交给轨道，且轨道失败不会谎报已结算」。

---

## 7. 出问题怎么办

1. 先 `node test/l3.mjs show <单号>` 看状态和日志事件。
2. 服务终端里有完整错误；把**命令 + 输出最后 5 行**贴回来，不要自己改代码。
3. 重启服务不会丢数据（数据在 `data-test/`）。
