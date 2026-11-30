# LogiDeal

**A local-first quest wallet with encrypted escrow and AI adjudication.**

Turn a promise into a deal anyone can verify: lock the money, name the work, submit proof, and let an arbiter settle. One wallet is one account and one identity. No payment network, no third-party custody service, no npm dependencies.

**[Read the manual →](logideal/README.md)** — installation, the full walkthrough, REST and MCP reference, security model and limitations.

---

## The idea in four steps

1. **Post a quest.** A client wallet writes the terms and locks an asset in escrow. The asset *is* the money; it is encrypted at rest before it touches disk.
2. **A second wallet accepts.** That wallet becomes the agent (the hero). A wallet cannot accept its own quest.
3. **The agent submits proof.** A deliverable, a hash, a reference — whatever the terms require.
4. **An arbiter settles.** The AI (or a party acting manually) releases the money to the agent or refunds the client. Evidence is burned on failure.

Posting, accepting and settlement are signed by the acting wallet; evidence is recorded but not separately signed. A settled record is marked **verified** only when both wallets' signatures are present and valid.

---

## Why it is different

- **Wallet = account = identity.** A wallet is an Ed25519 key pair; its ID is a fingerprint of the public key and never changes. Names are labels only.
- **Encrypted escrow at rest.** AES-256-GCM with a per-wallet key. The plaintext is never written to disk; the deal exposes the file name, size and SHA-256. Ciphertext is burned after a successful claim.
- **Dual-copy records.** Each deal is mirrored into both wallets; evidence, verdict and burn state stay in sync.
- **Dual-sign verification.** `clientSig` + `heroSig` + settlement confirmations. A record is `real` only when both sides verify.
- **Pluggable adjudication.** Deterministic `mock` for tests, an OpenAI-compatible `ai` arbiter, or `manual` self-adjudication by a deal party.
- **AI-first interfaces.** Health/readiness hints, a machine-readable index (`/api`), an OpenAPI document, and 11 MCP tools — including wallet setup and claiming money after settlement.
- **Three languages, two editions.** English (default), Chinese and Japanese; a logic edition and a fantasy edition, each with its own manual.
- **Zero runtime dependencies.** Node.js standard library only.

---

## Try it

Requires **Node.js 18 or newer**.

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal
npm start
```

Then open <http://127.0.0.1:8787/>. On Windows you can also double-click `logideal/start.bat`.

The first launch opens the edition gate; after you choose an edition, a short onboarding screen asks you to name your first wallet (the default placeholder is `me`, not `default`), optionally create a second wallet to act as the other party, and follow a five-step walkthrough of a complete deal.

The same first-run guidance is available to AI agents through `logideal_health` and `logideal_wallet`, without any UI.

---

## Two ways in

| | |
|---|---|
| **Web UI** | A single HTML file. Post, accept, submit proof, settle and download — in the browser. |
| **REST API** | Every UI action has an endpoint, plus `POST /onboarding`, `POST /wallets/:id/default`, `/api` and `/openapi.json`. |
| **MCP server** | `logideal_health`, `logideal_wallet`, `logideal_list_deals`, `logideal_get_deal`, `logideal_create_deal`, `logideal_accept_deal`, `logideal_submit_evidence`, `logideal_settle`, `logideal_refund`, `logideal_download`, `logideal_connectors`. |

The UI, REST API and MCP server share the same rules and the same on-disk data.

---

## At a glance

| | |
|---|---|
| Version | 0.1.1 (November 2026) |
| Runtime | Node.js 18+ (Windows, macOS, Linux) |
| Dependencies | none |
| License | AGPL-3.0-only |
| Data | local files in `logideal/data/`; deleting the folder resets the server-side state (the browser also caches deal text and settings in `localStorage`) |

---

## Status and trust model

v0.1 is a **local trust model**: `wallet.key` lives next to the data, so anyone who can read the files can spend. Face value is declared by the client; this release does not move real money on a network. Multi-machine mutual attestation is v0.2 work.

v0.1.1 tightened the arbiter's **same-law** check: the AI must declare whether each requirement was met by the right subject, in the required form, in the right person and tense, and settlement downgrades any release that fails those checks to a refund. Content safety (humiliation, illegality, fraud) is part of the same gate. See [Proposition checks](logideal/README.md#proposition-checks-v011).

Read [Security and trust model](logideal/README.md#security-and-trust-model) and [Known limitations](logideal/README.md#known-limitations-and-roadmap) before relying on it for anything valuable.

---

## Documentation

- **[Manual](logideal/README.md)** — the complete guide: install, first run, a REST walkthrough, MCP reference, security model, data layout, limitations and tests.
- **[License](LICENSE)** — AGPL-3.0-only.

The manual is the single source of truth for how the system behaves. This page is the overview; the manual is the reference.

---

## 中文

**LogiDeal 是一个本地优先的任务钱包：加密托管 + AI 裁决。**

把一句承诺变成可验证的交易：锁定资产、发布任务、提交证明、由裁决方放款或退款。一个钱包就是一个账户、一个身份；不依赖支付网络、不依赖第三方托管、零 npm 依赖。

第一次打开先选版本（逻辑版 / 奇幻版），随后进入引导：给第一个钱包取名（默认占位名是 `me`，不再是 `default`），可以顺手创建第二个钱包，并按五步流程走完一单。UI 支持中文、英文、日文，英语为默认。

完整说明见 **[说明书](logideal/README.md)**。v0.1 是本机信任模型，尚未接入真实资金；跨机互证等内容属于 v0.2。

---

## 日本語

**LogiDeal はローカルファーストのクエストウォレットです。暗号化エスクローと AI 裁定を備えています。**

約束を検証可能な取引に変えます。資産をロックし、依頼を投稿し、証拠を提出し、裁定者が支払いまたは返金を行います。1 つのウォレットが 1 つのアカウントであり、1 つのアイデンティティです。決済ネットワークも第三者のカストディも不要で、npm 依存はゼロです。

初回起動時はまずエディション（ロジック版／ファンタジー版）を選び、その後にオンボーディングが表示されます。最初のウォレットに名前を付け（既定の仮名は `me`、`default` ではありません）、必要なら 2 つ目のウォレットを作成し、5 ステップの流れを確認できます。UI は日本語・英語・中国語に対応し、既定は英語です。

詳細は **[マニュアル](logideal/README.md)** を参照してください。v0.1 はローカル信頼モデルであり、実際の資金移動にはまだ対応していません。マシン間の相互証明などは v0.2 の予定です。

---

## License

[AGPL-3.0-only](LICENSE).
