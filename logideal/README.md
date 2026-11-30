# LogiDeal — Manual

> This is the manual. For the project overview, see the [repository README](../README.md).

**A local-first quest wallet with encrypted escrow and AI adjudication.**

Post a contract with the money locked in escrow, let another wallet accept it, submit proof, and an arbiter releases or refunds the money from the terms and the evidence. One wallet is one account and one identity. No payment network, no third-party custody service, no npm dependencies.

> **Status:** v0.1.0 (November 2026). Windows-first local prototype; runs anywhere Node.js 18+ runs.
> **License:** AGPL-3.0-only. See [License](#license).

---

## What it is

LogiDeal turns a promise into a small, verifiable transaction:

1. **A client wallet posts a quest** and deposits one asset — the asset *is* the money. It is encrypted at rest before it touches disk.
2. **A second wallet accepts** the quest and becomes the agent (the hero).
3. **The agent submits proof** — a deliverable, a hash, a reference.
4. **An arbiter settles**: the AI (or a party acting manually) releases the money to the agent, or refunds it to the client. Evidence is burned on failure.

Posting, accepting and settlement are signed by the acting wallet; evidence is recorded but not separately signed. A settled record is only marked **verified** when both wallets' signatures are present and valid.

The same core is exposed two ways:

- a **single-file web UI** for people;
- a **REST API + MCP server** for AI agents, with the same rules and the same data.

---

## Highlights

- **Wallet = account = identity.** A wallet is an Ed25519 key pair; its ID is a fingerprint of the public key and never changes. Names are labels only.
- **Encrypted escrow at rest.** AES-256-GCM with a per-wallet key. The plaintext is never written to disk; the deal exposes the file name, size and SHA-256. Ciphertext is burned after a successful claim.
- **Dual-copy records.** A deal is mirrored into both wallets; evidence, verdict and burn state stay in sync.
- **Dual-sign verification.** `clientSig` + `heroSig` + settlement confirmations. `record.real` is `true` only when both sides verify.
- **Pluggable adjudication.** Deterministic `mock` (for tests), OpenAI-compatible `ai`, or `manual` self-adjudication by a deal party.
- **AI-first interfaces.** Health/readiness hints, a machine-readable index (`/api`), an OpenAPI document, and an MCP tool for wallet setup and for claiming money after settlement.
- **Three-language UI.** English (default), Chinese, Japanese — with a separate manual for each of the two editions (logic / fantasy).
- **Zero runtime dependencies.** Node.js standard library only.

---

## Requirements

- **Node.js 18 or newer** (uses the built-in `fetch`, ESM and `node:crypto`).
- Windows, macOS or Linux. `start.bat` is a Windows convenience; the CLI works everywhere.

---

## Quick start

### Windows (double-click)

Run **`start.bat`** in the `logideal` folder. It starts the server, opens <http://127.0.0.1:8787/> and keeps running in that window. Closing the window stops the server.

### Command line

```bash
git clone https://github.com/aftres/logideal.git
cd logideal/logideal          # inside the repository, the app lives in logideal/
npm start                     # node bin/logideal.js — API + UI on http://127.0.0.1:8787
```

Useful flags and environment variables:

```bash
node bin/logideal.js --data ./my-data     # use a separate data directory (any shell)

# macOS / Linux
PORT=9000 npm start
LOGIDEAL_DATA=./my-data npm start

# Windows PowerShell
$env:PORT=9000; npm start
$env:LOGIDEAL_DATA='./my-data'; npm start

# Windows CMD
set PORT=9000 && npm start
```

The data directory defaults to `./data` next to the app. Deleting that directory resets the server-side state. The browser also keeps a local cache (deal text, reviews, settings including the AI key) in `localStorage`; clear the site data in your browser for a complete reset.

---

## First run

The first time you open the UI, choose an edition (LOGIDEAL or MAGIDEAL); LogiDeal then asks you to **name your wallet** and explains the full flow. The first wallet is created automatically with the placeholder name `me`; onboarding lets you replace it (for example `Main` or `Studio`) and optionally create a **second wallet** right away. A deal needs two identities, because a wallet cannot accept its own quest.

The same guidance is available to AI agents without any UI:

- `logideal_health` returns `ready`, `firstRun`, `hint` and `next`.
  - `ready: false` means only one wallet exists; `next` tells the agent to create a second one.
- `logideal_wallet` creates, renames, switches or deletes wallets (`action: list | create | rename | default | delete`).
- Errors are actionable one-liners: accepting your own quest says *“Create a second wallet … and accept with its wallet id or name.”*

Naming rules:

- The **wallet ID** (16 hex characters, derived from the public key) is permanent.
- The **name** is only a label; renaming never affects the ID or any past signature.
- The **default wallet** (used when `wallet` is omitted) is remembered explicitly in `data/config.json`. Creating a new wallet never silently changes it. Switch it with `POST /wallets/:id/default` or `logideal_wallet action=default`.

---

## Walk through one deal (REST)

Two wallets, one complete flow. The examples assume the server is on `http://127.0.0.1:8787`.

```bash
# 1. Create two wallets (or use the UI / onboarding)
curl -s 127.0.0.1:8787/wallets -H 'Content-Type: application/json' -d '{"name":"alice"}'
curl -s 127.0.0.1:8787/wallets -H 'Content-Type: application/json' -d '{"name":"bob"}'

# 2. alice posts a quest and deposits the money asset
curl -s 127.0.0.1:8787/deals -H 'Content-Type: application/json' -d '{
  "wallet": "alice",
  "title": "Audit the escrow module",
  "filePath": "/absolute/path/to/reward.png",
  "faceValue": "100 picture coins",
  "terms": "Submit a vulnerability report; evidence containing fulfilled releases the reward."
}'

# 3. bob accepts
curl -s 127.0.0.1:8787/deals/<deal-id>/accept -H 'Content-Type: application/json' -d '{"wallet":"bob"}'

# 4. bob submits proof
curl -s 127.0.0.1:8787/deals/<deal-id>/evidence -H 'Content-Type: application/json' \
  -d '{"wallet":"bob","content":"Report delivered. fulfilled."}'

# 5. settle (mock is deterministic and intended for tests)
curl -s 127.0.0.1:8787/deals/<deal-id>/settle -H 'Content-Type: application/json' \
  -d '{"wallet":"alice","adjudicator":"mock"}'

# 6. the winning side claims the decrypted asset
curl -s "127.0.0.1:8787/deals/<deal-id>/download?party=bob" -o reward.png
```

What happens to the money:

- **Release → `settled`**: a locked record is built with the client signature, the hero signature and both settlement confirmations. The agent downloads the decrypted asset; the ciphertext is burned after the claim.
- **Refund / timeout → `failed`**: evidence is burned (only the log entry remains), and the client retrieves the refund through the same endpoint.

`filePath` must be an **absolute** path to an existing readable file. Alternatively, pass `contentBase64` together with `filename` to deposit bytes you already hold in memory. `filePath` and `contentBase64` are mutually exclusive.

> **Local trust model:** any file readable on this machine can be deposited. Never point `filePath` at keys, credentials or private documents.

---

## Two editions, three languages

The UI ships with two voices for the same mechanism:

| Edition | Vocabulary | Best for |
|---|---|---|
| **LOGIDEAL** | wallet → escrow → commission → accept → proof → AI ruling → release / refund | formal deals and outside readers |
| **MAGIDEAL** | magic wallet → break the seal → accept quest → quest → offer proof → sage's ruling → unseal / return | first-time users and storytelling |

Both editions include their own manual in Settings (“Edition · Two Faces”), and both explain the same flow. The interface is available in **English (default), Chinese and Japanese**; switch languages on the gate screen or in Settings.

---

## REST API

API responses are JSON (the UI at `/` is HTML, and `download` returns the decrypted file bytes). Deal endpoints return the deal object; errors are `{ "error": "one line" }`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Health plus readiness (`ready`, `firstRun`, `hint`, `next`) |
| `GET` | `/api` | Machine-readable index: quickstart and endpoint list |
| `GET` | `/openapi.json` | OpenAPI 3.0 document |
| `GET` | `/meta` | Wallets, default wallet, first-run state, reputation, AI/crypto/connector state |
| `GET` | `/wallets` | List wallets (one is marked `default`) |
| `POST` | `/wallets` | Create a wallet: `{ name }` |
| `PATCH` | `/wallets/:id` | Rename a wallet: `{ name }` (label only) |
| `POST` | `/wallets/:id/default` | Make this wallet the default identity |
| `POST` | `/wallets/:id/delete` | Delete a wallet and all its records: `{ confirmName }` |
| `POST` | `/onboarding` | First-run: optionally name the first wallet, mark onboarding done |
| `GET` | `/deals` | List deals; `?wallet=` scopes to one identity |
| `GET` | `/deals/:id` | Deal detail (404 if unknown) |
| `POST` | `/deals` | Post a quest and escrow one asset |
| `POST` | `/deals/:id/accept` | Accept as the acting wallet |
| `POST` | `/deals/:id/evidence` | Submit evidence |
| `POST` | `/deals/:id/settle` | Adjudicate and settle (`mock` / `ai` / `manual`) |
| `POST` | `/deals/:id/refund` | Refund after timeout, or cancel while posted |
| `GET` | `/deals/:id/verify` | Verify the escrow ciphertext against the public hash |
| `GET` | `/deals/:id/download?party=` | Claim the money (`party` = wallet ID or name) |
| `POST` | `/connectors` | Register a third-party connector |
| `POST` | `/connectors/:id/deny` | Deny a registered connector |
| `POST` | `/connectors/quarantine-scan` | Scan for quarantine candidates |
| `POST` | `/config` | Save AI settings to `data/config.json` (the key is never echoed) |
| `POST` | `/ai-draft` | Ask the configured AI to draft terms |

Common request fields:

- `wallet` — wallet ID or name; omitted means the default wallet.
- `client` / `hero` / `party` — the acting identity; use `wallet` instead. `party` also accepts a wallet name.
- `faceValue` — a declared, **unverified** string such as `"100 picture coins"`.
- `test: true` — marks a test quest; its record is never counted as real.

---

## MCP server

The MCP server speaks stdio JSON-RPC 2.0 (protocol `2025-06-18`) and shares the same core and data directory as the REST API.

```bash
node bin/logideal-mcp.js                  # default data directory ./data
node bin/logideal-mcp.js --data <dir>     # explicit data directory
```

Example `opencode.json` (replace the absolute paths with your own):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "logideal": {
        "type": "local",
        "command": [
          "node",
          "<ABS_PATH>/logideal/bin/logideal-mcp.js",
          "--data",
          "<ABS_PATH>/logideal/data"
        ]
      }
    }
  }
}
```

### Tools

All tools return `{ ok, ... }` and read errors as one-line messages. Every deal tool accepts an optional `wallet` (ID or name); omitted means the default wallet.

| Tool | Key inputs | Purpose |
|---|---|---|
| `logideal_health` | — | Readiness, wallets, default wallet, `firstRun`, `hint`, `next` |
| `logideal_wallet` | `action: list \| create \| rename \| default \| delete` | First-run setup and identity changes |
| `logideal_list_deals` | `state?` | Aggregated ledger; `state` is one of `posted / accepted / adjudicating / settled / failed` |
| `logideal_get_deal` | `id` | Detail: terms, evidence, verdict, record, `recordHash`, log |
| `logideal_create_deal` | `wallet?`, `title`, `filePath` **or** `contentBase64` + `filename`, `faceValue`, `terms?`, `timeoutSec?`, `connector?`, `test?` | Post and escrow |
| `logideal_accept_deal` | `id`, `wallet?` | Accept as an agent (must differ from the client) |
| `logideal_submit_evidence` | `id`, `wallet?`, `content` | Submit proof |
| `logideal_settle` | `id`, `wallet?`, `adjudicator?`, `outcome?`, `reason?`, `party?` | Adjudicate; `manual` requires `outcome` |
| `logideal_refund` | `id`, `wallet?` | Refund / cancel |
| `logideal_download` | `id`, `party` | Claim after settlement (≤2 MB returned as base64; larger assets written to `data/exports/`) |
| `logideal_connectors` | `wallet?`, `action` | Connector registry, deny list and quarantine scan |

A zero-context agent can complete a deal from `tools/list` alone:

```text
logideal_health
→ logideal_wallet action=create {name:"hero"}      (only if ready=false)
→ logideal_create_deal {title, filePath|contentBase64+filename, faceValue}
→ logideal_accept_deal {id, wallet:"hero"}
→ logideal_submit_evidence {id, wallet:"hero", content}
→ logideal_settle {id}
→ logideal_download {id, party:"<hero>"}
```

`logideal_settle` returns a `next` hint with the exact download call.

---

## AI adjudication

Three modes:

| Mode | Behavior |
|---|---|
| `mock` (default) | Deterministic: hero evidence containing `fulfilled` releases the money. Intended for tests and demos. |
| `ai` | Calls an OpenAI-compatible endpoint with the terms and evidence. |
| `manual` | No AI. A deal party decides: `outcome` is `release` or `refund`, `reason` is recorded, and the verdict is attributed to `manual:<walletId>`. |

Configure the AI by environment variable (highest priority) or by `data/config.json`:

```bash
# Environment
set LOGIDEAL_AI_KEY=sk-...                 # Windows
export LOGIDEAL_AI_KEY=sk-...              # macOS / Linux
set LOGIDEAL_AI_BASE_URL=https://api.deepseek.com/v1
set LOGIDEAL_AI_MODEL=deepseek-chat
```

```bash
# Or save the same values locally (the key is never echoed back)
curl -s 127.0.0.1:8787/config -H 'Content-Type: application/json' \
  -d '{"aiKey":"sk-...","aiBaseUrl":"https://api.deepseek.com/v1","aiModel":"deepseek-chat"}'
```

If `adjudicator=ai` is requested without a key, LogiDeal says so explicitly and tells you where to configure it, or to use `mock` / `manual`.

Before ruling, the AI may ask both sides up to **2 rounds of 2 questions**, with **10 minutes per round**. It cannot question forever.

### Proposition checks (v0.1.1)

Before money moves, the AI must return a structured self-check for each requirement: **subject** (who), **attribution** (self-statement vs reported speech), **form** (original / written / signed / photo), **negation**, and **time/state**. Each is `match`, `mismatch` or `unclear`.

LogiDeal then runs a deterministic gate in the settlement layer: if the AI says `release` but any check is not `match` — or the model returns no checks at all — the release is downgraded to `refund`. The original AI outcome is kept in `verdict.gate` for audit. Reported speech ("he said", "they told me", "a screenshot mentions") never counts as a self-statement.

Content safety is part of the same gate: a `dignity`, `illegal`, `fraud`, `laundering` or `minor_harm` flag forces a refund even if both sides agreed.

The drafting assistant follows the same rule: acceptance criteria must be decidable propositions (who does what, in what form, by when, confirmed by whom), and a request that involves humiliation, illegality, fraud or harm is refused with a one-line reason instead of producing a draft.

---

## Security and trust model

LogiDeal v0.1 is a **local prototype** and is honest about its boundaries.

- **Local trust.** Wallet keys and data live on the same machine. Anyone who can read the data directory can decrypt the escrow. This is a declared property, not a hidden flaw.
- **Same-machine self-dealing.** Multiple wallets on one machine can sign for each other; dual signatures do not prove that two independent people were involved. For real transactions, each party should run their own instance. Cross-machine attestation is a v0.2 topic.
- **Declared value.** `faceValue` is a free-form string. v0.1 does not verify it.
- **AI semantics.** The AI still interprets meaning. v0.1.1 requires it to declare subject / attribution / form / negation / time checks and downgrades any non-matching release to a refund, but the model can mislabel its own checks. Write acceptance criteria as checkable text or artifacts, and keep human review for high-stakes deals.
- **Escrow location.** The ciphertext lives in the posting wallet's directory. Back up the data directory if you care about the records; deleting it deletes everything.

What *is* enforced:

- One wallet cannot accept its own quest.
- Only the client or the hero can act on a deal.
- Money is claimable only after settlement, by the correct party, and only once.
- A record is `real: true` only when both signatures verify.
- Unknown deals return `404`; errors are one line and do not leak stack traces or filesystem internals.

---

## Data layout

```
data/
  config.json                 # defaultWallet, AI settings, onboarding flag, crypto choice
  wallets/
    <walletId>/
      profile.json            # name, createdAt, walletId
      id.key                  # Ed25519 private key (PEM)
      wallet.key              # per-wallet AES seal key
      store.json              # this wallet's deals
      escrow/                 # ciphertext files (.enc)
```

`.gitignore` excludes `data/`, `.demo/`, `node_modules/`, keys, secrets and logs. **Never commit `data/`** — it contains identities and transaction history.

---

## Tests

```bash
cd logideal
node test/run.js          # core smoke tests: wallets, dual-sign, escrow, crypto, i18n, onboarding copy
node test/api.js          # REST end-to-end (port 8799/8794)
node test/mcp.js          # MCP end-to-end over stdio
node test/connector.js    # connector gates
```

All four suites are dependency-free.

---

## Architecture

```
src/
  wallet.js       wallet = account = identity; keys, IDs, default wallet, host
  deal.js         state machine, JSON persistence, mirror sync, dual-signed records
  escrow.js       intake / verify / release / burn orchestration (per-wallet key)
  crypto.js       algorithm registry; default AES-256-GCM implementation
  adjudicator.js  mock / manual / OpenAI-compatible adjudicators + AML prompt layer
  connector.js    connector registry, allow/deny list, quarantine
  api.js          REST API (node:http, zero dependencies)
  mcp.js          MCP server (stdio JSON-RPC 2.0)
  index.js        public exports
ui/
  index.html      single-file UI (no build step)
```

Every module can be imported independently. That is also how an agent can reuse the core without the HTTP shell.

---

## Known limitations and roadmap

- Cross-machine attestation, device sync and a public reputation layer are planned for v0.2.
- Distributed escrow is a later topic; v0.1 escrow is local.
- The AI arbiter's semantic reasoning is not formally verifiable. v0.1.1 adds a deterministic proposition gate, but it only enforces the checks the model reports.
- Legacy single-wallet `data/` layouts are not migrated. Delete the directory for a clean instance.
- The UI is a single HTML file by design; there is no build pipeline.

---

## License

LogiDeal is released under the **GNU Affero General Public License v3.0 only (AGPL-3.0-only)**. The full text is in [`LICENSE`](../LICENSE).

- You may use, modify and distribute it. Modified versions must remain AGPL-3.0.
- **Providing it as a network service counts as distribution** (AGPL §13): you must offer the corresponding source to users.
- No warranty (AGPL §§15–16). Evaluate the risks before using real assets.

---

## 中文 / 日本語

- **中文**：LogiDeal 是一个本机优先的「委托钱包」：委托方把报酬加密托管，受托方接单并提交证明，AI 或当事人裁决后放款或退款。界面支持中文 / English / 日本語（默认英语），首次进入会引导你给钱包取名并说明完整流程。快速开始：双击 `logideal\start.bat`，或 `npm start` 后打开 <http://127.0.0.1:8787/>。AI 接入见 `logideal_health`、`/api` 与 `/openapi.json`。
- **日本語**：LogiDeal はローカル優先の「依頼ウォレット」です。依頼者が報酬を暗号化して預託し、受託者が履行証明を提出、AI または当事者が裁定して支払い／返金します。UI は英語（既定）・中文・日本語に対応し、初回は財布の命名と一連の流れを案内します。`logideal\start.bat` をダブルクリックするか、`npm start` のあと <http://127.0.0.1:8787/> を開いてください。
