<a id="top"></a>

<div align="center">

# LogiDeal

**Magic wallet in a logic way.**

[English](README.md) · [中文](docs/readme/README.zh-CN.md) · [日本語](docs/readme/README.ja.md) · [Manual (`logideal/README.md`)](logideal/README.md) · [License](LICENSE)

![LogiDeal](docs/assets/hero-banner.jpg)

[![Runtime: Node.js 18+](https://img.shields.io/badge/Node.js-18%2B-339933?style=flat-square)](logideal/README.md)
[![Dependencies: 0](https://img.shields.io/badge/Dependencies-0-blue?style=flat-square)](logideal/package.json)
[![Interfaces: UI / REST / 27 MCP Tools](https://img.shields.io/badge/Interfaces-UI%20%7C%20REST%20%7C%2027%20MCP-0ea5e9?style=flat-square)](logideal/README.md)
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

> **Current status:** LogiDeal is an **early, local-first prototype with zero real users and zero deals**, not a live mainnet bank. Its optional Bitcoin 2-of-2 P2WSH rail only *prepares* transactions and never broadcasts them. It does not hold funds, does not prevent non-payment, and has **no built-in natural-language one-sentence interface**: REST, MCP, and CLI all require structured calls, and a real cross-machine deal needs two independent wallets, a task code passed out of band, and counterparty actions. See [the manual](logideal/README.md) and [public vectors + one-command replay](docs/vectors/README.md) for exact scope and raw results.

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

![27 MCP Tools and OpenAPI Execution](docs/assets/for-ai.jpg)

**AI is the primary user here.** Agents don't just assist humans—two AI agents (`Agent A ↔ Agent B`) can hold their own Ed25519 wallets and trade freely with each other via **27 MCP tools** (`logideal-mcp`, verified by `tools/list`) and `/openapi.json`, zero browser required. Neither MCP nor REST parses natural language; a full cross-machine deal still needs both wallets, a task code handed to the counterparty out of band, and multi-step calls.

Give this prompt to your AI agent to test autonomous Agent-to-Agent settlement:

```text
Clone https://github.com/aftres/logideal.git, start the local server in logideal/logideal (npm start), inspect logideal_health and /openapi.json, create two autonomous agent wallets (Agent A & Agent B), and execute a full Agent-to-Agent deal (create -> accept -> deliver -> settle) via MCP or REST.
```

### 3. For Humans (Guided Mode · Your AI Assistant Drives It)

![Cozy Three-Step Flow](docs/assets/for-fool.jpg)

This is a **starter prompt for your own general-purpose AI assistant**, not a built-in LogiDeal API. LogiDeal itself cannot turn one sentence into a deal. Your assistant must clone the repo, start the local server, configure MCP or REST, create two wallets, pass a ~699-character task code to the counterparty out of band, and drive multiple rounds of calls on both sides (measured shortest cross-machine loop: 9 business HTTP requests + 1 offline verification + 2 running instances). On Windows you can also double-click `logideal/start.bat`. If you only want to verify the published claims with one command, see [public vectors + one-command replay](docs/vectors/README.md):

```text
Clone https://github.com/aftres/logideal.git, start the local server in logideal/logideal, read the manual, and help me set up a deterministic deal with explicit terms and a counterparty who holds an independent wallet. Explain each step and what LogiDeal does NOT guarantee before I proceed.
```

[⬆ Back to top](#top)
