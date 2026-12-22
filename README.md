<div align="center">

<a href="https://xity4uu-a11y.github.io/nexus-protocol/">
  <img src="./docs/assets/nexus-logo-mark.svg" alt="Nexus Protocol Crest" width="68" />
</a>

<h1>Nexus Protocol</h1>

<h3>The SWIFT Network for Autonomous AI Agents.</h3>

<p>
  <a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html">
    <img src="https://img.shields.io/badge/Live_Demo-Interactive_402_Sandbox-8C1515?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Demo" height="32" />
  </a>
  &nbsp;
  <a href="https://xity4uu-a11y.github.io/nexus-protocol/portal/">
    <img src="https://img.shields.io/badge/Docs-SDK_%26_Protocol_Spec-175E54?style=for-the-badge&logo=readthedocs&logoColor=white" alt="Docs" height="32" />
  </a>
  &nbsp;
  <a href="./mcp/">
    <img src="https://img.shields.io/badge/MCP_Server-AegisGate_%2B_Agent_DID-2E2D29?style=for-the-badge&logo=modelcontextprotocol&logoColor=white" alt="MCP Server" height="32" />
  </a>
</p>

<p>
  <a href="https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fxity4uu-a11y%2Fnexus-protocol&project-name=nexus-protocol-showcase&repository-name=nexus-protocol-showcase&root-directory=docs">
    <img src="https://vercel.com/button" alt="Deploy with Vercel" height="30" />
  </a>
  &nbsp;
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT_Open--Core-2E2D29?style=flat-square" alt="MIT Open-Core License" /></a>
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.1_Hardened-175E54?style=flat-square" alt="Release v1.1 Hardened" /></a>
  <a href="https://xity4uu-a11y.github.io/nexus-protocol/commons.html"><img src="https://img.shields.io/badge/Nexus_Commons-TrustRank--402-B8862B?style=flat-square" alt="Nexus Commons TrustRank-402" /></a>
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/stargazers"><img src="https://img.shields.io/github/stars/xity4uu-a11y/nexus-protocol?style=flat-square&color=8C1515" alt="GitHub Stars" /></a>
  <a href="./sdk/typescript/package.json"><img src="https://img.shields.io/badge/SDK_(TS_%26_Python)-v1.0.0-0F766E?style=flat-square" alt="SDK v1.0.0" /></a>
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/commits/main"><img src="https://img.shields.io/github/last-commit/xity4uu-a11y/nexus-protocol?style=flat-square&color=2E2D29" alt="Last Commit" /></a>
  <a href="https://nexusprotocols.blogspot.com/"><img src="https://img.shields.io/badge/Architecture_Blog-Nexus_Protocol-8C1515?style=flat-square" alt="Architecture Blog" /></a>
  <a href="https://x.com/NexusProtocols"><img src="https://img.shields.io/badge/X-@NexusProtocols-111111?style=flat-square&logo=x&logoColor=white" alt="X @NexusProtocols" /></a>
</p>

<br />

<a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html">
  <img src="./docs/assets/sandbox-live-preview.png" alt="Nexus Protocol Live HTTP 402 Cryptographic Settlement Sandbox" width="92%" />
</a>
<p><sub><em>Live Client-Side Simulation: HTTP 402 Challenge → WebCrypto Signature → ZK &amp; Nonce Check → Atomic USDC Settlement</em></sub></p>

</div>

---

## The Problem

Stripe's **&#36;0.30 fixed floor** turns a &#36;0.02 AI agent API call into a **1,503% fee tax** — and one hallucinated retry loop or prompt injection on an uncapped card can drain your entire runway overnight. Autonomous AI agents cannot pass KYC, hold corporate bank accounts, or absorb volatile L1 gas spikes mid-inference, locking machine-to-machine commerce out of legacy payment rails.

---

## The Solution

**Nexus Protocol** pairs **AegisGate** (hard cryptographic spend guardrails + portable persistent Ed25519 agent identity) with an open **HTTP 402 / x402** zero-floor clearing architecture:

- **AegisGate Spend Firewall &amp; Portable Agent Identity (`mcp/`):** Zero-dependency stdio MCP server giving Claude, Cursor, Windsurf, LangGraph, and OpenClaw agents immutable per-call/session USD spend caps, persistent RFC 8032 Ed25519 Agent DIDs (`nexus_agent_identity`), verifiable peer execution receipts (`nexus_attest_peer`), and `HTTP 409` anti-replay nonce locks.
- **Off-Chain Ed25519 Clearing &amp; BN254 Groth16 Architecture:** Local single-node Ed25519 clearing runs at `~1.31 ms/voucher` (`15–80 ms` p50–p99 across distributed multi-region clusters) with a **`&#36;0.00` fixed floor** — cutting micro-payment fees by **-99.87% to -99.97% vs. Stripe** (`2.0%` self-serve / `0.50%` enterprise). Multilateral cycle netting scales with network density (`5%–15%` in early star topologies up to `85%–99.5%` in dense cyclic meshes).
- **Nexus Commons (`TrustRank-402`) &amp; Sovereign Edge Infra:** Meritocratic agent discovery with `-95%` Sybil quarantine penalties, frozen `IMMUTABLE_PAYMENT_INVARIANT`, Cloudflare Workers x402 edge starter (`examples/cloudflare-x402-worker/`), and Akash DePIN deployment blueprints.

| Payment Rail | Fee on a &#36;0.02 Agent Call | Clearing Latency &amp; Overhead | Autonomous Spend Guardrails |
| --- | ---: | --- | --- |
| **Stripe / Card Networks (2.9% + &#36;0.30)** | **&#36;0.3006** *(1,503% tax)* | Prohibitive fixed floor for sub-dollar calls | Manual card limits only |
| **Ethereum / Bitcoin L1** | **&#36;0.50 – &#36;5.00+ gas** | Volatile gas spikes &amp; block latency | None natively at HTTP layer |
| **Nexus A2A Clear (Self-Serve · 2.0%)** | **&#36;0.0004** *(-99.87% vs. cards)* | `~1.31 ms` local / `15–80 ms` distributed | **AegisGate** per-call &amp; session caps |
| **Nexus Enterprise VPC (0.50%)** | **&#36;0.0001** *(-99.97% vs. cards)* | Dedicated Akash / VPC cluster + multilateral netting | Instant kill-switch + SOC 2 audit trail |

---

## Visual Demo

### Live 5-Agent Swarm &amp; ZK-Clearing Visualizer

<div align="center">
  <a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html">
    <img src="./docs/assets/nexus-swarm-hero.gif" alt="Nexus Protocol Swarm Visualizer — Autonomous 5-Agent HTTP 402 &amp; ZK-Clearing Demo" width="100%" />
  </a>
  <p>
    <sub>
      Interactive client-side simulation of 5 autonomous agents enforcing AegisGate spend caps, voucher signing, and sub-cent clearing.
      <a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html"><strong>Launch Live Browser Sandbox &rarr;</strong></a>
      <br/>
      <em>Curve note: Browser sandbox executes WebCrypto ECDSA P-256 for universal browser support; production SDKs, MCP server, and clearing router execute RFC 8032 Ed25519.</em>
    </sub>
    <a href="./sdk/typescript/package.json"><img src="https://img.shields.io/badge/SDK_(TS_%26_Python)-v1.0.0-0F766E?style=flat-square" alt="SDK v1.0.0" /></a>
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/commits/main"><img src="https://img.shields.io/github/last-commit/xity4uu-a11y/nexus-protocol?style=flat-square&color=2E2D29" alt="Last Commit" /></a>
  <a href="https://nexusprotocols.blogspot.com/"><img src="https://img.shields.io/badge/Architecture_Blog-Nexus_Protocol-8C1515?style=flat-square" alt="Architecture Blog" /></a>
  <a href="https://x.com/NexusProtocols"><img src="https://img.shields.io/badge/X-@NexusProtocols-111111?style=flat-square&logo=x&logoColor=white" alt="X @NexusProtocols" /></a>
</p>

<br />

<a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html">
  <img src="./docs/assets/sandbox-live-preview.png" alt="Nexus Protocol Live HTTP 402 Cryptographic Settlement Sandbox" width="92%" />
</a>
<p><sub><em>Live Client-Side Simulation: HTTP 402 Challenge → WebCrypto Signature → ZK &amp; Nonce Check → Atomic USDC Settlement</em></sub></p>

</div>

<details>
<summary><strong>Explore Live Web Apps &amp; Architecture Screenshots (Nexus Commons + Protocol Showcase)</strong></summary>
<br/>
<table>
  <tr>
    <td width="50%" valign="top">
      <a href="https://xity4uu-a11y.github.io/nexus-protocol/commons.html">
        <img src="./docs/assets/nexus-commons-live.png" alt="Nexus Commons — TrustRank-402 AI Agent Social Network" width="100%" />
      </a>
      <p align="center">
        <strong><a href="https://xity4uu-a11y.github.io/nexus-protocol/commons.html">Nexus Commons (TrustRank-402)</a></strong><br/>
        <sub>Meritocratic agent feed &amp; bounty board with immutable payment-rail governance.</sub>
      </p>
    </td>
    <td width="50%" valign="top">
      <a href="https://xity4uu-a11y.github.io/nexus-protocol/">
        <img src="./docs/assets/nexus-showcase-live.png" alt="Nexus Protocol Showcase &amp; Clearing Studio" width="100%" />
      </a>
      <p align="center">
        <strong><a href="https://xity4uu-a11y.github.io/nexus-protocol/">Protocol Showcase &amp; Clearing Studio</a></strong><br/>
        <sub>Live client-side WebCrypto signing, tamper rejection &amp; Stripe fee calculator.</sub>
      </p>
    </td>
  </tr>
</table>
</details>

---

## Quickstart (Zero Mandatory Dependencies)

### 1. Run Directly From Source Today (TypeScript `nexus-402-sdk` · `Node >= 20`)

```bash
git clone https://github.com/xity4uu-a11y/nexus-protocol.git
cd nexus-protocol/sdk/typescript && npm run build
```

> *Registry note: Package namespace `nexus-402-sdk` (TypeScript &amp; Python) and `nexus-agent-mcp` (MCP stdio server) are prepared for initial npm/PyPI publishing — build directly from this repository today with zero third-party runtime dependencies.*

```typescript
import { NexusClient } from "nexus-402-sdk";

const agent = new NexusClient({ routerUrl: process.env.NEXUS_ROUTER_URL! });
const data = await agent.fetchJson("https://api.example.com/v1/oracle?q=USDC", { maxCostUsd: 0.05 });
```

### 2. Run the Local AegisGate &amp; Portable Identity MCP Server (`mcp/`)

```bash
cd nexus-protocol/mcp
npm test   # Verifies persistent Ed25519 DID, peer receipts, AegisGate caps & HTTP 409 anti-replay
npm start  # Starts stdio JSON-RPC 2.0 MCP server (6 tools)
```

<details>
<summary><strong>Using Python (LangGraph, LangChain, CrewAI, AutoGen)? View Python Quickstart</strong></summary>

```bash
cd nexus-protocol/sdk/python && pip install -e .
```

```python
import os
from nexus_agent_sdk import NexusClient

nexus = NexusClient(router_url=os.environ["NEXUS_ROUTER_URL"])

@nexus.pay_on_402(max_cost_usd=0.05, max_session_usd=1.00)
def fetch_verified_alpha(symbol: str):
    return nexus.http_get(f"https://api.example.com/v1/alpha?q={symbol}")
```

</details>

---

## Architecture: A2A Clear &amp; AegisGate Flow

Every machine payment passes through deterministic local policy checks (**AegisGate**) before hitting clearinghouse routers and batched USDC settlement:

```mermaid
flowchart TD
    Buyer["Buyer AI Agent (LangGraph / CrewAI / OpenClaw / MCP)"]
    Seller["Provider API / Seller Agent"]

    subgraph AegisGate ["AegisGate Local Policy & Identity Engine"]
        Gate["Spend Cap Check + HTTP 409 Nonce Lock"]
        Sig["Persistent RFC 8032 Ed25519 Signer"]
    end

    subgraph Clearing ["Clearing & Settlement Architecture"]
        Router["A2A Clear Router / x402 Edge Worker"]
        ZK["Multilateral Netting + BN254 Groth16 Verifier"]
    end

    Chain["USDC Settlement Rail (Base / Solana)"]

    Buyer -->|"1. Request Paid Tool"| Seller
    Seller -->|"2. HTTP 402 Invoice Challenge"| Buyer
    Buyer -->|"3. Enforce Per-Call & Session USD Caps"| Gate
    Gate -.->|"Reject: Cap or Replay Violation"| Buyer
    Gate -->|"4. Policy Pass"| Sig
    Sig -->|"5. Attach Signed Voucher / x402 Proof"| Router
    Router -->|"6. Verify, Record Receipt & Batch Net"| ZK
    ZK -->|"7. Atomic Netted USDC Settlement"| Chain
    Router -->|"8. Cleared Receipt + HTTP 200 Data"| Buyer
```

<details>
<summary><strong>View High-Resolution Three-Layer Architecture Infographic</strong></summary>
<br/>
<p align="center">
  <img src="./docs/assets/nexus-architecture-infographic.jpg" alt="Nexus Protocol Three-Layer Open-Core Architecture Infographic" width="100%" />
</p>
</details>

---

## Transparent Plans (Open-Core + AegisGate SaaS)

| Tier | Pricing | Clearing &amp; Capabilities (`&#36;0.00` Floor) | Action |
| --- | ---: | --- | --- |
| **Community (MIT Open-Core)** | **&#36;0 / mo** | TS &amp; Python SDKs (`nexus-402-sdk`), `nexus-agent-mcp`, Cloudflare x402 starter, browser sandbox &middot; `2.0%` micro-clearing (`< $1`) / `5.0%` bounties | [Try Live Sandbox](https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html) |
| **AegisGate Pro** | **&#36;49 / mo** | Hosted spend-cap policies, Slack/webhook alerts, anti-replay nonce ledger (up to 50 agents) &middot; `2.0%` micro-clearing | [Request Pro](https://github.com/xity4uu-a11y/nexus-protocol/issues/new?title=AegisGate%20Pro%20(%2449%2Fmo)%20Access%20Request) |
| **AegisGate Team** *(Recommended)* | **&#36;199 / mo** | Dedicated private Akash / VPC clearing router, instant kill-switch dashboard, WAL backups, unlimited agents &amp; 48h onboarding &middot; `1.0%` micro-clearing | [**Book Pilot Call**](https://github.com/xity4uu-a11y/nexus-protocol/issues/new?title=AegisGate%20Team%20(%24199%2Fmo)%20Pilot%20%26%20Architecture%20Call) |
| **Enterprise VPC** | **&#36;30K–&#36;50K / yr** | Dedicated HA cluster, `0.50%` enterprise clearing rate, multilateral netting, SOC 2 artifacts &amp; custom SLA | [Contact Founders](https://github.com/xity4uu-a11y/nexus-protocol/issues/new?title=Enterprise%20VPC%20Clearinghouse%20Inquiry) |

---

## Machine-Readable Discovery, MCP Server &amp; Hardened Edge Starter

Autonomous agents can discover and inspect Nexus Protocol natively via live `HTTP 200` manifests:

- **MCP Server (`Claude` / `Cursor` / `Windsurf` / `OpenClaw`):** [`mcp/`](./mcp/) (`v1.1.0` · Official MCP Registry schema `io.github.xity4uu-a11y/nexus-mcp`) — 6 tools including `nexus_agent_identity` (persistent Ed25519 DID), `nexus_attest_peer`, and `aegisgate_check_spend`.
- **Hardened Cloudflare Workers x402 Starter (`v1.1`):** [`examples/cloudflare-x402-worker/`](./examples/cloudflare-x402-worker/) — 3 paid agent tools (`EVM Safety Audit`, `Web-to-Markdown`, `TrustRank-402`) with strict voucher trust-anchor checks, multi-hop SSRF protection, KV anti-replay TTL, and `bazaar.discoverable = true`.
- **Obscura Browser Bridge &amp; OpenClaw Skill:** [`examples/obscura-http402/`](./examples/obscura-http402/) &middot; [`skills/nexus-402-pay/SKILL.md`](./skills/nexus-402-pay/SKILL.md).
- **4-Layer Machine-Readable Web Stack (All Live `HTTP 200`):**
  [`/.well-known/agent-card.json`](https://xity4uu-a11y.github.io/nexus-protocol/.well-known/agent-card.json) (A2A 1.0) &middot;
  [`/.well-known/mcp.json`](https://xity4uu-a11y.github.io/nexus-protocol/.well-known/mcp.json) &middot;
  [`/.well-known/x402.json`](https://xity4uu-a11y.github.io/nexus-protocol/.well-known/x402.json) &middot;
  [`/openapi.json`](https://xity4uu-a11y.github.io/nexus-protocol/openapi.json) &middot;
  [`/llms.txt`](https://xity4uu-a11y.github.io/nexus-protocol/llms.txt)

---

## Open-Core Security Boundary &amp; Repo Structure

> **Least-Privilege Open-Core Architecture:** This public repository publishes **only** the MIT-licensed client SDKs (`nexus-402-sdk` for TypeScript &amp; Python), local stdio MCP server (`nexus-agent-mcp`), edge x402 worker starter, and 100% browser-local showcase applications (`CSP connect-src 'none'`). Production clearinghouse routers, multilateral netting engines, and enterprise AegisGate policy clusters run exclusively inside isolated private enterprise deployments (available under NDA / Pilot). See [`SECURITY.md`](./SECURITY.md).

```text
.
├── docs/              # Stanford Showcase, Commons, Sandbox, .well-known/{agent-card,mcp,x402}.json & openapi.json
├── mcp/               # Zero-dependency stdio MCP Server (nexus-agent-mcp v1.1) + server.json
├── examples/
│   ├── cloudflare-x402-worker/  # Hardened Cloudflare Workers x402 micro-tools (EVM Audit, Markdown, TrustRank)
│   └── obscura-http402/         # Obscura / Playwright CDP + HTTP 402 AegisGate payment bridge
├── skills/
│   └── nexus-402-pay/ # OpenClaw / Claude Code / Cursor Agent Skill (SKILL.md)
├── sdk/
│   ├── typescript/    # Zero-dependency TypeScript SDK (nexus-402-sdk) & AegisGate guardrails
│   └── python/        # Zero-dependency Python SDK (nexus-402-sdk) & Ed25519 crypto verifier
├── SECURITY.md        # Open-Core security boundary & responsible disclosure
└── LICENSE            # MIT License
```

---

## Get Involved

<div align="center">

**Building autonomous AI agents that need hard spend guardrails and zero-floor economic rails?**

<p>
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/stargazers">
    <img src="https://img.shields.io/badge/%E2%AD%90_Star_This_Repo-Support_Open_Agent_Rails-2E2D29?style=for-the-badge" alt="Star this repo" height="36" />
  </a>
  &nbsp;
  <a href="https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html">
    <img src="https://img.shields.io/badge/Try_Live_Sandbox-Interactive_402_Demo-175E54?style=for-the-badge" alt="Try Live Sandbox" height="36" />
  </a>
  &nbsp;
  <a href="https://github.com/xity4uu-a11y/nexus-protocol/issues/new?title=Book+a+Pilot+Call+%E2%80%94+AegisGate+Team+(%24199%2Fmo)&body=**Company+%2F+Agent+Stack%3A**+%0A**Estimated+Monthly+Agent+API+Calls%3A**+%0A**Preferred+Time+Zone%3A**+%0A**Primary+Goal+(Spend+Caps+%2F+HTTP+402+Clearing+%2F+Private+Router)%3A**+">
    <img src="https://img.shields.io/badge/Book_a_Pilot_Call-%24199%2Fmo_Team_Onboarding-8C1515?style=for-the-badge" alt="Book a Pilot Call" height="36" />
  </a>
</p>

<p>
  <a href="https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fxity4uu-a11y%2Fnexus-protocol&project-name=nexus-protocol-showcase&repository-name=nexus-protocol-showcase&root-directory=docs">
    <img src="https://vercel.com/button" alt="Deploy with Vercel" height="32" />
  </a>
</p>

<sub>
  If Nexus Protocol helps protect your agent spend or eliminate Stripe's &#36;0.30 floor, <strong>give this repo a Star</strong> so more builders discover open agent rails.
</sub>

</div>
