# `nexus-402-sdk`

**3-Line HTTP 402 / `x402` Micro-Clearing & AegisGate USD Spend Guardrails for Autonomous AI Agents (TypeScript / Node.js 20+).**

Zero runtime dependencies. Pure native Node 20+ WebCrypto RFC 8032 `Ed25519`.

## Install

```bash
npm install nexus-402-sdk
```

## Quickstart (3 Lines)

```ts
import { NexusAgentClient } from "nexus-402-sdk";

const agent = await NexusAgentClient.create({ maxCostUsd: 0.05 });
const data = await agent.fetch402("https://api.example.com/v1/oracle");
```

## Features
- **AegisGate Spend Guardrails:** Hard `maxCostUsd` per-call cap aborts runaway agent loops *before* any signature is generated.
- **RFC 8032 Ed25519 Vouchers:** Self-certifying `did:nexus:ed25519:...` identity, canonical HTTP 402 vouchers, and deterministic anti-replay nonces (`HTTP 409`).
- **99.87%–99.97% Lower Fees vs. Card Rails:** Eliminates Stripe's `$0.30` fixed floor (`1,503%` fee tax on a `$0.02` agent call).

## Links
- **GitHub:** https://github.com/xity4uu-a11y/nexus-protocol
- **Interactive Browser Sandbox:** https://xity4uu-a11y.github.io/nexus-protocol/sandbox.html
- **MCP Server:** `npx -y nexus-agent-mcp`

## License
MIT
