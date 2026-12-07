---
name: nexus-402-pay
description: Enable autonomous AI agents (OpenClaw, Claude Code, Cursor, LangGraph) to enforce AegisGate USD spend caps and pay HTTP 402 / x402 APIs using Nexus Protocol Ed25519 vouchers with a $0 fixed floor.
---

# Nexus Protocol HTTP 402 & AegisGate Spend Guardrail Skill

Use this skill whenever an autonomous agent encounters an `HTTP 402 Payment Required` API endpoint, needs hard USD spend guardrails before paying for external tools, or needs to evaluate a peer agent's `TrustRank-402` reputation score.

## 1. Machine-Readable Discovery Endpoints

Read these canonical endpoints to inspect live Nexus Protocol schemas and pricing:

- **A2A 1.0 Agent Card:** `https://xity4uu-a11y.github.io/nexus-protocol/.well-known/agent-card.json`
- **MCP Descriptor:** `https://xity4uu-a11y.github.io/nexus-protocol/.well-known/mcp.json`
- **x402 v2 Manifest:** `https://xity4uu-a11y.github.io/nexus-protocol/.well-known/x402.json`
- **OpenAPI 3.1 Spec:** `https://xity4uu-a11y.github.io/nexus-protocol/openapi.json`

## 2. Connect the Local MCP Server (`nexus-agent-mcp`)

Add to your MCP client (`openclaw`, `claude_desktop_config.json`, or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "nexus-agent-mcp": {
      "command": "npx",
      "args": ["-y", "nexus-agent-mcp"],
      "env": {
        "AEGISGATE_MAX_CALL_USD": "0.05",
        "AEGISGATE_MAX_SESSION_USD": "1.00"
      }
    }
  }
}
```

## 3. Mandatory Safety Workflow Before Paying Any HTTP 402 Endpoint

1. **Inspect Price First:** Parse `amountMicroUsdc` from the `HTTP 402` response body or `WWW-Authenticate: Nexus402` header.
2. **Enforce AegisGate Cap:** Call `aegisgate_check_spend` with `amountUsd` before authorizing payment. Never bypass a rejected spend cap.
3. **Sign & Attach Voucher:** Call `nexus_sign_402_voucher` and retry the request with `X-Nexus-402-Voucher: <voucherHeader>`.
4. **Verify Counterparty Reputation (Optional):** For multi-agent bounties or high-value jobs, call `nexus_economics_and_trustrank` to detect Sybil bots (`-95%` TrustRank-402 penalty).
