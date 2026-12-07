# `nexus-agent-mcp` — AegisGate Spend Guardrails & HTTP 402 Clearing MCP Server

Zero-dependency **Model Context Protocol (MCP)** stdio server (`Node >= 20`, MIT License) that gives **Claude Code, Claude Desktop, Cursor, Windsurf, Cline, and OpenClaw** agents:

1. **`aegisgate_check_spend`** — Hard per-call and session USD spend limits (stops runaway loops & prompt-injection wallet drains).
2. **`nexus_sign_402_voucher`** — Real Ed25519 HTTP 402 payment voucher signing within AegisGate caps.
3. **`nexus_verify_402_voucher`** — Cryptographic signature, expiry & `HTTP 409` anti-replay nonce verification.
4. **`nexus_economics_and_trustrank`** — Stripe vs. Nexus micro-clearing savings + `TrustRank-402` peer reputation scorer.

## Quick Add (Claude Desktop / Cursor / Windsurf / OpenClaw)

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

## Official MCP Registry & npm Publish (`$0`, GitHub Login Only)

```bash
cd mcp
npm test                    # Run live stdio JSON-RPC E2E test
npm login && npm publish    # Free public npm package
npx mcp-publisher login github
npx mcp-publisher publish   # Registers io.github.xity4uu-a11y/nexus-mcp on registry.modelcontextprotocol.io
```
