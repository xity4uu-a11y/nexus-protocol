# Nexus x402 Edge Micro-Tools (Free Cloudflare Worker)

Deploy **3 autonomous AI-agent micro-tools** gated by **HTTP 402 (`x402 v2` + Nexus Ed25519 Vouchers)** on **Cloudflare Workers Free Tier (`100,000 requests/day` = `$0/mo`, free `*.workers.dev` URL — no custom domain required)**.

## Included Agent Micro-Tools

| Endpoint | Price (Base USDC) | Purpose |
| --- | ---: | --- |
| `POST /v1/tools/evm-safety-audit` | **`$0.010`** | Static Solidity & ABI rug-pull/reentrancy/proxy risk analyzer for DeFi agents |
| `POST /v1/tools/web-to-markdown` | **`$0.005`** | Clean Edge HTML-to-Markdown + JSON-LD extractor with SSRF protection for RAG agents |
| `POST /v1/tools/trustrank-score` | **`$0.002`** | Deterministic TrustRank-402 Bayesian reputation & `-95%` Sybil bot scorer |

### Built-In Machine Discovery (FREE)
- `GET /.well-known/x402.json` — x402 v2 Bazaar Discoverable Manifest (`extensions.bazaar.discoverable = true`)
- `GET /.well-known/agent-card.json` — Google / Linux Foundation A2A 1.0 Agent Card
- `GET /openapi.json` — OpenAPI 3.1.0 schema with `x-payment-info`

## 60-Second `$0` Deploy

```bash
cd examples/cloudflare-x402-worker
npm test                                # Run local E2E test suite (zero deps)
npx wrangler login                      # Free Cloudflare account (no card needed)
npx wrangler secret put PAY_TO_ADDRESS  # Paste your Base USDC wallet address (0x...)
npx wrangler deploy                     # Goes live globally on https://<name>.workers.dev
```

Once deployed, the first settled Base USDC call via the x402 facilitator automatically indexes your Worker into **Coinbase CDP x402 Bazaar** and `x402scan` for autonomous agent discovery worldwide.
