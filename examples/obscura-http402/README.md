# Obscura + Nexus Protocol HTTP 402 Bridge

> **Obscura gives your AI agent 30 MB eyes. Nexus Protocol gives it a `$0`-floor wallet & AegisGate spend guardrails.**

When an autonomous agent browsing via **Obscura** (`h4ckf0r0day/obscura`), Playwright, or Puppeteer hits a paid API or `HTTP 402 Payment Required` endpoint, `obscuraFetchWithNexus402()` automatically:

1. Parses the `HTTP 402` cryptographic invoice challenge.
2. Enforces your local **AegisGate** per-call spend cap (`maxCostUsd`, default `$0.05`) before signing anything.
3. Signs an **Ed25519** voucher (`X-Nexus-402-Voucher`) and retries the request to unlock clean, authorized JSON/Markdown data without paywall scraping arms races.

## Usage

```javascript
import { obscuraFetchWithNexus402 } from "./index.mjs";

const res = await obscuraFetchWithNexus402(
  "https://<your-worker>.workers.dev/v1/tools/web-to-markdown",
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "https://xity4uu-a11y.github.io/nexus-protocol/" }),
  },
  { maxCostUsd: 0.02 }
);

console.log(await res.json());
```
