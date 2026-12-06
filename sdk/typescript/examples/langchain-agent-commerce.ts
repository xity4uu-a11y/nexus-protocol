/**
 * TypeScript Working Example: Seller AI Agent API gated by Nexus HTTP 402 +
 * Buyer LangChain-style Tool Agent paying automatically with `nexus.payOn402({ maxCostUsd: 0.05 })`.
 *
 * Run against a local nexus-router (:3200):
 *   npx tsx examples/langchain-agent-commerce.ts
 */
import http from "node:http";
import { NexusClient } from "../src/index.js";

async function main() {
  const routerUrl = process.env.NEXUS_ROUTER_URL ?? "https://router.example.com";

  // 1. SELLER AGENT: Monetizes proprietary real-time DeFi alpha at $0.02 USDC per call
  const seller = new NexusClient({ routerUrl });
  const requirePayment = seller.gate402({
    priceUsd: 0.02,
    resource: "/api/alpha/defi-yield",
    memo: "Verified DeFi Yield Oracle Snapshot",
  });

  const sellerServer = http.createServer(async (req, res) => {
    const decision = await requirePayment(req.headers);
    if (!decision.allowed) {
      res.writeHead(decision.status, { "Content-Type": "application/json", ...decision.headers });
      res.end(JSON.stringify(decision.body));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        sourceAgent: seller.identity.did,
        paidVoucherId: decision.receipt.voucherId,
        data: { protocol: "Aave v3 (Base)", usdcSupplyApyPct: 6.42, tvlUsd: 412_500_000 },
      })
    );
  });

  await new Promise<void>((r) => sellerServer.listen(0, "127.0.0.1", r));
  const port = (sellerServer.address() as { port: number }).port;
  const endpoint = `http://127.0.0.1:${port}/api/alpha/defi-yield`;

  // 2. BUYER AGENT (3-Line Integration): Auto-negotiates HTTP 402 up to $0.05 USDC
  const buyer = new NexusClient({ routerUrl });
  const buyAlphaTool = buyer.payOn402(
    async (url: string, paymentHeaders: Record<string, string>) => fetch(url, { headers: paymentHeaders }),
    {
      maxCostUsd: 0.05,
      onPayment: (ev) => {
        console.log(
          `[Buyer Agent] Paid $${ev.amountUsd.toFixed(4)} USDC (saved $${ev.stripeFeeSavedUsd.toFixed(4)} vs Stripe) · Invoice ${ev.invoiceId}`
        );
      },
    }
  );

  const response = await buyAlphaTool(endpoint);
  const payload = await response.json();
  console.log("[Buyer Agent] Purchased Verified Data:", JSON.stringify(payload, null, 2));
  console.log("[Buyer Agent] Session Spend Summary:", buyer.spendStats);

  sellerServer.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
