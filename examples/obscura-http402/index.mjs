/**
 * Obscura (30 MB Rust Headless Browser) + Nexus Protocol HTTP 402 Payment Bridge
 *
 * "Obscura gives your AI agent 30 MB eyes. Nexus Protocol gives it a $0-floor wallet & AegisGate spend caps."
 *
 * Demonstrates how any CDP browser agent (Obscura, Playwright, Puppeteer) automatically pays
 * HTTP 402 endpoints under strict AegisGate budget limits instead of fighting paywalls/rate limits.
 *
 * Run locally (zero external deps, Node >= 20):
 *   NEXUS_TOOL_URL=https://<your-worker>.workers.dev/v1/tools/evm-safety-audit node index.mjs
 */

const MAX_CALL_USD = Number(process.env.AEGISGATE_MAX_CALL_USD ?? "0.05");

async function createEphemeralAgentIdentity() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const publicKeyHex = Buffer.from(rawPub).toString("hex");
  return {
    did: `did:nexus:obscura:${publicKeyHex.slice(0, 16)}`,
    publicKeyHex,
    privateKey: kp.privateKey,
  };
}

/**
 * Drop-in HTTP 402 fetch wrapper for Obscura / CDP browser agents with AegisGate spend cap.
 */
export async function obscuraFetchWithNexus402(url, init = {}, { maxCostUsd = MAX_CALL_USD } = {}) {
  const firstRes = await fetch(url, init);
  if (firstRes.status !== 402) return firstRes;

  const challenge = await firstRes.json();
  const requestedUsd = Number(challenge.amountMicroUsdc || 0) / 1_000_000;

  // AegisGate deterministic spend cap check BEFORE signing a single byte
  if (!requestedUsd || requestedUsd > maxCostUsd + 1e-12) {
    throw new Error(
      `[AegisGate BLOCKED] Endpoint asked for $${requestedUsd.toFixed(4)} USDC which exceeds maxCostUsd ($${maxCostUsd}).`
    );
  }

  const identity = await createEphemeralAgentIdentity();
  const voucher = {
    protocol: "nexus-a2a-402/v1",
    invoiceId: challenge.invoiceId,
    resource: challenge.resource || new URL(url).pathname,
    payerDid: identity.did,
    payeeDid: challenge.payeeDid,
    amountMicroUsdc: Number(challenge.amountMicroUsdc),
    nonce: challenge.nonce,
    expiresAtEpoch: Number(challenge.expiresAtEpoch || Math.floor(Date.now() / 1000) + 300),
    publicKeyHex: identity.publicKeyHex,
  };

  const payload = JSON.stringify({
    protocol: voucher.protocol,
    invoiceId: voucher.invoiceId,
    resource: voucher.resource,
    payerDid: voucher.payerDid,
    payeeDid: voucher.payeeDid,
    amountMicroUsdc: voucher.amountMicroUsdc,
    nonce: voucher.nonce,
    expiresAtEpoch: voucher.expiresAtEpoch,
  });

  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", identity.privateKey, new TextEncoder().encode(payload)));
  voucher.signatureHex = Buffer.from(sig).toString("hex");

  const encodedVoucher = Buffer.from(JSON.stringify(voucher)).toString("base64url");
  const headers = new Headers(init.headers);
  headers.set("X-Nexus-402-Voucher", encodedVoucher);
  headers.set("X-Nexus-402-Invoice", voucher.invoiceId);

  return fetch(url, { ...init, headers });
}

// Self-contained dry-run verification when executed directly
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("index.mjs")) {
  const target = process.env.NEXUS_TOOL_URL;
  if (!target) {
    console.log("Obscura + Nexus HTTP 402 Bridge ready.");
    console.log("Set NEXUS_TOOL_URL=https://<your-worker>.workers.dev/v1/tools/evm-safety-audit to run live.");
  } else {
    const res = await obscuraFetchWithNexus402(
      target,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: "contract Sample { function ping() external pure returns (uint256) { return 42; } }" }),
      },
      { maxCostUsd: MAX_CALL_USD }
    );
    console.log("HTTP", res.status, await res.text());
  }
}
