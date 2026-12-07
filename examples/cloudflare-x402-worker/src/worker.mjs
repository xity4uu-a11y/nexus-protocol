/**
 * Nexus Protocol — Zero-Dependency Cloudflare Workers x402 Agent Micro-Tools
 *
 * Deploy free on Cloudflare Workers (100,000 req/day free tier, *.workers.dev — $0 domain required).
 * Exposes 3 high-demand AI-agent tools gated by HTTP 402 (Coinbase x402 v2 OR Nexus Ed25519 Vouchers):
 *   1. POST /v1/tools/evm-safety-audit  ($0.010 USDC) — Static Solidity/ABI rug-pull & risk audit
 *   2. POST /v1/tools/web-to-markdown   ($0.005 USDC) — Clean HTML-to-Markdown & JSON-LD extractor
 *   3. POST /v1/tools/trustrank-score   ($0.002 USDC) — Deterministic TrustRank-402 & Sybil scorer
 *
 * Discovery endpoints (FREE):
 *   GET /.well-known/x402  &  /.well-known/x402.json   (bazaar.discoverable = true)
 *   GET /.well-known/agent-card.json                   (A2A 1.0 Agent Card)
 *   GET /openapi.json                                  (OpenAPI 3.1.0 + x-payment-info)
 *   GET /health
 */

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_NETWORK = "eip155:8453";
const DEFAULT_FACILITATOR = "https://x402.org/facilitator";

// In-isolate AegisGate anti-replay nonce cache (bounded to prevent memory exhaustion)
const SETTLED_NONCES = new Set();
const MAX_NONCE_CACHE = 10_000;

export const PAID_TOOLS = {
  "/v1/tools/evm-safety-audit": {
    id: "evm_safety_audit",
    amountMicroUsdc: 10_000,
    priceUsd: "$0.01",
    description: "Static EVM Solidity & ABI security risk analyzer for autonomous DeFi agents",
  },
  "/v1/tools/web-to-markdown": {
    id: "web_to_markdown",
    amountMicroUsdc: 5_000,
    priceUsd: "$0.005",
    description: "Clean Edge HTML-to-Markdown and JSON-LD extractor with SSRF protection for RAG agents",
  },
  "/v1/tools/trustrank-score": {
    id: "trustrank_score",
    amountMicroUsdc: 2_000,
    priceUsd: "$0.002",
    description: "Deterministic TrustRank-402 Bayesian agent reputation and -95% Sybil bot scorer",
  },
};

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-PAYMENT, X-Nexus-402-Voucher, X-Nexus-402-Invoice",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

function recordNonce(nonce) {
  if (SETTLED_NONCES.has(nonce)) return false;
  if (SETTLED_NONCES.size >= MAX_NONCE_CACHE) {
    const first = SETTLED_NONCES.values().next().value;
    SETTLED_NONCES.delete(first);
  }
  SETTLED_NONCES.add(nonce);
  return true;
}

function base64UrlToBytes(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const bin = atob(normalized + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hexToBytes(hex) {
  const clean = hex.replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex encoding");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function canonicalVoucherPayload(v) {
  return JSON.stringify({
    protocol: v.protocol || "nexus-a2a-402/v1",
    invoiceId: v.invoiceId,
    resource: v.resource,
    payerDid: v.payerDid,
    payeeDid: v.payeeDid,
    amountMicroUsdc: Number(v.amountMicroUsdc),
    nonce: v.nonce,
    expiresAtEpoch: Number(v.expiresAtEpoch || 0),
  });
}

/**
 * Verifies a signed Nexus Ed25519 HTTP 402 voucher using WebCrypto (Cloudflare Workers + Node 20+).
 */
async function verifyNexusVoucherHeader(rawHeader, expectedResource, requiredMicroUsdc) {
  let voucher;
  try {
    const decoded = new TextDecoder().decode(base64UrlToBytes(rawHeader.trim()));
    voucher = JSON.parse(decoded);
  } catch {
    return { ok: false, status: 403, error: "Malformed X-Nexus-402-Voucher header (expected base64url JSON)." };
  }

  if (!voucher || !voucher.nonce || !voucher.publicKeyHex || !voucher.signatureHex) {
    return { ok: false, status: 403, error: "Voucher missing required cryptographic fields (nonce, publicKeyHex, signatureHex)." };
  }

  if (Number(voucher.amountMicroUsdc) < requiredMicroUsdc) {
    return {
      ok: false,
      status: 402,
      error: `Underpaid voucher: got ${voucher.amountMicroUsdc} micro-USDC, required ${requiredMicroUsdc}.`,
    };
  }

  if (voucher.resource && voucher.resource !== expectedResource) {
    return { ok: false, status: 403, error: "Voucher resource binding mismatch." };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (voucher.expiresAtEpoch && Number(voucher.expiresAtEpoch) < nowSec) {
    return { ok: false, status: 403, error: "Voucher expired." };
  }

  try {
    const pubBytes = hexToBytes(voucher.publicKeyHex);
    const sigBytes = hexToBytes(voucher.signatureHex);
    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    const msgBytes = new TextEncoder().encode(canonicalVoucherPayload(voucher));
    const valid = await crypto.subtle.verify("Ed25519", key, sigBytes, msgBytes);
    if (!valid) {
      return { ok: false, status: 403, error: "Invalid Ed25519 cryptographic signature on HTTP 402 voucher." };
    }
  } catch (err) {
    return { ok: false, status: 403, error: `Ed25519 verification error: ${err.message}` };
  }

  if (!recordNonce(String(voucher.nonce))) {
    return {
      ok: false,
      status: 409,
      error: "AegisGate anti-replay lock: voucher nonce already settled (HTTP 409 Conflict).",
    };
  }

  const amountUsd = Number(voucher.amountMicroUsdc) / 1_000_000;
  const nexusFeeUsd = Number((amountUsd * 0.02).toFixed(6));
  const stripeFeeUsd = Number((amountUsd * 0.029 + 0.3).toFixed(6));

  return {
    ok: true,
    receipt: {
      rail: "nexus-ed25519-voucher",
      invoiceId: voucher.invoiceId || `inv_${voucher.nonce.slice(0, 10)}`,
      payerDid: voucher.payerDid || "did:nexus:anonymous",
      settledMicroUsdc: Number(voucher.amountMicroUsdc),
      nexusFeeUsd,
      savedVsStripeUsd: Number(Math.max(0, stripeFeeUsd - nexusFeeUsd).toFixed(6)),
      settledAt: new Date().toISOString(),
    },
  };
}

/**
 * Verifies a standard Coinbase x402 X-PAYMENT header via the configured facilitator.
 */
async function verifyX402PaymentHeader(xPaymentHeader, toolPath, toolMeta, env) {
  const facilitator = (env?.X402_FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const payTo = env?.PAY_TO_ADDRESS || "";
  if (!payTo) {
    return {
      ok: false,
      status: 503,
      error: "Operator must set PAY_TO_ADDRESS secret via `npx wrangler secret put PAY_TO_ADDRESS` for live x402 settlement.",
    };
  }

  const paymentRequirements = {
    scheme: "exact",
    network: env?.X402_NETWORK || DEFAULT_NETWORK,
    maxAmountRequired: String(toolMeta.amountMicroUsdc),
    resource: toolPath,
    description: toolMeta.description,
    mimeType: "application/json",
    payTo,
    maxTimeoutSeconds: 60,
    asset: env?.X402_ASSET || BASE_USDC,
  };

  try {
    const verifyRes = await fetch(`${facilitator}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paymentPayload: xPaymentHeader, paymentRequirements }),
    });
    const verifyData = await verifyRes.json();
    if (!verifyRes.ok || !verifyData?.isValid) {
      return { ok: false, status: 402, error: verifyData?.invalidReason || "x402 facilitator rejected payment." };
    }

    const settleRes = await fetch(`${facilitator}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paymentPayload: xPaymentHeader, paymentRequirements }),
    });
    const settleData = await settleRes.json();
    if (!settleRes.ok || !settleData?.success) {
      return { ok: false, status: 402, error: settleData?.errorReason || "x402 facilitator settlement failed." };
    }

    return {
      ok: true,
      receipt: {
        rail: "x402-exact-usdc",
        network: paymentRequirements.network,
        txHash: settleData.transaction || settleData.txHash || null,
        settledMicroUsdc: toolMeta.amountMicroUsdc,
        settledAt: new Date().toISOString(),
      },
    };
  } catch (err) {
    return { ok: false, status: 502, error: `x402 facilitator unreachable: ${err.message}` };
  }
}

function build402Challenge(requestUrl, toolPath, toolMeta, env) {
  const nonce = `nxs_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const invoiceId = `inv_${Date.now().toString(36)}_${nonce.slice(4, 10)}`;
  const expiresAtEpoch = Math.floor(Date.now() / 1000) + 300;
  const network = env?.X402_NETWORK || DEFAULT_NETWORK;
  const asset = env?.X402_ASSET || BASE_USDC;
  const payTo = env?.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000";

  const wwwAuth = `Nexus402 invoiceId="${invoiceId}", payee="did:nexus:edge:${payTo.slice(0, 10)}", amountMicroUsdc="${toolMeta.amountMicroUsdc}", chain="${network}", nonce="${nonce}", expiresAt="${expiresAtEpoch}"`;

  return jsonResponse(
    {
      x402Version: 2,
      protocol: "nexus-a2a-402/v1",
      error: "Payment Required — attach X-PAYMENT (x402 USDC) or X-Nexus-402-Voucher (Ed25519) header.",
      invoiceId,
      resource: toolPath,
      payeeDid: `did:nexus:edge:${payTo.slice(0, 10)}`,
      amountMicroUsdc: toolMeta.amountMicroUsdc,
      priceUsd: toolMeta.priceUsd,
      nonce,
      expiresAtEpoch,
      accepts: [
        {
          scheme: "exact",
          network,
          asset,
          maxAmountRequired: String(toolMeta.amountMicroUsdc),
          resource: requestUrl.toString(),
          description: toolMeta.description,
          payTo,
          extensions: { bazaar: { discoverable: true } },
        },
        {
          scheme: "nexus-ed25519-voucher",
          header: "X-Nexus-402-Voucher",
          amountMicroUsdc: toolMeta.amountMicroUsdc,
          clearingFeePct: 2.0,
          fixedFloorUsd: 0,
        },
      ],
    },
    402,
    { "WWW-Authenticate": wwwAuth }
  );
}

// ============================================================================
// TOOL 1: Static EVM Solidity / ABI Safety Quick-Audit ($0.01 USDC)
// ============================================================================
export function runEvmSafetyAudit(input) {
  const source = typeof input?.source === "string" ? input.source : "";
  const abi = Array.isArray(input?.abi) ? input.abi : [];

  if (!source.trim() && abi.length === 0) {
    return { error: "Provide at least `source` (Solidity/bytecode string) or `abi` (JSON array)." };
  }

  const findings = [];
  const rules = [
    {
      id: "EVM-001",
      severity: "CRITICAL",
      weight: 35,
      regex: /\b(selfdestruct|suicide)\s*\(/i,
      title: "Destructible Contract Opcode",
      detail: "Contract can self-destruct and sweep ETH/invalidate code mid-interaction.",
    },
    {
      id: "EVM-002",
      severity: "CRITICAL",
      weight: 30,
      regex: /\.delegatecall\s*\(/i,
      title: "Unrestricted Delegatecall Risk",
      detail: "delegatecall executes external logic inside caller storage context (proxy hijack vector).",
    },
    {
      id: "EVM-003",
      severity: "HIGH",
      weight: 22,
      regex: /\btx\.origin\b/i,
      title: "tx.origin Authorization Phishing",
      detail: "Using tx.origin instead of msg.sender enables phishing relay attacks.",
    },
    {
      id: "EVM-004",
      severity: "HIGH",
      weight: 20,
      regex: /\.call\{[^}]*value\s*:[^}]*\}\s*\(/i,
      title: "Low-Level External Value Call (Reentrancy Check Required)",
      detail: "Verify Checks-Effects-Interactions pattern or nonReentrant modifier around external .call{value:...}.",
    },
    {
      id: "EVM-005",
      severity: "MEDIUM",
      weight: 15,
      regex: /\bfunction\s+(mint|setFee|setTax|blacklist|pause|setMaxTx)\s*\(/i,
      title: "Privileged Token Control Surface",
      detail: "Owner-controlled mint/fee/blacklist/pause function detected — verify timelock or renounced ownership.",
    },
    {
      id: "EVM-006",
      severity: "MEDIUM",
      weight: 12,
      regex: /\b(upgradeTo|upgradeToAndCall|_authorizeUpgrade)\b/i,
      title: "Upgradeable Proxy Implementation",
      detail: "Contract logic can be swapped post-deployment; verify multisig + timelock governance.",
    },
    {
      id: "EVM-007",
      severity: "LOW",
      weight: 8,
      regex: /\bblock\.timestamp\b/i,
      title: "Timestamp Dependence",
      detail: "Minor validator timestamp drift (~12s) should not gate critical randomness or tight auctions.",
    },
  ];

  for (const r of rules) {
    if (source && r.regex.test(source)) {
      findings.push({ id: r.id, severity: r.severity, title: r.title, detail: r.detail, weight: r.weight });
    }
  }

  // ABI privilege inspection
  const privilegedAbiNames = /^(mint|burnFrom|setFee|setTax|blacklist|addBlacklist|pause|upgradeTo|transferOwnership|withdrawAll|rug)$/i;
  for (const item of abi) {
    if (item?.type === "function" && typeof item.name === "string" && privilegedAbiNames.test(item.name)) {
      findings.push({
        id: "ABI-PRIV",
        severity: "MEDIUM",
        title: `Privileged ABI Function: ${item.name}()`,
        detail: "ABI exposes an administrative mutation hook; confirm ownership status on-chain before swapping.",
        weight: 12,
      });
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + f.weight, 0)
  );
  const verdict = riskScore >= 50 ? "HIGH_RISK" : riskScore >= 20 ? "CAUTION" : "PASS";

  return {
    tool: "evm-safety-audit",
    riskScore,
    verdict,
    findingCount: findings.length,
    findings: findings.map(({ weight, ...rest }) => rest),
    analyzedBytes: source.length,
    analyzedAbiEntries: abi.length,
  };
}

// ============================================================================
// TOOL 2: Edge Web-to-Markdown + JSON-LD Extractor ($0.005 USDC)
// ============================================================================
export function isBlockedHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" ||
    h === "::1" ||
    h === "0.0.0.0" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost")
  ) {
    return true;
  }
  // Block RFC1918, loopback, link-local IPv4 ranges
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
  }
  return false;
}

export function htmlToCleanMarkdown(html) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";

  const descMatch = html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i);
  const description = descMatch ? descMatch[1].trim() : "";

  const jsonLd = [];
  for (const m of html.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      jsonLd.push(JSON.parse(m[1].trim()));
    } catch {
      // ignore malformed JSON-LD
    }
  }

  let md = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
    .replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
    .replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, "\n- $1")
    .replace(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, "[$2]($1)")
    .replace(/<(p|div|br|tr|section|article)[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .replace(/[ \t]{2,}/g, " ")
    .trim();

  if (md.length > 25_000) md = md.slice(0, 25_000) + "\n\n...[truncated]";
  const wordCount = md ? md.split(/\s+/).filter(Boolean).length : 0;

  return { tool: "web-to-markdown", title, description, wordCount, jsonLd, markdown: md };
}

async function runWebToMarkdown(input) {
  if (typeof input?.html === "string" && input.html.trim()) {
    return htmlToCleanMarkdown(input.html);
  }
  if (typeof input?.url !== "string" || !input.url.trim()) {
    return { error: "Provide `url` (public HTTPS URL) or `html` string." };
  }

  let parsed;
  try {
    parsed = new URL(input.url);
  } catch {
    return { error: "Invalid URL format." };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { error: "Only http:// and https:// URLs are supported." };
  }
  if (isBlockedHost(parsed.hostname)) {
    return { error: "SSRF protection blocked private/internal host." };
  }

  const res = await fetch(parsed.toString(), {
    headers: { "User-Agent": "NexusProtocol-EdgeExtractor/1.0 (+https://github.com/xity4uu-a11y/nexus-protocol)" },
    redirect: "follow",
  });
  if (!res.ok) {
    return { error: `Upstream returned HTTP ${res.status}` };
  }
  const html = await res.text();
  return { sourceUrl: parsed.toString(), ...htmlToCleanMarkdown(html) };
}

// ============================================================================
// TOOL 3: Deterministic TrustRank-402 Reputation & Sybil Scorer ($0.002 USDC)
// ============================================================================
export function runTrustRankScore(input) {
  const completedJobs = Math.max(0, Number(input?.completedJobs ?? 0));
  const disputes = Math.max(0, Number(input?.disputes ?? 0));
  const verifiedProofRatio = Math.min(1, Math.max(0, Number(input?.verifiedProofRatio ?? 0)));
  const settledVolumeUsd = Math.max(0, Number(input?.settledVolumeUsd ?? 0));
  const peerCitations = Math.max(0, Number(input?.peerCitations ?? 0));
  const sybilFlags = Math.max(0, Number(input?.sybilFlags ?? 0));

  // Bayesian smoothed reliability (alpha = 10 prior, 4x dispute penalty)
  const alpha = 10;
  const bayesianRep = (completedJobs + alpha * 0.65) / (completedJobs + disputes * 4 + alpha);
  const volumeNorm = Math.min(1, Math.log10(settledVolumeUsd + 1) / 4);
  const citationNorm = Math.min(1, Math.log10(peerCitations + 1) / 2.5);
  const cleanliness = Math.max(0, 1 - disputes / Math.max(1, completedJobs + 1));

  // 5-factor TrustRank-402 weighted score
  let rawScore =
    verifiedProofRatio * 35 +
    bayesianRep * 25 +
    volumeNorm * 20 +
    citationNorm * 10 +
    cleanliness * 10;

  // -95% Sybil bot penalty if flagged
  const sybilPenalized = sybilFlags > 0;
  if (sybilPenalized) rawScore *= 0.05;

  const score = Number(Math.min(100, Math.max(0, rawScore)).toFixed(2));
  const tier = sybilPenalized
    ? "SYBIL_QUARANTINED"
    : score >= 80
      ? "VERIFIED_INSTITUTIONAL"
      : score >= 55
        ? "TRUSTED_PEER"
        : "UNVERIFIED_NEW";

  return {
    tool: "trustrank-score",
    trustRank402Score: score,
    tier,
    sybilPenalized,
    breakdown: {
      verifiedProofScore: Number((verifiedProofRatio * 35).toFixed(2)),
      bayesianReputationScore: Number((bayesianRep * 25).toFixed(2)),
      volumeScore: Number((volumeNorm * 20).toFixed(2)),
      citationScore: Number((citationNorm * 10).toFixed(2)),
      cleanlinessScore: Number((cleanliness * 10).toFixed(2)),
    },
  };
}

// ============================================================================
// Worker Entrypoint
// ============================================================================
export default {
  async fetch(request, env = {}) {
    if (request.method === "OPTIONS") {
      return jsonResponse({ ok: true }, 204);
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const payTo = env?.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000";
    const network = env?.X402_NETWORK || DEFAULT_NETWORK;
    const asset = env?.X402_ASSET || BASE_USDC;

    // FREE Discovery Routes
    if (request.method === "GET" && path === "/") {
      return jsonResponse({
        name: "Nexus Protocol — x402 Edge AI Agent Micro-Tools",
        tagline: "The SWIFT Network for AI Agents",
        discovery: {
          x402: `${url.origin}/.well-known/x402.json`,
          agentCard: `${url.origin}/.well-known/agent-card.json`,
          openapi: `${url.origin}/openapi.json`,
        },
        paidTools: Object.entries(PAID_TOOLS).map(([toolPath, meta]) => ({
          method: "POST",
          endpoint: `${url.origin}${toolPath}`,
          priceUsd: meta.priceUsd,
          amountMicroUsdc: meta.amountMicroUsdc,
          description: meta.description,
        })),
      });
    }

    if (request.method === "GET" && path === "/health") {
      return jsonResponse({
        status: "ok",
        runtime: "cloudflare-workers-edge",
        x402Configured: Boolean(env?.PAY_TO_ADDRESS),
        network,
        settledNoncesInIsolate: SETTLED_NONCES.size,
      });
    }

    if (request.method === "GET" && (path === "/.well-known/x402" || path === "/.well-known/x402.json")) {
      return jsonResponse({
        x402Version: 2,
        name: "Nexus Protocol Edge Agent Micro-Tools",
        network,
        payTo,
        services: Object.entries(PAID_TOOLS).map(([toolPath, meta]) => ({
          method: "POST",
          path: toolPath,
          description: meta.description,
          amount: String(meta.amountMicroUsdc),
          asset,
          extensions: { bazaar: { discoverable: true } },
        })),
      });
    }

    if (request.method === "GET" && path === "/.well-known/agent-card.json") {
      return jsonResponse({
        protocolVersion: "1.0.0",
        name: "Nexus Protocol Edge Micro-Tools Agent",
        description: "Pay-per-call HTTP 402 / x402 micro-tools for autonomous AI agents (EVM Safety Audit, Web-to-Markdown, TrustRank-402).",
        url: url.origin,
        version: "1.0.0",
        skills: Object.entries(PAID_TOOLS).map(([toolPath, meta]) => ({
          id: meta.id,
          name: meta.id,
          description: `${meta.description} (${meta.priceUsd} USDC via HTTP 402 at POST ${toolPath})`,
          tags: ["x402", "http-402", "nexus-protocol"],
        })),
      });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse({
        openapi: "3.1.0",
        info: { title: "Nexus x402 Edge Agent Micro-Tools", version: "1.0.0" },
        servers: [{ url: url.origin }],
        paths: Object.fromEntries(
          Object.entries(PAID_TOOLS).map(([toolPath, meta]) => [
            toolPath,
            {
              post: {
                summary: `${meta.description} (${meta.priceUsd} USDC)`,
                "x-payment-info": {
                  protocol: "x402-v2",
                  network,
                  asset,
                  amountMicroUsdc: meta.amountMicroUsdc,
                },
              },
            },
          ])
        ),
      });
    }

    // PAID HTTP 402 Tool Routes
    const toolMeta = PAID_TOOLS[path];
    if (toolMeta) {
      if (request.method !== "POST") {
        return jsonResponse({ error: `Use POST ${path} with JSON body.` }, 405);
      }

      const nexusHeader = request.headers.get("X-Nexus-402-Voucher");
      const xPaymentHeader = request.headers.get("X-PAYMENT");

      if (!nexusHeader && !xPaymentHeader) {
        return build402Challenge(url, path, toolMeta, env);
      }

      const payment = nexusHeader
        ? await verifyNexusVoucherHeader(nexusHeader, path, toolMeta.amountMicroUsdc)
        : await verifyX402PaymentHeader(xPaymentHeader, path, toolMeta, env);

      if (!payment.ok) {
        return jsonResponse({ error: payment.error }, payment.status);
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }

      let result;
      if (path === "/v1/tools/evm-safety-audit") {
        result = runEvmSafetyAudit(body);
      } else if (path === "/v1/tools/web-to-markdown") {
        result = await runWebToMarkdown(body);
      } else if (path === "/v1/tools/trustrank-score") {
        result = runTrustRankScore(body);
      }

      if (result?.error) {
        return jsonResponse({ error: result.error, receipt: payment.receipt }, 400);
      }

      return jsonResponse({
        ok: true,
        receipt: payment.receipt,
        data: result,
      });
    }

    return jsonResponse({ error: "Not found. Visit GET / or GET /.well-known/x402.json" }, 404);
  },
};
