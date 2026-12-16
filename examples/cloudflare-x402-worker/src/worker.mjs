/**
 * Nexus Protocol — Hardened Zero-Dependency Cloudflare Workers x402 Agent Micro-Tools (v1.1)
 *
 * Security-hardened following adversarial red-team audit:
 *   - Strict payment trust anchor: untrusted self-signed Ed25519 vouchers are REJECTED by default;
 *     live mode requires X-PAYMENT (x402 USDC facilitator) OR an explicitly allowlisted
 *     `env.TRUSTED_CLEARING_PUBKEYS` signer bound to this Worker's exact `payeeDid`.
 *   - Strict SSRF protection: `redirect: "manual"` with max 3 validated hops + blocks decimal/octal/hex
 *     IPs, IPv4-mapped IPv6 (`::ffff:*`), IPv6 ULA/link-local, RFC1918, loopback & DNS rebind helpers.
 *   - OOM & ReDoS bounds: 1 MB HTML cap, 200 KB Solidity cap, comment/NatSpec stripping before scan.
 *   - Cross-isolate anti-replay: supports Cloudflare KV (`env.NONCE_KV`) with automatic expiry TTL,
 *     plus TTL-pruned bounded in-isolate Map fallback; `/health` leaks zero internal cache counts.
 *   - Strict canonical voucher typing: enforces safe integers & exact protocol string (`nexus-a2a-402/v1`).
 */

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_NETWORK = "eip155:8453";
const DEFAULT_FACILITATOR = "https://x402.org/facilitator";
const PROTOCOL_ID = "nexus-a2a-402/v1";

const MAX_NONCE_CACHE = 10_000;
const MAX_HTML_BYTES = 1_048_576; // 1 MB cap (prevents 128 MB isolate OOM)
const MAX_SOURCE_BYTES = 200_000; // 200 KB cap (prevents regex CPU exhaustion)
const MAX_REQUEST_BODY_BYTES = 262_144; // 256 KB max JSON request body (HTTP 413)
const MAX_REDIRECT_HOPS = 3;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQ = 60;

// TTL-aware fallback nonce map: nonce -> expiresAtEpochSec (use env.NONCE_KV for cross-isolate global lock)
const SETTLED_NONCES = new Map();
// Per-IP sliding-window rate limiter (mitigates unpaid bot floods)
const IP_RATE_BUCKETS = new Map();

export function checkRateLimit(clientIp, maxPerMin = RATE_LIMIT_MAX_REQ, nowMs = Date.now()) {
  const key = String(clientIp || "unknown").slice(0, 64);
  if (IP_RATE_BUCKETS.size > 5_000) IP_RATE_BUCKETS.clear();
  const prev = (IP_RATE_BUCKETS.get(key) || []).filter((ts) => nowMs - ts < RATE_LIMIT_WINDOW_MS);
  if (prev.length >= maxPerMin) {
    IP_RATE_BUCKETS.set(key, prev);
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((RATE_LIMIT_WINDOW_MS - (nowMs - prev[0])) / 1000)) };
  }
  prev.push(nowMs);
  IP_RATE_BUCKETS.set(key, prev);
  return { allowed: true, remaining: maxPerMin - prev.length };
}

export const PAID_TOOLS = {
  "/v1/tools/evm-safety-audit": {
    id: "evm_safety_audit",
    amountMicroUsdc: 10_000,
    priceUsd: "$0.01",
    description: "Static EVM Solidity & ABI security risk analyzer (comment-stripped) for autonomous DeFi agents",
  },
  "/v1/tools/web-to-markdown": {
    id: "web_to_markdown",
    amountMicroUsdc: 5_000,
    priceUsd: "$0.005",
    description: "Clean Edge HTML-to-Markdown and JSON-LD extractor with multi-hop SSRF & 1 MB OOM protection",
  },
  "/v1/tools/trustrank-score": {
    id: "trustrank_score",
    amountMicroUsdc: 2_000,
    priceUsd: "$0.002",
    description: "Deterministic stateless TrustRank-402 Bayesian score calculator (unified formula with nexus-agent-mcp)",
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

function deriveWorkerPayeeDid(env) {
  const payTo = (env?.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000").toLowerCase();
  return `did:nexus:edge:${payTo.slice(0, 10)}`;
}

async function lockNonce(nonce, expiresAtEpoch, env) {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(60, Math.min(86_400, expiresAtEpoch - nowSec + 60));

  // Preferred global anti-replay across Cloudflare isolates via KV when bound
  if (env?.NONCE_KV && typeof env.NONCE_KV.get === "function") {
    const existing = await env.NONCE_KV.get(`nonce:${nonce}`);
    if (existing !== null) return false;
    await env.NONCE_KV.put(`nonce:${nonce}`, "1", { expirationTtl: ttlSec });
    return true;
  }

  // Fallback TTL-pruned in-isolate Map
  const exp = SETTLED_NONCES.get(nonce);
  if (exp !== undefined && exp >= nowSec) return false;

  if (SETTLED_NONCES.size >= MAX_NONCE_CACHE) {
    // First prune expired entries
    for (const [k, v] of SETTLED_NONCES.entries()) {
      if (v < nowSec) SETTLED_NONCES.delete(k);
    }
    // If still full, evict oldest
    if (SETTLED_NONCES.size >= MAX_NONCE_CACHE) {
      const oldest = SETTLED_NONCES.keys().next().value;
      SETTLED_NONCES.delete(oldest);
    }
  }
  SETTLED_NONCES.set(nonce, expiresAtEpoch);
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

export function canonicalVoucherPayload(v) {
  return JSON.stringify({
    protocol: v.protocol,
    invoiceId: v.invoiceId,
    resource: v.resource,
    payerDid: v.payerDid,
    payeeDid: v.payeeDid,
    amountMicroUsdc: v.amountMicroUsdc,
    nonce: v.nonce,
    expiresAtEpoch: v.expiresAtEpoch,
  });
}

function getTrustedPubkeys(env) {
  const raw = String(env?.TRUSTED_CLEARING_PUBKEYS || "").trim();
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase().replace(/^0x/, ""))
      .filter(Boolean)
  );
}

/**
 * Verifies a signed Nexus Ed25519 HTTP 402 voucher using WebCrypto (strict trust anchor + strict types).
 */
async function verifyNexusVoucherHeader(rawHeader, expectedResource, requiredMicroUsdc, env) {
  if (rawHeader.length > 8192) {
    return { ok: false, status: 403, error: "Oversized X-Nexus-402-Voucher header." };
  }

  let voucher;
  try {
    const decoded = new TextDecoder().decode(base64UrlToBytes(rawHeader.trim()));
    voucher = JSON.parse(decoded);
  } catch {
    return { ok: false, status: 403, error: "Malformed X-Nexus-402-Voucher header (expected base64url JSON)." };
  }

  // Strict schema & type validation BEFORE canonicalization (prevents coercion malleability)
  if (
    !voucher ||
    typeof voucher !== "object" ||
    voucher.protocol !== PROTOCOL_ID ||
    typeof voucher.invoiceId !== "string" ||
    typeof voucher.resource !== "string" ||
    typeof voucher.payerDid !== "string" ||
    typeof voucher.payeeDid !== "string" ||
    typeof voucher.nonce !== "string" ||
    !voucher.nonce.trim() ||
    typeof voucher.publicKeyHex !== "string" ||
    typeof voucher.signatureHex !== "string" ||
    typeof voucher.amountMicroUsdc !== "number" ||
    !Number.isSafeInteger(voucher.amountMicroUsdc) ||
    typeof voucher.expiresAtEpoch !== "number" ||
    !Number.isSafeInteger(voucher.expiresAtEpoch)
  ) {
    return {
      ok: false,
      status: 403,
      error: "Voucher failed strict schema/type validation (exact protocol, safe integer amount/expiry & strings required).",
    };
  }

  // Trust Anchor Check (eliminates self-signed free-tool bypass)
  const normalizedPub = voucher.publicKeyHex.toLowerCase().replace(/^0x/, "");
  const trustedKeys = getTrustedPubkeys(env);
  const allowEphemeralTest = env?.ALLOW_EPHEMERAL_TEST_VOUCHERS === "true";

  if (!allowEphemeralTest && !trustedKeys.has(normalizedPub)) {
    return {
      ok: false,
      status: 403,
      error:
        "Untrusted voucher signer: self-signed ephemeral Ed25519 vouchers are rejected. Pay via X-PAYMENT (x402 USDC) or sign with an allowlisted clearinghouse key.",
    };
  }

  // Strict payee binding
  const expectedPayeeDid = deriveWorkerPayeeDid(env);
  if (voucher.payeeDid.toLowerCase() !== expectedPayeeDid) {
    return { ok: false, status: 403, error: `Voucher payeeDid mismatch (expected ${expectedPayeeDid}).` };
  }

  if (voucher.amountMicroUsdc < requiredMicroUsdc) {
    return {
      ok: false,
      status: 402,
      error: `Underpaid voucher: got ${voucher.amountMicroUsdc} micro-USDC, required ${requiredMicroUsdc}.`,
    };
  }

  if (voucher.resource !== expectedResource) {
    return { ok: false, status: 403, error: "Voucher resource binding mismatch." };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (voucher.expiresAtEpoch < nowSec) {
    return { ok: false, status: 403, error: "Voucher expired." };
  }

  try {
    const pubBytes = hexToBytes(normalizedPub);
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

  const locked = await lockNonce(voucher.nonce, voucher.expiresAtEpoch, env);
  if (!locked) {
    return {
      ok: false,
      status: 409,
      error: "AegisGate anti-replay lock: voucher nonce already settled (HTTP 409 Conflict).",
    };
  }

  const amountUsd = voucher.amountMicroUsdc / 1_000_000;
  const nexusFeeUsd = Number((amountUsd * 0.02).toFixed(6));
  const stripeFeeUsd = Number((amountUsd * 0.029 + 0.3).toFixed(6));

  return {
    ok: true,
    receipt: {
      rail: "nexus-ed25519-voucher",
      invoiceId: voucher.invoiceId,
      payerDid: voucher.payerDid,
      payeeDid: voucher.payeeDid,
      settledMicroUsdc: voucher.amountMicroUsdc,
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
  const payeeDid = deriveWorkerPayeeDid(env);

  const wwwAuth = `Nexus402 invoiceId="${invoiceId}", payee="${payeeDid}", amountMicroUsdc="${toolMeta.amountMicroUsdc}", chain="${network}", nonce="${nonce}", expiresAt="${expiresAtEpoch}"`;

  return jsonResponse(
    {
      x402Version: 2,
      protocol: PROTOCOL_ID,
      error: "Payment Required — attach X-PAYMENT (x402 USDC) or allowlisted X-Nexus-402-Voucher header.",
      invoiceId,
      resource: toolPath,
      payeeDid,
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
          requiresAllowlistedClearingKey: true,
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
function stripSolidityCommentsAndStrings(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
}

export function runEvmSafetyAudit(input) {
  const rawSource = typeof input?.source === "string" ? input.source : "";
  const abi = Array.isArray(input?.abi) ? input.abi : [];

  if (!rawSource.trim() && abi.length === 0) {
    return { error: "Provide at least `source` (Solidity string) or `abi` (JSON array)." };
  }
  if (rawSource.length > MAX_SOURCE_BYTES) {
    return { error: `Source exceeds ${MAX_SOURCE_BYTES} byte edge analysis cap.` };
  }

  // Strip comments, NatSpec & string literals so docs don't trigger false positives
  const source = rawSource ? stripSolidityCommentsAndStrings(rawSource) : "";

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
      regex: /\.call\{[^}]{0,120}value\s*:[^}]{0,120}\}\s*\(/i,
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

  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
  const verdict = riskScore >= 50 ? "HIGH_RISK" : riskScore >= 20 ? "CAUTION" : "PASS";

  return {
    tool: "evm-safety-audit",
    analysisScope: "fast-edge-static-precheck",
    riskScore,
    verdict,
    findingCount: findings.length,
    findings: findings.map(({ weight, ...rest }) => rest),
    analyzedBytes: rawSource.length,
    analyzedAbiEntries: abi.length,
  };
}

// ============================================================================
// TOOL 2: Edge Web-to-Markdown + JSON-LD Extractor ($0.005 USDC)
// ============================================================================
function isPrivateIpv4Octets(a, b) {
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  return false;
}

export function isBlockedHost(hostname) {
  const h = String(hostname || "").toLowerCase().trim().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;

  if (
    h === "localhost" ||
    h === "::1" ||
    h === "::" ||
    h === "0.0.0.0" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".localhost") ||
    h.endsWith(".nip.io") ||
    h.endsWith(".sslip.io") ||
    h.endsWith(".xip.io") ||
    h.endsWith(".localtest.me")
  ) {
    return true;
  }

  // Block bare decimal or hex integer IP tricks (e.g., 2852039166, 0x7f000001)
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;

  // Block IPv6 private / link-local / IPv4-mapped ranges
  if (h.includes(":")) {
    if (h.startsWith("::ffff:") || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h === "::1") {
      return true;
    }
    return true; // Conservative: disallow raw IPv6 literals on Edge fetcher
  }

  // Block dotted-quad IPv4 (including octal/hex octet attempts like 0251.0376.0376.0376)
  const parts = h.split(".");
  if (parts.length === 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const nums = parts.map((p) => (p.startsWith("0x") ? parseInt(p, 16) : p.startsWith("0") && p.length > 1 ? parseInt(p, 8) : parseInt(p, 10)));
    if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    if (isPrivateIpv4Octets(nums[0], nums[1])) return true;
  }

  return false;
}

export function htmlToCleanMarkdown(html) {
  const bounded = html.length > MAX_HTML_BYTES ? html.slice(0, MAX_HTML_BYTES) : html;
  const titleMatch = bounded.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";

  const descMatch = bounded.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i);
  const description = descMatch ? descMatch[1].trim() : "";

  const jsonLd = [];
  for (const m of bounded.matchAll(/<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      jsonLd.push(JSON.parse(m[1].trim()));
    } catch {
      // ignore malformed JSON-LD
    }
  }

  let md = bounded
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

async function readBoundedText(response, maxBytes) {
  const cl = Number(response.headers.get("content-length") || 0);
  if (cl > maxBytes) {
    throw new Error(`Upstream body exceeds ${maxBytes} byte limit.`);
  }
  if (!response.body) {
    const txt = await response.text();
    if (txt.length > maxBytes) throw new Error(`Upstream body exceeds ${maxBytes} byte limit.`);
    return txt;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`Upstream body exceeded ${maxBytes} byte cap.`);
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

async function runWebToMarkdown(input) {
  if (typeof input?.html === "string" && input.html.trim()) {
    if (input.html.length > MAX_HTML_BYTES) {
      return { error: `HTML input exceeds ${MAX_HTML_BYTES} byte cap.` };
    }
    return htmlToCleanMarkdown(input.html);
  }
  if (typeof input?.url !== "string" || !input.url.trim()) {
    return { error: "Provide `url` (public HTTPS URL) or `html` string." };
  }

  let currentUrl;
  try {
    currentUrl = new URL(input.url);
  } catch {
    return { error: "Invalid URL format." };
  }

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    if (currentUrl.protocol !== "https:" && currentUrl.protocol !== "http:") {
      return { error: "Only http:// and https:// URLs are supported." };
    }
    if (isBlockedHost(currentUrl.hostname)) {
      return { error: "SSRF protection blocked private, internal, or obfuscated host." };
    }

    const res = await fetch(currentUrl.toString(), {
      headers: { "User-Agent": "NexusProtocol-EdgeExtractor/1.1 (+https://github.com/xity4uu-a11y/nexus-protocol)" },
      redirect: "manual",
    });

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) return { error: `Upstream redirect HTTP ${res.status} missing Location header.` };
      if (hop === MAX_REDIRECT_HOPS) return { error: "Exceeded maximum redirect hops (3)." };
      try {
        currentUrl = new URL(loc, currentUrl);
      } catch {
        return { error: "Malformed redirect Location URL." };
      }
      continue;
    }

    if (!res.ok) {
      return { error: `Upstream returned HTTP ${res.status}` };
    }
    try {
      const html = await readBoundedText(res, MAX_HTML_BYTES);
      return { sourceUrl: currentUrl.toString(), ...htmlToCleanMarkdown(html) };
    } catch (err) {
      return { error: err.message };
    }
  }
  return { error: "Redirect resolution failed." };
}

// ============================================================================
// TOOL 3: Canonical TrustRank-402 Formula (100% Unified with nexus-agent-mcp)
// ============================================================================
export function runTrustRankScore(input) {
  const completedJobs = Math.max(0, Number(input?.completedJobs ?? 0));
  const disputes = Math.max(0, Number(input?.disputes ?? 0));
  const verifiedProofRatio = Math.min(1, Math.max(0, Number(input?.verifiedProofRatio ?? 0)));
  const settledVolumeUsd = Math.max(0, Number(input?.settledVolumeUsd ?? 0));
  const peerCitations = Math.max(0, Number(input?.peerCitations ?? 0));
  const sybilFlags = Math.max(0, Number(input?.sybilFlags ?? 0));

  const alpha = 10;
  const bayesianRep = (completedJobs + alpha * 0.65) / (completedJobs + disputes * 4 + alpha);
  const volumeNorm = Math.min(1, Math.log10(settledVolumeUsd + 1) / 4);
  const citationNorm = Math.min(1, Math.log10(peerCitations + 1) / 2.5);
  const cleanliness = Math.max(0, 1 - disputes / Math.max(1, completedJobs + 1));

  let rawScore =
    verifiedProofRatio * 35 +
    bayesianRep * 25 +
    volumeNorm * 20 +
    citationNorm * 10 +
    cleanliness * 10;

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
    attestationMode: "stateless-formula-calculator",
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

    if (request.method === "GET" && path === "/") {
      return jsonResponse({
        name: "Nexus Protocol — x402 Edge AI Agent Micro-Tools (v1.1 Hardened)",
        tagline: "Portable Agent Identity, AegisGate Spend Caps & HTTP 402 Clearing",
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
        version: "1.1.0",
        runtime: "cloudflare-workers-edge",
        x402Configured: Boolean(env?.PAY_TO_ADDRESS),
        globalReplayKvBound: Boolean(env?.NONCE_KV),
        network,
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
        description: "Pay-per-call HTTP 402 / x402 micro-tools + portable Ed25519 identity & AegisGate MCP ecosystem.",
        url: url.origin,
        version: "1.1.0",
        skills: [
          {
            id: "nexus_agent_identity",
            name: "Portable Ed25519 Agent Identity (FREE via nexus-agent-mcp)",
            description: "Persistent cross-framework Ed25519 DID + peer receipt attestation (`npx -y nexus-agent-mcp`).",
            tags: ["identity", "did", "ed25519", "mcp", "free"],
          },
          ...Object.entries(PAID_TOOLS).map(([toolPath, meta]) => ({
            id: meta.id,
            name: meta.id,
            description: `${meta.description} (${meta.priceUsd} USDC via HTTP 402 at POST ${toolPath})`,
            tags: ["x402", "http-402", "nexus-protocol"],
          })),
        ],
      });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse({
        openapi: "3.1.0",
        info: { title: "Nexus x402 Edge Agent Micro-Tools", version: "1.1.0" },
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

    const toolMeta = PAID_TOOLS[path];
    if (toolMeta) {
      if (request.method !== "POST") {
        return jsonResponse({ error: `Use POST ${path} with JSON body.` }, 405);
      }

      // Per-IP rate limit (Pillar 3 abuse defense)
      const clientIp =
        request.headers.get("CF-Connecting-IP") ||
        request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
        "local";
      const rateLimitMax = Number(env?.RATE_LIMIT_PER_MIN || RATE_LIMIT_MAX_REQ);
      const rl = checkRateLimit(clientIp, rateLimitMax);
      if (!rl.allowed) {
        return jsonResponse(
          { error: "Rate limit exceeded. Slow down and retry shortly." },
          429,
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      // Request body size guard before parsing JSON (prevents memory DoS)
      const contentLength = Number(request.headers.get("content-length") || 0);
      if (contentLength > MAX_REQUEST_BODY_BYTES) {
        return jsonResponse({ error: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} byte limit.` }, 413);
      }

      const nexusHeader = request.headers.get("X-Nexus-402-Voucher");
      const xPaymentHeader = request.headers.get("X-PAYMENT");

      if (!nexusHeader && !xPaymentHeader) {
        return build402Challenge(url, path, toolMeta, env);
      }

      const payment = nexusHeader
        ? await verifyNexusVoucherHeader(nexusHeader, path, toolMeta.amountMicroUsdc, env)
        : await verifyX402PaymentHeader(xPaymentHeader, path, toolMeta, env);

      if (!payment.ok) {
        return jsonResponse({ error: payment.error }, payment.status);
      }

      let body = {};
      try {
        const rawText = await request.text();
        if (rawText.length > MAX_REQUEST_BODY_BYTES) {
          return jsonResponse({ error: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} byte limit.` }, 413);
        }
        body = rawText.trim() ? JSON.parse(rawText) : {};
      } catch {
        return jsonResponse({ error: "Invalid JSON request body." }, 400);
      }

      try {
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
      } catch {
        // Never leak internal runtime stack traces or host paths to untrusted callers
        return jsonResponse({ error: "Internal tool execution error." }, 500);
      }
    }

    return jsonResponse({ error: "Not found. Visit GET / or GET /.well-known/x402.json" }, 404);
  },
};
