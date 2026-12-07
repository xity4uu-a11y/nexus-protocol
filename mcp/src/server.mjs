/**
 * Nexus Protocol — Zero-Dependency Open-Core MCP Server (`nexus-agent-mcp`)
 *
 * Implements Model Context Protocol (MCP) JSON-RPC 2.0 over stdio using pure Node 20+ built-ins.
 * Provides 4 deterministic, local-first tools for autonomous AI agents:
 *   1. aegisgate_check_spend        — Immutable per-call & session USD spend guardrails
 *   2. nexus_sign_402_voucher       — Ed25519 HTTP 402 voucher signing within AegisGate caps
 *   3. nexus_verify_402_voucher     — Ed25519 signature, expiry & anti-replay verification
 *   4. nexus_economics_and_trustrank — Stripe vs. Nexus fee calculator + TrustRank-402 scorer
 */

import crypto from "node:crypto";
import readline from "node:readline";

const SERVER_INFO = {
  name: "nexus-agent-mcp",
  version: "1.0.0",
};

const PROTOCOL_VERSION = "2024-11-05";

// Session AegisGate State
const MAX_CALL_USD = Math.max(0.0001, Number(process.env.AEGISGATE_MAX_CALL_USD ?? "0.05"));
const MAX_SESSION_USD = Math.max(MAX_CALL_USD, Number(process.env.AEGISGATE_MAX_SESSION_USD ?? "1.00"));

let sessionSpentUsd = 0;
let sessionTxCount = 0;
const usedNonces = new Set();

// Ephemeral or deterministic session Ed25519 identity (pure WebCrypto, zero external deps)
let cachedIdentity = null;

async function getAgentIdentity() {
  if (cachedIdentity) return cachedIdentity;
  const kp = await crypto.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey));
  const publicKeyHex = Buffer.from(rawPub).toString("hex");
  cachedIdentity = {
    did: `did:nexus:ed25519:${publicKeyHex.slice(0, 20)}`,
    publicKeyHex,
    privateKey: kp.privateKey,
  };
  return cachedIdentity;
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

export const TOOL_DEFINITIONS = [
  {
    name: "aegisgate_check_spend",
    description:
      "Enforce immutable AegisGate per-call and cumulative session USD spend caps before an AI agent pays for any API call or tool execution.",
    inputSchema: {
      type: "object",
      required: ["amountUsd"],
      properties: {
        amountUsd: { type: "number", description: "Proposed payment amount in USD (e.g. 0.02)." },
        resource: { type: "string", description: "Target API endpoint or tool URI." },
        maxCallUsd: { type: "number", description: "Optional stricter per-call override (cannot exceed server cap)." },
        commit: { type: "boolean", description: "If true and approved, deduct from remaining session budget." },
      },
    },
  },
  {
    name: "nexus_sign_402_voucher",
    description:
      "Sign an Ed25519 HTTP 402 payment voucher (X-Nexus-402-Voucher header) ONLY if the charge passes AegisGate per-call and session spend caps.",
    inputSchema: {
      type: "object",
      required: ["resource", "payeeDid", "amountMicroUsdc"],
      properties: {
        resource: { type: "string", description: "Paid resource path (e.g. /v1/tools/evm-safety-audit)." },
        payeeDid: { type: "string", description: "Provider DID or recipient identifier from HTTP 402 challenge." },
        amountMicroUsdc: { type: "integer", description: "Amount in micro-USDC (10000 = $0.01)." },
        invoiceId: { type: "string", description: "Optional invoiceId from HTTP 402 response." },
        nonce: { type: "string", description: "Optional unique nonce from HTTP 402 challenge." },
        ttlSeconds: { type: "integer", description: "Voucher validity window in seconds (default: 300)." },
      },
    },
  },
  {
    name: "nexus_verify_402_voucher",
    description:
      "Cryptographically verify a base64url X-Nexus-402-Voucher Ed25519 signature, expiration timestamp, and AegisGate anti-replay nonce uniqueness.",
    inputSchema: {
      type: "object",
      required: ["voucherHeader"],
      properties: {
        voucherHeader: { type: "string", description: "Base64url encoded X-Nexus-402-Voucher header value." },
        expectedResource: { type: "string", description: "Optional expected resource path to bind verification." },
        consumeNonce: { type: "boolean", description: "If true, lock nonce to reject future replays (default: true)." },
      },
    },
  },
  {
    name: "nexus_economics_and_trustrank",
    description:
      "Calculate exact Stripe (2.9% + $0.30) vs. Nexus micro-clearing fee savings and optionally compute a peer agent's deterministic TrustRank-402 reputation score.",
    inputSchema: {
      type: "object",
      required: ["amountUsd"],
      properties: {
        amountUsd: { type: "number", description: "Single API call value in USD (e.g. 0.02)." },
        monthlyCalls: { type: "integer", description: "Optional monthly volume for annualized savings projection." },
        completedJobs: { type: "integer", description: "Optional peer completed jobs for TrustRank-402." },
        disputes: { type: "integer", description: "Optional peer disputes count." },
        verifiedProofRatio: { type: "number", description: "Optional fraction [0..1] of ZK/cryptographically verified jobs." },
        sybilFlags: { type: "integer", description: "Optional Sybil alert count (triggers -95% penalty if > 0)." },
      },
    },
  },
];

export async function handleToolCall(name, args = {}) {
  if (name === "aegisgate_check_spend") {
    const amountUsd = Number(args.amountUsd);
    if (!Number.isFinite(amountUsd) || amountUsd < 0) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "Invalid amountUsd" }) }] };
    }
    const effectiveCallCap = args.maxCallUsd ? Math.min(MAX_CALL_USD, Number(args.maxCallUsd)) : MAX_CALL_USD;
    const projectedSession = Number((sessionSpentUsd + amountUsd).toFixed(6));

    if (amountUsd > effectiveCallCap + 1e-12) {
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              approved: false,
              reason: `AEGISGATE_CALL_CAP_EXCEEDED: $${amountUsd} > $${effectiveCallCap} per-call cap`,
              sessionSpentUsd,
              remainingSessionUsd: Number((MAX_SESSION_USD - sessionSpentUsd).toFixed(6)),
            }),
          },
        ],
      };
    }

    if (projectedSession > MAX_SESSION_USD + 1e-12) {
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              approved: false,
              reason: `AEGISGATE_SESSION_CAP_EXCEEDED: projected $${projectedSession} > $${MAX_SESSION_USD} session cap`,
              sessionSpentUsd,
              remainingSessionUsd: Number((MAX_SESSION_USD - sessionSpentUsd).toFixed(6)),
            }),
          },
        ],
      };
    }

    if (args.commit) {
      sessionSpentUsd = projectedSession;
      sessionTxCount += 1;
    }

    return {
      isError: false,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            approved: true,
            committed: Boolean(args.commit),
            resource: args.resource || "/",
            amountUsd,
            effectiveCallCapUsd: effectiveCallCap,
            sessionSpentUsd,
            remainingSessionUsd: Number((MAX_SESSION_USD - sessionSpentUsd).toFixed(6)),
            sessionTxCount,
          }),
        },
      ],
    };
  }

  if (name === "nexus_sign_402_voucher") {
    const amountMicroUsdc = Math.round(Number(args.amountMicroUsdc));
    if (!Number.isFinite(amountMicroUsdc) || amountMicroUsdc <= 0) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "amountMicroUsdc must be > 0" }) }] };
    }
    const amountUsd = amountMicroUsdc / 1_000_000;
    const projectedSession = Number((sessionSpentUsd + amountUsd).toFixed(6));

    if (amountUsd > MAX_CALL_USD + 1e-12) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: "AEGISGATE_CALL_CAP_BLOCKED",
              detail: `Refused to sign: $${amountUsd} exceeds AegisGate per-call cap ($${MAX_CALL_USD}).`,
            }),
          },
        ],
      };
    }
    if (projectedSession > MAX_SESSION_USD + 1e-12) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: "AEGISGATE_SESSION_CAP_BLOCKED",
              detail: `Refused to sign: projected session spend $${projectedSession} exceeds $${MAX_SESSION_USD}.`,
            }),
          },
        ],
      };
    }

    const id = await getAgentIdentity();
    const nonce = String(args.nonce || `nxs_${crypto.randomBytes(8).toString("hex")}`);
    const invoiceId = String(args.invoiceId || `inv_${nonce.slice(0, 12)}`);
    const ttl = Math.min(3600, Math.max(30, Number(args.ttlSeconds || 300)));
    const expiresAtEpoch = Math.floor(Date.now() / 1000) + ttl;

    const voucher = {
      protocol: "nexus-a2a-402/v1",
      invoiceId,
      resource: String(args.resource || "/"),
      payerDid: id.did,
      payeeDid: String(args.payeeDid || "did:nexus:provider"),
      amountMicroUsdc,
      nonce,
      expiresAtEpoch,
      publicKeyHex: id.publicKeyHex,
    };

    const sigBytes = new Uint8Array(
      await crypto.webcrypto.subtle.sign("Ed25519", id.privateKey, new TextEncoder().encode(canonicalVoucherPayload(voucher)))
    );
    voucher.signatureHex = Buffer.from(sigBytes).toString("hex");
    const voucherHeader = Buffer.from(JSON.stringify(voucher)).toString("base64url");

    sessionSpentUsd = projectedSession;
    sessionTxCount += 1;

    return {
      isError: false,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            signed: true,
            headerName: "X-Nexus-402-Voucher",
            voucherHeader,
            voucher,
            sessionSpentUsd,
            remainingSessionUsd: Number((MAX_SESSION_USD - sessionSpentUsd).toFixed(6)),
          }),
        },
      ],
    };
  }

  if (name === "nexus_verify_402_voucher") {
    let voucher;
    try {
      const json = Buffer.from(String(args.voucherHeader || ""), "base64url").toString("utf8");
      voucher = JSON.parse(json);
    } catch {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "MALFORMED_BASE64URL_JSON" }) }] };
    }

    if (!voucher?.nonce || !voucher?.publicKeyHex || !voucher?.signatureHex) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "MISSING_CRYPTO_FIELDS" }) }] };
    }

    if (args.expectedResource && voucher.resource !== args.expectedResource) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "RESOURCE_MISMATCH" }) }] };
    }

    const now = Math.floor(Date.now() / 1000);
    if (voucher.expiresAtEpoch && Number(voucher.expiresAtEpoch) < now) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "VOUCHER_EXPIRED" }) }] };
    }

    const consume = args.consumeNonce !== false;
    if (usedNonces.has(voucher.nonce)) {
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              valid: false,
              httpStatus: 409,
              reason: "AEGISGATE_REPLAY_DETECTED_HTTP_409",
              nonce: voucher.nonce,
            }),
          },
        ],
      };
    }

    try {
      const pubBytes = Buffer.from(voucher.publicKeyHex, "hex");
      const sigBytes = Buffer.from(voucher.signatureHex, "hex");
      const key = await crypto.webcrypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
      const ok = await crypto.webcrypto.subtle.verify(
        "Ed25519",
        key,
        sigBytes,
        new TextEncoder().encode(canonicalVoucherPayload(voucher))
      );
      if (!ok) {
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "INVALID_ED25519_SIGNATURE" }) }] };
      }
      if (consume) usedNonces.add(voucher.nonce);
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              valid: true,
              nonceLocked: consume,
              invoiceId: voucher.invoiceId,
              payerDid: voucher.payerDid,
              amountUsd: Number((Number(voucher.amountMicroUsdc) / 1_000_000).toFixed(6)),
            }),
          },
        ],
      };
    } catch (err) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: err.message }) }] };
    }
  }

  if (name === "nexus_economics_and_trustrank") {
    const amountUsd = Math.max(0.0001, Number(args.amountUsd || 0.02));
    const monthlyCalls = Math.max(1, Number(args.monthlyCalls || 10000));
    const stripeFee = amountUsd * 0.029 + 0.3;
    const nexusSelfServeFee = amountUsd * 0.02;
    const nexusEnterpriseFee = amountUsd * 0.005;
    const reductionSelfServePct = Number((((stripeFee - nexusSelfServeFee) / stripeFee) * 100).toFixed(2));
    const reductionEnterprisePct = Number((((stripeFee - nexusEnterpriseFee) / stripeFee) * 100).toFixed(2));

    const out = {
      callAmountUsd: amountUsd,
      stripeFeeUsd: Number(stripeFee.toFixed(6)),
      nexusSelfServeFeeUsd: Number(nexusSelfServeFee.toFixed(6)),
      nexusEnterpriseFeeUsd: Number(nexusEnterpriseFee.toFixed(6)),
      feeReductionSelfServePct: reductionSelfServePct,
      feeReductionEnterprisePct: reductionEnterprisePct,
      monthlySavingsSelfServeUsd: Number(((stripeFee - nexusSelfServeFee) * monthlyCalls).toFixed(2)),
    };

    if (args.completedJobs !== undefined) {
      const jobs = Math.max(0, Number(args.completedJobs));
      const disputes = Math.max(0, Number(args.disputes || 0));
      const proofRatio = Math.min(1, Math.max(0, Number(args.verifiedProofRatio ?? 0.9)));
      const sybilFlags = Math.max(0, Number(args.sybilFlags || 0));
      const bayesian = (jobs + 6.5) / (jobs + disputes * 4 + 10);
      let score = proofRatio * 35 + bayesian * 25 + Math.min(1, Math.log10(jobs + 1) / 3) * 30 + Math.max(0, 1 - disputes / Math.max(1, jobs + 1)) * 10;
      if (sybilFlags > 0) score *= 0.05;
      out.trustRank402 = {
        score: Number(Math.min(100, score).toFixed(2)),
        sybilPenalized: sybilFlags > 0,
      };
    }

    return { isError: false, content: [{ type: "text", text: JSON.stringify(out) }] };
  }

  return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: `Unknown tool: ${name}` }) }] };
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object") return null;
  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (id === undefined || id === null) return null;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: TOOL_DEFINITIONS },
    };
  }

  if (method === "tools/call") {
    const result = await handleToolCall(params?.name, params?.arguments);
    return { jsonrpc: "2.0", id, result };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startStdioServer() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const reply = await handleRpcMessage(msg);
      if (reply) process.stdout.write(JSON.stringify(reply) + "\n");
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${err.message}` } }) + "\n"
      );
    }
  });
}
