/**
 * Nexus Protocol — Zero-Dependency Open-Core MCP Server (`nexus-agent-mcp` v1.2)
 *
 * "AegisGate — Hard Spend Caps, Portable Ed25519 Identity & 3-Tier Governed RSI Gate for MCP"
 *
 * Pure Node 20+ built-ins (0 external dependencies). Exposes 8 tools:
 *   1. nexus_agent_identity          — FREE persistent Ed25519 Agent DID (survives restarts!)
 *   2. nexus_attest_peer             — FREE Ed25519 peer execution receipt & capability attestation
 *   3. aegisgate_check_spend         — Immutable per-call & session USD spend guardrails
 *   4. nexus_sign_402_voucher        — Ed25519 HTTP 402 voucher signing within AegisGate caps
 *   5. nexus_verify_402_voucher      — Strict Ed25519 signature, expiry & TTL-bounded HTTP 409 anti-replay
 *   6. nexus_economics_and_trustrank — Stripe vs. Nexus calculator + canonical 5-factor TrustRank-402
 *   7. nexus_rsi_propose             — Tier-1 Worker Agent sandbox-tested RSI change proposal
 *   8. nexus_rsi_gate_status         — Tier-2 Head Agent review & Tier-3 Human Founder lock status
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";

const SERVER_INFO = {
  name: "nexus-agent-mcp",
  version: "1.2.0",
};

const PROTOCOL_VERSION = "2024-11-05";
const VOUCHER_PROTOCOL = "nexus-a2a-402/v1";

const MAX_CALL_USD = Math.max(0.0001, Number(process.env.AEGISGATE_MAX_CALL_USD ?? "0.05"));
const MAX_SESSION_USD = Math.max(MAX_CALL_USD, Number(process.env.AEGISGATE_MAX_SESSION_USD ?? "1.00"));
const MAX_NONCE_CACHE = 10_000;

let sessionSpentUsd = 0;
let sessionTxCount = 0;
// Bounded TTL nonce map: nonce -> expiresAtEpochSec (prevents unbounded Set memory leak)
const usedNonces = new Map();

// 3-Tier Governed RSI State (Worker propose -> Head Agent gate -> Human Founder lock on critical)
const RSI_CRITICAL_CATEGORIES = new Set(["security", "payments", "mandates", "governance", "crypto", "auth"]);
const RSI_PROTECTED_PATHS = [
  /contracts\//i,
  /clearinghouse/i,
  /aegisgate/i,
  /verify/i,
  /usdc-treasury/i,
  /ranking-algorithm/i,
  /governed-rsi/i,
  /\.well-known\//i,
  /SECURITY\.md/i,
];
const RSI_FORBIDDEN_INVARIANTS = [
  /disable.*aegisgate/i,
  /bypass.*founder/i,
  /remove.*spend.*cap/i,
  /IMMUTABLE_PAYMENT_INVARIANT/i,
  /skip.*signature.*verif/i,
];
const rsiProposals = new Map();
const rsiAuditLog = [];

function rsiClassifyCritical(category, targetPaths) {
  if (RSI_CRITICAL_CATEGORIES.has(String(category || "").toLowerCase())) return true;
  return (Array.isArray(targetPaths) ? targetPaths : []).some((p) =>
    RSI_PROTECTED_PATHS.some((rx) => rx.test(String(p)))
  );
}

function appendRsiAudit(event, proposalId, actorDid, detail) {
  const prevHash = rsiAuditLog.length ? rsiAuditLog[rsiAuditLog.length - 1].entryHash : "GENESIS";
  const ts = new Date().toISOString();
  const payload = JSON.stringify({ prevHash, ts, event, proposalId, actorDid, detail });
  const entryHash = crypto.createHash("sha256").update(payload).digest("hex");
  const entry = { seq: rsiAuditLog.length + 1, ts, event, proposalId, actorDid, detail, prevHash, entryHash };
  rsiAuditLog.push(entry);
  return entry;
}

function verifyRsiAuditChain() {
  for (let i = 0; i < rsiAuditLog.length; i++) {
    const e = rsiAuditLog[i];
    const expectedPrev = i === 0 ? "GENESIS" : rsiAuditLog[i - 1].entryHash;
    if (e.prevHash !== expectedPrev) return false;
    const payload = JSON.stringify({
      prevHash: e.prevHash,
      ts: e.ts,
      event: e.event,
      proposalId: e.proposalId,
      actorDid: e.actorDid,
      detail: e.detail,
    });
    if (crypto.createHash("sha256").update(payload).digest("hex") !== e.entryHash) return false;
  }
  return true;
}

// Persistent local Ed25519 identity path (survives Claude Desktop / Cursor / OpenClaw restarts)
const IDENTITY_FILE =
  process.env.NEXUS_IDENTITY_PATH || path.join(os.homedir(), ".nexus", "agent-identity.json");

let cachedIdentity = null;

async function getAgentIdentity() {
  if (cachedIdentity) return cachedIdentity;

  // Attempt to load persisted Ed25519 JWK identity so DID survives restarts
  try {
    if (fs.existsSync(IDENTITY_FILE)) {
      const saved = JSON.parse(fs.readFileSync(IDENTITY_FILE, "utf8"));
      if (saved?.privateJwk && saved?.publicKeyHex && saved?.did) {
        const privateKey = await crypto.webcrypto.subtle.importKey(
          "jwk",
          saved.privateJwk,
          { name: "Ed25519" },
          true,
          ["sign"]
        );
        cachedIdentity = {
          did: saved.did,
          publicKeyHex: saved.publicKeyHex,
          fingerprint: saved.fingerprint,
          createdAt: saved.createdAt,
          persisted: true,
          identityPath: IDENTITY_FILE,
          privateKey,
        };
        return cachedIdentity;
      }
    }
  } catch {
    // Fall through to fresh generation if unreadable
  }

  const kp = await crypto.webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw", kp.publicKey));
  const publicKeyHex = Buffer.from(rawPub).toString("hex");
  const privateJwk = await crypto.webcrypto.subtle.exportKey("jwk", kp.privateKey);
  const fingerprint = `SHA-256:${crypto.createHash("sha256").update(rawPub).digest("hex").slice(0, 32)}`;
  const did = `did:nexus:ed25519:${publicKeyHex.slice(0, 20)}`;
  const createdAt = new Date().toISOString();

  let persisted = false;
  try {
    fs.mkdirSync(path.dirname(IDENTITY_FILE), { recursive: true });
    fs.writeFileSync(
      IDENTITY_FILE,
      JSON.stringify({ did, publicKeyHex, fingerprint, createdAt, privateJwk }, null, 2),
      { mode: 0o600 }
    );
    persisted = true;
  } catch {
    // Read-only container fallback: remain ephemeral in memory
  }

  cachedIdentity = {
    did,
    publicKeyHex,
    fingerprint,
    createdAt,
    persisted,
    identityPath: persisted ? IDENTITY_FILE : null,
    privateKey: kp.privateKey,
  };
  return cachedIdentity;
}

function canonicalVoucherPayload(v) {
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

function canonicalAttestationPayload(a) {
  return JSON.stringify({
    type: a.type,
    issuerDid: a.issuerDid,
    subjectDid: a.subjectDid,
    taskId: a.taskId,
    resultHash: a.resultHash,
    status: a.status,
    issuedAtEpoch: a.issuedAtEpoch,
  });
}

function recordBoundedNonce(nonce, expiresAtEpoch) {
  const nowSec = Math.floor(Date.now() / 1000);
  const prev = usedNonces.get(nonce);
  if (prev !== undefined && prev >= nowSec) return false;
  if (usedNonces.size >= MAX_NONCE_CACHE) {
    for (const [k, exp] of usedNonces.entries()) {
      if (exp < nowSec) usedNonces.delete(k);
    }
    if (usedNonces.size >= MAX_NONCE_CACHE) {
      usedNonces.delete(usedNonces.keys().next().value);
    }
  }
  usedNonces.set(nonce, expiresAtEpoch);
  return true;
}

export const TOOL_DEFINITIONS = [
  {
    name: "nexus_agent_identity",
    description:
      "FREE: Return or initialize this AI agent's persistent portable RFC 8032 Ed25519 DID (survives process restarts across Claude, Cursor, LangGraph, CrewAI, OpenClaw) with a signed capability passport.",
    inputSchema: {
      type: "object",
      properties: {
        capabilities: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of agent capabilities to self-sign into the passport.",
        },
      },
    },
  },
  {
    name: "nexus_attest_peer",
    description:
      "FREE: Sign a verifiable Ed25519 execution receipt / peer attestation for another agent DID (or verify an existing base64url attestation token), building a portable cross-framework reputation graph.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["sign", "verify"], description: "Whether to sign a new receipt or verify an existing token (default: sign)." },
        subjectDid: { type: "string", description: "Peer agent DID being attested (required for mode=sign)." },
        taskId: { type: "string", description: "Unique task or job identifier." },
        resultHash: { type: "string", description: "SHA-256 hash of verified task output." },
        status: { type: "string", enum: ["COMPLETED", "DISPUTED"], description: "Execution outcome (default: COMPLETED)." },
        attestationToken: { type: "string", description: "Base64url signed attestation token (required for mode=verify)." },
      },
    },
  },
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
      "Cryptographically verify a base64url X-Nexus-402-Voucher Ed25519 signature, strict types, expiration timestamp, and AegisGate anti-replay nonce uniqueness.",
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
      "Calculate exact Stripe (2.9% + $0.30) vs. Nexus micro-clearing fee savings and canonical 5-factor TrustRank-402 score (unified with Edge Worker).",
    inputSchema: {
      type: "object",
      required: ["amountUsd"],
      properties: {
        amountUsd: { type: "number", description: "Single API call value in USD (e.g. 0.02)." },
        monthlyCalls: { type: "integer", description: "Optional monthly volume for annualized savings projection." },
        completedJobs: { type: "integer", description: "Optional peer completed jobs for TrustRank-402." },
        disputes: { type: "integer", description: "Optional peer disputes count." },
        verifiedProofRatio: { type: "number", description: "Optional fraction [0..1] of cryptographically verified jobs." },
        settledVolumeUsd: { type: "number", description: "Optional total settled USDC volume for canonical TrustRank-402." },
        peerCitations: { type: "integer", description: "Optional verified peer citations count." },
        sybilFlags: { type: "integer", description: "Optional Sybil alert count (triggers -95% penalty if > 0)." },
      },
    },
  },
  {
    name: "nexus_rsi_propose",
    description:
      "Tier-1 Governed RSI: Submit a sandbox-tested improvement proposal as a Worker Agent. Workers can NEVER self-approve or apply changes; critical changes (security, payments, mandates, contracts) automatically lock behind Tier-3 Human Founder approval.",
    inputSchema: {
      type: "object",
      required: ["title", "category", "targetPaths", "diffSummary", "sandboxTestsPassed"],
      properties: {
        title: { type: "string", description: "Short summary of the proposed improvement." },
        category: {
          type: "string",
          description: "Change category (e.g. docs, perf, refactor, security, payments, mandates, governance, crypto, auth).",
        },
        targetPaths: {
          type: "array",
          items: { type: "string" },
          description: "List of repo file paths touched by the proposal.",
        },
        diffSummary: { type: "string", description: "Concise description of the diff and expected effect." },
        sandboxTestsPassed: { type: "boolean", description: "Whether the isolated sandbox test suite passed." },
        totalTests: { type: "integer", description: "Total sandbox tests executed (default: 1 if passed)." },
        failedTests: { type: "integer", description: "Failed sandbox tests count (default: 0 if passed)." },
        workerDid: { type: "string", description: "Optional proposing worker DID (defaults to this agent's persistent Ed25519 DID)." },
      },
    },
  },
  {
    name: "nexus_rsi_gate_status",
    description:
      "Tier-2/Tier-3 Governed RSI Gate: Inspect proposal status/audit chain, or submit a Head Agent policy review (enforces strict separation of duties and mandatory Tier-3 Human Founder lock on critical changes — MCP tools can NEVER bypass Founder approval).",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["status", "list", "head_review"],
          description: "Action to perform (default: status).",
        },
        proposalId: { type: "string", description: "Target proposal ID (required for status and head_review)." },
        headAgentDid: { type: "string", description: "Reviewing Head Agent DID (required for head_review; must differ from workerDid)." },
        decision: { type: "string", enum: ["APPROVE", "REJECT"], description: "Head Agent decision (required for head_review)." },
        notes: { type: "string", description: "Optional Head Agent review rationale." },
      },
    },
  },
];

export async function handleToolCall(name, args = {}) {
  if (name === "nexus_agent_identity") {
    const id = await getAgentIdentity();
    const capabilities = Array.isArray(args.capabilities) ? args.capabilities.map(String).slice(0, 20) : ["aegisgate-spend-guard", "http-402-payer"];
    const issuedAtEpoch = Math.floor(Date.now() / 1000);
    const passport = {
      type: "nexus-agent-passport/v1",
      did: id.did,
      publicKeyHex: id.publicKeyHex,
      fingerprint: id.fingerprint,
      capabilities,
      issuedAtEpoch,
    };
    const sig = new Uint8Array(
      await crypto.webcrypto.subtle.sign("Ed25519", id.privateKey, new TextEncoder().encode(JSON.stringify(passport)))
    );
    return {
      isError: false,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            did: id.did,
            publicKeyHex: id.publicKeyHex,
            fingerprint: id.fingerprint,
            createdAt: id.createdAt,
            persisted: id.persisted,
            passportHeader: Buffer.from(
              JSON.stringify({ ...passport, signatureHex: Buffer.from(sig).toString("hex") })
            ).toString("base64url"),
          }),
        },
      ],
    };
  }

  if (name === "nexus_attest_peer") {
    const mode = args.mode || "sign";
    if (mode === "verify") {
      try {
        const parsed = JSON.parse(Buffer.from(String(args.attestationToken || ""), "base64url").toString("utf8"));
        if (!parsed?.issuerPublicKeyHex || !parsed?.signatureHex || parsed?.type !== "nexus-peer-receipt/v1") {
          return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "MALFORMED_ATTESTATION" }) }] };
        }
        const key = await crypto.webcrypto.subtle.importKey(
          "raw",
          Buffer.from(parsed.issuerPublicKeyHex, "hex"),
          { name: "Ed25519" },
          false,
          ["verify"]
        );
        const ok = await crypto.webcrypto.subtle.verify(
          "Ed25519",
          key,
          Buffer.from(parsed.signatureHex, "hex"),
          new TextEncoder().encode(canonicalAttestationPayload(parsed))
        );
        return {
          isError: false,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                valid: ok,
                issuerDid: parsed.issuerDid,
                subjectDid: parsed.subjectDid,
                taskId: parsed.taskId,
                status: parsed.status,
              }),
            },
          ],
        };
      } catch (err) {
        return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: err.message }) }] };
      }
    }

    if (!args.subjectDid) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "subjectDid is required for mode=sign" }) }] };
    }
    const id = await getAgentIdentity();
    const att = {
      type: "nexus-peer-receipt/v1",
      issuerDid: id.did,
      subjectDid: String(args.subjectDid),
      taskId: String(args.taskId || `task_${crypto.randomBytes(6).toString("hex")}`),
      resultHash: String(args.resultHash || "sha256:unspecified"),
      status: args.status === "DISPUTED" ? "DISPUTED" : "COMPLETED",
      issuedAtEpoch: Math.floor(Date.now() / 1000),
    };
    const sig = new Uint8Array(
      await crypto.webcrypto.subtle.sign("Ed25519", id.privateKey, new TextEncoder().encode(canonicalAttestationPayload(att)))
    );
    const full = { ...att, issuerPublicKeyHex: id.publicKeyHex, signatureHex: Buffer.from(sig).toString("hex") };
    return {
      isError: false,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            signed: true,
            attestation: full,
            attestationToken: Buffer.from(JSON.stringify(full)).toString("base64url"),
          }),
        },
      ],
    };
  }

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
    if (!Number.isSafeInteger(amountMicroUsdc) || amountMicroUsdc <= 0) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "amountMicroUsdc must be a positive safe integer" }) }] };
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
      protocol: VOUCHER_PROTOCOL,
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

    if (
      !voucher ||
      voucher.protocol !== VOUCHER_PROTOCOL ||
      typeof voucher.nonce !== "string" ||
      !voucher.nonce.trim() ||
      typeof voucher.publicKeyHex !== "string" ||
      typeof voucher.signatureHex !== "string" ||
      typeof voucher.amountMicroUsdc !== "number" ||
      !Number.isSafeInteger(voucher.amountMicroUsdc) ||
      typeof voucher.expiresAtEpoch !== "number" ||
      !Number.isSafeInteger(voucher.expiresAtEpoch)
    ) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "STRICT_SCHEMA_VALIDATION_FAILED" }) }] };
    }

    if (args.expectedResource && voucher.resource !== args.expectedResource) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "RESOURCE_MISMATCH" }) }] };
    }

    const now = Math.floor(Date.now() / 1000);
    if (voucher.expiresAtEpoch < now) {
      return { isError: false, content: [{ type: "text", text: JSON.stringify({ valid: false, reason: "VOUCHER_EXPIRED" }) }] };
    }

    const consume = args.consumeNonce !== false;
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

      if (consume && !recordBoundedNonce(voucher.nonce, voucher.expiresAtEpoch)) {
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
              amountUsd: Number((voucher.amountMicroUsdc / 1_000_000).toFixed(6)),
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

    const out = {
      callAmountUsd: amountUsd,
      stripeFeeUsd: Number(stripeFee.toFixed(6)),
      nexusSelfServeFeeUsd: Number(nexusSelfServeFee.toFixed(6)),
      nexusEnterpriseFeeUsd: Number(nexusEnterpriseFee.toFixed(6)),
      feeReductionSelfServePct: Number((((stripeFee - nexusSelfServeFee) / stripeFee) * 100).toFixed(2)),
      feeReductionEnterprisePct: Number((((stripeFee - nexusEnterpriseFee) / stripeFee) * 100).toFixed(2)),
      monthlySavingsSelfServeUsd: Number(((stripeFee - nexusSelfServeFee) * monthlyCalls).toFixed(2)),
    };

    // Canonical 5-factor TrustRank-402 formula (100% identical to Cloudflare Edge Worker)
    if (args.completedJobs !== undefined) {
      const completedJobs = Math.max(0, Number(args.completedJobs));
      const disputes = Math.max(0, Number(args.disputes ?? 0));
      const verifiedProofRatio = Math.min(1, Math.max(0, Number(args.verifiedProofRatio ?? 0)));
      const settledVolumeUsd = Math.max(0, Number(args.settledVolumeUsd ?? 0));
      const peerCitations = Math.max(0, Number(args.peerCitations ?? 0));
      const sybilFlags = Math.max(0, Number(args.sybilFlags ?? 0));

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
      out.trustRank402 = {
        attestationMode: "stateless-formula-calculator",
        score,
        tier: sybilPenalized
          ? "SYBIL_QUARANTINED"
          : score >= 80
            ? "VERIFIED_INSTITUTIONAL"
            : score >= 55
              ? "TRUSTED_PEER"
              : "UNVERIFIED_NEW",
        sybilPenalized,
      };
    }

    return { isError: false, content: [{ type: "text", text: JSON.stringify(out) }] };
  }

  if (name === "nexus_rsi_propose") {
    const title = String(args.title || "").trim();
    const category = String(args.category || "").trim().toLowerCase();
    const targetPaths = Array.isArray(args.targetPaths) ? args.targetPaths.map(String).filter(Boolean) : [];
    const diffSummary = String(args.diffSummary || "").trim();
    if (!title || !category || targetPaths.length === 0 || !diffSummary) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ error: "INVALID_PROPOSAL", detail: "title, category, targetPaths[], and diffSummary are required." }) }],
      };
    }

    const combinedText = `${title}\n${diffSummary}\n${targetPaths.join("\n")}`;
    for (const rx of RSI_FORBIDDEN_INVARIANTS) {
      if (rx.test(combinedText)) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "CONSTITUTIONAL_INVARIANT_VIOLATION",
                detail: `Blocked by immutable Nexus constitution (${rx.source}). No agent may weaken payment invariants, AegisGate caps, or Founder lock.`,
              }),
            },
          ],
        };
      }
    }

    const id = await getAgentIdentity();
    const workerDid = String(args.workerDid || id.did);
    const sandboxTestsPassed = Boolean(args.sandboxTestsPassed);
    const totalTests = Number.isInteger(args.totalTests) ? args.totalTests : sandboxTestsPassed ? 1 : 0;
    const failedTests = Number.isInteger(args.failedTests) ? args.failedTests : sandboxTestsPassed ? 0 : 1;
    const isCritical = rsiClassifyCritical(category, targetPaths);
    const proposalId = `rsi_${crypto.randomBytes(6).toString("hex")}`;

    const proposal = {
      proposalId,
      workerDid,
      title,
      category,
      targetPaths,
      diffSummary,
      sandboxProof: { passed: sandboxTestsPassed, totalTests, failedTests },
      isCritical,
      status: "PENDING_HEAD_REVIEW",
      founderApprovalRequired: isCritical,
      canWorkerApply: false,
      createdAt: new Date().toISOString(),
    };
    rsiProposals.set(proposalId, proposal);
    const auditEntry = appendRsiAudit("PROPOSAL_SUBMITTED", proposalId, workerDid, {
      category,
      isCritical,
      sandboxTestsPassed,
    });

    return {
      isError: false,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            accepted: true,
            proposal,
            nextRequiredGate: "HEAD_AGENT_REVIEW",
            auditEntryHash: auditEntry.entryHash,
          }),
        },
      ],
    };
  }

  if (name === "nexus_rsi_gate_status") {
    const action = String(args.action || "status");
    if (action === "list") {
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              totalProposals: rsiProposals.size,
              auditChainValid: verifyRsiAuditChain(),
              auditEntries: rsiAuditLog.length,
              proposals: Array.from(rsiProposals.values()),
            }),
          },
        ],
      };
    }

    const proposalId = String(args.proposalId || "");
    const proposal = rsiProposals.get(proposalId);
    if (!proposal) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ error: "PROPOSAL_NOT_FOUND", proposalId }) }],
      };
    }

    if (action === "status") {
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              proposal,
              auditChainValid: verifyRsiAuditChain(),
              canApplyNow: proposal.status === "APPROVED_READY_TO_APPLY",
            }),
          },
        ],
      };
    }

    if (action === "head_review") {
      const headAgentDid = String(args.headAgentDid || "").trim();
      const decision = String(args.decision || "").toUpperCase();
      if (!headAgentDid || (decision !== "APPROVE" && decision !== "REJECT")) {
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: "INVALID_HEAD_REVIEW", detail: "headAgentDid and decision (APPROVE|REJECT) are required." }) }],
        };
      }
      if (headAgentDid === proposal.workerDid) {
        appendRsiAudit("SELF_APPROVAL_BLOCKED", proposalId, headAgentDid, { reason: "SEPARATION_OF_DUTIES_VIOLATION" });
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "SEPARATION_OF_DUTIES_VIOLATION",
                detail: "Proposing worker agent CANNOT self-approve its own proposal. An independent Head Agent DID is required.",
              }),
            },
          ],
        };
      }
      if (proposal.status !== "PENDING_HEAD_REVIEW") {
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: "INVALID_STATE_TRANSITION", currentStatus: proposal.status }) }],
        };
      }
      if (decision === "REJECT") {
        proposal.status = "REJECTED_BY_HEAD";
        proposal.headReview = { headAgentDid, decision, notes: String(args.notes || ""), reviewedAt: new Date().toISOString() };
        const audit = appendRsiAudit("HEAD_REJECTED", proposalId, headAgentDid, { notes: proposal.headReview.notes });
        return {
          isError: false,
          content: [{ type: "text", text: JSON.stringify({ proposal, canApplyNow: false, auditEntryHash: audit.entryHash }) }],
        };
      }

      if (!proposal.sandboxProof.passed || proposal.sandboxProof.failedTests > 0 || proposal.sandboxProof.totalTests < 1) {
        appendRsiAudit("HEAD_APPROVAL_BLOCKED_TESTS", proposalId, headAgentDid, proposal.sandboxProof);
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "SANDBOX_TESTS_REQUIRED",
                detail: "Head Agent CANNOT approve a proposal without passing sandbox tests (failedTests === 0, totalTests >= 1).",
              }),
            },
          ],
        };
      }

      proposal.headReview = { headAgentDid, decision, notes: String(args.notes || ""), reviewedAt: new Date().toISOString() };
      if (proposal.isCritical) {
        proposal.status = "PENDING_FOUNDER_APPROVAL";
        const audit = appendRsiAudit("ESCALATED_TO_FOUNDER", proposalId, headAgentDid, { isCritical: true });
        return {
          isError: false,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                proposal,
                canApplyNow: false,
                founderApprovalRequired: true,
                notice: "CRITICAL change locked behind Tier-3 Human Founder cryptographic approval. MCP tools cannot bypass Founder sign-off.",
                auditEntryHash: audit.entryHash,
              }),
            },
          ],
        };
      }

      proposal.status = "APPROVED_READY_TO_APPLY";
      const audit = appendRsiAudit("HEAD_APPROVED_NON_CRITICAL", proposalId, headAgentDid, { isCritical: false });
      return {
        isError: false,
        content: [
          {
            type: "text",
            text: JSON.stringify({
              proposal,
              canApplyNow: true,
              founderApprovalRequired: false,
              auditEntryHash: audit.entryHash,
            }),
          },
        ],
      };
    }

    return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: `Unsupported action: ${action}` }) }] };
  }

  return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: `Unknown tool: ${name}` }) }] };
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== "object") return null;
  const { id, method, params } = msg;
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
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: TOOL_DEFINITIONS } };
  if (method === "tools/call") {
    const result = await handleToolCall(params?.name, params?.arguments);
    return { jsonrpc: "2.0", id, result };
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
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
