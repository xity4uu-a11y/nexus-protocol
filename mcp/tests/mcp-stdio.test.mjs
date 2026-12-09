import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runTrustRankScore } from "../../examples/cloudflare-x402-worker/src/worker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, "../bin/nexus-agent-mcp.mjs");

function createMcpClient(identityPath) {
  const child = spawn(process.execPath, [BIN], {
    env: {
      ...process.env,
      AEGISGATE_MAX_CALL_USD: "0.05",
      AEGISGATE_MAX_SESSION_USD: "0.08",
      NEXUS_IDENTITY_PATH: identityPath,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  const pending = new Map();
  let buf = "";
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let nl;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      const resolve = pending.get(msg.id);
      if (resolve) {
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  let nextId = 1;
  return {
    rpc(method, params = {}) {
      const id = nextId++;
      return new Promise((resolve) => {
        pending.set(id, resolve);
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    close() {
      child.kill();
    },
  };
}

test("nexus-agent-mcp v1.1 E2E: persistent Ed25519 DID survives restart, peer attestation verifies, TrustRank matches Worker 100%, AegisGate + HTTP 409 lock work", async () => {
  const tmpIdFile = path.join(os.tmpdir(), `nexus-test-id-${Date.now()}.json`);
  const c1 = createMcpClient(tmpIdFile);
  let did1;
  let attToken;
  try {
    const init = await c1.rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } });
    assert.equal(init.result.serverInfo.version, "1.1.0");

    const listed = await c1.rpc("tools/list");
    assert.equal(listed.result.tools.length, 6);

    // 1. Initialize persistent Ed25519 Agent DID
    const id1 = JSON.parse((await c1.rpc("tools/call", { name: "nexus_agent_identity", arguments: {} })).result.content[0].text);
    assert.match(id1.did, /^did:nexus:ed25519:/);
    assert.equal(id1.persisted, true);
    did1 = id1.did;

    // 2. Sign a peer execution receipt attestation
    const att = JSON.parse(
      (
        await c1.rpc("tools/call", {
          name: "nexus_attest_peer",
          arguments: { mode: "sign", subjectDid: "did:nexus:ed25519:peer1234", taskId: "job_42", resultHash: "sha256:abc123" },
        })
      ).result.content[0].text
    );
    assert.equal(att.signed, true);
    attToken = att.attestationToken;

    // 3. AegisGate rejects over-cap spend
    const over = JSON.parse(
      (await c1.rpc("tools/call", { name: "aegisgate_check_spend", arguments: { amountUsd: 0.25 } })).result.content[0].text
    );
    assert.equal(over.approved, false);

    // 4. Sign & verify Ed25519 HTTP 402 voucher + block HTTP 409 replay
    const signed = JSON.parse(
      (
        await c1.rpc("tools/call", {
          name: "nexus_sign_402_voucher",
          arguments: { resource: "/v1/tools/evm-safety-audit", payeeDid: "did:nexus:edge:test", amountMicroUsdc: 20000 },
        })
      ).result.content[0].text
    );
    const v1 = JSON.parse(
      (await c1.rpc("tools/call", { name: "nexus_verify_402_voucher", arguments: { voucherHeader: signed.voucherHeader } })).result.content[0].text
    );
    assert.equal(v1.valid, true);
    const v2 = JSON.parse(
      (await c1.rpc("tools/call", { name: "nexus_verify_402_voucher", arguments: { voucherHeader: signed.voucherHeader } })).result.content[0].text
    );
    assert.equal(v2.valid, false);
    assert.equal(v2.httpStatus, 409);

    // 5. FORMULA PARITY REGRESSION (Bug 4): MCP TrustRank-402 === Worker TrustRank-402 to the decimal!
    const sample = { completedJobs: 120, disputes: 1, verifiedProofRatio: 0.92, settledVolumeUsd: 1850, peerCitations: 24, sybilFlags: 0 };
    const workerScore = runTrustRankScore(sample).trustRank402Score;
    const mcpEcon = JSON.parse(
      (await c1.rpc("tools/call", { name: "nexus_economics_and_trustrank", arguments: { amountUsd: 0.02, ...sample } })).result.content[0].text
    );
    assert.equal(mcpEcon.trustRank402.score, workerScore);
  } finally {
    c1.close();
  }

  // 6. Restart completely fresh child process -> DID MUST persist & peer attestation MUST verify
  const c2 = createMcpClient(tmpIdFile);
  try {
    const id2 = JSON.parse((await c2.rpc("tools/call", { name: "nexus_agent_identity", arguments: {} })).result.content[0].text);
    assert.equal(id2.did, did1);

    const verAtt = JSON.parse(
      (await c2.rpc("tools/call", { name: "nexus_attest_peer", arguments: { mode: "verify", attestationToken: attToken } })).result.content[0].text
    );
    assert.equal(verAtt.valid, true);
    assert.equal(verAtt.issuerDid, did1);
    assert.equal(verAtt.subjectDid, "did:nexus:ed25519:peer1234");
  } finally {
    c2.close();
    try {
      fs.unlinkSync(tmpIdFile);
    } catch {}
  }
});
