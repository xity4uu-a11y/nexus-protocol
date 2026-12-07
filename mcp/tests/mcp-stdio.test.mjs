import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, "../bin/nexus-agent-mcp.mjs");

function createMcpClient() {
  const child = spawn(process.execPath, [BIN], {
    env: {
      ...process.env,
      AEGISGATE_MAX_CALL_USD: "0.05",
      AEGISGATE_MAX_SESSION_USD: "0.08",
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

test("nexus-agent-mcp full stdio JSON-RPC E2E: initialize, tools/list, AegisGate cap, Ed25519 sign/verify & HTTP 409 replay lock", async () => {
  const client = createMcpClient();
  try {
    const init = await client.rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } });
    assert.equal(init.result.serverInfo.name, "nexus-agent-mcp");

    const listed = await client.rpc("tools/list");
    assert.equal(listed.result.tools.length, 4);

    // 1. AegisGate rejects charge over $0.05 cap
    const overCap = await client.rpc("tools/call", {
      name: "aegisgate_check_spend",
      arguments: { amountUsd: 0.25, resource: "/v1/expensive" },
    });
    const overParsed = JSON.parse(overCap.result.content[0].text);
    assert.equal(overParsed.approved, false);
    assert.match(overParsed.reason, /AEGISGATE_CALL_CAP_EXCEEDED/);

    // 2. Sign valid $0.02 Ed25519 HTTP 402 voucher
    const signed = await client.rpc("tools/call", {
      name: "nexus_sign_402_voucher",
      arguments: { resource: "/v1/tools/evm-safety-audit", payeeDid: "did:nexus:edge:test", amountMicroUsdc: 20000 },
    });
    assert.equal(signed.result.isError, false);
    const signedData = JSON.parse(signed.result.content[0].text);
    assert.equal(signedData.signed, true);
    assert.ok(signedData.voucherHeader.length > 40);

    // 3. Verify voucher passes first time
    const v1 = await client.rpc("tools/call", {
      name: "nexus_verify_402_voucher",
      arguments: { voucherHeader: signedData.voucherHeader, expectedResource: "/v1/tools/evm-safety-audit" },
    });
    assert.equal(JSON.parse(v1.result.content[0].text).valid, true);

    // 4. Replay exact same voucher -> blocked with HTTP 409
    const v2 = await client.rpc("tools/call", {
      name: "nexus_verify_402_voucher",
      arguments: { voucherHeader: signedData.voucherHeader, expectedResource: "/v1/tools/evm-safety-audit" },
    });
    const v2Data = JSON.parse(v2.result.content[0].text);
    assert.equal(v2Data.valid, false);
    assert.equal(v2Data.httpStatus, 409);

    // 5. Economics + TrustRank-402 calculator
    const econ = await client.rpc("tools/call", {
      name: "nexus_economics_and_trustrank",
      arguments: { amountUsd: 0.02, monthlyCalls: 10000, completedJobs: 80, disputes: 0, verifiedProofRatio: 0.95, sybilFlags: 0 },
    });
    const econData = JSON.parse(econ.result.content[0].text);
    assert.ok(econData.feeReductionSelfServePct > 99.8);
    assert.ok(econData.trustRank402.score > 80);
  } finally {
    client.close();
  }
});
