import test from "node:test";
import assert from "node:assert/strict";
import worker, { isBlockedHost, runEvmSafetyAudit, runTrustRankScore } from "../src/worker.mjs";

const TEST_PAY_TO = "0x1111111111111111111111111111111111111111";
const TEST_PAYEE_DID = `did:nexus:edge:${TEST_PAY_TO.slice(0, 10)}`;

async function makeKeypair() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { kp, publicKeyHex: Buffer.from(rawPub).toString("hex") };
}

async function makeSignedVoucher(kp, publicKeyHex, resource, amountMicroUsdc, { nonce, payeeDid = TEST_PAYEE_DID, protocol = "nexus-a2a-402/v1" } = {}) {
  const n = nonce || `n_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const expiresAtEpoch = Math.floor(Date.now() / 1000) + 300;
  const voucher = {
    protocol,
    invoiceId: `inv_${n}`,
    resource,
    payerDid: `did:nexus:ed25519:${publicKeyHex.slice(0, 16)}`,
    payeeDid,
    amountMicroUsdc,
    nonce: n,
    expiresAtEpoch,
    publicKeyHex,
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
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", kp.privateKey, new TextEncoder().encode(payload)));
  voucher.signatureHex = Buffer.from(sig).toString("hex");
  return Buffer.from(JSON.stringify(voucher)).toString("base64url");
}

test("SECURITY REGRESSION (Bug 1): untrusted self-signed Ed25519 voucher is REJECTED with HTTP 403", async () => {
  const attacker = await makeKeypair();
  const header = await makeSignedVoucher(attacker.kp, attacker.publicKeyHex, "/v1/tools/evm-safety-audit", 10000);
  const res = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": header },
      body: JSON.stringify({ source: "contract A {}" }),
    }),
    { PAY_TO_ADDRESS: TEST_PAY_TO }
  );
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.match(body.error, /Untrusted voucher signer/i);
});

test("SECURITY REGRESSION (Bug 2): isBlockedHost blocks decimal, octal, IPv6-mapped & nip.io SSRF tricks", () => {
  assert.equal(isBlockedHost("127.0.0.1"), true);
  assert.equal(isBlockedHost("2852039166"), true); // decimal 169.254.169.254
  assert.equal(isBlockedHost("0x7f000001"), true); // hex loopback
  assert.equal(isBlockedHost("0251.0376.0376.0376"), true); // octal metadata IP
  assert.equal(isBlockedHost("[::ffff:169.254.169.254]"), true);
  assert.equal(isBlockedHost("169.254.169.254.nip.io"), true);
  assert.equal(isBlockedHost("xity4uu-a11y.github.io"), false);
});

test("SECURITY REGRESSION (Bug 3): /health does NOT leak internal nonce cache count", async () => {
  const res = await worker.fetch(new Request("https://nexus.workers.dev/health"), {});
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal("settledNoncesInIsolate" in body, false);
});

test("QUALITY REGRESSION: EVM safety audit strips comments/NatSpec so docs don't false-positive", () => {
  const safeDoc = runEvmSafetyAudit({
    source: "// Note: we never use selfdestruct(owner) or tx.origin here\ncontract Clean { function ok() external pure returns (uint256) { return 1; } }",
  });
  assert.equal(safeDoc.verdict, "PASS");
  assert.equal(safeDoc.findingCount, 0);

  const realRisk = runEvmSafetyAudit({
    source: "contract Bad { function nuke() public { require(tx.origin == owner); selfdestruct(payable(owner)); } }",
  });
  assert.equal(realRisk.verdict, "HIGH_RISK");
});

test("Allowlisted clearinghouse Ed25519 voucher clears HTTP 200 & blocks replay with HTTP 409", async () => {
  const clearing = await makeKeypair();
  const env = { PAY_TO_ADDRESS: TEST_PAY_TO, TRUSTED_CLEARING_PUBKEYS: clearing.publicKeyHex };
  const header = await makeSignedVoucher(clearing.kp, clearing.publicKeyHex, "/v1/tools/trustrank-score", 2000, { nonce: "n_allow_replay_1" });

  const r1 = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/trustrank-score", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": header },
      body: JSON.stringify({ completedJobs: 120, disputes: 0, verifiedProofRatio: 0.98, settledVolumeUsd: 2500, peerCitations: 45, sybilFlags: 0 }),
    }),
    env
  );
  assert.equal(r1.status, 200);
  const out1 = await r1.json();
  assert.equal(out1.data.attestationMode, "stateless-formula-calculator");
  assert.equal(out1.data.tier, "VERIFIED_INSTITUTIONAL");

  // Replay must return HTTP 409
  const r2 = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/trustrank-score", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": header },
      body: JSON.stringify({ completedJobs: 10 }),
    }),
    env
  );
  assert.equal(r2.status, 409);
});

test("Unpaid POST returns HTTP 402 & /.well-known/x402.json exposes Bazaar manifest", async () => {
  const m = await worker.fetch(new Request("https://nexus.workers.dev/.well-known/x402.json"), {});
  assert.equal(m.status, 200);
  const mBody = await m.json();
  assert.equal(mBody.services[0].extensions.bazaar.discoverable, true);

  const unpaid = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "contract A {}" }),
    }),
    { PAY_TO_ADDRESS: TEST_PAY_TO }
  );
  assert.equal(unpaid.status, 402);
});

test("SECURITY REGRESSION (Pillar 3): oversized payload returns HTTP 413 & per-IP flood returns HTTP 429", async () => {
  const bigRes = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": "999999", "CF-Connecting-IP": "198.51.100.10" },
      body: "{}",
    }),
    { PAY_TO_ADDRESS: TEST_PAY_TO }
  );
  assert.equal(bigRes.status, 413);

  const envTight = { PAY_TO_ADDRESS: TEST_PAY_TO, RATE_LIMIT_PER_MIN: "2" };
  for (let i = 0; i < 2; i++) {
    const ok = await worker.fetch(
      new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.99" },
        body: JSON.stringify({ source: "contract A {}" }),
      }),
      envTight
    );
    assert.equal(ok.status, 402);
  }
  const throttled = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.99" },
      body: JSON.stringify({ source: "contract A {}" }),
    }),
    envTight
  );
  assert.equal(throttled.status, 429);
  assert.ok(throttled.headers.get("Retry-After"));
});
