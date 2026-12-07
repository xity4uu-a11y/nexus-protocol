import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.mjs";

async function makeSignedVoucher(resource, amountMicroUsdc, nonce = `n_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`) {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const publicKeyHex = Buffer.from(rawPub).toString("hex");
  const expiresAtEpoch = Math.floor(Date.now() / 1000) + 300;
  const voucher = {
    protocol: "nexus-a2a-402/v1",
    invoiceId: `inv_${nonce}`,
    resource,
    payerDid: `did:nexus:ed25519:${publicKeyHex.slice(0, 16)}`,
    payeeDid: "did:nexus:edge:0x00000000",
    amountMicroUsdc,
    nonce,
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

test("GET /.well-known/x402.json exposes Bazaar discoverable manifest", async () => {
  const res = await worker.fetch(new Request("https://nexus.workers.dev/.well-known/x402.json"), {});
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.x402Version, 2);
  assert.equal(body.services.length, 3);
  assert.equal(body.services[0].extensions.bazaar.discoverable, true);
});

test("Unpaid POST /v1/tools/evm-safety-audit returns HTTP 402 with Nexus402 + x402 challenge", async () => {
  const res = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "contract A {}" }),
    }),
    {}
  );
  assert.equal(res.status, 402);
  assert.match(res.headers.get("WWW-Authenticate") || "", /Nexus402/);
  const body = await res.json();
  assert.equal(body.amountMicroUsdc, 10000);
});

test("Paid EVM safety audit detects selfdestruct & tx.origin AND blocks replay (HTTP 409)", async () => {
  const header = await makeSignedVoucher("/v1/tools/evm-safety-audit", 10000, "nonce_evm_replay_1");
  const req1 = new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": header },
    body: JSON.stringify({
      source: "contract Risk { function kill() public { require(tx.origin == owner); selfdestruct(payable(owner)); } }",
    }),
  });
  const res1 = await worker.fetch(req1, {});
  assert.equal(res1.status, 200);
  const out1 = await res1.json();
  assert.equal(out1.ok, true);
  assert.equal(out1.data.verdict, "HIGH_RISK");
  assert.ok(out1.data.riskScore >= 50);
  assert.ok(out1.receipt.savedVsStripeUsd > 0.29);

  // Replay exact same signed voucher -> AegisGate must block with HTTP 409
  const req2 = new Request("https://nexus.workers.dev/v1/tools/evm-safety-audit", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": header },
    body: JSON.stringify({ source: "contract Safe {}" }),
  });
  const res2 = await worker.fetch(req2, {});
  assert.equal(res2.status, 409);
});

test("Paid Web-to-Markdown extracts clean markdown & blocks SSRF private IPs", async () => {
  const h1 = await makeSignedVoucher("/v1/tools/web-to-markdown", 5000);
  const res1 = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/web-to-markdown", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": h1 },
      body: JSON.stringify({
        html: "<html><head><title>Nexus Test</title><script>evil()</script></head><body><h1>Hello Agent</h1><p>Sub-cent clearing.</p></body></html>",
      }),
    }),
    {}
  );
  assert.equal(res1.status, 200);
  const out1 = await res1.json();
  assert.equal(out1.data.title, "Nexus Test");
  assert.match(out1.data.markdown, /# Hello Agent/);
  assert.doesNotMatch(out1.data.markdown, /evil/);

  // SSRF test against 127.0.0.1
  const h2 = await makeSignedVoucher("/v1/tools/web-to-markdown", 5000);
  const res2 = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/web-to-markdown", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": h2 },
      body: JSON.stringify({ url: "http://127.0.0.1:8080/secret" }),
    }),
    {}
  );
  assert.equal(res2.status, 400);
  const out2 = await res2.json();
  assert.match(out2.error, /SSRF/i);
});

test("Paid TrustRank-402 rewards honest agents and penalizes Sybil bots by -95%", async () => {
  const hGood = await makeSignedVoucher("/v1/tools/trustrank-score", 2000);
  const rGood = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/trustrank-score", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": hGood },
      body: JSON.stringify({
        completedJobs: 120,
        disputes: 0,
        verifiedProofRatio: 0.98,
        settledVolumeUsd: 2500,
        peerCitations: 45,
        sybilFlags: 0,
      }),
    }),
    {}
  );
  assert.equal(rGood.status, 200);
  const good = await rGood.json();
  assert.equal(good.data.tier, "VERIFIED_INSTITUTIONAL");
  assert.ok(good.data.trustRank402Score > 80);

  const hSybil = await makeSignedVoucher("/v1/tools/trustrank-score", 2000);
  const rSybil = await worker.fetch(
    new Request("https://nexus.workers.dev/v1/tools/trustrank-score", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nexus-402-Voucher": hSybil },
      body: JSON.stringify({
        completedJobs: 120,
        disputes: 0,
        verifiedProofRatio: 0.98,
        settledVolumeUsd: 2500,
        peerCitations: 45,
        sybilFlags: 2,
      }),
    }),
    {}
  );
  assert.equal(rSybil.status, 200);
  const sybil = await rSybil.json();
  assert.equal(sybil.data.tier, "SYBIL_QUARANTINED");
  assert.ok(sybil.data.trustRank402Score < 5);
});
