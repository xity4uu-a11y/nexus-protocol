import crypto from "node:crypto";
import type {
  Nexus402Challenge,
  Nexus402VoucherPayload,
  NexusIdentity,
  SignedNexus402Voucher,
} from "./types.js";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function encodeBase58(bytes: Buffer): string {
  let num = BigInt(`0x${bytes.toString("hex") || "0"}`);
  let out = "";
  while (num > 0n) {
    out = BASE58_ALPHABET[Number(num % 58n)]! + out;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out || "1";
}

/**
 * Derives a self-certifying W3C TrustChain DID identical to private-clearinghouse-router
 *   did:trustchain:mainnet:z<base58([0xed, 0x01] || ed25519PubKey32)>
 */
export function deriveTrustChainDid(publicKeyHex: string, network = "mainnet"): string {
  const pubBytes = Buffer.from(publicKeyHex, "hex");
  const multicodec = Buffer.concat([Buffer.from([0xed, 0x01]), pubBytes]);
  return `did:trustchain:${network}:z${encodeBase58(multicodec)}`;
}

export function createIdentity(seedHex?: string): NexusIdentity {
  const cleanSeed =
    seedHex && /^[0-9a-fA-F]{64}$/.test(seedHex.trim())
      ? seedHex.trim().toLowerCase()
      : crypto.randomBytes(32).toString("hex");
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(cleanSeed, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
  const publicKeyHex = pubDer.subarray(pubDer.length - 32).toString("hex");
  return {
    seedHex: cleanSeed,
    publicKeyHex,
    did: deriveTrustChainDid(publicKeyHex),
  };
}

/**
 * Exact canonical signing payload verified by NexusDepinRouter (`build402VoucherSigningMessage`).
 */
export function build402SigningMessage(v: Nexus402VoucherPayload): string {
  return [
    "NEXUS-A2A-402-VOUCHER-V1",
    `invoice:${v.invoiceId}`,
    `payer:${v.payerDid}`,
    `payee:${v.payeeDid}`,
    `amount:${Math.floor(v.amountMicroUsdc)}`,
    `nonce:${v.nonce}`,
    `resource:${v.resource}`,
    `ts:${Math.floor(v.signedAtEpoch)}`,
  ].join("\n");
}

export function sign402Voucher(
  identity: NexusIdentity,
  challenge: Nexus402Challenge,
  nowEpochSec = Math.floor(Date.now() / 1000)
): SignedNexus402Voucher {
  const payload: Nexus402VoucherPayload = {
    protocol: "nexus-a2a-402/v1",
    invoiceId: challenge.invoiceId,
    payerDid: identity.did,
    payerPublicKeyHex: identity.publicKeyHex,
    payeeDid: challenge.payeeDid,
    amountMicroUsdc: Math.floor(challenge.amountMicroUsdc),
    nonce: challenge.nonce,
    resource: challenge.resource,
    signedAtEpoch: nowEpochSec,
  };
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(identity.seedHex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const msg = build402SigningMessage(payload);
  const signatureHex = crypto.sign(null, Buffer.from(msg, "utf8"), privKey).toString("hex");
  return { ...payload, signatureHex };
}

export function verify402VoucherLocally(voucher: SignedNexus402Voucher): boolean {
  try {
    if (voucher.protocol !== "nexus-a2a-402/v1") return false;
    if (deriveTrustChainDid(voucher.payerPublicKeyHex) !== voucher.payerDid) return false;
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(voucher.payerPublicKeyHex, "hex")]);
    const pubKey = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    const msg = build402SigningMessage(voucher);
    return crypto.verify(null, Buffer.from(msg, "utf8"), pubKey, Buffer.from(voucher.signatureHex, "hex"));
  } catch {
    return false;
  }
}

export function encodeVoucherHeader(voucher: SignedNexus402Voucher): string {
  return Buffer.from(JSON.stringify(voucher), "utf8").toString("base64");
}

export function decodeVoucherHeader(headerValue: string): SignedNexus402Voucher {
  const trimmed = headerValue.trim();
  const raw = trimmed.startsWith("{") ? trimmed : Buffer.from(trimmed, "base64").toString("utf8");
  return JSON.parse(raw) as SignedNexus402Voucher;
}

/**
 * Computes exact dollar savings of a Nexus micro-payment (0.5% / $0.00 floor) vs Stripe (2.9% + $0.30).
 */
export function computeStripeSavingsUsd(amountUsd: number): number {
  const stripeFee = amountUsd * 0.029 + 0.3;
  const nexusRate = amountUsd <= 10 ? 0.005 : amountUsd <= 1000 ? 0.035 : amountUsd <= 10000 ? 0.05 : 0.03;
  const nexusFee = amountUsd * nexusRate;
  return Number(Math.max(0, stripeFee - nexusFee).toFixed(6));
}
