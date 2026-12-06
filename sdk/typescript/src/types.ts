export interface NexusIdentity {
  seedHex: string;
  publicKeyHex: string;
  did: string;
}

export interface Nexus402Challenge {
  protocol: "nexus-a2a-402/v1";
  invoiceId: string;
  resource: string;
  memo?: string;
  payeeDid: string;
  payeeWallet?: string;
  amountMicroUsdc: number;
  chain?: string;
  usdcTokenAddress?: string;
  clearinghouseContract?: string;
  nonce: string;
  issuedAtEpoch?: number;
  expiresAtEpoch?: number;
  wwwAuthenticateHeader?: string;
}

export interface Nexus402VoucherPayload {
  protocol: "nexus-a2a-402/v1";
  invoiceId: string;
  payerDid: string;
  payerPublicKeyHex: string;
  payeeDid: string;
  amountMicroUsdc: number;
  nonce: string;
  resource: string;
  signedAtEpoch: number;
}

export interface SignedNexus402Voucher extends Nexus402VoucherPayload {
  signatureHex: string;
}

export interface Cleared402Receipt {
  voucherId: string;
  voucherHash: string;
  invoiceId: string;
  resource: string;
  payerDid: string;
  payeeDid: string;
  grossAmountMicroUsdc: number;
  clearedAt: string;
  signatureHex: string;
  feeBreakdown?: {
    tier: string;
    feeBps: number;
    grossAmountMicroUsdc: number;
    totalProtocolFeeMicroUsdc: number;
    netPayeeMicroUsdc: number;
  };
}

export type VerificationTransport = "router" | "mcp";

export interface NexusClientOptions {
  /** Base URL of your Nexus Router (default: NEXUS_ROUTER_URL env or https://router.example.com) */
  routerUrl?: string;
  /** Optional 64-hex Ed25519 private seed (auto-generated ephemerally if omitted) */
  seedHex?: string;
  /** Default verification transport for server gates & settlement: "router" (HTTP) or "mcp" (Stdio JSON-RPC 2.0) */
  verifyVia?: VerificationTransport;
  /** Path to nexus-mcp-server when using verifyVia: "mcp" */
  mcpServerPath?: string;
  /** Optional scoped Nexus API key (nx_live_...) */
  apiKey?: string;
  /** Default request timeout in milliseconds (default: 15000) */
  timeoutMs?: number;
}

export interface PayOn402Options {
  /** Hard per-call spend cap in USD (e.g. 0.05 = 5 cents). Rejects automatically if invoice exceeds cap. */
  maxCostUsd: number;
  /** Optional cumulative session spend cap in USD across all calls made through this client */
  maxSessionUsd?: number;
  /** Pre-clear the signed voucher through Nexus Router/MCP before retrying the seller API (default: false) */
  preClear?: boolean;
  /** Optional callback fired every time an HTTP 402 voucher is signed & accepted */
  onPayment?: (event: {
    invoiceId: string;
    resource: string;
    amountUsd: number;
    payeeDid: string;
    voucher: SignedNexus402Voucher;
    stripeFeeSavedUsd: number;
  }) => void;
}

export interface Gate402Options {
  /** Price per API call in USD (e.g., 0.02 = $0.02 USDC = 20,000 micro-USDC) */
  priceUsd: number;
  /** Logical resource path shown in the HTTP 402 invoice */
  resource: string;
  /** Optional invoice memo */
  memo?: string;
  /** Verify incoming X-Nexus-402-Voucher via "router" HTTP or "mcp" Stdio JSON-RPC 2.0 */
  verifyVia?: VerificationTransport;
}

export class NexusSdkError extends Error {
  readonly code: string;
  readonly status?: number;
  constructor(code: string, message: string, status?: number) {
    super(message);
    this.name = "NexusSdkError";
    this.code = code;
    this.status = status;
  }
}

export class BudgetExceededError extends NexusSdkError {
  readonly requestedUsd: number;
  readonly maxAllowedUsd: number;
  constructor(requestedUsd: number, maxAllowedUsd: number, scope: "call" | "session" = "call") {
    super(
      "BUDGET_EXCEEDED",
      `HTTP 402 invoice ($${requestedUsd.toFixed(6)} USDC) exceeds ${scope} budget cap ($${maxAllowedUsd.toFixed(6)} USDC).`,
      402
    );
    this.name = "BudgetExceededError";
    this.requestedUsd = requestedUsd;
    this.maxAllowedUsd = maxAllowedUsd;
  }
}

export class VoucherRejectedError extends NexusSdkError {
  constructor(message: string, status = 403) {
    super("VOUCHER_REJECTED", message, status);
    this.name = "VoucherRejectedError";
  }
}

export class Http402RequiredError extends NexusSdkError {
  readonly challenge: Nexus402Challenge;
  constructor(challenge: Nexus402Challenge) {
    super(
      "HTTP_402_REQUIRED",
      `Payment Required: $${(challenge.amountMicroUsdc / 1_000_000).toFixed(6)} USDC for ${challenge.resource}`,
      402
    );
    this.name = "Http402RequiredError";
    this.challenge = challenge;
  }
}
