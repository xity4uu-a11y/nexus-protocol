import {
  computeStripeSavingsUsd,
  createIdentity,
  decodeVoucherHeader,
  encodeVoucherHeader,
  sign402Voucher,
  verify402VoucherLocally,
} from "./crypto.js";
import { NexusMcpStdioClient } from "./mcp-client.js";
import {
  BudgetExceededError,
  Http402RequiredError,
  NexusSdkError,
  VoucherRejectedError,
  type Cleared402Receipt,
  type Gate402Options,
  type Nexus402Challenge,
  type NexusClientOptions,
  type NexusIdentity,
  type PayOn402Options,
  type SignedNexus402Voucher,
  type VerificationTransport,
} from "./types.js";

function parseWwwAuthenticate402(header: string | null, fallbackResource = "/"): Nexus402Challenge | null {
  if (!header || !header.includes("Nexus402")) return null;
  const pick = (key: string): string => {
    const m = header.match(new RegExp(`${key}="([^"]+)"`));
    return m?.[1] ?? "";
  };
  const invoiceId = pick("invoiceId");
  const payeeDid = pick("payee");
  const amountMicroUsdc = Number(pick("amountMicroUsdc") || 0);
  const nonce = pick("nonce");
  if (!invoiceId || !payeeDid || !amountMicroUsdc || !nonce) return null;
  return {
    protocol: "nexus-a2a-402/v1",
    invoiceId,
    resource: fallbackResource,
    payeeDid,
    amountMicroUsdc,
    chain: pick("chain") || "base-sepolia",
    nonce,
    expiresAtEpoch: Number(pick("expiresAt") || 0) || undefined,
    wwwAuthenticateHeader: header,
  };
}

export class NexusClient {
  readonly routerUrl: string;
  readonly identity: NexusIdentity;
  readonly verifyVia: VerificationTransport;
  readonly mcpServerPath?: string;
  readonly apiKey?: string;
  readonly timeoutMs: number;

  private sessionSpentMicroUsdc = 0;
  private sessionStripeSavedUsd = 0;
  private paymentsCompleted = 0;

  constructor(options?: NexusClientOptions) {
    this.routerUrl = (
      options?.routerUrl ??
      process.env.NEXUS_ROUTER_URL ??
      "https://router.example.com"
    ).replace(/\/+$/, "");
    this.identity = createIdentity(options?.seedHex ?? process.env.NEXUS_AGENT_SEED_HEX);
    this.verifyVia = options?.verifyVia ?? "router";
    this.mcpServerPath = options?.mcpServerPath ?? process.env.NEXUS_MCP_SERVER_PATH;
    this.apiKey = options?.apiKey ?? process.env.NEXUS_API_KEY;
    this.timeoutMs = options?.timeoutMs ?? 15_000;
  }

  get spendStats(): {
    payerDid: string;
    paymentsCompleted: number;
    sessionSpentUsd: number;
    sessionStripeSavedUsd: number;
  } {
    return {
      payerDid: this.identity.did,
      paymentsCompleted: this.paymentsCompleted,
      sessionSpentUsd: Number((this.sessionSpentMicroUsdc / 1_000_000).toFixed(6)),
      sessionStripeSavedUsd: Number(this.sessionStripeSavedUsd.toFixed(6)),
    };
  }

  private getMcpClient(): NexusMcpStdioClient {
    if (!this.mcpServerPath) {
      throw new NexusSdkError(
        "MCP_PATH_REQUIRED",
        'Set mcpServerPath (or NEXUS_MCP_SERVER_PATH) when using verifyVia: "mcp".'
      );
    }
    return new NexusMcpStdioClient({
      serverPath: this.mcpServerPath,
      routerUrl: this.routerUrl,
      timeoutMs: this.timeoutMs,
    });
  }

  /**
   * Requests an official HTTP 402 machine invoice from Nexus Router (or via Nexus MCP).
   */
  async issueChallenge(params: {
    resource: string;
    priceUsd: number;
    payeeDid?: string;
    memo?: string;
    via?: VerificationTransport;
  }): Promise<Nexus402Challenge> {
    const mode = params.via ?? this.verifyVia;
    if (mode === "mcp") {
      const out = await this.getMcpClient().callTool("nexus_http402_invoice", {
        resource: params.resource,
        amountUsd: params.priceUsd,
        payeeDid: params.payeeDid ?? this.identity.did,
        memo: params.memo,
      });
      return out.data as unknown as Nexus402Challenge;
    }

    const res = await fetch(`${this.routerUrl}/api/clearing/402/challenge`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.apiKey ? { "X-API-Key": this.apiKey } : {}),
      },
      body: JSON.stringify({
        resource: params.resource,
        amountMicroUsdc: Math.max(100, Math.round(params.priceUsd * 1_000_000)),
        payeeDid: params.payeeDid ?? this.identity.did,
        memo: params.memo,
      }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const data = (await res.json()) as Nexus402Challenge & { error?: string };
    if (res.status !== 402 && !res.ok) {
      throw new NexusSdkError("CHALLENGE_FAILED", data.error || `HTTP ${res.status}`, res.status);
    }
    return data;
  }

  /**
   * Verifies & atomically settles a signed Ed25519 HTTP 402 voucher via Nexus Router or Nexus MCP.
   */
  async verifyAndClearVoucher(
    voucher: SignedNexus402Voucher,
    opts?: { via?: VerificationTransport; memo?: string }
  ): Promise<Cleared402Receipt> {
    if (!verify402VoucherLocally(voucher)) {
      throw new VoucherRejectedError("Local Ed25519 signature verification failed on HTTP 402 voucher.", 403);
    }
    const mode = opts?.via ?? this.verifyVia;
    if (mode === "mcp") {
      const out = await this.getMcpClient().callTool("nexus_verify_402_voucher", {
        voucher,
        memo: opts?.memo,
      });
      if (out.httpStatus !== 200) {
        throw new VoucherRejectedError(
          String(out.data?.error ?? `MCP voucher clearing failed (HTTP ${out.httpStatus})`),
          out.httpStatus
        );
      }
      return out.data as unknown as Cleared402Receipt;
    }

    const res = await fetch(`${this.routerUrl}/api/clearing/402/pay`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.apiKey ? { "X-API-Key": this.apiKey } : {}),
      },
      body: JSON.stringify({ voucher, memo: opts?.memo }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const data = (await res.json()) as Cleared402Receipt & { error?: string };
    if (!res.ok) {
      throw new VoucherRejectedError(data.error || `Clearinghouse rejected voucher (HTTP ${res.status})`, res.status);
    }
    return data;
  }

  /**
   * Signs an HTTP 402 challenge after enforcing strict per-call & session USD budget caps.
   */
  signChallengeWithinBudget(challenge: Nexus402Challenge, opts: PayOn402Options): SignedNexus402Voucher {
    const requestedUsd = challenge.amountMicroUsdc / 1_000_000;
    if (requestedUsd > opts.maxCostUsd + 1e-12) {
      throw new BudgetExceededError(requestedUsd, opts.maxCostUsd, "call");
    }
    const projectedSessionUsd = (this.sessionSpentMicroUsdc + challenge.amountMicroUsdc) / 1_000_000;
    if (opts.maxSessionUsd !== undefined && projectedSessionUsd > opts.maxSessionUsd + 1e-12) {
      throw new BudgetExceededError(projectedSessionUsd, opts.maxSessionUsd, "session");
    }
    return sign402Voucher(this.identity, challenge);
  }

  /**
   * 3-Line Buyer Wrapper (TypeScript equivalent of Python `@nexus.pay_on_402(max_cost_usd=0.05)`):
   * Wraps ANY async function that calls a paid API or throws `Http402RequiredError` / returns HTTP 402 Response.
   * Automatically intercepts HTTP 402, enforces `maxCostUsd`, signs a real Ed25519 voucher,
   * attaches `X-Nexus-402-Voucher`, and retries to seamlessly return the paid response.
   */
  payOn402<TArgs extends unknown[], TResult>(
    fn: (...args: [...TArgs, paymentHeaders: Record<string, string>]) => Promise<TResult>,
    options: PayOn402Options
  ): (...args: TArgs) => Promise<TResult> {
    return async (...args: TArgs): Promise<TResult> => {
      try {
        const first = await fn(...args, {});
        if (first instanceof Response && first.status === 402) {
          const challenge = await this.extractChallengeFromResponse(first);
          const headers = await this.buildPaymentHeaders(challenge, options);
          return fn(...args, headers);
        }
        return first;
      } catch (err) {
        if (err instanceof Http402RequiredError) {
          const headers = await this.buildPaymentHeaders(err.challenge, options);
          return fn(...args, headers);
        }
        throw err;
      }
    };
  }

  private async extractChallengeFromResponse(res: Response): Promise<Nexus402Challenge> {
    const text = await res.text();
    try {
      const parsed = JSON.parse(text) as Partial<Nexus402Challenge>;
      if (parsed.invoiceId && parsed.payeeDid && parsed.amountMicroUsdc && parsed.nonce) {
        return {
          protocol: "nexus-a2a-402/v1",
          invoiceId: parsed.invoiceId,
          resource: parsed.resource ?? "/",
          payeeDid: parsed.payeeDid,
          amountMicroUsdc: Number(parsed.amountMicroUsdc),
          nonce: parsed.nonce,
          chain: parsed.chain,
          memo: parsed.memo,
        };
      }
    } catch {
      // fall through to WWW-Authenticate parsing
    }
    const fromHeader = parseWwwAuthenticate402(res.headers.get("www-authenticate"));
    if (fromHeader) return fromHeader;
    throw new NexusSdkError("MALFORMED_402", "Received HTTP 402 without a valid Nexus402 challenge payload.", 402);
  }

  private async buildPaymentHeaders(
    challenge: Nexus402Challenge,
    options: PayOn402Options
  ): Promise<Record<string, string>> {
    const voucher = this.signChallengeWithinBudget(challenge, options);
    if (options.preClear) {
      await this.verifyAndClearVoucher(voucher);
    }
    const amountUsd = challenge.amountMicroUsdc / 1_000_000;
    const stripeFeeSavedUsd = computeStripeSavingsUsd(amountUsd);
    this.sessionSpentMicroUsdc += challenge.amountMicroUsdc;
    this.sessionStripeSavedUsd += stripeFeeSavedUsd;
    this.paymentsCompleted += 1;

    options.onPayment?.({
      invoiceId: challenge.invoiceId,
      resource: challenge.resource,
      amountUsd,
      payeeDid: challenge.payeeDid,
      voucher,
      stripeFeeSavedUsd,
    });

    return {
      "X-Nexus-402-Voucher": encodeVoucherHeader(voucher),
      "X-Nexus-402-Invoice": challenge.invoiceId,
    };
  }

  /**
   * Drop-in `fetch()` replacement that transparently handles HTTP 402 challenges within `maxCostUsd`.
   */
  async fetch402(url: string, options: PayOn402Options & { init?: RequestInit }): Promise<Response> {
    const wrapped = this.payOn402(
      async (targetUrl: string, init: RequestInit | undefined, paymentHeaders: Record<string, string>) => {
        const merged = new Headers(init?.headers);
        for (const [k, v] of Object.entries(paymentHeaders)) merged.set(k, v);
        return fetch(targetUrl, {
          ...init,
          headers: merged,
          signal: init?.signal ?? AbortSignal.timeout(this.timeoutMs),
        });
      },
      options
    );
    return wrapped(url, options.init);
  }

  /**
   * Convenience JSON helper: auto-pays HTTP 402 (if <= maxCostUsd) and returns parsed JSON.
   */
  async fetchJson<T = unknown>(url: string, options: PayOn402Options & { init?: RequestInit }): Promise<T> {
    const res = await this.fetch402(url, options);
    if (!res.ok) {
      const txt = await res.text();
      throw new NexusSdkError("HTTP_ERROR", txt || `HTTP ${res.status}`, res.status);
    }
    return (await res.json()) as T;
  }

  /**
   * Seller-Side 3-Line Paywall Gate (works in Node HTTP, Express, Fastify, Next.js Route Handlers):
   *  - If request lacks `X-Nexus-402-Voucher`, returns `{ allowed: false, status: 402, headers, body: challenge }`
   *  - If header is present, verifies & clears the voucher through Nexus Router OR Nexus MCP, returning `{ allowed: true, receipt }`!
   */
  gate402(options: Gate402Options) {
    return async (
      incomingHeaders: Record<string, string | string[] | undefined>
    ): Promise<
      | { allowed: true; receipt: Cleared402Receipt }
      | { allowed: false; status: 402 | 403 | 409; headers: Record<string, string>; body: unknown }
    > => {
      const rawHeader =
        incomingHeaders["x-nexus-402-voucher"] ??
        incomingHeaders["X-Nexus-402-Voucher"];
      const voucherHeader = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;

      if (!voucherHeader) {
        const challenge = await this.issueChallenge({
          resource: options.resource,
          priceUsd: options.priceUsd,
          payeeDid: this.identity.did,
          memo: options.memo,
          via: options.verifyVia ?? this.verifyVia,
        });
        return {
          allowed: false,
          status: 402,
          headers: {
            "WWW-Authenticate": challenge.wwwAuthenticateHeader ?? "",
            "X-Nexus-402-Invoice": challenge.invoiceId,
          },
          body: challenge,
        };
      }

      try {
        const voucher = decodeVoucherHeader(voucherHeader);
        const minMicro = Math.max(100, Math.round(options.priceUsd * 1_000_000));
        if (voucher.amountMicroUsdc < minMicro) {
          throw new VoucherRejectedError(
            `Underpaid voucher: got ${voucher.amountMicroUsdc} micro-USDC, required ${minMicro}.`,
            403
          );
        }
        const receipt = await this.verifyAndClearVoucher(voucher, {
          via: options.verifyVia ?? this.verifyVia,
          memo: options.memo,
        });
        return { allowed: true, receipt };
      } catch (err) {
        const status = err instanceof VoucherRejectedError && err.status === 409 ? 409 : 403;
        return {
          allowed: false,
          status,
          headers: {},
          body: { error: err instanceof Error ? err.message : "Invalid HTTP 402 voucher" },
        };
      }
    };
  }
}
