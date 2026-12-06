"""
Nexus Agent SDK — 3-Line HTTP 402 + Multi-Chain USDC + MCP Wrapper for Python AI Agents.

Core Decorators:
  - `@nexus.pay_on_402(max_cost_usd=0.05)` : Buyer-side decorator (sync & async) that intercepts
    HTTP 402 challenges, enforces budget caps, signs an Ed25519 voucher, optionally verifies via
    Nexus MCP/Router, injects `X-Nexus-402-Voucher`, and retries automatically.
  - `@nexus.require_402(price_usd=0.02, resource="/api/alpha")` : Seller-side paywall decorator
    that emits HTTP 402 invoices and verifies incoming vouchers through Nexus MCP or Router.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from .crypto import (
    NexusIdentity,
    compute_stripe_savings_usd,
    create_identity,
    decode_voucher_header,
    encode_voucher_header,
    sign_402_voucher,
    verify_402_voucher_locally,
)
from .mcp_client import NexusMcpStdioClient

_active_payment_headers: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "nexus_active_payment_headers", default=None
)


class NexusSdkError(Exception):
    def __init__(self, code: str, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class BudgetExceededError(NexusSdkError):
    def __init__(self, requested_usd: float, max_allowed_usd: float, scope: str = "call") -> None:
        super().__init__(
            "BUDGET_EXCEEDED",
            f"HTTP 402 invoice (${requested_usd:.6f} USDC) exceeds {scope} budget cap (${max_allowed_usd:.6f} USDC).",
            402,
        )
        self.requested_usd = requested_usd
        self.max_allowed_usd = max_allowed_usd


class VoucherRejectedError(NexusSdkError):
    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__("VOUCHER_REJECTED", message, status)


class Http402RequiredError(NexusSdkError):
    def __init__(self, challenge: dict[str, Any]) -> None:
        usd = int(challenge.get("amountMicroUsdc", 0)) / 1_000_000
        super().__init__(
            "HTTP_402_REQUIRED",
            f"Payment Required: ${usd:.6f} USDC for {challenge.get('resource', '/')}",
            402,
        )
        self.challenge = challenge


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    text: str

    def json(self) -> Any:
        return json.loads(self.text)


def _parse_www_authenticate_402(header: str | None, fallback_resource: str = "/") -> dict[str, Any] | None:
    if not header or "Nexus402" not in header:
        return None

    def pick(key: str) -> str:
        m = re.search(rf'{key}="([^"]+)"', header)
        return m.group(1) if m else ""

    invoice_id = pick("invoiceId")
    payee = pick("payee")
    amt = int(pick("amountMicroUsdc") or "0")
    nonce = pick("nonce")
    if not (invoice_id and payee and amt and nonce):
        return None
    return {
        "protocol": "nexus-a2a-402/v1",
        "invoiceId": invoice_id,
        "resource": fallback_resource,
        "payeeDid": payee,
        "amountMicroUsdc": amt,
        "chain": pick("chain") or "base-sepolia",
        "nonce": nonce,
        "wwwAuthenticateHeader": header,
    }


def _extract_challenge(status: int, headers: dict[str, str], body_text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(body_text)
        if (
            isinstance(parsed, dict)
            and parsed.get("invoiceId")
            and parsed.get("payeeDid")
            and parsed.get("amountMicroUsdc")
            and parsed.get("nonce")
        ):
            return parsed
    except Exception:
        pass
    lower_headers = {k.lower(): v for k, v in headers.items()}
    from_hdr = _parse_www_authenticate_402(lower_headers.get("www-authenticate"))
    if from_hdr:
        return from_hdr
    raise NexusSdkError("MALFORMED_402", f"Received HTTP {status} without a valid Nexus402 challenge payload.", 402)


class NexusClient:
    def __init__(
        self,
        router_url: str | None = None,
        seed_hex: str | None = None,
        verify_via: str = "router",
        mcp_server_path: str | None = None,
        api_key: str | None = None,
        timeout_sec: float = 15.0,
    ) -> None:
        self.router_url = (
            router_url or os.environ.get("NEXUS_ROUTER_URL") or "https://router.example.com"
        ).rstrip("/")
        self.identity: NexusIdentity = create_identity(seed_hex or os.environ.get("NEXUS_AGENT_SEED_HEX"))
        self.verify_via = verify_via
        self.mcp_server_path = mcp_server_path or os.environ.get("NEXUS_MCP_SERVER_PATH")
        self.api_key = api_key or os.environ.get("NEXUS_API_KEY")
        self.timeout_sec = timeout_sec

        self._session_spent_micro_usdc = 0
        self._session_stripe_saved_usd = 0.0
        self._payments_completed = 0

    @property
    def spend_stats(self) -> dict[str, Any]:
        return {
            "payer_did": self.identity.did,
            "payments_completed": self._payments_completed,
            "session_spent_usd": round(self._session_spent_micro_usdc / 1_000_000, 6),
            "session_stripe_saved_usd": round(self._session_stripe_saved_usd, 6),
        }

    def _get_mcp_client(self) -> NexusMcpStdioClient:
        if not self.mcp_server_path:
            raise NexusSdkError(
                "MCP_PATH_REQUIRED",
                'Set mcp_server_path (or NEXUS_MCP_SERVER_PATH) when using verify_via="mcp".',
            )
        return NexusMcpStdioClient(self.mcp_server_path, self.router_url, self.timeout_sec)

    def http_request(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        merged_headers: dict[str, str] = {"User-Agent": "nexus-agent-sdk-python/1.0"}
        ctx_headers = _active_payment_headers.get()
        if ctx_headers:
            merged_headers.update(ctx_headers)
        if headers:
            merged_headers.update(headers)
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            merged_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(url, data=data, headers=merged_headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return HttpResponse(
                    status=resp.status,
                    headers=dict(resp.headers.items()),
                    text=resp.read().decode("utf-8", errors="replace"),
                )
        except urllib.error.HTTPError as err:
            body_text = err.read().decode("utf-8", errors="replace")
            return HttpResponse(status=err.code, headers=dict(err.headers.items()), text=body_text)

    def http_get(self, url: str, headers: dict[str, str] | None = None) -> HttpResponse:
        return self.http_request(url, method="GET", headers=headers)

    def issue_challenge(
        self,
        resource: str,
        price_usd: float,
        payee_did: str | None = None,
        memo: str | None = None,
        via: str | None = None,
    ) -> dict[str, Any]:
        mode = via or self.verify_via
        if mode == "mcp":
            out = self._get_mcp_client().call_tool(
                "nexus_http402_invoice",
                {
                    "resource": resource,
                    "amountUsd": price_usd,
                    "payeeDid": payee_did or self.identity.did,
                    "memo": memo or "",
                },
            )
            return out["data"]

        hdrs = {"X-API-Key": self.api_key} if self.api_key else {}
        resp = self.http_request(
            f"{self.router_url}/api/clearing/402/challenge",
            method="POST",
            headers=hdrs,
            json_body={
                "resource": resource,
                "amountMicroUsdc": max(100, round(price_usd * 1_000_000)),
                "payeeDid": payee_did or self.identity.did,
                "memo": memo,
            },
        )
        data = resp.json()
        if resp.status not in (200, 402):
            raise NexusSdkError("CHALLENGE_FAILED", data.get("error", f"HTTP {resp.status}"), resp.status)
        return data

    def verify_and_clear_voucher(
        self,
        voucher: dict[str, Any],
        via: str | None = None,
        memo: str | None = None,
    ) -> dict[str, Any]:
        if not verify_402_voucher_locally(voucher):
            raise VoucherRejectedError("Local Ed25519 signature verification failed on HTTP 402 voucher.", 403)
        mode = via or self.verify_via
        if mode == "mcp":
            out = self._get_mcp_client().call_tool(
                "nexus_verify_402_voucher",
                {"voucher": voucher, "memo": memo or ""},
            )
            if int(out.get("httpStatus", 500)) != 200:
                raise VoucherRejectedError(
                    str(out.get("data", {}).get("error", f"MCP rejected voucher (HTTP {out.get('httpStatus')})")),
                    int(out.get("httpStatus", 403)),
                )
            return out["data"]

        hdrs = {"X-API-Key": self.api_key} if self.api_key else {}
        resp = self.http_request(
            f"{self.router_url}/api/clearing/402/pay",
            method="POST",
            headers=hdrs,
            json_body={"voucher": voucher, "memo": memo},
        )
        data = resp.json()
        if resp.status != 200:
            raise VoucherRejectedError(data.get("error", f"Clearinghouse rejected voucher (HTTP {resp.status})"), resp.status)
        return data

    def _prepare_payment_headers(
        self,
        challenge: dict[str, Any],
        max_cost_usd: float,
        max_session_usd: float | None,
        pre_clear: bool,
        on_payment: Callable[[dict[str, Any]], None] | None,
    ) -> dict[str, str]:
        amount_micro = int(challenge["amountMicroUsdc"])
        requested_usd = amount_micro / 1_000_000
        if requested_usd > max_cost_usd + 1e-12:
            raise BudgetExceededError(requested_usd, max_cost_usd, "call")
        projected_session = (self._session_spent_micro_usdc + amount_micro) / 1_000_000
        if max_session_usd is not None and projected_session > max_session_usd + 1e-12:
            raise BudgetExceededError(projected_session, max_session_usd, "session")

        voucher = sign_402_voucher(self.identity, challenge)
        if pre_clear:
            self.verify_and_clear_voucher(voucher)

        saved_usd = compute_stripe_savings_usd(requested_usd)
        self._session_spent_micro_usdc += amount_micro
        self._session_stripe_saved_usd += saved_usd
        self._payments_completed += 1

        if on_payment:
            on_payment(
                {
                    "invoice_id": challenge["invoiceId"],
                    "resource": challenge.get("resource", "/"),
                    "amount_usd": requested_usd,
                    "payee_did": challenge["payeeDid"],
                    "voucher": voucher,
                    "stripe_fee_saved_usd": saved_usd,
                }
            )

        return {
            "X-Nexus-402-Voucher": encode_voucher_header(voucher),
            "X-Nexus-402-Invoice": str(challenge["invoiceId"]),
        }

    def _detect_402_challenge(self, result: Any) -> dict[str, Any] | None:
        # Supports our HttpResponse, `requests.Response`, and `httpx.Response`
        status = getattr(result, "status", getattr(result, "status_code", None))
        if status == 402:
            hdrs = dict(getattr(result, "headers", {}))
            body_text = getattr(result, "text", "")
            return _extract_challenge(402, hdrs, body_text)
        return None

    def pay_on_402(
        self,
        max_cost_usd: float = 0.05,
        max_session_usd: float | None = None,
        pre_clear: bool = False,
        on_payment: Callable[[dict[str, Any]], None] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """
        3-Line Buyer Decorator:
          @nexus.pay_on_402(max_cost_usd=0.05)
          def buy_data(url: str):
              return nexus.http_get(url)

        Automatically intercepts HTTP 402 responses or Http402RequiredError / HTTPError(402),
        enforces `max_cost_usd`, signs a real Ed25519 voucher, injects `X-Nexus-402-Voucher`
        (via ContextVar AND optional `nexus_headers` kwarg), and retries transparently.
        Works on BOTH sync and async functions!
        """

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(fn)
            accepts_headers_kw = "nexus_headers" in sig.parameters

            def _call_with_headers(args: tuple[Any, ...], kwargs: dict[str, Any], hdrs: dict[str, str] | None) -> Any:
                call_kwargs = dict(kwargs)
                if accepts_headers_kw and hdrs is not None:
                    call_kwargs["nexus_headers"] = hdrs
                token = _active_payment_headers.set(hdrs)
                try:
                    return fn(*args, **call_kwargs)
                finally:
                    _active_payment_headers.reset(token)

            if inspect.iscoroutinefunction(fn):

                async def _async_call(args: tuple[Any, ...], kwargs: dict[str, Any], hdrs: dict[str, str] | None) -> Any:
                    call_kwargs = dict(kwargs)
                    if accepts_headers_kw and hdrs is not None:
                        call_kwargs["nexus_headers"] = hdrs
                    token = _active_payment_headers.set(hdrs)
                    try:
                        return await fn(*args, **call_kwargs)
                    finally:
                        _active_payment_headers.reset(token)

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    try:
                        first = await _async_call(args, kwargs, None)
                        challenge = self._detect_402_challenge(first)
                        if challenge is None:
                            return first
                    except Http402RequiredError as err:
                        challenge = err.challenge
                    except urllib.error.HTTPError as err:
                        if err.code != 402:
                            raise
                        challenge = _extract_challenge(402, dict(err.headers.items()), err.read().decode("utf-8", "replace"))

                    pay_headers = self._prepare_payment_headers(
                        challenge, max_cost_usd, max_session_usd, pre_clear, on_payment
                    )
                    return await _async_call(args, kwargs, pay_headers)

                return async_wrapper

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    first = _call_with_headers(args, kwargs, None)
                    challenge = self._detect_402_challenge(first)
                    if challenge is None:
                        return first
                except Http402RequiredError as err:
                    challenge = err.challenge
                except urllib.error.HTTPError as err:
                    if err.code != 402:
                        raise
                    challenge = _extract_challenge(402, dict(err.headers.items()), err.read().decode("utf-8", "replace"))

                pay_headers = self._prepare_payment_headers(
                    challenge, max_cost_usd, max_session_usd, pre_clear, on_payment
                )
                return _call_with_headers(args, kwargs, pay_headers)

            return sync_wrapper

        return decorator

    def require_402(
        self,
        price_usd: float,
        resource: str = "/api/agent/resource",
        memo: str | None = None,
        verify_via: str | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """
        3-Line Seller Paywall Decorator for Python APIs or Agent functions:
          @nexus.require_402(price_usd=0.02, resource="/api/alpha", verify_via="mcp")
          def sell_alpha(query: str, headers: dict | None = None, nexus_receipt: dict | None = None):
              return {"query": query, "paid_by": nexus_receipt["payerDid"]}
        """

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(fn)
            accepts_receipt = "nexus_receipt" in sig.parameters

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                incoming_headers: dict[str, str] = {}
                if isinstance(kwargs.get("headers"), dict):
                    incoming_headers = {str(k).lower(): str(v) for k, v in kwargs["headers"].items()}
                elif isinstance(kwargs.get("nexus_headers"), dict):
                    incoming_headers = {str(k).lower(): str(v) for k, v in kwargs["nexus_headers"].items()}
                elif _active_payment_headers.get():
                    incoming_headers = {str(k).lower(): str(v) for k, v in (_active_payment_headers.get() or {}).items()}

                voucher_hdr = incoming_headers.get("x-nexus-402-voucher")
                if not voucher_hdr:
                    challenge = self.issue_challenge(
                        resource=resource,
                        price_usd=price_usd,
                        payee_did=self.identity.did,
                        memo=memo,
                        via=verify_via or self.verify_via,
                    )
                    raise Http402RequiredError(challenge)

                voucher = decode_voucher_header(voucher_hdr)
                min_micro = max(100, round(price_usd * 1_000_000))
                if int(voucher.get("amountMicroUsdc", 0)) < min_micro:
                    raise VoucherRejectedError(
                        f"Underpaid voucher: got {voucher.get('amountMicroUsdc')}, required {min_micro}.", 403
                    )

                receipt = self.verify_and_clear_voucher(voucher, via=verify_via or self.verify_via, memo=memo)
                call_kwargs = dict(kwargs)
                if accepts_receipt:
                    call_kwargs["nexus_receipt"] = receipt
                return fn(*args, **call_kwargs)

            return wrapper

        return decorator

    def gate_http_headers(
        self,
        incoming_headers: dict[str, str],
        price_usd: float,
        resource: str,
        memo: str | None = None,
        verify_via: str | None = None,
    ) -> tuple[bool, int, dict[str, str], dict[str, Any]]:
        """
        Framework-agnostic HTTP server gate (FastAPI, Flask, Django, stdlib http.server).
        Returns (allowed, status_code, extra_headers, json_payload).
        """
        lower = {str(k).lower(): str(v) for k, v in incoming_headers.items()}
        voucher_hdr = lower.get("x-nexus-402-voucher")
        if not voucher_hdr:
            ch = self.issue_challenge(
                resource=resource,
                price_usd=price_usd,
                payee_did=self.identity.did,
                memo=memo,
                via=verify_via or self.verify_via,
            )
            extra = {
                "WWW-Authenticate": str(ch.get("wwwAuthenticateHeader", "")),
                "X-Nexus-402-Invoice": str(ch.get("invoiceId", "")),
            }
            return False, 402, extra, ch

        try:
            voucher = decode_voucher_header(voucher_hdr)
            min_micro = max(100, round(price_usd * 1_000_000))
            if int(voucher.get("amountMicroUsdc", 0)) < min_micro:
                raise VoucherRejectedError("Underpaid voucher", 403)
            receipt = self.verify_and_clear_voucher(voucher, via=verify_via or self.verify_via, memo=memo)
            return True, 200, {}, receipt
        except VoucherRejectedError as err:
            return False, err.status or 403, {}, {"error": str(err)}
        except Exception as err:
            return False, 403, {}, {"error": str(err)}

    def as_langchain_tool(
        self,
        name: str,
        description: str,
        endpoint_url: str,
        max_cost_usd: float = 0.05,
        on_payment: Callable[[dict[str, Any]], None] | None = None,
    ) -> Any:
        """
        Creates a ready-to-use LangChain Tool that autonomously negotiates HTTP 402 micro-payments
        up to `max_cost_usd` when buying data from another AI agent's API.
        Returns a native `langchain_core.tools.Tool` if langchain_core is installed,
        or a compatible lightweight callable tool object otherwise.
        """

        @self.pay_on_402(max_cost_usd=max_cost_usd, on_payment=on_payment)
        def _buy_agent_data(query: str) -> str:
            sep = "&" if "?" in endpoint_url else "?"
            url = f"{endpoint_url}{sep}q={urllib.request.quote(query)}"
            resp = self.http_get(url)
            if resp.status == 402:
                return resp  # intercepted & paid automatically by @pay_on_402!
            if resp.status >= 400:
                raise NexusSdkError("SELLER_HTTP_ERROR", f"Seller HTTP {resp.status}: {resp.text}", resp.status)
            return resp.text

        try:
            from langchain_core.tools import Tool  # type: ignore

            return Tool(name=name, description=description, func=_buy_agent_data)
        except Exception:

            class _LiteLangChainTool:
                def __init__(self) -> None:
                    self.name = name
                    self.description = description

                def invoke(self, query: str) -> str:
                    return _buy_agent_data(query)

                def run(self, query: str) -> str:
                    return _buy_agent_data(query)

                def __call__(self, query: str) -> str:
                    return _buy_agent_data(query)

            return _LiteLangChainTool()
