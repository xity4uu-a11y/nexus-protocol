"""
Working Example: How a LangChain Agent Uses `nexus-agent-sdk` to Buy Data from Another Agent via HTTP 402.

- Seller Agent ("OracleAgent"): Exposes a paid HTTP endpoint ($0.02 USDC/call) verified via Nexus MCP / Router.
- Buyer Agent ("LangChain Research Agent"): Wraps its data-fetching tool with `@nexus.pay_on_402(max_cost_usd=0.05)`
  and `nexus.as_langchain_tool(...)`. When the tool hits HTTP 402, Nexus automatically verifies the cost is
  within the $0.05 budget cap, signs an RFC 8032 Ed25519 voucher, clears it through Nexus MCP, and returns the data!

Run with a live Nexus Router on https://router.example.com:
    python examples/langchain_agent_buyer.py
"""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nexus_agent_sdk import NexusClient  # noqa: E402


def start_seller_agent_server(router_url: str, mcp_server_path: str | None) -> tuple[HTTPServer, str, str]:
    seller = NexusClient(
        router_url=router_url,
        verify_via="mcp" if mcp_server_path else "router",
        mcp_server_path=mcp_server_path,
    )

    class SellerHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return  # quiet demo logs

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            query = qs.get("q", ["ETH"])[0]

            allowed, status, extra_headers, payload = seller.gate_http_headers(
                incoming_headers=dict(self.headers.items()),
                price_usd=0.02,
                resource="/api/oracle/defi-alpha",
                memo=f"DeFi Alpha Lookup ({query})",
            )
            if not allowed:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in extra_headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode("utf-8"))
                return

            # Voucher verified & cleared through Nexus MCP / Clearinghouse! Grant data access:
            response_body = {
                "seller_did": seller.identity.did,
                "buyer_did": payload["payerDid"],
                "cleared_voucher_id": payload["voucherId"],
                "query": query,
                "verified_alpha": {
                    "protocol": "Aave v3 (Base)",
                    "asset": query,
                    "supply_apy_pct": 6.42,
                    "risk_grade": "A+",
                },
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(response_body).encode("utf-8"))

    server = HTTPServer(("127.0.0.1", 0), SellerHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/api/oracle/defi-alpha", seller.identity.did


def main() -> None:
    router_url = os.environ.get("NEXUS_ROUTER_URL", "https://router.example.com")
    default_mcp = Path(__file__).resolve().parents[4] / "services" / "nexus-mcp" / "src" / "server.mjs"
    mcp_path = str(default_mcp) if default_mcp.exists() else None

    seller_server, seller_url, seller_did = start_seller_agent_server(router_url, mcp_path)
    print(f"[Seller Agent] Live at {seller_url} (DID: {seller_did[:32]}...)")

    try:
        # ---- BUYER LANGCHAIN AGENT (3-Line Integration) ----
        nexus = NexusClient(router_url=router_url)

        buy_defi_alpha_tool = nexus.as_langchain_tool(
            name="buy_verified_defi_alpha",
            description="Purchase verified real-time DeFi yield alpha from Seller Agent ($0.02 USDC via HTTP 402).",
            endpoint_url=seller_url,
            max_cost_usd=0.05,
            on_payment=lambda ev: print(
                f"[Nexus 402 Auto-Pay] Paid ${ev['amount_usd']:.4f} USDC to {ev['payee_did'][:26]}... "
                f"(Saved ${ev['stripe_fee_saved_usd']:.4f} vs Stripe) · Invoice {ev['invoice_id']}"
            ),
        )

        # Pass `buy_defi_alpha_tool` directly into LangChain `create_react_agent(llm, [buy_defi_alpha_tool])`
        # or invoke it directly in an agent step:
        raw_result = buy_defi_alpha_tool.invoke("USDC-BASE")
        parsed = json.loads(raw_result)
        print("\n[LangChain Buyer Agent] Received Paid Data:")
        print(json.dumps(parsed, indent=2))
        print("\n[LangChain Buyer Agent] Session Spend & Stripe Savings:")
        print(json.dumps(nexus.spend_stats, indent=2))
    finally:
        seller_server.shutdown()


if __name__ == "__main__":
    main()
