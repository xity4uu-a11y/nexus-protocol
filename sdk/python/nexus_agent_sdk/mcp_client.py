"""
Zero-dependency Stdio JSON-RPC 2.0 MCP client for calling `nexus-mcp-server`
directly from Python agents and API paywalls.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any


class NexusMcpStdioClient:
    def __init__(self, server_path: str, router_url: str, timeout_sec: float = 15.0) -> None:
        self.server_path = server_path
        self.router_url = router_url
        self.timeout_sec = timeout_sec

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        env = dict(os.environ)
        env["NEXUS_ROUTER_URL"] = self.router_url

        init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        call_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        proc = subprocess.run(
            ["node", self.server_path],
            input=f"{init_req}\n{call_req}\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=self.timeout_sec,
            check=False,
        )
        for line in proc.stdout.splitlines():
            trimmed = line.strip()
            if not trimmed:
                continue
            try:
                msg = json.loads(trimmed)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == 2:
                if "error" in msg:
                    raise RuntimeError(msg["error"].get("message", "MCP tool error"))
                content = msg.get("result", {}).get("content", [])
                text = content[0].get("text", "{}") if content else "{}"
                return json.loads(text)

        raise RuntimeError(f"Nexus MCP server returned no response for tool '{name}' (stderr={proc.stderr.strip()})")
