import { spawn } from "node:child_process";
import readline from "node:readline";

export interface McpToolCallResult {
  httpStatus: number;
  wwwAuthenticate?: string | null;
  data: Record<string, unknown>;
}

/**
 * Zero-dependency Stdio JSON-RPC 2.0 MCP client that talks directly to
 * `nexus-mcp-server` (or any Nexus MCP binary).
 */
export class NexusMcpStdioClient {
  private readonly serverPath: string;
  private readonly routerUrl: string;
  private readonly timeoutMs: number;

  constructor(params: { serverPath: string; routerUrl: string; timeoutMs?: number }) {
    this.serverPath = params.serverPath;
    this.routerUrl = params.routerUrl;
    this.timeoutMs = params.timeoutMs ?? 15_000;
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<McpToolCallResult> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [this.serverPath], {
        env: { ...process.env, NEXUS_ROUTER_URL: this.routerUrl },
        stdio: ["pipe", "pipe", "pipe"],
      });

      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`Nexus MCP tool "${name}" timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      const rl = readline.createInterface({ input: child.stdout });
      let settled = false;

      rl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        try {
          const msg = JSON.parse(trimmed) as {
            id?: number;
            result?: { content?: Array<{ text?: string }> };
            error?: { message?: string };
          };
          if (msg.id === 2) {
            settled = true;
            clearTimeout(timer);
            rl.close();
            child.kill();
            if (msg.error) {
              reject(new Error(msg.error.message || "MCP error"));
              return;
            }
            const text = msg.result?.content?.[0]?.text ?? "{}";
            resolve(JSON.parse(text) as McpToolCallResult);
          }
        } catch {
          // ignore non-JSON lines
        }
      });

      child.on("error", (err) => {
        if (!settled) {
          clearTimeout(timer);
          reject(err);
        }
      });

      child.on("exit", (code) => {
        if (!settled) {
          clearTimeout(timer);
          reject(new Error(`Nexus MCP server exited unexpectedly (code=${code})`));
        }
      });

      const initReq = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      const callReq = JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name, arguments: args },
      });
      child.stdin.write(`${initReq}\n${callReq}\n`);
      child.stdin.end();
    });
  }
}
