import { createServer, type IncomingMessage, request, type Server, type ServerResponse } from "node:http";
import { connect, type Socket } from "node:net";
import type { AuditLog } from "./log.ts";
import { type Resolver, resolveChecked, systemResolver } from "./resolve.ts";
import { decide, type RuleSource } from "./rules.ts";

export type Mode = "enforce" | "learn" | "dry-run";

export interface ProxyOptions {
  rules: RuleSource;
  log: AuditLog;
  mode?: Mode;
  resolver?: Resolver;
  idleMs?: number;
}

export interface Verdict {
  allow: boolean;
  address?: string;
  message?: string;
}

async function judge(
  options: ProxyOptions,
  host: string,
  port: number,
  kind: "connect" | "http",
): Promise<Verdict> {
  const mode = options.mode ?? "enforce";
  const decision = decide(options.rules.get().rules, host, port);
  const label = kind === "connect" ? "CONNECT" : "HTTP";
  let block: string | undefined;
  if (!decision.allowed) {
    block = decision.rule
      ? `blocked ${label} ${host}:${port} (${decision.reason}). Remove that rule from .agent-network if this is expected.`
      : `blocked ${label} ${host}:${port} (no rule matched). Add "${host}" to .agent-network if expected.`;
  }
  const lookup = (explicit: boolean) =>
    resolveChecked(host, explicit, options.resolver ?? systemResolver).catch(
      (e: Error) =>
        ({ blocked: `could not resolve ${host}: ${e.message}` }) as { address?: string; blocked?: string },
    );
  let resolved = await lookup(mode === "learn" ? true : decision.explicit);
  if (mode === "dry-run" && resolved.blocked) {
    const reason = resolved.blocked;
    resolved = { ...(await lookup(true)), blocked: reason };
  }
  if (!block && resolved.blocked)
    block = `blocked ${label} ${host}:${port} (${resolved.blocked}). Allowlist "${host}:${port}" explicitly if this address is expected.`;
  const ruleText = decision.rule?.text ?? null;
  if (block && mode === "enforce") {
    options.log.write({ host, port, kind, decision: "deny", rule: ruleText });
    return { allow: false, message: `agent-network-allowlist: ${block}` };
  }
  options.log.write({ host, port, kind, decision: block ? "would-deny" : "allow", rule: ruleText });
  if (!resolved.address)
    return { allow: false, message: `agent-network-allowlist: ${resolved.blocked ?? "no address"}` };
  return { allow: true, address: resolved.address };
}

function splitHostPort(target: string, fallback: number): { host: string; port: number } | null {
  const m = /^(?:\[([^\]]+)\]|([^:]+))(?::(\d+))?$/.exec(target);
  if (!m) return null;
  const port = m[3] ? Number(m[3]) : fallback;
  return port >= 1 && port <= 65535 ? { host: (m[1] ?? m[2]) as string, port } : null;
}

function deny(res: ServerResponse | Socket, message: string): void {
  const body = `${message}\n`;
  const head = `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`;
  if ("writeHead" in res) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
    res.end(body);
  } else res.end(head);
}

export function createProxy(options: ProxyOptions): Server {
  const idle = options.idleMs ?? 120_000;
  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    let url: URL;
    try {
      url = new URL(req.url ?? "");
    } catch {
      res.writeHead(400).end("agent-network-allowlist: this is a proxy; send absolute-URI requests\n");
      return;
    }
    if (url.protocol !== "http:") {
      res.writeHead(400).end("agent-network-allowlist: only http:// is forwarded; use CONNECT for https\n");
      return;
    }
    const port = Number(url.port || 80);
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const verdict = await judge(options, host, port, "http");
    if (!verdict.allow) return deny(res, verdict.message ?? "blocked");
    const headers = { ...req.headers };
    for (const h of ["proxy-connection", "proxy-authorization", "connection"]) delete headers[h];
    const upstream = request(
      {
        host: verdict.address,
        port,
        method: req.method,
        path: `${url.pathname}${url.search}`,
        headers: { ...headers, host: url.host },
        timeout: idle,
      },
      (up) => {
        res.writeHead(up.statusCode ?? 502, up.headers);
        up.pipe(res);
      },
    );
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502).end("agent-network-allowlist: upstream connection failed\n");
      else res.destroy();
    });
    upstream.on("timeout", () => upstream.destroy());
    req.pipe(upstream);
  });

  server.on("connect", async (req: IncomingMessage, client: Socket, head: Buffer) => {
    client.on("error", () => client.destroy());
    const target = splitHostPort(req.url ?? "", 443);
    if (!target) return deny(client, "agent-network-allowlist: bad CONNECT target");
    const verdict = await judge(options, target.host, target.port, "connect");
    if (!verdict.allow) return deny(client, verdict.message ?? "blocked");
    const upstream = connect({ host: verdict.address as string, port: target.port });
    upstream.setTimeout(idle, () => upstream.destroy());
    client.setTimeout(idle, () => client.destroy());
    upstream.on("error", () => {
      if (!client.destroyed && client.writable && !client.bytesWritten)
        client.end("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      else client.destroy();
    });
    upstream.on("connect", () => {
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
  });
  return server;
}

export function listen(server: Server, port = 0): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve((server.address() as { port: number }).port));
  });
}
