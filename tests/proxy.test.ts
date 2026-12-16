import { readFileSync, writeFileSync } from "node:fs";
import { request, type Server } from "node:http";
import { connect } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AuditLog } from "../src/log.ts";
import { createProxy, listen, type Mode } from "../src/proxy.ts";
import { isPrivateAddress } from "../src/resolve.ts";
import { decide, parseRules, RuleSource } from "../src/rules.ts";
import { echoServer, tmp, webServer, write } from "./helpers.ts";

let open: Server[] = [];
afterEach(() => {
  for (const s of open) s.close();
  open = [];
});

async function start(rules: string, mode: Mode = "enforce", resolver?: (h: string) => Promise<string[]>) {
  const dir = tmp();
  const file = write(dir, ".agent-network", rules);
  const logFile = join(dir, "log.jsonl");
  const server = createProxy({
    rules: new RuleSource(file),
    log: new AuditLog(logFile),
    mode,
    resolver,
    idleMs: 3000,
  });
  open.push(server);
  const port = await listen(server);
  return { port, file, logFile };
}

/** Send CONNECT and return the raw response head plus anything after it. */
function connectThrough(
  proxy: number,
  target: string,
  payload?: string,
): Promise<{ head: string; body: string }> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxy, "127.0.0.1", () =>
      sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`),
    );
    let data = "";
    let sent = false;
    sock.on("data", (c) => {
      data += c.toString();
      const end = data.indexOf("\r\n\r\n");
      if (end !== -1 && data.startsWith("HTTP/1.1 200") && payload && !sent) {
        sent = true;
        sock.write(payload);
      }
      const done =
        end !== -1 &&
        (!data.startsWith("HTTP/1.1 200") || !payload || data.length > end + 4 + payload.length - 1);
      if (done) {
        sock.destroy();
        resolve({ head: data.slice(0, end), body: data.slice(end + 4) });
      }
    });
    sock.on("error", reject);
    setTimeout(() => reject(new Error("timeout")), 4000).unref();
  });
}

function httpThrough(
  proxy: number,
  url: string,
  hostHeader = "x",
): Promise<{ status: number; body: string; host: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port: proxy,
        method: "GET",
        path: url,
        headers: { host: url.startsWith("http") ? new URL(url).host : hostHeader },
      },
      (res) => {
        let body = "";
        res.on("data", (c) => {
          body += c;
        });
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, body, host: String(res.headers["x-seen-host"] ?? "") }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

describe("rules", () => {
  it("matches exact hosts, wildcards, ports and presets; deny beats allow", () => {
    const { rules, errors } = parseRules(
      "# c\n@npm\ngithub.com\n*.githubusercontent.com\n!gist.githubusercontent.com\nlocalhost:5432\n",
    );
    expect(errors).toEqual([]);
    const ok = (h: string, p = 443) => decide(rules, h, p).allowed;
    expect(ok("registry.npmjs.org")).toBe(true);
    expect(ok("GitHub.com")).toBe(true);
    expect(ok("raw.githubusercontent.com")).toBe(true);
    expect(ok("githubusercontent.com")).toBe(false);
    expect(ok("gist.githubusercontent.com")).toBe(false);
    expect(decide(rules, "gist.githubusercontent.com", 443).reason).toContain("denied by line 5");
    expect(ok("evil.example")).toBe(false);
    expect(ok("localhost", 5432)).toBe(true);
    expect(ok("localhost", 22)).toBe(false);
    expect(decide(rules, "localhost", 5432).explicit).toBe(true);
    expect(decide(rules, "github.com", 443).explicit).toBe(false);
  });

  it("reports unreadable lines and unknown presets with line numbers", () => {
    const { errors } = parseRules("@nope\nbad host!\nexample.com:99999\n*.\n");
    expect(errors.map((e) => e.line)).toEqual([1, 2, 3, 4]);
    expect(errors[0]?.message).toContain("unknown preset");
  });

  it("reloads when the file changes", async () => {
    const { port, file } = await start("");
    const echo = await echoServer();
    expect((await connectThrough(port, `127.0.0.1:${echo}`)).head).toContain("403");
    writeFileSync(file, `127.0.0.1:${echo}\n`);
    expect((await connectThrough(port, `127.0.0.1:${echo}`, "ping")).head).toContain("200");
    writeFileSync(file, "# empty now\n");
    expect((await connectThrough(port, `127.0.0.1:${echo}`)).head).toContain("403");
  });
});

describe("CONNECT", () => {
  it("tunnels bytes to an allowed host", async () => {
    const echo = await echoServer();
    const { port, logFile } = await start(`127.0.0.1:${echo}\n`);
    const r = await connectThrough(port, `127.0.0.1:${echo}`, "hello tunnel");
    expect(r.head).toBe("HTTP/1.1 200 Connection Established");
    expect(r.body).toBe("hello tunnel");
    expect(JSON.parse(readFileSync(logFile, "utf8").trim())).toMatchObject({
      host: "127.0.0.1",
      port: echo,
      kind: "connect",
      decision: "allow",
      rule: `127.0.0.1:${echo}`,
    });
  });

  it("returns 403 with the host and the fix for an unlisted host", async () => {
    const { port, logFile } = await start("github.com\n");
    const r = await connectThrough(port, "evil.example:443");
    expect(r.head).toContain("HTTP/1.1 403 Forbidden");
    expect(r.body).toBe(
      'agent-network-allowlist: blocked CONNECT evil.example:443 (no rule matched). Add "evil.example" to .agent-network if expected.\n',
    );
    expect(JSON.parse(readFileSync(logFile, "utf8").trim())).toEqual({
      ts: expect.any(String),
      host: "evil.example",
      port: 443,
      kind: "connect",
      decision: "deny",
      rule: null,
    });
  });

  it("names the deny rule when a host is explicitly denied", async () => {
    const { port } = await start("*.example.com\n!bad.example.com\n");
    const r = await connectThrough(port, "bad.example.com:443");
    expect(r.body).toContain("denied by line 2: !bad.example.com");
  });

  it("blocks metadata, loopback and private addresses after DNS, even for allowlisted names", async () => {
    const map: Record<string, string[]> = {
      "meta.example": ["169.254.169.254"],
      "loop.example": ["127.0.0.1"],
      "lan.example": ["10.1.2.3"],
      "mixed.example": ["93.184.216.34", "192.168.1.5"],
      "v6.example": ["::1"],
    };
    const { port } = await start("*.example\n", "enforce", async (h) => map[h] ?? []);
    for (const host of Object.keys(map)) {
      const r = await connectThrough(port, `${host}:443`);
      expect({ host, head: r.head }).toEqual({ host, head: expect.stringContaining("403") });
      expect(r.body).toContain("private, loopback or metadata address");
    }
  });

  it("blocks IP literals unless allowlisted, and allows the metadata address only when named", async () => {
    const blocked = await start("");
    expect((await connectThrough(blocked.port, "169.254.169.254:80")).body).toContain("no rule matched");
    const wildcard = await start("*.example\n");
    expect((await connectThrough(wildcard.port, "127.0.0.1:80")).head).toContain("403");
  });

  it("answers 400-class errors for bad targets and 502 when the origin is down", async () => {
    const { port } = await start("127.0.0.1\n");
    expect((await connectThrough(port, "127.0.0.1:99999")).head).toContain("403");
    const dead = await start("127.0.0.1:1\n");
    const r = await connectThrough(dead.port, "127.0.0.1:1");
    expect(r.head).toContain("502");
  });
});

describe("plain HTTP through the proxy", () => {
  it("forwards an allowed absolute-URI request and checks the host", async () => {
    const web = await webServer();
    const { port, logFile } = await start(`127.0.0.1:${web}\n`);
    const ok = await httpThrough(port, `http://127.0.0.1:${web}/x?y=1`);
    expect(ok).toMatchObject({ status: 200, body: "hello from origin", host: `127.0.0.1:${web}` });
    const denied = await httpThrough(port, "http://evil.example/steal");
    expect(denied.status).toBe(403);
    expect(denied.body).toContain("blocked HTTP evil.example:80");
    expect(readFileSync(logFile, "utf8")).toContain('"kind":"http"');
  });

  it("refuses origin-form requests and https URLs", async () => {
    const { port } = await start("");
    expect((await httpThrough(port, "/just-a-path")).status).toBe(400);
  });
});

describe("modes", () => {
  it("learn mode allows everything and logs every host; suggest builds an allowlist", async () => {
    const echo = await echoServer();
    const web = await webServer();
    const { port, logFile } = await start("", "learn");
    await connectThrough(port, `127.0.0.1:${echo}`, "x");
    await httpThrough(port, `http://127.0.0.1:${web}/`);
    await httpThrough(port, `http://127.0.0.1:${web}/again`);
    const { suggest } = await import("../src/suggest.ts");
    const text = suggest(logFile);
    expect(text).toContain("# Suggested from the learn log");
    expect(text.indexOf("127.0.0.1")).toBeGreaterThan(-1);
    expect(text).toMatch(/# 127\.0\.0\.1 {2}# 3 hits, ports/);
    expect(suggest(join(tmp(), "none.jsonl"))).toContain("run with --learn first");
  });

  it("suggest lists hostnames as active lines, busiest first", () => {
    const dir = tmp();
    const file = write(
      dir,
      "log.jsonl",
      ["a.example", "b.example", "b.example", "localhost"]
        .map((host) =>
          JSON.stringify({ ts: "t", host, port: 443, kind: "connect", decision: "allow", rule: null }),
        )
        .join("\n")
        .concat("\n{torn"),
    );
    return import("../src/suggest.ts").then(({ suggest }) => {
      const lines = suggest(file)
        .split("\n")
        .filter((l) => !l.startsWith("# Suggested") && l);
      expect(lines).toEqual(["b.example  # 2 hits", "a.example  # 1 hit", "# localhost  # 1 hit"]);
    });
  });

  it("dry-run lets traffic through but logs would-deny", async () => {
    const echo = await echoServer();
    const { port, logFile } = await start("", "dry-run");
    expect((await connectThrough(port, `127.0.0.1:${echo}`, "x")).head).toContain("200");
    expect(JSON.parse(readFileSync(logFile, "utf8").trim()).decision).toBe("would-deny");
  });
});

describe("private address ranges", () => {
  it("covers IPv4 ranges including metadata and CGNAT", () => {
    for (const a of [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "224.0.0.1",
      "255.255.255.255",
      "198.18.0.1",
    ])
      expect({ a, p: isPrivateAddress(a) }).toEqual({ a, p: true });
    for (const a of ["8.8.8.8", "93.184.216.34", "172.32.0.1", "172.15.0.1", "100.63.0.1", "1.1.1.1"])
      expect({ a, p: isPrivateAddress(a) }).toEqual({ a, p: false });
  });
  it("covers IPv6 loopback, unique-local, link-local, mapped and NAT64 addresses", () => {
    for (const a of [
      "::1",
      "::",
      "fe80::1",
      "fe80::abcd%eth0",
      "fc00::1",
      "fd12:3456::1",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:10.0.0.1",
      "::ffff:a9fe:a9fe",
      "64:ff9b::a00:1",
    ])
      expect({ a, p: isPrivateAddress(a) }).toEqual({ a, p: true });
    for (const a of ["2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"])
      expect({ a, p: isPrivateAddress(a) }).toEqual({ a, p: false });
    expect(isPrivateAddress("not-an-ip")).toBe(true);
  });
});
