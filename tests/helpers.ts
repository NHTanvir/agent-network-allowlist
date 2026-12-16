import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer as httpServer, type Server } from "node:http";
import { type Server as NetServer, createServer as netServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll } from "vitest";
import { type Io, main } from "../src/cli.ts";

const made: string[] = [];
const servers: (Server | NetServer)[] = [];
afterAll(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
  for (const s of servers.splice(0)) s.close();
});

export function tmp(): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "ana-")));
  made.push(dir);
  return dir;
}

export function write(root: string, path: string, content: string): string {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
  return join(root, path);
}

/** A TCP server that echoes every byte back. */
export function echoServer(): Promise<number> {
  return new Promise((resolve) => {
    const s = netServer((sock) => sock.pipe(sock));
    servers.push(s);
    s.listen(0, "127.0.0.1", () => resolve((s.address() as { port: number }).port));
  });
}

export function webServer(body = "hello from origin"): Promise<number> {
  return new Promise((resolve) => {
    const s = httpServer((req, res) => {
      res.setHeader("x-seen-host", req.headers.host ?? "");
      res.end(body);
    });
    servers.push(s);
    s.listen(0, "127.0.0.1", () => resolve((s.address() as { port: number }).port));
  });
}

export async function cli(
  root: string,
  stdin: string,
  ...args: string[]
): Promise<{ code: number; out: string[]; err: string[] }> {
  const out: string[] = [];
  const err: string[] = [];
  const io: Io = { out: (t) => out.push(t), err: (t) => err.push(t), cwd: root, readStdin: () => stdin };
  return { code: await main(args, io), out, err };
}
