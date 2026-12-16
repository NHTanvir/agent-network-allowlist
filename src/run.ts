import { spawn } from "node:child_process";
import { AuditLog } from "./log.ts";
import { createProxy, listen, type Mode } from "./proxy.ts";
import { RuleSource } from "./rules.ts";

export function proxyEnv(port: number, base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const url = `http://127.0.0.1:${port}`;
  const env: NodeJS.ProcessEnv = {
    ...base,
    HTTP_PROXY: url,
    HTTPS_PROXY: url,
    http_proxy: url,
    https_proxy: url,
    ALL_PROXY: url,
    all_proxy: url,
    NODE_USE_ENV_PROXY: "1",
  };
  delete env.NO_PROXY;
  delete env.no_proxy;
  env.NO_PROXY = "";
  env.no_proxy = "";
  return env;
}

export interface RunOptions {
  rulesFile: string;
  logFile: string | null;
  mode: Mode;
  command: string[];
  env?: NodeJS.ProcessEnv;
  onStart?: (port: number) => void;
}

/** Start the proxy, run the command with proxy env, return the command's exit code (70 if the proxy cannot start). */
export async function runWithProxy(options: RunOptions): Promise<number> {
  const server = createProxy({
    rules: new RuleSource(options.rulesFile),
    log: new AuditLog(options.logFile),
    mode: options.mode,
  });
  let port: number;
  try {
    port = await listen(server);
  } catch {
    return 70;
  }
  options.onStart?.(port);
  const [file, ...args] = options.command;
  const child = spawn(file as string, args, {
    stdio: "inherit",
    env: proxyEnv(port, options.env ?? process.env),
    shell: false,
  });
  const forward = (signal: NodeJS.Signals) => () => child.kill(signal);
  const handlers = (["SIGINT", "SIGTERM"] as const).map((s) => [s, forward(s)] as const);
  for (const [s, h] of handlers) process.on(s, h);
  const code = await new Promise<number>((resolve) => {
    child.on("error", () => resolve(127));
    child.on("exit", (c, signal) => resolve(c ?? (signal ? 128 + (signal === "SIGINT" ? 2 : 15) : 1)));
  });
  for (const [s, h] of handlers) process.off(s, h);
  server.closeAllConnections();
  await new Promise<void>((r) => server.close(() => r()));
  return code;
}
