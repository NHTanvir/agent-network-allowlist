import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { diff } from "./diff.ts";
import { type Agent, checkCommand, checkTool, commandTargets, hookOutput } from "./hook.ts";
import { AuditLog } from "./log.ts";
import { PRESETS } from "./presets.ts";
import { createProxy, listen, type Mode } from "./proxy.ts";
import { decide, parseRules, RULES_FILE, RuleSource } from "./rules.ts";
import { runWithProxy } from "./run.ts";
import { suggest } from "./suggest.ts";

export interface Io {
  out(text: string): void;
  err(text: string): void;
  cwd: string;
  readStdin(): string;
}

export const COMMANDS: [string, string][] = [
  [
    "run [--learn|--dry-run] -- <command...>",
    "Run a command (claude, codex, gemini, npm test...) behind the allowlist proxy",
  ],
  ["proxy [--port N] [--learn|--dry-run]", "Run the proxy on its own and print its address"],
  [
    "init [--preset a,b] [--agent claude|codex|gemini] [--yes]",
    "Write .agent-network and, with --agent, install the pre-flight hook",
  ],
  ["hook --agent <claude|codex|gemini>", "Hook entry point; reads JSON on stdin and denies unlisted hosts"],
  ["suggest", "Turn the learn log into a commented allowlist"],
  ["check", "Lint .agent-network"],
  ["explain <host[:port]|command>", "Show how a host or a shell command would be judged"],
];

const OPTIONS = {
  rules: { type: "string" },
  log: { type: "string" },
  learn: { type: "boolean" },
  "dry-run": { type: "boolean" },
  port: { type: "string" },
  preset: { type: "string" },
  agent: { type: "string" },
  yes: { type: "boolean" },
  help: { type: "boolean", short: "h" },
} as const;

class UsageError extends Error {}

export const help = (): string =>
  [
    "Usage: agent-network-allowlist <command>",
    "",
    ...COMMANDS.map(([u, d]) => `  ${u.padEnd(62)} ${d}`),
    "",
    "Exit codes: run returns the child's code (70 if the proxy cannot start); others 0 ok, 1 findings, 2 usage",
  ].join("\n");

export function findRules(cwd: string): string {
  if (process.env.AGENT_NETWORK_RULES) return resolve(process.env.AGENT_NETWORK_RULES);
  let dir = resolve(cwd);
  for (;;) {
    if (existsSync(join(dir, RULES_FILE))) return join(dir, RULES_FILE);
    const parent = dirname(dir);
    if (parent === dir) return join(resolve(cwd), RULES_FILE);
    dir = parent;
  }
}

function modeOf(values: { learn?: boolean; "dry-run"?: boolean }): Mode {
  if (values.learn && values["dry-run"]) throw new UsageError("use --learn or --dry-run, not both");
  return values.learn ? "learn" : values["dry-run"] ? "dry-run" : "enforce";
}

type Json = Record<string, unknown>;
type Group = { hooks?: { command?: string }[] };

export function mergeHook(existing: string | null, agent: Agent): string {
  let data: Json = {};
  if (existing !== null && existing.trim() !== "") {
    try {
      data = JSON.parse(existing) as Json;
    } catch (error) {
      throw new UsageError(
        `settings file is not plain JSON (${(error as Error).message}); add the hook by hand`,
      );
    }
  }
  const hooks = (
    typeof data.hooks === "object" && data.hooks !== null && !Array.isArray(data.hooks) ? data.hooks : {}
  ) as Record<string, Group[]>;
  const event = agent === "gemini" ? "BeforeTool" : "PreToolUse";
  const matcher =
    agent === "claude" ? "Bash|WebFetch" : agent === "codex" ? "Bash" : "run_shell_command|web_fetch";
  const entry = {
    matcher,
    hooks: [
      {
        type: "command",
        command: `agent-network-allowlist hook --agent ${agent}`,
        ...(agent === "gemini" ? { name: "network-allowlist", timeout: 5000 } : { timeout: 10 }),
      },
    ],
  };
  hooks[event] = [
    ...(hooks[event] ?? []).filter(
      (g) => !(g.hooks ?? []).some((h) => /agent-network-allowlist hook --agent/.test(h.command ?? "")),
    ),
    entry,
  ];
  data.hooks = hooks;
  return `${JSON.stringify(data, null, 2)}\n`;
}

export async function main(argv: string[], io: Io): Promise<number> {
  try {
    return await run(argv, io);
  } catch (error) {
    io.err(`error: ${(error as Error).message}`);
    return 2;
  }
}

async function run(argv: string[], io: Io): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    options: OPTIONS,
    allowPositionals: true,
    strict: true,
  });
  const [command, ...rest] = positionals;
  if (values.help || !command) {
    io.out(help());
    return command || values.help ? 0 : 2;
  }
  const rulesFile = values.rules ? resolve(io.cwd, values.rules) : findRules(io.cwd);
  const logFile = values.log
    ? resolve(io.cwd, values.log)
    : join(dirname(rulesFile), ".agent-network-log.jsonl");

  switch (command) {
    case "run": {
      if (rest.length === 0)
        throw new UsageError("usage: agent-network-allowlist run [--learn|--dry-run] -- <command...>");
      const mode = modeOf(values);
      if (mode === "enforce" && !existsSync(rulesFile))
        io.err(
          `warning: ${rulesFile} does not exist, so every host is denied. Run: agent-network-allowlist init --preset anthropic,npm,pypi,github`,
        );
      return runWithProxy({
        rulesFile,
        logFile,
        mode,
        command: rest,
        onStart: (port) =>
          io.err(`agent-network-allowlist: ${mode} on http://127.0.0.1:${port} (rules: ${rulesFile})`),
      });
    }
    case "proxy": {
      const mode = modeOf(values);
      const server = createProxy({ rules: new RuleSource(rulesFile), log: new AuditLog(logFile), mode });
      const port = await listen(server, values.port ? Number(values.port) : 0);
      io.out(`http://127.0.0.1:${port}`);
      await new Promise<void>((r) => process.once("SIGINT", () => r()));
      server.close();
      return 0;
    }
    case "init": {
      const presets = (values.preset ?? "anthropic,npm,pypi,github")
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
      const unknown = presets.filter((p) => !(p in PRESETS));
      if (unknown.length)
        throw new UsageError(
          `unknown preset: ${unknown.join(", ")} (known: ${Object.keys(PRESETS).join(", ")})`,
        );
      const target = join(resolve(io.cwd), RULES_FILE);
      const body = `# Hosts the agent may reach. Everything else is denied. Prefix with ! to deny.\n${presets.map((p) => `@${p}`).join("\n")}\n`;
      const steps: string[] = [];
      if (existsSync(target)) io.out(`${target} exists; leaving it alone`);
      else {
        io.out(
          `--- /dev/null\n+++ ${target}\n${body
            .trimEnd()
            .split("\n")
            .map((l) => `+${l}`)
            .join("\n")}`,
        );
        steps.push("rules");
      }
      let settings: { file: string; before: string | null; after: string } | undefined;
      if (values.agent) {
        const agent = values.agent as Agent;
        if (!["claude", "codex", "gemini"].includes(agent))
          throw new UsageError("--agent must be claude, codex or gemini");
        const file = join(
          resolve(io.cwd),
          agent === "claude"
            ? ".claude/settings.json"
            : agent === "gemini"
              ? ".gemini/settings.json"
              : ".codex/hooks.json",
        );
        const before = existsSync(file) ? readFileSync(file, "utf8") : null;
        settings = { file, before, after: mergeHook(before, agent) };
        if (before !== settings.after) io.out(diff(before, settings.after, file));
      }
      if (!values.yes) {
        io.out("\nNothing written. Run again with --yes to apply.");
        return 0;
      }
      if (steps.includes("rules")) writeFileSync(target, body);
      if (settings && settings.before !== settings.after) {
        mkdirSync(dirname(settings.file), { recursive: true });
        if (settings.before !== null) copyFileSync(settings.file, `${settings.file}.bak`);
        writeFileSync(settings.file, settings.after);
      }
      io.out("done");
      return 0;
    }
    case "hook": {
      const agent = values.agent as Agent;
      if (!["claude", "codex", "gemini"].includes(agent))
        throw new UsageError("hook needs --agent claude|codex|gemini");
      try {
        const data = JSON.parse(io.readStdin() || "{}") as {
          tool_name?: string;
          tool_input?: Record<string, unknown>;
          cwd?: string;
        };
        const file = values.rules ? rulesFile : findRules(data.cwd ?? io.cwd);
        const verdict = checkTool(
          new RuleSource(file).get().rules,
          data.tool_name ?? "",
          data.tool_input ?? {},
        );
        const out = hookOutput(agent, verdict);
        if (out) io.out(out);
      } catch (error) {
        io.err(`agent-network-allowlist hook: ${(error as Error).message}`);
      }
      return 0;
    }
    case "suggest":
      io.out(suggest(logFile).trimEnd());
      return 0;
    case "check": {
      if (!existsSync(rulesFile)) {
        io.err(`${rulesFile} does not exist`);
        return 1;
      }
      const { rules, errors } = parseRules(readFileSync(rulesFile, "utf8"));
      const findings = errors.map((e) => `line ${e.line}: ${e.message}`);
      const seen = new Map<string, number>();
      for (const r of rules) {
        const key = `${r.deny ? "!" : ""}${r.pattern}:${r.port ?? ""}`;
        if (seen.has(key) && r.text.startsWith("@") === false)
          findings.push(`line ${r.line}: duplicate of line ${seen.get(key)}`);
        else seen.set(key, r.line);
        if (
          !r.deny &&
          r.pattern.startsWith("*.") &&
          rules.some((o) => o.pattern === r.pattern.slice(2) && !o.deny) === false &&
          !r.text.startsWith("@")
        )
          findings.push(
            `line ${r.line}: ${r.pattern} does not match ${r.pattern.slice(2)} itself; add it too if you need the bare domain`,
          );
        if (
          !r.deny &&
          (r.pattern === "localhost" || r.pattern === "127.0.0.1" || r.pattern === "::1") &&
          r.port === undefined
        )
          findings.push(`line ${r.line}: loopback without a port; write ${r.pattern}:PORT to allow one port`);
      }
      for (const f of findings) io.out(f);
      io.out(`${findings.length} finding(s), ${rules.length} rule(s)`);
      return findings.length ? 1 : 0;
    }
    case "explain": {
      const subject = rest.join(" ");
      if (!subject) throw new UsageError("usage: agent-network-allowlist explain <host[:port]|command>");
      const rules = new RuleSource(rulesFile).get().rules;
      if (/^[\w.*-]+(?:\.[\w-]+)*(?::\d+)?$/.test(subject) && !subject.includes(" ")) {
        const [host, port] = subject.split(":");
        const d = decide(rules, host as string, Number(port ?? 443));
        io.out(`${d.allowed ? "allow" : "deny"}  ${host}:${port ?? 443}  ${d.reason}`);
        return d.allowed ? 0 : 1;
      }
      const targets = commandTargets(subject);
      io.out(
        targets.length
          ? `hosts: ${targets.map((t) => `${t.host}:${t.port}`).join(", ")}`
          : "no network hosts found",
      );
      const verdict = checkCommand(rules, subject);
      io.out(verdict.deny ? `deny  ${verdict.reason}` : "allow");
      return verdict.deny ? 1 : 0;
    }
    default:
      throw new UsageError(`unknown command "${command}". Run agent-network-allowlist --help`);
  }
}
