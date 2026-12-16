import { isIP } from "node:net";
import { isPrivateAddress } from "./resolve.ts";
import { decide, type Rule } from "./rules.ts";

const ESCAPES: [RegExp, string][] = [
  [/\bunset\s+(?:-\w+\s+)*(?:https?_proxy|all_proxy|no_proxy)\b/i, "unsetting a proxy variable"],
  [/\benv\s+(?:-\w+\s+)*-u\s*(?:https?_proxy|all_proxy)\b/i, "env -u on a proxy variable"],
  [/--noproxy\b/i, "curl --noproxy"],
  [/--no-proxy\b/i, "--no-proxy"],
  [/\b(?:https?_proxy|all_proxy)=(?:["']{2})?(?:\s|$|;|&)/i, "clearing a proxy variable"],
  [/\bno_proxy=\S*[^\s;&]/i, "setting no_proxy"],
  [/\b(?:export\s+)?(?:https?_proxy|all_proxy)=\S/i, "overriding a proxy variable"],
  [/\/dev\/(?:tcp|udp)\//, "/dev/tcp"],
  [/\bcurl\b[^|;&]*(?:\s-x\s*(?:["']{2}|\s)|\s--proxy\s+(?:["']{2}|\s))/i, "curl with an empty proxy"],
];

export interface Target {
  host: string;
  port: number;
}

const URL_RE = /\b([a-z][a-z0-9+.-]*):\/\/(?:[^\s/@"'<>]*@)?(\[[^\]]+\]|[^\s/:?#"'<>]+)(?::(\d+))?/gi;
const SCHEME_PORT: Record<string, number> = {
  http: 80,
  https: 443,
  ssh: 22,
  git: 9418,
  ftp: 21,
  wss: 443,
  ws: 80,
};

function urlTargets(text: string): Target[] {
  const out: Target[] = [];
  for (const m of text.matchAll(URL_RE)) {
    const scheme = (m[1] as string).toLowerCase().replace(/^git\+/, "");
    const port = m[3] ? Number(m[3]) : (SCHEME_PORT[scheme] ?? 443);
    out.push({ host: (m[2] as string).replace(/^\[|\]$/g, ""), port });
  }
  return out;
}

const NET_TOOLS = new Set([
  "curl",
  "wget",
  "http",
  "https",
  "git",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "nc",
  "ncat",
  "netcat",
  "telnet",
  "pip",
  "pip3",
  "npm",
  "pnpm",
  "yarn",
  "npx",
  "ftp",
  "dig",
  "nslookup",
  "ping",
]);

function words(command: string): string[] {
  return (command.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map((w) => w.replace(/^["']|["']$/g, ""));
}

/** Hosts a shell command would contact: URLs, scp-style git remotes, ssh/scp/rsync hosts and nc/telnet host port. */
export function commandTargets(command: string): Target[] {
  const out = [...urlTargets(command)];
  const segments = command.split(/&&|\|\||;|\||\n/);
  for (const segment of segments) {
    const w = words(segment).filter((x) => !/^\w+=/.test(x));
    const tool = (w[0] ?? "").split(/[/\\]/).pop() ?? "";
    if (!NET_TOOLS.has(tool)) continue;
    const args = w.slice(1);
    for (const arg of args) {
      const scp = /^(?:[\w.-]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d+\.\d+\.\d+\.\d+):(?!\/\/)[\w./~-]*$/.exec(
        arg,
      );
      if (scp && ["git", "scp", "rsync", "sftp"].includes(tool) && !arg.includes("://"))
        out.push({ host: scp[1] as string, port: 22 });
    }
    if (tool === "ssh") {
      const host = args.find(
        (a) => !a.startsWith("-") && (/^[\w.-]+@[\w.-]+/.test(a) || /^[\w-]+(?:\.[\w-]+)+$/.test(a)),
      );
      if (host) out.push({ host: (host.split("@").pop() as string).replace(/:.*$/, ""), port: 22 });
    }
    if (["scp", "sftp", "rsync"].includes(tool)) {
      for (const arg of args) {
        const m = /^(?:[\w.-]+@)([\w.-]+):(?!\/\/)/.exec(arg);
        if (m && !arg.startsWith("-")) out.push({ host: m[1] as string, port: 22 });
      }
    }
    if (["nc", "ncat", "netcat", "telnet"].includes(tool)) {
      const positional = args.filter((a) => !a.startsWith("-"));
      if (positional[0]) out.push({ host: positional[0], port: Number(positional[1]) || 23 });
    }
    if (["curl", "wget"].includes(tool)) {
      for (const arg of args) {
        if (arg.startsWith("-") || arg.includes("://")) continue;
        if (/^[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:\/|$)/.test(arg)) {
          const [h, p] = (arg.split("/")[0] as string).split(":");
          out.push({ host: h as string, port: p ? Number(p) : 80 });
        }
      }
    }
  }
  return dedupe(out);
}

function dedupe(targets: Target[]): Target[] {
  const seen = new Set<string>();
  return targets.filter((t) => {
    const key = `${t.host.toLowerCase()}:${t.port}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export interface Verdict {
  deny: boolean;
  reason?: string;
}

function hostVerdict(rules: Rule[], t: Target): Verdict {
  const d = decide(rules, t.host, t.port);
  if (!d.allowed)
    return {
      deny: true,
      reason: `${t.host}:${t.port} is not on the allowlist (${d.reason}). Add "${t.host}" to .agent-network if it is expected.`,
    };
  if (isIP(t.host.replace(/^\[|\]$/g, "")) && isPrivateAddress(t.host.replace(/^\[|\]$/g, "")) && !d.explicit)
    return { deny: true, reason: `${t.host} is a private or metadata address.` };
  return { deny: false };
}

export function checkCommand(rules: Rule[], command: string): Verdict {
  for (const [pattern, label] of ESCAPES) {
    if (pattern.test(command))
      return { deny: true, reason: `Blocked: ${label} would bypass the network allowlist proxy.` };
  }
  for (const t of commandTargets(command)) {
    const v = hostVerdict(rules, t);
    if (v.deny) return v;
  }
  return { deny: false };
}

export function checkUrls(rules: Rule[], text: string): Verdict {
  for (const t of urlTargets(text)) {
    const v = hostVerdict(rules, t);
    if (v.deny) return v;
  }
  return { deny: false };
}

export type Agent = "claude" | "codex" | "gemini";

/** Judge one PreToolUse/BeforeTool payload. Tools the allowlist does not cover are allowed. */
export function checkTool(rules: Rule[], tool: string, input: Record<string, unknown>): Verdict {
  const shell = tool === "Bash" || tool === "run_shell_command";
  if (shell) return checkCommand(rules, String(input.command ?? ""));
  if (tool === "WebFetch" || tool === "web_fetch")
    return checkUrls(rules, `${String(input.url ?? "")} ${String(input.prompt ?? "")}`);
  return { deny: false };
}

export function hookOutput(agent: Agent, verdict: Verdict): string | null {
  if (!verdict.deny) return null;
  if (agent === "gemini") return JSON.stringify({ decision: "deny", reason: verdict.reason });
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: verdict.reason,
    },
  });
}
