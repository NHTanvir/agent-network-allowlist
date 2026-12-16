import { existsSync, readFileSync, statSync } from "node:fs";
import { PRESETS } from "./presets.ts";

export const RULES_FILE = ".agent-network";

export interface Rule {
  pattern: string;
  port?: number;
  deny: boolean;
  line: number;
  text: string;
}

export interface RuleSet {
  rules: Rule[];
  errors: { line: number; message: string }[];
}

export function parseRules(source: string): RuleSet {
  const rules: Rule[] = [];
  const errors: { line: number; message: string }[] = [];
  source
    .replace(/\r\n/g, "\n")
    .split("\n")
    .forEach((raw, index) => {
      const line = index + 1;
      const text = raw.replace(/#.*$/, "").trim();
      if (text === "") return;
      if (text.startsWith("@")) {
        const name = text.slice(1).toLowerCase();
        const preset = PRESETS[name];
        if (!preset)
          errors.push({
            line,
            message: `unknown preset "${text}" (known: ${Object.keys(PRESETS)
              .map((p) => `@${p}`)
              .join(", ")})`,
          });
        else for (const host of preset) rules.push({ pattern: host, deny: false, line, text });
        return;
      }
      const deny = text.startsWith("!");
      let body = (deny ? text.slice(1) : text).trim().toLowerCase();
      let port: number | undefined;
      const portMatch = /^(.*?):(\d{1,5})$/.exec(body);
      if (portMatch && !body.includes("]") && body.split(":").length === 2) {
        port = Number(portMatch[2]);
        body = portMatch[1] as string;
        if (port < 1 || port > 65535) {
          errors.push({ line, message: `port ${port} is out of range` });
          return;
        }
      }
      if (body.startsWith("[") && body.endsWith("]")) body = body.slice(1, -1);
      if (!/^(\*\.)?[a-z0-9_.:-]+$/.test(body) || body === "*." || body.includes("..")) {
        errors.push({
          line,
          message: `cannot read "${text}" as a host (use example.com, *.example.com, host:port, !deny or @preset)`,
        });
        return;
      }
      rules.push({ pattern: body, ...(port === undefined ? {} : { port }), deny, line, text });
    });
  return { rules, errors };
}

export interface Decision {
  allowed: boolean;
  rule?: Rule;
  reason: string;
  /** True when a rule names this host with a port or as an IP, so a private address is expected. */
  explicit: boolean;
}

function hostMatches(rule: Rule, host: string): boolean {
  if (rule.pattern.startsWith("*."))
    return host.endsWith(rule.pattern.slice(1)) && host.length > rule.pattern.length - 1;
  return host === rule.pattern;
}

/** Deny rules win over allow rules; no matching rule means deny. */
export function decide(rules: Rule[], rawHost: string, port: number): Decision {
  const host = rawHost
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  const hits = rules.filter((r) => hostMatches(r, host) && (r.port === undefined || r.port === port));
  const denied = hits.find((r) => r.deny);
  if (denied)
    return {
      allowed: false,
      rule: denied,
      reason: `denied by line ${denied.line}: ${denied.text}`,
      explicit: false,
    };
  const allowed = hits.find((r) => !r.deny);
  if (allowed) {
    const isIp = /^[\d.]+$/.test(host) || host.includes(":");
    return {
      allowed: true,
      rule: allowed,
      reason: `allowed by line ${allowed.line}: ${allowed.text}`,
      explicit: allowed.port !== undefined || isIp,
    };
  }
  return { allowed: false, reason: "no rule matched", explicit: false };
}

/** Rules read from a file, re-read whenever the file changes. */
export class RuleSource {
  private cached: RuleSet = { rules: [], errors: [] };
  private stamp = "";
  constructor(private readonly file: string) {}

  get(): RuleSet {
    if (!existsSync(this.file)) {
      this.stamp = "";
      this.cached = { rules: [], errors: [] };
      return this.cached;
    }
    const info = statSync(this.file);
    const stamp = `${info.mtimeMs}:${info.size}`;
    if (stamp !== this.stamp) {
      this.cached = parseRules(readFileSync(this.file, "utf8"));
      this.stamp = stamp;
    }
    return this.cached;
  }
}
