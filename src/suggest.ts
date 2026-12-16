import { existsSync, readFileSync } from "node:fs";
import type { LogEntry } from "./log.ts";

/** Turn a learn-mode log into a commented allowlist, busiest host first. */
export function suggest(logFile: string): string {
  if (!existsSync(logFile)) return "# no log yet: run with --learn first\n";
  const counts = new Map<string, { hits: number; ports: Set<number> }>();
  for (const line of readFileSync(logFile, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const e = JSON.parse(line) as LogEntry;
      const entry = counts.get(e.host) ?? { hits: 0, ports: new Set<number>() };
      entry.hits += 1;
      entry.ports.add(e.port);
      counts.set(e.host, entry);
    } catch {
      // skip a torn line
    }
  }
  if (counts.size === 0) return "# the log has no entries\n";
  const out = ["# Suggested from the learn log. Review every line before using it.", ""];
  for (const [host, { hits, ports }] of [...counts].sort(
    (a, b) => b[1].hits - a[1].hits || a[0].localeCompare(b[0]),
  )) {
    const nonStandard = [...ports].filter((p) => p !== 443 && p !== 80);
    out.push(
      `${/^[\d.]+$/.test(host) || host === "localhost" ? "# " : ""}${host}  # ${hits} hit${hits === 1 ? "" : "s"}${nonStandard.length ? `, ports ${[...ports].join(",")}` : ""}`,
    );
  }
  return `${out.join("\n")}\n`;
}
