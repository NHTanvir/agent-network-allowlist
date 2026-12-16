import { appendFileSync, existsSync, renameSync, statSync } from "node:fs";

export const MAX_LOG_BYTES = 5 * 1024 * 1024;

export interface LogEntry {
  ts: string;
  host: string;
  port: number;
  kind: "connect" | "http";
  decision: "allow" | "deny" | "would-deny";
  rule: string | null;
}

export class AuditLog {
  constructor(private readonly file: string | null) {}

  write(entry: Omit<LogEntry, "ts">): void {
    if (!this.file) return;
    if (existsSync(this.file) && statSync(this.file).size >= MAX_LOG_BYTES)
      renameSync(this.file, `${this.file}.1`);
    appendFileSync(this.file, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`);
  }
}
