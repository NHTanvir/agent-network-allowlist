import { readFileSync } from "node:fs";
import { main } from "./cli.ts";

process.exitCode = await main(process.argv.slice(2), {
  out: (text) => process.stdout.write(`${text}\n`),
  err: (text) => process.stderr.write(`${text}\n`),
  cwd: process.cwd(),
  readStdin: () => {
    try {
      return readFileSync(0, "utf8");
    } catch {
      return "";
    }
  },
});
