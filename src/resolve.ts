import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

function v4(address: string): number[] | null {
  const parts = address.split(".").map(Number);
  return parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? parts : null;
}

function v6Bytes(address: string): number[] | null {
  let text = address.split("%")[0] as string;
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (tail) {
    const q = v4(tail[1] as string);
    if (!q) return null;
    text = `${text.slice(0, -(tail[1] as string).length)}${((q[0] as number) * 256 + (q[1] as number)).toString(16)}:${((q[2] as number) * 256 + (q[3] as number)).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? (halves[0] as string).split(":") : [];
  const rest = halves.length === 2 && halves[1] ? (halves[1] as string).split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  const groups = [...head, ...new Array<string>(fill).fill("0"), ...rest].map((g) => Number.parseInt(g, 16));
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return null;
  return groups.flatMap((g) => [g >> 8, g & 255]);
}

function privateV4(b: number[]): boolean {
  const [a, c] = [b[0] as number, b[1] as number];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && c >= 64 && c <= 127) ||
    (a === 169 && c === 254) ||
    (a === 172 && c >= 16 && c <= 31) ||
    (a === 192 && c === 168) ||
    (a === 192 && c === 0 && b[2] === 0) ||
    (a === 198 && (c === 18 || c === 19))
  );
}

/** Loopback, private, link-local (including the cloud metadata address), CGNAT, multicast and reserved ranges. */
export function isPrivateAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return privateV4(v4(address) as number[]);
  if (family !== 6) return true;
  const b = v6Bytes(address);
  if (!b) return true;
  if (b.every((x) => x === 0) || (b.slice(0, 15).every((x) => x === 0) && b[15] === 1)) return true;
  if ((b[0] as number) === 0xfe && ((b[1] as number) & 0xc0) === 0x80) return true;
  if (((b[0] as number) & 0xfe) === 0xfc) return true;
  if ((b[0] as number) === 0xff) return true;
  const mapped = b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
  if (mapped) return privateV4(b.slice(12));
  if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) return privateV4(b.slice(12));
  return false;
}

export type Resolver = (host: string) => Promise<string[]>;

export const systemResolver: Resolver = async (host) =>
  (await lookup(host, { all: true })).map((a) => a.address);

export interface Resolved {
  address?: string;
  blocked?: string;
}

/** Resolve a host and pick the address to connect to. Every address must be public unless the rule is explicit. */
export async function resolveChecked(
  host: string,
  explicit: boolean,
  resolver: Resolver = systemResolver,
): Promise<Resolved> {
  const literal = host.replace(/^\[|\]$/g, "");
  const addresses = isIP(literal) ? [literal] : await resolver(literal);
  if (addresses.length === 0) return { blocked: `${host} did not resolve` };
  if (!explicit) {
    const bad = addresses.find(isPrivateAddress);
    if (bad) return { blocked: `${host} resolves to ${bad}, a private, loopback or metadata address` };
  }
  return { address: addresses[0] };
}
