/** Parses an IPv4 address into 4 bytes, or returns undefined. */
export function parseIPv4(text: string): number[] | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) return undefined;
  const bytes = parts.map((p) => (/^(0|[1-9]\d{0,2})$/.test(p) ? Number(p) : 256));
  return bytes.every((b) => b < 256) ? bytes : undefined;
}

/** Parses an IPv6 address into 16 bytes, or returns undefined. */
export function parseIPv6(text: string): number[] | undefined {
  let source = text;
  const tail: number[] = [];
  const lastColon = source.lastIndexOf(":");
  if (source.includes(".")) {
    const v4 = parseIPv4(source.slice(lastColon + 1));
    if (v4 === undefined || lastColon < 0) return undefined;
    tail.push(...v4);
    source = source.slice(0, lastColon + 1);
    // Keep "::" whole; otherwise drop the colon that separated the IPv4 part.
    if (!source.endsWith("::")) source = source.slice(0, -1);
  }
  const halves = source.split("::");
  if (halves.length > 2) return undefined;
  const groups = halves.map((half) => (half === "" ? [] : half.split(":")));
  if (!groups.flat().every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return undefined;
  const bytes = groups.map((list) =>
    list.flatMap((g) => {
      const value = parseInt(g, 16);
      return [value >> 8, value & 255];
    }),
  );
  const head = bytes[0] ?? [];
  const rest = [...(bytes[1] ?? []), ...tail];
  const missing = 16 - head.length - rest.length;
  if (halves.length === 2 ? missing < 2 : missing !== 0) return undefined;
  return [...head, ...Array<number>(missing).fill(0), ...rest];
}

export interface Block {
  version: 4 | 6;
  bytes: number[];
  prefix: number;
}

/** Parses "address/prefix" into a block, or returns the reason why it is not valid. */
export function parseBlock(text: string): Block | string {
  const [address = "", length, extra] = text.trim().split("/");
  if (length === undefined || extra !== undefined || !/^\d{1,3}$/.test(length)) {
    return "Enter a block as address/prefix, for example 192.0.2.0/24.";
  }
  const v4 = parseIPv4(address);
  const bytes = v4 ?? parseIPv6(address);
  if (bytes === undefined) return `"${address}" is not an IPv4 or IPv6 address.`;
  const prefix = Number(length);
  const bits = bytes.length * 8;
  if (prefix < 1 || prefix > bits) {
    return `The prefix of an IPv${v4 ? "4" : "6"} block goes from 1 to ${String(bits)}.`;
  }
  const outside = bytes.some((byte, i) => {
    const kept = Math.min(8, Math.max(0, prefix - i * 8));
    return (byte & (0xff >> kept)) !== 0;
  });
  if (outside) return `${address} is not the first address of a /${length} block.`;
  return { version: v4 ? 4 : 6, bytes, prefix };
}

/**
 * Reverse zones that cover a block: one when the prefix ends at a label, several when it
 * falls between labels, and one classless zone (RFC 2317) for IPv4 blocks smaller than /24.
 */
export function reverseZones(block: Block): string[] {
  if (block.version === 4) {
    const { bytes, prefix } = block;
    if (prefix > 24) {
      const parent = bytes.slice(0, 3).reverse().join(".");
      const last = String(bytes[3] ?? 0);
      const own = prefix === 32 ? last : `${last}/${String(prefix)}`;
      return [`${own}.${parent}.in-addr.arpa`];
    }
    const labels = Math.ceil(prefix / 8);
    const count = 2 ** (labels * 8 - prefix);
    const first = bytes[labels - 1] ?? 0;
    const parents = bytes.slice(0, labels - 1).reverse();
    return Array.from({ length: count }, (_, i) =>
      [first + i, ...parents, "in-addr", "arpa"].join("."),
    );
  }
  const nibbles = block.bytes.flatMap((b) => [b >> 4, b & 15]);
  const labels = Math.ceil(block.prefix / 4);
  const count = 2 ** (labels * 4 - block.prefix);
  const first = nibbles[labels - 1] ?? 0;
  const parents = nibbles
    .slice(0, labels - 1)
    .reverse()
    .map((n) => n.toString(16));
  return Array.from({ length: count }, (_, i) =>
    [(first + i).toString(16), ...parents, "ip6", "arpa"].join("."),
  );
}

/** Whether the block needs the delegation of RFC 2317 in the zone of the whole /24. */
export function isClassless(block: Block): boolean {
  return block.version === 4 && block.prefix > 24;
}
