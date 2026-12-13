import { joined, raw, type AnyText, type Untrusted } from "../untrusted";

/**
 * DNS names as people type them. Inside a zone, a name without a final dot is relative to
 * the zone, as in RFC 1035 zone files; "@" is the zone itself.
 */

const labelPattern = /^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$/;
/** Labels of RFC 2317 reverse zones may have a slash, as in "0/25". */
const classlessPattern = /^\d{1,3}\/\d{1,2}$/;

/** Reason why the text is not a DNS name, or undefined when it is one. A final dot is allowed. */
export function nameError(text: string, options: { wildcard?: boolean } = {}): string | undefined {
  const name = text.endsWith(".") ? text.slice(0, -1) : text;
  if (name === "") return "Enter a name.";
  if (name.length > 253) return "A name has at most 253 characters.";
  const labels = name.split(".");
  for (const [i, label] of labels.entries()) {
    if (label === "") return "A name cannot have two dots in a row or start with a dot.";
    if (label.length > 63) return "Each part of a name has at most 63 characters.";
    if (i === 0 && label === "*" && options.wildcard) continue;
    if (!labelPattern.test(label) && !classlessPattern.test(label)) {
      return `"${name}" is not a valid name. Use letters, digits, hyphens and underscores between the dots.`;
    }
  }
  return undefined;
}

/** The same for a name typed inside a zone: without a final dot, the zone counts in its length. */
export function nameErrorIn(
  zone: string,
  text: string,
  options: { wildcard?: boolean } = {},
): string | undefined {
  const problem = nameError(text, options);
  if (problem !== undefined || text.endsWith(".")) return problem;
  return `${text}.${zone}`.length > 253
    ? "With the zone at its end, the name has more than 253 characters."
    : undefined;
}

/** Full name, with a final dot, of a name typed inside a zone. */
export function absolute(text: string, zone: string): string {
  const name = text.trim().toLowerCase();
  if (name.endsWith(".")) return name;
  if (name === "@" || name === "") return `${zone}.`;
  return `${name}.${zone}.`;
}

/**
 * Name relative to the zone ("@" for the zone itself), or undefined when it is outside.
 * A name that already ends with the zone is taken as a full name even without the dot.
 */
export function relative(text: string, zone: string): string | undefined {
  const name = text.trim().toLowerCase();
  const full = name.endsWith(".") ? name.slice(0, -1) : name;
  if (full === zone || name === "@" || name === "") return "@";
  if (full.endsWith(`.${zone}`)) return full.slice(0, -(zone.length + 1));
  return name.endsWith(".") ? undefined : name;
}

/** Full name without the final dot, for display. */
export function displayName(name: AnyText, zone: AnyText): Untrusted {
  return raw(name) === raw("@") ? joined`${zone}` : joined`${name}.${zone}`;
}

/** Order of names in a zone: the zone itself first, then by labels from the right. */
export function compareNames(a: string, b: string): number {
  if (a === b) return 0;
  if (a === "@") return -1;
  if (b === "@") return 1;
  const left = a.split(".").reverse();
  const right = b.split(".").reverse();
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    const order = (left[i] ?? "").localeCompare(right[i] ?? "", "en", { numeric: true });
    if (order !== 0) return order;
  }
  return left.length - right.length;
}
